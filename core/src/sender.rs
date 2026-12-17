//! 发送端：向对端（鸿蒙 PC / 华为手机）发起 iShare 会话并发送文件
use crate::batch::{self, Batch};
use crate::conn::Conn;
use crate::crypto;
use crate::dfile;
use crate::identity;
use crate::ishare;
use anyhow::{anyhow, bail, Result};
use rsa::RsaPrivateKey;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub enum SendEvent {
    Status(String),
    Progress(u64, u64),
    Done,
    Error(String),
}

fn full_frame(h: &ishare::Header, payload: &[u8]) -> Vec<u8> {
    let mut f = ishare::pack_header(h).to_vec();
    f.extend_from_slice(payload);
    f
}

fn connect_retry(ip: Ipv4Addr, port: u16, timeout: Duration) -> Result<Conn> {
    let mut last_err: Option<anyhow::Error> = None;
    for _ in 0..20 {
        match Conn::connect(SocketAddr::from((ip, port)), timeout) {
            Ok(c) => return Ok(c),
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("connect failed")))
}

fn bind_ephemeral_port(ip: Ipv4Addr) -> Result<u16> {
    let l = TcpListener::bind((ip, 0))?;
    let port = l.local_addr()?.port();
    drop(l);
    Ok(port)
}

pub fn send_files(
    peer_ip: Ipv4Addr,
    peer_port: u16,
    local_ip: Ipv4Addr,
    display_name: &str,
    files: &[PathBuf],
    events: Option<Sender<SendEvent>>,
) -> Result<()> {
    let emit = |e: SendEvent| {
        if let Some(tx) = &events {
            let _ = tx.send(e);
        }
    };
    let batch = Batch::from_paths(files)?;
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).map_err(|e| anyhow!("rsa keygen: {e}"))?;
    let pub_der = crypto::public_der_of(&priv_key)?;
    let key_hash = identity::key_hash(&pub_der);
    let device_hash16 = hex::encode_upper(&key_hash[..8]);
    let my_identity = identity::protocol_v2_identity(&pub_der);
    let node_id = identity::meta_node_id(&pub_der);

    emit(SendEvent::Status("正在连接…".into()));
    let mut conn = Conn::connect(SocketAddr::from((peer_ip, peer_port)), Duration::from_secs(6))?;

    // 1. opening
    conn.write_all(&ishare::frame(8, 1, 0, &ishare::opening_json(&my_identity)))?;
    let (h, payload) = conn.read_frame(Duration::from_secs(10))?;
    if h.magic != ishare::MAGIC || h.module != 8 || h.flags != 1 {
        bail!("opening 握手失败");
    }
    let body = payload.strip_suffix(&[0]).unwrap_or(&payload);
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| anyhow!("opening JSON 解析失败"))?;
    if v.get("CODE").and_then(|x| x.as_i64()) != Some(4) {
        bail!("opening 被拒绝: {v}");
    }

    emit(SendEvent::Status("认证中…".into()));
    // 2. capabilities
    conn.write_all(&ishare::capabilities_frame(&device_hash16, 2))?;
    let (ch, cap_reply) = conn.read_frame(Duration::from_secs(10))?;
    let (mode, cap_body) = ishare::unpack_envelope(&full_frame(&ch, &cap_reply))?;
    if mode != 0 || !ishare::tlvs(&cap_body)?.iter().any(|(t, _)| *t == 3) {
        bail!("对端未应答能力协商（可能正忙）");
    }
    let fields = ishare::unwrap_tlv(&cap_body, 3)?;
    let mut secure_version = 0u32;
    for (t, val) in ishare::tlvs(&fields)? {
        if t == 1 {
            secure_version = String::from_utf8_lossy(&val).trim().parse::<u32>().unwrap_or(0) & 1;
        }
    }

    // 3. 发送本端公钥
    conn.write_all(&ishare::envelope_frame(
        &device_hash16,
        &ishare::tlv(6, &ishare::tlv(1, &pub_der)),
        3,
    ))?;
    let (ph, pk_reply) = conn.read_frame(Duration::from_secs(15))?;
    let (mode, pk_body) = ishare::unpack_envelope(&full_frame(&ph, &pk_reply))?;
    if mode != 0 {
        bail!("对端公钥响应格式错误");
    }
    let peer_der = ishare::unwrap_tlv(&ishare::unwrap_tlv(&pk_body, 6)?, 2)?;
    let peer_pub = crypto::parse_public_der(&peer_der)?;

    // 4. 密钥挑战
    emit(SendEvent::Status("密钥交换…".into()));
    let nonce16_v = crypto::random_bytes(16);
    let nonce16: [u8; 16] = nonce16_v.as_slice().try_into().unwrap();
    let aes_key = crypto::random32();
    let mut chal = nonce16_v.clone();
    chal.extend_from_slice(&aes_key);
    let plaintext = ishare::tlv(6, &ishare::tlv(3, &chal));
    let ct = crypto::rsa_encrypt(&peer_pub, &plaintext, secure_version != 0)?;
    let metadata = ishare::tlv(1, &crypto::random_bytes(8));
    let mut env = Vec::new();
    env.extend_from_slice(device_hash16.as_bytes());
    env.extend_from_slice(&[0x81, 0xe5, 0x83]);
    env.extend_from_slice(&ishare::varint(metadata.len()));
    env.extend_from_slice(&metadata);
    env.extend_from_slice(&ishare::varint(ct.len()));
    env.extend_from_slice(&ct);
    conn.write_all(&ishare::frame(9, 4, 0, &env))?;
    let (qh, chal_reply) = conn.read_frame(Duration::from_secs(10))?;
    let (mode, ciphertext) = ishare::unpack_envelope(&full_frame(&qh, &chal_reply))?;
    if mode != 3 {
        bail!("RSA 应答格式错误");
    }
    let plain = crypto::rsa_decrypt(&priv_key, &ciphertext, secure_version != 0)?;
    let enc_session = ishare::unwrap_tlv(&ishare::unwrap_tlv(&plain, 6)?, 4)?;
    let session_vec = crypto::decrypt256_16(&aes_key, &nonce16, &enc_session)?;
    if session_vec.len() != 32 {
        bail!("会话密钥长度异常");
    }
    let session_key: [u8; 32] = session_vec.as_slice().try_into().unwrap();

    // 5. offer
    let names = batch.names();
    let offer = ishare::offer_tlv(&names, batch.total, display_name);
    let mut seq: u64 = 6;
    conn.write_all(&ishare::encrypted_frame(&device_hash16, &session_key, &offer, 5)?)?;
    let offer_at = Instant::now();
    emit(SendEvent::Status("等待对方确认接收…".into()));

    let mut byte_conn: Option<Conn> = None;
    let mut byte_key: Option<[u8; 32]> = None;
    let mut file_key: Option<[u8; 32]> = None;
    let mut network_request_sent = false;
    let mut logical_sent = false;
    let mut lan_port_request_sent = false;
    let mut meta_init_sent = false;
    let mut meta_acked = false;
    let mut peer_meta_seen = false;
    let mut logical_at: Option<Instant> = None;
    let deadline = Instant::now() + Duration::from_secs(300);

    loop {
        if Instant::now() > deadline {
            bail!("等待对端超时");
        }
        // 若对方 700ms 内没有主动发 MetaNode（例如 Python 接收端），则由我们发起
        if let Some(t0) = logical_at {
            if !meta_init_sent && !peer_meta_seen && t0.elapsed() > Duration::from_millis(700) {
                let meta = ishare::meta_info_json(display_name, &node_id);
                conn.write_all(&ishare::channel_frame(
                    &session_key,
                    (ishare::META_INFO, 5, ishare::rand_u64(), 2),
                    &meta,
                    seq,
                )?)?;
                seq += 1;
                meta_init_sent = true;
            }
        }
        let frame = match conn.read_frame(Duration::from_millis(300)) {
            Ok(f) => f,
            Err(e) => {
                if e.to_string().contains("deadline") {
                    continue;
                }
                return Err(e);
            }
        };
        let (h, payload) = frame;
        if h.magic != ishare::MAGIC {
            bail!("帧格式错误");
        }
        if h.module == 9 {
            let body = ishare::decrypt_control_frame(&full_frame(&h, &payload), &session_key)?;
            let list = ishare::tlvs(&body)?;
            let mut controls: Vec<Vec<u8>> = Vec::new();
            for (t, val) in &list {
                if *t == 1 {
                    for (_, fv) in ishare::tlvs(val)? {
                        controls.push(fv);
                    }
                }
            }
            if controls.iter().any(|c| c == b"user_reject") {
                let pretty: Vec<String> = controls.iter().map(|c| String::from_utf8_lossy(c).into_owned()).collect();
                eprintln!(
                    "[send] user_reject：{}ms after offer, controls={:?}, raw={}",
                    offer_at.elapsed().as_millis(),
                    pretty,
                    hex::encode(&body)
                );
                if offer_at.elapsed() < Duration::from_millis(900) {
                    bail!("对方设备自动拒绝（若对方是鸿蒙设备，请确认已开启「华为分享 → 附近所有人可见」）");
                } else {
                    bail!("对方拒绝了传输");
                }
            }
            if controls.iter().any(|c| c == b"receiverCancel" || c == b"senderCancel") {
                eprintln!(
                    "[send] cancel：{}ms after offer, raw={}",
                    offer_at.elapsed().as_millis(),
                    hex::encode(&body)
                );
                bail!("对方取消了传输");
            }
            if list.iter().any(|(t, v)| *t == 1 && *v == ishare::tlv(1, b"user_confirm")) {
                emit(SendEvent::Status("对方已确认，协商通道…".into()));
                if !network_request_sent {
                    let req = ishare::network_request_tlv(&local_ip.to_string());
                    conn.write_all(&ishare::encrypted_frame(&device_hash16, &session_key, &req, seq)?)?;
                    seq += 1;
                    network_request_sent = true;
                }
            }
            if list.iter().any(|(t, _)| *t == 5) && !logical_sent {
                let lc = ishare::logical_connection_tlv(&local_ip.to_string());
                conn.write_all(&ishare::encrypted_frame(&device_hash16, &session_key, &lc, seq)?)?;
                seq += 1;
                logical_sent = true;
            }
            for (t, val) in &list {
                if *t == 10 {
                    let f: HashMap<usize, Vec<u8>> = ishare::tlvs(val)?.into_iter().collect();
                    if f.get(&1).map(|v| v.as_slice()) != Some(peer_ip.to_string().as_bytes()) {
                        bail!("逻辑地址与目标不一致");
                    }
                    if logical_at.is_none() {
                        logical_at = Some(Instant::now());
                    }
                }
            }
            continue;
        }
        if h.module != 21 {
            bail!("意外 module={}", h.module);
        }
        let (inner, plain) = ishare::decode_channel_frame(&full_frame(&h, &payload), &session_key)?;
        // MetaNode：对端发来 META_INFO 时，回自己的 META_INFO（不能回 ACK，PC 会等在
        // MetaNode 握手完成后才接受 verify_lan；否则 PC 返回 ERR_DESC="get local ip fail"）
        if inner.magic == ishare::META_INFO {
            if !ishare::validate_peer_meta(&plain) {
                bail!("MetaNode 信息无效");
            }
            peer_meta_seen = true;
            if !meta_init_sent {
                let meta = ishare::meta_info_json(display_name, &node_id);
                conn.write_all(&ishare::channel_frame(
                    &session_key,
                    (ishare::META_INFO, inner.module, inner.sequence, inner.flags),
                    &meta,
                    seq,
                )?)?;
                seq += 1;
                meta_init_sent = true;
            }
            continue;
        }
        if inner.magic == ishare::META_ACK {
            if plain != ishare::META_ACK_TEXT {
                bail!("MetaNode ACK 无效");
            }
            meta_acked = true;
            // 回显 ACK，再发 verify_lan（与原生/参考实现顺序一致）
            conn.write_all(&ishare::channel_frame(
                &session_key,
                (ishare::META_ACK, inner.module, inner.sequence, inner.flags),
                ishare::META_ACK_TEXT,
                seq,
            )?)?;
            seq += 1;
            if !lan_port_request_sent {
                let local_port = bind_ephemeral_port(local_ip)?;
                let vh = (0xffff0004u32, 16u32, ishare::rand_u64(), 0u32);
                conn.write_all(&ishare::channel_frame(
                    &session_key,
                    vh,
                    &ishare::verify_lan_json(&local_ip.to_string(), local_port, None, None),
                    seq,
                )?)?;
                seq += 1;
                lan_port_request_sent = true;
            }
            continue;
        }
        let value: serde_json::Value =
            serde_json::from_slice(plain.strip_suffix(&[0]).unwrap_or(&plain)).map_err(|_| anyhow!("通道 JSON 解析失败"))?;
        // byte 通道端点
        if inner.magic == 0xffff0004 && inner.module == 16 && inner.flags == 1 && value.get("CODE").and_then(|x| x.as_i64()) == Some(3) {
            let port = value.get("P2P_PORT").and_then(|x| x.as_u64()).unwrap_or(0) as u16;
            if let Some(err) = value.get("ERR_CODE") {
                bail!("对端 byte 通道协商失败：{}（ERR_CODE={}）", value.get("ERR_DESC").and_then(|x| x.as_str()).unwrap_or("未知"), err);
            }
            if value.get("P2P_IP").and_then(|x| x.as_str()) != Some(peer_ip.to_string().as_str()) || port == 0 {
                bail!("byte 通道端点不匹配: peer={} value={}", peer_ip, value);
            }
            let mut bc = connect_retry(peer_ip, port, Duration::from_secs(3))?;
            let bk = crypto::random32();
            bc.write_all(&ishare::bytes_handshake_payload(&session_key, &my_identity, &bk)?)?;
            let (bh, bpay) = bc.read_frame(Duration::from_secs(6))?;
            let mut wrapped = ishare::frame(21, 0, 0, &{
                let mut ib = ishare::pack_header(&bh).to_vec();
                ib.extend_from_slice(&bpay);
                ib
            });
            let (bhd, bplain) = ishare::decode_channel_frame(&wrapped, &session_key)?;
            wrapped.clear();
            let bval: serde_json::Value = serde_json::from_slice(bplain.strip_suffix(&[0]).unwrap_or(&bplain)).map_err(|_| anyhow!("byte 握手 JSON"))?;
            if bhd.module != 6 || bhd.flags != 0x95 || bval.get("CODE").and_then(|x| x.as_i64()) != Some(1) || bval.get("ERR_CODE").is_some() {
                bail!("byte 通道握手失败");
            }
            byte_conn = Some(bc);
            byte_key = Some(bk);
            let fk = crypto::random32();
            conn.write_all(&ishare::channel_frame(
                &session_key,
                (0xffff0004, 17, ishare::rand_u64(), 0),
                &ishare::file_handshake_json(&local_ip.to_string(), &my_identity, &fk),
                seq,
            )?)?;
            seq += 1;
            file_key = Some(fk);
            emit(SendEvent::Status("建立文件通道…".into()));
            continue;
        }
        // file 通道端点
        if inner.magic == 0xffff0004 && inner.module == 17 && inner.flags == 1 && value.get("CODE").and_then(|x| x.as_i64()) == Some(1538) {
            let my_ip = value.get("MY_IP").and_then(|x| x.as_str()).unwrap_or("");
            let port = value.get("P2P_PORT").and_then(|x| x.as_u64()).unwrap_or(0) as u16;
            if my_ip != peer_ip.to_string() || port == 0 {
                bail!("file 通道端点不匹配: peer={} value={}", peer_ip, value);
            }
            let mut fc = connect_retry(peer_ip, port, Duration::from_secs(3))?;
            fc.write_all(&dfile::dfile_settings(true))?;
            let ((kind, _, _, _), sp) = dfile::read_frame(&mut fc, Duration::from_secs(10))?;
            if kind != 8 || sp.len() < 100 {
                bail!("DFile settings 响应异常");
            }
            let conn_type = u16::from_be_bytes([sp[2], sp[3]]);
            let caps_check = u32::from_be_bytes([sp[20], sp[21], sp[22], sp[23]]);
            let header_enc = sp[91];
            let cipher_cap = u32::from_be_bytes([sp[96], sp[97], sp[98], sp[99]]);
            if conn_type != 2 || cipher_cap & 1 == 0 || header_enc != 1 || caps_check & 0x100 == 0 {
                bail!("不支持的 DFile settings");
            }
            // 预览
            let bk = byte_key.ok_or_else(|| anyhow!("缺少 byte 通道密钥"))?;
            {
                let bc = byte_conn.as_mut().ok_or_else(|| anyhow!("缺少 byte 通道"))?;
                let preview_env = ishare::encrypted_frame(&device_hash16, &session_key, &ishare::file_preview_tlv(&names), 0)?;
                let payload = preview_env[24..].to_vec();
                bc.write_all(&ishare::bytes_frame(&bk, &payload, 0)?)?;
                let mut acked = false;
                for attempt in 0..5 {
                    let hdr = bc.read_exact(16, Duration::from_secs(8))?;
                    let magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
                    let _s = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
                    let flags = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
                    let size = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
                    if magic != ishare::MAGIC || flags != 0 || !(28..=64 * 1024 * 1024).contains(&size) {
                        bail!("byte 预览帧异常");
                    }
                    let payload_b = bc.read_exact(size, Duration::from_secs(8))?;
                    let plain_b = ishare::decode_bytes_payload(&bk, &payload_b)?;
                    let body_b = ishare::decrypt_control_frame(&ishare::frame(9, 0, 0, &plain_b), &session_key)?;
                    let cmds = ishare::tlvs(&body_b)?;
                    if cmds.len() == 1 && cmds[0].0 == 1 && cmds[0].1 == ishare::tlv(8, b"previewOK") {
                        acked = true;
                        break;
                    }
                    // 跳过头像通知（command 1 / tag 15）
                    let mut skip = false;
                    if cmds.len() == 1 && cmds[0].0 == 1 {
                        let f = ishare::tlvs(&cmds[0].1)?;
                        if f.len() == 1 && f[0].0 == 15 && f[0].1.len() <= 65536 {
                            skip = true;
                        }
                    }
                    if !skip || attempt == 4 {
                        bail!("文件预览未被确认");
                    }
                }
                if !acked {
                    bail!("文件预览未被确认");
                }
            }
            emit(SendEvent::Status(format!("正在发送 {} 个文件…", batch.entries.len())));
            let fk = file_key.ok_or_else(|| anyhow!("缺少 file 通道密钥"))?;
            let tx = events.clone();
            let total = batch.total;
            let mut last = Instant::now();
            batch::send_batch(&mut fc, &fk, &batch, move |queued| {
                if let Some(t) = &tx {
                    if last.elapsed() > Duration::from_millis(150) || queued >= total {
                        let _ = t.send(SendEvent::Progress(queued, total));
                        last = Instant::now();
                    }
                }
            })?;
            emit(SendEvent::Progress(batch.total, batch.total));
            emit(SendEvent::Done);
            return Ok(());
        }
        bail!("意外的通道帧 type={:#x} module={}", inner.magic, inner.module);
    }
}
