//! 接收端：广播本机（UDP 5684）+ TCP 监听 + 完整 iShare 接收（认证/通道/DFile 落盘）
use crate::batch::{self, ReceivedFile};
use crate::conn::Conn;
use crate::crypto;
use crate::discovery::{self, Config, Device};
use crate::identity;
use crate::ishare;
use anyhow::{anyhow, bail, Result};
use std::collections::HashMap;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub type Approver = Arc<dyn Fn(&str, usize, u64) -> bool + Send + Sync>;

#[derive(Clone)]
pub enum ReceiverEvent {
    Started { ip: String, port: u16 },
    Device(Device),
    Incoming { peer: String, count: usize, total: u64 },
    /// DFile 批量元数据：文件 id、文件名、大小
    Files { files: Vec<(u16, String, u64)> },
    Progress { received: u64, total: u64 },
    /// 单个文件的接收进度：文件 id、已收字节、总大小
    FileProgress { id: u16, received: u64, size: u64 },
    File(ReceivedFile),
    Done { peer: String, count: usize },
    Error(String),
    Status(String),
}

fn full_frame(h: &ishare::Header, payload: &[u8]) -> Vec<u8> {
    let mut f = ishare::pack_header(h).to_vec();
    f.extend_from_slice(payload);
    f
}

fn parse_key32(value: &serde_json::Value) -> Result<[u8; 32]> {
    use base64::Engine;
    let s = value
        .get("SESSION_KEY")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("缺少 SESSION_KEY"))?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|_| anyhow!("SESSION_KEY 不是 base64"))?;
    if raw.len() != 32 {
        bail!("SESSION_KEY 长度错误");
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&raw);
    Ok(k)
}

/// 常驻接收服务：绑定并广播，接受对端连接并接收文件
pub fn run_receiver(
    mut cfg: Config,
    dest: PathBuf,
    key_path: PathBuf,
    events: Option<Sender<ReceiverEvent>>,
    stop: Arc<AtomicBool>,
    trigger: Arc<AtomicBool>,
    approver: Approver,
) -> Result<()> {
    let emit = {
        let events = events.clone();
        move |e: ReceiverEvent| {
            if let Some(t) = &events {
                let _ = t.send(e);
            }
        }
    };
    let key = identity::load_or_create(&key_path).map_err(anyhow::Error::msg)?;
    let pub_der = identity::public_der(&key).map_err(anyhow::Error::msg)?;
    cfg.udid = identity::protocol_v2_identity(&pub_der);

    let listener = match TcpListener::bind((cfg.ip, cfg.tcp_port)) {
        Ok(l) => l,
        Err(_) => {
            let l = TcpListener::bind((cfg.ip, 0))?;
            cfg.tcp_port = l.local_addr()?.port();
            l
        }
    };
    listener.set_nonblocking(true)?;
    emit(ReceiverEvent::Started {
        ip: cfg.ip.to_string(),
        port: cfg.tcp_port,
    });

    // 广播线程
    {
        let adv_cfg = cfg.clone();
        let stop2 = stop.clone();
        let ev = events.clone();
        let trig = trigger.clone();
        std::thread::spawn(move || {
            let cb = Arc::new(move |d: Device| {
                if let Some(t) = &ev {
                    let _ = t.send(ReceiverEvent::Device(d));
                }
            });
            let _ = discovery::advertise_loop(&adv_cfg, stop2, Some(trig), Some(cb));
        });
    }

    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, addr)) => {
                let cfg2 = cfg.clone();
                let dest2 = dest.clone();
                let ev2 = events.clone();
                let key_path2 = key_path.clone();
                let stop2 = stop.clone();
                let approver2 = approver.clone();
                std::thread::spawn(move || {
                    let peer = addr.ip().to_string();
                    let conn = Conn::from_stream(stream);
                    if let Err(e) = handle_session(conn, peer.clone(), cfg2, dest2, ev2.clone(), &key_path2, stop2, approver2) {
                        if let Some(t) = &ev2 {
                            let _ = t.send(ReceiverEvent::Error(format!("{peer}: {e}")));
                        }
                    }
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(120));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn spawn_byte_thread(
    listener: TcpListener,
    peer_ip: String,
    session_key: [u8; 32],
    device_hash16: String,
    node_id: String,
    preview_ack: Arc<AtomicBool>,
    events: Option<Sender<ReceiverEvent>>,
    stop: Arc<AtomicBool>,
) {
    std::thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        let mut accepted = None;
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, addr)) => {
                    if addr.ip().to_string() != peer_ip {
                        continue;
                    }
                    accepted = Some(stream);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
        let Some(stream) = accepted else { return };
        let mut conn = Conn::from_stream(stream);
        let emit = |e: ReceiverEvent| {
            if let Some(t) = &events {
                let _ = t.send(e);
            }
        };
        let mut run = || -> Result<()> {
            let (bh, bpay) = conn.read_frame(Duration::from_secs(8))?;
            let plain = ishare::decode_bytes_payload(&session_key, &bpay)?;
            let val: serde_json::Value =
                serde_json::from_slice(plain.strip_suffix(&[0]).unwrap_or(&plain)).map_err(|_| anyhow!("byte 握手 JSON"))?;
            if bh.module != 6
                || !(bh.flags == 0x90 || bh.flags == 0x94)
                || val.get("CODE").and_then(|x| x.as_i64()) != Some(1)
                || val.get("BUS_NAME").and_then(|x| x.as_str()) != Some("IShareReceiverBytesSession")
            {
                bail!("不支持的 byte 通道请求");
            }
            let byte_key = parse_key32(&val)?;
            let resp = serde_json::json!({
                "CODE": 1, "API_VERSION": 2, "MTU_SIZE": 64 * 1024 * 1024u64,
                "DEVICE_ID": node_id, "PKG_NAME": "ohos.InterConnection.iShare",
                "TRANS_CAPABILITY": 0, "AUTH_STATE": "",
            });
            let mut rb = serde_json::to_vec(&resp).unwrap();
            rb.push(0);
            let frame = ishare::channel_frame(&session_key, (bh.magic, 6, bh.sequence, bh.flags | 1), &rb, 0)?;
            conn.write_all(&frame[24..])?;
            // 预览帧
            let hdr = conn.read_exact(16, Duration::from_secs(8))?;
            let magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
            let _seq = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
            let flags = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
            let size = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
            if magic != ishare::MAGIC || flags != 0 || !(28..=64 * 1024 * 1024).contains(&size) {
                bail!("byte 预览帧格式错误");
            }
            let payload = conn.read_exact(size, Duration::from_secs(8))?;
            let plain_b = ishare::decode_bytes_payload(&byte_key, &payload)?;
            let body = ishare::decrypt_control_frame(&ishare::frame(9, 0, 0, &plain_b), &session_key)?;
            let inner = ishare::unwrap_tlv(&body, 8)?;
            let fields = ishare::tlvs(&inner)?;
            let tags: Vec<usize> = fields.iter().map(|(t, _)| *t).collect();
            let ok_layout = tags == vec![11]
                || tags == vec![11, 12]
                || tags == vec![11, 13]
                || tags == vec![11, 12, 13];
            if !ok_layout {
                bail!("不支持的预览字段布局");
            }
            let name_len = fields.iter().find(|(t, _)| *t == 11).map(|(_, v)| v.len()).unwrap_or(0);
            if !(1..=64 * 1024 * 1024).contains(&name_len) {
                bail!("预览文件名长度异常");
            }
            for (t, v) in &fields {
                if (*t == 12 || *t == 13) && v.len() > 64 * 1024 * 1024 {
                    bail!("预览附加字段超限");
                }
            }
            // 回 previewOK
            let reply = ishare::encrypted_frame(&device_hash16, &session_key, &ishare::tlv(1, &ishare::tlv(8, b"previewOK")), 0)?;
            conn.write_all(&ishare::bytes_frame(&byte_key, &reply[24..], 0)?)?;
            preview_ack.store(true, Ordering::Relaxed);
            emit(ReceiverEvent::Status("已确认预览，等待文件数据…".into()));
            Ok(())
        };
        if let Err(e) = run() {
            emit(ReceiverEvent::Error(format!("byte 通道: {e}")));
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_file_thread(
    listener: TcpListener,
    peer_ip: String,
    file_key: [u8; 32],
    count: usize,
    total: u64,
    dest: PathBuf,
    preview_ack: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
    events: Option<Sender<ReceiverEvent>>,
    stop: Arc<AtomicBool>,
) {
    std::thread::spawn(move || {
        let emit = |e: ReceiverEvent| {
            if let Some(t) = &events {
                let _ = t.send(e);
            }
        };
        let _ = listener.set_nonblocking(true);
        let mut accepted = None;
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, addr)) => {
                    if addr.ip().to_string() != peer_ip {
                        continue;
                    }
                    accepted = Some(stream);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
        let Some(stream) = accepted else {
            done.store(true, Ordering::Relaxed);
            return;
        };
        let mut conn = Conn::from_stream(stream);
        // 暂存目录放在目标目录内（同一文件系统，rename 原子；Android 上无 /tmp）
        let staging = dest.join(format!(".hwshare-staging-{}", hex::encode(crypto::random_bytes(6))));
        let tx = events.clone();
        let mut last = std::time::Instant::now();
        let tx_files = events.clone();
        let tx_fp = events.clone();
        let mut last_fp = std::time::Instant::now();
        let res = batch::receive_batch(
            &mut conn,
            &file_key,
            count,
            total,
            &dest,
            &staging,
            preview_ack,
            |got, tot| {
                if let Some(t) = &tx {
                    if last.elapsed() > Duration::from_millis(150) || got >= tot {
                        let _ = t.send(ReceiverEvent::Progress { received: got, total: tot });
                        last = std::time::Instant::now();
                    }
                }
            },
            |files| {
                if let Some(t) = &tx_files {
                    let _ = t.send(ReceiverEvent::Files { files });
                }
            },
            |id, received, size| {
                if let Some(t) = &tx_fp {
                    if last_fp.elapsed() > Duration::from_millis(100) || received >= size {
                        let _ = t.send(ReceiverEvent::FileProgress { id, received, size });
                        last_fp = std::time::Instant::now();
                    }
                }
            },
        );
        let _ = fs::remove_dir_all(&staging);
        match res {
            Ok(files) => {
                for f in &files {
                    emit(ReceiverEvent::File(f.clone()));
                }
            }
            Err(e) => emit(ReceiverEvent::Error(format!("接收文件: {e}"))),
        }
        done.store(true, Ordering::Relaxed);
    });
}

#[allow(clippy::too_many_arguments)]
fn handle_session(
    mut conn: Conn,
    peer: String,
    cfg: Config,
    dest: PathBuf,
    events: Option<Sender<ReceiverEvent>>,
    key_path: &Path,
    stop: Arc<AtomicBool>,
    approver: Approver,
) -> Result<()> {
    let emit = |e: ReceiverEvent| {
        if let Some(t) = &events {
            let _ = t.send(e);
        }
    };
    let peer_ip = conn.peer_ip();
    let key = identity::load_or_create(key_path).map_err(anyhow::Error::msg)?;
    let pub_der = identity::public_der(&key).map_err(anyhow::Error::msg)?;
    let key_hash = identity::key_hash(&pub_der);
    let device_hash16 = hex::encode_upper(&key_hash[..8]);
    let my_identity = identity::protocol_v2_identity(&pub_der);
    let node_id = identity::meta_node_id(&pub_der);
    let local_ip = cfg.ip.to_string();

    // opening
    let (h, payload) = conn.read_frame(Duration::from_secs(10))?;
    if h.module != 8 {
        bail!("不是 iShare opening");
    }
    let body0 = payload.strip_suffix(&[0]).unwrap_or(&payload);
    let v: serde_json::Value = serde_json::from_slice(body0).map_err(|_| anyhow!("opening JSON"))?;
    if v.get("CODE").and_then(|x| x.as_i64()) != Some(4)
        || v.get("DST_BUS_NAME").and_then(|x| x.as_str()) != Some("IShareEcologyAuthSession")
    {
        bail!("不支持的 iShare 会话");
    }
    emit(ReceiverEvent::Status(format!("{peer} 发起连接，认证中…")));
    conn.write_all(&ishare::frame(8, 0, 1, &ishare::opening_ack_json(&my_identity)))?;

    // capabilities
    let (ch, cap_req) = conn.read_frame(Duration::from_secs(10))?;
    let (mode, cap_body) = ishare::unpack_envelope(&full_frame(&ch, &cap_req))?;
    if mode != 0 {
        bail!("capabilities 请求格式错误");
    }
    let _ = ishare::unwrap_tlv(&cap_body, 2)?;
    conn.write_all(&ishare::envelope_frame(&device_hash16, &ishare::tlv(3, &ishare::tlv(1, b"")), 0))?;

    // public key
    let (ph, pk_req) = conn.read_frame(Duration::from_secs(10))?;
    let (mode, pk_body) = ishare::unpack_envelope(&full_frame(&ph, &pk_req))?;
    if mode != 0 {
        bail!("公钥请求格式错误");
    }
    let peer_der = ishare::unwrap_tlv(&ishare::unwrap_tlv(&pk_body, 6)?, 1)?;
    let peer_pub = crypto::parse_public_der(&peer_der)?;
    conn.write_all(&ishare::envelope_frame(&device_hash16, &ishare::tlv(6, &ishare::tlv(2, &pub_der)), 0))?;

    // RSA challenge
    let (qh, chal) = conn.read_frame(Duration::from_secs(10))?;
    let (mode, ciphertext) = ishare::unpack_envelope(&full_frame(&qh, &chal))?;
    if mode != 3 {
        bail!("challenge 格式错误");
    }
    let plain = crypto::rsa_decrypt(&key, &ciphertext, false)?;
    let challenge48 = ishare::unwrap_tlv(&ishare::unwrap_tlv(&plain, 6)?, 3)?;
    if challenge48.len() != 48 {
        bail!("challenge 长度错误");
    }
    let nonce16_v = challenge48[..16].to_vec();
    let nonce16: [u8; 16] = nonce16_v.as_slice().try_into().unwrap();
    let aes_key: [u8; 32] = challenge48[16..48].try_into().unwrap();
    let session_key = crypto::random32();
    let encrypted = crypto::encrypt256_16(&aes_key, &nonce16, &session_key)?;
    let inner_plain = ishare::tlv(6, &ishare::tlv(4, &encrypted));
    let ct = crypto::rsa_encrypt(&peer_pub, &inner_plain, false)?;
    let metadata = ishare::tlv(1, &crypto::random_bytes(8));
    let mut env = Vec::new();
    env.extend_from_slice(device_hash16.as_bytes());
    env.extend_from_slice(&[0x81, 0xe5, 0x83]);
    env.extend_from_slice(&ishare::varint(metadata.len()));
    env.extend_from_slice(&metadata);
    env.extend_from_slice(&ishare::varint(ct.len()));
    env.extend_from_slice(&ct);
    conn.write_all(&ishare::frame(9, 0, 0, &env))?;

    // offer
    let (h, payload) = conn.read_frame(Duration::from_secs(20))?;
    let body = ishare::decrypt_control_frame(&full_frame(&h, &payload), &session_key)?;
    let fields_tlv = ishare::unwrap_tlv(&body, 7)?;
    let fields: HashMap<usize, Vec<u8>> = ishare::tlvs(&fields_tlv)?.into_iter().collect();
    let count: usize = String::from_utf8_lossy(fields.get(&3).ok_or_else(|| anyhow!("offer 缺少件数"))?)
        .parse()
        .map_err(|_| anyhow!("件数无效"))?;
    let total: u64 = String::from_utf8_lossy(fields.get(&4).ok_or_else(|| anyhow!("offer 缺少大小"))?)
        .parse()
        .map_err(|_| anyhow!("大小无效"))?;
    if count == 0 || count > batch::MAX_FILES || total > (1u64 << 40) {
        bail!("offer 超出限制");
    }
    emit(ReceiverEvent::Incoming {
        peer: peer.clone(),
        count,
        total,
    });
    if !approver(&peer, count, total) {
        let _ = conn.write_all(&ishare::encrypted_frame(
            &device_hash16,
            &session_key,
            &ishare::tlv(1, &ishare::tlv(1, b"user_reject")),
            0,
        )?);
        bail!("已拒绝接收");
    }
    conn.write_all(&ishare::encrypted_frame(
        &device_hash16,
        &session_key,
        &ishare::tlv(1, &ishare::tlv(1, b"user_confirm")),
        0,
    )?)?;

    let preview_ack = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let byte_port: Arc<Mutex<Option<u16>>> = Arc::new(Mutex::new(None));
    let file_port: Arc<Mutex<Option<u16>>> = Arc::new(Mutex::new(None));
    let mut meta_sent = false;
    let mut meta_due: Option<std::time::Instant> = None;

    loop {
        if done.load(Ordering::Relaxed) || stop.load(Ordering::Relaxed) {
            break;
        }
        if !meta_sent {
            if let Some(due) = meta_due {
                if std::time::Instant::now() >= due {
                    let meta = ishare::meta_info_json(&cfg.name, &node_id);
                    conn.write_all(&ishare::channel_frame(&session_key, (ishare::META_INFO, 5, 0, 0), &meta, 0)?)?;
                    meta_sent = true;
                    meta_due = None;
                    emit(ReceiverEvent::Status("已发送 MetaNode 信息".into()));
                }
            }
        }
        match conn.read_frame(Duration::from_millis(300)) {
            Ok((h, payload)) => {
                if h.magic != ishare::MAGIC {
                    bail!("帧格式错误");
                }
                if h.module == 9 {
                    let body = ishare::decrypt_control_frame(&full_frame(&h, &payload), &session_key)?;
                    let list = ishare::tlvs(&body)?;
                    for (tag, val) in &list {
                        match *tag {
                            4 => {
                                let f: HashMap<usize, Vec<u8>> = ishare::tlvs(val)?.into_iter().collect();
                                if let Some(ip) = f.get(&4) {
                                    if !ip.is_empty() && ip.as_slice() != peer_ip.as_bytes() {
                                        bail!("network request 来源不一致");
                                    }
                                }
                                let mut resp = Vec::new();
                                resp.extend_from_slice(&ishare::tlv(1, b""));
                                resp.extend_from_slice(&ishare::tlv(2, b""));
                                resp.extend_from_slice(&ishare::tlv(3, b"true"));
                                resp.extend_from_slice(&ishare::tlv(4, local_ip.as_bytes()));
                                let reply = ishare::tlv(5, &resp);
                                conn.write_all(&ishare::encrypted_frame(&device_hash16, &session_key, &reply, 0)?)?;
                            }
                            10 => {
                                let f: HashMap<usize, Vec<u8>> = ishare::tlvs(val)?.into_iter().collect();
                                if f.get(&1).map(|v| v.as_slice()) != Some(peer_ip.as_bytes()) {
                                    bail!("逻辑地址不一致");
                                }
                                let reply = ishare::logical_connection_tlv(&local_ip);
                                conn.write_all(&ishare::encrypted_frame(&device_hash16, &session_key, &reply, 0)?)?;
                                if !meta_sent && meta_due.is_none() {
                                    meta_due = Some(std::time::Instant::now() + Duration::from_millis(700));
                                }
                            }
                            1 => {
                                for (_, fv) in ishare::tlvs(val)? {
                                    if fv == b"senderCancel" || fv == b"user_reject" || fv == b"receiverCancel" {
                                        bail!("对方取消了传输");
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    continue;
                }
                if h.module != 21 {
                    continue;
                }
                let (inner, plain) = ishare::decode_channel_frame(&full_frame(&h, &payload), &session_key)?;
                if inner.magic == ishare::META_INFO {
                    if !ishare::validate_peer_meta(&plain) {
                        bail!("MetaNode 信息无效");
                    }
                    if !meta_sent {
                        let meta = ishare::meta_info_json(&cfg.name, &node_id);
                        conn.write_all(&ishare::channel_frame(&session_key, (ishare::META_INFO, 5, 0, 0), &meta, 0)?)?;
                        meta_sent = true;
                        meta_due = None;
                    }
                    conn.write_all(&ishare::channel_frame(
                        &session_key,
                        (ishare::META_ACK, 5, inner.sequence, 0),
                        ishare::META_ACK_TEXT,
                        0,
                    )?)?;
                    continue;
                }
                if inner.magic == ishare::META_ACK {
                    continue;
                }
                let value: serde_json::Value =
                    serde_json::from_slice(plain.strip_suffix(&[0]).unwrap_or(&plain)).map_err(|_| anyhow!("通道 JSON"))?;
                if inner.magic == 0xffff0004 && inner.module == 16 && inner.flags == 0 {
                    if value.get("CODE").and_then(|x| x.as_i64()) != Some(3)
                        || value.get("P2P_IP").and_then(|x| x.as_str()) != Some(peer_ip.as_str())
                    {
                        bail!("byte endpoint 请求格式错误");
                    }
                    let port = {
                        let mut guard = byte_port.lock().unwrap();
                        if guard.is_none() {
                            let l = TcpListener::bind((cfg.ip, 0))?;
                            let p = l.local_addr()?.port();
                            *guard = Some(p);
                            spawn_byte_thread(
                                l,
                                peer_ip.clone(),
                                session_key,
                                device_hash16.clone(),
                                node_id.clone(),
                                preview_ack.clone(),
                                events.clone(),
                                stop.clone(),
                            );
                        }
                        guard.unwrap()
                    };
                    let uid = value.get("UID").and_then(|x| x.as_i64());
                    let min_tp = value.get("MIN_TP").and_then(|x| x.as_bool());
                    let reply = ishare::verify_lan_json(&local_ip, port, uid, min_tp);
                    conn.write_all(&ishare::channel_frame(
                        &session_key,
                        (inner.magic, 16, inner.sequence, 1),
                        &reply,
                        0,
                    )?)?;
                    continue;
                }
                if inner.magic == 0xffff0004 && inner.module == 17 && inner.flags == 0 {
                    if value.get("CODE").and_then(|x| x.as_i64()) != Some(1538)
                        || value.get("MY_IP").and_then(|x| x.as_str()) != Some(peer_ip.as_str())
                        || value.get("BUS_NAME").and_then(|x| x.as_str()) != Some("IShareReceiverFileSession")
                        || value.get("BUSINESS_TYPE").and_then(|x| x.as_i64()) != Some(3)
                    {
                        bail!("file endpoint 请求格式错误");
                    }
                    let file_key = parse_key32(&value)?;
                    let port = {
                        let mut guard = file_port.lock().unwrap();
                        if guard.is_none() {
                            let l = TcpListener::bind((cfg.ip, 0))?;
                            let p = l.local_addr()?.port();
                            *guard = Some(p);
                            spawn_file_thread(
                                l,
                                peer_ip.clone(),
                                file_key,
                                count,
                                total,
                                dest.clone(),
                                preview_ack.clone(),
                                done.clone(),
                                events.clone(),
                                stop.clone(),
                            );
                        }
                        guard.unwrap()
                    };
                    let resp = serde_json::json!({
                        "MY_CHANNEL_ID": 1, "P2P_PORT": port, "MY_IP": local_ip, "CODE": 1538,
                        "STREAM_TYPE": 255, "PKG_NAME": "ohos.InterConnection.iShare",
                        "BUSINESS_TYPE": 3, "API_VERSION": 0, "TRANS_CAPABILITY": 0,
                        "UDP_CHANNEL_CAPABILITY": 0,
                    });
                    let mut rb = serde_json::to_vec(&resp).unwrap();
                    rb.push(0);
                    conn.write_all(&ishare::channel_frame(
                        &session_key,
                        (inner.magic, 17, inner.sequence, 1),
                        &rb,
                        0,
                    )?)?;
                    continue;
                }
                bail!("未知通道帧 type={:#x} module={}", inner.magic, inner.module);
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("deadline") {
                    if done.load(Ordering::Relaxed) {
                        break;
                    }
                    continue;
                }
                if done.load(Ordering::Relaxed) {
                    break;
                }
                // 发送端在 DONE 后立即断开时，文件线程可能还没置 done：稍等再判断
                if msg.contains("connection closed") || msg.contains("unexpected end") {
                    std::thread::sleep(Duration::from_millis(350));
                    if done.load(Ordering::Relaxed) {
                        break;
                    }
                }
                return Err(e);
            }
        }
    }
    emit(ReceiverEvent::Done { peer, count });
    Ok(())
}
