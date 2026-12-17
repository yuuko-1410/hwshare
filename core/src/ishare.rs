//! iShare (HarmonyOS 华为分享) 帧/编码基础：24B SoftBus 头、varint、TLV

pub const MAGIC: u32 = 0xBABEFACE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub magic: u32,
    pub module: u32,
    pub sequence: u64,
    pub flags: u32,
    pub length: u32,
}

pub fn pack_header(h: &Header) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[0..4].copy_from_slice(&h.magic.to_le_bytes());
    out[4..8].copy_from_slice(&h.module.to_le_bytes());
    out[8..16].copy_from_slice(&h.sequence.to_le_bytes());
    out[16..20].copy_from_slice(&h.flags.to_le_bytes());
    out[20..24].copy_from_slice(&h.length.to_le_bytes());
    out
}

pub fn unpack_header(buf: &[u8]) -> Option<Header> {
    if buf.len() < 24 { return None; }
    Some(Header {
        magic: u32::from_le_bytes(buf[0..4].try_into().ok()?),
        module: u32::from_le_bytes(buf[4..8].try_into().ok()?),
        sequence: u64::from_le_bytes(buf[8..16].try_into().ok()?),
        flags: u32::from_le_bytes(buf[16..20].try_into().ok()?),
        length: u32::from_le_bytes(buf[20..24].try_into().ok()?),
    })
}

pub fn frame(module: u32, sequence: u64, flags: u32, payload: &[u8]) -> Vec<u8> {
    let h = Header { magic: MAGIC, module, sequence, flags, length: payload.len() as u32 };
    let mut out = pack_header(&h).to_vec();
    out.extend_from_slice(payload);
    out
}

/// anDrop 的 varint：7-bit 组，最高位标记最后一字节（不是 protobuf）
pub fn varint(value: usize) -> Vec<u8> {
    let mut v = value;
    let mut out = Vec::new();
    while v >= 128 { out.push((v & 127) as u8); v >>= 7; }
    out.push(v as u8 | 128);
    out
}

pub fn read_varint(data: &[u8], mut offset: usize) -> Result<(usize, usize), &'static str> {
    let mut value = 0usize;
    for shift in (0..28).step_by(7) {
        if offset >= data.len() { return Err("truncated varint"); }
        let b = data[offset];
        offset += 1;
        value |= ((b & 127) as usize) << shift;
        if b & 128 != 0 { return Ok((value, offset)); }
    }
    Err("oversized varint")
}

pub fn tlv(tag: usize, value: &[u8]) -> Vec<u8> {
    let mut out = varint(tag);
    out.extend_from_slice(&varint(value.len()));
    out.extend_from_slice(value);
    out
}

/// iShare opening 请求 JSON（module 8 / CODE 4）
pub fn opening_payload(identity: &str) -> Vec<u8> {
    let v = serde_json::json!({
        "CODE": 4,
        "DEVICE_ID": identity,
        "PEER_NETWORK_ID": identity,
        "PKG_NAME": "ohos.InterConnection.iShare",
        "SRC_BUS_NAME": "IShareEcologyAuthSession",
        "DST_BUS_NAME": "IShareEcologyAuthSession",
        "REQ_ID": "0",
        "API_VERSION": 2,
        "MTU_SIZE": 39968,
        "ROUTE_TYPE": 2,
    });
    let mut b = serde_json::to_vec(&v).unwrap();
    b.push(0);
    b
}

pub fn opening_frame(identity: &str) -> Vec<u8> {
    frame(8, 1, 0, &opening_payload(identity))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn varint_roundtrip() {
        for n in [0usize, 1, 127, 128, 300, 99999] {
            let e = varint(n);
            let (v, off) = read_varint(&e, 0).unwrap();
            assert_eq!(v, n);
            assert_eq!(off, e.len());
        }
        assert_eq!(varint(0), vec![0x80]);
    }
    #[test]
    fn header_roundtrip() {
        let f = opening_frame("D9150B9C5F80");
        let h = unpack_header(&f).unwrap();
        assert_eq!(h.magic, MAGIC);
        assert_eq!(h.module, 8);
        assert_eq!(h.sequence, 1);
        assert_eq!(h.flags, 0);
        assert_eq!(h.length as usize, f.len() - 24);
    }
}

// ======================= iShare 扩展：TLV / envelope / 控制 & 通道帧 =======================
use crate::crypto;
use anyhow::{anyhow, bail, Result};

pub const META_INFO: u32 = 0xffff0002;
pub const META_ACK: u32 = 0xffff0008;
pub const META_ACK_TEXT: &[u8] = b"META_DEVICE_INFO_ACK\0";
pub const CHANNEL_BYTES_MODULE: u32 = 16;
pub const CHANNEL_FILE_MODULE: u32 = 17;

pub fn tlvs(data: &[u8]) -> Result<Vec<(usize, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < data.len() {
        if out.len() >= 64 {
            bail!("too many tlvs");
        }
        let (tag, o) = read_varint(data, offset).map_err(|e| anyhow!(e))?;
        let (size, o2) = read_varint(data, o).map_err(|e| anyhow!(e))?;
        if size > data.len().saturating_sub(o2) {
            bail!("truncated tlv");
        }
        out.push((tag, data[o2..o2 + size].to_vec()));
        offset = o2 + size;
    }
    Ok(out)
}

pub fn unwrap_tlv(data: &[u8], expected: usize) -> Result<Vec<u8>> {
    let (tag, o) = read_varint(data, 0).map_err(|e| anyhow!(e))?;
    let (size, o2) = read_varint(data, o).map_err(|e| anyhow!(e))?;
    if tag != expected || o2 + size != data.len() {
        bail!("unexpected tlv (want {expected}, got {tag})");
    }
    Ok(data[o2..o2 + size].to_vec())
}

pub fn device_hash16(public_der: &[u8]) -> String {
    hex::encode_upper(&crate::identity::key_hash(public_der)[..8])
}

/// envelope: 16B device_hash + varint(1) + varint(101) + varint(mode) + varint(meta_len)
///           + metadata + varint(body_len) + body
pub fn envelope_frame(device_hash: &str, payload: &[u8], seq: u64) -> Vec<u8> {
    let mut env = Vec::new();
    env.extend_from_slice(device_hash.as_bytes());
    env.extend_from_slice(&[0x81, 0xe5, 0x80, 0x80]); // 1, 101, 0, 0 (plaintext mode)
    env.extend_from_slice(&varint(payload.len()));
    env.extend_from_slice(payload);
    frame(9, seq, 0, &env)
}

/// 解析 module 9 的 envelope，返回 (security_mode, body)
pub fn unpack_envelope(data: &[u8]) -> Result<(u32, Vec<u8>)> {
    let h = unpack_header(data).ok_or_else(|| anyhow!("short envelope frame"))?;
    if h.magic != MAGIC || h.module != 9 {
        bail!("not an envelope frame");
    }
    let payload = &data[24..];
    if payload.len() < 16 {
        bail!("short envelope");
    }
    let mut vals = Vec::new();
    let mut off = 16;
    for _ in 0..4 {
        let (v, o) = read_varint(payload, off).map_err(|e| anyhow!(e))?;
        vals.push(v);
        off = o;
    }
    if vals[0] != 1 || vals[1] != 101 {
        bail!("unsupported envelope version");
    }
    let meta_len = vals[3];
    if off + meta_len > payload.len() {
        bail!("envelope metadata overflow");
    }
    let meta_start = off;
    off += meta_len;
    let (size, end) = read_varint(payload, off).map_err(|e| anyhow!(e))?;
    if end + size != payload.len() {
        bail!("invalid envelope length");
    }
    let _ = meta_start;
    Ok((vals[2] as u32, payload[end..end + size].to_vec()))
}

/// 解析 envelope 的同时取出 metadata 字节
fn unpack_envelope_meta(data: &[u8]) -> Result<(u32, Vec<u8>, Vec<u8>)> {
    let h = unpack_header(data).ok_or_else(|| anyhow!("short envelope frame"))?;
    if h.magic != MAGIC || h.module != 9 {
        bail!("not an envelope frame");
    }
    let payload = &data[24..];
    if payload.len() < 16 {
        bail!("short envelope");
    }
    let mut vals = Vec::new();
    let mut off = 16;
    for _ in 0..4 {
        let (v, o) = read_varint(payload, off).map_err(|e| anyhow!(e))?;
        vals.push(v);
        off = o;
    }
    if vals[0] != 1 || vals[1] != 101 {
        bail!("unsupported envelope version");
    }
    let meta_len = vals[3];
    if off + meta_len > payload.len() {
        bail!("envelope metadata overflow");
    }
    let meta = payload[off..off + meta_len].to_vec();
    off += meta_len;
    let (size, end) = read_varint(payload, off).map_err(|e| anyhow!(e))?;
    if end + size != payload.len() {
        bail!("invalid envelope length");
    }
    Ok((vals[2] as u32, meta, payload[end..end + size].to_vec()))
}

/// needs 4 varints helper for callers that know the version bits
pub fn capabilities_frame(device_hash: &str, seq: u64) -> Vec<u8> {
    let fields = [
        tlv(1, b"1"),
        tlv(2, b"1.0.0"),
        tlv(3, b"Rust"),
        tlv(4, std::env::consts::ARCH.as_bytes()),
    ]
    .concat();
    let payload = tlv(2, &fields);
    envelope_frame(device_hash, &payload, seq)
}

/// AES-256-GCM 加密控制帧（mode 2）：nonce 16B，metadata = TLV(1, nonce)
pub fn encrypted_frame(device_hash: &str, key: &[u8; 32], body: &[u8], seq: u64) -> Result<Vec<u8>> {
    let nonce = crypto::random_bytes(16);
    let nonce16: [u8; 16] = nonce.as_slice().try_into().unwrap();
    let meta = tlv(1, &nonce);
    let ct = crypto::encrypt256_16(key, &nonce16, body)?;
    let mut env = Vec::new();
    env.extend_from_slice(device_hash.as_bytes());
    env.extend_from_slice(&[0x81, 0xe5, 0x82]); // 1, 101, 2
    env.extend_from_slice(&varint(meta.len()));
    env.extend_from_slice(&meta);
    env.extend_from_slice(&varint(ct.len()));
    env.extend_from_slice(&ct);
    Ok(frame(9, seq, 0, &env))
}

pub fn decrypt_control_frame(data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
    let (mode, meta, ct) = unpack_envelope_meta(data)?;
    if mode != 2 {
        bail!("expected AES control frame, mode={mode}");
    }
    let nonce = unwrap_tlv(&meta, 1)?;
    match nonce.len() {
        12 => {
            let n: [u8; 12] = nonce.as_slice().try_into().unwrap();
            crypto::decrypt256_12(key, &n, &ct, &[])
        }
        16 => {
            let n: [u8; 16] = nonce.as_slice().try_into().unwrap();
            crypto::decrypt256_16(key, &n, &ct)
        }
        _ => bail!("unexpected control nonce size"),
    }
}

/// 通道帧（module 21）：inner 24B header + nonce12 + AES-256-GCM(plain)
pub fn channel_frame(key: &[u8; 32], header: (u32, u32, u64, u32), plain: &[u8], seq: u64) -> Result<Vec<u8>> {
    let nonce = crypto::random_bytes(12);
    let nonce12: [u8; 12] = nonce.as_slice().try_into().unwrap();
    let ct = crypto::encrypt256_12(key, &nonce12, plain, &[])?;
    let mut payload = Vec::with_capacity(12 + ct.len());
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&ct);
    let inner = pack_header(&Header {
        magic: header.0,
        module: header.1,
        sequence: header.2,
        flags: header.3,
        length: payload.len() as u32,
    });
    let mut body = inner.to_vec();
    body.extend_from_slice(&payload);
    Ok(frame(21, seq, 0, &body))
}

pub fn decode_channel_frame(data: &[u8], key: &[u8; 32]) -> Result<(Header, Vec<u8>)> {
    if data.len() < 48 + 12 + 16 {
        bail!("truncated channel frame");
    }
    let outer = unpack_header(data).ok_or_else(|| anyhow!("short channel outer header"))?;
    if outer.magic != MAGIC || outer.module != 21 || outer.length as usize != data.len() - 24 {
        bail!("invalid channel framing");
    }
    let inner = unpack_header(&data[24..]).ok_or_else(|| anyhow!("short channel inner header"))?;
    if inner.length as usize != data.len() - 48 {
        bail!("invalid inner channel length");
    }
    let nonce = &data[48..60];
    let ct = &data[60..];
    let n12: [u8; 12] = nonce.try_into().map_err(|_| anyhow!("nonce"))?;
    let plain = crypto::decrypt256_12(key, &n12, ct, &[])?;
    Ok((inner, plain))
}

/// 字节通道的帧（<IIII 头 + nonce(seq_le32+8B) + AES-256-GCM）
pub fn bytes_frame(key: &[u8; 32], plain: &[u8], seq: u32) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&seq.to_le_bytes());
    let rnd = crypto::random_bytes(8);
    nonce[4..].copy_from_slice(&rnd);
    let ct = crypto::encrypt256_12(key, &nonce, plain, &[])?;
    let mut payload = Vec::with_capacity(12 + ct.len());
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&ct);
    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

pub fn decode_bytes_payload(key: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() < 12 + 16 {
        bail!("short byte payload");
    }
    let n12: [u8; 12] = payload[..12].try_into().map_err(|_| anyhow!("nonce"))?;
    crypto::decrypt256_12(key, &n12, &payload[12..], &[])
}

/// opening JSON（发送端用）
pub fn opening_json(identity: &str) -> Vec<u8> {
    let v = serde_json::json!({
        "CODE": 4,
        "DEVICE_ID": identity,
        "PEER_NETWORK_ID": identity,
        "PKG_NAME": "ohos.InterConnection.iShare",
        "SRC_BUS_NAME": "IShareEcologyAuthSession",
        "DST_BUS_NAME": "IShareEcologyAuthSession",
        "REQ_ID": "0",
        "API_VERSION": 2,
        "MTU_SIZE": 39968,
        "ROUTE_TYPE": 2,
    });
    let mut b = serde_json::to_vec(&v).unwrap();
    b.push(0);
    b
}

/// opening ACK JSON（接收端用，DEVICE_ID 用 12 位身份小写）
pub fn opening_ack_json(identity: &str) -> Vec<u8> {
    let id = identity.to_lowercase();
    let v = serde_json::json!({
        "CODE": 4,
        "DEVICE_ID": id,
        "PEER_NETWORK_ID": id,
        "API_VERSION": 2,
        "PKG_NAME": "ohos.InterConnection.iShare",
        "SRC_BUS_NAME": "IShareEcologyAuthSession",
        "DST_BUS_NAME": "IShareEcologyAuthSession",
        "REQ_ID": "0",
        "MTU_SIZE": 39968,
        "ROUTE_TYPE": 2,
    });
    let mut b = serde_json::to_vec(&v).unwrap();
    b.push(0);
    b
}

fn extension_summary(names: &[String]) -> String {
    use std::collections::BTreeMap;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for name in names {
        let suffix = match name.rfind('.') {
            Some(i) if i > 0 && !name[i + 1..].contains('/') => name[i..].to_lowercase(),
            _ => String::new(),
        };
        *counts.entry(suffix).or_insert(0) += 1;
    }
    serde_json::to_string(&counts).unwrap_or_else(|_| "{}".into())
}

fn is_photo(name: &str) -> bool {
    const EXT: &[&str] = &[
        ".jpg", ".jpeg", ".jpe", ".png", ".heic", ".heif", ".avif", ".webp", ".gif", ".bmp",
        ".tif", ".tiff",
    ];
    EXT.iter().any(|e| name.to_lowercase().ends_with(e))
}

/// offer：外层 command 7；fields 1/2/3/4/5/6/7/16
pub fn offer_tlv(names: &[String], total: u64, display_name: &str) -> Vec<u8> {
    let count = names.len();
    let send_type = if !names.is_empty() && names.iter().all(|n| is_photo(n)) { "1" } else { "3" };
    let fields: Vec<(usize, Vec<u8>)> = vec![
        (1, send_type.as_bytes().to_vec()),
        (2, display_name.as_bytes().to_vec()),
        (3, count.to_string().into_bytes()),
        (4, total.to_string().into_bytes()),
        (5, b"0".to_vec()),
        (6, count.to_string().into_bytes()),
        (7, extension_summary(names).into_bytes()),
        (16, b"0".to_vec()),
    ];
    let mut inner = Vec::new();
    for (k, v) in fields {
        inner.extend_from_slice(&tlv(k, &v));
    }
    tlv(7, &inner)
}

/// 文件预览：外层 command 8，tag 11 文件名(|), tag 13 日期缺省 JSON
pub fn file_preview_tlv(names: &[String]) -> Vec<u8> {
    let joined = names.join("|");
    let meta = serde_json::json!({
        "date_added": vec![-1; names.len()],
        "date_taken": vec![-1; names.len()],
        "detail_time": vec![""; names.len()],
    });
    let meta = serde_json::to_string(&meta).unwrap();
    let mut inner = Vec::new();
    inner.extend_from_slice(&tlv(11, joined.as_bytes()));
    inner.extend_from_slice(&tlv(13, meta.as_bytes()));
    tlv(8, &inner)
}

pub fn network_request_tlv(ip: &str) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&tlv(1, b""));
    v.extend_from_slice(&tlv(2, b""));
    v.extend_from_slice(&tlv(3, b""));
    v.extend_from_slice(&tlv(4, ip.as_bytes()));
    tlv(4, &v)
}

pub fn logical_connection_tlv(ip: &str) -> Vec<u8> {
    tlv(10, &tlv(1, ip.as_bytes()))
}

pub fn verify_lan_json(ip: &str, port: u16, uid: Option<i64>, min_tp: Option<bool>) -> Vec<u8> {
    let mut v = serde_json::json!({
        "CODE": 3,
        "P2P_IP": ip,
        "P2P_PORT": port,
        "PROTOCOL_TYPE": 4,
    });
    if let Some(uid) = uid {
        v["UID"] = serde_json::json!(uid);
    }
    if let Some(m) = min_tp {
        v["MIN_TP"] = serde_json::json!(m);
    }
    let mut b = serde_json::to_vec(&v).unwrap();
    b.push(0);
    b
}

pub fn meta_info_json(display_name: &str, node_id: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "DEVICE_NAME": display_name,
        "DEVICE_TYPE_ID": 12,
        "META_NODE_ID": node_id,
        "FLAG": 100,
    }))
    .unwrap()
}

/// 接收端对 META_INFO 的校验
pub fn validate_peer_meta(plain: &[u8]) -> bool {
    let trimmed = plain.strip_suffix(&[0]).unwrap_or(plain);
    let v: serde_json::Value = match serde_json::from_slice(trimmed) {
        Ok(v) => v,
        Err(_) => return false,
    };
    v.get("DEVICE_NAME").map(|x| x.is_string()).unwrap_or(false)
        && v.get("DEVICE_TYPE_ID").map(|x| x.is_i64() || x.is_u64()).unwrap_or(false)
        && v.get("META_NODE_ID").map(|x| x.is_string()).unwrap_or(false)
        && v.get("FLAG").map(|x| x.is_i64() || x.is_u64()).unwrap_or(false)
}

pub fn bytes_handshake_payload(session_key: &[u8; 32], identity: &str, byte_key: &[u8; 32]) -> Result<Vec<u8>> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(byte_key);
    let v = serde_json::json!({
        "CODE": 1, "API_VERSION": 2, "BUS_NAME": "IShareReceiverBytesSession",
        "CLIENT_BUS_NAME": "IShareSenderBytesSession", "PKG_NAME": "ohos.InterConnection.iShare",
        "MTU_SIZE": 4194304u64, "TRANS_CAPABILITY": 0, "ROUTE_TYPE": 2,
        "DEVICE_ID": identity, "BUSINESS_TYPE": 1, "TRANS_FLAGS": 2, "SESSION_KEY": b64,
    });
    let mut plain = serde_json::to_vec(&v).unwrap();
    plain.push(0);
    let f = channel_frame(session_key, (MAGIC, 6, rand_u64(), 0x94), &plain, 0)?;
    Ok(f[24..].to_vec())
}

pub fn file_handshake_json(ip: &str, identity: &str, file_key: &[u8; 32]) -> Vec<u8> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(file_key);
    let v = serde_json::json!({
        "MY_CHANNEL_ID": 1, "MY_IP": ip, "DEVICE_ID": identity,
        "CODE": 1538, "API_VERSION": 2, "BUSINESS_TYPE": 3, "STREAM_TYPE": 255,
        "CHANNEL_TYPE": 1, "UDP_CONN_TYPE": 1, "BUS_NAME": "IShareReceiverFileSession",
        "CLIENT_BUS_NAME": "IShareSenderFileSession", "PKG_NAME": "ohos.InterConnection.iShare",
        "TRANS_CAPABILITY": 0, "SESSION_KEY": b64,
    });
    let mut b = serde_json::to_vec(&v).unwrap();
    b.push(0);
    b
}

pub fn rand_u64() -> u64 {
    use rand::RngCore;
    rand::thread_rng().next_u64()
}
