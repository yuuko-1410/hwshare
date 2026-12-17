//! DFile 帧层：Settings/Header/Data/DONE 的编解码 + AES-128-GCM 控制/数据加密
use crate::conn::Conn;
use crate::crypto;
use anyhow::{anyhow, bail, Result};
use std::time::Duration;

pub const MAX_FRAME: usize = 14720;
pub const CHUNK: usize = 1422;
pub const AAD: &[u8] = b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

pub fn dfile_packet(kind: u8, flags: u8, transaction: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&0u16.to_be_bytes()); // session = 0
    out.extend_from_slice(&transaction.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn parse_header(hdr: &[u8]) -> Result<(u8, u8, u16, u16, u16)> {
    if hdr.len() < 8 {
        bail!("short dfile header");
    }
    let kind = hdr[0];
    let flags = hdr[1];
    let session = u16::from_be_bytes([hdr[2], hdr[3]]);
    let trans = u16::from_be_bytes([hdr[4], hdr[5]]);
    let size = u16::from_be_bytes([hdr[6], hdr[7]]);
    if !(1..=14).contains(&kind) || size as usize > MAX_FRAME {
        bail!("invalid DFile framing");
    }
    Ok((kind, flags, session, trans, size))
}

pub fn read_frame(conn: &mut Conn, timeout: Duration) -> Result<((u8, u8, u16, u16), Vec<u8>)> {
    let h = conn.read_exact(8, timeout)?;
    let (kind, flags, session, trans, size) = parse_header(&h)?;
    let payload = conn.read_exact(size as usize, timeout)?;
    Ok(((kind, flags, session, trans), payload))
}

/// DFile Settings（type 8），payload 与 anDrop 完全一致
pub fn dfile_settings(encrypt_headers: bool) -> Vec<u8> {
    let mut payload = Vec::with_capacity(100);
    payload.extend_from_slice(&1472u16.to_be_bytes()); // mtu
    payload.extend_from_slice(&2u16.to_be_bytes()); // connection_type (WLAN)
    payload.extend_from_slice(&1u32.to_be_bytes()); // version
    payload.extend_from_slice(&0u32.to_be_bytes()); // abm_capability
    payload.extend_from_slice(&0u32.to_be_bytes()); // capability
    payload.extend_from_slice(&1472u32.to_be_bytes()); // data_frame_size
    payload.extend_from_slice(&(if encrypt_headers { 0x100u32 } else { 0 }).to_be_bytes()); // caps_check
    payload.extend_from_slice(&[0u8; 67]);
    payload.push(if encrypt_headers { 1 } else { 0 }); // offset 91: header_encryption
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(&1u32.to_be_bytes()); // offset 96: cipher_capability
    dfile_packet(8, 0, 0, &payload)
}

pub fn dfile_encrypt_control(key: &[u8; 32], packet: &[u8]) -> Result<Vec<u8>> {
    let (kind, flags, session, trans, size) = parse_header(packet)?;
    if size as usize != packet.len() - 8 {
        bail!("invalid DFile inner frame length");
    }
    let nonce_v = crypto::random_bytes(12);
    let nonce: [u8; 12] = nonce_v.as_slice().try_into().unwrap();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64;
    let mut plain = Vec::with_capacity(8 + packet.len());
    plain.extend_from_slice(&ts.to_be_bytes());
    plain.extend_from_slice(packet);
    let mut ct = crypto::encrypt128_12(key, &nonce, &plain, AAD)?;
    ct.extend_from_slice(&nonce_v); // ct||tag + nonce
    let mut out = Vec::with_capacity(8 + ct.len());
    out.extend_from_slice(&[kind, flags]);
    out.extend_from_slice(&session.to_be_bytes());
    out.extend_from_slice(&trans.to_be_bytes());
    out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn dfile_decrypt_control(
    key: &[u8; 32],
    header: (u8, u8, u16, u16),
    payload: &[u8],
) -> Result<Vec<u8>> {
    if payload.len() < 44 {
        bail!("truncated encrypted DFile control");
    }
    let split = payload.len() - 12;
    let nonce = &payload[split..];
    let ct = &payload[..split];
    let plain = crypto::decrypt128_12(key, nonce, ct, AAD)
        .map_err(|_| anyhow!("DFile control integrity verification failed"))?;
    if plain.len() < 16 {
        bail!("short DFile control plaintext");
    }
    let inner = parse_header(&plain[8..16])?;
    if (inner.0, inner.1, inner.2, inner.3) != header || inner.4 as usize != plain.len() - 16 {
        bail!("DFile authenticated header mismatch");
    }
    Ok(plain[16..].to_vec())
}

pub fn dfile_data_chunk(
    key: &[u8; 32],
    content: &[u8],
    sequence: u32,
    flags: u8,
    encrypt_headers: bool,
    file_id: u16,
) -> Result<Vec<u8>> {
    if content.is_empty() || content.len() > CHUNK || ![0u8, 1, 3].contains(&flags) {
        bail!("invalid DFile data chunk");
    }
    let nonce_v = crypto::random_bytes(12);
    let nonce: [u8; 12] = nonce_v.as_slice().try_into().unwrap();
    let mut plain = Vec::with_capacity(8 + content.len());
    if encrypt_headers {
        plain.extend_from_slice(&file_id.to_be_bytes());
        plain.extend_from_slice(&sequence.to_be_bytes());
        plain.extend_from_slice(&1u16.to_be_bytes());
    }
    plain.extend_from_slice(content);
    let ct = crypto::encrypt128_12(key, &nonce, &plain, AAD)?;
    let mut payload = Vec::with_capacity(6 + ct.len() + 12);
    payload.extend_from_slice(&file_id.to_be_bytes());
    payload.extend_from_slice(&sequence.to_be_bytes());
    payload.extend_from_slice(&ct);
    payload.extend_from_slice(&nonce_v);
    Ok(dfile_packet(4, flags, 1, &payload))
}

pub fn decrypt_data_chunk(
    key: &[u8; 32],
    header: (u8, u8, u16, u16),
    payload: &[u8],
    sequence: u32,
    file_id: u16,
) -> Result<Vec<u8>> {
    let (kind, flags, session, trans) = header;
    if kind != 4 || ![0u8, 1, 3].contains(&flags) || session != 0 || !(42..=MAX_FRAME).contains(&payload.len()) {
        bail!("unsupported DFile data framing");
    }
    if payload.len() < 18 {
        bail!("short DFile data");
    }
    let pid = u16::from_be_bytes([payload[0], payload[1]]);
    let pseq = u32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]);
    if pid != file_id || pseq != sequence {
        bail!("unexpected DFile sequence");
    }
    let split = payload.len() - 12;
    let nonce = &payload[split..];
    let ct = &payload[6..split];
    let plain = crypto::decrypt128_12(key, nonce, ct, AAD)
        .map_err(|_| anyhow!("DFile data integrity failed"))?;
    if plain.len() < 8 {
        bail!("short DFile data plain");
    }
    if plain[0..2] != file_id.to_be_bytes() || plain[2..6] != sequence.to_be_bytes() || plain[6..8] != trans.to_be_bytes() {
        bail!("DFile authenticated header differs");
    }
    Ok(plain[8..].to_vec())
}
