//! 文件批次：安全文件名、DFile header 帧、发送/接收状态机、落地保存
use crate::conn::Conn;
use crate::dfile;
use anyhow::{anyhow, bail, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::time::Duration;
use unicode_normalization::UnicodeNormalization;

pub const MAX_FILES: usize = 65535;
pub const CHUNK: usize = dfile::CHUNK;

#[derive(Clone, Debug, Serialize)]
pub struct ReceivedFile {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

pub fn safe_name(name: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(name).map_err(|_| anyhow!("invalid utf8 filename"))?;
    if name.is_empty()
        || name.len() > 255
        || text == "."
        || text == ".."
        || text.ends_with(' ')
        || text.ends_with('.')
        || text
            .chars()
            .any(|c| c == '/' || c == '\\' || c == ':' || c == '\0' || (c as u32) < 32)
    {
        bail!("invalid file name");
    }
    Ok(text.nfc().collect())
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub path: PathBuf,
    pub name: Vec<u8>,
    pub display: String,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct Batch {
    pub entries: Vec<Entry>,
    pub total: u64,
}

impl Batch {
    pub fn from_paths(paths: &[PathBuf]) -> Result<Batch> {
        if paths.is_empty() || paths.len() > MAX_FILES {
            bail!("invalid file count");
        }
        let mut entries = Vec::new();
        let mut names = HashSet::new();
        let mut total: u64 = 0;
        for p in paths {
            let md = fs::symlink_metadata(p)?;
            if !md.file_type().is_file() {
                bail!("仅支持普通文件: {}", p.display());
            }
            let fname = p.file_name().ok_or_else(|| anyhow!("bad file name"))?;
            let name = fname.to_string_lossy().into_owned().into_bytes();
            let display = safe_name(&name)?;
            let key = display.to_lowercase();
            if !names.insert(key) {
                bail!("存在重复/等价文件名: {display}");
            }
            total = total.checked_add(md.len()).ok_or_else(|| anyhow!("size overflow"))?;
            entries.push(Entry { path: p.clone(), name, display, size: md.len() });
        }
        Ok(Batch { entries, total })
    }

    pub fn names(&self) -> Vec<String> {
        self.entries.iter().map(|e| e.display.clone()).collect()
    }
}

pub fn header_frames(batch: &Batch) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    let count = batch.entries.len() as u16;
    let mut payload = count.to_be_bytes().to_vec();
    for (i, e) in batch.entries.iter().enumerate() {
        let mut unit = Vec::with_capacity(12 + e.name.len());
        unit.extend_from_slice(&((i + 1) as u16).to_be_bytes());
        unit.extend_from_slice(&e.size.to_be_bytes());
        unit.extend_from_slice(&(e.name.len() as u16).to_be_bytes());
        unit.extend_from_slice(&e.name);
        if payload.len() + unit.len() > 1400 {
            frames.push(dfile::dfile_packet(1, 0, 1, &payload));
            payload = count.to_be_bytes().to_vec();
        }
        payload.extend_from_slice(&unit);
    }
    frames.push(dfile::dfile_packet(1, 0, 1, &payload));
    frames
}

fn parse_id_list(payload: &[u8], count: usize) -> Result<Vec<u16>> {
    if payload.is_empty() || payload.len() % 2 != 0 {
        bail!("invalid file id list");
    }
    let mut ids = Vec::new();
    let mut seen = HashSet::new();
    for ch in payload.chunks_exact(2) {
        let id = u16::from_be_bytes([ch[0], ch[1]]);
        if id == 0 || id as usize > count || !seen.insert(id) {
            bail!("unknown or duplicate file id");
        }
        ids.push(id);
    }
    Ok(ids)
}

/// 发送文件批次（DFile 客户端）。`progress(bytes_queued)`
pub fn send_batch(
    conn: &mut Conn,
    key: &[u8; 32],
    batch: &Batch,
    mut progress: impl FnMut(u64),
) -> Result<()> {
    let count = batch.entries.len();
    // 读取线程：把对端发来的 DFile 帧送进 channel，避免大文件写阻塞
    let mut rconn = conn.try_clone()?;
    let (tx, rx) = channel::<Result<((u8, u8, u16, u16), Vec<u8>), String>>();
    std::thread::spawn(move || loop {
        match dfile::read_frame(&mut rconn, Duration::from_secs(120)) {
            Ok(f) => {
                if tx.send(Ok(f)).is_err() {
                    break;
                }
            }
            Err(e) => {
                let _ = tx.send(Err(e.to_string()));
                break;
            }
        }
    });

    // 发送所有 header 帧（加密控制帧）
    for pkt in header_frames(batch) {
        let enc = dfile::dfile_encrypt_control(key, &pkt)?;
        conn.write_all(&enc)?;
    }

    let mut sent: HashSet<u16> = HashSet::new();
    let mut done: HashSet<u16> = HashSet::new();
    let mut queued_bytes: u64 = 0;

    loop {
        let frame = match rx.recv_timeout(Duration::from_secs(120)) {
            Ok(Ok(f)) => f,
            Ok(Err(e)) => bail!("batch send read error: {e}"),
            Err(_) => bail!("batch send deadline"),
        };
        let ((kind, flags, session, trans), payload) = frame;
        if kind == 11 {
            continue;
        }
        if ![2u8, 3, 5, 6, 9].contains(&kind) || session != 0 || trans != 1 || flags != 0 {
            bail!("unexpected batch control frame kind={kind}");
        }
        let body = dfile::dfile_decrypt_control(key, (kind, flags, session, trans), &payload)?;
        match kind {
            9 => bail!("peer reset batch transfer"),
            5 => {}
            (2 | 3) => {
                for id in parse_id_list(&body, count)? {
                    if sent.contains(&id) {
                        continue;
                    }
                    let entry = &batch.entries[(id - 1) as usize];
                    let mut f = File::open(&entry.path)?;
                    let mut buf = vec![0u8; CHUNK];
                    let mut offset: u64 = 0;
                    let mut sequence: u32 = 0;
                    loop {
                        let n = f.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        let last = offset + n as u64 == entry.size;
                        let flag = if last {
                            3
                        } else if sequence == 0 {
                            0
                        } else {
                            1
                        };
                        let pkt = dfile::dfile_data_chunk(key, &buf[..n], sequence, flag, true, id)?;
                        conn.write_all(&pkt)?;
                        offset += n as u64;
                        queued_bytes += n as u64;
                        progress(queued_bytes);
                        sequence += 1;
                        if n == 0 {
                            break;
                        }
                    }
                    // 空文件：不需要 DATA 帧
                    if entry.size == 0 {
                        queued_bytes += 0;
                        progress(queued_bytes);
                    }
                    sent.insert(id);
                }
            }
            6 => {
                let ids = parse_id_list(&body, count)?;
                for id in ids {
                    if !sent.contains(&id) {
                        bail!("premature batch DONE");
                    }
                    done.insert(id);
                }
                if done.len() == count {
                    let ack = dfile::dfile_packet(7, 0, 1, b"");
                    conn.write_all(&dfile::dfile_encrypt_control(key, &ack)?)?;
                    conn.shutdown();
                    return Ok(());
                }
            }
            _ => {}
        }
    }
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

struct Meta {
    name: String,
    size: u64,
}

/// 接收文件批次（DFile 服务端）。处理 DFile Settings/Header/Data/DONE，保存到 dest。
pub fn receive_batch(
    conn: &mut Conn,
    key: &[u8; 32],
    expected_count: usize,
    expected_total: u64,
    dest: &Path,
    staging: &Path,
    preview_ack: Arc<AtomicBool>,
    mut progress: impl FnMut(u64, u64),
    mut files_meta: impl FnMut(Vec<(u16, String, u64)>),
    mut file_progress: impl FnMut(u16, u64, u64),
) -> Result<Vec<ReceivedFile>> {
    fs::create_dir_all(staging)?;
    let mut settings = false;
    let mut transaction: Option<u16> = None;
    let mut metadata: HashMap<u16, Meta> = HashMap::new();
    let mut contents: HashMap<u16, u64> = HashMap::new();
    let mut sequences: HashMap<u16, u32> = HashMap::new();
    let mut complete: HashSet<u16> = HashSet::new();
    let mut writers: HashMap<u16, File> = HashMap::new();
    let mut file_received = false;
    let mut published: Vec<ReceivedFile> = Vec::new();

    loop {
        let ((kind, flags, session, trans), payload) = dfile::read_frame(conn, Duration::from_secs(120))?;
        if kind == 8 && !settings {
            if payload.len() < 100
                || u16::from_be_bytes([payload[2], payload[3]]) != 2
                || u32::from_be_bytes([payload[20], payload[21], payload[22], payload[23]]) & 0x100 == 0
                || payload[91] != 1
                || u32::from_be_bytes([payload[96], payload[97], payload[98], payload[99]]) & 1 == 0
            {
                bail!("unsupported batch WLAN settings");
            }
            conn.write_all(&dfile::dfile_settings(true))?;
            settings = true;
        } else if kind == 11 {
            // 拥塞控制，忽略
        } else if settings && preview_ack.load(Ordering::Relaxed) && kind == 1 && !file_received {
            if session != 0 || flags != 0 || (transaction.is_some() && transaction != Some(trans)) {
                bail!("batch header transaction mismatch");
            }
            transaction = Some(trans);
            let body = dfile::dfile_decrypt_control(key, (kind, flags, session, trans), &payload)?;
            if body.len() < 14 || u16::from_be_bytes([body[0], body[1]]) as usize != expected_count {
                bail!("batch count mismatch");
            }
            let mut offset = 2;
            let mut part_ids = Vec::new();
            while offset < body.len() {
                if body.len() - offset < 12 {
                    bail!("truncated batch metadata");
                }
                let file_id = u16::from_be_bytes([body[offset], body[offset + 1]]);
                let size = u64::from_be_bytes(body[offset + 2..offset + 10].try_into().unwrap());
                let name_len = u16::from_be_bytes([body[offset + 10], body[offset + 11]]) as usize;
                offset += 12;
                if offset + name_len > body.len() {
                    bail!("truncated batch filename");
                }
                let name_raw = &body[offset..offset + name_len];
                offset += name_len;
                let name = safe_name(name_raw)?;
                if file_id == 0 || file_id as usize > expected_count {
                    bail!("batch file ID mismatch");
                }
                if let Some(old) = metadata.get(&file_id) {
                    if old.name != name || old.size != size {
                        bail!("batch file ID changed");
                    }
                } else {
                    if metadata.values().any(|m| m.name.to_lowercase() == name.to_lowercase()) {
                        bail!("duplicate batch basename");
                    }
                    metadata.insert(file_id, Meta { name, size });
                }
                if !contents.contains_key(&file_id) {
                    let p = staging.join(file_id.to_string());
                    let _ = OpenOptions::new().write(true).create_new(true).open(&p)?;
                    contents.insert(file_id, 0);
                }
                sequences.entry(file_id).or_insert(0);
                if size == 0 {
                    complete.insert(file_id);
                }
                part_ids.push(file_id);
            }
            let total: u64 = metadata.values().map(|m| m.size).sum();
            if total > expected_total || (metadata.len() == expected_count && total != expected_total) {
                bail!("batch metadata total differs from accepted offer");
            }
            let mut ids_payload = Vec::new();
            for id in &part_ids {
                ids_payload.extend_from_slice(&id.to_be_bytes());
            }
            let pkt = dfile::dfile_packet(2, 0, trans, &ids_payload);
            conn.write_all(&dfile::dfile_encrypt_control(key, &pkt)?)?;
            let mut metas: Vec<(u16, String, u64)> =
                metadata.iter().map(|(id, m)| (*id, m.name.clone(), m.size)).collect();
            metas.sort_by_key(|(id, _, _)| *id);
            files_meta(metas);
        } else if settings && kind == 4 && transaction == Some(trans) && !file_received {
            if payload.len() < 6 {
                bail!("short batch DATA");
            }
            let file_id = u16::from_be_bytes([payload[0], payload[1]]);
            let meta = metadata.get(&file_id).ok_or_else(|| anyhow!("unexpected batch DATA file ID"))?.clone();
            if complete.contains(&file_id) {
                bail!("unexpected batch DATA file ID");
            }
            let seq = *sequences.get(&file_id).unwrap_or(&0);
            let got = *contents.get(&file_id).unwrap_or(&0);
            let chunk = dfile::decrypt_data_chunk(key, (kind, flags, session, trans), &payload, seq, file_id)?;
            if chunk.is_empty() || got + chunk.len() as u64 > meta.size {
                bail!("batch DATA size exceeded");
            }
            let end = got + chunk.len() as u64 == meta.size;
            let expect_flag = if end { 3 } else if seq == 0 { 0 } else { 1 };
            if flags != expect_flag {
                bail!("batch DATA flag mismatch");
            }
            {
                let f = writers.entry(file_id).or_insert_with(|| {
                    OpenOptions::new()
                        .append(true)
                        .open(staging.join(file_id.to_string()))
                        .expect("staging file")
                });
                f.write_all(&chunk)?;
            }
            *contents.get_mut(&file_id).unwrap() += chunk.len() as u64;
            *sequences.get_mut(&file_id).unwrap() += 1;
            if end {
                complete.insert(file_id);
                if let Some(mut f) = writers.remove(&file_id) {
                    let _ = f.flush();
                }
            }
            let now_got = *contents.get(&file_id).unwrap();
            file_progress(file_id, now_got, meta.size);
            let sum: u64 = contents.values().sum();
            progress(sum, expected_total);
        } else if file_received && kind == 7 && transaction == Some(trans) && session == 0 && flags == 0 {
            let body = dfile::dfile_decrypt_control(key, (kind, flags, session, trans), &payload)?;
            if !body.is_empty() {
                bail!("invalid batch DONE ACK");
            }
            return Ok(published);
        } else {
            bail!("unsupported batch receive stage kind={kind} flags={flags} session={session} settings={settings} preview={}",
                preview_ack.load(Ordering::Relaxed));
        }

        // 完成后：落地 + 发送 DONE
        if !file_received && metadata.len() == expected_count && complete.len() == expected_count {
            fs::create_dir_all(dest)?;
            let trans_id = transaction.unwrap_or(1);
            let mut ids: Vec<u16> = complete.iter().copied().collect();
            ids.sort();
            for id in &ids {
                let meta = &metadata[id];
                // 关闭可能还开着的写句柄
                if let Some(mut f) = writers.remove(id) {
                    let _ = f.flush();
                }
                let src = staging.join(id.to_string());
                let mut target = dest.join(&meta.name);
                let mut attempt = 0;
                while target.exists() && attempt < 10000 {
                    attempt += 1;
                    let stem = Path::new(&meta.name).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| meta.name.clone());
                    let ext = Path::new(&meta.name).extension().map(|s| format!(".{}", s.to_string_lossy())).unwrap_or_default();
                    target = dest.join(format!("{stem} ({attempt}){ext}"));
                }
                fs::rename(&src, &target)?;
                let sha = sha256_file(&target).unwrap_or_default();
                published.push(ReceivedFile {
                    name: target.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
                    path: target.display().to_string(),
                    size: meta.size,
                    sha256: sha,
                });
            }
            file_received = true;
            // 发送 DONE（type 6）
            let mut ids_payload = Vec::new();
            for id in &ids {
                ids_payload.extend_from_slice(&id.to_be_bytes());
            }
            let pkt = dfile::dfile_packet(6, 0, trans_id, &ids_payload);
            conn.write_all(&dfile::dfile_encrypt_control(key, &pkt)?)?;
        }
    }
}
