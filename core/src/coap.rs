//! 极简 CoAP 编解码（只覆盖华为 NStackX 发现用的 NON/CON POST /device_discover）

pub const URI_PATH: &[u8] = b"device_discover";

#[derive(Debug, Clone)]
pub struct CoapMsg {
    pub msg_type: u8, // 0=CON 1=NON 2=ACK 3=RST
    pub code: u8,     // 0x02=POST, 0x41=2.01 Created, ...
    pub mid: u16,
    pub token: Vec<u8>,
    pub options: Vec<(u16, Vec<u8>)>,
    pub payload: Vec<u8>,
}

impl CoapMsg {
    pub fn uri_path(&self) -> String {
        let parts: Vec<String> = self
            .options
            .iter()
            .filter(|(n, _)| *n == 11)
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
            .collect();
        if parts.is_empty() { String::new() } else { format!("/{}", parts.join("/")) }
    }
    pub fn payload_json(&self) -> Option<serde_json::Value> {
        let p = &self.payload;
        // 去掉尾部 NUL / 空白
        let end = p.iter().rposition(|b| !matches!(b, 0 | b'\n' | b'\r' | b' ' | b'\t')).map(|i| i + 1).unwrap_or(0);
        if end == 0 { return None; }
        serde_json::from_slice(&p[..end]).ok()
    }
}

fn ext_len(n: usize) -> (u8, Vec<u8>) {
    if n < 13 { (n as u8, Vec::new()) }
    else if n < 269 { (13, vec![(n - 13) as u8]) }
    else { (14, ((n - 269) as u16).to_be_bytes().to_vec()) }
}

/// 构建反向广告报文：与 anDrop advertisement(discovering=False) 字节级同构
pub fn build_advertisement(ip: &str, tcp_port: u16, udid: &str, name: &str, seq: u16, dev_type: u8) -> Vec<u8> {
    let device_id = serde_json::json!({ "UDID": udid }).to_string();
    let value = serde_json::json!({
        "deviceId": device_id,
        "devicename": &name[..name.len().min(60)],
        "type": dev_type,
        "hicomversion": "",
        "mode": 10,
        "deviceHash": "",
        "serviceData": format!("port:{},", tcp_port),
        "extendServiceData": "osType:2,nbVer:9,rssi:-58,abl:8",
        "wlanIp": ip,
        "capabilityBitmap": [256],
        "bType": 5,
        "seqNo": seq,
    });
    let payload = serde_json::to_vec(&value).unwrap();
    // 0x42 = ver1/NON/tkl2; code POST; 2B token + 2B mid (4 random bytes)
    let mut out = vec![0x42, 0x02];
    let mut rnd = [0u8; 4];
    getrandom(&mut rnd);
    out.extend_from_slice(&rnd);
    // Uri-Path(11) "device_discover" (15 bytes): delta 11, len 13+2
    out.extend_from_slice(&[0xbd, 0x02]);
    out.extend_from_slice(URI_PATH);
    // Content-Format(12) = 50
    out.extend_from_slice(&[0x11, 0x32]);
    out.push(0xff);
    out.extend_from_slice(&payload);
    out
}


/// 构建发现请求（mode=1，带 coapUri，尾部 NUL）——用于主动让附近设备回应
pub fn build_discovery_request(ip: &str, tcp_port: u16, udid: &str, name: &str, seq: u16, dev_type: u8) -> Vec<u8> {
    let device_id = serde_json::json!({ "UDID": udid }).to_string();
    let value = serde_json::json!({
        "deviceId": device_id,
        "devicename": &name[..name.len().min(60)],
        "type": dev_type,
        "mode": 1,
        "deviceHash": "",
        "serviceData": format!("port:{},", tcp_port),
        "extendServiceData": "osType:2,nbVer:9,rssi:-58,abl:8",
        "wlanIp": ip,
        "capabilityBitmap": [256],
        "bType": 5,
        "bData": "",
        "seqNo": seq,
        "coapUri": format!("coap://{}:5684/device_discover", ip),
    });
    let mut payload = serde_json::to_vec(&value).unwrap();
    payload.push(0);
    let mut out = vec![0x54, 0x02]; // ver1, NON, tkl=4
    let mut rnd = [0u8; 4];
    getrandom(&mut rnd);
    out.extend_from_slice(&rnd[..4]); // token(4)
    out.extend_from_slice(&rnd[0..2]); // mid(2)
    push_opt(&mut out, 3, ip.as_bytes());
    push_opt(&mut out, 8, URI_PATH); // 11 - 3
    out.push(0xff);
    out.extend_from_slice(&payload);
    out
}

fn push_opt(out: &mut Vec<u8>, delta: u16, val: &[u8]) {
    let (dn, de) = ext_len(delta as usize);
    let (ln, le) = ext_len(val.len());
    out.push((dn << 4) | ln);
    out.extend_from_slice(&de);
    out.extend_from_slice(&le);
    out.extend_from_slice(val);
}

/// 构建通用 CoAP POST（用于 unicast 单播回复/ACK）
pub fn build_post(ip: &str, path: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x42, 0x02];
    let mut rnd = [0u8; 4];
    getrandom(&mut rnd);
    out.extend_from_slice(&rnd);
    let p = path;
    let (nib, mut ext) = ext_len(p.len());
    out.push((11u8 << 4) | nib);
    out.extend_from_slice(&mut ext);
    out.extend_from_slice(p);
    out.extend_from_slice(&[0x11, 0x32, 0xff]);
    let _ = ip;
    out.extend_from_slice(payload);
    out
}

pub fn getrandom(buf: &mut [u8]) {
    use rand::RngCore;
    rand::thread_rng().fill_bytes(buf);
}

pub fn parse(data: &[u8]) -> Option<CoapMsg> {
    if data.len() < 4 || (data[0] >> 6) != 1 { return None; }
    let msg_type = (data[0] >> 4) & 3;
    let tkl = (data[0] & 0x0f) as usize;
    let code = data[1];
    let mid = u16::from_be_bytes([data[2], data[3]]);
    if data.len() < 4 + tkl { return None; }
    let token = data[4..4 + tkl].to_vec();
    let mut i = 4 + tkl;
    let mut options = Vec::new();
    let mut last: u16 = 0;
    let mut payload = Vec::new();
    while i < data.len() {
        if data[i] == 0xff { payload = data[i + 1..].to_vec(); break; }
        let mut dn = (data[i] >> 4) as u16;
        let mut ln = (data[i] & 0x0f) as usize;
        i += 1;
        if dn == 13 { if i >= data.len() { break; } dn = data[i] as u16 + 13; i += 1; }
        else if dn == 14 { if i + 1 >= data.len() { break; } dn = u16::from_be_bytes([data[i], data[i + 1]]) + 269; i += 2; }
        if ln == 13 { if i >= data.len() { break; } ln = data[i] as usize + 13; i += 1; }
        else if ln == 14 { if i + 1 >= data.len() { break; } ln = u16::from_be_bytes([data[i], data[i + 1]]) as usize + 269; i += 2; }
        last = last.wrapping_add(dn);
        if i + ln > data.len() { break; }
        options.push((last, data[i..i + ln].to_vec()));
        i += ln;
    }
    Some(CoapMsg { msg_type, code, mid, token, options, payload })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let pkt = build_advertisement("192.168.1.126", 45679, "D9150B9C5F80", "anDrop Mac", 5, 12);
        let msg = parse(&pkt).unwrap();
        assert_eq!(msg.msg_type, 0); // anDrop 广告用 CoAP CON (0x42)
        assert_eq!(msg.code, 2);
        assert_eq!(msg.uri_path(), "/device_discover");
        let v = msg.payload_json().unwrap();
        assert_eq!(v["wlanIp"], "192.168.1.126");
        assert_eq!(v["mode"], 10);
        assert_eq!(v["capabilityBitmap"][0], 256);
        assert_eq!(v["bType"], 5);
        assert!(v.get("coapUri").is_none());
        assert_eq!(v["serviceData"], "port:45679,");
    }
}
