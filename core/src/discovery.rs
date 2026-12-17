//! NStackX CoAP 发现层：UDP 5684 广播/组播/单播 的广告与设备解析
use crate::coap;
use anyhow::Result;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const COAP_PORT: u16 = 5684;
pub const MULTICAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 1);

#[derive(Clone, Debug)]
pub struct Device {
    pub name: String,
    pub device_id: String,
    pub ip: String,
    pub port: Option<u16>,
    pub dev_type: i64,
    pub type_ex: i64,
    pub b_type: i64,
    pub caps: Vec<u64>,
    pub raw: serde_json::Value,
}

impl Device {
    pub fn kind_label(&self) -> &'static str {
        // 鸿蒙 PC 实测 type=0, typeEx=2607；手机 HONOR 100 Pro type=14；平板 17 等
        match self.type_ex {
            2607 | 1 | 2 | 12 => "电脑",
            3 | 14 => "手机",
            4 | 17 => "平板",
            _ => match self.dev_type {
                1 | 2 | 12 => "电脑",
                3 | 14 => "手机",
                4 | 17 => "平板",
                _ => "设备",
            },
        }
    }
    pub fn has_share_cap(&self) -> bool {
        self.caps.first().map(|c| c & 256 != 0).unwrap_or(false)
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub ip: Ipv4Addr,
    pub bcast: Ipv4Addr,
    pub peer: Option<Ipv4Addr>,
    pub name: String,
    pub tcp_port: u16,
    pub udid: String,
    /// CoAP 广告的设备类型：12=电脑(PC)，14=手机
    pub dev_type: u8,
}

impl Config {
    pub fn ad(&self, seq: u16) -> Vec<u8> {
        coap::build_advertisement(
            &self.ip.to_string(),
            self.tcp_port,
            &self.udid,
            &self.name,
            seq,
            self.dev_type,
        )
    }
    pub fn send_targets(&self) -> Vec<SocketAddr> {
        let mut v = vec![
            SocketAddr::from((self.bcast, COAP_PORT)),
            SocketAddr::from((MULTICAST, COAP_PORT)),
        ];
        if let Some(p) = self.peer {
            v.push(SocketAddr::from((p, COAP_PORT)));
        }
        v
    }
}

pub fn open_udp(iface: Ipv4Addr) -> io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    #[cfg(unix)]
    {
        let _ = s.set_reuse_port(true);
    }
    s.set_broadcast(true)?;
    let _ = s.set_multicast_if_v4(&iface);
    s.set_multicast_ttl_v4(1)?;
    s.set_multicast_loop_v4(true)?;
    s.bind(&SocketAddr::from(([0, 0, 0, 0], COAP_PORT)).into())?;
    let _ = s.join_multicast_v4(&MULTICAST, &iface);
    let sock: UdpSocket = s.into();
    sock.set_read_timeout(Some(Duration::from_millis(300)))?;
    Ok(sock)
}

pub fn service_port(d: &serde_json::Value) -> Option<u16> {
    d.get("serviceData")?.as_str()?.split(',').find_map(|kv| {
        kv.strip_prefix("port:").and_then(|p| p.trim().parse().ok())
    })
}

pub fn parse_device(d: &serde_json::Value, src_ip: &str) -> Option<Device> {
    let name = d.get("devicename")?.as_str()?.to_string();
    let device_id = d.get("deviceId").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let ip = d.get("wlanIp").and_then(|v| v.as_str()).unwrap_or(src_ip).to_string();
    let caps = d
        .get("capabilityBitmap")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
        .unwrap_or_default();
    Some(Device {
        name,
        device_id,
        ip,
        port: service_port(d),
        dev_type: d.get("type").and_then(|v| v.as_i64()).unwrap_or(-1),
        type_ex: d.get("typeEx").and_then(|v| v.as_i64()).unwrap_or(0),
        b_type: d.get("bType").and_then(|v| v.as_i64()).unwrap_or(-1),
        caps,
        raw: d.clone(),
    })
}

pub fn now_hms() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{:02}:{:02}:{:02}", (secs / 3600) % 24, (secs / 60) % 60, secs % 60)
}

fn handle_packet(
    sock: &UdpSocket,
    cfg: &Config,
    data: &[u8],
    src: SocketAddr,
    last_reply: &mut HashMap<IpAddr, Instant>,
    seen: &mut HashMap<String, Instant>,
    seq: &mut u16,
    reply: bool,
    out: &mut Vec<Device>,
) {
    let msg = match coap::parse(data) {
        Some(m) => m,
        None => return,
    };
    if msg.msg_type == 0 {
        // CON -> 空 ACK: 0x60 0x00 + mid
        let ack = [0x60, 0x00, (msg.mid >> 8) as u8, msg.mid as u8];
        let _ = sock.send_to(&ack, src);
    }
    let d = match msg.payload_json() {
        Some(v) if v.is_object() => v,
        _ => return,
    };
    if d.get("wlanIp").and_then(|v| v.as_str()) == Some(cfg.ip.to_string().as_str()) {
        return;
    }
    let key = d.get("deviceId").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let now = Instant::now();
    let fresh = seen
        .get(&key)
        .map(|t| now.duration_since(*t) > Duration::from_millis(1500))
        .unwrap_or(true);
    if fresh {
        seen.insert(key, now);
        if let Some(dev) = parse_device(&d, &src.ip().to_string()) {
            if !out.iter().any(|x| x.device_id == dev.device_id && x.ip == dev.ip) {
                out.push(dev);
            }
        }
    }
    if reply {
        let last = last_reply.get(&src.ip()).copied();
        if last.map(|t| now.duration_since(t) > Duration::from_secs(2)).unwrap_or(true) {
            last_reply.insert(src.ip(), now);
            *seq = seq.wrapping_add(1);
            let _ = sock.send_to(&cfg.ad(*seq), SocketAddr::new(src.ip(), COAP_PORT));
        }
    }
}

/// 扫描局域网中的华为/鸿蒙设备（阻塞最多 `timeout`）
pub fn scan(cfg: &Config, timeout: Duration) -> Result<Vec<Device>> {
    let sock = open_udp(cfg.ip)?;
    let start = Instant::now();
    let mut next_ad = Instant::now();
    let mut seq: u16 = rand::random();
    let mut last_reply = HashMap::new();
    let mut seen = HashMap::new();
    let mut devices: Vec<Device> = Vec::new();
    let mut buf = [0u8; 65535];
    while start.elapsed() < timeout {
        if Instant::now() >= next_ad {
            seq = seq.wrapping_add(1);
            let ad = cfg.ad(seq);
            for t in cfg.send_targets() {
                let _ = sock.send_to(&ad, t);
            }
            next_ad = Instant::now() + Duration::from_millis(800);
        }
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => handle_packet(&sock, cfg, &buf[..n], src, &mut last_reply, &mut seen, &mut seq, false, &mut devices),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(devices)
}

/// 持续广播（接收端广告），可被 `stop` 停止；收到其他设备时回调
pub fn advertise_loop(
    cfg: &Config,
    stop: Arc<AtomicBool>,
    trigger: Option<Arc<AtomicBool>>,
    on_device: Option<Arc<dyn Fn(Device) + Send + Sync>>,
) -> Result<()> {
    let sock = open_udp(cfg.ip)?;
    let mut next_ad = Instant::now();
    let mut seq: u16 = rand::random();
    let mut last_reply = HashMap::new();
    let mut seen = HashMap::new();
    let mut buf = [0u8; 65535];
    while !stop.load(Ordering::Relaxed) {
        if let Some(t) = &trigger {
            if t.swap(false, Ordering::Relaxed) {
                for _ in 0..2 {
                    seq = seq.wrapping_add(1);
                    let req = coap::build_discovery_request(
                        &cfg.ip.to_string(),
                        cfg.tcp_port,
                        &cfg.udid,
                        &cfg.name,
                        seq,
                        cfg.dev_type,
                    );
                    for target in cfg.send_targets() {
                        let _ = sock.send_to(&req, target);
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
            }
        }
        if Instant::now() >= next_ad {
            seq = seq.wrapping_add(1);
            let ad = cfg.ad(seq);
            for t in cfg.send_targets() {
                let _ = sock.send_to(&ad, t);
            }
            next_ad = Instant::now() + Duration::from_secs(1);
        }
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                let mut found = Vec::new();
                handle_packet(&sock, cfg, &buf[..n], src, &mut last_reply, &mut seen, &mut seq, true, &mut found);
                if let Some(cb) = &on_device {
                    for d in found {
                        cb(d);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }
    }
    Ok(())
}
