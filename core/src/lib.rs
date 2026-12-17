//! hwshare-core —— 华为分享（iShare）协议核心（Rust 跨平台实现）
#![allow(dead_code)]

pub mod batch;
pub mod coap;
pub mod conn;
pub mod crypto;
pub mod dfile;
pub mod discovery;
pub mod identity;
pub mod ishare;
pub mod receiver;
pub mod sender;

pub use discovery::{Config, Device};
pub use receiver::{run_receiver, ReceiverEvent};
pub use sender::{send_files, SendEvent};

use anyhow::Result;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct IdentityInfo {
    pub key_path: String,
    pub udid: String,
    pub node_id: String,
    pub public_der_len: usize,
}

pub fn identity_info() -> Result<IdentityInfo> {
    let path = identity::default_key_path();
    let key = identity::load_or_create(&path).map_err(anyhow::Error::msg)?;
    let der = identity::public_der(&key).map_err(anyhow::Error::msg)?;
    Ok(IdentityInfo {
        key_path: path.display().to_string(),
        udid: identity::protocol_v2_identity(&der),
        node_id: identity::meta_node_id(&der),
        public_der_len: der.len(),
    })
}

/// 本机默认出口 IPv4（通过 UDP connect 探测，无需外部网络发包）
pub fn primary_ipv4() -> Option<Ipv4Addr> {
    for target in ["8.8.8.8:80", "224.0.0.1:5684"] {
        if let Ok(s) = UdpSocket::bind("0.0.0.0:0") {
            if s.connect(target).is_ok() {
                if let Ok(SocketAddr::V4(a)) = s.local_addr() {
                    if !a.ip().is_loopback() {
                        return Some(*a.ip());
                    }
                }
            }
        }
    }
    None
}

pub fn primary_ip_string() -> String {
    primary_ipv4().map(|i| i.to_string()).unwrap_or_else(|| "127.0.0.1".into())
}

/// 扫描局域网内可发现设备
pub fn discover(
    local_ip: Ipv4Addr,
    bcast: Ipv4Addr,
    peer: Option<Ipv4Addr>,
    name: &str,
    tcp_port: u16,
    udid: &str,
    timeout: Duration,
) -> Result<Vec<Device>> {
    let cfg = Config {
        ip: local_ip,
        bcast,
        peer,
        name: name.to_string(),
        tcp_port,
        udid: udid.to_string(),
        dev_type: 12,
    };
    discovery::scan(&cfg, timeout)
}
