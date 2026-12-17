//! hwshare-cli —— 调试/脚本用命令行（也方便无 GUI 环境）
use hwshare_core::discovery::Config;
use hwshare_core::{ReceiverEvent, SendEvent};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::time::Duration;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().cloned().unwrap_or_default();
    match cmd.as_str() {
        "recv" => {
            let ip: Ipv4Addr = arg(&args, "--ip").unwrap_or_else(|| "127.0.0.1".into()).parse().expect("--ip");
            let port: u16 = arg(&args, "--port").and_then(|s| s.parse().ok()).unwrap_or(45679);
            let dest = PathBuf::from(arg(&args, "--dest").unwrap_or_else(|| "/tmp/hwshare-recv".into()));
            let name = arg(&args, "--name").unwrap_or_else(|| "hwshare-cli".into());
            let dur: u64 = arg(&args, "--duration").and_then(|s| s.parse().ok()).unwrap_or(30);
            let bcast: Ipv4Addr = arg(&args, "--bcast").unwrap_or_else(|| "255.255.255.255".into()).parse().unwrap();
            let peer: Option<Ipv4Addr> = arg(&args, "--peer").and_then(|s| s.parse().ok());
            let info = hwshare_core::identity_info().expect("identity");
            let cfg = Config { ip, bcast, peer, name, tcp_port: port, udid: info.udid.clone(), dev_type: 12 };
            let (tx, rx) = channel::<ReceiverEvent>();
            let stop = Arc::new(AtomicBool::new(false));
            let trigger = Arc::new(AtomicBool::new(false));
            let stop2 = stop.clone();
            let key_path = PathBuf::from(&info.key_path);
            let dest2 = dest.clone();
            std::thread::spawn(move || {
                let approve: hwshare_core::receiver::Approver = Arc::new(|_, _, _| true);
                if let Err(e) = hwshare_core::run_receiver(cfg, dest2, key_path, Some(tx), stop2, trigger, approve) {
                    eprintln!("recv error: {e}");
                }
            });
            let deadline = std::time::Instant::now() + Duration::from_secs(dur);
            while std::time::Instant::now() < deadline {
                if let Ok(ev) = rx.recv_timeout(Duration::from_millis(500)) {
                    match ev {
                        ReceiverEvent::Started { ip, port } => eprintln!("[recv] started {ip}:{port} dest={}", dest.display()),
                        ReceiverEvent::Device(d) => eprintln!("[recv] device {} {}:{}", d.name, d.ip, d.port.map(|p| p.to_string()).unwrap_or_default()),
                        ReceiverEvent::Incoming { peer, count, total } => eprintln!("[recv] incoming from {peer} {count} files {total} B"),
                        ReceiverEvent::Files { files } => eprintln!("[recv] batch files {:?}", files.iter().map(|(_, n, s)| format!("{n}({s})")).collect::<Vec<_>>()),
                        ReceiverEvent::Progress { received, total } => eprintln!("[recv] progress {received}/{total}"),
                        ReceiverEvent::FileProgress { id, received, size } => eprintln!("[recv] file {id}: {received}/{size}"),
                        ReceiverEvent::File(f) => println!("RECEIVED {} {} {}", f.path, f.size, f.sha256),
                        ReceiverEvent::Done { peer, count } => println!("DONE {peer} {count}"),
                        ReceiverEvent::Error(e) => eprintln!("[recv] error: {e}"),
                        ReceiverEvent::Status(s) => eprintln!("[recv] {s}"),
                    }
                }
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        "send" => {
            let peer_ip: Ipv4Addr = arg(&args, "--peer-ip").expect("--peer-ip").parse().expect("peer ip");
            let port: u16 = arg(&args, "--port").expect("--port").parse().expect("port");
            let local_ip: Ipv4Addr = arg(&args, "--local-ip").expect("--local-ip").parse().expect("local ip");
            let name = arg(&args, "--name").unwrap_or_else(|| "hwshare-cli".into());
            let files: Vec<PathBuf> = args
                .iter()
                .enumerate()
                .filter(|(i, a)| *i > 0 && !a.starts_with("--") && !matches!(args.get(i.wrapping_sub(1)).map(|s| s.as_str()), Some("--peer-ip" | "--port" | "--local-ip" | "--name")))
                .map(|(_, a)| PathBuf::from(a))
                .collect();
            let (tx, rx) = channel::<SendEvent>();
            let tx2 = tx.clone();
            std::thread::spawn(move || {
                if let Err(e) = hwshare_core::send_files(peer_ip, port, local_ip, &name, &files, Some(tx2.clone())) {
                    let _ = tx2.send(SendEvent::Error(format!("{e}")));
                }
            });
            loop {
                match rx.recv_timeout(Duration::from_secs(180)) {
                    Ok(SendEvent::Status(s)) => eprintln!("[send] {s}"),
                    Ok(SendEvent::Progress(a, b)) => eprintln!("[send] progress {a}/{b}"),
                    Ok(SendEvent::Done) => {
                        println!("SENT_OK");
                        break;
                    }
                    Ok(SendEvent::Error(e)) => {
                        eprintln!("[send] error: {e}");
                        std::process::exit(1);
                    }
                    Err(_) => {
                        eprintln!("[send] timeout");
                        std::process::exit(2);
                    }
                }
            }
        }
        _ => {
            eprintln!("usage: hwshare-cli recv --ip <ip> [--port p] [--dest dir] [--duration s]");
            eprintln!("       hwshare-cli send --peer-ip <ip> --port <p> --local-ip <ip> <files...>");
        }
    }
}
