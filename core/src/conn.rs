//! TCP 连接封装：带内部缓冲的超时读写、24B SoftBus 帧读写
use crate::ishare::{unpack_header, Header};
use anyhow::{anyhow, bail, Result};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

pub struct Conn {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl Conn {
    pub fn connect(addr: SocketAddr, timeout: Duration) -> Result<Conn> {
        let s = TcpStream::connect_timeout(&addr, timeout)?;
        let _ = s.set_nodelay(true);
        Ok(Conn { stream: s, buf: Vec::new() })
    }
    pub fn from_stream(s: TcpStream) -> Conn {
        let _ = s.set_nodelay(true);
        Conn { stream: s, buf: Vec::new() }
    }
    pub fn try_clone(&self) -> Result<Conn> {
        Ok(Conn { stream: self.stream.try_clone()?, buf: Vec::new() })
    }
    pub fn peer_ip(&self) -> String {
        self.stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default()
    }
    pub fn shutdown(&self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
    pub fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.stream.write_all(data)?;
        Ok(())
    }
    fn fill(&mut self, need: usize, deadline: Instant) -> Result<()> {
        while self.buf.len() < need {
            let now = Instant::now();
            if now >= deadline {
                bail!("response deadline");
            }
            let remaining = deadline - now;
            let _ = self.stream.set_read_timeout(Some(remaining.min(Duration::from_secs(2)).max(Duration::from_millis(1))));
            let mut tmp = [0u8; 16384];
            match self.stream.read(&mut tmp) {
                Ok(0) => bail!("connection closed"),
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
    pub fn read_exact(&mut self, n: usize, timeout: Duration) -> Result<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        self.fill(n, deadline)?;
        let out = self.buf[..n].to_vec();
        self.buf.drain(..n);
        Ok(out)
    }
    /// 读取 24B SoftBus 头 + payload（不校验 magic/module，由调用方判断）
    pub fn read_frame(&mut self, timeout: Duration) -> Result<(Header, Vec<u8>)> {
        let deadline = Instant::now() + timeout;
        self.fill(24, deadline)?;
        let h = unpack_header(&self.buf[..24]).ok_or_else(|| anyhow!("short header"))?;
        if h.length as usize > 32 * 1024 * 1024 {
            bail!("frame too large");
        }
        let need = 24 + h.length as usize;
        self.fill(need, deadline)?;
        let payload = self.buf[24..need].to_vec();
        self.buf.drain(..need);
        Ok((h, payload))
    }
}
