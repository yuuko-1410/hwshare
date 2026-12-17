//! hwshare-ui —— 华为互传 (hwShare) 的共享 CPUI 界面（macOS / Android 共用，MD 风格）
#![allow(dead_code)]

use cpui::{
    App, Attention, BaseColor, Color, FileDialog, IconName, Key, Locale, Options, Style, Theme, Ui, Waker,
};
use hwshare_core::batch::ReceivedFile;
use hwshare_core::receiver::Approver;
use hwshare_core::{Config, Device, ReceiverEvent, SendEvent};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 系统“分享/打开方式”送进来的文件队列（平台层调用 push_incoming_files）
static INCOMING: OnceLock<Mutex<Vec<PathBuf>>> = OnceLock::new();
static WAKER: OnceLock<Mutex<Option<Waker>>> = OnceLock::new();

type ForegroundHook = Arc<dyn Fn(&str, usize, u64) + Send + Sync>;
static FOREGROUND_HOOK: OnceLock<ForegroundHook> = OnceLock::new();

type SimpleHook = Arc<dyn Fn() + Send + Sync>;
static PICK_HOOK: OnceLock<SimpleHook> = OnceLock::new();

type ActionHook = Arc<dyn Fn(&str, &str, &str) + Send + Sync>;
static ACTION_HOOK: OnceLock<ActionHook> = OnceLock::new();

type SavedHook = Arc<dyn Fn(&str, &str) + Send + Sync>;
static SAVED_HOOK: OnceLock<SavedHook> = OnceLock::new();

type BackHook = Arc<dyn Fn(bool) + Send + Sync>;
static BACK_HOOK: OnceLock<BackHook> = OnceLock::new();

fn incoming_slot() -> &'static Mutex<Vec<PathBuf>> {
    INCOMING.get_or_init(|| Mutex::new(Vec::new()))
}
fn waker_slot() -> &'static Mutex<Option<Waker>> {
    WAKER.get_or_init(|| Mutex::new(None))
}

/// 平台层注入：收到传输请求时发系统通知 / 把 App 拉到前台（Android）。
/// 参数：对端设备名、文件数、总字节数。
pub fn set_foreground_hook(f: impl Fn(&str, usize, u64) + Send + Sync + 'static) {
    let _ = FOREGROUND_HOOK.set(Arc::new(f));
}
fn request_foreground(peer: &str, count: usize, total: u64) {
    if let Some(h) = FOREGROUND_HOOK.get() {
        h(peer, count, total);
    }
}

/// 平台层注入：点击“选择文件”时打开系统文件选择器（Android）。
pub fn set_pick_hook(f: impl Fn() + Send + Sync + 'static) {
    let _ = PICK_HOOK.set(Arc::new(f));
}
fn call_pick() {
    if let Some(h) = PICK_HOOK.get() {
        h();
    }
}

/// 平台层注入：文件操作 open / share / reveal。
pub fn set_action_hook(f: impl Fn(&str, &str, &str) + Send + Sync + 'static) {
    let _ = ACTION_HOOK.set(Arc::new(f));
}

/// 平台层注入：收到文件后（path, name）→ Android 导出到公共下载目录。
pub fn set_saved_hook(f: impl Fn(&str, &str) + Send + Sync + 'static) {
    let _ = SAVED_HOOK.set(Arc::new(f));
}

/// 平台层注入：Android 返回手势/返回键拦截开关（二级页面时开启）。
pub fn set_back_hook(f: impl Fn(bool) + Send + Sync + 'static) {
    let _ = BACK_HOOK.set(Arc::new(f));
}
fn call_back_intercept(on: bool) {
    if let Some(h) = BACK_HOOK.get() {
        h(on);
    }
}

fn perform_file_action(action: &str, path: &str, name: &str) {
    #[cfg(target_os = "android")]
    {
        if let Some(h) = ACTION_HOOK.get() {
            h(action, path, name);
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = name;
        if action == "open" {
            #[cfg(target_os = "macos")]
            {
                let _ = std::process::Command::new("open").arg(path).spawn();
            }
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                let _ = std::process::Command::new("xdg-open").arg(path).spawn();
            }
            #[cfg(target_os = "windows")]
            {
                let _ = std::process::Command::new("cmd")
                    .args(["/C", "start", "", path])
                    .spawn();
            }
        } else if action == "reveal" {
            #[cfg(target_os = "macos")]
            {
                let _ = std::process::Command::new("open").arg("-R").arg(path).spawn();
            }
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                let p = std::path::Path::new(path);
                let dir = p.parent().unwrap_or(p);
                let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
            }
            #[cfg(target_os = "windows")]
            {
                let _ = std::process::Command::new("explorer")
                    .arg(format!("/select,{}", path))
                    .spawn();
            }
        }
    }
}

pub fn push_incoming_files(paths: impl IntoIterator<Item = PathBuf>) {
    {
        let mut g = incoming_slot().lock().unwrap();
        for p in paths {
            if p.is_file() && !g.contains(&p) {
                g.push(p);
            }
        }
    }
    if let Some(w) = waker_slot().lock().unwrap().as_ref() {
        w.wake();
    }
}

// ------------------------------------------------------------ 历史记录

#[derive(Clone, Serialize, Deserialize, Default)]
struct HistFile {
    name: String,
    size: u64,
    #[serde(default)]
    path: String,
}

#[derive(Clone, Serialize, Deserialize, Default)]
struct HistoryEntry {
    ts: u64,
    /// "recv" | "send"
    direction: String,
    peer: String,
    count: usize,
    total: u64,
    /// "完成" | "已拒绝" | "失败"
    status: String,
    files: Vec<HistFile>,
    #[serde(default)]
    note: String,
}

#[cfg(not(target_os = "android"))]
fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn history_path() -> PathBuf {
    #[cfg(target_os = "android")]
    {
        return PathBuf::from("/data/user/0/dev.hwshare.app/files/history.json");
    }
    #[cfg(not(target_os = "android"))]
    {
        home_dir().join(".config/hwpc-share/history.json")
    }
}

fn load_history() -> Vec<HistoryEntry> {
    let p = history_path();
    std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<HistoryEntry>>(&s).ok())
        .unwrap_or_default()
}

fn save_history(list: &[HistoryEntry]) {
    let p = history_path();
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(s) = serde_json::to_vec_pretty(list) {
        let _ = std::fs::write(&p, s);
    }
}

#[derive(Clone, Serialize, Deserialize, Default)]
struct UiSettings {
    #[serde(default)]
    device_name: Option<String>,
}

fn ui_settings_path() -> PathBuf {
    #[cfg(target_os = "android")]
    {
        return PathBuf::from("/data/user/0/dev.hwshare.app/files/ui-settings.json");
    }
    #[cfg(not(target_os = "android"))]
    {
        home_dir().join(".config/hwpc-share/ui-settings.json")
    }
}

fn load_ui_settings() -> UiSettings {
    std::fs::read_to_string(ui_settings_path())
        .ok()
        .and_then(|s| serde_json::from_str::<UiSettings>(&s).ok())
        .unwrap_or_default()
}

fn save_ui_settings(settings: &UiSettings) {
    let p = ui_settings_path();
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(s) = serde_json::to_vec_pretty(settings) {
        let _ = std::fs::write(&p, s);
    }
}

/// LocalSend 风格随机可爱设备名（如「善良的西兰花」「可爱的草莓」）
fn gen_cute_name() -> String {
    const ADJS: &[&str] = &[
        "可爱的", "善良的", "快乐的", "温柔的", "勇敢的", "聪明的", "安静的", "调皮的",
        "优雅的", "闪亮的", "圆滚滚的", "元气的", "害羞的", "悠闲的", "热心的", "甜美的",
    ];
    const NOUNS: &[&str] = &[
        "草莓", "西兰花", "土豆", "香蕉", "苹果", "桃子", "橙子", "芒果", "菠萝", "西瓜",
        "樱桃", "柠檬", "胡萝卜", "番茄", "玉米", "蘑菇", "小猫咪", "小狗", "小兔子",
        "企鹅", "海豚", "小熊", "熊猫", "松鼠", "狐狸", "小鹿", "树袋熊", "小海豹",
    ];
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seed = nanos ^ ((std::process::id() as u64) << 17) ^ 0x9e3779b97f4a7c15;
    let a = (seed % ADJS.len() as u64) as usize;
    let n = ((seed / ADJS.len() as u64 + (seed >> 32)) % NOUNS.len() as u64) as usize;
    format!("{}{}", ADJS[a], NOUNS[n])
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(unix)]
fn local_tm_parts(ts: u64) -> (i32, i32, i32, i32) {
    let t = ts as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe {
        libc::localtime_r(&t, &mut tm);
    }
    (tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min)
}

#[cfg(target_os = "windows")]
fn local_tm_parts(ts: u64) -> (i32, i32, i32, i32) {
    #[repr(C)]
    struct FileTime {
        lo: u32,
        hi: u32,
    }
    #[repr(C)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        ms: u16,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn FileTimeToLocalFileTime(ft: *const FileTime, out: *mut FileTime) -> i32;
        fn FileTimeToSystemTime(ft: *const FileTime, out: *mut SystemTime) -> i32;
    }
    // Windows FILETIME：100ns 间隔，起点 1601-01-01
    let ticks = (ts as u64).saturating_add(11_644_473_600) * 10_000_000;
    let ft = FileTime {
        lo: (ticks & 0xffff_ffff) as u32,
        hi: (ticks >> 32) as u32,
    };
    let mut local = FileTime { lo: 0, hi: 0 };
    let mut st = SystemTime {
        year: 1970,
        month: 1,
        day_of_week: 0,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
        ms: 0,
    };
    unsafe {
        FileTimeToLocalFileTime(&ft, &mut local);
        FileTimeToSystemTime(&local, &mut st);
    }
    (st.month as i32, st.day as i32, st.hour as i32, st.minute as i32)
}

#[cfg(not(any(unix, target_os = "windows")))]
fn local_tm_parts(_ts: u64) -> (i32, i32, i32, i32) {
    (1, 1, 0, 0)
}

fn fmt_time(ts: u64) -> String {
    let (m, d, h, min) = local_tm_parts(ts);
    format!("{m:02}-{d:02} {h:02}:{min:02}")
}

/// 仅用于显示的时间参数字典
fn local_hms(ts: u64) -> String {
    let (_m, _d, h, min) = local_tm_parts(ts);
    format!("{h:02}:{min:02}")
}

// ------------------------------------------------------------ 状态

#[derive(PartialEq, Clone, Copy)]
enum View {
    Main,
    History,
    Settings,
}

#[derive(Clone)]
struct RxItem {
    id: u16,
    name: String,
    size: u64,
    received: u64,
    done: bool,
    path: String,
}

#[derive(Clone)]
struct ActionFile {
    name: String,
    path: String,
}

#[derive(Clone)]
struct ActionTarget {
    files: Vec<ActionFile>,
}

struct PendingApproval {
    peer: String,
    count: usize,
    total: u64,
    reply: Sender<bool>,
}

pub struct HwShareApp {
    // 配置 / 身份
    identity: hwshare_core::IdentityInfo,
    device_name: String,
    local_ip: String,
    bcast: String,
    peer_ip: String,
    tcp_port: u16,
    save_dir: String,
    view: View,
    rx_view: bool,
    // 接收服务（打开即广播）
    started: bool,
    rx_on: bool,
    rx_stop: Option<Arc<AtomicBool>>,
    rx_trigger: Option<Arc<AtomicBool>>,
    rx_events: Option<Receiver<ReceiverEvent>>,
    rx_status: String,
    rx_progress: Option<(u64, u64)>,
    rx_files: Vec<RxItem>,
    rx_peer: String,
    rx_started: Option<Instant>,
    rx_done: bool,
    rx_error: Option<String>,
    rx_approved: bool,
    rx_recorded: bool,
    rx_offer_count: usize,
    rx_history_files: Vec<HistFile>,
    received: Vec<ReceivedFile>,
    approval_rx: Option<Receiver<PendingApproval>>,
    pending: Option<PendingApproval>,
    focus_pending: bool,
    action_target: Option<ActionTarget>,
    view_changed_at: Instant,
    last_view_key: u8,
    back_intercept_sent: bool,
    last_pick_token: String,
    android_log_pos: usize,
    log_copied_at: Option<Instant>,
    last_discover: Instant,
    // 设备
    devices: Vec<Device>,
    // 发送
    files: Vec<PathBuf>,
    manual_path: String,
    send_status: String,
    sending: bool,
    send_rx: Option<Receiver<SendEvent>>,
    send_progress: Option<(u64, u64)>,
    tx_peer: String,
    tx_files: Vec<HistFile>,
    tx_total: u64,
    tx_recorded: bool,
    // 历史
    history: Vec<HistoryEntry>,
    // 日志
    logs: Vec<String>,
}

impl HwShareApp {
    pub fn new(initial_files: Vec<PathBuf>) -> Self {
        let identity = hwshare_core::identity_info().unwrap_or_else(|_| hwshare_core::IdentityInfo {
            key_path: "(不可用)".into(),
            udid: "-".into(),
            node_id: "-".into(),
            public_der_len: 0,
        });
        let mut files = Vec::new();
        for p in initial_files {
            if p.is_file() && !files.contains(&p) {
                files.push(p);
            }
        }
        let device_name = match load_ui_settings().device_name {
            Some(n) if !n.trim().is_empty() => n,
            _ => {
                let n = gen_cute_name();
                save_ui_settings(&UiSettings { device_name: Some(n.clone()) });
                n
            }
        };
        // 启动时载入上次日志（最多 400 行，并控制文件大小）
        let mut initial_logs: Vec<String> = std::fs::read_to_string(log_file_path())
            .map(|s| s.lines().map(|l| l.to_string()).collect::<Vec<_>>())
            .unwrap_or_default();
        if initial_logs.len() > 400 {
            let start = initial_logs.len() - 400;
            initial_logs.drain(..start);
            let _ = std::fs::write(log_file_path(), initial_logs.join("\n") + "\n");
        }
        Self {
            identity,
            device_name,
            local_ip: hwshare_core::primary_ip_string(),
            bcast: "255.255.255.255".into(),
            peer_ip: String::new(),
            tcp_port: 45679,
            save_dir: default_save_dir(),
            view: View::Main,
            rx_view: false,
            started: false,
            rx_on: false,
            rx_stop: None,
            rx_trigger: None,
            rx_events: None,
            rx_status: "尚未启动".into(),
            rx_progress: None,
            rx_files: Vec::new(),
            rx_peer: String::new(),
            rx_started: None,
            rx_done: false,
            rx_error: None,
            rx_approved: false,
            rx_recorded: false,
            rx_offer_count: 0,
            rx_history_files: Vec::new(),
            received: Vec::new(),
            approval_rx: None,
            pending: None,
            focus_pending: false,
            action_target: None,
            view_changed_at: Instant::now(),
            last_view_key: 0,
            back_intercept_sent: false,
            last_pick_token: read_pick_token(),
            android_log_pos: 0,
            log_copied_at: None,
            last_discover: Instant::now(),
            devices: Vec::new(),
            files,
            manual_path: String::new(),
            send_status: String::new(),
            sending: false,
            send_rx: None,
            send_progress: None,
            tx_peer: String::new(),
            tx_files: Vec::new(),
            tx_total: 0,
            tx_recorded: false,
            history: load_history(),
            logs: initial_logs,
        }
    }

    /// 把对端 IP 映射为已发现的设备名称（没有则退回 IP）
    fn name_for_ip(&self, peer: &str) -> String {
        self.devices
            .iter()
            .find(|d| d.ip == peer)
            .map(|d| d.name.clone())
            .unwrap_or_else(|| peer.to_string())
    }

    fn save_dir_display(&self) -> String {
        #[cfg(target_os = "android")]
        {
            return "下载/hwshare-recv".to_string();
        }
        #[cfg(not(target_os = "android"))]
        {
            self.save_dir.clone()
        }
    }

    fn log(&mut self, msg: impl Into<String>) {
        let line = format!("[{}] {}", hwshare_core::discovery::now_hms(), msg.into());
        self.push_log_line(line);
    }

    fn push_log_line(&mut self, line: String) {
        eprintln!("{line}");
        {
            use std::io::Write;
            let p = log_file_path();
            if let Some(dir) = p.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&p) {
                let _ = writeln!(f, "{line}");
            }
        }
        self.logs.push(line);
        if self.logs.len() > 2000 {
            let drop = self.logs.len() - 2000;
            self.logs.drain(..drop);
        }
    }

    /// 把 Java 侧写入的 android.log 增量并入应用日志（设置页可见、可复制）
    fn sync_android_log(&mut self) {
        #[cfg(target_os = "android")]
        {
            let p = android_log_path();
            let Ok(meta) = std::fs::metadata(&p) else { return };
            let len = meta.len() as usize;
            if len == self.android_log_pos {
                return;
            }
            if len < self.android_log_pos {
                self.android_log_pos = 0;
            }
            let Ok(bytes) = std::fs::read(&p) else { return };
            let slice = &bytes[self.android_log_pos.min(bytes.len())..];
            let text = String::from_utf8_lossy(slice);
            for line in text.lines() {
                let line = line.trim_end();
                if !line.is_empty() {
                    self.push_log_line(format!("[android] {line}"));
                }
            }
            self.android_log_pos = len;
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = &self.android_log_pos;
        }
    }

    fn add_history(&mut self, entry: HistoryEntry) {
        self.history.push(entry);
        if self.history.len() > 300 {
            let drop = self.history.len() - 300;
            self.history.drain(..drop);
        }
        save_history(&self.history);
    }

    fn add_files(&mut self, paths: impl IntoIterator<Item = PathBuf>) {
        let mut added = 0;
        for p in paths {
            if p.is_file() && !self.files.contains(&p) {
                self.files.push(p);
                added += 1;
            }
        }
        if added > 0 {
            self.rx_view = false;
            self.log(format!("已添加 {added} 个文件（共 {} 个）", self.files.len()));
        }
    }

    fn core_config(&self) -> Config {
        let ip: Ipv4Addr = self.local_ip.parse().unwrap_or(Ipv4Addr::LOCALHOST);
        let bcast: Ipv4Addr = self.bcast.parse().unwrap_or(Ipv4Addr::BROADCAST);
        let peer: Option<Ipv4Addr> = {
            let t = self.peer_ip.trim();
            if t.is_empty() { None } else { t.parse().ok() }
        };
        Config {
            ip,
            bcast,
            peer,
            name: self.device_name.clone(),
            tcp_port: self.tcp_port,
            udid: self.identity.udid.clone(),
            dev_type: if cfg!(target_os = "android") { 14 } else { 12 },
        }
    }

    // ------------------------------------------------------------ 接收服务

    fn start_service(&mut self, ui: &mut Ui<'_>) {
        self.stop_service();
        let cfg = self.core_config();
        let dest = PathBuf::from(self.save_dir.trim());
        let key_path = PathBuf::from(&self.identity.key_path);
        let stop = Arc::new(AtomicBool::new(false));
        let trigger = Arc::new(AtomicBool::new(false));
        let waker = ui.waker();

        // 接收事件 → 转发线程（每次事件唤醒 UI 重绘）
        let (ev_tx, ev_rx) = channel::<ReceiverEvent>();
        let (ui_tx, ui_rx) = channel::<ReceiverEvent>();
        let wake_ev = waker.clone();
        std::thread::spawn(move || {
            while let Ok(ev) = ev_rx.recv() {
                let _ = ui_tx.send(ev);
                wake_ev.wake();
            }
        });

        // 审批通道：接收线程调用 approver 并阻塞等待 UI 的“允许/拒绝”
        let (ap_tx, ap_rx) = channel::<PendingApproval>();
        let wake_ap = waker.clone();
        let approver: Approver = Arc::new(move |peer: &str, count: usize, total: u64| -> bool {
            let (tx, rx) = channel::<bool>();
            if ap_tx
                .send(PendingApproval {
                    peer: peer.to_string(),
                    count,
                    total,
                    reply: tx,
                })
                .is_err()
            {
                return false;
            }
            wake_ap.wake();
            rx.recv_timeout(Duration::from_secs(300)).unwrap_or(false)
        });

        let stop2 = stop.clone();
        let trig2 = trigger.clone();
        let ev_err = ev_tx.clone();
        std::thread::spawn(move || {
            if let Err(e) = hwshare_core::run_receiver(cfg, dest, key_path, Some(ev_tx), stop2, trig2, approver) {
                let _ = ev_err.send(ReceiverEvent::Error(format!("服务错误: {e}")));
            }
        });

        self.rx_events = Some(ui_rx);
        self.approval_rx = Some(ap_rx);
        self.rx_stop = Some(stop);
        self.rx_trigger = Some(trigger);
        self.rx_on = true;
        self.rx_status = "正在广播，等待附近设备…".into();
        self.last_discover = Instant::now();
        self.log(format!(
            "启动接收服务：{} @ {}:{}",
            self.device_name, self.local_ip, self.tcp_port
        ));
    }

    fn stop_service(&mut self) {
        if let Some(s) = self.rx_stop.take() {
            s.store(true, Ordering::Relaxed);
        }
        self.rx_on = false;
        self.rx_events = None;
        self.approval_rx = None;
        self.rx_trigger = None;
        self.rx_progress = None;
        self.rx_status = "接收已关闭".into();
        if let Some(p) = self.pending.take() {
            let _ = p.reply.send(false);
        }
    }

    fn trigger_discovery(&mut self) {
        if let Some(t) = &self.rx_trigger {
            t.store(true, Ordering::Relaxed);
        }
    }

    fn poll_rx_events(&mut self) {
        if let Some(rx) = self.rx_events.take() {
            loop {
                match rx.try_recv() {
                    Ok(ev) => self.on_rx_event(ev),
                    Err(TryRecvError::Empty) => {
                        self.rx_events = Some(rx);
                        break;
                    }
                    Err(TryRecvError::Disconnected) => {
                        self.rx_on = false;
                        self.rx_events = None;
                        break;
                    }
                }
            }
        }
        if self.pending.is_none() {
            if let Some(rx) = self.approval_rx.take() {
                match rx.try_recv() {
                    Ok(mut p) => {
                        p.peer = self.name_for_ip(&p.peer);
                        self.rx_status = format!("{} 想发送 {} 个文件（{}）", p.peer, p.count, human(p.total));
                        self.view = View::Main;
                        self.rx_view = true;
                        self.focus_pending = true;
                        request_foreground(&p.peer, p.count, p.total);
                        self.pending = Some(p);
                        // 关键：把审批通道放回去，否则下一次请求会因通道已关闭而被自动拒绝
                        self.approval_rx = Some(rx);
                    }
                    Err(TryRecvError::Empty) => self.approval_rx = Some(rx),
                    Err(TryRecvError::Disconnected) => {}
                }
            }
        }
    }

    fn on_rx_event(&mut self, ev: ReceiverEvent) {
        match ev {
            ReceiverEvent::Started { ip, port } => {
                self.local_ip = ip.clone();
                self.tcp_port = port;
                self.rx_on = true;
                self.rx_status = format!("正在广播 · {ip}:{port}");
                self.log(format!("服务就绪：{ip}:{port}（UDP 5684 广播中）"));
            }
            ReceiverEvent::Device(d) => {
                if let Some(i) = self.devices.iter().position(|x| x.ip == d.ip && x.port == d.port) {
                    self.devices[i] = d;
                } else {
                    self.log(format!("发现设备：{}（{}）", d.name, d.ip));
                    self.devices.push(d);
                    if self.devices.len() > 32 {
                        self.devices.remove(0);
                    }
                }
            }
            ReceiverEvent::Incoming { peer, count, total } => {
                let peer = self.name_for_ip(&peer);
                self.rx_peer = peer.clone();
                self.rx_status = format!("{peer} 想发送 {count} 个文件（{}）", human(total));
                self.rx_files.clear();
                self.rx_progress = Some((0, total));
                self.rx_started = Some(Instant::now());
                self.rx_done = false;
                self.rx_error = None;
                self.rx_approved = false;
                self.rx_recorded = false;
                self.rx_offer_count = count;
                self.rx_history_files.clear();
                self.view = View::Main;
                self.rx_view = true;
            }
            ReceiverEvent::Files { files } => {
                let total: u64 = files.iter().map(|(_, _, s)| *s).sum();
                self.rx_history_files = files
                    .iter()
                    .map(|(_, n, s)| HistFile { name: n.clone(), size: *s, path: String::new() })
                    .collect();
                self.rx_files = files
                    .into_iter()
                    .map(|(id, name, size)| RxItem {
                        id,
                        name,
                        size,
                        received: 0,
                        done: size == 0,
                        path: String::new(),
                    })
                    .collect();
                if self.rx_started.is_none() {
                    self.rx_started = Some(Instant::now());
                }
                if self.rx_progress.is_none() {
                    self.rx_progress = Some((0, total));
                }
            }
            ReceiverEvent::Progress { received, total } => {
                self.rx_progress = Some((received, total));
            }
            ReceiverEvent::FileProgress { id, received, size } => {
                if let Some(it) = self.rx_files.iter_mut().find(|f| f.id == id) {
                    it.received = received;
                    it.size = size;
                    it.done = received >= size;
                }
            }
            ReceiverEvent::File(f) => {
                let mut matched = false;
                for it in self.rx_files.iter_mut() {
                    if it.name == f.name {
                        it.received = it.size;
                        it.done = true;
                        it.path = f.path.clone();
                        matched = true;
                    }
                }
                if !matched {
                    if let Some(it) = self.rx_files.iter_mut().find(|it| !it.done || it.path.is_empty()) {
                        it.received = it.size;
                        it.done = true;
                        it.path = f.path.clone();
                    }
                }
                let mut hmatched = false;
                for hf in self.rx_history_files.iter_mut() {
                    if hf.name == f.name && hf.path.is_empty() {
                        hf.path = f.path.clone();
                        hmatched = true;
                    }
                }
                if !hmatched {
                    if let Some(hf) = self.rx_history_files.iter_mut().find(|hf| hf.path.is_empty()) {
                        hf.path = f.path.clone();
                    }
                }
                if let Some(h) = SAVED_HOOK.get() {
                    h(&f.path, &f.name);
                }
                self.rx_status = format!("已接收 {}", f.name);
                self.log(format!("已接收：{}（{}）", f.path, human(f.size)));
                self.received.push(f);
            }
            ReceiverEvent::Done { peer, count } => {
                let peer = self.name_for_ip(&peer);
                self.rx_progress = None;
                self.rx_done = true;
                for it in self.rx_files.iter_mut() {
                    it.received = it.size;
                    it.done = true;
                }
                self.rx_status = format!("接收完成：来自 {peer} 的 {count} 个文件");
                self.log(format!("接收完成：来自 {peer} 的 {count} 个文件"));
                if !self.rx_recorded {
                    self.rx_recorded = true;
                    let total: u64 = self.rx_history_files.iter().map(|f| f.size).sum();
                    self.add_history(HistoryEntry {
                        ts: now_unix(),
                        direction: "recv".into(),
                        peer,
                        count,
                        total,
                        status: "完成".into(),
                        files: self.rx_history_files.clone(),
                        note: String::new(),
                    });
                }
            }
            ReceiverEvent::Error(e) => {
                self.rx_progress = None;
                self.rx_error = Some(e.clone());
                self.log(format!("错误：{e}"));
                if self.pending.is_none() {
                    self.rx_status = format!("错误：{e}");
                }
                if self.rx_approved && !self.rx_recorded {
                    self.rx_recorded = true;
                    let total: u64 = self.rx_history_files.iter().map(|f| f.size).sum();
                    let count = self.rx_offer_count.max(self.rx_history_files.len());
                    self.add_history(HistoryEntry {
                        ts: now_unix(),
                        direction: "recv".into(),
                        peer: self.rx_peer.clone(),
                        count,
                        total,
                        status: "失败".into(),
                        files: self.rx_history_files.clone(),
                        note: e.clone(),
                    });
                }
            }
            ReceiverEvent::Status(s) => {
                self.rx_status = s;
            }
        }
    }

    fn answer_incoming(&mut self, allow: bool) {
        if let Some(p) = self.pending.take() {
            let _ = p.reply.send(allow);
            if allow {
                self.rx_status = "已允许，准备接收…".into();
                self.rx_started = Some(Instant::now());
                self.rx_error = None;
                self.rx_approved = true;
                self.log(format!("已允许 {} 发送文件", p.peer));
            } else {
                self.rx_status = "已拒绝".into();
                self.rx_files.clear();
                self.rx_progress = None;
                self.rx_started = None;
                self.rx_approved = false;
                self.rx_view = false;
                self.log(format!("已拒绝 {} 的发送请求", p.peer));
                if !self.rx_recorded {
                    self.rx_recorded = true;
                    self.add_history(HistoryEntry {
                        ts: now_unix(),
                        direction: "recv".into(),
                        peer: p.peer.clone(),
                        count: p.count,
                        total: p.total,
                        status: "已拒绝".into(),
                        files: Vec::new(),
                        note: "本机拒绝了请求".into(),
                    });
                }
            }
        }
    }

    // ------------------------------------------------------------ 发送

    fn send_start(&mut self, ui: &mut Ui<'_>, idx: usize) {
        if self.sending {
            return;
        }
        if self.files.is_empty() {
            self.send_status = "请先添加要发送的文件".into();
            return;
        }
        let Some(dev) = self.devices.get(idx).cloned() else { return };
        let Some(port) = dev.port else {
            self.send_status = "目标设备未广播端口".into();
            return;
        };
        let Ok(peer_ip) = dev.ip.parse::<Ipv4Addr>() else {
            self.send_status = "目标 IP 无效".into();
            return;
        };
        let Ok(local_ip) = self.local_ip.parse::<Ipv4Addr>() else {
            self.send_status = "本机 IP 无效（请在设置里修改）".into();
            return;
        };
        let files = self.files.clone();
        let display = self.device_name.clone();

        // 记录本次发送信息用于历史
        self.tx_peer = dev.name.clone();
        self.tx_files = files
            .iter()
            .map(|p| HistFile {
                name: p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| p.display().to_string()),
                size: std::fs::metadata(p).map(|m| m.len()).unwrap_or(0),
                path: p.display().to_string(),
            })
            .collect();
        self.tx_total = self.tx_files.iter().map(|f| f.size).sum();
        self.tx_recorded = false;

        let (ev_tx, ev_rx) = channel::<SendEvent>();
        let (ui_tx, ui_rx) = channel::<SendEvent>();
        let waker = ui.waker();
        std::thread::spawn(move || {
            while let Ok(ev) = ev_rx.recv() {
                let _ = ui_tx.send(ev);
                waker.wake();
            }
        });
        std::thread::spawn(move || {
            let res = hwshare_core::send_files(peer_ip, port, local_ip, &display, &files, Some(ev_tx.clone()));
            if let Err(e) = res {
                let _ = ev_tx.send(SendEvent::Error(format!("{e}")));
            }
        });

        self.send_rx = Some(ui_rx);
        self.sending = true;
        self.send_progress = None;
        self.send_status = format!("已向 {} 发起发送，等待对方确认…", dev.name);
        self.log(format!(
            "发送 {} 个文件到 {}（{}:{}）",
            self.files.len(),
            dev.name,
            dev.ip,
            port
        ));
    }

    fn poll_send(&mut self) {
        if let Some(rx) = self.send_rx.take() {
            loop {
                match rx.try_recv() {
                    Ok(ev) => match ev {
                        SendEvent::Status(s) => self.send_status = s,
                        SendEvent::Progress(got, tot) => {
                            self.send_progress = Some((got, tot));
                            self.send_status = format!("正在发送… {} / {}", human(got), human(tot));
                        }
                        SendEvent::Done => {
                            self.sending = false;
                            self.send_progress = None;
                            // 发送完成后自动清空待发送列表（发送提示也不常驻）
                            self.files.clear();
                            self.send_status.clear();
                            self.log("发送完成");
                            if !self.tx_recorded {
                                self.tx_recorded = true;
                                let count = self.tx_files.len();
                                let total = self.tx_total;
                                let peer = self.tx_peer.clone();
                                let files = self.tx_files.clone();
                                self.add_history(HistoryEntry {
                                    ts: now_unix(),
                                    direction: "send".into(),
                                    peer,
                                    count,
                                    total,
                                    status: "完成".into(),
                                    files,
                                    note: String::new(),
                                });
                            }
                        }
                        SendEvent::Error(e) => {
                            self.sending = false;
                            self.send_progress = None;
                            self.send_status = format!("发送失败：{e}");
                            self.log(format!("发送失败：{e}"));
                            if !self.tx_recorded {
                                self.tx_recorded = true;
                                let status = if e.contains("拒绝") {
                                    "已拒绝"
                                } else if e.contains("取消") {
                                    "已取消"
                                } else {
                                    "失败"
                                }
                                .to_string();
                                let count = self.tx_files.len();
                                let total = self.tx_total;
                                let peer = self.tx_peer.clone();
                                let files = self.tx_files.clone();
                                self.add_history(HistoryEntry {
                                    ts: now_unix(),
                                    direction: "send".into(),
                                    peer,
                                    count,
                                    total,
                                    status,
                                    files,
                                    note: e.clone(),
                                });
                            }
                        }
                    },
                    Err(TryRecvError::Empty) => {
                        self.send_rx = Some(rx);
                        break;
                    }
                    Err(TryRecvError::Disconnected) => {
                        self.sending = false;
                        self.send_rx = None;
                        break;
                    }
                }
            }
        }
    }

    fn poll_bg(&mut self) {
        self.poll_rx_events();
        self.poll_send();
    }

    // ------------------------------------------------------------ 页面：接收

    fn rx_receiving(&self) -> bool {
        self.rx_progress.is_some()
    }

    fn receive_page(&mut self, ui: &mut Ui<'_>) {
        ui.scroll().fill().w_fill().children(|ui| {
            ui.column().w_fill().gap(10).children(|ui| {
                ui.row().w_fill().justify_between().items_center().gap(10).children(|ui| {
                    ui.column().fill().gap(2).children(|ui| {
                        ui.heading(if self.rx_receiving() || self.pending.is_some() {
                            "正在接收文件"
                        } else if self.rx_done {
                            "接收完成"
                        } else {
                            "接收文件"
                        });
                        ui.text(format_args!("保存到：{}", self.save_dir_display()))
                            .text_sm()
                            .muted()
                            .truncate();
                    });
                    if !self.rx_receiving() && self.pending.is_none() {
                        if ui.button("返回发送").small().outline().clicked() {
                            self.rx_view = false;
                        }
                    }
                });

                // 空闲主视觉卡片
                let idle = self.rx_files.is_empty()
                    && !self.rx_receiving()
                    && self.pending.is_none()
                    && !self.rx_done
                    && self.received.is_empty();
                if idle {
                    ui.container(Style::default())
                        .w_fill()
                        .p(26)
                        .rounded_lg()
                        .bg_muted()
                        .children(|ui| {
                            ui.column().w_fill().items_center().gap(6).children(|ui| {
                                ui.container(Style::default())
                                    .p(12)
                                    .rounded_full()
                                    .bg_surface()
                                    .children(|ui| {
                                        ui.icon(IconName::Inbox).size(28);
                                    });
                                ui.title(&self.device_name);
                                ui.text(format_args!("UDID {} · {}", self.identity.udid, self.local_ip))
                                    .text_sm()
                                    .muted();
                                ui.text("在鸿蒙 PC 的「华为分享」里选择本设备即可发送到这里")
                                    .text_sm()
                                    .muted();
                            });
                        });
                }

                // 接收文件列表（LocalSend 风格：图标 + 文件名(大小) + 进度条 / 完成）
                let mut open_action: Option<ActionFile> = None;
                if !self.rx_files.is_empty() {
                    let items = self.rx_files.clone();
                    for item in &items {
                        let pct = if item.size > 0 {
                            (item.received as f64 / item.size as f64).clamp(0.0, 1.0)
                        } else {
                            1.0
                        };
                        ui.row().w_fill().gap(12).items_center().children(|ui| {
                            ui.container(Style::default())
                                .p(8)
                                .rounded_md()
                                .bg_muted()
                                .children(|ui| {
                                    ui.icon(file_icon(&item.name)).size(22);
                                });
                            ui.column().fill().gap(4).children(|ui| {
                                ui.row().w_fill().justify_between().items_center().gap(8).children(|ui| {
                                    ui.text(format_args!("{}（{}）", item.name, human(item.size)))
                                        .font_medium()
                                        .truncate();
                                    if item.done {
                                        ui.badge("完成").success();
                                    } else if item.received == 0 {
                                        ui.text("等待中").text_sm().muted();
                                    } else {
                                        ui.text(format_args!("{:.0}%", pct * 100.0)).text_sm().muted();
                                    }
                                });
                                if !item.done {
                                    ui.progress(pct).w_fill();
                                }
                            });
                            if item.done && !item.path.is_empty() {
                                if ui
                                    .button("")
                                    .icon(IconName::ExternalLink)
                                    .icon_only()
                                    .small()
                                    .ghost()
                                    .tooltip("打开")
                                    .clicked()
                                {
                                    open_action = Some(ActionFile {
                                        name: item.name.clone(),
                                        path: item.path.clone(),
                                    });
                                }
                            }
                        });
                    }
                } else if self.rx_receiving() && self.pending.is_none() {
                    ui.row().w_fill().gap(10).items_center().children(|ui| {
                        ui.spinner();
                        ui.text("正在建立连接，等待文件数据…").text_sm().muted();
                    });
                }

                if let Some(f) = open_action {
                    self.action_target = Some(ActionTarget { files: vec![f] });
                }

                // 总进度卡片
                if let Some((got, tot)) = self.rx_progress {
                    let frac = if tot > 0 { (got as f64 / tot as f64).clamp(0.0, 1.0) } else { 0.0 };
                    let elapsed = self.rx_started.map(|t| t.elapsed().as_secs()).unwrap_or(0);
                    ui.container(Style::default())
                        .w_fill()
                        .p(12)
                        .rounded_md()
                        .bg_muted()
                        .children(|ui| {
                            ui.column().w_fill().gap(8).children(|ui| {
                                ui.row().w_fill().justify_between().items_center().children(|ui| {
                                    ui.text(format_args!("总进度 ({:02}:{:02})", elapsed / 60, elapsed % 60))
                                        .font_medium();
                                    ui.text(format_args!("{} / {}", human(got), human(tot)))
                                        .text_sm()
                                        .muted();
                                });
                                ui.progress(frac).w_fill();
                            });
                        });
                }

                if let Some(err) = &self.rx_error {
                    ui.alert(format_args!("接收失败：{err}")).danger();
                }

                // 最近接收（当前批为空时展示历史）
                if self.rx_files.is_empty() && !self.received.is_empty() {
                    ui.separator();
                    ui.text("最近接收").text_sm().muted().font_medium();
                    let list: Vec<ReceivedFile> = self.received.iter().rev().take(20).cloned().collect();
                    let mut recv_open: Option<ActionFile> = None;
                    for f in &list {
                        ui.row().w_fill().gap(10).items_center().children(|ui| {
                            ui.container(Style::default())
                                .p(8)
                                .rounded_md()
                                .bg_muted()
                                .children(|ui| {
                                    ui.icon(file_icon(&f.name)).size(20);
                                });
                            ui.column().fill().gap(1).children(|ui| {
                                ui.text(format_args!("{}（{}）", f.name, human(f.size)))
                                    .font_medium()
                                    .truncate();
                                ui.text(&f.path).text_sm().muted().truncate();
                            });
                            ui.badge("完成").success();
                            if ui
                                .button("")
                                .icon(IconName::ExternalLink)
                                .icon_only()
                                .small()
                                .ghost()
                                .tooltip("打开")
                                .clicked()
                            {
                                recv_open = Some(ActionFile {
                                    name: f.name.clone(),
                                    path: f.path.clone(),
                                });
                            }
                        });
                    }
                    if let Some(f) = recv_open {
                        self.action_target = Some(ActionTarget { files: vec![f] });
                    }
                }
            });
        });
    }

    // ------------------------------------------------------------ 页面：发送

    fn send_page(&mut self, ui: &mut Ui<'_>) {
        ui.scroll().fill().w_fill().children(|ui| {
            ui.column().w_fill().gap(10).children(|ui| {
                // 拖拽 / 点击选择区域
                let hover = ui.files_hovering();
                let t = ui.theme();
                let (card_bg, hover_bg, active_bg) = (t.muted, t.surface, t.secondary);
                let card = ui
                    .container(Style::default())
                    .w_fill()
                    .p(18)
                    .rounded_lg()
                    .bg_muted()
                    .hover(move |s| s.bg(hover_bg))
                    .active(move |s| s.bg(active_bg));
                let card = if hover { card.bg(card_bg).bordered() } else { card };
                let (_, resp) = card.children_with_response(|ui| {
                    ui.column().w_fill().items_center().gap(4).children(|ui| {
                        ui.container(Style::default())
                            .p(8)
                            .rounded_full()
                            .bg_surface()
                            .children(|ui| {
                                ui.icon(IconName::FilePlus).size(24);
                            });
                        ui.text("选择要发送的文件").font_medium();
                        ui.text(if cfg!(target_os = "android") {
                            "点击选择文件"
                        } else {
                            "点击选择，或把文件拖到这里"
                        })
                        .text_sm()
                        .muted();
                    });
                });
                if resp.clicked() {
                    if cfg!(target_os = "android") {
                        call_pick();
                    } else {
                        ui.show_file_dialog("send-files", FileDialog::open_files().title("选择要发送的文件"));
                    }
                }
                if let Some(paths) = ui.file_dialog_result("send-files") {
                    self.add_files(paths.iter().cloned());
                }
                let dropped: Vec<PathBuf> = ui.dropped_files().to_vec();
                if !dropped.is_empty() {
                    self.add_files(dropped);
                }

                // 待发送文件列表
                if !self.files.is_empty() {
                    ui.row().w_fill().justify_between().items_center().children(|ui| {
                        ui.text(format_args!("待发送（{} 个）", self.files.len()))
                            .text_sm()
                            .muted()
                            .font_medium();
                        if ui.button("清空").small().ghost().clicked() {
                            self.files.clear();
                            self.send_status.clear();
                            self.send_progress = None;
                        }
                    });
                    let mut remove: Option<usize> = None;
                    let snapshot: Vec<(PathBuf, String, u64)> = self
                        .files
                        .iter()
                        .map(|p| {
                            let name = p
                                .file_name()
                                .map(|s| s.to_string_lossy().into_owned())
                                .unwrap_or_else(|| p.display().to_string());
                            let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                            (p.clone(), name, size)
                        })
                        .collect();
                    for (i, (_, name, size)) in snapshot.iter().enumerate() {
                        ui.row().w_fill().gap(10).items_center().children(|ui| {
                            ui.container(Style::default())
                                .p(8)
                                .rounded_md()
                                .bg_muted()
                                .children(|ui| {
                                    ui.icon(file_icon(name)).size(20);
                                });
                            ui.column().fill().gap(1).children(|ui| {
                                ui.text(name).font_medium().truncate();
                                ui.text(human(*size)).text_sm().muted();
                            });
                            if ui.button("").icon(IconName::Close).icon_only().small().ghost().tooltip("移除").clicked() {
                                remove = Some(i);
                            }
                        });
                    }
                    if let Some(i) = remove {
                        self.files.remove(i);
                    }
                }

                // 附近设备
                ui.row().w_fill().justify_between().items_center().children(|ui| {
                    ui.text("附近设备").text_sm().muted().font_medium();
                    if ui.button("刷新").small().icon(IconName::Refresh).ghost().clicked() {
                        self.trigger_discovery();
                        self.log("发送发现请求…");
                    }
                });
                if self.devices.is_empty() {
                    ui.empty("没有发现设备")
                        .icon(IconName::Search)
                        .description("确保同一 Wi-Fi，并在鸿蒙 PC 上打开「华为分享」发送面板");
                } else {
                    let mut clicked: Option<usize> = None;
                    for i in 0..self.devices.len() {
                        let d = self.devices[i].clone();
                        let t = ui.theme();
                        let hover_bg = t.muted;
                        let active_bg = t.secondary;
                        let muted_fg = t.muted_foreground;
                        let (_, resp) = ui
                            .container(Style::default())
                            .w_fill()
                            .p(8)
                            .rounded_md()
                            .hover(move |s| s.bg(hover_bg))
                            .active(move |s| s.bg(active_bg))
                            .children_with_response(|ui| {
                                ui.row().w_fill().gap(10).items_center().children(|ui| {
                                    ui.container(Style::default())
                                        .p(8)
                                        .rounded_full()
                                        .bg_muted()
                                        .children(|ui| {
                                            ui.icon(device_icon(&d)).size(20);
                                        });
                                    ui.column().fill().gap(1).children(|ui| {
                                        ui.text(&d.name).font_medium().truncate();
                                        ui.text(d.kind_label()).text_sm().muted();
                                    });
                                    ui.icon(IconName::ChevronRight).size(16).text_color(muted_fg);
                                });
                            });
                        if resp.clicked() {
                            clicked = Some(i);
                        }
                    }
                    if let Some(i) = clicked {
                        self.send_start(ui, i);
                    }
                    if !self.files.is_empty() && !self.sending && self.send_status.is_empty() {
                        ui.text("点击上面的设备即可发送").text_sm().muted();
                    }
                }

                // 发送状态 / 进度
                if self.sending || !self.send_status.is_empty() || self.send_progress.is_some() {
                    ui.container(Style::default())
                        .w_fill()
                        .p(12)
                        .rounded_md()
                        .bg_muted()
                        .children(|ui| {
                            ui.column().w_fill().gap(6).children(|ui| {
                                ui.row().w_fill().items_center().gap(8).children(|ui| {
                                    if self.sending {
                                        ui.spinner();
                                    } else if self.send_status.contains("完成") {
                                        ui.icon(IconName::Check).size(16);
                                    }
                                    ui.text(&self.send_status).text_sm().truncate();
                                });
                                if let Some((got, tot)) = self.send_progress {
                                    let frac = if tot > 0 { (got as f64 / tot as f64).clamp(0.0, 1.0) } else { 0.0 };
                                    ui.progress(frac).w_fill();
                                }
                            });
                        });
                }
            });
        });
    }

    // ------------------------------------------------------------ 页面：历史

    fn history_page(&mut self, ui: &mut Ui<'_>) {
        ui.column().fill().w_fill().gap(10).children(|ui| {
            if self.history.is_empty() {
                ui.empty("暂无历史记录")
                    .icon(IconName::History)
                    .description("收发的文件会记录在这里");
                return;
            }
            let entries: Vec<HistoryEntry> = self.history.iter().rev().cloned().collect();
            let save_dir = self.save_dir.clone();
            let mut hist_open: Option<Vec<ActionFile>> = None;
            ui.scroll().fill().w_fill().children(|ui| {
                ui.column().w_fill().gap(4).children(|ui| {
                    for e in &entries {
                        let is_recv = e.direction == "recv";
                        let entry_files: Vec<ActionFile> = e
                            .files
                            .iter()
                            .map(|f| {
                                let p = if !f.path.is_empty() {
                                    f.path.clone()
                                } else if is_recv {
                                    PathBuf::from(&save_dir).join(&f.name).display().to_string()
                                } else {
                                    String::new()
                                };
                                ActionFile { name: f.name.clone(), path: p }
                            })
                            .filter(|f| !f.path.is_empty())
                            .collect();
                        ui.row().w_fill().gap(10).items_center().children(|ui| {
                            ui.container(Style::default())
                                .p(8)
                                .rounded_full()
                                .bg_muted()
                                .children(|ui| {
                                    ui.icon(if is_recv {
                                        IconName::ArrowDownLeft
                                    } else {
                                        IconName::ArrowUpRight
                                    })
                                    .size(20);
                                });
                            ui.column().fill().gap(2).children(|ui| {
                                ui.row().w_fill().justify_between().items_center().gap(8).children(|ui| {
                                    ui.text(format_args!(
                                        "{} {}",
                                        if is_recv { "来自" } else { "发送到" },
                                        e.peer
                                    ))
                                    .font_medium()
                                    .truncate();
                                    match e.status.as_str() {
                                        "完成" => {
                                            ui.badge("完成").success();
                                        }
                                        "已拒绝" => {
                                            ui.badge("已拒绝").warning();
                                        }
                                        "已取消" => {
                                            ui.badge("已取消").warning();
                                        }
                                        _ => {
                                            ui.badge("失败").danger();
                                        }
                                    }
                                });
                                ui.text(format_args!(
                                    "{} · {} 个文件 · {}",
                                    fmt_time(e.ts),
                                    e.count.max(e.files.len()),
                                    human(e.total)
                                ))
                                .text_sm()
                                .muted();
                                if !e.note.is_empty() && e.status != "完成" {
                                    ui.text(&e.note).text_sm().muted().truncate();
                                }
                                if !e.files.is_empty() {
                                    let names: Vec<String> = e
                                        .files
                                        .iter()
                                        .take(3)
                                        .map(|f| format!("{}（{}）", f.name, human(f.size)))
                                        .collect();
                                    let more = if e.files.len() > 3 {
                                        format!(" 等 {} 个", e.files.len())
                                    } else {
                                        String::new()
                                    };
                                    ui.text(format_args!("{}{}", names.join("、"), more))
                                        .text_sm()
                                        .muted()
                                        .truncate();
                                }
                            });
                            if !entry_files.is_empty() {
                                if ui
                                    .button("")
                                    .icon(IconName::ExternalLink)
                                    .icon_only()
                                    .small()
                                    .ghost()
                                    .tooltip("打开")
                                    .clicked()
                                {
                                    hist_open = Some(entry_files.clone());
                                }
                            }
                        });
                    }
                });
            });
            if let Some(files) = hist_open {
                self.action_target = Some(ActionTarget { files });
            }
        });
    }

    // ------------------------------------------------------------ 页面：设置

    fn settings_page(&mut self, ui: &mut Ui<'_>) {
        ui.scroll().fill().w_fill().children(|ui| {
            ui.column().w_fill().gap(12).children(|ui| {
                ui.container(Style::default())
                    .w_fill()
                    .p(14)
                    .rounded_lg()
                    .bg_muted()
                    .children(|ui| {
                        ui.column().w_fill().gap(8).children(|ui| {
                            ui.text("设备名称").text_sm().muted();
                            ui.text_input(&mut self.device_name).placeholder("显示给对端的名字");

                            ui.text("保存目录").text_sm().muted();
                            if cfg!(target_os = "android") {
                                ui.text("下载/hwshare-recv（系统「下载」目录，可在文件管理器里查看）")
                                    .text_sm();
                            } else {
                                ui.row().w_fill().gap(8).items_center().children(|ui| {
                                    ui.text_input(&mut self.save_dir).placeholder("接收文件的保存目录（默认下载目录）").w_fill();
                                    if ui.button("选择…").small().clicked() {
                                        ui.show_file_dialog("save-dir", FileDialog::open_folder().title("选择保存目录"));
                                    }
                                });
                                if let Some(paths) = ui.file_dialog_result("save-dir") {
                                    if let Some(p) = paths.first() {
                                        self.save_dir = p.display().to_string();
                                    }
                                }
                            }

                            ui.text("TCP 端口").text_sm().muted();
                            ui.number_input(&mut self.tcp_port, 1024..=65535);

                            ui.text("本机 IP").text_sm().muted();
                            ui.text_input(&mut self.local_ip).placeholder("192.168.x.x");

                            ui.text("广播地址").text_sm().muted();
                            ui.text_input(&mut self.bcast).placeholder("255.255.255.255");

                            ui.text("单播目标（可选）").text_sm().muted();
                            ui.text_input(&mut self.peer_ip).placeholder("指定设备 IP，如 192.168.1.117");
                        });
                    });

                ui.row().w_fill().gap(8).children(|ui| {
                    if ui.button("应用并重启广播").primary().w_fill().clicked() {
                        save_ui_settings(&UiSettings {
                            device_name: Some(self.device_name.clone()),
                        });
                        self.start_service(ui);
                    }
                    if ui.button("重新发现").outline().w_fill().clicked() {
                        self.trigger_discovery();
                        self.log("发送发现请求…");
                    }
                });

                ui.container(Style::default())
                    .w_fill()
                    .p(14)
                    .rounded_lg()
                    .bg_muted()
                    .children(|ui| {
                        ui.column().w_fill().gap(3).children(|ui| {
                            ui.text("设备身份").font_medium();
                            ui.text(format_args!("UDID：{}", self.identity.udid))
                                .text_sm()
                                .mono()
                                .muted()
                                .selectable();
                            ui.text(format_args!("密钥：{}", self.identity.key_path))
                                .text_sm()
                                .mono()
                                .muted()
                                .selectable();
                        });
                    });

                ui.container(Style::default())
                    .w_fill()
                    .p(12)
                    .rounded_lg()
                    .bg_muted()
                    .children(|ui| {
                        ui.column().w_fill().gap(6).children(|ui| {
                            ui.row().w_fill().justify_between().items_center().children(|ui| {
                                ui.text(format_args!("完整日志（{} 行）", self.logs.len())).font_medium();
                                ui.row().gap(6).items_center().children(|ui| {
                                    let copied = self
                                        .log_copied_at
                                        .map(|t| t.elapsed() < Duration::from_secs(2))
                                        .unwrap_or(false);
                                    if copied {
                                        ui.badge("已复制").success();
                                    }
                                    if ui
                                        .button("复制日志")
                                        .small()
                                        .icon(IconName::Copy)
                                        .outline()
                                        .clicked()
                                    {
                                        let text = self.logs.join("\n");
                                        ui.copy_text(text);
                                        self.log_copied_at = Some(Instant::now());
                                    }
                                });
                            });
                            ui.text(format_args!("日志文件：{}", log_file_path().display()))
                                .text_sm()
                                .muted()
                                .truncate();
                            if self.logs.is_empty() {
                                ui.text("暂无日志").text_sm().muted();
                            } else {
                                ui.scroll().w_fill().h(260).children(|ui| {
                                    ui.column().w_fill().gap(1).children(|ui| {
                                        for line in &self.logs {
                                            ui.text(line).text_sm().mono().muted().selectable();
                                        }
                                    });
                                });
                            }
                        });
                    });
            });
        });
    }

    // ------------------------------------------------------------ 弹窗

    fn file_action_dialog(&mut self, ui: &mut Ui<'_>) {
        if self.action_target.is_none() {
            return;
        }
        if !ui.is_dialog_open("file-actions") {
            ui.open_dialog("file-actions");
        }
        if let Some(target) = self.action_target.clone() {
            let mut close = false;
            let mut invoke: Option<(String, String, String)> = None;
            ui.dialog("file-actions").title("文件操作").children(|ui| {
                ui.column().w_fill().gap(10).children(|ui| {
                    for f in &target.files {
                        ui.column().w_fill().gap(4).children(|ui| {
                            ui.row().w_fill().gap(8).items_center().children(|ui| {
                                ui.container(Style::default())
                                    .p(6)
                                    .rounded_md()
                                    .bg_muted()
                                    .children(|ui| {
                                        ui.icon(file_icon(&f.name)).size(18);
                                    });
                                ui.column().fill().gap(1).children(|ui| {
                                    ui.text(&f.name).font_medium().truncate();
                                    if !f.path.is_empty() {
                                        ui.text(&f.path).text_sm().muted().truncate();
                                    }
                                });
                            });
                            ui.row().w_fill().gap(6).children(|ui| {
                                if ui.button("打开").small().primary().clicked() {
                                    invoke = Some(("open".into(), f.path.clone(), f.name.clone()));
                                }
                                if cfg!(target_os = "android") && ui.button("分享").small().outline().clicked() {
                                    invoke = Some(("share".into(), f.path.clone(), f.name.clone()));
                                }
                                if ui.button("打开所在文件夹").small().outline().clicked() {
                                    invoke = Some(("reveal".into(), f.path.clone(), f.name.clone()));
                                }
                            });
                            ui.separator();
                        });
                    }
                    ui.row().w_fill().justify_end().children(|ui| {
                        if ui.button("关闭").clicked() {
                            close = true;
                        }
                    });
                });
            });
            if ui.dialog_dismissed("file-actions") {
                close = true;
            }
            if let Some((action, path, name)) = invoke {
                if !path.is_empty() {
                    perform_file_action(&action, &path, &name);
                }
                close = true;
            }
            if close {
                ui.close_dialog("file-actions");
                self.action_target = None;
            }
        }
    }

    fn incoming_dialog(&mut self, ui: &mut Ui<'_>) {
        if self.pending.is_some() && !ui.is_dialog_open("incoming") {
            ui.open_dialog("incoming");
        }
        if let Some(p) = &self.pending {
            let title = format_args!("{} 想向你发送文件", p.peer).to_string();
            let desc = format_args!("{} 个文件，共 {}", p.count, human(p.total)).to_string();
            let confirmed = ui
                .alert_dialog("incoming", title)
                .description(desc)
                .cancel("拒绝")
                .confirm("允许")
                .confirmed();
            if confirmed {
                self.answer_incoming(true);
            } else if !ui.is_dialog_open("incoming") {
                self.answer_incoming(false);
            }
        }
    }
}

impl App for HwShareApp {
    fn ui(&mut self, ui: &mut Ui<'_>) {
        {
            let mut w = waker_slot().lock().unwrap();
            if w.is_none() {
                *w = Some(ui.waker());
            }
        }
        // Android：轮询 Java 侧写入的 token（文件选择器/系统分享完成）
        #[cfg(target_os = "android")]
        {
            ui.request_repaint_after(Duration::from_millis(300));
            self.sync_android_log();
            let tok = read_pick_token();
            if !tok.is_empty() && tok != self.last_pick_token {
                self.last_pick_token = tok;
                let files = android_shared_files();
                consume_pick_markers();
                if !files.is_empty() {
                    self.add_files(files);
                    self.view = View::Main;
                    self.rx_view = false;
                } else {
                    self.log("Android 选择/分享未得到文件（详情见 [android] 日志）");
                }
            }
        }
        // 返回手势 / Esc：二级页面回到主界面
        if (ui.back_pressed() || ui.key_pressed(Key::Escape))
            && self.view != View::Main
            && !ui.is_dialog_open("incoming")
            && !ui.is_dialog_open("file-actions")
        {
            self.view = View::Main;
        }
        let incoming: Vec<PathBuf> = {
            let mut g = incoming_slot().lock().unwrap();
            g.drain(..).collect()
        };
        if !incoming.is_empty() {
            self.add_files(incoming);
            self.view = View::Main;
            self.rx_view = false;
        }
        self.poll_bg();
        if !self.started {
            self.started = true;
            self.start_service(ui);
        }
        // 周期触发发现请求（能收到对端广播或回应）
        if self.rx_on && self.last_discover.elapsed() > Duration::from_secs(2) {
            self.last_discover = Instant::now();
            self.trigger_discovery();
        }
        if self.rx_progress.is_some() || self.sending || self.pending.is_some() {
            ui.request_repaint_after(Duration::from_millis(300));
        }
        if self.log_copied_at.map(|t| t.elapsed() < Duration::from_secs(2)).unwrap_or(false) {
            ui.request_repaint_after(Duration::from_millis(250));
        }
        // 收到传输请求：把窗口拉到最前并让 Dock/任务栏提醒
        if self.focus_pending {
            self.focus_pending = false;
            ui.focus_window();
        }
        if self.pending.is_some() {
            ui.request_attention(Attention::Critical);
        }
        // 二级页面时让 Android 返回手势交给我们处理
        let want_back = self.view != View::Main;
        if want_back != self.back_intercept_sent {
            self.back_intercept_sent = want_back;
            call_back_intercept(want_back);
        }
        // 页面切换动效（0.22s ease-out：淡入 + 轻微上移）
        let view_key = match (self.view, self.rx_view) {
            (View::Main, false) => 0u8,
            (View::Main, true) => 1,
            (View::History, _) => 2,
            (View::Settings, _) => 3,
        };
        if view_key != self.last_view_key {
            self.last_view_key = view_key;
            self.view_changed_at = Instant::now();
        }
        let page_t = (self.view_changed_at.elapsed().as_secs_f32() / 0.22).clamp(0.0, 1.0);
        let page_ease = 1.0 - (1.0 - page_t).powi(3);
        if page_t < 1.0 {
            ui.request_repaint_after(Duration::from_millis(16));
        }

        ui.column().fill().w_fill().h_fill().children(|ui| {
            // 顶部栏：主界面大标题 + 右上角 历史 / 设置；子页面返回箭头
            ui.container(Style::default()).w_fill().px(20).pt(14).pb(6).children(|ui| {
                match self.view {
                    View::Main => {
                        ui.row().w_fill().items_center().justify_between().children(|ui| {
                            ui.title("华为互传").font_bold();
                            ui.row().gap(2).items_center().children(|ui| {
                                if ui
                                    .button("")
                                    .icon(IconName::History)
                                    .icon_only()
                                    .ghost()
                                    .tooltip("历史记录")
                                    .clicked()
                                {
                                    self.view = View::History;
                                }
                                if ui
                                    .button("")
                                    .icon(IconName::Gear)
                                    .icon_only()
                                    .ghost()
                                    .tooltip("设置")
                                    .clicked()
                                {
                                    self.view = View::Settings;
                                }
                            });
                        });
                    }
                    View::History => {
                        ui.row().w_fill().items_center().justify_between().children(|ui| {
                            ui.row().gap(4).items_center().children(|ui| {
                                if ui
                                    .button("")
                                    .icon(IconName::ArrowLeft)
                                    .icon_only()
                                    .ghost()
                                    .tooltip("返回")
                                    .clicked()
                                {
                                    self.view = View::Main;
                                }
                                ui.title("历史记录").font_bold();
                            });
                            if !self.history.is_empty() && ui.button("清空").small().ghost().clicked() {
                                self.history.clear();
                                save_history(&self.history);
                            }
                        });
                    }
                    View::Settings => {
                        ui.row().w_fill().items_center().children(|ui| {
                            ui.row().gap(4).items_center().children(|ui| {
                                if ui
                                    .button("")
                                    .icon(IconName::ArrowLeft)
                                    .icon_only()
                                    .ghost()
                                    .tooltip("返回")
                                    .clicked()
                                {
                                    self.view = View::Main;
                                }
                                ui.title("设置").font_bold();
                            });
                        });
                    }
                }
            });

            // 主内容区（切换动效）
            ui.container(Style::default())
                .fill()
                .w_fill()
                .px(20)
                .py(6)
                .opacity(0.15 + 0.85 * page_ease)
                .offset(0.0, (1.0 - page_ease) * 10.0)
                .children(|ui| match self.view {
                View::Main => {
                    if self.rx_view {
                        self.receive_page(ui);
                    } else {
                        self.send_page(ui);
                    }
                }
                View::History => self.history_page(ui),
                View::Settings => self.settings_page(ui),
            });

            // 弹窗：收到文件请求 / 文件操作（覆盖在页面之上）
            self.incoming_dialog(ui);
            self.file_action_dialog(ui);
        });
    }
}

fn file_icon(name: &str) -> IconName {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "heic" | "svg" => IconName::FileImage,
        "mp4" | "mov" | "mkv" | "avi" | "webm" | "flv" => IconName::FileVideo,
        "mp3" | "wav" | "flac" | "aac" | "m4a" | "ogg" => IconName::FileAudio,
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" => IconName::FileArchive,
        "pdf" | "txt" | "md" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "rtf" => {
            IconName::FileText
        }
        "rs" | "py" | "js" | "ts" | "c" | "h" | "cpp" | "go" | "java" | "kt" | "swift" | "sh"
        | "json" | "yml" | "yaml" | "toml" | "xml" | "html" | "css" => IconName::FileCode,
        _ => IconName::File,
    }
}

fn device_icon(d: &Device) -> IconName {
    match d.kind_label() {
        "电脑" => IconName::Laptop,
        "手机" => IconName::Smartphone,
        "平板" => IconName::Tablet,
        _ => IconName::Monitor,
    }
}

fn human(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else if n < 1024 * 1024 * 1024 {
        format!("{:.1} MB", n as f64 / 1048576.0)
    } else {
        format!("{:.2} GB", n as f64 / 1073741824.0)
    }
}

fn default_device_name() -> String {
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "hwshare".into());
    format!("{user}-hwshare")
}

#[cfg(target_os = "android")]
fn consume_pick_markers() {
    let dir = "/data/user/0/dev.hwshare.app/cache/hwshare_shared";
    let _ = std::fs::remove_file(format!("{dir}/list.txt"));
    let _ = std::fs::remove_file(format!("{dir}/token.txt"));
}

fn log_file_path() -> PathBuf {
    #[cfg(target_os = "android")]
    {
        return PathBuf::from("/data/user/0/dev.hwshare.app/files/hwshare.log");
    }
    #[cfg(not(target_os = "android"))]
    {
        home_dir().join(".config/hwpc-share/hwshare.log")
    }
}

fn android_log_path() -> PathBuf {
    PathBuf::from("/data/user/0/dev.hwshare.app/cache/hwshare_shared/android.log")
}

fn read_pick_token() -> String {
    #[cfg(target_os = "android")]
    {
        return std::fs::read_to_string("/data/user/0/dev.hwshare.app/cache/hwshare_shared/token.txt")
            .unwrap_or_default();
    }
    #[cfg(not(target_os = "android"))]
    {
        String::new()
    }
}

fn default_save_dir() -> String {
    #[cfg(target_os = "android")]
    {
        return "/data/user/0/dev.hwshare.app/files/hwshare-recv".to_string();
    }
    #[cfg(not(target_os = "android"))]
    {
        return home_dir().join("Downloads").display().to_string();
    }
}

/// MD 风格主题（华为蓝强调色）
fn md_themes() -> (Theme, Theme) {
    let light = Theme::light()
        .with_base_color(BaseColor::Neutral)
        .with_accent(Color::hex(0x0a59f7))
        .with_radius(12);
    let dark = Theme::dark()
        .with_base_color(BaseColor::Neutral)
        .with_accent(Color::hex(0x4d9fff))
        .with_radius(12);
    (light, dark)
}

/// 桌面端入口（macos/ 的 main 调用）：initial_files 可来自命令行/系统分享
#[cfg(not(target_os = "android"))]
pub fn run_desktop_with(initial_files: Vec<PathBuf>) -> Result<(), cpui::Error> {
    let (light, dark) = md_themes();
    let options = Options::new("华为互传")
        .size(760, 780)
        .min_size(380, 560)
        .locale(Locale::zh_cn())
        .themes(light, dark);
    cpui::run(options, HwShareApp::new(initial_files))
}

#[cfg(not(target_os = "android"))]
pub fn run_desktop() -> Result<(), cpui::Error> {
    run_desktop_with(Vec::new())
}

#[cfg(target_os = "android")]
#[allow(improper_ctypes_definitions)]
#[no_mangle]
pub extern "C" fn android_main(android: cpui::AndroidApp) {
    let initial = android_shared_files();
    // 只消费一次：清掉 marker，避免下次启动又出现上次的文件
    consume_pick_markers();
    // 平台 hook：通知 / 文件选择器 / 文件操作 / 接收后导出
    {
        let vm_addr = android.vm_as_ptr() as usize;
        let act_addr = android.activity_as_ptr() as usize;
        set_foreground_hook(move |peer, count, total| {
            let msg = format!("{peer} 想向你发送 {count} 个文件（{}）", human(total));
            android_notify(vm_addr, act_addr, &msg);
        });
        set_pick_hook(move || android_pick(vm_addr, act_addr));
        set_action_hook(move |action, path, name| {
            android_file_action(vm_addr, act_addr, action, path, name);
        });
        set_saved_hook(move |path, name| {
            android_export(vm_addr, act_addr, path, name);
        });
        set_back_hook(move |on| android_back_intercept(vm_addr, act_addr, on));
    }
    let (light, dark) = md_themes();
    let options = Options::new("华为互传").locale(Locale::zh_cn()).themes(light, dark);
    if let Err(error) = cpui::run(android, options, HwShareApp::new(initial)) {
        eprintln!("hwshare: {error}");
    }
}

#[cfg(target_os = "android")]
fn android_pick(vm_addr: usize, act_addr: usize) {
    use jni::objects::JObject;
    use jni::{jni_sig, jni_str, JavaVM};
    let vm = unsafe { JavaVM::from_raw(vm_addr as *mut _) };
    let _ = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        env.with_local_frame(8, |env| {
            let activity = unsafe { JObject::from_raw(env, act_addr as *mut _) };
            env.call_method(activity, jni_str!("hwsharePickFiles"), jni_sig!("()V"), &[])?;
            Ok(())
        })
    });
}

#[cfg(target_os = "android")]
fn android_export(vm_addr: usize, act_addr: usize, path: &str, name: &str) {
    use jni::objects::{JObject, JValue};
    use jni::{jni_sig, jni_str, JavaVM};
    let vm = unsafe { JavaVM::from_raw(vm_addr as *mut _) };
    let _ = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        env.with_local_frame(8, |env| {
            let activity = unsafe { JObject::from_raw(env, act_addr as *mut _) };
            let jp = env.new_string(path)?;
            let jn = env.new_string(name)?;
            env.call_method(
                activity,
                jni_str!("hwshareExportFile"),
                jni_sig!("(Ljava/lang/String;Ljava/lang/String;)V"),
                &[JValue::Object(&jp), JValue::Object(&jn)],
            )?;
            Ok(())
        })
    });
}

#[cfg(target_os = "android")]
fn android_file_action(vm_addr: usize, act_addr: usize, action: &str, path: &str, name: &str) {
    use jni::objects::{JObject, JValue};
    use jni::{jni_sig, jni_str, JavaVM};
    let vm = unsafe { JavaVM::from_raw(vm_addr as *mut _) };
    let _ = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        env.with_local_frame(8, |env| {
            let activity = unsafe { JObject::from_raw(env, act_addr as *mut _) };
            let ja = env.new_string(action)?;
            let jp = env.new_string(path)?;
            let jn = env.new_string(name)?;
            env.call_method(
                activity,
                jni_str!("hwshareFileAction"),
                jni_sig!("(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"),
                &[JValue::Object(&ja), JValue::Object(&jp), JValue::Object(&jn)],
            )?;
            Ok(())
        })
    });
}

#[cfg(target_os = "android")]
fn android_back_intercept(vm_addr: usize, act_addr: usize, on: bool) {
    use jni::objects::{JObject, JValue};
    use jni::{jni_sig, jni_str, JavaVM};
    let vm = unsafe { JavaVM::from_raw(vm_addr as *mut _) };
    let _ = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        env.with_local_frame(8, |env| {
            let activity = unsafe { JObject::from_raw(env, act_addr as *mut _) };
            env.call_method(
                activity,
                jni_str!("hwshareSetBackIntercept"),
                jni_sig!("(Z)V"),
                &[JValue::Bool(on)],
            )?;
            Ok(())
        })
    });
}

#[cfg(target_os = "android")]
fn android_notify(vm_addr: usize, act_addr: usize, msg: &str) {
    use jni::objects::{JObject, JValue};
    use jni::{jni_sig, jni_str, JavaVM};
    // SAFETY: vm/activity pointers 来自 android-activity，进程存活期间有效；
    // 该 hook 在 UI 线程（主线程）调用。
    let vm = unsafe { JavaVM::from_raw(vm_addr as *mut _) };
    let _ = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        env.with_local_frame(8, |env| {
            let activity = unsafe { JObject::from_raw(env, act_addr as *mut _) };
            let jmsg = env.new_string(msg)?;
            env.call_method(
                activity,
                jni_str!("hwshareIncoming"),
                jni_sig!("(Ljava/lang/String;)V"),
                &[JValue::Object(&jmsg)],
            )?;
            Ok(())
        })
    });
}

/// Android：读取由 CpuiActivity 拷贝到私有目录的分享文件（list.txt 列出文件名）
#[cfg(target_os = "android")]
fn android_shared_files() -> Vec<PathBuf> {
    let dir = PathBuf::from("/data/user/0/dev.hwshare.app/cache/hwshare_shared");
    let mut out = Vec::new();
    if let Ok(list) = std::fs::read_to_string(dir.join("list.txt")) {
        for name in list.lines() {
            let name = name.trim();
            if !name.is_empty() {
                let p = dir.join(name);
                if p.is_file() {
                    out.push(p);
                }
            }
        }
    }
    out
}
