//! Windows 平台入口：启动 CPUI 窗口；命令行/文件关联传入的文件路径作为待发送文件。
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

fn argv_files() -> Vec<PathBuf> {
    std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .collect()
}

fn main() -> Result<(), cpui::Error> {
    let files = argv_files();
    hwshare_ui::run_desktop_with(files)
}
