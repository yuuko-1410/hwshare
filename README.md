# hwshare —— 华为互传 (iShare) 的 Rust + CPUI 跨平台应用

用 Rust 实现的华为分享 / 华为互传（iShare）协议栈，界面使用 CPU 渲染的即时模式 UI 框架 **CPUI 0.3**，当前支持 **macOS + Android**。

目录采用 Flutter 风格分层：**共享协议在 `core/`、共享界面在 `lib/`，平台入口与打包在各自平台目录**。

```text
hwshare/
├── Cargo.toml              # Cargo workspace（core / lib / macos）
├── core/                   # hwshare-core：协议核心
│                           #   CoAP 发现(UDP 5684)、持久 RSA-2048 身份、
│                           #   iShare 认证/加密/通道、DFile 批量收发
├── lib/                    # hwshare-ui：共享 CPUI 界面
│                           #   桌面编译为 rlib，Android 编译为 cdylib（导出 android_main）
├── macos/                  # macOS 平台目录：main.rs 入口、Info.plist、make-app.sh
├── android/                # Android 平台目录：Gradle + cargo-ndk + CpuiActivity.java
├── run_macos.sh            # 直接 cargo run 启动桌面版
└── README.md
```

## 功能

- **打开即广播**：启动自动运行接收服务（CoAP/UDP 5684 广告 + TCP 监听），附近鸿蒙 PC / 华为手机的「华为分享」里会出现本机
- **随机可爱设备名**：首次启动生成中文名（如「善良的西兰花」「快乐的熊猫」），持久化到 `ui-settings.json`，设置里可改
- **设备列表按类型显示**：电脑（笔记本图标）/ 手机 / 平板；鸿蒙 PC（`typeEx=2607`）与手机（`type=14`）均能识别；Android 端广播 `type=14`，桌面端广播 `type=12`
- **界面（LocalSend 风格 + MD 主题）**
  - 单页主界面，默认发送页：左上大标题「华为互传」，右上角依次 **历史记录** 与 **设置** 图标；无底部导航栏
  - 发送：点击/拖拽选文件（Android 调起系统文件选择器，可多选）、待发送列表、附近设备列表（点击即发送）、发送完成后自动清空待发送
  - 接收：逐文件进度条 + 总进度计时；收到 offer 时弹 **允许 / 拒绝** 对话框；完成后可点「打开」图标
  - 历史：记录收/发方向、对端名称、时间、文件数/大小、状态与文件名，持久化 JSON，可清空；每条记录可点「打开」图标
  - 打开方式：**打开 / 分享（Android）/ 打开所在文件夹**（Android 通过 MediaStore 导出到公共目录后调用系统能力）
  - 页面切换 0.22s ease-out 动效，hover / 按下反馈，进度条与弹窗原生动画
- **提醒**：收到传输请求时桌面端把窗口拉到最前 + Dock 跳动；Android 发高优先级通知（heads-up + 全屏 Intent）并尝试拉前台
- **系统分享 / 打开方式**
  - Android：`ACTION_SEND` / `ACTION_SEND_MULTIPLE` 接入分享面板（兼容 Uri / ArrayList / Parcelable[] / ClipData）
  - macOS：`NSApplicationDelegate` 处理 `openURLs:` / `openFiles:`（Finder 打开方式、拖到 Dock），也支持命令行传文件
  - Android 二级页面（历史/设置）侧滑返回主界面，主界面返回才退出
- **保存位置**：桌面默认 `~/Downloads`（可改）；Android 收到文件后自动导出到公共目录 `Download/hwshare-recv`（设置里可查看）
- **协议核心（Rust）**
  - 发现：CoAP `device_discover`（广播/组播/单播、主动发现请求）
  - 身份：持久 RSA-2048（SPKI 派生 `UDID` / `META_NODE_ID`），与 Python/anDrop 实现互通同一套密钥派生
  - 接收：opening ACK → capabilities → RSA-2048 OAEP + AES-256-GCM 会话密钥 → offer → 用户确认 → MetaNode → byte/file 通道 → DFile 批量落盘
  - 发送：完整 iShare 发送链路（认证 / 密钥交换 / offer / 网络与逻辑地址 / MetaNode / 双通道 / 预览 / DFile）
- **调试 CLI**：`hwshare-cli recv --ip ... --port ... --dest ... --duration ...`、`hwshare-cli send --peer-ip ... --port ... --local-ip ... <files>`

## 构建与运行

### macOS

```bash
cargo run -p hwshare-macos --release
# 或 ./run_macos.sh
# 打包 .app（支持 Finder「打开方式 → 华为互传」）
./macos/make-app.sh
open target/release/hwShare.app
```

### Android

环境：Android SDK（platforms;android-36、build-tools;36.0.0）、NDK `28.2.13676358`、JDK 17+、Rust 工具链 + `cargo-ndk`。

```bash
cd android
export ANDROID_HOME=$HOME/Library/Android/sdk
export JAVA_HOME=/path/to/jdk
export PATH="$HOME/.cargo/bin:$PATH"
./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n dev.hwshare.app/dev.cpui.CpuiActivity
```

- `gradle.properties` 里 `cpui.abis=arm64-v8a`（模拟器可改成 `x86_64`）
- 优先使用 Android SDK 自带/环境变量 `ANDROID_NDK_HOME`；Gradle 会自动调用 `cargo ndk` 编译 `libhwshare_ui.so`

## 使用提示

- 发现依赖对端处于活跃状态：**鸿蒙 PC 需要打开「华为分享」发送/选择设备面板** 才会广播；本 App 每 2 秒主动发发现请求并监听回应
- Mac → 鸿蒙 PC 瞬间失败「对方拒绝」：请确认鸿蒙设备 **设置 → 多设备协同（更多连接）→ 华为分享 → 附近设备可见性** 为「所有人可见」；「仅联系人 / 仅分享过的设备」会对陌生设备直接回 `user_reject`
- 需要同一 Wi-Fi、无 AP 隔离；持久身份存放于 `~/.config/hwpc-share/huawei-identity.pem`（Android 在应用私有目录）

## 许可与致谢

- 界面框架：[CPUI](https://github.com/DEEIX-AI/cpui) 0.3（Apache-2.0）
- 协议参考：anDrop（GPL-3.0）对华为分享（iShare）的逆向研究；本仓库代码按 **GPL-3.0-only** 发布
