# hwshare —— 华为互传 (iShare) 的 Rust + CPUI 跨平台应用

用 Rust 从零实现的华为分享 / 华为互传（iShare）协议栈，界面使用 CPU 渲染的即时模式 UI 框架 **CPUI 0.3**。
当前支持 **macOS**、**Windows** 与 **Android**，目标是让非华为设备也能直接出现在鸿蒙 PC / 华为手机的「华为分享」面板里并双向互传文件（原生协议，不是 LocalSend 之类的替代 App）。

目录采用 Flutter 风格分层：**共享协议在 `core/`、共享界面在 `lib/`，平台入口与打包在各自平台目录 `macos/`、`windows/`、`android/`**。

---

## 功能特性

- **打开即广播**：启动自动运行接收服务（CoAP/UDP 5684 广告 + TCP 监听），附近鸿蒙 PC / 华为手机打开「华为分享」即可发现本机
- **随机可爱设备名**：首次启动生成中文名（如「善良的西兰花」「快乐的熊猫」），持久化到 `ui-settings.json`，可在设置里修改
- **按设备类型显示图标**：电脑（笔记本）/ 手机 / 平板；鸿蒙 PC（`typeEx=2607`）与手机（`type=14`）均已识别；Android 端广播 `type=14`，桌面端广播 `type=12`；界面里对端统一显示**设备名称**而非 IP
- **界面（LocalSend 风格 + MD 主题）**
  - 单页主界面，默认**发送**页：左上大标题「华为互传」，右上角依次 **历史记录** 与 **设置** 图标；无底部导航栏
  - 发送：点击/拖拽选文件（Android 调起系统文件选择器，可多选）、待发送列表、附近设备列表（点击即发送）、发送完成后自动清空待发送列表
  - 接收：逐文件进度条 + 总进度计时；收到 offer 时弹 **允许 / 拒绝** 对话框；完成后可点「打开」图标
  - 历史：记录收/发方向、对端名称、时间、文件数/大小、状态、文件名与失败原因，持久化 JSON，可清空；每条记录可点「打开」图标
  - 打开方式：**打开 / 分享（Android）/ 打开所在文件夹**（Android 通过 MediaStore 导出到公共目录后调用系统能力）
  - 页面切换 0.22s ease-out 动效，hover / 按下反馈，进度条与弹窗原生动画
- **收到请求有提醒**：桌面端把窗口拉到最前 + Dock 图标跳动；Android 发高优先级通知（heads-up + 全屏 Intent）并尝试拉前台
- **系统分享 / 打开方式**
  - Android：接入 `ACTION_SEND` / `ACTION_SEND_MULTIPLE`（兼容 Uri / ArrayList / Parcelable[] / ClipData）；二级页面侧滑返回主界面
  - macOS：`NSApplicationDelegate` 处理 `openURLs:` / `openFiles:`（Finder 打开方式、拖到 Dock），也支持命令行传文件
- **保存位置**：桌面（macOS/Windows）默认 `~/Downloads` / `%USERPROFILE%\Downloads`（可改）；Android 收到文件后自动导出到公共目录 `Download/hwshare-recv`
- **Windows 权限**：普通权限运行即可（无需管理员）；配置/身份/历史/日志自动写入 `%USERPROFILE%\.config\hwpc-share`；首次运行请允许 Windows 防火墙入站（或管理员运行 `windows/allow-firewall.bat`）
- **协议核心（Rust）**
  - 发现：CoAP `device_discover`（广播/组播/单播、主动发现请求）
  - 身份：持久 RSA-2048（SPKI 派生 `UDID` / `META_NODE_ID`）
  - 接收：opening ACK → capabilities → RSA-2048 OAEP + AES-256-GCM 会话密钥 → offer → 用户确认 → MetaNode → byte/file 通道 → DFile 批量落盘
  - 发送：完整 iShare 发送链路（认证 / 密钥交换 / offer / 网络与逻辑地址 / MetaNode / 双通道 / 预览 / DFile 批量）
- **完整日志**：所有事件（含 Android 侧选择器/复制/导出诊断）写入日志文件并在「设置 → 完整日志」滚动展示，可多选文字或一键「复制日志」
- **调试 CLI**：`hwshare-cli recv ...` / `hwshare-cli send ...`

---

## 目录与文件说明

```text
hwshare/
├── Cargo.toml                    # Cargo workspace：core / lib / macos
├── Cargo.lock                    # 依赖锁定
├── LICENSE                       # GPL-3.0-only
├── README.md
├── run_macos.sh                  # 桌面端快速启动（cargo run --release）
│
├── core/                         # hwshare-core：协议核心（无 UI、无平台依赖）
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs                # crate 导出、identity_info()、send_files()、run_receiver() 等公共 API
│       ├── coap.rs               # CoAP 报文编解码：device_discover 广告 / 发现请求
│       ├── discovery.rs          # UDP 5684 广播/组播/单播发现、设备聚合、接收端广播循环
│       ├── identity.rs           # 持久 RSA-2048 身份、SPKI 派生 UDID / META_NODE_ID、HMAC 工具
│       ├── crypto.rs             # RSA-OAEP(SHA-256)、AES-256-GCM、随机数、PEM/DER 解析
│       ├── ishare.rs             # iShare 帧格式、envelope、TLV、varint、控制帧/通道帧加解密、offer/MetaNode 构造
│       ├── conn.rs               # TCP 连接封装（超时读帧、connect_retry）
│       ├── sender.rs             # 发送端状态机：opening → capabilities → 密钥交换 → offer → 通道协商 → 发送
│       ├── receiver.rs           # 接收端服务：监听/发现、session 处理、审批回调、逐文件进度事件
│       ├── dfile.rs              # DFile 帧层：Settings / Header / DATA / DONE、AES-128-GCM、分片
│       └── batch.rs              # DFile 批量收发：文件元数据、批量头、流式写盘/原子落盘、进度回调
│
├── lib/                          # hwshare-ui：共享 CPUI 界面（macOS / Android 共用）
│   ├── Cargo.toml                # rlib（桌面）+ cdylib（Android，导出 android_main）
│   └── src/
│       └── lib.rs                # HwShareApp：发送/接收/历史/设置视图、审批弹窗、文件操作弹窗、
│                                 #   动效、平台 hooks（文件选择/文件操作/导出/前台提醒/返回手势）
│
├── macos/                        # macOS 平台目录
│   ├── Cargo.toml                # 生成 hwshare（GUI）与 hwshare-cli（调试 CLI）
│   ├── Info.plist                # .app 元数据与文档类型（打开方式）
│   ├── make-app.sh               # 构建并打包 target/release/hwShare.app
│   └── src/
│       ├── main.rs               # 启动入口 + NSApplicationDelegate（openURLs/openFiles 接收系统“打开方式”）
│       └── bin/cli.rs            # 调试 CLI：recv / send（不经过 GUI，便于联调）
│
├── windows/                      # Windows 平台目录（GUI 子系统 exe）
│   ├── Cargo.toml / src/main.rs  # 入口（argv 文件、默认下载目录、配置目录适配）
│   └── allow-firewall.bat        # 一键添加入站防火墙规则（需管理员）
│
└── android/                      # Android 平台目录（Gradle 工程）
    ├── .gitignore
    ├── build.gradle.kts / settings.gradle.kts
    ├── gradle.properties         # cpui.abis=arm64-v8a 等
    ├── gradlew / gradlew.bat / gradle/wrapper/
    └── app/
        ├── build.gradle.kts      # cargo-ndk 构建 libhwshare_ui.so 并打包
        └── src/main/
            ├── AndroidManifest.xml   # 权限、分享 intent-filter、singleTop、showWhenLocked
            └── java/dev/cpui/
                ├── CpuiActivity.java         # NativeActivity：通知、系统文件选择器、系统分享接收、
                │                             #   MediaStore 导出、文件打开/分享、返回手势拦截
                ├── CpuiInputView.java        # CPUI 文本输入视图（CPUI 3 个 vendored Java 文件）
                └── CpuiInputConnection.java  # 输入法连接
```

### 界面架构简要

- `lib` 里的 `HwShareApp` 实现 CPUI 的 `App` trait，每帧根据状态绘制界面；后台接收/发送线程通过 channel + `Waker` 唤醒 UI
- 收到 offer 时接收线程通过 `Approver` 回调阻塞等待 UI 弹窗结果（允许/拒绝）
- 平台能力通过 hook 注入：`set_foreground_hook`（前台提醒/通知）、`set_pick_hook`（系统文件选择器）、`set_saved_hook`（接收后导出）、`set_action_hook`（打开/分享/打开文件夹）、`set_back_hook`（返回手势拦截）
- Android 的 Rust ↔ Java 通过 JNI 调用；系统分享/文件选择结果写入 `cache/hwshare_shared/`（`list.txt` + `token.txt`），Rust 侧轮询 token 后一次性消费

---

## 构建与运行

### macOS

```bash
cargo run -p hwshare-macos --release   # 或 ./run_macos.sh
./macos/make-app.sh                    # 打包 .app（支持 Finder“打开方式 → 华为互传”）
open target/release/hwShare.app
```

### Windows

产物为单个 `hwshare.exe`（x64，GUI 子系统）。**权限**：无需管理员；首次运行绑定 UDP 5684 / TCP 45679 时 Windows 防火墙会弹窗，请勾选「专用网络」并允许；若误点拒绝，右键以管理员身份运行 `windows/allow-firewall.bat` 自动加入站规则。

```powershell
# Windows 本机（MSVC 工具链）
cargo build --release -p hwshare-windows
# 产物: target\release\hwshare.exe

# macOS/Linux 交叉编译（需 x86_64-w64-mingw32 工具链：brew install mingw-w64）
cargo build --release --target x86_64-pc-windows-gnu -p hwshare-windows
# 产物: target\x86_64-pc-windows-gnu\release\hwshare.exe
```

GitHub Release 也提供 `hwshare-windows-x64.zip`（含 `hwshare.exe`、`allow-firewall.bat`、`README.md`）。

### Android

环境：Android SDK（`platforms;android-36`、`build-tools;36.0.0`）、NDK `28.2.13676358`、JDK 17+、Rust 工具链 + `cargo-ndk`。

```bash
cd android
export ANDROID_HOME=$HOME/Library/Android/sdk
export JAVA_HOME=/path/to/jdk
export PATH="$HOME/.cargo/bin:$PATH"
./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n dev.hwshare.app/dev.cpui.CpuiActivity
```

- `gradle.properties` 里 `cpui.abis=arm64-v8a`（模拟器可改为 `x86_64`）
- Gradle 会自动调用 `cargo ndk` 把 `libhwshare_ui.so` 编进 APK

### 调试 CLI（macOS）

```bash
cargo run -p hwshare-macos --bin hwshare-cli -- recv --ip 192.168.1.10 --port 45679 --dest /tmp/recv --duration 30
cargo run -p hwshare-macos --bin hwshare-cli -- send --peer-ip 192.168.1.117 --port 45291 --local-ip 192.168.1.10 /path/to/file
```

---

## 使用提示与常见问题

- **发现**：对端需处于活跃分享状态 —— 鸿蒙 PC 要打开「华为分享 → 发送/选择设备」面板才会广播；本 App 每 2 秒发一次发现请求并监听广播/回应。需同一 Wi-Fi、无 AP 隔离
- **Mac → 鸿蒙 PC 瞬间失败（对方拒绝/取消）**：通常是可见性设置问题。请在鸿蒙设备 **设置 → 多设备协同（更多连接）→ 华为分享 → 附近设备可见性** 选择「所有人可见」；「仅联系人 / 仅分享过的设备」会对陌生设备直接回 `user_reject`
- **身份文件**：`~/.config/hwpc-share/huawei-identity.pem`（Android 为应用私有 `files/hwpc-share/`）；UI 设置与历史也在该配置目录
- **Android 权限**：首次启动会请求通知权限（用于收到传输请求时提醒）；文件选择器由系统提供，无需存储权限

---

## 致谢

- **anDrop（原仓库：<https://github.com/TakeruF/androp>，GPL-3.0）**
  本项目的协议实现（CoAP 发现字段、iShare 帧/加密流程、DFile 格式、持久 RSA 身份与 key_hash 派生等）大量参考了 anDrop 对华为分享（iShare）的逆向研究文档与验证脚本（`docs/huawei-share-research.md`、`scripts/huawei-*.py`）。没有这些真机验证过的协议细节，本项目无法在零售鸿蒙设备上跑通；按 GPL-3.0 要求，本仓库同样以 GPL-3.0-only 发布。
- **CPUI（<https://github.com/DEEIX-AI/cpui>，Apache-2.0）**
  提供纯 CPU 渲染的 Rust 即时模式 UI 框架，以及 Android `CpuiActivity` / 输入法适配基础。
- **Rust 生态**
  `rsa`、`aes-gcm`、`sha2`、`sha1`、`hmac`、`serde`/`serde_json`、`socket2`、`anyhow`、`hex`、`base64`、`rand`、`jni`、`libc`、`objc2` / `objc2-app-kit` / `objc2-foundation` 等。
- **华为分享（iShare）协议**
  归华为所有；本项目仅用于自己拥有的设备之间的互操作研究。

## 许可证

本项目代码以 **GPL-3.0-only** 发布，详见 [LICENSE](LICENSE)。
