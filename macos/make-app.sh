#!/bin/sh
# 构建 macOS .app（支持 Finder “打开方式 → 华为互传”）
set -eu
cd "$(dirname "$0")/.."
cargo build --release -p hwshare-macos
APP="target/release/hwShare.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp target/release/hwshare "$APP/Contents/MacOS/hwshare"
cp macos/Info.plist "$APP/Contents/Info.plist"
echo "built: $APP"
echo "启动: open \"$APP\""
echo "打开方式: open -a \"$APP\" /path/to/file"
