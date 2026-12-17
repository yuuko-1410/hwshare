@echo off
chcp 65001 >nul
title hwShare 华为互传 - 添加 Windows 防火墙规则
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo 需要管理员权限，正在请求提权（请点击“是”）...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo 正在为 hwShare 添加 Windows 防火墙入站规则...
netsh advfirewall firewall delete rule name="hwShare UDP 5684" >nul 2>&1
netsh advfirewall firewall delete rule name="hwShare TCP 45679" >nul 2>&1
netsh advfirewall firewall delete rule name="hwShare Program" >nul 2>&1
netsh advfirewall firewall add rule name="hwShare UDP 5684" dir=in action=allow protocol=UDP localport=5684 profile=domain,private
netsh advfirewall firewall add rule name="hwShare TCP 45679" dir=in action=allow protocol=TCP localport=45679 profile=domain,private
netsh advfirewall firewall add rule name="hwShare Program" dir=in action=allow program="%~dp0hwshare.exe" enable=yes profile=domain,private
echo.
echo 完成：已允许 hwShare 的 UDP 5684 / TCP 45679 入站（专用网络与域网络）。
echo 如果仍无法被发现，请在 Windows 防火墙中确认 hwshare.exe 已允许，且网络配置为“专用网络”。
pause
