#!/bin/sh
# SPDX-License-Identifier: MIT
# Universal installer for OpenWrt/Kwrt (procd) and standard Linux (systemd).
set -eu

if [ "$(id -u)" != "0" ]; then
    echo "error: 请使用 root 权限运行安装脚本 (sudo ./install.sh)" >&2
    exit 1
fi

BASE_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BIN_SRC="${BIN_SRC:-$BASE_DIR/ipc-discovery-web}"

if [ ! -x "$BIN_SRC" ]; then
    if command -v make >/dev/null 2>&1 && [ -f "$BASE_DIR/Makefile" ]; then
        echo "==> 未找到已编译二进制，正在本地编译..."
        make -C "$BASE_DIR"
    else
        echo "error: 找不到可执行文件 $BIN_SRC，请先编译 (make) 或通过 BIN_SRC 指定交叉编译后的二进制" >&2
        exit 1
    fi
fi

mkdir -p /etc/ipc-discovery

# Atomically replace target executable to avoid ETXTBSY ("Text file busy") during in-place upgrades.
install_bin() {
    _src="$1"
    _dst="$2"
    _tmp="${_dst}.new.$$"
    rm -f "$_tmp"
    cp -f "$_src" "$_tmp" || { rm -f "$_tmp"; return 1; }
    chmod 0755 "$_tmp" || { rm -f "$_tmp"; return 1; }
    mv -f "$_tmp" "$_dst" || { rm -f "$_tmp"; return 1; }
}

if [ -f /etc/openwrt_release ] || [ -x /sbin/procd ]; then
    echo "==> 检测到 OpenWrt / Kwrt (procd) 环境..."
    mkdir -p /usr/sbin /usr/share/ipc-discovery/static /etc/init.d /etc/config
    if [ -x /etc/init.d/ipc-discovery-web ]; then
        /etc/init.d/ipc-discovery-web stop >/dev/null 2>&1 || true
    fi
    install_bin "$BIN_SRC" /usr/sbin/ipc-discovery-web
    ln -sf /usr/sbin/ipc-discovery-web /usr/bin/ipc-discovery
    if [ -d "$BASE_DIR/static" ]; then
        cp -f "$BASE_DIR/static/"* /usr/share/ipc-discovery/static/
        chmod 0644 /usr/share/ipc-discovery/static/*
    fi
    cp -f "$BASE_DIR/openwrt/ipc-discovery-web.init" /etc/init.d/ipc-discovery-web
    chmod 0755 /etc/init.d/ipc-discovery-web
    if [ ! -f /etc/config/ipc-discovery-web ]; then
        cp -f "$BASE_DIR/openwrt/ipc-discovery-web.config" /etc/config/ipc-discovery-web
        chmod 0644 /etc/config/ipc-discovery-web
    fi
    /etc/init.d/ipc-discovery-web enable
    /etc/init.d/ipc-discovery-web restart
    echo "已安装/更新并启动 OpenWrt 服务: /etc/init.d/ipc-discovery-web"
    echo "Web 控制台默认地址: http://<路由器IP>:8080"
    if command -v apk >/dev/null 2>&1; then
        echo "注意：手工安装的文件不会登记到 apk 数据库（不会出现在 apk info 中）；OpenWrt 25.12+ 建议改用 .apk 包安装。"
    fi
else
    echo "==> 检测到标准 Linux 环境..."
    mkdir -p /usr/local/bin /usr/local/share/ipc-discovery/static /etc/default
    install_bin "$BIN_SRC" /usr/local/bin/ipc-discovery-web
    ln -sf /usr/local/bin/ipc-discovery-web /usr/local/bin/ipc-discovery
    if [ -d "$BASE_DIR/static" ]; then
        cp -f "$BASE_DIR/static/"* /usr/local/share/ipc-discovery/static/
        chmod 0644 /usr/local/share/ipc-discovery/static/*
    fi
    if [ ! -f /etc/default/ipc-discovery-web ]; then
        cat > /etc/default/ipc-discovery-web <<'EOF'
# IP Camera Discovery Web 服务配置 (C 原生版)
IPC_WEB_HOST=0.0.0.0
IPC_WEB_PORT=8080
IPC_INTERFACE=
IPC_PROBE_INTERVAL=30
IPC_SCAN_WAIT=4
IPC_ONLINE_WINDOW=60
IPC_CACHE_TTL=300
EOF
        chmod 0644 /etc/default/ipc-discovery-web
    fi
    if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
        cp -f "$BASE_DIR/systemd/ipc-discovery-web.service" /etc/systemd/system/ipc-discovery-web.service
        chmod 0644 /etc/systemd/system/ipc-discovery-web.service
        systemctl daemon-reload
        systemctl enable ipc-discovery-web.service
        systemctl restart ipc-discovery-web.service
        echo "已安装/更新并重启 systemd 服务: ipc-discovery-web.service"
        echo "Web 控制台地址: http://127.0.0.1:8080"
    else
        echo "已安装二进制至 /usr/local/bin/ipc-discovery-web，可直接运行: sudo ipc-discovery-web"
    fi
fi
