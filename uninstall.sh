#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu

if [ "$(id -u)" != "0" ]; then
    echo "error: 请使用 root 权限运行卸载脚本 (sudo ./uninstall.sh)" >&2
    exit 1
fi

if [ -x /etc/init.d/ipc-discovery-web ]; then
    /etc/init.d/ipc-discovery-web stop 2>/dev/null || true
    /etc/init.d/ipc-discovery-web disable 2>/dev/null || true
    rm -f /etc/init.d/ipc-discovery-web
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now ipc-discovery-web.service 2>/dev/null || true
    rm -f /etc/systemd/system/ipc-discovery-web.service
    systemctl daemon-reload 2>/dev/null || true
fi

rm -f /usr/sbin/ipc-discovery-web /usr/bin/ipc-discovery
rm -f /usr/local/bin/ipc-discovery-web /usr/local/bin/ipc-discovery
rm -rf /usr/share/ipc-discovery /usr/local/share/ipc-discovery
rm -f /run/ipc-discovery.lock /tmp/ipc-discovery.lock

echo "已卸载 IPC Camera Discovery Web (C 版)（已保留 /etc/config/ipc-discovery-web、/etc/default/ipc-discovery-web 与 /etc/ipc-discovery）。"
