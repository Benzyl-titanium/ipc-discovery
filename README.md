<div align="center">

# IPC Discovery Web (C Native)

**零第三方依赖、极简轻量的 C 语言原生安防摄像机（IPC）与网络视频设备发现 Web 控制台 & CLI 工具**

[![CI](https://img.shields.io/github/actions/workflow/status/Benzyl-titanium/ipc-discovery/ci.yml?style=flat-square&label=CI)](.github/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Benzyl-titanium/ipc-discovery?style=flat-square&label=Release)](https://github.com/Benzyl-titanium/ipc-discovery/releases)
[![Language](https://img.shields.io/badge/C-C11%20%2F%20POSIX-00599C?style=flat-square&logo=c)](src/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen?style=flat-square)](#核心特性)
[![Binary Size](https://img.shields.io/badge/Static%20Binary-~188%20KB-blue?style=flat-square)](#性能与资源占用)
[![Memory](https://img.shields.io/badge/RAM%20RSS-~330%20KB-success?style=flat-square)](#性能与资源占用)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20OpenWrt%20%7C%20ARM64%20%7C%20x86__64-orange?style=flat-square)](#交叉编译支持)
[![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](LICENSE)

[界面预览](#界面预览) • [核心特性](#核心特性) • [快速开始](#快速开始) • [交叉编译](#交叉编译支持) • [服务安装](#安装为系统服务) • [API 文档](#http-json-api) • [命令行模式](#命令行模式cli) • [安全声明](#安全与合规声明)

</div>

---

## 界面预览

### Web 控制台主界面（实机运行于 OpenWrt / Kwrt 路由器）

![Web 控制台主界面](docs/screenshot-dashboard.png)

<details>
<summary>点击查看设备完整元数据弹窗截图（含 ONVIF Scopes、XAddrs 与 RTSP 视频流地址推导）</summary>

![设备详情弹窗](docs/screenshot-detail.png)

</details>

---

## 项目简介

**IPC Discovery Web (C Native)** 是一款专为 **OpenWrt / Kwrt 路由器、嵌入式 ARM/MIPS 网关、树莓派及通用 Linux 服务器** 设计的安防监控设备资产发现工具。

与传统依赖 Python、Node.js 或 `libexpat` / `libjson-c` / `libubus` 的方案不同，本项目完全采用 **纯 C11 + POSIX 标准库 + `pthread`** 编写，内置多线程 HTTP/1.1 服务、非递归安全 XML 扫描器、深度受限 JSON 编解码器与多协议发现引擎。编译后仅为**单个不到 200 KB 的可执行文件**，在路由器上常驻内存不足 **500 KB**，开箱即用。

### 性能与资源占用

实测于 OpenWrt / Kwrt 25.12（`aarch64_cortex-a53`，静态链接 `musl`）：

| 指标 | 实测值 | 说明 |
|---|---:|---|
| 静态可执行文件体积 | **~188 KB** | 含完整 Web 服务、5 种主动协议、L2 嗅探、L3 临时路由与 HTTP 探测 |
| 运行时常驻内存 (`VmRSS`) | **~330 KB** | 远低于 Python/Go/Node.js 运行时，极度适合小内存路由器 |
| 运行时外部依赖 | **0** | 无需 Python、无需 `libexpat` / `libjson-c` / `libubus` / `libubox` |
| 磁盘持久化写入 | **0** | 所有设备缓存仅驻留内存，服务停止即清空 |

---

## 核心特性

### 1. 五大主流安防主动发现协议

| 协议 | 本地源端口 | 目的地址 | 目的端口 | 探测报文 |
|---|---:|---|---:|---|
| **ONVIF WS-Discovery** | `3705` | `239.255.255.250` | `3702` | `<tns:Probe>` |
| **宇视 Uniview 扩展** | `3705` | `255.255.255.255` + 子网定向广播 | `3702` | `<tns:UniviewProbe>` |
| **海康威视 SADP** | `37020` | `239.255.255.250` | `37020` | `<Probe><Types>inquiry</Types>...` |
| **大华 DVRIP** | `5051`（冲突自动退回临时端口） | `255.255.255.255` | `5050` | 32 字节 `A3` 查询 / `B3` 二进制与文本响应 |
| **大华 DHIP** | `37809 / 37810 / 37811` | `239.255.255.251` | `37810 / 37820 / 8087` | 32 字节 `DHIP` 头 + `DHDiscover.search` JSON |

### 2. 被动二层观察与安防 OUI 识别

- **实时二层嗅探（`root` / `CAP_NET_RAW`）**：通过 `AF_PACKET` 监听 **ARP**（Request / Reply）与 **DHCP Discover**，支持剥离双层 **802.1Q / 802.1ad VLAN** 标签，并启用 `SO_BINDTODEVICE` 严格多网卡隔离。
- **无特权自动回退**：以普通用户或受限容器运行时，主动发现协议全部可用，二层邻居自动回退读取 `/proc/net/arp`。
- **内置安防 OUI 离线表**：内置海康（Hikvision / Prama Hikvision）、大华（Dahua）、宇视（Uniview）常见 OUI 前缀，支持通过 `/etc/ipc-discovery/oui-camera.txt` 扩展（每行格式 `AA:BB:CC|Vendor Name`）。
- **严格准确性边界**：仅收到主动协议响应的设备才标记为 **协议确认摄像机 (`camera`)**；纯 ARP/DHCP 观察仅标记为 **二层候选 (`layer2-candidate`)**，不会仅凭 MAC OUI 误判为摄像机。

### 3. 跨网段 / 免预配路由主动探测（L3 Scan）

支持 CIDR（如 `192.168.2.0/24`，上限 `/22` 共 1024 台主机）、IP 范围（如 `172.18.181.1-100`）或指定 IP：

- **同交换机 / 同网线跨网段模式（网关留空）**：通过 **RFC 5227 原始 ARP 冲突检测** 自动挑选目标子网空闲地址（如 `.253/24`），临时挂载为辅助 IP 并自动生成内核直连路由——即使出厂默认不同网段且未配置网关的摄像机，也能在同一根网线/VLAN 下直接完成双向通信。
- **跨三层路由器模式（填写网关）**：临时注入 `ip route add <目标网段> via <网关> dev <网卡> metric 2048`。
- **多线程 HTTP / ONVIF / ISAPI / LAPI / Dahua + RTSP 补全**：针对丢弃跨网段 UDP 广播的摄像机固件，自动并发探测未认证 HTTP 指纹（海康 ISAPI、宇视 LAPI、标准 ONVIF `/onvif/device_service`、大华 Web）及 TCP `554` RTSP `OPTIONS`，补全厂商、型号、序列号、固件与常用 RTSP 流地址模板。
- **扫描完自动回滚**：无论是扫描完成、超时报错还是收到 `SIGINT` / `SIGTERM`，所有临时辅助 IP 与临时路由均自动清理，绝不污染系统原有网络配置。

### 4. 现代化 Web 控制台

- 在线热切换监听网卡（自动优先推荐 `br-lan` / `eth0` 等物理或桥接 LAN 口，避开 Docker / VPN 虚拟接口）。
- 引擎一键启停、二层立即扫描、三层跨网段扫描、协议开关与探测窗口在线热更新。
- 多维度筛选（全部 / 协议确认 IPC / 二层候选 / 仅在线）、实时搜索、完整元数据弹窗、一键导出 **CSV / JSON**。
- 前端全量使用 DOM Text Node 渲染未认证局域网字段，杜绝 XSS 风险。

---

## 系统架构

```mermaid
flowchart LR
    Browser["Web 浏览器 / 外部脚本"] -->|HTTP/1.1 & JSON API| HTTP["内置多线程 HTTP 服务器 (http.c)"]
    HTTP -->|管道唤醒 & 命令队列| Engine["单线程 poll() 发现引擎 (engine.c)"]
    Engine --> UDP["UDP 多播/广播收发 (netif.c)<br/>ONVIF / Uniview / SADP / DVRIP / DHIP"]
    Engine --> L2["AF_PACKET 原始帧 / proc arp<br/>ARP + DHCP + VLAN"]
    Engine --> L3["L3 跨网段探测与临时路由 (l3scan.c)<br/>RFC5227 ARP + ip addr/route + HTTP/RTSP"]
    UDP --> Parser["安全 XML / JSON / 二进制解析器 (protocols.c)"]
    L2 --> Parser
    L3 --> Parser
    Parser --> Cache["内存设备缓存 & OUI 归并 (cache.c)"]
```

---

## 快速开始

### 方式一：从 GitHub Releases 下载预编译静态包（推荐，免编译）

推送版本标签（如 `git tag v1.2.0 && git push origin v1.2.0`）后，[GitHub Actions Release 工作流](.github/workflows/release.yml) 会自动编译并发布 **5 种架构的静态 musl 发行包**（`x86_64` / `aarch64` / `armv7` / `mipsel` / `riscv64`）及 `SHA256SUMS.txt`：

```sh
# 以 ARM64 OpenWrt/Kwrt 路由器为例
tar -xzf ipc-discovery-web-v1.2.0-linux-aarch64.tar.gz
cd ipc-discovery-web-v1.2.0-linux-aarch64
sh ./install.sh
```

### 方式二：本机源码编译与运行（Linux）

仅需系统自带 `gcc`（或 `clang`）与 `make`：

```bash
git clone https://github.com/Benzyl-titanium/ipc-discovery.git
cd ipc-discovery

make
make strip
```

直接启动 Web 控制台（默认监听 `0.0.0.0:8080`）：

```bash
# root 权限运行（完整启用 AF_PACKET 实时二层嗅探、SO_BINDTODEVICE 与跨网段临时路由）
sudo ./ipc-discovery-web

# 或普通用户运行（全部五种主动发现协议可用，二层自动读取 /proc/net/arp）
./ipc-discovery-web --port 8080
```

启动后在浏览器访问：

```text
http://127.0.0.1:8080
```

常用启动参数：

```bash
# 指定监听地址、端口和目标网卡
sudo ./ipc-discovery-web --host 0.0.0.0 --port 8080 --interface br-lan

# 启动 Web 界面但暂不自动开启后台扫描（在网页中选好网卡后再手动启动）
sudo ./ipc-discovery-web --no-autostart
```

---

## 交叉编译支持

由于零第三方库依赖，使用 `zig cc` 或任意 `musl` 交叉工具链即可一键编译出适配各架构路由器 / 开发板的独立静态二进制：

| 目标架构 | 常见设备 | 编译命令示例（`zig cc` 静态链接） |
|---|---|---|
| **ARM64 (`aarch64-linux-musl`)** | MediaTek Filogic (MT798x)、高通 IPQ、树莓派 3/4/5、RK35xx | `make clean && make CC="zig cc -target aarch64-linux-musl" STATIC=1 CFLAGS="-O2 -Wall -Wextra -std=gnu11 -s"` |
| **ARMv7 (`arm-linux-musleabihf`)** | 常见 32 位 ARM 路由器、树莓派 Zero/2 | `make clean && make CC="zig cc -target arm-linux-musleabihf" STATIC=1 CFLAGS="-O2 -Wall -Wextra -std=gnu11 -s"` |
| **MIPS 小端 (`mipsel-linux-musleabi`)** | MT7621 等经典 OpenWrt 路由器 | `make clean && make CC="zig cc -target mipsel-linux-musleabi" STATIC=1 CFLAGS="-O2 -Wall -Wextra -std=gnu11 -s"` |
| **x86_64 (`x86_64-linux-musl`)** | 软路由、工控机、精简 Docker 容器 | `make clean && make CC="zig cc -target x86_64-linux-musl" STATIC=1 CFLAGS="-O2 -Wall -Wextra -std=gnu11 -s"` |
| **RISC-V 64 (`riscv64-linux-musl`)** | RISC-V 开发板 / 网关 | `make clean && make CC="zig cc -target riscv64-linux-musl" STATIC=1 CFLAGS="-O2 -Wall -Wextra -std=gnu11 -s"` |

若使用传统 GCC 交叉工具链：

```bash
make clean
make CC=aarch64-linux-musl-gcc STRIP=aarch64-linux-musl-strip STATIC=1 strip
```

---

## 安装为系统服务

内置通用安装脚本 [install.sh](install.sh)，自动识别 **OpenWrt / Kwrt (`procd`)** 与 **标准 Linux (`systemd`)**。

### OpenWrt / Kwrt 路由器安装

将交叉编译生成的 `ipc-discovery-web` 与 `static/`、`openwrt/`、`install.sh`、`uninstall.sh` 打包上传至路由器后执行：

```sh
sh ./install.sh
```

安装内容：
- 主程序：`/usr/sbin/ipc-discovery-web`（CLI 软链 `/usr/bin/ipc-discovery`）
- 静态网页：`/usr/share/ipc-discovery/static/`
- UCI 配置：`/etc/config/ipc-discovery-web`
- procd 服务：`/etc/init.d/ipc-discovery-web`

路由器常用管理命令：

```sh
# 查看运行状态与日志
/etc/init.d/ipc-discovery-web status
logread -e ipc-discovery-web

# 修改端口或默认网卡后生效
uci set ipc-discovery-web.main.port='8080'
uci set ipc-discovery-web.main.interface='br-lan'
uci commit ipc-discovery-web
/etc/init.d/ipc-discovery-web restart

# 停止 / 禁用开机自启
/etc/init.d/ipc-discovery-web stop
/etc/init.d/ipc-discovery-web disable
```

### 标准 Linux 安装（Ubuntu / Debian / Arch / Rocky / 树莓派）

```bash
make
sudo ./install.sh
```

安装内容：
- 主程序：`/usr/local/bin/ipc-discovery-web`（CLI 软链 `/usr/local/bin/ipc-discovery`）
- 静态网页：`/usr/local/share/ipc-discovery/static/`
- 环境配置：`/etc/default/ipc-discovery-web`
- systemd 单元：`/etc/systemd/system/ipc-discovery-web.service`

管理命令：

```bash
sudo systemctl status ipc-discovery-web
sudo journalctl -u ipc-discovery-web -f
sudo systemctl restart ipc-discovery-web
```

### 卸载

```sh
sudo ./uninstall.sh   # OpenWrt 直接执行 sh ./uninstall.sh
```

---

## 配置参数与环境变量

除命令行参数外，程序支持通过环境变量（或 `/etc/default/ipc-discovery-web` / OpenWrt UCI）配置：

| 参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `--host` | `IPC_WEB_HOST` | `0.0.0.0` | HTTP 监听地址 |
| `-p, --port` | `IPC_WEB_PORT` | `8080` | HTTP 监听端口 |
| `-i, --interface` | `IPC_INTERFACE` | 自动推荐 | 监听网卡名（如 `br-lan` / `eth0`） |
| `--probe-interval` | `IPC_PROBE_INTERVAL` | `30` | 后台周期探测间隔（秒，3~3600） |
| `--scan-wait` | `IPC_SCAN_WAIT` | `4` | 手动二层扫描等待窗口（秒，1~30） |
| `-r, --retries` | `IPC_RETRIES` | `2` | 单次扫描发送探针轮数（1~10） |
| `--online-window` | `IPC_ONLINE_WINDOW` | `60` | 标记为「在线」的时间窗口（秒） |
| `--cache-ttl` | `IPC_CACHE_TTL` | `300` | 缓存过期淘汰时长（秒） |
| `--max-entries` | `IPC_MAX_ENTRIES` | `1024` | 内存最大缓存设备数 |
| `--oui-file` | `IPC_OUI_FILE` | `/etc/ipc-discovery/oui-camera.txt` | 自定义 OUI 厂商映射文件 |
| `--static-dir` | — | 自动定位 | 静态前端目录路径 |
| `--no-autostart` | — | 关闭 | 仅启动 Web 界面，不自动启动引擎 |
| `--access-log` | — | 关闭 | 输出 HTTP 访问日志到 `stderr` |

---

## HTTP JSON API

内置简洁的 RESTful JSON API，便于接入监控平台、资产管理系统或自动化脚本：

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/api/health` | 服务健康检查与版本信息 |
| `GET` | `/api/interfaces` | 枚举可用 IPv4 网卡及推荐默认网卡 |
| `GET` | `/api/config` | 读取当前生效的扫描与协议配置 |
| `GET` | `/api/status` | 获取引擎状态、统计指标与当前缓存设备列表 |
| `POST` | `/api/scan` | 立即触发一轮二层多播/广播主动探测 |
| `POST` | `/api/l3-scan` | 对指定网段执行跨网段主动扫描 |
| `POST` | `/api/clear` | 清空当前内存设备缓存 |
| `POST` | `/api/service/start` | 启动发现引擎（可附带 `{"interface":"br-lan"}`） |
| `POST` | `/api/service/stop` | 停止发现引擎并释放网络套接字 |
| `POST` | `/api/config` | 在线更新网卡、时间窗或协议开关（运行中自动平滑重启） |

### 调用示例

```bash
# 获取当前发现状态
curl -s http://127.0.0.1:8080/api/status

# 触发一次二层立即扫描
curl -s -X POST http://127.0.0.1:8080/api/scan -H 'Content-Type: application/json' -d '{}'

# 对 192.168.2.0/24 执行免路由跨网段主动扫描（自动挂载临时辅助 IP，扫完立即删除）
curl -s -X POST http://127.0.0.1:8080/api/l3-scan \
  -H 'Content-Type: application/json' \
  -d '{"subnet":"192.168.2.0/24","temp_route":true,"gateway":""}'
```

<details>
<summary>点击展开 <code>/api/status</code> 返回 JSON 结构示例</summary>

```json
{
  "ok": true,
  "version": "1.2.0-c",
  "interface": {
    "name": "br-lan",
    "address": "192.168.1.1",
    "netmask": "255.255.255.0",
    "broadcast": "192.168.1.255",
    "mac": "aa:bb:cc:dd:ee:ff"
  },
  "count": 1,
  "camera_count": 1,
  "candidate_count": 0,
  "online_count": 1,
  "warnings": [],
  "devices": [
    {
      "protocols": ["onvif-wsdiscovery", "hikvision-sadp", "arp"],
      "ip": "192.168.1.64",
      "mac": "c0:56:e3:11:22:33",
      "manufacturer": "Hikvision",
      "manufacturer_source": "protocol",
      "oui_vendor": "Hikvision",
      "model": "DS-IPC-B12H-I",
      "serial": "DS-IPC-B12H-I20230101AAWR123456789",
      "firmware": "V5.5.800",
      "web_url": "http://192.168.1.64",
      "http_port": 80,
      "rtsp_port": 554,
      "rtsp_url_hints": [
        "rtsp://192.168.1.64/Streaming/Channels/101",
        "rtsp://192.168.1.64/Streaming/Channels/102"
      ],
      "presence": "online",
      "classification": "camera",
      "classification_basis": "discovery-protocol"
    }
  ]
}
```

</details>

---

## 命令行模式（CLI）

同一二进制同时支持纯终端一次性扫描（通过 `--oneshot`、`-s/--subnet` 或软链 `ipc-discovery` 自动进入 CLI 模式）：

```bash
# 列出可用 IPv4 网卡
ipc-discovery --list-interfaces

# 自动选卡执行一次性扫描并输出表格
sudo ipc-discovery

# 指定网卡输出 JSON（便于管道与脚本处理）
sudo ipc-discovery -i br-lan --json

# 跨网段免路由主动探测（同交换机/网线自动挂载临时同网段辅助 IP）
sudo ipc-discovery -i br-lan --subnet 192.168.2.0/24

# 指定下一跳网关执行临时网关路由跨三层扫描
sudo ipc-discovery -i br-lan --subnet 172.18.181.0/24 --gateway 192.168.1.254
```

---

## 目录结构

```text
.
├── .github/workflows/
│   ├── ci.yml                      # GitHub Actions CI（-Werror 编译、ASan/UBSan 冒烟测试、5 架构交叉编译校验）
│   └── release.yml                 # Tag 触发自动构建发布 5 架构静态 Release 与 SHA256SUMS
├── docs/
│   ├── screenshot-dashboard.png    # Web 控制台主界面截图
│   └── screenshot-detail.png       # 设备完整元数据弹窗截图
├── Makefile                        # 本地编译 / 交叉编译 / 静态编译 / 安装规则
├── install.sh                      # 通用安装脚本（自动识别 OpenWrt procd / Linux systemd）
├── uninstall.sh                    # 通用卸载脚本
├── LICENSE                         # MIT 许可证
├── README.md                       # 项目说明文档
├── src/
│   ├── ipc.h                       # 核心数据结构与跨模块声明
│   ├── util.c                      # 安全字符串、动态缓冲、JSON 编解码、OUI 表、无 Shell 子进程执行
│   ├── netif.c                     # 网卡枚举、智能选卡、Socket 创建、探针构造、/proc/net/arp、文件锁
│   ├── protocols.c                 # 安全非递归 XML 扫描器与多协议 / L2 帧解析器
│   ├── cache.c                     # 内存设备缓存、身份合并与传递归并、RTSP 推导、JSON 序列化
│   ├── l3scan.c                    # L3 网段解析、RFC5227 ARP 检测、临时路由/辅助 IP、多线程 HTTP 探测
│   ├── engine.c                    # 单线程 poll() 发现引擎线程、命令队列、CLI 一次性扫描模式
│   ├── http.c                      # 零依赖多线程 HTTP/1.1 服务器、/api/* 路由与防穿越静态服务
│   └── main.c                      # 参数与环境变量解析、信号处理与生命周期管理
├── static/
│   ├── index.html                  # Web 控制台页面
│   ├── app.js                      # 前端逻辑
│   └── style.css                   # 控制台样式
├── openwrt/
│   ├── ipc-discovery-web.init      # OpenWrt / Kwrt procd 启动脚本
│   └── ipc-discovery-web.config    # OpenWrt UCI 默认配置
└── systemd/
    └── ipc-discovery-web.service   # 标准 Linux systemd 单元文件
```

---

## 防火墙注意事项

若宿主机启用了 `nftables` / `iptables` / `ufw` / `firewalld` 严格入站规则，请放行：

- **入站 UDP**：`3705`、`37020`、`5051`、`37809-37811`（及临时端口回包连接跟踪）
- **出站 UDP**：`3702`、`37020`、`5050`、`37810`、`37820`、`8087`
- **入站 TCP**：`8080`（或通过 `--port` 自定义的 Web 控制台端口）

---

## 安全与合规声明

- **仅用于授权网络资产发现**：本工具仅发送标准局域网发现探针及未认证设备信息查询，**不执行口令猜测、不尝试登录、不激活设备、不修改摄像机网络配置，也不包含任何漏洞利用功能**。
- **零数据落盘**：所有发现结果仅保存在进程内存中，服务停止或重启即清空。
- **纵深防御设计**：
  - 静态文件服务强制 `realpath` 边界校验，拒绝路径穿越；
  - Web 前端全部采用 `createTextNode` 渲染设备报文内容，杜绝存储型/反射型 XSS；
  - 后端调用 `ip` 命令管理临时路由时使用 `fork + execv` 精确参数数组，杜绝 Shell 命令注入；
  - JSON 解析器限制最大嵌套深度、XML 扫描器采用非递归状态扫描，抵御畸形局域网报文攻击。

---

## 参与贡献

欢迎提交 Issue 与 Pull Request！例如：
- 新增更多安防厂商（如天地伟业 Tiandy、雄迈 XM、Axis、Hanwha、TP-Link/VIGI 等）的发现协议与 OUI 前缀；
- 补充更多架构或发行版的打包脚本；
- 报告现场抓包兼容问题（脱敏后的响应片段或字段即可）。

本地开发建议开启严格告警与内存消毒检查：

```bash
make CFLAGS="-g -O1 -fsanitize=address,undefined -Wall -Wextra -Werror -std=gnu11"
```

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
