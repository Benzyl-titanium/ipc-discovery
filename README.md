<div align="center">

# IPC Discovery Web (C Native)

**零第三方依赖、真正单文件、支持跨网段/免预配路由探测、跨平台（Linux / OpenWrt / macOS / Windows）的 C 语言原生安防摄像机（IPC）与交换机/网络设备发现 Web 控制台 & CLI 工具**

[![CI](https://img.shields.io/github/actions/workflow/status/Benzyl-titanium/ipc-discovery/ci.yml?style=flat-square&label=CI)](.github/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Benzyl-titanium/ipc-discovery?style=flat-square&label=Release)](https://github.com/Benzyl-titanium/ipc-discovery/releases)
[![Language](https://img.shields.io/badge/C-C11%20%2F%20POSIX%20%2F%20Win32-00599C?style=flat-square&logo=c)](src/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen?style=flat-square)](#核心特性)
[![Binary Size](https://img.shields.io/badge/Single%20Binary-~270%20KB-blue?style=flat-square)](#性能与资源占用)
[![Memory](https://img.shields.io/badge/RAM%20RSS-~400%20KB-success?style=flat-square)](#性能与资源占用)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20OpenWrt%20%7C%20macOS%20%7C%20Windows-orange?style=flat-square)](#交叉编译支持)
[![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](LICENSE)

[界面预览](#界面预览) • [核心特性](#核心特性) • [快速开始](#快速开始) • [交叉编译](#交叉编译支持) • [服务安装](#安装为系统服务) • [安全加固](#安全加固与认证) • [API 文档](#http-json-api) • [命令行模式](#命令行模式cli)

</div>

---

## 界面预览

### Web 控制台主界面（实机运行于 OpenWrt / Kwrt 路由器，支持同线跨网段发现异网段设备）

![Web 控制台主界面](docs/screenshot-dashboard.png)

<details>
<summary>点击查看设备完整元数据弹窗截图（含 ONVIF Scopes、XAddrs 与 RTSP 视频流地址推导）</summary>

![设备详情弹窗](docs/screenshot-detail.png)

</details>

---

## 项目简介

**IPC Discovery Web (C Native)** 是一款专为 **OpenWrt / Kwrt 路由器、嵌入式 ARM/MIPS/RISC-V 网关、通用 Linux 服务器以及 Windows / macOS 工程调试主机** 设计的**跨网段安防摄像机与交换机资产发现工具**。

针对工程现场常见的「摄像机或网管交换机出厂默认 IP 与本机不在同一网段」痛点，本项目同时支持 **二层跨网段多播/广播自动发现** 与 **免预配路由 L3 跨网段一键探测**（自动挂载临时同网段辅助 IP、原始 ARP 快扫并独立绑定源 IP 发包，扫描完即刻自动回收，无需手工改本机 IP 或配静态路由）。

与依赖 Python、Node.js 或 `libexpat` / `libjson-c` / `libubus` 的传统方案不同，本项目完全采用 **纯 C11** 编写，将 Web 前端资源直接内嵌至二进制中，内置多线程 HTTP/1.1 服务、非递归安全 XML 扫描器、深度受限 JSON 编解码器与多协议发现引擎。无论是在路由器还是 Windows / macOS 上，**只需单个可执行文件即可独立运行**，无需安装任何运行库或拷贝静态目录。

安装包同时提供 **OpenWrt 25.12+ `.apk`**（apk-tools v3）与 **OpenWrt ≤24.10 / Kwrt `.ipk`**（opkg），按设备实际包管理器（`command -v apk` / `command -v opkg`）选择即可。

### 性能与资源占用

| 平台与形态 | 体积 | 外部依赖 | 说明 |
|---|---:|---:|---|
| **OpenWrt `.apk` / `.ipk` 安装包**（`aarch64` 等） | **~128 KB** | **0** | 含单文件静态二进制 + `procd` 脚本 + UCI 配置，OpenWrt 25.12+ 用 `apk add`，≤24.10 / Kwrt 用 `opkg install` 一键部署 |
| **Linux 静态单文件**（`musl` + 内嵌 Web UI） | **~270 KB** | **0** | 无需 Python / `libexpat` / `libjson-c` / 外部 `static/` 目录，路由器常驻 `VmRSS` 约 400 KB |
| **Windows x64 原生单文件**（`.exe` + 内嵌 Web UI） | **~288 KB** | **0** | 仅调用系统自带 `WS2_32` / `IPHLPAPI` / `KERNEL32`，零第三方 DLL，双击或命令行即用 |
| **磁盘持久化写入** | **0** | — | 所有设备缓存仅驻留内存，服务停止即清空 |

---

## 核心特性

### 1. 主流安防与网络设备主动发现协议（含 IPv6 SADP 与二层 CSADP）

| 协议 | 本地源端口 | 目的地址 | 目的端口 | 探测报文 |
|---|---:|---|---:|---|
| **ONVIF WS-Discovery** | `3705` | `239.255.255.250` | `3702` | `<tns:Probe>` |
| **宇视 Uniview 扩展** | `3705` | `255.255.255.255` + 子网定向广播 | `3702` | `<tns:UniviewProbe>` |
| **海康威视 SADP (IPv4 + IPv6)** | `37020` | `239.255.255.250` + `ff02::c` | `37020` | `<Probe><Types>inquiry</Types>...` |
| **海康威视 CSADP（原生二层 SADP / SADP-L2）** | 原始以太网帧 | 广播 `ff:ff:ff:ff:ff:ff` | EtherType `0x8033` | `21 02 01 42` Inquiry（16-bit 校验和）；响应返回型号/序列号/固件/HTTP 与命令端口，适用于未开启 SADP UDP / ONVIF 或未配置 IP 的海康设备（Linux 需 `root`/`CAP_NET_RAW`，Windows 需安装 Npcap/WinPcap 动态加载） |
| **大华 DVRIP** | `5051`（冲突自动退回临时端口） | `255.255.255.255` | `5050` | 32 字节 `A3` 查询 / `B3` 二进制与文本响应 |
| **大华 DHIP** | `37809 / 37810 / 37811` | `239.255.255.251` + `255.255.255.255` | `37810 / 37820 / 8087` | 32 字节 `DHIP` 头 + `DHDiscover.search` JSON（`uni=1 / uni=0` 双模式，兼容跨网段大华摄像机与 `DH-IS/CS/PFS/SG` 交换机） |
| **雄迈 / 巨峰 UDP** | `34569` | `255.255.255.255` + 子网定向广播 | `34569` | 20 字节 `IPSEARCH_REQ` + JSON 响应（支持小端十六进制 IP 解码） |
| **天地伟业 / SANNCE NVSS** | `6001` | `234.56.78.9` + `239.255.255.250` + 广播 | `3000 / 4000` | `0xE5E5BEBE` + `SEEKNVSS`（直接读取出厂编号、序列号、内核版本、掩码、网关、通道与命令端口） |
| **TP-Link Easy Smart ESCP** | `29809` | `255.255.255.255` + 子网定向广播 | `29808` | 36 字节静态 RC4 发现请求 + TLV 响应（型号/固件/IP/掩码/网关） |

### 2. 被动二层观察、交换机 / 网络设备识别与 RTSP 端口自动校验

- **实时二层嗅探（Linux `root` / `CAP_NET_RAW`，Windows Npcap / WinPcap）**：Linux 通过 `AF_PACKET`、Windows 在检测到 Npcap / WinPcap（运行时动态加载 `wpcap.dll`，零静态依赖）时实时监听 **ARP**（Request / Reply）、**DHCP Discover / Request**（含 Option 12 主机名与 Option 60 厂商标识）、**LLDP (`0x88cc`)** 与 **海康 CSADP (`0x8033`)**，支持剥离双层 **802.1Q / 802.1ad VLAN** 标签，并主动发送海康 CSADP 二层 Inquiry 帧以发现 SADP UDP / ONVIF 关闭或未配置 IP 的海康设备。
- **无特权与无 Npcap 自动回退**：Linux 普通用户通过 Netlink `RTM_GETNEIGH` 读取内核邻居表（区分 `REACHABLE` / `STALE`，不会复活离线设备）；Windows 未安装 Npcap 时自动回退为原生 `GetIpNetTable()`。
- **主流安防与网络设备 OUI 离线库**：内置海康（Hikvision / EZVIZ）、大华（Dahua）、宇视（Uniview）、天地伟业（Tiandy）、雄迈（Xiongmai）、TP-Link（含商云/网管交换机与 VIGI）、Axis、Hanwha、Reolink、Bosch、科达、华为、H3C、锐捷、MikroTik、Ubiquiti、Netgear、D-Link、Cisco 等常见 OUI 前缀，支持自定义文件扩展（格式 `AA:BB:CC|Vendor Name`）。
- **自动 RTSP `554` 校验、交换机 HTTP 指纹与局域网型号反查**：
  - 对未在 UDP 报文中显式上报 `RtspPort` 的已确认摄像机，自动发起极速 TCP `554` `RTSP OPTIONS` 探测并在详情页准确展示 RTSP 端口；
  - 自动识别 **大华网管交换机**（如 `DH-IS4100`、`DH-CS` / `DH-PFS` / `DH-SG` 等通过 DHIP 上报 `DeviceClass: TS` 的交换机，标记为 `DH-Switch`）以及命中网络设备/安防 OUI 的二层设备 HTTP 指纹（如 TP-Link `TL-SG2008D` 等 Web 网管交换机），并结合局域网 **Reverse DNS PTR**（毫秒级直连局域网 DNS/网关，绝不外发公网）、本地 DHCP 租约文件（如 OpenWrt `/tmp/dhcp.leases`）与 **DHCP Option 12** 自动解析准确设备型号，统一归类为独立的 **网络设备 (`network-device`)** 并支持查看详情与生成可点击管理入口，不污染摄像机计数或生成误导性的 RTSP 地址；
  - 仍支持在详情弹窗中对任意 IP 点击「深度探测」手动执行多端口（`80, 8080, 8000`）指纹探测。
- **严格准确性边界**：资产明确划分为 **协议确认摄像机 (`camera`)**、**网络设备 (`network-device`)** 与 **二层候选 (`layer2-candidate`)**，不会仅凭 MAC OUI 误判为摄像机。

### 3. 跨网段 / 免预配路由主动探测（L3 Scan）

支持 CIDR（如 `192.168.2.0/24`，上限 `/22` 共 1024 台主机）、IP 范围（如 `172.18.181.1-100`）或指定 IP：

- **自定义多端口 HTTP 探测**：支持在 Web 界面或 CLI 指定多端口列表（如 `80,8000,8080`），兼容非标准 Web 管理端口的摄像机与 NVR。
- **实时进度条与随时取消**：通过 `/api/health` 实时上报 L3 扫描完成进度（`completed / total`），支持点击「取消扫描」或调用 `POST /api/scan/cancel` 毫秒级中止并立即清理临时网络配置。
- **同交换机 / 同网线免网关模式（网关留空）**：通过 ARP 冲突检测（Linux 使用 **RFC 5227 原始 ARP**，Windows 原生调用 **`SendARP`**）挑选目标子网空闲地址，自动挂载临时辅助 IP 与直连路由（Linux 使用 `ip addr/route`，Windows 原生调用 `AddIPAddress`/`DeleteIPAddress`），随后执行 **两轮原始 `AF_PACKET` ARP 快扫**（约 0.6s 摸清同线活跃主机，避免刷爆内核 ARP 表）并绑定临时同网段源 IP 收发组播/广播及单播协议探测，扫描结束自动关闭并回滚所有临时网络配置。
- **跨三层路由器模式（填写网关）**：临时注入目标网段下一跳路由（Linux `ip route add ... metric 2048`，Windows `CreateIpForwardEntry`），扫描完成、取消或收到退出信号均自动清理。

### 4. 安全加固与真正单文件体验

- **Web 静态资源编译期全内嵌**：单文件即可直接提供完整前端界面，杜绝路径错配或旧版静态缓存；仍保留 `--static-dir` 以便开发调试覆盖。
- **可选 HTTP Basic Auth（`--auth USER:PASS` / `IPC_WEB_AUTH`）**：恒定时间凭证比对保护所有页面与 API。
- **同源 CSRF 防护**：所有 `POST /api/*` 请求校验 `Origin` 与 `Host` 一致性，阻断跨站恶意触发扫描。
- **只读与路由权限控制**：支持 `--readonly`（仅允许查看与导出）及 `--disable-temp-route`（禁止通过 Web API 修改宿主机路由表）。
- **最小权限 `systemd` 单元**：采用 `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN`、`NoNewPrivileges=true`、`ProtectSystem=strict`、`ProtectHome=true`、`PrivateTmp=true` 沙箱加固。

---

## 系统架构

```mermaid
flowchart LR
    Browser["Web 浏览器 / 外部脚本"] -->|HTTP/1.1 & JSON API| HTTP["内置多线程 HTTP 服务器 (http.c)<br/>Basic Auth / CSRF / 内嵌单文件 UI"]
    HTTP -->|唤醒通道 & 命令队列| Engine["单线程 poll() 发现引擎 (engine.c)<br/>实时进度 / 取消控制"]
    Engine --> UDP["UDP 多播/广播 (netif.c)<br/>ONVIF / Uniview / SADP(v4+v6) / DVRIP / DHIP / Xiongmai"]
    Engine --> L2["Linux AF_PACKET / Netlink 邻居表<br/>海康 CSADP (0x8033) / Windows Npcap 或 GetIpNetTable"]
    Engine --> L3["L3 跨网段探测与临时路由 (l3scan.c / route.c / probe.c)<br/>ARP冲突检测 + 临时IP/路由 + 多线程HTTP/RTSP/PTR"]
    UDP --> Parser["安全 XML / JSON / 二进制解析器 (protocols.c)"]
    L2 --> Parser
    L3 --> Parser
    Parser --> Cache["内存设备缓存 & OUI 归并 (cache.c)"]
```

---

## 快速开始

### 方式一：从 GitHub Releases 下载预编译包（推荐，免编译）

[GitHub Releases](https://github.com/Benzyl-titanium/ipc-discovery/releases) 自动构建并发布全平台产物与 `SHA256SUMS.txt`：

#### OpenWrt 25.12+（`apk`）与 OpenWrt ≤24.10 / Kwrt（`opkg`）

OpenWrt 25.12 起包管理器由 `opkg` 换成 `apk`，包格式也从 `.ipk` 变为 apk-tools v3 的 `.apk`；**旧 `.ipk` 不能 `apk add`**。Kwrt 等定制版即使版本号是 25.12 也可能仍保留 `opkg`，请以设备上的 `command -v apk` / `command -v opkg` 为准。

```sh
# OpenWrt 25.12+（apk）：按 /etc/apk/arch 选择同 ISA 的 .apk（aarch64 / armv7 / mipsel / x86_64 / riscv64）
apk add --allow-untrusted ./ipc-discovery-web_1.4.5_linux-aarch64.apk

# 路由器离线或软件源不可达时，跳过 feed 访问（本包零依赖）
apk add --allow-untrusted --no-network --repositories-file /dev/null \
  ./ipc-discovery-web_1.4.5_linux-aarch64.apk

# OpenWrt ≤24.10，或仍使用 opkg 的 Kwrt：
opkg install ./ipc-discovery-web_1.4.5_linux-aarch64.ipk

# 验证安装、服务状态与版本
apk info -e ipc-discovery-web || opkg list-installed ipc-discovery-web
/etc/init.d/ipc-discovery-web status
ipc-discovery --version

# 升级：指向新版本包重新执行同一条 apk add / opkg install 即可（保留 /etc/config/ipc-discovery-web）
apk add --allow-untrusted ./ipc-discovery-web_1.4.5_linux-aarch64.apk
opkg install ./ipc-discovery-web_1.4.5_linux-aarch64.ipk
```

发布包未签名，本地安装需要 `--allow-untrusted`。`.apk` 元数据标记为 `noarch`，可跨同一 ISA 的 OpenWrt 子架构（如 `aarch64_cortex-a53` / `aarch64_generic`）安装；静态二进制本身仍须与路由器 ISA 匹配，按 `cat /etc/apk/arch` 的 ISA 前缀选包即可。

#### 无包管理器 / 手工安装（手头只有旧 `.ipk` 且固件已切 apk 时）

可直接部署文件；这种方式不会出现在 `apk info` 或 `opkg list-installed` 中：

```sh
cp ./ipc-discovery-web /usr/sbin/ipc-discovery-web
chmod 0755 /usr/sbin/ipc-discovery-web
ln -sf ../sbin/ipc-discovery-web /usr/bin/ipc-discovery
cp ./openwrt/ipc-discovery-web.init /etc/init.d/ipc-discovery-web
chmod 0755 /etc/init.d/ipc-discovery-web
cp ./openwrt/ipc-discovery-web.config /etc/config/ipc-discovery-web
chmod 0644 /etc/config/ipc-discovery-web
/etc/init.d/ipc-discovery-web enable
/etc/init.d/ipc-discovery-web restart
```

#### Windows（原生单文件 `.exe`，随用随开、零依赖）

下载 `ipc-discovery-web-v1.4.5-windows-x86_64.exe`：

```powershell
# 直接运行并自动打开浏览器（如需跨网段自动临时路由/辅助 IP，请以管理员身份运行终端）
.\ipc-discovery-web-v1.4.5-windows-x86_64.exe --open-browser

# 或开启登录认证
.\ipc-discovery-web-v1.4.5-windows-x86_64.exe --auth admin:StrongPass --open-browser
```

> 提示：Windows 标准 Winsock 即使在管理员权限下也无法收发自定义二层以太网帧。若本机已安装 **Npcap / WinPcap**（Wireshark、海康 SADP / HiTools 均自带，或从 [npcap.com](https://npcap.com/) 安装），程序会在运行时自动动态加载 `wpcap.dll`（仍保持单文件零静态依赖），直接启用 **海康 CSADP (`0x8033`) 二层发现** 与 **实时 ARP/DHCP/LLDP 嗅探**；未安装时自动回退到 UDP 全协议 + `GetIpNetTable()`。

#### macOS（Apple Silicon `arm64` / Intel `x86_64`，随用随开、免常驻）

按芯片下载 `ipc-discovery-web-v1.4.5-macos-arm64.zip`（M1/M2/M3/M4）或 `ipc-discovery-web-v1.4.5-macos-x86_64.zip`（Intel）解压后：

```bash
# 首次运行如遇 macOS 隔离提示，先清除下载隔离属性
xattr -dr com.apple.quarantine ./ipc-discovery-web-v1.4.5-macos-arm64

# 随用随开：自动启动并打开默认浏览器，Ctrl+C 即完全退出（不常驻后台）
./ipc-discovery-web --open-browser
# 或直接双击包内的「启动-IPC发现控制台.command」

# 如需三层跨网段自动挂载临时辅助 IP/路由，使用 sudo 运行
sudo ./ipc-discovery-web --open-browser
```

#### 桌面 Linux / Arch Linux（随用随开，免常驻、免 sudo）

```bash
# 源码编译或下载 linux-x86_64 包后，单文件拷贝到 /usr/local/bin 即可
sudo install -m 0755 ./ipc-discovery-web /usr/local/bin/ipc-discovery-web
sudo ln -sf /usr/local/bin/ipc-discovery-web /usr/local/bin/ipc-discovery

# 可选：授予最小网络能力后，无需 sudo 也能完整支持二层实时嗅探与三层临时路由
sudo setcap cap_net_raw,cap_net_admin=ep /usr/local/bin/ipc-discovery-web

# 随用随开并自动弹出浏览器，用完 Ctrl+C 退出，不驻留后台服务
ipc-discovery-web --open-browser
```

#### 服务器 Linux（常驻 `systemd` 服务安装与升级）

```sh
tar -xzf ipc-discovery-web-v1.4.5-linux-x86_64.tar.gz
cd ipc-discovery-web-v1.4.5-linux-x86_64
sudo sh ./install.sh
```

#### 已安装设备升级（联网 / 离线）

已安装旧版本的设备**无需先卸载**，均会自动保留本地配置（OpenWrt `/etc/config/ipc-discovery-web` 或 Linux `/etc/default/ipc-discovery-web`）并重启服务：

- **OpenWrt 25.12+（`apk`）**：
  - **联网**：下载新版 `.apk` 后执行 `apk add --allow-untrusted ./ipc-discovery-web_1.4.5_linux-aarch64.apk`（按路由器架构替换 `aarch64`）；
  - **离线**（`scp` / LuCI 上传到路由器 `/tmp/`）：须跳过远程源访问，执行：
    ```sh
    apk add --allow-untrusted --no-network --repositories-file /dev/null \
      /tmp/ipc-discovery-web_1.4.5_linux-aarch64.apk
    ```
- **OpenWrt ≤24.10 / 保留 `opkg` 的 Kwrt（`opkg`）**：
  - **联网 / 离线**均直接对本地新版 `.ipk` 执行 `opkg install /tmp/ipc-discovery-web_1.4.5_linux-aarch64.ipk`（仅依赖系统自带 `libc`，离线可直接原地升级并自动重启）；
  - 若此前是手工拷贝或运行 `install.sh` 安装的，首次切回 `.apk` / `.ipk` 前建议先执行 `/etc/init.d/ipc-discovery-web stop`。
- **Linux 服务器（`systemd`）与无包管理器 OpenWrt**：
  - **联网**下载或**离线**上传新版 `ipc-discovery-web-v1.4.5-linux-x86_64.tar.gz`（按主机架构选择）并解压，直接执行 `sudo sh ./install.sh` 即可（脚本会自动原子替换二进制、保留已有配置并重启服务）。
- **Windows / macOS / 桌面 Linux（单文件）**：
  - 关闭当前运行的旧进程后，直接用新版单文件覆盖替换即可。

升级后可执行 `ipc-discovery --version` 核对版本号。

### 方式二：本机源码编译与运行（Linux）

仅需系统自带 `gcc`（或 `clang`）与 `make`：

```bash
git clone https://github.com/Benzyl-titanium/ipc-discovery.git
cd ipc-discovery

make
make strip

# 运行完整 C 单元测试 + 畸形报文回归测试（含 ASan/UBSan 内存安全检测）
make test-asan
```

直接启动 Web 控制台（默认监听 `0.0.0.0:8080`，**无需依赖任何外部目录**）：

```bash
# root 权限运行（完整启用 AF_PACKET 实时二层嗅探、SO_BINDTODEVICE 与跨网段临时路由）
sudo ./ipc-discovery-web

# 或以普通用户运行（UDP 主动发现协议可用，二层自动读取 Netlink 邻居表；海康 CSADP 二层发现需 root/CAP_NET_RAW）
./ipc-discovery-web --port 8080
```

启动后在浏览器访问 `http://127.0.0.1:8080`。

> 若修改了 `static/` 下的前端文件，重新执行 `make assets && make` 即可刷新内嵌资源。

---

## 交叉编译支持

使用 `zig cc` 即可在单台 Linux 机器上一键编译全平台（5 种 Linux 静态架构 + Windows x64 原生 `.exe` + OpenWrt `.ipk` / `.apk`）：

| 目标平台 / 架构 | 常见设备 | 编译命令示例 |
|---|---|---|
| **ARM64 (`aarch64-linux-musl`)** | MediaTek Filogic (MT798x)、高通 IPQ、树莓派 3/4/5、RK35xx | `make clean && make CC="zig cc -target aarch64-linux-musl" STATIC=1 CFLAGS="-O2 -Wall -Wextra -Werror -std=gnu11 -s"` |
| **ARMv7 (`arm-linux-musleabihf`)** | 常见 32 位 ARM 路由器、树莓派 Zero/2 | `make clean && make CC="zig cc -target arm-linux-musleabihf" STATIC=1 CFLAGS="-O2 -Wall -Wextra -Werror -std=gnu11 -s"` |
| **MIPS 小端 (`mipsel-linux-musleabi`)** | MT7621 等经典 OpenWrt 路由器 | `make clean && make CC="zig cc -target mipsel-linux-musleabi" STATIC=1 CFLAGS="-O2 -Wall -Wextra -Werror -std=gnu11 -s"` |
| **x86_64 (`x86_64-linux-musl`)** | 软路由、工控机、精简 Docker 容器 | `make clean && make CC="zig cc -target x86_64-linux-musl" STATIC=1 CFLAGS="-O2 -Wall -Wextra -Werror -std=gnu11 -s"` |
| **RISC-V 64 (`riscv64-linux-musl`)** | RISC-V 开发板 / 网关 | `make clean && make CC="zig cc -target riscv64-linux-musl" STATIC=1 CFLAGS="-O2 -Wall -Wextra -Werror -std=gnu11 -s"` |
| **Windows x64 (`x86_64-windows-gnu`)** | Windows 10 / 11 / Server x64（零第三方 DLL） | `make clean && make windows` |

从任意 Linux 静态二进制打包 OpenWrt `.ipk` 与 `.apk`（无需 OpenWrt SDK）：

```bash
# .ipk：OpenWrt ≤24.10 / 保留 opkg 的 Kwrt（零外部工具）
sh ./scripts/build-ipk.sh ./ipc-discovery-web 1.4.5 aarch64 dist/ipc-discovery-web_1.4.5_linux-aarch64.ipk

# .apk：OpenWrt 25.12+（需要 apk-tools v3 的 `apk mkpkg`，或 Docker 自动使用 alpine:3.23）
sh ./scripts/build-apk.sh ./ipc-discovery-web 1.4.5 aarch64 dist/ipc-discovery-web_1.4.5_linux-aarch64.apk
```

---

## 安装为系统服务

### OpenWrt / Kwrt 路由器

OpenWrt 25.12+ 用 `.apk`（`apk add --allow-untrusted ...apk`），OpenWrt ≤24.10 及保留 `opkg` 的 Kwrt 用 `.ipk`（`opkg install ...ipk`）；也可解压 `.tar.gz` 后执行 `sh ./install.sh` 手工部署（不注册到包管理器）。

常用 UCI 管理命令：

```sh
# 查看运行状态与日志
/etc/init.d/ipc-discovery-web status
logread -e ipc-discovery-web

# 修改端口、指定网卡或开启 Basic Auth 密码保护
uci set ipc-discovery-web.main.port='8080'
uci set ipc-discovery-web.main.interface='br-lan'
uci set ipc-discovery-web.main.auth='admin:your-strong-password'
uci commit ipc-discovery-web
/etc/init.d/ipc-discovery-web restart

# 卸载
apk del ipc-discovery-web      # OpenWrt 25.12+（.apk 安装）
opkg remove ipc-discovery-web  # OpenWrt ≤24.10 / Kwrt（.ipk 安装）
sh ./uninstall.sh              # 手工安装（保留 /etc/config/ipc-discovery-web）
```

### 标准 Linux（`systemd`）

```bash
make
sudo ./install.sh
sudo systemctl status ipc-discovery-web
```

可通过 `/etc/default/ipc-discovery-web` 配置 `IPC_WEB_PORT`、`IPC_WEB_AUTH`、`IPC_READONLY`、`IPC_DISABLE_TEMP_ROUTE` 等选项；卸载执行 `sudo ./uninstall.sh`。

---

## 安全加固与认证

在局域网或管理网共享部署时，建议按需启用以下安全选项：

```bash
# 1. 开启 HTTP Basic Auth 密码保护（支持环境变量 IPC_WEB_AUTH）
sudo ./ipc-discovery-web --auth admin:ChangeMe123

# 2. 只读大屏模式（禁止通过 Web/API 触发扫描或修改配置）
sudo ./ipc-discovery-web --readonly

# 3. 禁止 Web API 创建临时内核路由/辅助 IP
sudo ./ipc-discovery-web --disable-temp-route
```

---

## 配置参数与环境变量

| 参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `--host` | `IPC_WEB_HOST` | `0.0.0.0` | HTTP 监听地址 |
| `-p, --port` | `IPC_WEB_PORT` | `8080` | HTTP 监听端口 |
| `-i, --interface` | `IPC_INTERFACE` | 自动推荐 | 监听网卡名（如 `br-lan` / `eth0` / `以太网`） |
| `--auth USER:PASS` | `IPC_WEB_AUTH` | 关闭 | 启用 Web 与 API 的 HTTP Basic Auth 认证 |
| `--readonly` | `IPC_READONLY` | 关闭 | 只读模式，禁止所有 `POST /api/*` 变更操作 |
| `--disable-temp-route` | `IPC_DISABLE_TEMP_ROUTE` | 关闭 | 禁止通过 Web API 注入临时内核路由/辅助 IP |
| `--probe-interval` | `IPC_PROBE_INTERVAL` | `30` | 后台周期探测间隔（秒，3~3600） |
| `--scan-wait` | `IPC_SCAN_WAIT` | `4` | 手动二层扫描等待窗口（秒，1~30） |
| `-r, --retries` | `IPC_RETRIES` | `2` | 单次扫描发送探针轮数（1~10） |
| `--online-window` | `IPC_ONLINE_WINDOW` | `60` | 标记为「在线」的时间窗口（秒） |
| `--cache-ttl` | `IPC_CACHE_TTL` | `300` | 缓存过期淘汰时长（秒） |
| `--max-entries` | `IPC_MAX_ENTRIES` | `1024` | 内存最大缓存设备数 |
| `--oui-file` | `IPC_OUI_FILE` | `/etc/ipc-discovery/oui-camera.txt` | 自定义 OUI 厂商映射文件 |
| `--static-dir` | — | 内嵌单文件 | 可选外部静态目录，覆盖内置前端资源 |
| `--open-browser` | — | 关闭 | 启动 Web 服务后自动打开默认浏览器（Windows） |
| `--no-autostart` | — | 关闭 | 仅启动 Web 界面，不自动启动引擎 |
| `--no-xiongmai` | — | 启用 | 禁用雄迈 UDP/34569 发现 |
| `--access-log` | — | 关闭 | 输出 HTTP 访问日志到 `stderr` |

---

## HTTP JSON API

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/api/health` | 服务健康检查、版本与实时 `scan_progress` 进度 |
| `GET` | `/api/interfaces` | 枚举可用 IPv4 网卡及推荐默认网卡 |
| `GET` | `/api/config` | 读取当前生效的扫描与协议配置 |
| `GET` | `/api/status` | 获取引擎状态、统计指标与当前缓存设备列表 |
| `POST` | `/api/scan` | 立即触发一轮二层多播/广播主动探测 |
| `POST` | `/api/l3-scan` | 对指定网段执行跨网段多端口主动扫描（支持 `ports` 字段） |
| `POST` | `/api/scan/cancel` | 立即取消正在进行的 L3 跨网段扫描并清理临时路由 |
| `POST` | `/api/probe-device` | 对单个指定 IP 发起深度 HTTP/ONVIF/ISAPI/LAPI/RTSP 探测 |
| `POST` | `/api/clear` | 清空当前内存设备缓存 |
| `POST` | `/api/service/start` | 启动发现引擎（可附带 `{"interface":"br-lan"}`） |
| `POST` | `/api/service/stop` | 停止发现引擎并释放网络套接字 |
| `POST` | `/api/config` | 在线更新网卡、时间窗或协议开关（运行中自动平滑重启） |

### 调用示例

```bash
# 获取当前发现状态与扫描进度
curl -s http://127.0.0.1:8080/api/health

# 跨网段多端口免路由扫描（支持 ports 逗号分隔或数组）
curl -s -X POST http://127.0.0.1:8080/api/l3-scan \
  -H 'Content-Type: application/json' \
  -d '{"subnet":"192.168.2.0/24","ports":"80,8000,8080","temp_route":true,"gateway":""}'

# 随时取消进行中的扫描
curl -s -X POST http://127.0.0.1:8080/api/scan/cancel -H 'Content-Type: application/json' -d '{}'

# 对单个设备执行深度多端口指纹补全
curl -s -X POST http://127.0.0.1:8080/api/probe-device \
  -H 'Content-Type: application/json' \
  -d '{"ip":"192.168.1.64","ports":[80,8080,8000]}'
```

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

# 跨网段多端口免路由主动探测（同交换机/网线自动挂载临时同网段辅助 IP）
sudo ipc-discovery -i br-lan --subnet 192.168.2.0/24 --l3-ports 80,8000,8080

# 指定下一跳网关执行临时网关路由跨三层扫描
sudo ipc-discovery -i br-lan --subnet 172.18.181.0/24 --gateway 192.168.1.254
```

---

## 目录结构

```text
.
├── .github/workflows/
│   ├── ci.yml                      # CI（-Werror 编译、C 单元测试 ASan/UBSan、HTTP 安全冒烟测试、6 平台交叉编译）
│   └── release.yml                 # Tag 自动构建 5 架构 Linux .tar.gz + OpenWrt .ipk/.apk + Windows .exe + SHA256SUMS
├── docs/
│   ├── screenshot-dashboard.png    # Web 控制台主界面截图
│   └── screenshot-detail.png       # 设备完整元数据弹窗截图
├── scripts/
│   ├── gen_assets.py               # 将 static/* 编译打包为 src/static_assets.h
│   ├── build-ipk.sh                # 零 OpenWrt SDK 打包脚本（生成 OpenWrt ≤24.10 / opkg 用 .ipk）
│   ├── build-apk.sh                # 零 OpenWrt SDK 打包脚本（生成 OpenWrt 25.12+ / apk v3 用 .apk）
│   └── bump-version.sh             # 一键同步 ipc.h / index.html / README 版本号并重新生成内嵌资源
├── tests/
│   └── test_suite.c                # 全协议解析、802.1Q ARP/DHCP、畸形报文、缓存归并、L3 解析单元测试
├── Makefile                        # 本地编译 / 单元测试 / Windows 交叉编译 / 安装规则
├── install.sh / uninstall.sh       # 通用安装与卸载脚本（OpenWrt procd / Linux systemd）
├── src/
│   ├── compat.h                    # Linux POSIX + Windows Win32/Winsock2 零依赖跨平台抽象层
│   ├── ipc.h                       # 核心数据结构与跨模块声明
│   ├── static_assets.h             # 编译期内嵌 Web UI 静态资源字节数组
│   ├── util.c                      # 安全字符串、JSON 编解码、扩展 OUI 离线库、无 Shell 子进程执行
│   ├── netif.c                     # 跨平台网卡枚举、智能选卡、UDP/IPv6 SADP/CSADP 发包、AF_PACKET、ARP 表、互斥锁
│   ├── protocols.c                 # 安全非递归 XML 扫描器与多协议 / L2（ARP/DHCP/LLDP/CSADP）帧解析器
│   ├── cache.c                     # 内存设备缓存、身份传递归并、多厂商 RTSP 推导、JSON 序列化
│   ├── route.c                     # 跨平台临时路由/辅助 IP 管理与 ARP 冲突检测（Linux / Windows / macOS）
│   ├── probe.c                     # 主动 HTTP/ONVIF/ISAPI/LAPI/大华/交换机指纹、RTSP/554 与局域网 PTR 反查
│   ├── l3scan.c                    # L3 网段/多端口解析、单播 UDP 批量发包与多线程扫描/补全调度
│   ├── engine.c                    # 单线程 poll() 发现引擎、进度与取消控制、CLI 一次性扫描
│   ├── http.c                      # 多线程 HTTP/1.1 服务、Basic Auth、CSRF 防护、内嵌/外置静态服务
│   └── main.c                      # 参数与环境变量解析、信号/控制台事件处理与生命周期管理
├── static/                         # Web 控制台前端源码（HTML / JS / CSS）
├── openwrt/                        # OpenWrt procd 启动脚本与 UCI 配置（.ipk 与 .apk 共用）
└── systemd/                        # 最小权限沙箱加固 systemd 单元文件
```

---

## 防火墙注意事项

若宿主机启用了 `nftables` / `iptables` / `ufw` / `firewalld` 或 Windows 防火墙严格规则，请放行：

- **入站 UDP**：`3705`、`37020`、`5051`、`34569`、`37809-37811`（及临时端口回包连接跟踪）
- **出站 UDP**：`3702`、`37020`、`5050`、`34569`、`37810`、`37820`、`8087`
- **入站 TCP**：`8080`（或通过 `--port` 自定义的 Web 控制台端口）

---

## 安全与合规声明

- **仅用于授权网络资产发现**：本工具仅发送标准局域网发现探针及未认证设备信息查询，**不执行口令猜测、不尝试登录、不激活设备、不修改摄像机网络配置，也不包含任何漏洞利用功能**。
- **零数据落盘**：所有发现结果仅保存在进程内存中，服务停止或重启即清空。
- **纵深防御设计**：
  - 支持可选 HTTP Basic Auth（恒定时间比对）、同源 `Origin` CSRF 防护、`--readonly` 只读与 `--disable-temp-route` 权限收紧；
  - Web 前端全部采用 `createTextNode` 渲染设备报文内容，杜绝 XSS；
  - 静态文件服务默认直接读取内存内嵌字节数组，外置 `--static-dir` 强制 `realpath` / `_fullpath` 边界校验；
  - 后端调用 `ip` 命令使用 `fork + execv` 精确参数数组，Windows 原生调用 `iphlpapi.dll`，全程零 Shell 注入面；
  - JSON 解析器限制最大嵌套深度、XML 扫描器采用非递归状态扫描，抵御畸形局域网报文攻击。

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
