/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ipc.h"

#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <sys/wait.h>
#endif

static volatile int g_stop_flag = 0;

#ifdef _WIN32
static BOOL WINAPI win_ctrl_handler(DWORD type)
{
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT ||
        type == CTRL_CLOSE_EVENT || type == CTRL_SHUTDOWN_EVENT) {
        g_stop_flag = 1;
        return TRUE;
    }
    return FALSE;
}
#else
static void on_signal(int sig)
{
    (void)sig;
    g_stop_flag = 1;
}
#endif

static const char *env_str(const char *name, const char *def)
{
    const char *v = getenv(name);
    return (v && *v) ? v : def;
}

static double env_double(const char *name, double def)
{
    const char *v = getenv(name);
    if (!v || !*v) return def;
    char *ep = NULL;
    double d = strtod(v, &ep);
    return (ep && *ep == '\0' && d > 0) ? d : def;
}

static int env_int(const char *name, int def)
{
    const char *v = getenv(name);
    if (!v || !*v) return def;
    int r = ipc_parse_int_str(v, def);
    return r > 0 ? r : def;
}

static bool env_bool(const char *name)
{
    const char *v = getenv(name);
    return v && ipc_parse_bool_str(v) == 1;
}

static bool dir_exists(const char *p)
{
    struct stat st;
    return p && stat(p, &st) == 0 && S_ISDIR(st.st_mode);
}

static void print_usage(const char *prog)
{
    printf(
        "IPC Camera Discovery Web & CLI (C Native v%s)\n"
        "Usage: %s [OPTIONS]\n\n"
        "Web Server Options:\n"
        "  --host ADDR               HTTP 监听地址 (默认: 0.0.0.0, 环境变量 IPC_WEB_HOST)\n"
        "  -p, --port PORT           HTTP 监听端口 (默认: 8080, 环境变量 IPC_WEB_PORT)\n"
        "  --static-dir DIR          覆盖内置静态网页目录路径（默认使用内置单文件资源）\n"
        "  --auth USER:PASS          启用 Web 与 API 的 HTTP Basic Auth 认证 (环境变量 IPC_WEB_AUTH)\n"
        "  --readonly                只读模式：禁止通过 Web API 修改配置或触发扫描 (环境变量 IPC_READONLY)\n"
        "  --disable-temp-route      禁止通过 Web API 创建临时内核路由/辅助 IP (环境变量 IPC_DISABLE_TEMP_ROUTE)\n"
        "  --no-autostart            启动 Web 服务时不自动开启后台扫描引擎\n"
        "  --open-browser            启动 Web 服务后自动打开默认浏览器 (Windows / macOS / Linux)\n"
        "  --access-log              打印 HTTP 访问日志\n\n"
        "Discovery Options:\n"
        "  -i, --interface IFACE     指定扫描网卡，例如 br-lan / eth0 (默认自动选择)\n"
        "  --probe-interval SEC      后台周期探针间隔秒数 (默认: 30)\n"
        "  --scan-wait SEC           手动扫描等待窗口秒数 (默认: 4)\n"
        "  -r, --retries N           每次扫描发送探针轮数 (默认: 2)\n"
        "  --online-window SEC       在线状态窗口秒数 (默认: 60)\n"
        "  --cache-ttl SEC           缓存过期淘汰秒数 (默认: 300)\n"
        "  --max-entries N           最大缓存设备数量 (默认: 1024)\n"
        "  --oui-file PATH           自定义 OUI 映射文件路径 (默认: %s)\n"
        "  --no-onvif                禁用 ONVIF 与 Uniview WS-Discovery\n"
        "  --no-uniview              仅禁用 Uniview 广播扩展\n"
        "  --no-sadp                 禁用海康 SADP（含二层 CSADP）发现\n"
        "  --no-dahua                禁用大华 DVRIP 与 DHIP 发现\n"
        "  --no-xiongmai             禁用雄迈 UDP/34569 发现\n"
        "  --no-tiandy               禁用天地伟业 NVSS 发现\n"
        "  --no-directed-broadcast   禁用子网定向广播\n\n"
        "CLI One-Shot Options:\n"
        "  --list-interfaces         列出可用 IPv4 网卡并退出\n"
        "  --oneshot                 执行一次性终端扫描而非启动 Web 服务\n"
        "  -s, --subnet SPEC         指定三层扫描网段/范围，如 192.168.2.0/24\n"
        "  -g, --gateway IP          三层扫描可选下一跳网关（留空则同网线临时辅助 IP）\n"
        "  --l3-ports PORTS          三层 HTTP 探测端口列表，如 80,8000,8080 (默认: 80)\n"
        "  --no-temp-route           三层扫描时不自动添加临时路由/辅助 IP\n"
        "  -t, --timeout SEC         一次性扫描等待时间秒数 (默认: 4)\n"
        "  --json                    以 JSON 格式输出\n"
        "  --version                 显示版本号\n"
        "  -h, --help                显示此帮助信息\n",
        IPC_VERSION, prog, DEFAULT_OUI_PATH);
}

enum {
    OPT_HOST = 1000,
    OPT_PROBE_INTERVAL,
    OPT_SCAN_WAIT,
    OPT_ONLINE_WINDOW,
    OPT_CACHE_TTL,
    OPT_MAX_ENTRIES,
    OPT_OUI_FILE,
    OPT_NO_ONVIF,
    OPT_NO_UNIVIEW,
    OPT_NO_SADP,
    OPT_NO_DAHUA,
    OPT_NO_XIONGMAI,
    OPT_NO_TIANDY,
    OPT_NO_DIRECTED_BCAST,
    OPT_NO_AUTOSTART,
    OPT_OPEN_BROWSER,
    OPT_STATIC_DIR,
    OPT_AUTH,
    OPT_READONLY,
    OPT_DISABLE_TEMP_ROUTE,
    OPT_ACCESS_LOG,
    OPT_LIST_IFACES,
    OPT_ONESHOT,
    OPT_L3_PORTS,
    OPT_NO_TEMP_ROUTE,
    OPT_JSON,
    OPT_PRETTY,
    OPT_VERSION
};

int main(int argc, char **argv)
{
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
#else
    signal(SIGPIPE, SIG_IGN);
#endif
    if (!ipc_net_init()) {
        fprintf(stderr, "error: 网络子系统初始化失败\n");
        return 1;
    }
    atexit(temp_route_cleanup_all_active);
    atexit(ipc_net_cleanup);

    ipc_config_t cfg;
    ipc_config_defaults(&cfg);

    char host[64];
    ipc_strlcpy(host, env_str("IPC_WEB_HOST", "0.0.0.0"), sizeof(host));
    int port = env_int("IPC_WEB_PORT", 8080);
    ipc_strlcpy(cfg.interface, env_str("IPC_INTERFACE", ""), sizeof(cfg.interface));
    cfg.probe_interval = env_double("IPC_PROBE_INTERVAL", 30.0);
    cfg.scan_wait = env_double("IPC_SCAN_WAIT", 4.0);
    cfg.retries = env_int("IPC_RETRIES", 2);
    cfg.online_window = env_double("IPC_ONLINE_WINDOW", 60.0);
    cfg.cache_ttl = env_double("IPC_CACHE_TTL", 300.0);
    cfg.max_entries = env_int("IPC_MAX_ENTRIES", 1024);
    ipc_strlcpy(cfg.oui_file, env_str("IPC_OUI_FILE", DEFAULT_OUI_PATH), sizeof(cfg.oui_file));

    char static_arg[PATH_MAX] = "";
    char basic_auth[256] = "";
    ipc_strlcpy(basic_auth, env_str("IPC_WEB_AUTH", ""), sizeof(basic_auth));
    bool readonly_mode = env_bool("IPC_READONLY");
    bool disable_temp_route = env_bool("IPC_DISABLE_TEMP_ROUTE");
    char subnet[512] = "";
    char gateway[46] = "";
    int l3_ports[16];
    size_t n_l3_ports = 0;
    double timeout_sec = 4.0;
    bool no_autostart = false;
    bool open_browser = false;
    bool access_log = false;
    bool list_ifaces = false;
    bool oneshot = false;
    bool no_temp_route = false;
    bool json_out = false;
    bool pretty = false;

    /* If invoked via symlink/binary named "ipc-discovery", default to oneshot CLI mode */
    const char *slash = strrchr(argv[0], '/');
    const char *bslash = strrchr(argv[0], '\\');
    const char *sep = (bslash && (!slash || bslash > slash)) ? bslash : slash;
    const char *prog_base = sep ? sep + 1 : argv[0];
    if (!strcasecmp(prog_base, "ipc-discovery") || !strcasecmp(prog_base, "ipc-discovery.exe"))
        oneshot = true;

    static const struct option long_opts[] = {
        { "host",                  required_argument, NULL, OPT_HOST },
        { "port",                  required_argument, NULL, 'p' },
        { "interface",             required_argument, NULL, 'i' },
        { "probe-interval",        required_argument, NULL, OPT_PROBE_INTERVAL },
        { "scan-wait",             required_argument, NULL, OPT_SCAN_WAIT },
        { "retries",               required_argument, NULL, 'r' },
        { "online-window",         required_argument, NULL, OPT_ONLINE_WINDOW },
        { "cache-ttl",             required_argument, NULL, OPT_CACHE_TTL },
        { "max-entries",           required_argument, NULL, OPT_MAX_ENTRIES },
        { "oui-file",              required_argument, NULL, OPT_OUI_FILE },
        { "no-onvif",              no_argument,       NULL, OPT_NO_ONVIF },
        { "no-uniview",            no_argument,       NULL, OPT_NO_UNIVIEW },
        { "no-sadp",               no_argument,       NULL, OPT_NO_SADP },
        { "no-dahua",              no_argument,       NULL, OPT_NO_DAHUA },
        { "no-xiongmai",           no_argument,       NULL, OPT_NO_XIONGMAI },
        { "no-tiandy",             no_argument,       NULL, OPT_NO_TIANDY },
        { "no-directed-broadcast", no_argument,       NULL, OPT_NO_DIRECTED_BCAST },
        { "no-autostart",          no_argument,       NULL, OPT_NO_AUTOSTART },
        { "open-browser",          no_argument,       NULL, OPT_OPEN_BROWSER },
        { "static-dir",            required_argument, NULL, OPT_STATIC_DIR },
        { "auth",                  required_argument, NULL, OPT_AUTH },
        { "readonly",              no_argument,       NULL, OPT_READONLY },
        { "disable-temp-route",    no_argument,       NULL, OPT_DISABLE_TEMP_ROUTE },
        { "access-log",            no_argument,       NULL, OPT_ACCESS_LOG },
        { "list-interfaces",       no_argument,       NULL, OPT_LIST_IFACES },
        { "oneshot",               no_argument,       NULL, OPT_ONESHOT },
        { "subnet",                required_argument, NULL, 's' },
        { "gateway",               required_argument, NULL, 'g' },
        { "l3-ports",              required_argument, NULL, OPT_L3_PORTS },
        { "no-temp-route",         no_argument,       NULL, OPT_NO_TEMP_ROUTE },
        { "timeout",               required_argument, NULL, 't' },
        { "json",                  no_argument,       NULL, OPT_JSON },
        { "pretty",                no_argument,       NULL, OPT_PRETTY },
        { "version",               no_argument,       NULL, OPT_VERSION },
        { "help",                  no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "p:i:r:s:g:t:h", long_opts, NULL)) != -1) {
        switch (opt) {
            case OPT_HOST: ipc_strlcpy(host, optarg, sizeof(host)); break;
            case 'p': port = atoi(optarg); break;
            case 'i': ipc_strlcpy(cfg.interface, optarg, sizeof(cfg.interface)); break;
            case OPT_PROBE_INTERVAL: cfg.probe_interval = atof(optarg); break;
            case OPT_SCAN_WAIT: cfg.scan_wait = atof(optarg); break;
            case 'r': cfg.retries = atoi(optarg); break;
            case OPT_ONLINE_WINDOW: cfg.online_window = atof(optarg); break;
            case OPT_CACHE_TTL: cfg.cache_ttl = atof(optarg); break;
            case OPT_MAX_ENTRIES: cfg.max_entries = atoi(optarg); break;
            case OPT_OUI_FILE: ipc_strlcpy(cfg.oui_file, optarg, sizeof(cfg.oui_file)); break;
            case OPT_NO_ONVIF: cfg.no_onvif = true; break;
            case OPT_NO_UNIVIEW: cfg.no_uniview = true; break;
            case OPT_NO_SADP: cfg.no_sadp = true; break;
            case OPT_NO_DAHUA: cfg.no_dahua = true; break;
            case OPT_NO_XIONGMAI: cfg.no_xiongmai = true; break;
            case OPT_NO_TIANDY: cfg.no_tiandy = true; break;
            case OPT_NO_DIRECTED_BCAST: cfg.no_directed_broadcast = true; break;
            case OPT_NO_AUTOSTART: no_autostart = true; break;
            case OPT_OPEN_BROWSER: open_browser = true; break;
            case OPT_STATIC_DIR: ipc_strlcpy(static_arg, optarg, sizeof(static_arg)); break;
            case OPT_AUTH: ipc_strlcpy(basic_auth, optarg, sizeof(basic_auth)); break;
            case OPT_READONLY: readonly_mode = true; break;
            case OPT_DISABLE_TEMP_ROUTE: disable_temp_route = true; break;
            case OPT_ACCESS_LOG: access_log = true; break;
            case OPT_LIST_IFACES: list_ifaces = true; break;
            case OPT_ONESHOT: oneshot = true; break;
            case 's': ipc_strlcpy(subnet, optarg, sizeof(subnet)); oneshot = true; break;
            case 'g': ipc_strlcpy(gateway, optarg, sizeof(gateway)); break;
            case OPT_L3_PORTS: n_l3_ports = ipc_parse_port_list(optarg, l3_ports, 16); break;
            case OPT_NO_TEMP_ROUTE: no_temp_route = true; break;
            case 't': timeout_sec = atof(optarg); break;
            case OPT_JSON: json_out = true; break;
            case OPT_PRETTY: pretty = true; break;
            case OPT_VERSION:
                printf("%s %s\n", prog_base, IPC_VERSION);
                return 0;
            case 'h':
                print_usage(prog_base);
                return 0;
            default:
                print_usage(prog_base);
                return 2;
        }
    }

    if (list_ifaces) {
        ipc_iface_t list[MAX_IFACES];
        size_t n = ipc_available_interfaces(list, MAX_IFACES);
        if (json_out) {
            strbuf_t sb; sb_init(&sb);
            sb_append(&sb, "[");
            for (size_t i = 0; i < n; i++) {
                if (i > 0) sb_append(&sb, ",");
                ipc_iface_to_json(&list[i], &sb);
            }
            sb_append(&sb, "]");
            puts(sb.data);
            sb_free(&sb);
        } else {
            for (size_t i = 0; i < n; i++) {
                printf("%s\t%s\t%s\t%s\n", list[i].name, list[i].address, list[i].netmask, list[i].broadcast);
            }
        }
        return 0;
    }

    if (cfg.probe_interval < 3.0 || cfg.probe_interval > 3600.0) cfg.probe_interval = 30.0;
    if (cfg.scan_wait < 1.0 || cfg.scan_wait > 30.0) cfg.scan_wait = 4.0;
    if (cfg.retries < 1 || cfg.retries > 10) cfg.retries = 2;
    if (cfg.online_window < 5.0) cfg.online_window = 60.0;
    if (cfg.cache_ttl < cfg.online_window) {
        fprintf(stderr, "error: --cache-ttl 必须大于或等于 --online-window\n");
        return 2;
    }
    if (cfg.no_onvif && cfg.no_sadp && cfg.no_dahua && cfg.no_xiongmai && cfg.no_tiandy) {
        fprintf(stderr, "error: 不能同时禁用所有主动发现协议\n");
        return 2;
    }

    if (oneshot) {
        if (timeout_sec <= 0) timeout_sec = 4.0;
        return ipc_run_oneshot_cli(&cfg, subnet, gateway, no_temp_route,
                                   n_l3_ports > 0 ? l3_ports : NULL, n_l3_ports,
                                   timeout_sec, json_out, pretty);
    }

    if (port < 1 || port > 65535) {
        fprintf(stderr, "error: --port 必须在 1 到 65535 之间\n");
        return 2;
    }

    char static_dir[PATH_MAX] = "";
    if (static_arg[0]) {
        if (!dir_exists(static_arg)) {
            fprintf(stderr, "error: 找不到指定的静态资源目录: %s\n", static_arg);
            return 1;
        }
        ipc_strlcpy(static_dir, static_arg, sizeof(static_dir));
    }

    ipc_engine_t *engine = ipc_engine_create(&cfg);
    if (!engine) {
        fprintf(stderr, "error: 初始化引擎失败\n");
        return 1;
    }

    if (!ipc_is_root()) {
#ifdef _WIN32
        fprintf(stderr, "%s",
                ipc_npcap_available()
                    ? "提示: 当前以非管理员身份运行（已检测到 Npcap，支持海康 CSADP 二层发现与实时二层嗅探；若 Npcap 启用了仅管理员模式或需三层自动临时路由/辅助 IP，请右键以管理员身份运行）。\n"
                    : "提示: 当前以非管理员身份运行。主动发现协议（ONVIF / Uniview / SADP UDP / 大华 / 雄迈 / 天地伟业 / TP-Link）全部可用；"
                      "如需海康 CSADP 二层发现与实时二层嗅探请安装 Npcap（Wireshark/海康 SADP 工具自带）；如需三层自动临时路由/辅助 IP，请右键以管理员身份运行。\n");
#elif defined(__APPLE__)
        fprintf(stderr,
                "提示: 当前以普通用户运行。主动发现协议全部可用，二层邻居自动读取系统 ARP 表；"
                "如需三层自动临时路由/辅助 IP，请使用 sudo 运行。\n");
#else
        fprintf(stderr,
                "提示: 当前以非 root 普通用户运行。主动发现协议（ONVIF / Uniview / SADP UDP / 大华 / 雄迈 / TP-Link）全部可用，"
                "二层邻居已自动切换为读取内核邻居表 (Netlink)；海康 CSADP 二层发现需 root/CAP_NET_RAW。\n");
#endif
    }

    if (basic_auth[0] && !strchr(basic_auth, ':')) {
        fprintf(stderr, "error: --auth 格式必须为 USER:PASS\n");
        return 2;
    }

    char herr[256] = "";
    ipc_http_opts_t hopts = {
        .host = host,
        .port = port,
        .static_dir = static_dir,
        .basic_auth = basic_auth,
        .access_log = access_log,
        .readonly_mode = readonly_mode,
        .disable_temp_route = disable_temp_route,
    };
    ipc_http_server_t *httpd = ipc_http_start(&hopts, engine, herr, sizeof(herr));
    if (!httpd) {
        fprintf(stderr, "error: %s\n", herr);
        ipc_engine_destroy(engine);
        return 1;
    }

    if (!no_autostart) {
        strbuf_t start_sb;
        sb_init(&start_sb);
        if (!ipc_engine_start(engine, NULL, &start_sb)) {
            fprintf(stderr, "警告: 自动启动发现引擎未成功，你仍可在网页界面中选择网卡后手动启动。(%s)\n",
                    start_sb.data ? start_sb.data : "");
        }
        sb_free(&start_sb);
    }

#ifdef _WIN32
    SetConsoleCtrlHandler(win_ctrl_handler, TRUE);
#else
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
#endif

    printf("IPC 摄像机发现 Web 服务已启动 (C Native v%s)\n", IPC_VERSION);
    if (!strcmp(host, "0.0.0.0") || !strcmp(host, "::") || !host[0]) {
        printf("  -> http://127.0.0.1:%d\n", port);
        ipc_iface_t ifaces[MAX_IFACES];
        size_t nif = ipc_available_interfaces(ifaces, MAX_IFACES);
        for (size_t i = 0; i < nif; i++) {
            printf("  -> http://%s:%d\n", ifaces[i].address, port);
        }
    } else {
        printf("  -> http://%s:%d\n", host, port);
    }
    fflush(stdout);

    if (open_browser) {
        char url[128];
        const char *bhost = (!strcmp(host, "0.0.0.0") || !strcmp(host, "::") || !host[0]) ? "127.0.0.1" : host;
        snprintf(url, sizeof(url), "http://%s:%d/", bhost, port);
#ifdef _WIN32
        ShellExecuteA(NULL, "open", url, NULL, NULL, SW_SHOWNORMAL);
#else
        const char *opener = NULL;
#ifdef __APPLE__
        opener = "/usr/bin/open";
#else
        if ((getenv("DISPLAY") || getenv("WAYLAND_DISPLAY")) && geteuid() != 0)
            opener = "/usr/bin/xdg-open";
#endif
        if (opener) {
            pid_t p1 = fork();
            if (p1 == 0) {
                if (fork() == 0) {
                    int dn = open("/dev/null", O_RDWR);
                    if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); close(dn); }
                    char *av[] = { (char *)opener, url, NULL };
                    execv(opener, av);
                    _exit(0);
                }
                _exit(0);
            } else if (p1 > 0) {
                int st = 0;
                while (waitpid(p1, &st, 0) < 0 && errno == EINTR) {}
            }
        }
#endif
    }

    ipc_http_serve_forever(httpd, &g_stop_flag);

    ipc_http_close(httpd);
    ipc_engine_destroy(engine);
    temp_route_cleanup_all_active();
    printf("\nIPC 摄像机发现 Web 服务已退出。\n");
    return 0;
}
