/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ipc.h"
#include "static_assets.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define MAX_HTTP_HEADER     16384
#define MAX_HTTP_BODY       65536
#define MAX_ACTIVE_CLIENTS  64

struct ipc_http_server {
    ipc_sock_t     listen_fd;
    ipc_engine_t  *engine;
    char           static_dir[PATH_MAX];
    char           expected_auth[512]; /* "Basic <base64>" if auth enabled */
    bool           access_log;
    bool           readonly_mode;
    bool           disable_temp_route;
    ipc_mutex_t    active_lock;
    int            active_clients;
};

typedef struct {
    ipc_http_server_t *srv;
    ipc_sock_t         cfd;
    char               peer_ip[46];
} client_ctx_t;

static ptrdiff_t recv_wait(ipc_sock_t fd, void *buf, size_t len, int timeout_ms)
{
    for (;;) {
        ptrdiff_t n = ipc_recv_data(fd, buf, len);
        if (n >= 0) return n;
        int e = ipc_sock_errno();
        if (ipc_sock_is_eintr(e)) continue;
        if (ipc_sock_is_wouldblock(e)) {
            ipc_pollfd_t pfd = { .fd = (SOCKET_CAST)fd, .events = POLLIN, .revents = 0 };
            int rc = ipc_poll(&pfd, 1, timeout_ms);
            if (rc > 0) continue;
            if (rc < 0 && ipc_sock_is_eintr(ipc_sock_errno())) continue;
        }
        return -1;
    }
}

static bool write_all(ipc_sock_t fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        size_t chunk = len - sent;
        if (chunk > 65536) chunk = 65536;
        ptrdiff_t n = ipc_send_nosig(fd, p + sent, chunk);
        if (n <= 0) {
            if (n < 0) {
                int e = ipc_sock_errno();
                if (ipc_sock_is_eintr(e)) continue;
                if (ipc_sock_is_wouldblock(e)) {
                    ipc_pollfd_t pfd = { .fd = (SOCKET_CAST)fd, .events = POLLOUT, .revents = 0 };
                    int rc = ipc_poll(&pfd, 1, 5000);
                    if (rc > 0) continue;
                    if (rc < 0 && ipc_sock_is_eintr(ipc_sock_errno())) continue;
                }
            }
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

static const char *status_text(int code)
{
    switch (code) {
        case 200: return "OK";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 409: return "Conflict";
        case 413: return "Payload Too Large";
        case 500: return "Internal Server Error";
        default:  return "Error";
    }
}

static size_t base64_encode(const uint8_t *in, size_t len, char *out, size_t out_sz)
{
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t w = 0;
    for (size_t i = 0; i < len && w + 4 < out_sz; i += 3) {
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1 < len) v |= ((uint32_t)in[i + 1]) << 8;
        if (i + 2 < len) v |= (uint32_t)in[i + 2];
        out[w++] = tbl[(v >> 18) & 0x3F];
        out[w++] = tbl[(v >> 12) & 0x3F];
        out[w++] = (i + 1 < len) ? tbl[(v >> 6) & 0x3F] : '=';
        out[w++] = (i + 2 < len) ? tbl[v & 0x3F] : '=';
    }
    if (w < out_sz) out[w] = '\0';
    return w;
}

static bool ct_str_eq(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    size_t maxl = la > lb ? la : lb;
    unsigned char diff = (unsigned char)(la ^ lb);
    for (size_t i = 0; i < maxl; i++) {
        unsigned char ca = (i < la) ? (unsigned char)a[i] : 0;
        unsigned char cb = (i < lb) ? (unsigned char)b[i] : 0;
        diff |= (unsigned char)(ca ^ cb);
    }
    return diff == 0;
}

static bool get_http_header(const char *buf, const char *hdr_end, const char *name,
                            char *out, size_t out_sz)
{
    if (out && out_sz > 0) out[0] = '\0';
    size_t nlen = strlen(name);
    const char *p = buf;
    while (p < hdr_end) {
        const char *eol = memchr(p, '\n', (size_t)(hdr_end - p));
        size_t llen = eol ? (size_t)(eol - p) : (size_t)(hdr_end - p);
        if (llen > 0 && p[llen - 1] == '\r') llen--;
        if (llen > nlen + 1 && !strncasecmp(p, name, nlen) && p[nlen] == ':') {
            const char *val = p + nlen + 1;
            size_t vlen = llen - (nlen + 1);
            if (vlen >= out_sz) vlen = out_sz - 1;
            memcpy(out, val, vlen);
            out[vlen] = '\0';
            ipc_trim(out);
            return true;
        }
        if (!eol) break;
        p = eol + 1;
    }
    return false;
}

static void send_unauthorized(ipc_sock_t fd, bool head_only)
{
    const char *body = "{\"ok\":false,\"error\":\"需要身份认证 (HTTP Basic Auth)\"}";
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 401 Unauthorized\r\n"
        "Server: IPCDiscoveryWeb/%s\r\n"
        "WWW-Authenticate: Basic realm=\"IPC Camera Discovery\", charset=\"UTF-8\"\r\n"
        "Content-Type: application/json; charset=utf-8\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Connection: close\r\n"
        "\r\n",
        IPC_VERSION, strlen(body));
    if (hlen > 0) write_all(fd, hdr, (size_t)hlen);
    if (!head_only) write_all(fd, body, strlen(body));
}

static bool origin_matches_host(const char *origin, const char *host_hdr)
{
    if (!origin || !*origin) return true;
    if (!host_hdr || !*host_hdr) return false;
    const char *p = strstr(origin, "://");
    if (!p) return false;
    p += 3;
    char ohost[256];
    size_t n = 0;
    while (p[n] && p[n] != '/' && p[n] != '?' && p[n] != '#' && n + 1 < sizeof(ohost)) {
        ohost[n] = p[n];
        n++;
    }
    ohost[n] = '\0';
    return strcasecmp(ohost, host_hdr) == 0;
}

static void send_response(ipc_sock_t fd, int status, const char *ctype, const char *cache_ctrl,
                          const void *body, size_t body_len, bool head_only)
{
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Server: IPCDiscoveryWeb/%s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: %s\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Connection: close\r\n"
        "\r\n",
        status, status_text(status), IPC_VERSION, ctype, body_len, cache_ctrl);
    if (hlen > 0) {
        size_t hsz = (size_t)hlen < sizeof(hdr) ? (size_t)hlen : sizeof(hdr) - 1;
        if (!write_all(fd, hdr, hsz)) return;
    }
    if (!head_only && body && body_len > 0) write_all(fd, body, body_len);
}

static void send_json(ipc_sock_t fd, int status, const char *json_str, bool head_only)
{
    const char *s = json_str ? json_str : "{}";
    send_response(fd, status, "application/json; charset=utf-8", "no-store", s, strlen(s), head_only);
}

static void send_json_error(ipc_sock_t fd, int status, const char *msg, bool head_only)
{
    strbuf_t sb;
    sb_init(&sb);
    sb_append(&sb, "{\"ok\":false,\"error\":");
    sb_json_str(&sb, msg);
    sb_append(&sb, "}");
    send_json(fd, status, sb.data, head_only);
    sb_free(&sb);
}

static const char *guess_mime(const char *path)
{
    const char *dot = strrchr(path, '.');
    if (!dot) return "application/octet-stream";
    if (!strcasecmp(dot, ".html") || !strcasecmp(dot, ".htm")) return "text/html; charset=utf-8";
    if (!strcasecmp(dot, ".js"))   return "application/javascript; charset=utf-8";
    if (!strcasecmp(dot, ".css"))  return "text/css; charset=utf-8";
    if (!strcasecmp(dot, ".json")) return "application/json; charset=utf-8";
    if (!strcasecmp(dot, ".svg"))  return "image/svg+xml";
    if (!strcasecmp(dot, ".png"))  return "image/png";
    if (!strcasecmp(dot, ".jpg") || !strcasecmp(dot, ".jpeg")) return "image/jpeg";
    if (!strcasecmp(dot, ".ico"))  return "image/x-icon";
    if (!strcasecmp(dot, ".txt"))  return "text/plain; charset=utf-8";
    return "application/octet-stream";
}

static void serve_static(ipc_sock_t fd, const char *static_dir, const char *url_path, bool head_only)
{
    const char *rel = url_path;
    while (*rel == '/') rel++;
    if (!*rel) rel = "index.html";

    /* Strict path traversal check */
    if (strstr(rel, "..") != NULL || strchr(rel, '\\') != NULL) {
        send_json_error(fd, 403, "禁止访问该路径", head_only);
        return;
    }

    /* Serve embedded assets directly from memory when no external static_dir is configured */
    if (!static_dir || !*static_dir) {
        for (size_t i = 0; IPC_EMBEDDED_ASSETS[i].rel_path != NULL; i++) {
            if (!strcmp(rel, IPC_EMBEDDED_ASSETS[i].rel_path)) {
                send_response(fd, 200,
                              IPC_EMBEDDED_ASSETS[i].content_type,
                              "no-store",
                              IPC_EMBEDDED_ASSETS[i].data,
                              IPC_EMBEDDED_ASSETS[i].len,
                              head_only);
                return;
            }
        }
        send_json_error(fd, 404, "页面或资源不存在", head_only);
        return;
    }

    char candidate[PATH_MAX];
    int n = snprintf(candidate, sizeof(candidate), "%s/%s", static_dir, rel);
    if (n <= 0 || (size_t)n >= sizeof(candidate)) {
        send_json_error(fd, 404, "页面或资源不存在", head_only);
        return;
    }

    struct stat st;
    if (stat(candidate, &st) == 0 && S_ISDIR(st.st_mode)) {
        size_t cl = strlen(candidate);
        snprintf(candidate + cl, sizeof(candidate) - cl, "/index.html");
    }

    char resolved[PATH_MAX];
#ifdef _WIN32
    if (!_fullpath(resolved, candidate, sizeof(resolved))) {
        send_json_error(fd, 404, "页面或资源不存在", head_only);
        return;
    }
    size_t dlen = strlen(static_dir);
    if (strncasecmp(resolved, static_dir, dlen) != 0 ||
        (resolved[dlen] != '/' && resolved[dlen] != '\\' && resolved[dlen] != '\0')) {
        send_json_error(fd, 403, "禁止访问该路径", head_only);
        return;
    }
#else
    if (!realpath(candidate, resolved)) {
        send_json_error(fd, 404, "页面或资源不存在", head_only);
        return;
    }
    size_t dlen = strlen(static_dir);
    if (strncmp(resolved, static_dir, dlen) != 0 ||
        (resolved[dlen] != '/' && resolved[dlen] != '\0')) {
        send_json_error(fd, 403, "禁止访问该路径", head_only);
        return;
    }
#endif
    if (stat(resolved, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > 8 * 1024 * 1024) {
        send_json_error(fd, 404, "页面或资源不存在", head_only);
        return;
    }

    FILE *fp = fopen(resolved, "rb");
    if (!fp) {
        send_json_error(fd, 500, "读取静态资源失败", head_only);
        return;
    }
    size_t fsz = (size_t)st.st_size;
    uint8_t *buf = malloc(fsz > 0 ? fsz : 1);
    if (!buf) {
        fclose(fp);
        send_json_error(fd, 500, "内存不足", head_only);
        return;
    }
    size_t rd = (fsz > 0) ? fread(buf, 1, fsz, fp) : 0;
    fclose(fp);
    send_response(fd, 200, guess_mime(resolved), "no-cache", buf, rd, head_only);
    free(buf);
}

static void handle_client_request(client_ctx_t *ctx)
{
    ipc_sock_t fd = ctx->cfd;
    ipc_http_server_t *srv = ctx->srv;

    ipc_sock_set_blocking(fd);
    ipc_sock_set_nodelay(fd);
    ipc_sock_set_timeouts(fd, 10000, 20000);

    char *buf = malloc(MAX_HTTP_HEADER + MAX_HTTP_BODY + 1);
    if (!buf) return;

    size_t total = 0;
    char *hdr_end = NULL;
    while (total < MAX_HTTP_HEADER) {
        ptrdiff_t n = recv_wait(fd, buf + total, MAX_HTTP_HEADER - total, 10000);
        if (n <= 0) break;
        total += (size_t)n;
        buf[total] = '\0';
        hdr_end = strstr(buf, "\r\n\r\n");
        if (hdr_end) break;
    }
    if (!hdr_end) {
        free(buf);
        return;
    }

    size_t hdr_bytes = (size_t)(hdr_end - buf) + 4;
    char method[16] = "", raw_target[512] = "";
    if (sscanf(buf, "%15s %511s", method, raw_target) != 2) {
        send_json_error(fd, 400, "无效的 HTTP 请求", false);
        free(buf);
        return;
    }

    /* Strip query string */
    char *qmark = strchr(raw_target, '?');
    if (qmark) *qmark = '\0';

    /* Parse Content-Length */
    long content_len = 0;
    char *cl_hdr = ipc_strcasestr(buf, "\r\nContent-Length:");
    if (cl_hdr && cl_hdr < hdr_end) {
        content_len = strtol(cl_hdr + 17, NULL, 10);
        if (content_len < 0) content_len = 0;
        if (content_len > MAX_HTTP_BODY) {
            send_json_error(fd, 413, "请求体过大", false);
            free(buf);
            return;
        }
    }

    size_t need_total = hdr_bytes + (size_t)content_len;
    while (total < need_total) {
        ptrdiff_t n = recv_wait(fd, buf + total, need_total - total, 10000);
        if (n <= 0) break;
        total += (size_t)n;
    }
    buf[total] = '\0';

    if (srv->access_log) {
        fprintf(stderr, "[HTTP] %s %s %s\n", ctx->peer_ip, method, raw_target);
    }

    bool is_get = !strcmp(method, "GET");
    bool is_head = !strcmp(method, "HEAD");
    bool is_post = !strcmp(method, "POST");

    /* Optional HTTP Basic Authentication */
    if (srv->expected_auth[0]) {
        char auth_hdr[512];
        if (!get_http_header(buf, hdr_end, "Authorization", auth_hdr, sizeof(auth_hdr)) ||
            !ct_str_eq(auth_hdr, srv->expected_auth)) {
            send_unauthorized(fd, is_head);
            free(buf);
            return;
        }
    }

    if (is_get || is_head) {
        strbuf_t sb;
        sb_init(&sb);
        if (!strcmp(raw_target, "/api/status")) {
            ipc_engine_status(srv->engine, &sb);
            send_json(fd, 200, sb.data, is_head);
        } else if (!strcmp(raw_target, "/api/interfaces")) {
            ipc_engine_list_interfaces_json(srv->engine, &sb);
            send_json(fd, 200, sb.data, is_head);
        } else if (!strcmp(raw_target, "/api/config")) {
            ipc_engine_get_config_json(srv->engine, &sb);
            send_json(fd, 200, sb.data, is_head);
        } else if (!strcmp(raw_target, "/api/health")) {
            ipc_engine_health_json(srv->engine, &sb);
            send_json(fd, 200, sb.data, is_head);
        } else if (!strncmp(raw_target, "/api/", 5)) {
            send_json_error(fd, 404, "未知的 API 路径", is_head);
        } else {
            serve_static(fd, srv->static_dir, raw_target, is_head);
        }
        sb_free(&sb);
        free(buf);
        return;
    }

    if (is_post) {
        if (srv->readonly_mode) {
            send_json_error(fd, 403, "当前服务运行在只读模式 (--readonly)，禁止修改配置或触发扫描", false);
            free(buf);
            return;
        }
        /* Same-origin CSRF defense for browser POST requests */
        char origin_hdr[256] = "", host_hdr[256] = "";
        get_http_header(buf, hdr_end, "Host", host_hdr, sizeof(host_hdr));
        if (get_http_header(buf, hdr_end, "Origin", origin_hdr, sizeof(origin_hdr)) &&
            !origin_matches_host(origin_hdr, host_hdr)) {
            send_json_error(fd, 403, "跨站请求被拒绝 (Origin 与 Host 不匹配)", false);
            free(buf);
            return;
        }

        const char *body = buf + hdr_bytes;
        size_t blen = (total > hdr_bytes) ? (total - hdr_bytes) : 0;
        jval_t *jbody = NULL;
        if (blen > 0) {
            jbody = json_parse(body, blen);
            if (!jbody || jbody->type != J_OBJECT) {
                json_free(jbody);
                send_json_error(fd, 400, "无效的 JSON 请求对象", false);
                free(buf);
                return;
            }
        }

        strbuf_t sb;
        sb_init(&sb);
        if (!strcmp(raw_target, "/api/scan")) {
            bool ok = ipc_engine_scan(srv->engine, &sb);
            send_json(fd, ok ? 200 : 409, sb.data, false);
        } else if (!strcmp(raw_target, "/api/scan/cancel")) {
            bool ok = ipc_engine_cancel_scan(srv->engine, &sb);
            send_json(fd, ok ? 200 : 409, sb.data, false);
        } else if (!strcmp(raw_target, "/api/l3-scan")) {
            const char *subnet = jval_str(jval_get(jbody, "subnet"), "");
            if (!subnet || !*subnet) {
                send_json_error(fd, 400, "必须先指定三层扫描的目标网段（例如 192.168.2.0/24）", false);
            } else {
                bool temp_route = srv->disable_temp_route
                    ? false
                    : jval_as_bool(jval_get(jbody, "temp_route"), true, NULL);
                const char *gateway = jval_str(jval_get(jbody, "gateway"), "");
                bool temp_ip = srv->disable_temp_route
                    ? false
                    : jval_as_bool(jval_get(jbody, "temp_ip"), true, NULL);
                int hports[16];
                size_t nhports = 0;
                const jval_t *jp = jval_get(jbody, "ports");
                if (jp && jp->type == J_ARRAY) {
                    for (size_t i = 0; i < jp->u.arr.count && nhports < 16; i++) {
                        bool pok = false;
                        int pv = jval_as_int(jp->u.arr.items[i], 0, &pok);
                        if (pok && pv >= 1 && pv <= 65535) hports[nhports++] = pv;
                    }
                } else if (jp && jp->type == J_STR) {
                    nhports = ipc_parse_port_list(jp->u.str, hports, 16);
                }
                int status_code = 200;
                ipc_engine_l3_scan(srv->engine, subnet, temp_route, gateway, temp_ip,
                                   nhports > 0 ? hports : NULL, nhports, &sb, &status_code);
                send_json(fd, status_code, sb.data, false);
            }
        } else if (!strcmp(raw_target, "/api/clear")) {
            bool ok = ipc_engine_clear(srv->engine, &sb);
            send_json(fd, ok ? 200 : 409, sb.data, false);
        } else if (!strcmp(raw_target, "/api/probe-device")) {
            const char *ip = jval_str(jval_get(jbody, "ip"), "");
            int ports[16];
            size_t nports = 0;
            const jval_t *jports = jval_get(jbody, "ports");
            if (jports && jports->type == J_ARRAY) {
                for (size_t i = 0; i < jports->u.arr.count && nports < 16; i++) {
                    bool pok = false;
                    int pv = jval_as_int(jports->u.arr.items[i], 0, &pok);
                    if (pok && pv >= 1 && pv <= 65535) ports[nports++] = pv;
                }
            }
            int status_code = 200;
            ipc_engine_probe_device(srv->engine, ip, nports > 0 ? ports : NULL, nports, &sb, &status_code);
            send_json(fd, status_code, sb.data, false);
        } else if (!strcmp(raw_target, "/api/service/start")) {
            bool ok = ipc_engine_start(srv->engine, jbody, &sb);
            send_json(fd, ok ? 200 : 400, sb.data, false);
        } else if (!strcmp(raw_target, "/api/service/stop")) {
            ipc_engine_stop(srv->engine, &sb);
            send_json(fd, 200, sb.data, false);
        } else if (!strcmp(raw_target, "/api/config")) {
            bool auto_start = jval_as_bool(jval_get(jbody, "auto_start"), false, NULL);
            bool ok = ipc_engine_update_config(srv->engine, jbody, auto_start, &sb);
            send_json(fd, ok ? 200 : 400, sb.data, false);
        } else {
            send_json_error(fd, 404, "未知的 API 路径", false);
        }
        sb_free(&sb);
        json_free(jbody);
        free(buf);
        return;
    }

    send_json_error(fd, 405, "不支持的 HTTP 方法", false);
    free(buf);
}

static void *client_thread_fn(void *arg)
{
    client_ctx_t *ctx = (client_ctx_t *)arg;
    handle_client_request(ctx);

    /* Graceful half-close so peer finishes reading static assets before socket teardown */
    ipc_sock_shutdown_write(ctx->cfd);
    ipc_pollfd_t dpfd = { .fd = (SOCKET_CAST)ctx->cfd, .events = POLLIN, .revents = 0 };
    char drain[256];
    for (int i = 0; i < 4; i++) {
        int rc = ipc_poll(&dpfd, 1, 50);
        if (rc <= 0) break;
        if (ipc_recv_data(ctx->cfd, drain, sizeof(drain)) <= 0) break;
    }
    ipc_close_sock(ctx->cfd);

    ipc_http_server_t *srv = ctx->srv;
    ipc_mutex_lock(&srv->active_lock);
    srv->active_clients--;
    ipc_mutex_unlock(&srv->active_lock);
    free(ctx);
    return NULL;
}

ipc_http_server_t *ipc_http_start(const ipc_http_opts_t *opts, ipc_engine_t *engine,
                                  char *err, size_t err_sz)
{
    const char *host = (opts && opts->host && *opts->host) ? opts->host : "0.0.0.0";
    int port = opts ? opts->port : 8080;
    const char *static_dir = opts ? opts->static_dir : NULL;
    char ebuf[128];

    char resolved_static[PATH_MAX] = "";
    if (static_dir && *static_dir) {
#ifdef _WIN32
        if (!_fullpath(resolved_static, static_dir, sizeof(resolved_static))) {
            if (err) snprintf(err, err_sz, "找不到静态资源目录: %s", static_dir);
            return NULL;
        }
#else
        if (!realpath(static_dir, resolved_static)) {
            if (err) snprintf(err, err_sz, "找不到静态资源目录: %s", static_dir);
            return NULL;
        }
#endif
    }

    ipc_sock_t lfd = (ipc_sock_t)socket(AF_INET, SOCK_STREAM, 0);
    if (!IPC_SOCK_VALID(lfd)) {
        if (err) snprintf(err, err_sz, "socket(): %s", ipc_sock_strerror(ipc_sock_errno(), ebuf, sizeof(ebuf)));
        return NULL;
    }
    int one = 1;
    ipc_setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    ipc_sock_set_cloexec(lfd);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (!strcmp(host, "0.0.0.0") || !strcmp(host, "::")) {
        sa.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
        if (err) snprintf(err, err_sz, "无效的监听地址: %s", host);
        ipc_close_sock(lfd);
        return NULL;
    }

    if (bind((SOCKET_CAST)lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        if (err) snprintf(err, err_sz, "无法绑定 HTTP 端口 %s:%d: %s", host, port,
                          ipc_sock_strerror(ipc_sock_errno(), ebuf, sizeof(ebuf)));
        ipc_close_sock(lfd);
        return NULL;
    }
    if (listen((SOCKET_CAST)lfd, 64) != 0) {
        if (err) snprintf(err, err_sz, "listen(): %s", ipc_sock_strerror(ipc_sock_errno(), ebuf, sizeof(ebuf)));
        ipc_close_sock(lfd);
        return NULL;
    }
    ipc_sock_set_nonblock(lfd);

    ipc_http_server_t *srv = calloc(1, sizeof(*srv));
    if (!srv) { ipc_close_sock(lfd); return NULL; }
    srv->listen_fd = lfd;
    srv->engine = engine;
    ipc_strlcpy(srv->static_dir, resolved_static, sizeof(srv->static_dir));
    srv->access_log = opts ? opts->access_log : false;
    srv->readonly_mode = opts ? opts->readonly_mode : false;
    srv->disable_temp_route = opts ? opts->disable_temp_route : false;
    if (opts && opts->basic_auth && opts->basic_auth[0]) {
        char b64[440];
        base64_encode((const uint8_t *)opts->basic_auth, strlen(opts->basic_auth), b64, sizeof(b64));
        snprintf(srv->expected_auth, sizeof(srv->expected_auth), "Basic %s", b64);
    }
    ipc_mutex_init(&srv->active_lock);
    return srv;
}

void ipc_http_serve_forever(ipc_http_server_t *srv, volatile int *stop_flag)
{
    while (!(*stop_flag)) {
        ipc_pollfd_t pfd = { .fd = (SOCKET_CAST)srv->listen_fd, .events = POLLIN, .revents = 0 };
        int rc = ipc_poll(&pfd, 1, 250);
        if (rc < 0) {
            if (ipc_sock_is_eintr(ipc_sock_errno())) continue;
            break;
        }
        if (rc == 0) continue;

        for (;;) {
            struct sockaddr_in peer;
            socklen_t plen = sizeof(peer);
            ipc_sock_t cfd = (ipc_sock_t)accept((SOCKET_CAST)srv->listen_fd, (struct sockaddr *)&peer, &plen);
            if (!IPC_SOCK_VALID(cfd)) {
                int e = ipc_sock_errno();
                if (ipc_sock_is_wouldblock(e) || ipc_sock_is_eintr(e)) break;
                break;
            }
            ipc_sock_set_cloexec(cfd);
            ipc_sock_set_blocking(cfd);
            ipc_sock_set_nodelay(cfd);

            ipc_mutex_lock(&srv->active_lock);
            if (srv->active_clients >= MAX_ACTIVE_CLIENTS) {
                ipc_mutex_unlock(&srv->active_lock);
                ipc_close_sock(cfd);
                continue;
            }
            srv->active_clients++;
            ipc_mutex_unlock(&srv->active_lock);

            client_ctx_t *ctx = calloc(1, sizeof(*ctx));
            if (!ctx) {
                ipc_close_sock(cfd);
                ipc_mutex_lock(&srv->active_lock);
                srv->active_clients--;
                ipc_mutex_unlock(&srv->active_lock);
                continue;
            }
            ctx->srv = srv;
            ctx->cfd = cfd;
            inet_ntop(AF_INET, &peer.sin_addr, ctx->peer_ip, sizeof(ctx->peer_ip));

            if (!ipc_thread_create(NULL, client_thread_fn, ctx, true)) {
                ipc_close_sock(cfd);
                free(ctx);
                ipc_mutex_lock(&srv->active_lock);
                srv->active_clients--;
                ipc_mutex_unlock(&srv->active_lock);
            }
        }
    }
}

void ipc_http_close(ipc_http_server_t *srv)
{
    if (!srv) return;
    if (IPC_SOCK_VALID(srv->listen_fd)) { ipc_close_sock(srv->listen_fd); srv->listen_fd = IPC_INVALID_SOCK; }
    if (srv->engine) {
        /* Cancel any in-flight blocking L3 scan so client threads exit promptly */
        ipc_engine_cancel_scan(srv->engine, NULL);
    }
    /* Wait for all in-flight HTTP threads to finish before freeing srv */
    for (int i = 0; i < 220; i++) {
        ipc_mutex_lock(&srv->active_lock);
        int active = srv->active_clients;
        ipc_mutex_unlock(&srv->active_lock);
        if (active <= 0) break;
        ipc_sleep_ms(50);
    }
    ipc_mutex_destroy(&srv->active_lock);
    free(srv);
}
