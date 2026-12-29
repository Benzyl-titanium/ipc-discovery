/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ipc.h"
#include "static_assets.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#define MAX_HTTP_HEADER     16384
#define MAX_HTTP_BODY       65536
#define MAX_ACTIVE_CLIENTS  32

struct ipc_http_server {
    int            listen_fd;
    ipc_engine_t  *engine;
    char           static_dir[PATH_MAX];
    bool           access_log;
    pthread_mutex_t active_lock;
    int            active_clients;
};

typedef struct {
    ipc_http_server_t *srv;
    int                cfd;
    char               peer_ip[46];
} client_ctx_t;

static bool write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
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
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 409: return "Conflict";
        case 413: return "Payload Too Large";
        case 500: return "Internal Server Error";
        default:  return "Error";
    }
}

static void send_response(int fd, int status, const char *ctype, const char *cache_ctrl,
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
    if (hlen > 0) write_all(fd, hdr, (size_t)hlen);
    if (!head_only && body && body_len > 0) write_all(fd, body, body_len);
}

static void send_json(int fd, int status, const char *json_str, bool head_only)
{
    const char *s = json_str ? json_str : "{}";
    send_response(fd, status, "application/json; charset=utf-8", "no-store", s, strlen(s), head_only);
}

static void send_json_error(int fd, int status, const char *msg, bool head_only)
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

static void serve_static(int fd, const char *static_dir, const char *url_path, bool head_only)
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
                              "no-cache",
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
    int fd = ctx->cfd;
    ipc_http_server_t *srv = ctx->srv;

    struct timeval tv_r = { .tv_sec = 10, .tv_usec = 0 };
    struct timeval tv_w = { .tv_sec = 20, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv_r, sizeof(tv_r));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv_w, sizeof(tv_w));

    char *buf = malloc(MAX_HTTP_HEADER + MAX_HTTP_BODY + 1);
    if (!buf) return;

    size_t total = 0;
    char *hdr_end = NULL;
    while (total < MAX_HTTP_HEADER) {
        ssize_t n = recv(fd, buf + total, MAX_HTTP_HEADER - total, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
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
    char *cl_hdr = strcasestr(buf, "\r\nContent-Length:");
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
        ssize_t n = recv(fd, buf + total, need_total - total, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        total += (size_t)n;
    }
    buf[total] = '\0';

    if (srv->access_log) {
        fprintf(stderr, "[HTTP] %s %s %s\n", ctx->peer_ip, method, raw_target);
    }

    bool is_get = !strcmp(method, "GET");
    bool is_head = !strcmp(method, "HEAD");
    bool is_post = !strcmp(method, "POST");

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
        } else if (!strcmp(raw_target, "/api/l3-scan")) {
            const char *subnet = jval_str(jval_get(jbody, "subnet"), "");
            if (!subnet || !*subnet) {
                send_json_error(fd, 400, "必须先指定三层扫描的目标网段（例如 192.168.2.0/24）", false);
            } else {
                bool temp_route = jval_as_bool(jval_get(jbody, "temp_route"), true, NULL);
                const char *gateway = jval_str(jval_get(jbody, "gateway"), "");
                bool temp_ip = jval_as_bool(jval_get(jbody, "temp_ip"), true, NULL);
                int status_code = 200;
                ipc_engine_l3_scan(srv->engine, subnet, temp_route, gateway, temp_ip, &sb, &status_code);
                send_json(fd, status_code, sb.data, false);
            }
        } else if (!strcmp(raw_target, "/api/clear")) {
            bool ok = ipc_engine_clear(srv->engine, &sb);
            send_json(fd, ok ? 200 : 409, sb.data, false);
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
    close(ctx->cfd);

    ipc_http_server_t *srv = ctx->srv;
    pthread_mutex_lock(&srv->active_lock);
    srv->active_clients--;
    pthread_mutex_unlock(&srv->active_lock);
    free(ctx);
    return NULL;
}

ipc_http_server_t *ipc_http_start(const char *host, int port, ipc_engine_t *engine,
                                  const char *static_dir, bool access_log,
                                  char *err, size_t err_sz)
{
    char resolved_static[PATH_MAX] = "";
    if (static_dir && *static_dir) {
        if (!realpath(static_dir, resolved_static)) {
            if (err) snprintf(err, err_sz, "找不到静态资源目录: %s", static_dir);
            return NULL;
        }
    }

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        if (err) snprintf(err, err_sz, "socket(): %s", strerror(errno));
        return NULL;
    }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    fcntl(lfd, F_SETFD, FD_CLOEXEC);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (!host || !*host || !strcmp(host, "0.0.0.0") || !strcmp(host, "::")) {
        sa.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
        if (err) snprintf(err, err_sz, "无效的监听地址: %s", host);
        close(lfd);
        return NULL;
    }

    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        if (err) snprintf(err, err_sz, "无法绑定 HTTP 端口 %s:%d: %s", host, port, strerror(errno));
        close(lfd);
        return NULL;
    }
    if (listen(lfd, 32) != 0) {
        if (err) snprintf(err, err_sz, "listen(): %s", strerror(errno));
        close(lfd);
        return NULL;
    }
    fcntl(lfd, F_SETFL, O_NONBLOCK);

    ipc_http_server_t *srv = calloc(1, sizeof(*srv));
    if (!srv) { close(lfd); return NULL; }
    srv->listen_fd = lfd;
    srv->engine = engine;
    ipc_strlcpy(srv->static_dir, resolved_static, sizeof(srv->static_dir));
    srv->access_log = access_log;
    pthread_mutex_init(&srv->active_lock, NULL);
    return srv;
}

void ipc_http_serve_forever(ipc_http_server_t *srv, volatile int *stop_flag)
{
    while (!(*stop_flag)) {
        struct pollfd pfd = { .fd = srv->listen_fd, .events = POLLIN };
        int rc = poll(&pfd, 1, 250);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) continue;

        for (;;) {
            struct sockaddr_in peer;
            socklen_t plen = sizeof(peer);
            int cfd = accept(srv->listen_fd, (struct sockaddr *)&peer, &plen);
            if (cfd < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
                break;
            }
            fcntl(cfd, F_SETFD, FD_CLOEXEC);

            pthread_mutex_lock(&srv->active_lock);
            if (srv->active_clients >= MAX_ACTIVE_CLIENTS) {
                pthread_mutex_unlock(&srv->active_lock);
                close(cfd);
                continue;
            }
            srv->active_clients++;
            pthread_mutex_unlock(&srv->active_lock);

            client_ctx_t *ctx = calloc(1, sizeof(*ctx));
            if (!ctx) {
                close(cfd);
                pthread_mutex_lock(&srv->active_lock);
                srv->active_clients--;
                pthread_mutex_unlock(&srv->active_lock);
                continue;
            }
            ctx->srv = srv;
            ctx->cfd = cfd;
            inet_ntop(AF_INET, &peer.sin_addr, ctx->peer_ip, sizeof(ctx->peer_ip));

            pthread_t tid;
            pthread_attr_t attr;
            pthread_attr_init(&attr);
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            pthread_attr_setstacksize(&attr, 256 * 1024);
            if (pthread_create(&tid, &attr, client_thread_fn, ctx) != 0) {
                close(cfd);
                free(ctx);
                pthread_mutex_lock(&srv->active_lock);
                srv->active_clients--;
                pthread_mutex_unlock(&srv->active_lock);
            }
            pthread_attr_destroy(&attr);
        }
    }
}

void ipc_http_close(ipc_http_server_t *srv)
{
    if (!srv) return;
    if (srv->listen_fd >= 0) { close(srv->listen_fd); srv->listen_fd = -1; }
    /* Wait briefly for in-flight HTTP threads to finish */
    for (int i = 0; i < 30; i++) {
        pthread_mutex_lock(&srv->active_lock);
        int active = srv->active_clients;
        pthread_mutex_unlock(&srv->active_lock);
        if (active <= 0) break;
        usleep(50000);
    }
    pthread_mutex_destroy(&srv->active_lock);
    free(srv);
}
