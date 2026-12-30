/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ipc.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- L3 HTTP / ONVIF / ISAPI / LAPI / Dahua / RTSP Probing ---------------- */

static ipc_sock_t tcp_connect_timeout(const char *ip, int port, int timeout_ms)
{
    ipc_sock_t fd = (ipc_sock_t)socket(AF_INET, SOCK_STREAM, 0);
    if (!IPC_SOCK_VALID(fd)) return IPC_INVALID_SOCK;
    ipc_sock_set_nonblock(fd);
    ipc_sock_set_cloexec(fd);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) { ipc_close_sock(fd); return IPC_INVALID_SOCK; }

    int rc = connect((SOCKET_CAST)fd, (struct sockaddr *)&sa, sizeof(sa));
    if (rc == 0) return fd;
    if (!ipc_sock_is_inprogress(ipc_sock_errno())) { ipc_close_sock(fd); return IPC_INVALID_SOCK; }

    ipc_pollfd_t pfd = { .fd = (SOCKET_CAST)fd, .events = POLLOUT, .revents = 0 };
    rc = ipc_poll(&pfd, 1, timeout_ms);
    if (rc <= 0) { ipc_close_sock(fd); return IPC_INVALID_SOCK; }
    int soerr = 0;
    socklen_t slen = sizeof(soerr);
    if (ipc_getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 || soerr != 0) {
        ipc_close_sock(fd);
        return IPC_INVALID_SOCK;
    }
    return fd;
}

static bool send_all_timeout(ipc_sock_t fd, const void *buf, size_t len, int timeout_ms)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    uint64_t deadline = ipc_mono_ms() + (uint64_t)timeout_ms;
    while (sent < len) {
        uint64_t now = ipc_mono_ms();
        if (now >= deadline) return false;
        ipc_pollfd_t pfd = { .fd = (SOCKET_CAST)fd, .events = POLLOUT, .revents = 0 };
        int rc = ipc_poll(&pfd, 1, (int)(deadline - now));
        if (rc <= 0) return false;
        ptrdiff_t n = ipc_send_nosig(fd, p + sent, len - sent);
        if (n <= 0) {
            int e = ipc_sock_errno();
            if (n < 0 && (ipc_sock_is_wouldblock(e) || ipc_sock_is_eintr(e))) continue;
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

typedef struct {
    int   status;
    char  server[160];
    char  www_auth[256];
    char *body;
    size_t body_len;
} http_resp_t;

static void http_resp_free(http_resp_t *r)
{
    free(r->body);
    r->body = NULL;
    r->body_len = 0;
}

static bool http_raw_request(const char *ip, int port, const char *method, const char *path,
                             const char *body, const char *content_type, int timeout_ms,
                             http_resp_t *out)
{
    memset(out, 0, sizeof(*out));
    ipc_sock_t fd = tcp_connect_timeout(ip, port, timeout_ms);
    if (!IPC_SOCK_VALID(fd)) return false;

    strbuf_t req;
    sb_init(&req);
    size_t blen = body ? strlen(body) : 0;
    sb_appendf(&req, "%s %s HTTP/1.1\r\nHost: %s", method, path, ip);
    if (port != 80) sb_appendf(&req, ":%d", port);
    sb_appendf(&req, "\r\nUser-Agent: IPCDiscovery/%s\r\nAccept: */*\r\nConnection: close\r\n", IPC_VERSION);
    if (content_type && *content_type) sb_appendf(&req, "Content-Type: %s\r\n", content_type);
    if (body) sb_appendf(&req, "Content-Length: %zu\r\n", blen);
    sb_append(&req, "\r\n");
    if (body && blen > 0) sb_append_n(&req, body, blen);

    bool ok = send_all_timeout(fd, req.data, req.len, timeout_ms);
    sb_free(&req);
    if (!ok) { ipc_close_sock(fd); return false; }

    /* Read up to 36 KB response into heap buffer */
    size_t max_read = 36864;
    char *raw = malloc(max_read + 1);
    if (!raw) { ipc_close_sock(fd); return false; }
    size_t got = 0;
    uint64_t deadline = ipc_mono_ms() + (uint64_t)timeout_ms;
    while (got < max_read) {
        uint64_t now = ipc_mono_ms();
        if (now >= deadline) break;
        ipc_pollfd_t pfd = { .fd = (SOCKET_CAST)fd, .events = POLLIN, .revents = 0 };
        int rc = ipc_poll(&pfd, 1, (int)(deadline - now));
        if (rc <= 0) break;
        ptrdiff_t n = ipc_recv_data(fd, raw + got, max_read - got);
        if (n <= 0) {
            int e = ipc_sock_errno();
            if (n < 0 && (ipc_sock_is_wouldblock(e) || ipc_sock_is_eintr(e))) continue;
            break;
        }
        got += (size_t)n;
    }
    ipc_close_sock(fd);
    raw[got] = '\0';

    if (got < 12 || strncasecmp(raw, "HTTP/", 5) != 0) {
        free(raw);
        return false;
    }
    const char *sp = strchr(raw, ' ');
    if (!sp) { free(raw); return false; }
    out->status = atoi(sp + 1);

    char *hdr_end = strstr(raw, "\r\n\r\n");
    size_t sep_len = 4;
    if (!hdr_end) { hdr_end = strstr(raw, "\n\n"); sep_len = 2; }
    size_t hdr_len = hdr_end ? (size_t)(hdr_end - raw) : got;

    /* Extract Server and WWW-Authenticate headers */
    char *line = raw;
    char *limit = raw + hdr_len;
    while (line < limit) {
        char *eol = memchr(line, '\n', (size_t)(limit - line));
        size_t llen = eol ? (size_t)(eol - line) : (size_t)(limit - line);
        if (llen > 0 && line[llen - 1] == '\r') llen--;
        if (llen > 7 && !strncasecmp(line, "server:", 7)) {
            char tmp[160];
            size_t vl = llen - 7;
            if (vl >= sizeof(tmp)) vl = sizeof(tmp) - 1;
            memcpy(tmp, line + 7, vl);
            tmp[vl] = '\0';
            ipc_trim(tmp);
            ipc_strlcpy(out->server, tmp, sizeof(out->server));
        } else if (llen > 17 && !strncasecmp(line, "www-authenticate:", 17)) {
            char tmp[256];
            size_t vl = llen - 17;
            if (vl >= sizeof(tmp)) vl = sizeof(tmp) - 1;
            memcpy(tmp, line + 17, vl);
            tmp[vl] = '\0';
            ipc_trim(tmp);
            ipc_strlcpy(out->www_auth, tmp, sizeof(out->www_auth));
        }
        line = eol ? eol + 1 : limit;
    }

    if (hdr_end) {
        const char *bstart = hdr_end + sep_len;
        size_t bl = got - (size_t)(bstart - raw);
        out->body = malloc(bl + 1);
        if (out->body) {
            memcpy(out->body, bstart, bl);
            out->body[bl] = '\0';
            out->body_len = bl;
        }
    }
    free(raw);
    return true;
}

static const char *SOAP_DATE_TIME =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
    "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" "
    "xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\">"
    "<s:Body><tds:GetSystemDateAndTime/></s:Body></s:Envelope>";

static const char *SOAP_CAPABILITIES =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
    "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" "
    "xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\">"
    "<s:Body><tds:GetCapabilities><tds:Category>All</tds:Category></tds:GetCapabilities></s:Body></s:Envelope>";

static const char *SOAP_SCOPES =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
    "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" "
    "xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\">"
    "<s:Body><tds:GetScopes/></s:Body></s:Envelope>";

static const char *SOAP_DEVICE_INFO =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
    "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" "
    "xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\">"
    "<s:Body><tds:GetDeviceInformation/></s:Body></s:Envelope>";

static const char *SOAP_NET_IFACES =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
    "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" "
    "xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\">"
    "<s:Body><tds:GetNetworkInterfaces/></s:Body></s:Envelope>";

static const char *SOAP_ENDPOINT_REF =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
    "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" "
    "xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\">"
    "<s:Body><tds:GetEndpointReference/></s:Body></s:Envelope>";

bool ipc_probe_rtsp_port(const char *ip, int port, char *banner_out, size_t banner_sz)
{
    if (banner_out && banner_sz > 0) banner_out[0] = '\0';
    if (!ip || !*ip || port <= 0 || port > 65535) return false;
    ipc_sock_t rfd = tcp_connect_timeout(ip, port, 350);
    if (!IPC_SOCK_VALID(rfd)) return false;

    bool ok = false;
    char req[256];
    int rn = snprintf(req, sizeof(req),
                      "OPTIONS rtsp://%s:%d/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: IPCDiscovery\r\n\r\n",
                      ip, port);
    if (rn > 0 && send_all_timeout(rfd, req, (size_t)rn, 400)) {
        ipc_pollfd_t pfd = { .fd = (SOCKET_CAST)rfd, .events = POLLIN, .revents = 0 };
        if (ipc_poll(&pfd, 1, 450) > 0) {
            char rbuf[1024];
            ptrdiff_t n = ipc_recv_data(rfd, rbuf, sizeof(rbuf) - 1);
            if (n > 8) {
                rbuf[n] = '\0';
                if (!strncmp(rbuf, "RTSP/1.0", 8)) {
                    ok = true;
                    char *srv = ipc_strcasestr(rbuf, "\nserver:");
                    if (srv && banner_out && banner_sz > 0) {
                        srv += 8;
                        char *eol = strpbrk(srv, "\r\n");
                        if (eol) *eol = '\0';
                        ipc_trim(srv);
                        bool has_digit = false;
                        for (const char *p = srv; *p; p++) if (isdigit((unsigned char)*p)) has_digit = true;
                        if (has_digit && strncasecmp(srv, "gsoap", 5) &&
                            strncasecmp(srv, "rtsp server", 11) && strncasecmp(srv, "live555", 7)) {
                            ipc_strlcpy(banner_out, srv, banner_sz);
                        }
                    }
                }
            }
        }
    }
    ipc_close_sock(rfd);
    return ok;
}

static bool extract_html_title(const char *html, char *out, size_t out_sz)
{
    if (!html || !out || out_sz == 0) return false;
    out[0] = '\0';
    const char *s = ipc_strcasestr(html, "<title");
    if (!s) return false;
    s = strchr(s, '>');
    if (!s) return false;
    s++;
    const char *e = ipc_strcasestr(s, "</title>");
    if (!e || e <= s) return false;
    size_t len = (size_t)(e - s);
    if (len >= out_sz) len = out_sz - 1;
    memcpy(out, s, len);
    out[len] = '\0';
    ipc_trim(out);
    return out[0] != '\0';
}

/* ---------------- LAN Hostname / Reverse DNS PTR Resolver ---------------- */

static void normalize_lan_hostname(const char *raw, char *out, size_t out_sz)
{
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if (!raw || !*raw) return;

    char tmp[256];
    ipc_strlcpy(tmp, raw, sizeof(tmp));
    ipc_trim(tmp);
    size_t n = strlen(tmp);
    while (n > 0 && tmp[n - 1] == '.') tmp[--n] = '\0';
    if (n == 0) return;

    static const char *const suffixes[] = {
        ".home.arpa", ".localdomain", ".localnet", ".internal",
        ".lan", ".local", ".home", ".corp", ".arpa", NULL
    };
    for (int i = 0; suffixes[i]; i++) {
        size_t sl = strlen(suffixes[i]);
        if (n > sl && !strcasecmp(tmp + n - sl, suffixes[i])) {
            tmp[n - sl] = '\0';
            n -= sl;
            break;
        }
    }
    if (n == 0 || !strcmp(tmp, "*") || ipc_is_ipv4(tmp)) return;

    bool has_alpha = false;
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)tmp[i];
        if (isalpha(ch)) has_alpha = true;
        if (!(isalnum(ch) || ch == '-' || ch == '_' || ch == '.')) return;
    }
    if (!has_alpha) return;
    ipc_strlcpy(out, tmp, out_sz);
}

bool ipc_hostname_looks_like_model(const char *host)
{
    if (!host || !*host) return false;
    size_t n = strlen(host);
    if (n < 3 || n > 63 || ipc_is_ipv4(host)) return false;

    static const char *const generic_exact[] = {
        "localhost", "unknown", "gateway", "router", "switch", "modem",
        "openwrt", "immortalwrt", "kwrt", "lede", "archlinux", "ubuntu",
        "debian", "fedora", "windows", "raspberrypi", NULL
    };
    for (int i = 0; generic_exact[i]; i++) {
        if (!strcasecmp(host, generic_exact[i])) return false;
    }
    static const char *const client_prefixes[] = {
        "desktop-", "laptop-", "win-", "pc-", "iphone", "ipad",
        "android", "galaxy", "redmi", "xiaomi", "honor-", "oppo",
        "vivo", "macbook", "imac", "minipc", NULL
    };
    for (int i = 0; client_prefixes[i]; i++) {
        if (!strncasecmp(host, client_prefixes[i], strlen(client_prefixes[i]))) return false;
    }

    bool has_alpha = false, has_digit = false;
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)host[i];
        if (isalpha(ch)) has_alpha = true;
        else if (isdigit(ch)) has_digit = true;
        else if (ch != '-' && ch != '_' && ch != '.') return false;
    }
    return has_alpha && has_digit;
}

static bool dns_read_name(const uint8_t *pkt, size_t len, size_t pos,
                          char *out, size_t out_sz, size_t *next_pos_out)
{
    size_t cur = pos;
    size_t end_pos = 0;
    bool jumped = false;
    int jumps = 0;
    size_t w = 0;
    if (out && out_sz > 0) out[0] = '\0';

    while (cur < len) {
        uint8_t b = pkt[cur];
        if (b == 0) {
            cur++;
            if (!jumped) end_pos = cur;
            if (out && out_sz > 0) out[w] = '\0';
            if (next_pos_out) *next_pos_out = end_pos;
            return true;
        }
        if ((b & 0xC0) == 0xC0) {
            if (cur + 1 >= len) return false;
            if (++jumps > 16) return false;
            size_t ptr = (size_t)(((b & 0x3F) << 8) | pkt[cur + 1]);
            if (ptr >= len) return false;
            if (!jumped) {
                end_pos = cur + 2;
                jumped = true;
            }
            cur = ptr;
            continue;
        }
        if ((b & 0xC0) != 0) return false; /* reserved label type */
        cur++;
        if (cur + b > len) return false;
        if (out && out_sz > 0) {
            if (w > 0 && w + 1 < out_sz) out[w++] = '.';
            for (size_t i = 0; i < b && w + 1 < out_sz; i++) {
                out[w++] = (char)pkt[cur + i];
            }
        }
        cur += b;
    }
    return false;
}

bool ipc_parse_dns_ptr_reply(const uint8_t *pkt, size_t len, uint16_t txid,
                             char *host_out, size_t host_sz, int *rcode_out)
{
    if (host_out && host_sz > 0) host_out[0] = '\0';
    if (rcode_out) *rcode_out = -1;
    if (!pkt || len < 12) return false;

    uint16_t rx_id = (uint16_t)((pkt[0] << 8) | pkt[1]);
    uint16_t flags = (uint16_t)((pkt[2] << 8) | pkt[3]);
    uint16_t qdcount = (uint16_t)((pkt[4] << 8) | pkt[5]);
    uint16_t ancount = (uint16_t)((pkt[6] << 8) | pkt[7]);

    if (rx_id != txid || (flags & 0x8000) == 0) return false;
    int rcode = (int)(flags & 0x0F);
    if (rcode_out) *rcode_out = rcode;
    if (rcode != 0 || ancount == 0) return false;

    size_t pos = 12;
    for (uint16_t q = 0; q < qdcount; q++) {
        if (!dns_read_name(pkt, len, pos, NULL, 0, &pos)) return false;
        if (pos + 4 > len) return false;
        pos += 4;
    }

    for (uint16_t a = 0; a < ancount; a++) {
        if (!dns_read_name(pkt, len, pos, NULL, 0, &pos)) return false;
        if (pos + 10 > len) return false;
        uint16_t rtype = (uint16_t)((pkt[pos] << 8) | pkt[pos + 1]);
        uint16_t rclass = (uint16_t)((pkt[pos + 2] << 8) | pkt[pos + 3]);
        uint16_t rdlen = (uint16_t)((pkt[pos + 8] << 8) | pkt[pos + 9]);
        pos += 10;
        if (pos + rdlen > len) return false;
        if (rtype == 12 && rclass == 1) {
            char raw[256] = "";
            if (dns_read_name(pkt, len, pos, raw, sizeof(raw), NULL)) {
                normalize_lan_hostname(raw, host_out, host_sz);
                if (host_out && host_out[0]) return true;
            }
        }
        pos += rdlen;
    }
    return false;
}

static bool is_private_or_loopback_ipv4(const char *ip, bool *is_loopback_out)
{
    if (is_loopback_out) *is_loopback_out = false;
    uint32_t v = 0;
    if (!ipc_parse_ipv4_u32(ip, &v)) return false;
    uint8_t b0 = (uint8_t)(v >> 24);
    uint8_t b1 = (uint8_t)((v >> 16) & 0xFF);
    if (b0 == 127) {
        if (is_loopback_out) *is_loopback_out = true;
        return true;
    }
    if (b0 == 10) return true;
    if (b0 == 172 && b1 >= 16 && b1 <= 31) return true;
    if (b0 == 192 && b1 == 168) return true;
    if (b0 == 169 && b1 == 254) return true;
    if (b0 == 100 && b1 >= 64 && b1 <= 127) return true;
    return false;
}

#ifndef _WIN32
static void parse_resolv_conf_servers(const char *path, strvec_t *lan_dns, strvec_t *loopback_dns)
{
    FILE *fp = fopen(path, "r");
    if (!fp) return;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        if (strncmp(p, "nameserver", 10) != 0 || !isspace((unsigned char)p[10])) continue;
        p += 10;
        while (*p && isspace((unsigned char)*p)) p++;
        char ip[46];
        size_t w = 0;
        while (*p && !isspace((unsigned char)*p) && *p != '#' && *p != '%' && w + 1 < sizeof(ip))
            ip[w++] = *p++;
        ip[w] = '\0';
        bool is_lb = false;
        if (is_private_or_loopback_ipv4(ip, &is_lb)) {
            sv_add_unique(is_lb ? loopback_dns : lan_dns, ip);
        }
    }
    fclose(fp);
}
#endif

static void collect_local_dns_servers(strvec_t *out)
{
    sv_init(out);
    strvec_t lan_dns, lb_dns;
    sv_init(&lan_dns);
    sv_init(&lb_dns);

#ifdef _WIN32
    ULONG buf_sz = 32768;
    IP_ADAPTER_ADDRESSES *addrs = (IP_ADAPTER_ADDRESSES *)malloc(buf_sz);
    if (addrs) {
        ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
        ULONG rc = GetAdaptersAddresses(AF_INET, flags, NULL, addrs, &buf_sz);
        if (rc == ERROR_BUFFER_OVERFLOW) {
            free(addrs);
            addrs = (IP_ADAPTER_ADDRESSES *)malloc(buf_sz);
            if (addrs) rc = GetAdaptersAddresses(AF_INET, flags, NULL, addrs, &buf_sz);
        }
        if (addrs && rc == NO_ERROR) {
            for (IP_ADAPTER_ADDRESSES *aa = addrs; aa; aa = aa->Next) {
                if (aa->OperStatus != IfOperStatusUp || aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
                for (IP_ADAPTER_DNS_SERVER_ADDRESS *ds = aa->FirstDnsServerAddress; ds; ds = ds->Next) {
                    if (!ds->Address.lpSockaddr || ds->Address.lpSockaddr->sa_family != AF_INET) continue;
                    char ip[46] = "";
                    struct sockaddr_in *sin = (struct sockaddr_in *)ds->Address.lpSockaddr;
                    if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip))) {
                        bool is_lb = false;
                        if (is_private_or_loopback_ipv4(ip, &is_lb))
                            sv_add_unique(is_lb ? &lb_dns : &lan_dns, ip);
                    }
                }
                for (IP_ADAPTER_GATEWAY_ADDRESS_LH *gw = aa->FirstGatewayAddress; gw; gw = gw->Next) {
                    if (!gw->Address.lpSockaddr || gw->Address.lpSockaddr->sa_family != AF_INET) continue;
                    char ip[46] = "";
                    struct sockaddr_in *sin = (struct sockaddr_in *)gw->Address.lpSockaddr;
                    if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip))) {
                        bool is_lb = false;
                        if (is_private_or_loopback_ipv4(ip, &is_lb))
                            sv_add_unique(is_lb ? &lb_dns : &lan_dns, ip);
                    }
                }
            }
        }
        free(addrs);
    }
#else
#ifdef __linux__
    parse_resolv_conf_servers("/run/systemd/resolve/resolv.conf", &lan_dns, &lb_dns);
#endif
    parse_resolv_conf_servers("/etc/resolv.conf", &lan_dns, &lb_dns);
#ifdef __linux__
    FILE *rfp = fopen("/proc/net/route", "r");
    if (rfp) {
        char line[256];
        if (fgets(line, sizeof(line), rfp)) {
            while (fgets(line, sizeof(line), rfp)) {
                char iface[64], dest_hex[16], gw_hex[16];
                if (sscanf(line, "%63s %15s %15s", iface, dest_hex, gw_hex) == 3) {
                    if (!strcmp(dest_hex, "00000000") && strcmp(gw_hex, "00000000") != 0) {
                        struct in_addr ga;
                        ga.s_addr = (uint32_t)strtoul(gw_hex, NULL, 16);
                        char gw_ip[46] = "";
                        if (inet_ntop(AF_INET, &ga, gw_ip, sizeof(gw_ip))) {
                            bool is_lb = false;
                            if (is_private_or_loopback_ipv4(gw_ip, &is_lb) && !is_lb)
                                sv_add_unique(&lan_dns, gw_ip);
                        }
                    }
                }
            }
        }
        fclose(rfp);
    }
#endif
#endif

    for (size_t i = 0; i < lan_dns.count && out->count < 4; i++) sv_add_unique(out, lan_dns.items[i]);
    for (size_t i = 0; i < lb_dns.count && out->count < 4; i++) sv_add_unique(out, lb_dns.items[i]);
    sv_free(&lan_dns);
    sv_free(&lb_dns);
}

#ifdef __linux__
static bool lookup_dhcp_leases_file(const char *ip, const char *mac, char *host_out, size_t host_sz)
{
    static const char *const paths[] = {
        "/tmp/dhcp.leases",
        "/var/lib/misc/dnsmasq.leases",
        NULL
    };
    for (int i = 0; paths[i]; i++) {
        FILE *fp = fopen(paths[i], "r");
        if (!fp) continue;
        char line[512];
        while (fgets(line, sizeof(line), fp)) {
            char exp[32], lmac[32], lip[64], lhost[160];
            if (sscanf(line, "%31s %31s %63s %159s", exp, lmac, lip, lhost) == 4) {
                bool match = false;
                if (mac && *mac && !strcasecmp(lmac, mac)) match = true;
                else if (ip && *ip && !strcmp(lip, ip)) match = true;
                if (match && strcmp(lhost, "*") != 0) {
                    normalize_lan_hostname(lhost, host_out, host_sz);
                    if (host_out[0]) {
                        fclose(fp);
                        return true;
                    }
                }
            }
        }
        fclose(fp);
    }
    return false;
}
#endif

static size_t build_dns_ptr_query(const char *ip, uint16_t txid, uint8_t *buf, size_t buf_sz)
{
    uint32_t v = 0;
    if (!ipc_parse_ipv4_u32(ip, &v) || buf_sz < 64) return 0;
    uint8_t o0 = (uint8_t)(v >> 24), o1 = (uint8_t)((v >> 16) & 0xFF),
            o2 = (uint8_t)((v >> 8) & 0xFF), o3 = (uint8_t)(v & 0xFF);
    char qname[64];
    snprintf(qname, sizeof(qname), "%u.%u.%u.%u.in-addr.arpa", o3, o2, o1, o0);

    memset(buf, 0, 12);
    buf[0] = (uint8_t)(txid >> 8);
    buf[1] = (uint8_t)(txid & 0xFF);
    buf[2] = 0x01; /* RD = 1 */
    buf[5] = 0x01; /* QDCOUNT = 1 */
    size_t pos = 12;

    const char *p = qname;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t ll = dot ? (size_t)(dot - p) : strlen(p);
        if (ll == 0 || ll > 63 || pos + 1 + ll + 5 > buf_sz) return 0;
        buf[pos++] = (uint8_t)ll;
        memcpy(buf + pos, p, ll);
        pos += ll;
        if (!dot) break;
        p = dot + 1;
    }
    buf[pos++] = 0x00;
    buf[pos++] = 0x00; buf[pos++] = 0x0C; /* QTYPE = PTR (12) */
    buf[pos++] = 0x00; buf[pos++] = 0x01; /* QCLASS = IN (1) */
    return pos;
}

bool ipc_resolve_lan_hostname(const char *ip, const char *mac, char *host_out, size_t host_sz)
{
    if (!host_out || host_sz == 0) return false;
    host_out[0] = '\0';
    if (!ip || !ipc_is_ipv4(ip)) return false;

#ifdef __linux__
    if (lookup_dhcp_leases_file(ip, mac, host_out, host_sz)) return true;
#else
    (void)mac;
#endif

    strvec_t servers;
    collect_local_dns_servers(&servers);
    if (servers.count == 0) { sv_free(&servers); return false; }

    uint16_t txid = (uint16_t)((ipc_mono_ms() ^ (uintptr_t)ip) & 0xFFFF);
    if (txid == 0) txid = 0x4242;
    uint8_t qbuf[96];
    size_t qlen = build_dns_ptr_query(ip, txid, qbuf, sizeof(qbuf));
    if (qlen == 0) { sv_free(&servers); return false; }

    bool found = false;
    int nxdomain_lan_hits = 0;

    for (size_t i = 0; i < servers.count && !found; i++) {
        const char *ns = servers.items[i];
        bool is_lb = false;
        is_private_or_loopback_ipv4(ns, &is_lb);
        /* If a direct LAN DNS server already answered NXDOMAIN, skip slow loopback stub */
        if (is_lb && nxdomain_lan_hits > 0) break;

        ipc_sock_t fd = (ipc_sock_t)socket(AF_INET, SOCK_DGRAM, 0);
        if (!IPC_SOCK_VALID(fd)) continue;
        ipc_sock_set_nonblock(fd);
        ipc_sock_set_cloexec(fd);

        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(53);
        if (inet_pton(AF_INET, ns, &sa.sin_addr) == 1) {
            uint16_t cur_txid = (uint16_t)(txid + (uint16_t)i);
            qbuf[0] = (uint8_t)(cur_txid >> 8);
            qbuf[1] = (uint8_t)(cur_txid & 0xFF);
            if (sendto((SOCKET_CAST)fd, (const char *)qbuf, (int)qlen, 0,
                       (struct sockaddr *)&sa, sizeof(sa)) == (int)qlen) {
                ipc_pollfd_t pfd = { .fd = (SOCKET_CAST)fd, .events = POLLIN, .revents = 0 };
                if (ipc_poll(&pfd, 1, 280) > 0) {
                    uint8_t rbuf[512];
                    ptrdiff_t n = recvfrom((SOCKET_CAST)fd, (char *)rbuf, (int)sizeof(rbuf), 0, NULL, NULL);
                    if (n >= 12) {
                        int rcode = -1;
                        if (ipc_parse_dns_ptr_reply(rbuf, (size_t)n, cur_txid, host_out, host_sz, &rcode)) {
                            found = true;
                        } else if (rcode == 3 && !is_lb) {
                            nxdomain_lan_hits++;
                            if (nxdomain_lan_hits >= 2) {
                                ipc_close_sock(fd);
                                break;
                            }
                        }
                    }
                }
            }
        }
        ipc_close_sock(fd);
    }

    sv_free(&servers);
    return found;
}

static void enrich_switch_hostname(ipc_device_t *dev, const char *ip)
{
    if (!dev || !ip || !*ip) return;
    char host[129] = "";
    dev->dns_probed = true;
    if (ipc_resolve_lan_hostname(ip, dev->mac, host, sizeof(host)) && host[0]) {
        if (!dev->name[0]) ipc_strlcpy(dev->name, host, sizeof(dev->name));
        if (ipc_is_generic_model(dev->model) && ipc_hostname_looks_like_model(host)) {
            ipc_strlcpy(dev->model, host, sizeof(dev->model));
        }
    }
}

static const char *SOAP_CTYPE = "application/soap+xml; charset=utf-8";

static void enrich_via_onvif_and_rtsp(ipc_device_t *dev, const char *ip, int port,
                                      const oui_db_t *oui_db)
{
    http_resp_t r;

    /* 1. GetScopes */
    if (http_raw_request(ip, port, "POST", "/onvif/device_service", SOAP_SCOPES, SOAP_CTYPE, 750, &r)) {
        if (r.status == 200 && r.body && strstr(r.body, "ScopeItem")) {
            strvec_t items;
            sv_init(&items);
            ipc_xml_find_all(r.body, r.body_len, "ScopeItem", &items);
            for (size_t i = 0; i < items.count; i++) {
                ipc_parse_onvif_scopes(items.items[i], &dev->scopes, dev);
            }
            sv_free(&items);
        }
        http_resp_free(&r);
    }

    /* 2. GetDeviceInformation */
    if (!dev->model[0] || !dev->serial[0] || !dev->firmware[0]) {
        if (http_raw_request(ip, port, "POST", "/onvif/device_service", SOAP_DEVICE_INFO, SOAP_CTYPE, 750, &r)) {
            if (r.status == 200 && r.body && strstr(r.body, "GetDeviceInformationResponse")) {
                char buf[193];
                if (!dev->manufacturer[0] && ipc_xml_find_first(r.body, r.body_len, "Manufacturer", buf, sizeof(buf))) {
                    ipc_strlcpy(dev->manufacturer, buf, sizeof(dev->manufacturer));
                    ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
                }
                if (!dev->model[0] && ipc_xml_find_first(r.body, r.body_len, "Model", buf, sizeof(buf)))
                    ipc_strlcpy(dev->model, buf, sizeof(dev->model));
                if (!dev->firmware[0] && ipc_xml_find_first(r.body, r.body_len, "FirmwareVersion", buf, sizeof(buf)))
                    ipc_strlcpy(dev->firmware, buf, sizeof(dev->firmware));
                if (!dev->serial[0]) {
                    if (ipc_xml_find_first(r.body, r.body_len, "SerialNumber", buf, sizeof(buf)) ||
                        ipc_xml_find_first(r.body, r.body_len, "HardwareId", buf, sizeof(buf)))
                        ipc_strlcpy(dev->serial, buf, sizeof(dev->serial));
                }
            }
            http_resp_free(&r);
        }
    }

    /* 3. GetNetworkInterfaces for MAC */
    if (!dev->mac[0]) {
        if (http_raw_request(ip, port, "POST", "/onvif/device_service", SOAP_NET_IFACES, SOAP_CTYPE, 750, &r)) {
            if (r.status == 200 && r.body && strstr(r.body, "HwAddress")) {
                char buf[64];
                if (ipc_xml_find_first(r.body, r.body_len, "HwAddress", buf, sizeof(buf)))
                    ipc_normalize_mac(buf, dev->mac);
            }
            http_resp_free(&r);
        }
    }

    /* 4. GetEndpointReference (extract UUID & possible v1 UUID camera MAC) */
    if (!dev->endpoint[0]) {
        if (http_raw_request(ip, port, "POST", "/onvif/device_service", SOAP_ENDPOINT_REF, SOAP_CTYPE, 750, &r)) {
            if (r.status == 200 && r.body && strstr(r.body, "Address")) {
                char buf[257];
                if (ipc_xml_find_first(r.body, r.body_len, "Address", buf, sizeof(buf))) {
                    ipc_strlcpy(dev->endpoint, buf, sizeof(dev->endpoint));
                    size_t bl = strlen(buf);
                    if (!dev->mac[0] && bl >= 17 && buf[bl - 13] == '-') {
                        char cand_mac[18];
                        if (ipc_normalize_mac(buf + bl - 12, cand_mac)) {
                            unsigned fb = (unsigned)strtoul(cand_mac, NULL, 16);
                            if (!(fb & 1) && oui_db && oui_db_lookup(oui_db, cand_mac)[0]) {
                                ipc_strlcpy(dev->mac, cand_mac, sizeof(dev->mac));
                            }
                        }
                    }
                }
            }
            http_resp_free(&r);
        }
    }

    /* 5. GetCapabilities for XAddrs & RTSP URLs */
    if (http_raw_request(ip, port, "POST", "/onvif/device_service", SOAP_CAPABILITIES, SOAP_CTYPE, 750, &r)) {
        if (r.status == 200 && r.body && strstr(r.body, "Capabilities")) {
            ipc_extract_rtsp_urls(r.body, &dev->rtsp_urls);
            strvec_t xlist;
            sv_init(&xlist);
            ipc_xml_find_all(r.body, r.body_len, "XAddr", &xlist);
            for (size_t i = 0; i < xlist.count; i++) {
                if (!strncasecmp(xlist.items[i], "http://", 7) ||
                    !strncasecmp(xlist.items[i], "https://", 8)) {
                    sv_add_unique(&dev->xaddrs, xlist.items[i]);
                }
            }
            sv_free(&xlist);
        }
        http_resp_free(&r);
    }

    /* 6. RTSP OPTIONS probe on TCP 554 */
    if (dev->rtsp_port <= 0) {
        char rbanner[193] = "";
        if (ipc_probe_rtsp_port(ip, 554, rbanner, sizeof(rbanner))) {
            dev->rtsp_port = 554;
            if (!dev->firmware[0] && rbanner[0]) {
                ipc_strlcpy(dev->firmware, rbanner, sizeof(dev->firmware));
            }
        }
        dev->rtsp_probed = true;
    }
}

static void extract_js_kv(const char *txt, const char *const keys[], char *out, size_t out_sz)
{
    if (!txt || !out || out[0]) return;
    for (int i = 0; keys[i]; i++) {
        const char *p = txt;
        size_t kl = strlen(keys[i]);
        while ((p = strstr(p, keys[i])) != NULL) {
            p += kl;
            while (*p && isspace((unsigned char)*p)) p++;
            if (*p != ':' && *p != '=') continue;
            p++;
            while (*p && isspace((unsigned char)*p)) p++;
            if (*p != '"' && *p != '\'') continue;
            char q = *p++;
            const char *start = p;
            while (*p && *p != q && (isalnum((unsigned char)*p) || *p == '.' || *p == '_' || *p == '-')) p++;
            if (*p == q && p > start && (size_t)(p - start) < out_sz) {
                memcpy(out, start, (size_t)(p - start));
                out[p - start] = '\0';
                return;
            }
        }
    }
}

static void probe_uniview_lapi_details(ipc_device_t *dev, const char *ip, int port)
{
    static const char *const paths[] = {
        "/LAPI/V1.0/System/DeviceBasicInfo",
        "/LAPI/V1.0/System/DeviceInfo",
        "/LAPI/V1.0/System/Capabilities",
        NULL
    };
    http_resp_t r;
    for (int i = 0; paths[i]; i++) {
        if (!http_raw_request(ip, port, "GET", paths[i], NULL, NULL, 750, &r)) continue;
        if (r.status == 200 && r.body && strchr(r.body, '{')) {
            jval_t *root = json_parse(r.body, r.body_len);
            if (root && root->type == J_OBJECT) {
                const jval_t *resp = jval_get(root, "Response");
                const jval_t *data = jval_get(resp, "Data");
                if (!data) data = jval_get(root, "Data");
                if (data && data->type == J_OBJECT) {
                    const char *v;
                    if (!dev->model[0] && ((v = jval_str(jval_get(data, "DeviceModel"), NULL)) ||
                                           (v = jval_str(jval_get(data, "Model"), NULL))))
                        ipc_strlcpy(dev->model, v, sizeof(dev->model));
                    if (!dev->name[0] && ((v = jval_str(jval_get(data, "DeviceName"), NULL)) ||
                                          (v = jval_str(jval_get(data, "Name"), NULL))))
                        ipc_strlcpy(dev->name, v, sizeof(dev->name));
                    if (!dev->serial[0] && ((v = jval_str(jval_get(data, "SerialNumber"), NULL)) ||
                                            (v = jval_str(jval_get(data, "SerialNo"), NULL))))
                        ipc_strlcpy(dev->serial, v, sizeof(dev->serial));
                    if (!dev->firmware[0] && ((v = jval_str(jval_get(data, "FirmwareVersion"), NULL)) ||
                                              (v = jval_str(jval_get(data, "SoftwareVersion"), NULL))))
                        ipc_strlcpy(dev->firmware, v, sizeof(dev->firmware));
                    if (!dev->mac[0] && ((v = jval_str(jval_get(data, "MAC"), NULL)) ||
                                         (v = jval_str(jval_get(data, "MacAddress"), NULL))))
                        ipc_normalize_mac(v, dev->mac);
                }
            }
            json_free(root);
        }
        http_resp_free(&r);
    }

    if (!dev->firmware[0] || !dev->model[0]) {
        static const char *const js_paths[] = { "/program/Version.js", "/skin_config.json", "/config/oem.json", NULL };
        static const char *const ver_keys[] = { "Version", "SoftwareVersion", "firmwareVersion", "version", NULL };
        static const char *const mod_keys[] = { "DeviceModel", "ProductModel", "model", "deviceType", NULL };
        for (int i = 0; js_paths[i]; i++) {
            if (!http_raw_request(ip, port, "GET", js_paths[i], NULL, NULL, 600, &r)) continue;
            if (r.status == 200 && r.body && !ipc_strcasestr(r.body, "<html")) {
                extract_js_kv(r.body, ver_keys, dev->firmware, sizeof(dev->firmware));
                extract_js_kv(r.body, mod_keys, dev->model, sizeof(dev->model));
            }
            http_resp_free(&r);
        }
    }
}

static void probe_hikvision_http_details(ipc_device_t *dev, const char *ip, int port)
{
    http_resp_t r;
    if (http_raw_request(ip, port, "GET", "/SDK/activateStatus", NULL, NULL, 750, &r)) {
        if (r.status == 200 && r.body && strchr(r.body, '<')) {
            char buf[32];
            if (ipc_xml_find_first(r.body, r.body_len, "Activated", buf, sizeof(buf))) {
                dev->activated = ipc_parse_bool_str(buf);
            }
        }
        http_resp_free(&r);
    }
    if (http_raw_request(ip, port, "GET", "/ISAPI/System/deviceInfo", NULL, NULL, 750, &r)) {
        if (r.status == 200 && r.body && strchr(r.body, '<')) {
            char buf[193];
            if (ipc_xml_find_first(r.body, r.body_len, "model", buf, sizeof(buf)))
                ipc_strlcpy(dev->model, buf, sizeof(dev->model));
            if (ipc_xml_find_first(r.body, r.body_len, "deviceName", buf, sizeof(buf)))
                ipc_strlcpy(dev->name, buf, sizeof(dev->name));
            if (ipc_xml_find_first(r.body, r.body_len, "serialNumber", buf, sizeof(buf)))
                ipc_strlcpy(dev->serial, buf, sizeof(dev->serial));
            if (ipc_xml_find_first(r.body, r.body_len, "firmwareVersion", buf, sizeof(buf)))
                ipc_strlcpy(dev->firmware, buf, sizeof(dev->firmware));
            if (ipc_xml_find_first(r.body, r.body_len, "macAddress", buf, sizeof(buf)))
                ipc_normalize_mac(buf, dev->mac);
            if (ipc_xml_find_first(r.body, r.body_len, "deviceID", buf, sizeof(buf)))
                ipc_strlcpy(dev->endpoint, buf, sizeof(dev->endpoint));
        }
        http_resp_free(&r);
    }
    if (dev->command_port <= 0) {
        ipc_sock_t cfd = tcp_connect_timeout(ip, 8000, 300);
        if (IPC_SOCK_VALID(cfd)) { dev->command_port = 8000; ipc_close_sock(cfd); }
    }
}

ipc_device_t *ipc_probe_http_endpoint(const char *ip, int port, uint64_t now_ms,
                                                const oui_db_t *oui_db)
{
    ipc_sock_t probe_fd = tcp_connect_timeout(ip, port, 450);
    if (!IPC_SOCK_VALID(probe_fd)) return NULL;
    ipc_close_sock(probe_fd);

    http_resp_t r;
    bool got_isapi = http_raw_request(ip, port, "GET", "/ISAPI/System/status", NULL, NULL, 950, &r);
    bool is_hik = false;
    char saved_srv[160] = "", saved_auth[256] = "";
    if (got_isapi) {
        /* Fast-path: TP-Link / Mercury / FAST Web-Managed Switches (e.g. TL-SG2008D)
         * return their login HTML containing logonInfo + g_product for any path. */
        if (r.body && ipc_strcasestr(r.body, "logoninfo") &&
            (ipc_strcasestr(r.body, "g_product") || strstr(r.body, "普联技术") ||
             strstr(r.body, "美科星") || strstr(r.body, "迅捷") ||
             ipc_strcasestr(r.body, "tp-link"))) {
            const char *vendor = "TP-Link";
            const char *def_model = "TP-Link 网管交换机";
            if (strstr(r.body, "g_product = 0") || strstr(r.body, "g_product=0")) {
                vendor = "Mercury";
                def_model = "Mercury 网管交换机";
            } else if (strstr(r.body, "g_product = 1") || strstr(r.body, "g_product=1")) {
                vendor = "FAST";
                def_model = "FAST 网管交换机";
            }
            ipc_device_t *dev = ipc_device_new("tplink-switch-http", ip, now_ms);
            if (dev) {
                ipc_strlcpy(dev->ip, ip, sizeof(dev->ip));
                ipc_strlcpy(dev->manufacturer, vendor, sizeof(dev->manufacturer));
                ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
                char title[129] = "";
                if (extract_html_title(r.body, title, sizeof(title))) {
                    ipc_strlcpy(dev->model, title, sizeof(dev->model));
                } else {
                    ipc_strlcpy(dev->model, def_model, sizeof(dev->model));
                }
                enrich_switch_hostname(dev, ip);
                dev->http_port = port;
                dev->http_probed = true;
                ipc_build_web_url(ip, port, "http", dev->web_url, sizeof(dev->web_url));
            }
            http_resp_free(&r);
            return dev;
        }
        ipc_strlcpy(saved_srv, r.server, sizeof(saved_srv));
        ipc_strlcpy(saved_auth, r.www_auth, sizeof(saved_auth));
        bool srv_hik = ipc_strcasestr(r.server, "hikvision") || ipc_strcasestr(r.server, "dnvrs-webs") ||
                       ipc_strcasestr(r.server, "app-webs") || ipc_strcasestr(r.server, "webserver");
        bool body_hik = r.body && (ipc_strcasestr(r.body, "isapi") || ipc_strcasestr(r.body, "hikvision") ||
                                   ipc_strcasestr(r.body, "<devicestatus"));
        if ((srv_hik && (body_hik || r.status == 200 || r.status == 401)) ||
            (r.body && (ipc_strcasestr(r.body, "hikvision.com") || ipc_strcasestr(r.body, "<devicestatus")))) {
            is_hik = true;
        }
        http_resp_free(&r);
    }

    if (!is_hik && got_isapi) {
        if (http_raw_request(ip, port, "GET", "/SDK/activateStatus", NULL, NULL, 850, &r)) {
            if ((r.body && (ipc_strcasestr(r.body, "<activatestatus") || ipc_strcasestr(r.body, "hikvision"))) ||
                ipc_strcasestr(r.server, "dnvrs-webs")) {
                is_hik = true;
            }
            http_resp_free(&r);
        }
    }

    if (is_hik) {
        ipc_device_t *dev = ipc_device_new("hikvision-isapi", ip, now_ms);
        if (!dev) return NULL;
        ipc_strlcpy(dev->ip, ip, sizeof(dev->ip));
        ipc_strlcpy(dev->manufacturer, "Hikvision", sizeof(dev->manufacturer));
        ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
        dev->http_port = port;
        ipc_build_web_url(ip, port, "http", dev->web_url, sizeof(dev->web_url));
        probe_hikvision_http_details(dev, ip, port);
        enrich_via_onvif_and_rtsp(dev, ip, port, oui_db);
        return dev;
    }

    /* 2. Uniview LAPI */
    if (http_raw_request(ip, port, "GET", "/LAPI/V1.0/System/DeviceBasicInfo", NULL, NULL, 850, &r)) {
        bool is_unv = ((r.status == 200 || r.status == 401) && r.body &&
                       (ipc_strcasestr(r.body, "responseurl") || ipc_strcasestr(r.body, "\"response\"") ||
                        ipc_strcasestr(r.body, "/lapi/"))) ||
                      ipc_strcasestr(r.server, "uniview") || (r.body && ipc_strcasestr(r.body, "ezstation"));
        http_resp_free(&r);
        if (is_unv) {
            ipc_device_t *dev = ipc_device_new("uniview-lapi", ip, now_ms);
            if (!dev) return NULL;
            ipc_strlcpy(dev->ip, ip, sizeof(dev->ip));
            ipc_strlcpy(dev->manufacturer, "Uniview", sizeof(dev->manufacturer));
            ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
            dev->http_port = port;
            ipc_build_web_url(ip, port, "http", dev->web_url, sizeof(dev->web_url));
            probe_uniview_lapi_details(dev, ip, port);
            enrich_via_onvif_and_rtsp(dev, ip, port, oui_db);
            return dev;
        }
    }

    /* 3. Standard ONVIF HTTP */
    if (http_raw_request(ip, port, "POST", "/onvif/device_service", SOAP_DATE_TIME, SOAP_CTYPE, 850, &r)) {
        bool is_onvif = r.body && (strstr(r.body, "GetSystemDateAndTimeResponse") ||
                                   strstr(r.body, "onvif.org/ver10/device/wsdl"));
        char onvif_srv[160];
        ipc_strlcpy(onvif_srv, r.server, sizeof(onvif_srv));
        http_resp_free(&r);
        if (is_onvif) {
            ipc_device_t *dev = ipc_device_new("onvif-http", ip, now_ms);
            if (!dev) return NULL;
            ipc_strlcpy(dev->ip, ip, sizeof(dev->ip));
            dev->http_port = port;
            ipc_build_web_url(ip, port, "http", dev->web_url, sizeof(dev->web_url));
            char xaddr[160];
            if (port == 80) snprintf(xaddr, sizeof(xaddr), "http://%s/onvif/device_service", ip);
            else snprintf(xaddr, sizeof(xaddr), "http://%s:%d/onvif/device_service", ip, port);
            sv_add_unique(&dev->xaddrs, xaddr);

            if (ipc_strcasestr(onvif_srv, "hikvision") || ipc_strcasestr(onvif_srv, "dnvrs-webs") ||
                ipc_strcasestr(onvif_srv, "app-webs")) {
                ipc_strlcpy(dev->manufacturer, "Hikvision", sizeof(dev->manufacturer));
                ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
                probe_hikvision_http_details(dev, ip, port);
            } else if (ipc_strcasestr(onvif_srv, "dahua")) {
                ipc_strlcpy(dev->manufacturer, "Dahua", sizeof(dev->manufacturer));
                ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
            } else if (ipc_strcasestr(onvif_srv, "uniview") || ipc_strcasestr(onvif_srv, "gsoap")) {
                http_resp_t rr;
                if (http_raw_request(ip, port, "GET", "/", NULL, NULL, 600, &rr)) {
                    if (rr.body && (ipc_strcasestr(rr.body, "uniview") || ipc_strcasestr(rr.body, "/lapi/") ||
                                    ipc_strcasestr(rr.body, "program/login"))) {
                        ipc_strlcpy(dev->manufacturer, "Uniview", sizeof(dev->manufacturer));
                        ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
                        probe_uniview_lapi_details(dev, ip, port);
                    }
                    http_resp_free(&rr);
                }
            }
            enrich_via_onvif_and_rtsp(dev, ip, port, oui_db);
            return dev;
        }
    }

    /* 4. Dahua HTTP header or root page fingerprints */
    if (ipc_strcasestr(saved_srv, "dahua") || ipc_strcasestr(saved_auth, "dh_web")) {
        ipc_device_t *dev = ipc_device_new("dahua-http", ip, now_ms);
        if (!dev) return NULL;
        ipc_strlcpy(dev->ip, ip, sizeof(dev->ip));
        ipc_strlcpy(dev->manufacturer, "Dahua", sizeof(dev->manufacturer));
        ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
        dev->http_port = port;
        ipc_build_web_url(ip, port, "http", dev->web_url, sizeof(dev->web_url));
        enrich_via_onvif_and_rtsp(dev, ip, port, oui_db);
        return dev;
    }

    if (http_raw_request(ip, port, "GET", "/", NULL, NULL, 850, &r)) {
        ipc_device_t *dev = NULL;
        if (r.body && (ipc_strcasestr(r.body, "/doc/page/login.asp") || ipc_strcasestr(r.body, "hikvision") ||
                       ipc_strcasestr(r.server, "dnvrs-webs"))) {
            dev = ipc_device_new("hikvision-isapi", ip, now_ms);
            if (dev) {
                ipc_strlcpy(dev->ip, ip, sizeof(dev->ip));
                ipc_strlcpy(dev->manufacturer, "Hikvision", sizeof(dev->manufacturer));
                ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
                dev->http_port = port;
                ipc_build_web_url(ip, port, "http", dev->web_url, sizeof(dev->web_url));
                probe_hikvision_http_details(dev, ip, port);
                enrich_via_onvif_and_rtsp(dev, ip, port, oui_db);
            }
        } else if (r.body && (ipc_strcasestr(r.body, "uniview") || ipc_strcasestr(r.body, "/lapi/"))) {
            dev = ipc_device_new("uniview-lapi", ip, now_ms);
            if (dev) {
                ipc_strlcpy(dev->ip, ip, sizeof(dev->ip));
                ipc_strlcpy(dev->manufacturer, "Uniview", sizeof(dev->manufacturer));
                ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
                dev->http_port = port;
                ipc_build_web_url(ip, port, "http", dev->web_url, sizeof(dev->web_url));
                probe_uniview_lapi_details(dev, ip, port);
                enrich_via_onvif_and_rtsp(dev, ip, port, oui_db);
            }
        } else if (r.body && (ipc_strcasestr(r.body, "rpc2_login") || ipc_strcasestr(r.body, "webcaps/webcapsconfig"))) {
            dev = ipc_device_new("dahua-http", ip, now_ms);
            if (dev) {
                ipc_strlcpy(dev->ip, ip, sizeof(dev->ip));
                ipc_strlcpy(dev->manufacturer, "Dahua", sizeof(dev->manufacturer));
                ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
                dev->http_port = port;
                ipc_build_web_url(ip, port, "http", dev->web_url, sizeof(dev->web_url));
                enrich_via_onvif_and_rtsp(dev, ip, port, oui_db);
            }
        } else if (r.body && ipc_strcasestr(r.body, "logoninfo") &&
                   (ipc_strcasestr(r.body, "g_product") || strstr(r.body, "普联技术") ||
                    strstr(r.body, "美科星") || strstr(r.body, "迅捷") ||
                    ipc_strcasestr(r.body, "tp-link"))) {
            /* TP-Link / Mercury / FAST Web-Managed & Cloud-Managed Switches (e.g. TL-SG2008D) */
            const char *vendor = "TP-Link";
            const char *def_model = "TP-Link 网管交换机";
            if (strstr(r.body, "g_product = 0") || strstr(r.body, "g_product=0")) {
                vendor = "Mercury";
                def_model = "Mercury 网管交换机";
            } else if (strstr(r.body, "g_product = 1") || strstr(r.body, "g_product=1")) {
                vendor = "FAST";
                def_model = "FAST 网管交换机";
            }
            dev = ipc_device_new("tplink-switch-http", ip, now_ms);
            if (dev) {
                ipc_strlcpy(dev->ip, ip, sizeof(dev->ip));
                ipc_strlcpy(dev->manufacturer, vendor, sizeof(dev->manufacturer));
                ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
                char title[129] = "";
                if (extract_html_title(r.body, title, sizeof(title))) {
                    ipc_strlcpy(dev->model, title, sizeof(dev->model));
                } else {
                    ipc_strlcpy(dev->model, def_model, sizeof(dev->model));
                }
                enrich_switch_hostname(dev, ip);
                dev->http_port = port;
                dev->http_probed = true;
                ipc_build_web_url(ip, port, "http", dev->web_url, sizeof(dev->web_url));
            }
        } else if (r.body || r.server[0]) {
            /* Generic Switch / Router / Network Device Web UI fingerprint */
            char title[129] = "";
            extract_html_title(r.body ? r.body : "", title, sizeof(title));
            static const struct { const char *kw; const char *vendor; } net_sigs[] = {
                {"tl-sg", "TP-Link"}, {"tl-sl", "TP-Link"}, {"tl-sh", "TP-Link"},
                {"tl-st", "TP-Link"}, {"jetstream", "TP-Link"}, {"tp-link", "TP-Link"},
                {"dh-is", "Dahua"}, {"dh-cs", "Dahua"}, {"dh-pfs", "Dahua"},
                {"dh-sg", "Dahua"}, {"dahua switch", "Dahua"}, {"大华交换机", "Dahua"},
                {"dolynk", "Dahua"},
                {"prosafe", "Netgear"}, {"netgear", "Netgear"},
                {"h3c", "H3C"}, {"ruijie", "Ruijie"}, {"mikrotik", "MikroTik"},
                {"routeros", "MikroTik"}, {"ubiquiti", "Ubiquiti"}, {"unifi", "Ubiquiti"},
                {"openwrt", "OpenWrt"}, {"kwrt", "Kwrt"}, {"immortalwrt", "ImmortalWrt"},
                {"luci", "OpenWrt"}, {"cisco", "Cisco"}, {"d-link", "D-Link"},
                {"switch", ""}, {"交换机", ""}, {NULL, NULL}
            };
            const char *matched_vendor = NULL;
            bool matched = false;
            for (int i = 0; net_sigs[i].kw; i++) {
                if ((title[0] && ipc_strcasestr(title, net_sigs[i].kw)) ||
                    (r.server[0] && ipc_strcasestr(r.server, net_sigs[i].kw))) {
                    matched = true;
                    matched_vendor = net_sigs[i].vendor;
                    break;
                }
            }
            if (matched) {
                dev = ipc_device_new("switch-http", ip, now_ms);
                if (dev) {
                    ipc_strlcpy(dev->ip, ip, sizeof(dev->ip));
                    if (matched_vendor && matched_vendor[0]) {
                        ipc_strlcpy(dev->manufacturer, matched_vendor, sizeof(dev->manufacturer));
                        ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
                    }
                    if (title[0]) ipc_strlcpy(dev->model, title, sizeof(dev->model));
                    else if (r.server[0]) ipc_strlcpy(dev->model, r.server, sizeof(dev->model));
                    enrich_switch_hostname(dev, ip);
                    dev->http_port = port;
                    dev->http_probed = true;
                    ipc_build_web_url(ip, port, "http", dev->web_url, sizeof(dev->web_url));
                }
            }
        }
        http_resp_free(&r);
        return dev;
    }

    return NULL;
}

void ipc_probe_camera_serial_unauth(const char *ip, int http_port,
                                    char *serial_out, size_t serial_sz,
                                    char *fw_out, size_t fw_sz,
                                    char *model_out, size_t model_sz)
{
    if (!ip || !*ip) return;
    int port = (http_port > 0 && http_port <= 65535) ? http_port : 80;
    http_resp_t r;

    /* 1. Standard ONVIF GetDeviceInformation (fast single POST; exits quickly on HTTP 401) */
    if (http_raw_request(ip, port, "POST", "/onvif/device_service", SOAP_DEVICE_INFO, SOAP_CTYPE, 600, &r)) {
        if (r.status == 200 && r.body && strstr(r.body, "GetDeviceInformationResponse")) {
            char buf[193];
            if (serial_out && serial_sz > 0 &&
                (ipc_xml_find_first(r.body, r.body_len, "SerialNumber", buf, sizeof(buf)) ||
                 ipc_xml_find_first(r.body, r.body_len, "HardwareId", buf, sizeof(buf)))) {
                ipc_strlcpy(serial_out, buf, serial_sz);
            }
            if (fw_out && fw_sz > 0 &&
                ipc_xml_find_first(r.body, r.body_len, "FirmwareVersion", buf, sizeof(buf))) {
                ipc_strlcpy(fw_out, buf, fw_sz);
            }
            if (model_out && model_sz > 0 &&
                ipc_xml_find_first(r.body, r.body_len, "Model", buf, sizeof(buf))) {
                ipc_strlcpy(model_out, buf, model_sz);
            }
        }
        http_resp_free(&r);
    }

    /* 2. Uniview LAPI unauthenticated DeviceBasicInfo fallback */
    if (serial_out && serial_sz > 0 && !serial_out[0] &&
        http_raw_request(ip, port, "GET", "/LAPI/V1.0/System/DeviceBasicInfo", NULL, NULL, 550, &r)) {
        if (r.status == 200 && r.body && strchr(r.body, '{')) {
            jval_t *root = json_parse(r.body, r.body_len);
            if (root && root->type == J_OBJECT) {
                const jval_t *resp = jval_get(root, "Response");
                const jval_t *data = jval_get(resp, "Data");
                if (!data) data = jval_get(root, "Data");
                if (data && data->type == J_OBJECT) {
                    const char *v;
                    if ((v = jval_str(jval_get(data, "SerialNumber"), NULL)) ||
                        (v = jval_str(jval_get(data, "SerialNo"), NULL)))
                        ipc_strlcpy(serial_out, v, serial_sz);
                    if (fw_out && fw_sz > 0 && !fw_out[0] &&
                        ((v = jval_str(jval_get(data, "FirmwareVersion"), NULL)) ||
                         (v = jval_str(jval_get(data, "SoftwareVersion"), NULL))))
                        ipc_strlcpy(fw_out, v, fw_sz);
                    if (model_out && model_sz > 0 && !model_out[0] &&
                        ((v = jval_str(jval_get(data, "DeviceModel"), NULL)) ||
                         (v = jval_str(jval_get(data, "Model"), NULL))))
                        ipc_strlcpy(model_out, v, model_sz);
                }
            }
            json_free(root);
        }
        http_resp_free(&r);
    }
}
