/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ipc.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#ifndef _WIN32
#include <signal.h>
#include <sys/wait.h>
#endif

/* ---------------- Time & Strings ---------------- */

uint64_t ipc_now_ms(void)
{
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t v = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    /* Windows epoch (1601) to Unix epoch (1970) in 100ns intervals */
    const uint64_t EPOCH_DIFF = 116444736000000000ULL;
    return (v > EPOCH_DIFF) ? ((v - EPOCH_DIFF) / 10000ULL) : 0ULL;
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

uint64_t ipc_mono_ms(void)
{
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

void ipc_strlcpy(char *dst, const char *src, size_t dst_size)
{
    if (!dst || dst_size == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t len = strlen(src);
    if (len >= dst_size) len = dst_size - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

void ipc_trim(char *s)
{
    if (!s || !*s) return;
    char *start = s;
    while (*start && isspace((unsigned char)*start)) start++;
    size_t len = strlen(start);
    while (len > 0 && isspace((unsigned char)start[len - 1])) len--;
    if (start != s) memmove(s, start, len);
    s[len] = '\0';
}

bool ipc_is_ipv4(const char *s)
{
    if (!s || !*s) return false;
    int dots = 0;
    for (const char *p = s; *p; p++) {
        if (*p == '.') dots++;
        else if (!isdigit((unsigned char)*p)) return false;
    }
    if (dots != 3) return false;
    struct in_addr a;
    return inet_pton(AF_INET, s, &a) == 1;
}

bool ipc_normalize_mac(const char *in, char out[18])
{
    if (!out) return false;
    out[0] = '\0';
    if (!in) return false;
    char hex[13];
    size_t n = 0;
    for (const char *p = in; *p; p++) {
        if (isxdigit((unsigned char)*p)) {
            if (n >= 12) return false;
            hex[n++] = (char)tolower((unsigned char)*p);
        }
    }
    if (n != 12) return false;
    snprintf(out, 18, "%c%c:%c%c:%c%c:%c%c:%c%c:%c%c",
             hex[0], hex[1], hex[2], hex[3], hex[4], hex[5],
             hex[6], hex[7], hex[8], hex[9], hex[10], hex[11]);
    return true;
}

bool ipc_normalize_oui(const char *in, char out[9])
{
    if (!out) return false;
    out[0] = '\0';
    if (!in) return false;
    char hex[7];
    size_t n = 0;
    for (const char *p = in; *p; p++) {
        if (isxdigit((unsigned char)*p)) {
            if (n >= 6) return false;
            hex[n++] = (char)tolower((unsigned char)*p);
        }
    }
    if (n != 6) return false;
    snprintf(out, 9, "%c%c:%c%c:%c%c", hex[0], hex[1], hex[2], hex[3], hex[4], hex[5]);
    return true;
}

void ipc_format_mac_bytes(const uint8_t mac[6], char out[18])
{
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void ipc_uuid4(char out[37], bool upper)
{
    uint8_t b[16];
    bool ok = false;
#ifdef _WIN32
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    if (!adv) adv = LoadLibraryA("advapi32.dll");
    if (adv) {
        typedef BOOLEAN (WINAPI *rtl_gen_random_fn)(PVOID, ULONG);
        rtl_gen_random_fn fn = (rtl_gen_random_fn)(void *)GetProcAddress(adv, "SystemFunction036");
        if (fn && fn(b, (ULONG)sizeof(b))) ok = true;
    }
    if (!ok) {
        uint64_t s = ipc_now_ms() ^ ((uint64_t)GetCurrentProcessId() << 32) ^ (uint64_t)(uintptr_t)&b;
        for (size_t i = 0; i < 16; i++) {
            s = s * 6364136223846793005ULL + 1442695040888963407ULL;
            b[i] = (uint8_t)(s >> 56);
        }
    }
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t r = read(fd, b, sizeof(b));
        close(fd);
        ok = (r == (ssize_t)sizeof(b));
    }
    if (!ok) {
        uint64_t s = ipc_now_ms() ^ ((uint64_t)getpid() << 32) ^ (uint64_t)(uintptr_t)&b;
        for (size_t i = 0; i < 16; i++) {
            s = s * 6364136223846793005ULL + 1442695040888963407ULL;
            b[i] = (uint8_t)(s >> 56);
        }
    }
#endif
    b[6] = (uint8_t)((b[6] & 0x0F) | 0x40);
    b[8] = (uint8_t)((b[8] & 0x3F) | 0x80);
    const char *fmt = upper
        ? "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X"
        : "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x";
    snprintf(out, 37, fmt,
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
             b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

int ipc_parse_bool_str(const char *s)
{
    if (!s || !*s) return -1;
    if (!strcasecmp(s, "1") || !strcasecmp(s, "true") || !strcasecmp(s, "yes") ||
        !strcasecmp(s, "on") || !strcasecmp(s, "enabled"))
        return 1;
    if (!strcasecmp(s, "0") || !strcasecmp(s, "false") || !strcasecmp(s, "no") ||
        !strcasecmp(s, "off") || !strcasecmp(s, "disabled"))
        return 0;
    return -1;
}

int ipc_parse_int_str(const char *s, int def)
{
    if (!s || !*s) return def;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (!end || end == s || *end != '\0') return def;
    return (int)v;
}

void ipc_build_web_url(const char *ip, int port, const char *scheme, char *out, size_t out_sz)
{
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if (!ip || !*ip) return;
    const char *sch = (scheme && !strcasecmp(scheme, "https")) ? "https" : "http";
    int def_port = (!strcmp(sch, "https")) ? 443 : 80;
    bool is_v6 = (strchr(ip, ':') != NULL && ip[0] != '[');
    if (port > 0 && port != def_port) {
        snprintf(out, out_sz, is_v6 ? "%s://[%s]:%d" : "%s://%s:%d", sch, ip, port);
    } else {
        snprintf(out, out_sz, is_v6 ? "%s://[%s]" : "%s://%s", sch, ip);
    }
}

bool ipc_extract_url_host(const char *url, char *host, size_t host_sz, int *port_out)
{
    if (host && host_sz > 0) host[0] = '\0';
    if (port_out) *port_out = 0;
    if (!url) return false;
    const char *p = strstr(url, "://");
    if (!p) return false;
    p += 3;
    const char *end = NULL;
    if (*p == '[') {
        p++;
        end = strchr(p, ']');
        if (!end) return false;
        size_t n = (size_t)(end - p);
        if (n == 0 || n >= host_sz) return false;
        memcpy(host, p, n);
        host[n] = '\0';
        end++;
    } else {
        end = p;
        while (*end && *end != ':' && *end != '/' && *end != '?' && *end != '#') end++;
        size_t n = (size_t)(end - p);
        if (n == 0 || n >= host_sz) return false;
        memcpy(host, p, n);
        host[n] = '\0';
    }
    if (*end == ':' && port_out) {
        char *ep = NULL;
        long port = strtol(end + 1, &ep, 10);
        if (ep > end + 1 && port > 0 && port <= 65535) *port_out = (int)port;
    }
    return true;
}

void ipc_extract_rtsp_urls(const char *text, strvec_t *out)
{
    if (!text || !out) return;
    const char *p = text;
    while (*p) {
        if ((strncasecmp(p, "rtsp://", 7) == 0) || (strncasecmp(p, "rtsps://", 8) == 0)) {
            const char *end = p;
            while (*end && !isspace((unsigned char)*end) &&
                   *end != '<' && *end != '>' && *end != '"' && *end != '\'') {
                end++;
            }
            while (end > p && (end[-1] == '.' || end[-1] == ',' || end[-1] == ';' || end[-1] == ')'))
                end--;
            size_t len = (size_t)(end - p);
            if (len > 7 && len < 512) {
                char buf[512];
                memcpy(buf, p, len);
                buf[len] = '\0';
                sv_add_unique(out, buf);
            }
            p = end;
        } else {
            p++;
        }
    }
}

void ipc_percent_decode(char *s)
{
    if (!s) return;
    char *r = s, *w = s;
    while (*r) {
        if (r[0] == '%' && isxdigit((unsigned char)r[1]) && isxdigit((unsigned char)r[2])) {
            char hex[3] = { r[1], r[2], '\0' };
            *w++ = (char)strtoul(hex, NULL, 16);
            r += 3;
        } else {
            *w++ = *r++;
        }
    }
    *w = '\0';
}

void ipc_normalize_serial(const char *raw_sn, const char *model,
                          char *clean_out, size_t clean_sz)
{
    if (!clean_out || clean_sz == 0) return;
    clean_out[0] = '\0';
    if (!raw_sn || !*raw_sn) return;

    char tmp[129];
    ipc_strlcpy(tmp, raw_sn, sizeof(tmp));
    ipc_trim(tmp);
    size_t len = strlen(tmp);
    if (len == 0) return;

    /* 1. Hikvision full DeviceSN format:
     *    <Model><YYYYMMDD (8 digits)><4-letter region/batch (e.g. AACH/CCCH)><9-char SN ([A-Z0-9][0-9]{8})>
     *    Strip model + date + batch code to yield the standard 9-char Hikvision SN. */
    if (len >= 22) {
        const char *tail = tmp + (len - 21);
        bool date_ok = (tail[0] == '1' || tail[0] == '2');
        for (int i = 0; i < 8 && date_ok; i++) {
            if (!isdigit((unsigned char)tail[i])) date_ok = false;
        }
        int mon = date_ok ? ((tail[4] - '0') * 10 + (tail[5] - '0')) : 0;
        int day = date_ok ? ((tail[6] - '0') * 10 + (tail[7] - '0')) : 0;
        if (mon < 1 || mon > 12 || day < 1 || day > 31) date_ok = false;

        bool code_ok = date_ok;
        for (int i = 8; i < 12 && code_ok; i++) {
            if (!isalpha((unsigned char)tail[i])) code_ok = false;
        }
        bool sn9_ok = code_ok && isalnum((unsigned char)tail[12]);
        for (int i = 13; i < 21 && sn9_ok; i++) {
            if (!isdigit((unsigned char)tail[i])) sn9_ok = false;
        }
        if (sn9_ok) {
            ipc_strlcpy(clean_out, tail + 12, clean_sz);
            return;
        }
    }

    /* 2. Generic strip when serial starts with the device's own model string */
    if (model && model[0]) {
        char mod[129];
        ipc_strlcpy(mod, model, sizeof(mod));
        ipc_trim(mod);
        /* Also test first whitespace-delimited token (e.g. "TC-C130N" from "TC-C130N SPEC:...") */
        size_t mlen = strlen(mod);
        const char *sp = strpbrk(mod, " \t");
        size_t tlen = sp ? (size_t)(sp - mod) : mlen;

        size_t try_lens[2] = { mlen, tlen };
        for (int k = 0; k < 2; k++) {
            size_t cl = try_lens[k];
            if (cl < 4 || len <= cl + 5) continue;
            if (!strncasecmp(tmp, mod, cl)) {
                const char *rem = tmp + cl;
                while (*rem == '-' || *rem == '_' || *rem == ':' || *rem == ' ') rem++;
                if (strlen(rem) >= 6) {
                    ipc_strlcpy(clean_out, rem, clean_sz);
                    return;
                }
            }
        }
    }

    ipc_strlcpy(clean_out, tmp, clean_sz);
}

void ipc_warning_once(strvec_t *warnings, const char *msg)
{
    if (!warnings || !msg || !*msg) return;
    if (warnings->count >= MAX_WARNINGS) return;
    sv_add_unique(warnings, msg);
}

bool ipc_is_active_camera_protocol(const char *proto)
{
    if (!proto) return false;
    static const char *const active[] = {
        "onvif-wsdiscovery",
        "uniview-wsdiscovery",
        "hikvision-sadp",
        "dahua-dvrip",
        "dahua-dhip",
        "xiongmai-dvrip",
        "tiandy-nvss",
        "hikvision-isapi",
        "uniview-lapi",
        "onvif-http",
        "dahua-http",
        NULL
    };
    for (int i = 0; active[i]; i++) {
        if (!strcmp(proto, active[i])) return true;
    }
    return false;
}

bool ipc_is_network_device_protocol(const char *proto)
{
    if (!proto) return false;
    static const char *const netdev[] = {
        "tplink-escp",
        "tplink-switch-http",
        "switch-http",
        "lldp",
        NULL
    };
    for (int i = 0; netdev[i]; i++) {
        if (!strcmp(proto, netdev[i])) return true;
    }
    return false;
}

bool ipc_is_root(void)
{
#ifdef _WIN32
    BOOL is_admin = FALSE;
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID admin_group = NULL;
    if (AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admin_group)) {
        CheckTokenMembership(NULL, admin_group, &is_admin);
        FreeSid(admin_group);
    }
    return is_admin != FALSE;
#elif defined(__linux__)
    if (geteuid() == 0) return true;
    /* Also recognize CAP_NET_ADMIN (bit 12) when granted via setcap or systemd AmbientCapabilities */
    FILE *fp = fopen("/proc/self/status", "r");
    if (fp) {
        char line[128];
        bool has_cap = false;
        while (fgets(line, sizeof(line), fp)) {
            if (!strncmp(line, "CapEff:", 7)) {
                unsigned long long cap = strtoull(line + 7, NULL, 16);
                if (cap & (1ULL << 12)) has_cap = true;
                break;
            }
        }
        fclose(fp);
        if (has_cap) return true;
    }
    return false;
#else
    return geteuid() == 0;
#endif
}

/* ---------------- Dynamic strbuf ---------------- */

void sb_init(strbuf_t *sb)
{
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

void sb_free(strbuf_t *sb)
{
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

bool sb_reserve(strbuf_t *sb, size_t extra)
{
    size_t need = sb->len + extra + 1;
    if (need <= sb->cap) return true;
    size_t ncap = sb->cap ? sb->cap * 2 : 512;
    while (ncap < need) ncap *= 2;
    char *nd = realloc(sb->data, ncap);
    if (!nd) return false;
    sb->data = nd;
    sb->cap = ncap;
    return true;
}

bool sb_append_n(strbuf_t *sb, const char *s, size_t n)
{
    if (!sb_reserve(sb, n)) return false;
    if (n > 0) memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return true;
}

bool sb_append(strbuf_t *sb, const char *s)
{
    if (!s) return true;
    return sb_append_n(sb, s, strlen(s));
}

bool sb_appendf(strbuf_t *sb, const char *fmt, ...)
{
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) { va_end(ap2); return false; }
    if (!sb_reserve(sb, (size_t)n)) { va_end(ap2); return false; }
    vsnprintf(sb->data + sb->len, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    sb->len += (size_t)n;
    return true;
}

bool sb_json_str(strbuf_t *sb, const char *s)
{
    if (!s) return sb_append(sb, "\"\"");
    if (!sb_append_n(sb, "\"", 1)) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
            case '"':  if (!sb_append_n(sb, "\\\"", 2)) return false; break;
            case '\\': if (!sb_append_n(sb, "\\\\", 2)) return false; break;
            case '\b': if (!sb_append_n(sb, "\\b", 2)) return false; break;
            case '\f': if (!sb_append_n(sb, "\\f", 2)) return false; break;
            case '\n': if (!sb_append_n(sb, "\\n", 2)) return false; break;
            case '\r': if (!sb_append_n(sb, "\\r", 2)) return false; break;
            case '\t': if (!sb_append_n(sb, "\\t", 2)) return false; break;
            default:
                if (*p < 0x20) {
                    if (!sb_appendf(sb, "\\u%04x", *p)) return false;
                } else {
                    if (!sb_append_n(sb, (const char *)p, 1)) return false;
                }
                break;
        }
    }
    return sb_append_n(sb, "\"", 1);
}

/* ---------------- String Vector ---------------- */

void sv_init(strvec_t *v)
{
    v->items = NULL;
    v->count = 0;
    v->cap = 0;
}

void sv_free(strvec_t *v)
{
    if (!v) return;
    for (size_t i = 0; i < v->count; i++) free(v->items[i]);
    free(v->items);
    v->items = NULL;
    v->count = 0;
    v->cap = 0;
}

bool sv_contains(const strvec_t *v, const char *s)
{
    if (!v || !s) return false;
    for (size_t i = 0; i < v->count; i++) {
        if (!strcmp(v->items[i], s)) return true;
    }
    return false;
}

bool sv_add_unique(strvec_t *v, const char *s)
{
    if (!v || !s || !*s) return false;
    if (sv_contains(v, s)) return true;
    if (v->count == v->cap) {
        size_t ncap = v->cap ? v->cap * 2 : 8;
        char **ni = realloc(v->items, ncap * sizeof(char *));
        if (!ni) return false;
        v->items = ni;
        v->cap = ncap;
    }
    char *copy = strdup(s);
    if (!copy) return false;
    v->items[v->count++] = copy;
    return true;
}

bool sv_copy(strvec_t *dst, const strvec_t *src)
{
    sv_init(dst);
    if (!src) return true;
    for (size_t i = 0; i < src->count; i++) {
        if (!sv_add_unique(dst, src->items[i])) return false;
    }
    return true;
}

void sv_merge(strvec_t *dst, const strvec_t *src)
{
    if (!dst || !src) return;
    for (size_t i = 0; i < src->count; i++) {
        sv_add_unique(dst, src->items[i]);
    }
}

/* ---------------- Minimal Safe JSON Parser ---------------- */

typedef struct {
    const char *s;
    size_t      len;
    size_t      pos;
    int         depth;
} jparser_t;

static void jp_ws(jparser_t *p)
{
    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') p->pos++;
        else break;
    }
}

static jval_t *jp_value(jparser_t *p);

static char *jp_parse_string(jparser_t *p)
{
    if (p->pos >= p->len || p->s[p->pos] != '"') return NULL;
    p->pos++;
    strbuf_t sb;
    sb_init(&sb);
    while (p->pos < p->len) {
        char c = p->s[p->pos++];
        if (c == '"') {
            if (!sb.data) {
                char *empty = strdup("");
                return empty;
            }
            return sb.data;
        }
        if (c == '\\') {
            if (p->pos >= p->len) { sb_free(&sb); return NULL; }
            char e = p->s[p->pos++];
            switch (e) {
                case '"':  sb_append_n(&sb, "\"", 1); break;
                case '\\': sb_append_n(&sb, "\\", 1); break;
                case '/':  sb_append_n(&sb, "/", 1); break;
                case 'b':  sb_append_n(&sb, "\b", 1); break;
                case 'f':  sb_append_n(&sb, "\f", 1); break;
                case 'n':  sb_append_n(&sb, "\n", 1); break;
                case 'r':  sb_append_n(&sb, "\r", 1); break;
                case 't':  sb_append_n(&sb, "\t", 1); break;
                case 'u': {
                    if (p->pos + 4 > p->len) { sb_free(&sb); return NULL; }
                    char h[5];
                    memcpy(h, p->s + p->pos, 4);
                    h[4] = '\0';
                    for (int i = 0; i < 4; i++) {
                        if (!isxdigit((unsigned char)h[i])) { sb_free(&sb); return NULL; }
                    }
                    p->pos += 4;
                    unsigned cp = (unsigned)strtoul(h, NULL, 16);
                    if (cp < 0x80) {
                        char ch = (char)cp;
                        sb_append_n(&sb, &ch, 1);
                    } else if (cp < 0x800) {
                        char u8[2] = { (char)(0xC0 | (cp >> 6)), (char)(0x80 | (cp & 0x3F)) };
                        sb_append_n(&sb, u8, 2);
                    } else {
                        char u8[3] = {
                            (char)(0xE0 | (cp >> 12)),
                            (char)(0x80 | ((cp >> 6) & 0x3F)),
                            (char)(0x80 | (cp & 0x3F))
                        };
                        sb_append_n(&sb, u8, 3);
                    }
                    break;
                }
                default:
                    sb_free(&sb);
                    return NULL;
            }
        } else {
            sb_append_n(&sb, &c, 1);
        }
    }
    sb_free(&sb);
    return NULL;
}

static jval_t *jp_array(jparser_t *p)
{
    p->pos++; /* '[' */
    jval_t *v = calloc(1, sizeof(*v));
    if (!v) return NULL;
    v->type = J_ARRAY;
    jp_ws(p);
    if (p->pos < p->len && p->s[p->pos] == ']') { p->pos++; return v; }
    while (p->pos < p->len) {
        jp_ws(p);
        jval_t *elem = jp_value(p);
        if (!elem) { json_free(v); return NULL; }
        if (v->u.arr.count == v->u.arr.cap) {
            size_t nc = v->u.arr.cap ? v->u.arr.cap * 2 : 8;
            jval_t **ni = realloc(v->u.arr.items, nc * sizeof(jval_t *));
            if (!ni) { json_free(elem); json_free(v); return NULL; }
            v->u.arr.items = ni;
            v->u.arr.cap = nc;
        }
        v->u.arr.items[v->u.arr.count++] = elem;
        jp_ws(p);
        if (p->pos < p->len && p->s[p->pos] == ',') { p->pos++; continue; }
        if (p->pos < p->len && p->s[p->pos] == ']') { p->pos++; return v; }
        break;
    }
    json_free(v);
    return NULL;
}

static jval_t *jp_object(jparser_t *p)
{
    p->pos++; /* '{' */
    jval_t *v = calloc(1, sizeof(*v));
    if (!v) return NULL;
    v->type = J_OBJECT;
    jp_ws(p);
    if (p->pos < p->len && p->s[p->pos] == '}') { p->pos++; return v; }
    while (p->pos < p->len) {
        jp_ws(p);
        char *key = jp_parse_string(p);
        if (!key) { json_free(v); return NULL; }
        jp_ws(p);
        if (p->pos >= p->len || p->s[p->pos] != ':') { free(key); json_free(v); return NULL; }
        p->pos++;
        jp_ws(p);
        jval_t *val = jp_value(p);
        if (!val) { free(key); json_free(v); return NULL; }
        if (v->u.obj.count == v->u.obj.cap) {
            size_t nc = v->u.obj.cap ? v->u.obj.cap * 2 : 8;
            jpair_t *np = realloc(v->u.obj.pairs, nc * sizeof(jpair_t));
            if (!np) { free(key); json_free(val); json_free(v); return NULL; }
            v->u.obj.pairs = np;
            v->u.obj.cap = nc;
        }
        v->u.obj.pairs[v->u.obj.count].key = key;
        v->u.obj.pairs[v->u.obj.count].val = val;
        v->u.obj.count++;
        jp_ws(p);
        if (p->pos < p->len && p->s[p->pos] == ',') { p->pos++; continue; }
        if (p->pos < p->len && p->s[p->pos] == '}') { p->pos++; return v; }
        break;
    }
    json_free(v);
    return NULL;
}

static jval_t *jp_value(jparser_t *p)
{
    jp_ws(p);
    if (p->pos >= p->len) return NULL;
    if (p->depth >= MAX_JSON_DEPTH) return NULL;
    char c = p->s[p->pos];
    if (c == '{') {
        p->depth++;
        jval_t *r = jp_object(p);
        p->depth--;
        return r;
    }
    if (c == '[') {
        p->depth++;
        jval_t *r = jp_array(p);
        p->depth--;
        return r;
    }
    if (c == '"') {
        char *str = jp_parse_string(p);
        if (!str) return NULL;
        jval_t *v = calloc(1, sizeof(*v));
        if (!v) { free(str); return NULL; }
        v->type = J_STR;
        v->u.str = str;
        return v;
    }
    if (p->pos + 4 <= p->len && !memcmp(p->s + p->pos, "true", 4)) {
        p->pos += 4;
        jval_t *v = calloc(1, sizeof(*v));
        if (v) { v->type = J_BOOL; v->u.b = true; }
        return v;
    }
    if (p->pos + 5 <= p->len && !memcmp(p->s + p->pos, "false", 5)) {
        p->pos += 5;
        jval_t *v = calloc(1, sizeof(*v));
        if (v) { v->type = J_BOOL; v->u.b = false; }
        return v;
    }
    if (p->pos + 4 <= p->len && !memcmp(p->s + p->pos, "null", 4)) {
        p->pos += 4;
        jval_t *v = calloc(1, sizeof(*v));
        if (v) { v->type = J_NULL; }
        return v;
    }
    if (c == '-' || isdigit((unsigned char)c)) {
        char buf[64];
        size_t start = p->pos;
        if (p->s[p->pos] == '-') p->pos++;
        while (p->pos < p->len && (isdigit((unsigned char)p->s[p->pos]) ||
               p->s[p->pos] == '.' || p->s[p->pos] == 'e' || p->s[p->pos] == 'E' ||
               p->s[p->pos] == '+' || p->s[p->pos] == '-')) {
            p->pos++;
        }
        size_t n = p->pos - start;
        if (n == 0 || n >= sizeof(buf)) return NULL;
        memcpy(buf, p->s + start, n);
        buf[n] = '\0';
        char *ep = NULL;
        double d = strtod(buf, &ep);
        if (!ep || *ep != '\0') return NULL;
        jval_t *v = calloc(1, sizeof(*v));
        if (v) { v->type = J_NUM; v->u.num = d; }
        return v;
    }
    return NULL;
}

jval_t *json_parse(const char *text, size_t len)
{
    if (!text) return NULL;
    jparser_t p = { .s = text, .len = len, .pos = 0, .depth = 0 };
    jval_t *v = jp_value(&p);
    if (!v) return NULL;
    jp_ws(&p);
    /* Allow trailing NULs or whitespace */
    while (p.pos < p.len && p.s[p.pos] == '\0') p.pos++;
    if (p.pos != p.len) {
        json_free(v);
        return NULL;
    }
    return v;
}

void json_free(jval_t *v)
{
    if (!v) return;
    if (v->type == J_STR) {
        free(v->u.str);
    } else if (v->type == J_ARRAY) {
        for (size_t i = 0; i < v->u.arr.count; i++) json_free(v->u.arr.items[i]);
        free(v->u.arr.items);
    } else if (v->type == J_OBJECT) {
        for (size_t i = 0; i < v->u.obj.count; i++) {
            free(v->u.obj.pairs[i].key);
            json_free(v->u.obj.pairs[i].val);
        }
        free(v->u.obj.pairs);
    }
    free(v);
}

const jval_t *jval_get(const jval_t *obj, const char *key)
{
    if (!obj || obj->type != J_OBJECT || !key) return NULL;
    for (size_t i = 0; i < obj->u.obj.count; i++) {
        if (!strcmp(obj->u.obj.pairs[i].key, key))
            return obj->u.obj.pairs[i].val;
    }
    return NULL;
}

const char *jval_str(const jval_t *v, const char *def)
{
    if (!v || v->type != J_STR) return def;
    return v->u.str ? v->u.str : def;
}

bool jval_as_bool(const jval_t *v, bool def, bool *present)
{
    if (present) *present = (v != NULL && v->type != J_NULL);
    if (!v || v->type == J_NULL) return def;
    if (v->type == J_BOOL) return v->u.b;
    if (v->type == J_NUM) return v->u.num != 0.0;
    if (v->type == J_STR) {
        int b = ipc_parse_bool_str(v->u.str);
        return b >= 0 ? (b != 0) : def;
    }
    return def;
}

double jval_as_double(const jval_t *v, double def, bool *ok)
{
    if (ok) *ok = false;
    if (!v) return def;
    if (v->type == J_NUM) { if (ok) *ok = true; return v->u.num; }
    if (v->type == J_STR && v->u.str && *v->u.str) {
        char *ep = NULL;
        double d = strtod(v->u.str, &ep);
        if (ep && *ep == '\0') { if (ok) *ok = true; return d; }
    }
    return def;
}

int jval_as_int(const jval_t *v, int def, bool *ok)
{
    bool dok = false;
    double d = jval_as_double(v, (double)def, &dok);
    if (ok) *ok = dok;
    return dok ? (int)d : def;
}

/* ---------------- Built-in Camera OUI Database ---------------- */

static const struct { const char *prefix; const char *vendor; } BUILTIN_OUIS[] = {
    /* Zhejiang Dahua Technology Co., Ltd. */
    {"08:ed:ed","Dahua"},{"14:a7:8b","Dahua"},{"24:52:6a","Dahua"},
    {"30:dd:aa","Dahua"},{"38:af:29","Dahua"},{"3c:e3:6b","Dahua"},
    {"3c:ef:8c","Dahua"},{"40:7a:a4","Dahua"},{"4c:11:bf","Dahua"},
    {"4c:99:e8","Dahua"},{"5c:f5:1a","Dahua"},{"64:fd:29","Dahua"},
    {"6c:1c:71","Dahua"},{"74:c9:29","Dahua"},{"8c:e9:b4","Dahua"},
    {"90:02:a9","Dahua"},{"98:f9:cc","Dahua"},{"9c:14:63","Dahua"},
    {"a0:bd:1d","Dahua"},{"b4:4c:3b","Dahua"},{"bc:32:5f","Dahua"},
    {"c0:39:5a","Dahua"},{"c4:aa:c4","Dahua"},{"d4:43:0e","Dahua"},
    {"e0:2e:fe","Dahua"},{"e0:50:8b","Dahua"},{"e4:24:6c","Dahua"},
    {"f4:b1:c2","Dahua"},{"f8:ce:07","Dahua"},{"fc:5f:49","Dahua"},
    /* Zhejiang Uniview Technologies Co., Ltd. */
    {"48:ea:63","Uniview"},{"6c:f1:7e","Uniview"},
    {"88:26:3f","Uniview"},{"c4:79:05","Uniview"},
    /* Hangzhou Hikvision Digital Technology Co., Ltd. */
    {"00:bc:99","Hikvision"},{"04:03:12","Hikvision"},
    {"04:ee:cd","Hikvision"},{"08:3b:c1","Hikvision"},
    {"08:54:11","Hikvision"},{"08:a1:89","Hikvision"},
    {"08:cc:81","Hikvision"},{"0c:75:d2","Hikvision"},
    {"10:12:fb","Hikvision"},{"18:68:cb","Hikvision"},
    {"18:80:25","Hikvision"},{"24:0f:9b","Hikvision"},
    {"24:28:fd","Hikvision"},{"24:32:ae","Hikvision"},
    {"24:48:45","Hikvision"},{"28:57:be","Hikvision"},
    {"2c:a5:9c","Hikvision"},{"34:09:62","Hikvision"},
    {"3c:1b:f8","Hikvision"},{"40:ac:bf","Hikvision"},
    {"44:19:b6","Hikvision"},{"44:47:cc","Hikvision"},
    {"44:a6:42","Hikvision"},{"48:78:5b","Hikvision"},
    {"4c:1f:86","Hikvision"},{"4c:62:df","Hikvision"},
    {"4c:bd:8f","Hikvision"},{"4c:f5:dc","Hikvision"},
    {"50:e5:38","Hikvision"},{"54:8c:81","Hikvision"},
    {"54:c4:15","Hikvision"},{"58:03:fb","Hikvision"},
    {"58:50:ed","Hikvision"},{"5c:34:5b","Hikvision"},
    {"64:db:8b","Hikvision"},{"68:6d:bc","Hikvision"},
    {"74:3f:c2","Hikvision"},{"80:48:9f","Hikvision"},
    {"80:7c:62","Hikvision"},{"80:be:af","Hikvision"},
    {"80:f5:ae","Hikvision"},{"84:94:59","Hikvision"},
    {"84:9a:40","Hikvision"},{"88:de:39","Hikvision"},
    {"8c:22:d2","Hikvision"},{"8c:e7:48","Hikvision"},
    {"94:e1:ac","Hikvision"},{"98:8b:0a","Hikvision"},
    {"98:9d:e5","Hikvision"},{"98:df:82","Hikvision"},
    {"98:f1:12","Hikvision"},{"a0:ff:0c","Hikvision"},
    {"a4:14:37","Hikvision"},{"a4:29:02","Hikvision"},
    {"a4:4b:d9","Hikvision"},{"a4:a4:59","Hikvision"},
    {"a4:d5:c2","Hikvision"},{"ac:b9:2f","Hikvision"},
    {"ac:cb:51","Hikvision"},{"b4:a3:82","Hikvision"},
    {"bc:5e:33","Hikvision"},{"bc:9b:5e","Hikvision"},
    {"bc:ad:28","Hikvision"},{"bc:ba:c2","Hikvision"},
    {"c0:51:7e","Hikvision"},{"c0:56:e3","Hikvision"},
    {"c0:6d:ed","Hikvision"},{"c4:2f:90","Hikvision"},
    {"c8:a7:02","Hikvision"},{"cc:13:f3","Hikvision"},
    {"d4:e8:53","Hikvision"},{"dc:07:f8","Hikvision"},
    {"dc:d2:6a","Hikvision"},{"e0:ba:ad","Hikvision"},
    {"e0:ca:3c","Hikvision"},{"e0:df:13","Hikvision"},
    {"e4:d5:8b","Hikvision"},{"e8:a0:ed","Hikvision"},
    {"ec:a9:71","Hikvision"},{"ec:c8:9c","Hikvision"},
    {"f8:4d:fc","Hikvision"},{"fc:9f:fd","Hikvision"},
    /* Prama Hikvision India */
    {"24:b1:05","Prama Hikvision"},{"bc:29:78","Prama Hikvision"},
    /* Tiandy Technologies (天地伟业) */
    {"e4:e6:6c","Tiandy"},{"00:1c:b8","Tiandy"},{"60:e8:5b","Tiandy"},
    /* Hangzhou Xiongmai Technology (雄迈) */
    {"00:12:12","Xiongmai"},{"00:12:16","Xiongmai"},{"00:12:17","Xiongmai"},
    {"00:12:41","Xiongmai"},{"00:12:42","Xiongmai"},{"00:12:43","Xiongmai"},
    {"7c:7a:91","Xiongmai"},{"c0:3d:46","Xiongmai"},
    /* EZVIZ (萤石) */
    {"d4:90:9c","EZVIZ"},{"f0:81:73","EZVIZ"},
    /* TP-Link (VIGI Cameras, Managed/Easy Smart Switches & Routers) */
    {"74:39:89","TP-Link"},{"98:da:c4","TP-Link"},{"54:af:97","TP-Link"},
    {"e4:fa:c4","TP-Link"},{"b0:a7:b9","TP-Link"},{"78:8c:b5","TP-Link"},
    {"50:c7:bf","TP-Link"},{"b0:be:76","TP-Link"},{"c0:06:c3","TP-Link"},
    {"1c:3b:f3","TP-Link"},{"3c:84:6a","TP-Link"},{"d8:07:b6","TP-Link"},
    {"ec:08:6b","TP-Link"},{"f4:f2:6d","TP-Link"},{"ac:84:c6","TP-Link"},
    {"60:32:b1","TP-Link"},{"28:87:ba","TP-Link"},{"9c:53:22","TP-Link"},
    {"a8:42:a1","TP-Link"},{"14:eb:b6","TP-Link"},{"50:91:e3","TP-Link"},
    /* H3C / Ruijie / Ubiquiti / MikroTik / Netgear / D-Link / Cisco */
    {"00:0f:e2","H3C"},{"38:22:d6","H3C"},{"70:f9:6d","H3C"},
    {"00:1a:a9","Ruijie"},{"58:69:6c","Ruijie"},{"80:05:88","Ruijie"},
    {"00:15:6d","Ubiquiti"},{"24:a4:3c","Ubiquiti"},{"78:8a:20","Ubiquiti"},
    {"f0:9f:c2","Ubiquiti"},{"4c:5e:0c","MikroTik"},{"64:d1:54","MikroTik"},
    {"d4:ca:6d","MikroTik"},{"00:09:5b","Netgear"},{"28:c6:8e","Netgear"},
    {"00:17:9a","D-Link"},{"1c:7e:e5","D-Link"},{"00:1b:d5","Cisco"},
    /* Axis Communications */
    {"00:40:8c","Axis"},{"ac:cc:8e","Axis"},{"b8:a4:4f","Axis"},
    /* Hanwha Vision / Wisenet */
    {"00:09:18","Hanwha"},{"00:16:6c","Hanwha"},{"e4:30:22","Hanwha"},
    /* Reolink */
    {"ec:71:db","Reolink"},{"9c:8e:cd","Reolink"},
    /* Bosch Security */
    {"00:04:63","Bosch"},{"00:07:5f","Bosch"},
    /* Kedacom (科达) */
    {"00:19:94","Kedacom"},{"a4:1f:72","Kedacom"},
    /* Huawei HoloSens */
    {"48:46:fb","Huawei"},{"c8:14:51","Huawei"},
    {NULL, NULL}
};

static void oui_db_set(oui_db_t *db, const char *prefix, const char *vendor)
{
    for (size_t i = 0; i < db->count; i++) {
        if (!strcmp(db->entries[i].prefix, prefix)) {
            ipc_strlcpy(db->entries[i].vendor, vendor, sizeof(db->entries[i].vendor));
            return;
        }
    }
    if (db->count == db->cap) {
        size_t nc = db->cap ? db->cap * 2 : 128;
        oui_entry_t *ne = realloc(db->entries, nc * sizeof(oui_entry_t));
        if (!ne) return;
        db->entries = ne;
        db->cap = nc;
    }
    ipc_strlcpy(db->entries[db->count].prefix, prefix, sizeof(db->entries[db->count].prefix));
    ipc_strlcpy(db->entries[db->count].vendor, vendor, sizeof(db->entries[db->count].vendor));
    db->count++;
}

void oui_db_init(oui_db_t *db, const char *override_path)
{
    db->entries = NULL;
    db->count = 0;
    db->cap = 0;
    for (size_t i = 0; BUILTIN_OUIS[i].prefix; i++) {
        oui_db_set(db, BUILTIN_OUIS[i].prefix, BUILTIN_OUIS[i].vendor);
    }
    if (!override_path || !*override_path) return;
    FILE *fp = fopen(override_path, "r");
    if (!fp) return;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        ipc_trim(line);
        if (!line[0] || line[0] == '#') continue;
        char *bar = strchr(line, '|');
        if (!bar) continue;
        *bar = '\0';
        char pref[9];
        char *vend = bar + 1;
        ipc_trim(vend);
        if (ipc_normalize_oui(line, pref) && vend[0]) {
            oui_db_set(db, pref, vend);
        }
    }
    fclose(fp);
}

void oui_db_free(oui_db_t *db)
{
    free(db->entries);
    db->entries = NULL;
    db->count = 0;
    db->cap = 0;
}

const char *oui_db_lookup(const oui_db_t *db, const char *mac)
{
    if (!db || !mac || strlen(mac) < 8) return "";
    char norm[18];
    if (!ipc_normalize_mac(mac, norm)) return "";
    char pref[9];
    memcpy(pref, norm, 8);
    pref[8] = '\0';
    for (size_t i = 0; i < db->count; i++) {
        if (!strcmp(db->entries[i].prefix, pref))
            return db->entries[i].vendor;
    }
    return "";
}

/* ---------------- Config & JSON Serialization ---------------- */

void ipc_config_defaults(ipc_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->probe_interval = 30.0;
    cfg->scan_wait = 4.0;
    cfg->retries = 2;
    cfg->retry_interval = 0.25;
    cfg->online_window = 60.0;
    cfg->cache_ttl = 300.0;
    cfg->max_entries = 1024;
    ipc_strlcpy(cfg->oui_file, DEFAULT_OUI_PATH, sizeof(cfg->oui_file));
}

void ipc_config_to_json(const ipc_config_t *cfg, strbuf_t *sb)
{
    sb_append(sb, "{\"interface\":");
    sb_json_str(sb, cfg->interface);
    sb_appendf(sb,
               ",\"probe_interval\":%.3g,\"scan_wait\":%.3g,\"retries\":%d,"
               "\"retry_interval\":%.3g,\"online_window\":%.3g,\"cache_ttl\":%.3g,"
               "\"max_entries\":%d,\"oui_file\":",
               cfg->probe_interval, cfg->scan_wait, cfg->retries,
               cfg->retry_interval, cfg->online_window, cfg->cache_ttl,
               cfg->max_entries);
    sb_json_str(sb, cfg->oui_file);
    sb_appendf(sb,
               ",\"enable_onvif\":%s,\"enable_uniview\":%s,\"enable_sadp\":%s,"
               "\"enable_dahua\":%s,\"enable_xiongmai\":%s,\"enable_tiandy\":%s,\"directed_broadcast\":%s}",
               !cfg->no_onvif ? "true" : "false",
               (!cfg->no_onvif && !cfg->no_uniview) ? "true" : "false",
               !cfg->no_sadp ? "true" : "false",
               !cfg->no_dahua ? "true" : "false",
               !cfg->no_xiongmai ? "true" : "false",
               !cfg->no_tiandy ? "true" : "false",
               !cfg->no_directed_broadcast ? "true" : "false");
}

void ipc_iface_to_json(const ipc_iface_t *iface, strbuf_t *sb)
{
    if (!iface || !iface->name[0]) {
        sb_append(sb, "null");
        return;
    }
    sb_append(sb, "{\"name\":");
    sb_json_str(sb, iface->name);
    sb_append(sb, ",\"address\":");
    sb_json_str(sb, iface->address);
    sb_append(sb, ",\"netmask\":");
    sb_json_str(sb, iface->netmask);
    sb_append(sb, ",\"broadcast\":");
    sb_json_str(sb, iface->broadcast);
    sb_append(sb, ",\"mac\":");
    sb_json_str(sb, iface->mac);
    if (iface->kind[0]) {
        sb_append(sb, ",\"kind\":");
        sb_json_str(sb, iface->kind);
    }
    if (iface->description[0]) {
        sb_append(sb, ",\"description\":");
        sb_json_str(sb, iface->description);
    }
    sb_append(sb, "}");
}

/* ---------------- Safe Subprocess Runner (Linux fork+execv) ---------------- */

const char *ipc_find_ip_bin(void)
{
#if defined(_WIN32) || defined(__APPLE__)
    return NULL;
#else
    static const char *const paths[] = { "/sbin/ip", "/usr/sbin/ip", "/bin/ip", "/usr/bin/ip", NULL };
    for (int i = 0; paths[i]; i++) {
        if (access(paths[i], X_OK) == 0) return paths[i];
    }
    return NULL;
#endif
}

int ipc_run_cmd_argv(const char *bin, char *const argv[], char *out_buf, size_t out_sz,
                     char *err_buf, size_t err_sz, int timeout_ms)
{
#ifdef _WIN32
    (void)bin; (void)argv; (void)timeout_ms;
    if (out_buf && out_sz > 0) out_buf[0] = '\0';
    if (err_buf && err_sz > 0) ipc_strlcpy(err_buf, "not used on Windows", err_sz);
    return 127;
#else
    if (out_buf && out_sz > 0) out_buf[0] = '\0';
    if (err_buf && err_sz > 0) err_buf[0] = '\0';
    if (!bin) {
        if (err_buf) ipc_strlcpy(err_buf, "command binary not found", err_sz);
        return 127;
    }

    int out_p[2] = {-1, -1}, err_p[2] = {-1, -1};
    if (pipe(out_p) != 0) return 1;
    if (pipe(err_p) != 0) { close(out_p[0]); close(out_p[1]); return 1; }

    pid_t pid = fork();
    if (pid < 0) {
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        return 1;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) { dup2(devnull, STDIN_FILENO); close(devnull); }
        dup2(out_p[1], STDOUT_FILENO);
        dup2(err_p[1], STDERR_FILENO);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        execv(bin, argv);
        _exit(127);
    }

    close(out_p[1]);
    close(err_p[1]);
    fcntl(out_p[0], F_SETFL, O_NONBLOCK);
    fcntl(err_p[0], F_SETFL, O_NONBLOCK);

    size_t out_len = 0, err_len = 0;
    bool out_open = true, err_open = true;
    uint64_t deadline = ipc_mono_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 3000);

    while (out_open || err_open) {
        uint64_t now = ipc_mono_ms();
        if (now >= deadline) {
            kill(pid, SIGKILL);
            break;
        }
        struct pollfd pfds[2];
        int nfds = 0;
        if (out_open) { pfds[nfds].fd = out_p[0]; pfds[nfds].events = POLLIN; nfds++; }
        if (err_open) { pfds[nfds].fd = err_p[0]; pfds[nfds].events = POLLIN; nfds++; }
        int rem = (int)(deadline - now);
        if (rem > 200) rem = 200;
        int rc = poll(pfds, (nfds_t)nfds, rem);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) continue;
        for (int i = 0; i < nfds; i++) {
            if (!(pfds[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            char tmp[512];
            ssize_t n = read(pfds[i].fd, tmp, sizeof(tmp));
            if (n <= 0) {
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                if (pfds[i].fd == out_p[0]) out_open = false;
                else err_open = false;
                continue;
            }
            if (pfds[i].fd == out_p[0] && out_buf && out_sz > 1) {
                size_t room = out_sz - 1 - out_len;
                size_t copy = (size_t)n < room ? (size_t)n : room;
                if (copy > 0) {
                    memcpy(out_buf + out_len, tmp, copy);
                    out_len += copy;
                    out_buf[out_len] = '\0';
                }
            } else if (pfds[i].fd == err_p[0] && err_buf && err_sz > 1) {
                size_t room = err_sz - 1 - err_len;
                size_t copy = (size_t)n < room ? (size_t)n : room;
                if (copy > 0) {
                    memcpy(err_buf + err_len, tmp, copy);
                    err_len += copy;
                    err_buf[err_len] = '\0';
                }
            }
        }
    }

    close(out_p[0]);
    close(err_p[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (out_buf) ipc_trim(out_buf);
    if (err_buf) ipc_trim(err_buf);
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return 1;
#endif
}
