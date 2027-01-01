/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ipc.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ETH_P_IP_VAL     0x0800
#define ETH_P_ARP_VAL    0x0806
#define ETH_P_8021Q_VAL  0x8100
#define ETH_P_8021AD_VAL 0x88A8
#define ETH_P_LLDP_VAL   0x88CC
#define ETH_P_HIK_CSADP  0x8033

static uint16_t rd_be16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] << 8 | p[1]);
}

static uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[1] << 8 | p[0]);
}

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void packed_ipv4(const uint8_t p[4], char out[46])
{
    struct in_addr a;
    memcpy(&a, p, 4);
    if (!inet_ntop(AF_INET, &a, out, 46) || !strcmp(out, "0.0.0.0")) out[0] = '\0';
}

/* ---------------- Device Lifecycle ---------------- */

void ipc_device_init(ipc_device_t *dev, const char *proto, const char *source_ip, uint64_t now_ms)
{
    memset(dev, 0, sizeof(*dev));
    sv_init(&dev->protocols);
    sv_init(&dev->xaddrs);
    sv_init(&dev->rtsp_urls);
    sv_init(&dev->device_types);
    sv_init(&dev->scopes);
    sv_init(&dev->source_ips);
    dev->http_port = 0;
    dev->rtsp_port = 0;
    dev->command_port = 0;
    dev->activated = -1;
    dev->dhcp = -1;
    dev->video_sources = -1;
    dev->metadata_version = -1;
    dev->first_seen_ms = now_ms;
    dev->last_seen_ms = now_ms;
    dev->responses = 1;
    if (proto && *proto) sv_add_unique(&dev->protocols, proto);
    if (source_ip && *source_ip) sv_add_unique(&dev->source_ips, source_ip);
}

ipc_device_t *ipc_device_new(const char *proto, const char *source_ip, uint64_t now_ms)
{
    ipc_device_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    ipc_device_init(d, proto, source_ip, now_ms);
    return d;
}

void ipc_device_free(ipc_device_t *dev)
{
    if (!dev) return;
    sv_free(&dev->protocols);
    sv_free(&dev->xaddrs);
    sv_free(&dev->rtsp_urls);
    sv_free(&dev->device_types);
    sv_free(&dev->scopes);
    sv_free(&dev->source_ips);
    free(dev);
}

/* ---------------- Lightweight Safe XML Scanner (Zero External Libs) ---------------- */

static void xml_unescape(char *s)
{
    char *r = s, *w = s;
    while (*r) {
        if (*r == '&') {
            if (!strncmp(r, "&amp;", 5))       { *w++ = '&';  r += 5; continue; }
            if (!strncmp(r, "&lt;", 4))        { *w++ = '<';  r += 4; continue; }
            if (!strncmp(r, "&gt;", 4))        { *w++ = '>';  r += 4; continue; }
            if (!strncmp(r, "&quot;", 6))      { *w++ = '"';  r += 6; continue; }
            if (!strncmp(r, "&apos;", 6))      { *w++ = '\''; r += 6; continue; }
            if (r[1] == '#') {
                char *semi = strchr(r + 2, ';');
                if (semi && semi - (r + 2) <= 8) {
                    unsigned long cp = (r[2] == 'x' || r[2] == 'X')
                        ? strtoul(r + 3, NULL, 16)
                        : strtoul(r + 2, NULL, 10);
                    if (cp > 0 && cp < 0x80) {
                        *w++ = (char)cp;
                        r = semi + 1;
                        continue;
                    }
                }
            }
        }
        *w++ = *r++;
    }
    *w = '\0';
}

static bool tag_local_eq(const char *tag, size_t tag_len, const char *want)
{
    const char *local = tag;
    for (size_t i = 0; i < tag_len; i++) {
        if (tag[i] == ':') local = tag + i + 1;
    }
    size_t local_len = (size_t)((tag + tag_len) - local);
    return local_len == strlen(want) && memcmp(local, want, local_len) == 0;
}

/* Iterate occurrences of <...:local_tag ...>...</...:local_tag> cleanly */
typedef void (*xml_elem_cb)(const char *inner, size_t inner_len, void *ctx);

static void xml_scan_elements(const char *xml, size_t len, const char *local_tag,
                              bool first_only, xml_elem_cb cb, void *ctx)
{
    if (!xml || len == 0 || !local_tag) return;
    size_t i = 0;
    while (i < len) {
        const char *lt = memchr(xml + i, '<', len - i);
        if (!lt) break;
        i = (size_t)(lt - xml) + 1;
        if (i >= len) break;

        /* Skip comments, PI, CDATA, closing tags */
        if (xml[i] == '!') {
            if (i + 2 < len && xml[i + 1] == '-' && xml[i + 2] == '-') {
                const char *end = ipc_memmem(xml + i + 3, len - (i + 3), "-->", 3);
                if (!end) break;
                i = (size_t)(end - xml) + 3;
            } else if (i + 7 < len && !memcmp(xml + i + 1, "[CDATA[", 7)) {
                const char *end = ipc_memmem(xml + i + 8, len - (i + 8), "]]>", 3);
                if (!end) break;
                i = (size_t)(end - xml) + 3;
            } else {
                const char *gt = memchr(xml + i, '>', len - i);
                if (!gt) break;
                i = (size_t)(gt - xml) + 1;
            }
            continue;
        }
        if (xml[i] == '?' || xml[i] == '/') {
            const char *gt = memchr(xml + i, '>', len - i);
            if (!gt) break;
            i = (size_t)(gt - xml) + 1;
            continue;
        }

        /* Read opening tag name */
        size_t name_start = i;
        while (i < len && !isspace((unsigned char)xml[i]) && xml[i] != '>' && xml[i] != '/') i++;
        size_t name_len = i - name_start;

        /* Find end of opening tag, respecting quotes */
        bool self_closing = false;
        char quote = 0;
        while (i < len) {
            char c = xml[i++];
            if (quote) {
                if (c == quote) quote = 0;
            } else if (c == '"' || c == '\'') {
                quote = c;
            } else if (c == '>') {
                if (i >= 2 && xml[i - 2] == '/') self_closing = true;
                break;
            }
        }
        if (self_closing || !tag_local_eq(xml + name_start, name_len, local_tag)) {
            continue;
        }

        /* Find matching closing tag accounting for nested tags of the same local name */
        size_t content_start = i;
        int depth = 1;
        size_t content_end = i;
        size_t scan = i;
        while (scan < len && depth > 0) {
            const char *nlt = memchr(xml + scan, '<', len - scan);
            if (!nlt) { scan = len; break; }
            size_t pos = (size_t)(nlt - xml);
            size_t p = pos + 1;
            if (p >= len) break;
            if (xml[p] == '!') {
                if (p + 2 < len && xml[p + 1] == '-' && xml[p + 2] == '-') {
                    const char *e = ipc_memmem(xml + p + 3, len - (p + 3), "-->", 3);
                    if (!e) { scan = len; break; }
                    scan = (size_t)(e - xml) + 3;
                } else if (p + 7 < len && !memcmp(xml + p + 1, "[CDATA[", 7)) {
                    const char *e = ipc_memmem(xml + p + 8, len - (p + 8), "]]>", 3);
                    if (!e) { scan = len; break; }
                    scan = (size_t)(e - xml) + 3;
                } else {
                    const char *gt = memchr(xml + p, '>', len - p);
                    scan = gt ? (size_t)(gt - xml) + 1 : len;
                }
                continue;
            }
            if (xml[p] == '?') {
                const char *gt = memchr(xml + p, '>', len - p);
                scan = gt ? (size_t)(gt - xml) + 1 : len;
                continue;
            }
            bool is_close = (xml[p] == '/');
            if (is_close) p++;
            size_t ns = p;
            while (p < len && !isspace((unsigned char)xml[p]) && xml[p] != '>' && xml[p] != '/') p++;
            size_t nl = p - ns;
            bool sc = false;
            char q = 0;
            while (p < len) {
                char c = xml[p++];
                if (q) { if (c == q) q = 0; }
                else if (c == '"' || c == '\'') q = c;
                else if (c == '>') { if (p >= 2 && xml[p - 2] == '/') sc = true; break; }
            }
            if (tag_local_eq(xml + ns, nl, local_tag)) {
                if (is_close) {
                    depth--;
                    if (depth == 0) content_end = pos;
                } else if (!sc) {
                    depth++;
                }
            }
            scan = p;
        }
        if (depth == 0) {
            cb(xml + content_start, content_end - content_start, ctx);
            i = scan;
            if (first_only) return;
        }
    }
}

static void xml_strip_tags_to_buf(const char *inner, size_t inner_len, char *out, size_t out_sz)
{
    if (!out || out_sz == 0) return;
    size_t w = 0;
    bool in_tag = false;
    for (size_t i = 0; i < inner_len && w + 1 < out_sz; i++) {
        char c = inner[i];
        if (c == '<') {
            if (i + 8 < inner_len && !memcmp(inner + i, "<![CDATA[", 9)) {
                i += 9;
                while (i < inner_len && w + 1 < out_sz) {
                    if (i + 2 < inner_len && !memcmp(inner + i, "]]>", 3)) {
                        i += 2;
                        break;
                    }
                    out[w++] = inner[i++];
                }
                continue;
            }
            in_tag = true;
            continue;
        }
        if (c == '>') { in_tag = false; continue; }
        if (!in_tag) out[w++] = c;
    }
    out[w] = '\0';
    xml_unescape(out);
    ipc_trim(out);
}

struct xml_first_ctx { char *out; size_t sz; bool found; };
static void xml_first_cb(const char *inner, size_t inner_len, void *vctx)
{
    struct xml_first_ctx *c = (struct xml_first_ctx *)vctx;
    if (c->found) return;
    xml_strip_tags_to_buf(inner, inner_len, c->out, c->sz);
    if (c->out[0]) c->found = true;
}

bool ipc_xml_find_first(const char *xml, size_t xml_len, const char *local_tag,
                        char *out, size_t out_sz)
{
    if (out && out_sz > 0) out[0] = '\0';
    struct xml_first_ctx ctx = { .out = out, .sz = out_sz, .found = false };
    xml_scan_elements(xml, xml_len, local_tag, true, xml_first_cb, &ctx);
    return ctx.found;
}

static void xml_all_cb(const char *inner, size_t inner_len, void *vctx)
{
    strvec_t *out = (strvec_t *)vctx;
    char *tmp = malloc(inner_len + 1);
    if (!tmp) return;
    xml_strip_tags_to_buf(inner, inner_len, tmp, inner_len + 1);
    if (tmp[0]) sv_add_unique(out, tmp);
    free(tmp);
}

void ipc_xml_find_all(const char *xml, size_t xml_len, const char *local_tag, strvec_t *out)
{
    xml_scan_elements(xml, xml_len, local_tag, false, xml_all_cb, out);
}

static bool xml_root_tag_is(const char *xml, size_t len, const char *local_tag)
{
    size_t i = 0;
    while (i < len) {
        const char *lt = memchr(xml + i, '<', len - i);
        if (!lt) return false;
        i = (size_t)(lt - xml) + 1;
        if (i >= len) return false;
        if (xml[i] == '?' || xml[i] == '!') {
            const char *gt = memchr(xml + i, '>', len - i);
            if (!gt) return false;
            i = (size_t)(gt - xml) + 1;
            continue;
        }
        size_t ns = i;
        while (i < len && !isspace((unsigned char)xml[i]) && xml[i] != '>' && xml[i] != '/') i++;
        return tag_local_eq(xml + ns, i - ns, local_tag);
    }
    return false;
}

/* ---------------- ONVIF Scopes Parser ---------------- */

void ipc_parse_onvif_scopes(const char *scope_text, strvec_t *raw_out, ipc_device_t *dev)
{
    if (!scope_text || !*scope_text) return;
    static const char *const prefixes[] = {
        "onvif://www.onvif.org/",
        "http://www.onvif.org/",
        "https://www.onvif.org/",
        NULL
    };
    char *copy = strdup(scope_text);
    if (!copy) return;
    char *save = NULL;
    for (char *tok = ipc_strtok_r(copy, " \t\r\n", &save); tok; tok = ipc_strtok_r(NULL, " \t\r\n", &save)) {
        if (raw_out) sv_add_unique(raw_out, tok);
        if (dev) ipc_extract_rtsp_urls(tok, &dev->rtsp_urls);
        const char *rest = NULL;
        for (int p = 0; prefixes[p]; p++) {
            size_t pl = strlen(prefixes[p]);
            if (!strncmp(tok, prefixes[p], pl)) { rest = tok + pl; break; }
        }
        if (!rest || !dev) continue;
        char buf[512];
        ipc_strlcpy(buf, rest, sizeof(buf));
        char *slash = strchr(buf, '/');
        char *key = buf;
        char empty_val[1] = "";
        char *val = empty_val;
        if (slash) { *slash = '\0'; val = slash + 1; }
        ipc_percent_decode(key);
        if (val[0]) ipc_percent_decode(val);
        for (char *q = key; *q; q++) *q = (char)tolower((unsigned char)*q);
        if (!val[0]) continue;
        if ((!strcmp(key, "manufacturer") || !strcmp(key, "vendor")) && !dev->manufacturer[0]) {
            ipc_strlcpy(dev->manufacturer, val, sizeof(dev->manufacturer));
            ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
        } else if ((!strcmp(key, "hardware") || !strcmp(key, "model")) && !dev->model[0]) {
            ipc_strlcpy(dev->model, val, sizeof(dev->model));
        } else if (!strcmp(key, "name") && !dev->name[0]) {
            ipc_strlcpy(dev->name, val, sizeof(dev->name));
        } else if ((!strcmp(key, "serial") || !strcmp(key, "serialnumber") ||
                    !strcmp(key, "sn") || !strcmp(key, "devicesn")) && !dev->serial[0]) {
            ipc_strlcpy(dev->serial, val, sizeof(dev->serial));
        } else if ((!strcmp(key, "version") || !strcmp(key, "firmware")) && !dev->firmware[0]) {
            ipc_strlcpy(dev->firmware, val, sizeof(dev->firmware));
        } else if ((!strcmp(key, "macaddr") || !strcmp(key, "mac")) && !dev->mac[0]) {
            ipc_normalize_mac(val, dev->mac);
        } else if ((!strcmp(key, "rtspport") || !strcmp(key, "rtsp_port")) && dev->rtsp_port <= 0) {
            int rp = ipc_parse_int_str(val, 0);
            if (rp > 0 && rp <= 65535) dev->rtsp_port = rp;
        } else if (!strcmp(key, "videosourcenumber") && dev->video_sources < 0) {
            int vs = ipc_parse_int_str(val, -1);
            if (vs >= 0) dev->video_sources = vs;
        }
    }
    free(copy);
}

/* ---------------- Dahua DVRIP Parser ---------------- */

static bool is_dahua_switch_device(const char *dcls, const char *dtype, const char *name)
{
    if (dcls && *dcls) {
        if (!strcasecmp(dcls, "TS") || !strcasecmp(dcls, "SW") ||
            ipc_strcasestr(dcls, "switch")) {
            return true;
        }
    }
    if (dtype && *dtype) {
        if (!strncasecmp(dtype, "DH-IS", 5) || !strncasecmp(dtype, "DH-CS", 5) ||
            !strncasecmp(dtype, "DH-PFS", 6) || !strncasecmp(dtype, "DH-SG", 5) ||
            !strncasecmp(dtype, "DH-S", 4) ||
            !strncasecmp(dtype, "PFS3", 4) || !strncasecmp(dtype, "PFS4", 4) ||
            !strncasecmp(dtype, "CS4", 3) || !strncasecmp(dtype, "IS4", 3) ||
            !strncasecmp(dtype, "IS5", 3) || !strncasecmp(dtype, "SG1", 3) ||
            !strncasecmp(dtype, "SG2", 3) ||
            ipc_strcasestr(dtype, "switch")) {
            return true;
        }
    }
    if (name && *name) {
        if (!strcasecmp(name, "SWITCH") || ipc_strcasestr(name, "switch") ||
            strstr(name, "交换机")) {
            return true;
        }
    }
    return false;
}

static bool find_mac_in_bytes(const uint8_t *buf, size_t len, size_t *pos_out, char mac_out[18])
{
    if (len < 17) return false;
    for (size_t i = 0; i + 17 <= len; i++) {
        bool ok = true;
        for (int k = 0; k < 17; k++) {
            if (k % 3 == 2) {
                if (buf[i + k] != ':') { ok = false; break; }
            } else {
                if (!isxdigit(buf[i + k])) { ok = false; break; }
            }
        }
        if (ok) {
            char tmp[18];
            memcpy(tmp, buf + i, 17);
            tmp[17] = '\0';
            if (ipc_normalize_mac(tmp, mac_out)) {
                *pos_out = i;
                return true;
            }
        }
    }
    return false;
}

static size_t parse_dahua_dvrip(const uint8_t *payload, size_t len, const char *source_ip,
                                uint64_t now_ms, ipc_device_t **out_list, size_t max_out)
{
    if (max_out == 0 || len < 120 || payload[0] != 0xb3 || payload[1] != 0x00) return 0;
    const uint8_t *fixed = payload + 32;
    const uint8_t *trailer = payload + 120;
    size_t tlen = len - 120;
    while (tlen > 0 && trailer[tlen - 1] == 0) tlen--;

    size_t mac_pos = 0;
    char mac[18];
    if (!find_mac_in_bytes(trailer, tlen, &mac_pos, mac)) return 0;

    ipc_device_t *dev = ipc_device_new("dahua-dvrip", source_ip, now_ms);
    if (!dev) return 0;

    const uint8_t *rem = trailer + mac_pos + 17;
    size_t rem_len = tlen - (mac_pos + 17);

    /* Find "Name:" marker */
    const uint8_t *name_pos = NULL;
    for (size_t i = 0; i + 5 <= rem_len; i++) {
        if (!memcmp(rem + i, "Name:", 5)) { name_pos = rem + i; break; }
    }
    if (name_pos && name_pos > rem) {
        size_t mlen = (size_t)(name_pos - rem);
        if (mlen >= sizeof(dev->model)) mlen = sizeof(dev->model) - 1;
        memcpy(dev->model, rem, mlen);
        dev->model[mlen] = '\0';
        ipc_trim(dev->model);
    }

    const uint8_t *txt = name_pos ? name_pos : rem;
    size_t txt_len = name_pos ? (size_t)((rem + rem_len) - name_pos) : rem_len;
    char *tcopy = malloc(txt_len + 1);
    if (tcopy) {
        for (size_t i = 0; i < txt_len; i++) tcopy[i] = txt[i] ? (char)txt[i] : '\n';
        tcopy[txt_len] = '\0';
        char *save = NULL;
        for (char *line = ipc_strtok_r(tcopy, "\r\n", &save); line; line = ipc_strtok_r(NULL, "\r\n", &save)) {
            char *col = strchr(line, ':');
            if (!col) continue;
            *col = '\0';
            char *k = line, *v = col + 1;
            ipc_trim(k);
            ipc_trim(v);
            if (!v[0]) continue;
            ipc_extract_rtsp_urls(v, &dev->rtsp_urls);
            if (!strcmp(k, "Name")) ipc_strlcpy(dev->name, v, sizeof(dev->name));
            else if (!strcmp(k, "SerialNo")) ipc_strlcpy(dev->serial, v, sizeof(dev->serial));
            else if (!strcmp(k, "Version")) ipc_strlcpy(dev->firmware, v, sizeof(dev->firmware));
            else if (!strcmp(k, "DeviceID")) ipc_strlcpy(dev->endpoint, v, sizeof(dev->endpoint));
            else if (!strcmp(k, "Device")) {
                if (!dev->model[0]) ipc_strlcpy(dev->model, v, sizeof(dev->model));
                sv_add_unique(&dev->device_types, v);
            } else if (!strcmp(k, "RtspPort") || !strcmp(k, "RTSPPort")) {
                int rp = ipc_parse_int_str(v, 0);
                if (rp > 0 && rp <= 65535) dev->rtsp_port = rp;
            } else if (!strcmp(k, "Port")) {
                int cp = ipc_parse_int_str(v, 0);
                if (cp > 0 && cp <= 65535) dev->command_port = cp;
            }
        }
        free(tcopy);
    }

    if (!dev->firmware[0]) {
        snprintf(dev->firmware, sizeof(dev->firmware), "%u.%u.%u.%u",
                 rd_le16(fixed + 0), rd_le16(fixed + 2), rd_le16(fixed + 4), rd_le16(fixed + 6));
    }
    packed_ipv4(fixed + 24, dev->ip);
    if (!dev->ip[0] && source_ip) ipc_strlcpy(dev->ip, source_ip, sizeof(dev->ip));
    packed_ipv4(fixed + 28, dev->subnet_mask);
    packed_ipv4(fixed + 32, dev->gateway);
    ipc_strlcpy(dev->mac, mac, sizeof(dev->mac));
    ipc_strlcpy(dev->manufacturer, "Dahua", sizeof(dev->manufacturer));
    ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
    if (!dev->endpoint[0] && dev->serial[0]) ipc_strlcpy(dev->endpoint, dev->serial, sizeof(dev->endpoint));

    int hport = rd_le16(fixed + 62);
    if (hport > 0) dev->http_port = hport;
    if (dev->command_port <= 0) {
        int cport = rd_le16(fixed + 66);
        if (cport > 0) dev->command_port = cport;
    }
    if (dev->ip[0]) ipc_build_web_url(dev->ip, dev->http_port, "http", dev->web_url, sizeof(dev->web_url));
    if (is_dahua_switch_device(NULL, dev->model, dev->name)) {
        sv_free(&dev->protocols);
        sv_add_unique(&dev->protocols, "dahua-switch");
    }

    out_list[0] = dev;
    return 1;
}

/* ---------------- Dahua DHIP Parser ---------------- */

static size_t parse_dahua_dhip(const uint8_t *payload, size_t len, const char *source_ip,
                               uint64_t now_ms, ipc_device_t **out_list, size_t max_out)
{
    if (max_out == 0 || len < DHIP_HEADER_SIZE) return 0;
    uint32_t hdr_sz = rd_le32(payload + 0);
    if (hdr_sz != DHIP_HEADER_SIZE || memcmp(payload + 4, "DHIP", 4) != 0) return 0;
    uint32_t pkg_len = rd_le32(payload + 16);
    uint32_t msg_len = rd_le32(payload + 24);
    uint32_t data_len = rd_le32(payload + 28);
    if (msg_len == 0 || pkg_len != msg_len + data_len) return 0;
    if (pkg_len > len - hdr_sz) return 0;

    const char *jtext = (const char *)(payload + hdr_sz);
    jval_t *root = json_parse(jtext, msg_len);
    if (!root || root->type != J_OBJECT) { json_free(root); return 0; }

    const char *method = jval_str(jval_get(root, "method"), "");
    if (strcmp(method, "client.notifyDevInfo") != 0 && strcmp(method, "client.notifyDeviceInfo") != 0) {
        json_free(root);
        return 0;
    }
    const jval_t *params = jval_get(root, "params");
    const jval_t *info = jval_get(params, "deviceInfo");
    if (!info || info->type != J_OBJECT) { json_free(root); return 0; }

    const jval_t *ipv4 = jval_get(info, "IPv4Address");
    const char *ip_s = jval_str(jval_get(ipv4, "IPAddress"), "");
    char resolved_ip[46];
    if (ipc_is_ipv4(ip_s)) ipc_strlcpy(resolved_ip, ip_s, sizeof(resolved_ip));
    else ipc_strlcpy(resolved_ip, source_ip ? source_ip : "", sizeof(resolved_ip));

    char mac[18];
    const char *mac_raw = jval_str(jval_get(root, "mac"), NULL);
    if (!mac_raw || !*mac_raw) mac_raw = jval_str(jval_get(info, "MAC"), "");
    ipc_normalize_mac(mac_raw, mac);

    const char *serial = jval_str(jval_get(info, "SerialNo"), "");
    if (!resolved_ip[0] && !mac[0] && !serial[0]) { json_free(root); return 0; }

    const char *dcls = jval_str(jval_get(info, "DeviceClass"), "");
    const char *dtype = jval_str(jval_get(info, "DeviceType"), NULL);
    if (!dtype || !*dtype) dtype = dcls;
    const char *mname = jval_str(jval_get(info, "MachineName"), "");
    const char *proto_name = is_dahua_switch_device(dcls, dtype, mname) ? "dahua-switch" : "dahua-dhip";

    ipc_device_t *dev = ipc_device_new(proto_name, source_ip, now_ms);
    if (!dev) { json_free(root); return 0; }

    ipc_strlcpy(dev->ip, resolved_ip, sizeof(dev->ip));
    ipc_strlcpy(dev->mac, mac, sizeof(dev->mac));
    const char *mfg = jval_str(jval_get(info, "Manufacturer"), NULL);
    if (!mfg || !*mfg) mfg = jval_str(jval_get(info, "Vendor"), NULL);
    ipc_strlcpy(dev->manufacturer, (mfg && *mfg) ? mfg : "Dahua", sizeof(dev->manufacturer));
    ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));

    ipc_strlcpy(dev->model, dtype, sizeof(dev->model));
    ipc_strlcpy(dev->name, mname, sizeof(dev->name));
    ipc_strlcpy(dev->serial, serial, sizeof(dev->serial));
    ipc_strlcpy(dev->firmware, jval_str(jval_get(info, "Version"), ""), sizeof(dev->firmware));
    const char *devid = jval_str(jval_get(info, "DeviceID"), "");
    ipc_strlcpy(dev->endpoint, devid[0] ? devid : serial, sizeof(dev->endpoint));

    bool ok = false;
    int hp = jval_as_int(jval_get(info, "HttpPort"), 0, &ok);
    if (ok && hp > 0) dev->http_port = hp;
    int rp = jval_as_int(jval_get(info, "RtspPort"), 0, &ok);
    if (!ok || rp <= 0) rp = jval_as_int(jval_get(info, "RTSPPort"), 0, &ok);
    if (ok && rp > 0) dev->rtsp_port = rp;
    int cp = jval_as_int(jval_get(info, "Port"), 0, &ok);
    if (ok && cp > 0) dev->command_port = cp;
    int vs = jval_as_int(jval_get(info, "VideoInputChannels"), -1, &ok);
    if (ok && vs >= 0) dev->video_sources = vs;
    int init_v = jval_as_int(jval_get(info, "Init"), -1, &ok);
    if (ok && init_v >= 0) dev->activated = ((init_v & 1) == 0) ? 1 : 0;

    bool dhcp_pres = false;
    bool dhcp_v = jval_as_bool(jval_get(ipv4, "DhcpEnable"), false, &dhcp_pres);
    if (dhcp_pres) dev->dhcp = dhcp_v ? 1 : 0;
    ipc_strlcpy(dev->subnet_mask, jval_str(jval_get(ipv4, "SubnetMask"), ""), sizeof(dev->subnet_mask));
    ipc_strlcpy(dev->gateway, jval_str(jval_get(ipv4, "DefaultGateway"), ""), sizeof(dev->gateway));
    if (dcls[0]) sv_add_unique(&dev->device_types, dcls);

    char *raw_copy = ipc_strndup(jtext, msg_len);
    if (raw_copy) { ipc_extract_rtsp_urls(raw_copy, &dev->rtsp_urls); free(raw_copy); }
    if (dev->ip[0]) ipc_build_web_url(dev->ip, dev->http_port, "http", dev->web_url, sizeof(dev->web_url));

    json_free(root);
    out_list[0] = dev;
    return 1;
}

/* ---------------- Hikvision SADP XML Parser ---------------- */

static size_t parse_sadp_xml(const char *xml, size_t len, const char *source_ip,
                             uint64_t now_ms, ipc_device_t **out_list, size_t max_out)
{
    if (max_out == 0 || !xml_root_tag_is(xml, len, "ProbeMatch")) return 0;
    char sn[129], ipv4[46];
    bool has_sn = ipc_xml_find_first(xml, len, "DeviceSN", sn, sizeof(sn));
    bool has_ip = ipc_xml_find_first(xml, len, "IPv4Address", ipv4, sizeof(ipv4));
    if (!has_sn && !has_ip) return 0;

    ipc_device_t *dev = ipc_device_new("hikvision-sadp", source_ip, now_ms);
    if (!dev) return 0;

    ipc_strlcpy(dev->ip, has_ip ? ipv4 : (source_ip ? source_ip : ""), sizeof(dev->ip));
    if (has_sn) ipc_strlcpy(dev->serial, sn, sizeof(dev->serial));

    char buf[256];
    if (ipc_xml_find_first(xml, len, "MAC", buf, sizeof(buf))) ipc_normalize_mac(buf, dev->mac);
    if (ipc_xml_find_first(xml, len, "DeviceType", buf, sizeof(buf))) ipc_strlcpy(dev->model, buf, sizeof(dev->model));
    if (ipc_xml_find_first(xml, len, "DeviceDescription", buf, sizeof(buf))) {
        ipc_strlcpy(dev->name, buf, sizeof(dev->name));
        if (!dev->model[0]) ipc_strlcpy(dev->model, buf, sizeof(dev->model));
    }
    if (ipc_strcasestr(dev->name, "ezviz") || ipc_strcasestr(dev->model, "ezviz") ||
        !strncasecmp(dev->model, "CS-", 3)) {
        ipc_strlcpy(dev->manufacturer, "EZVIZ", sizeof(dev->manufacturer));
    } else if (ipc_strcasestr(dev->name, "hilook") || ipc_strcasestr(dev->model, "hilook")) {
        ipc_strlcpy(dev->manufacturer, "HiLook", sizeof(dev->manufacturer));
    } else {
        ipc_strlcpy(dev->manufacturer, "Hikvision", sizeof(dev->manufacturer));
    }
    ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
    if (ipc_xml_find_first(xml, len, "SoftwareVersion", buf, sizeof(buf))) ipc_strlcpy(dev->firmware, buf, sizeof(dev->firmware));
    if (ipc_xml_find_first(xml, len, "Uuid", buf, sizeof(buf))) ipc_strlcpy(dev->endpoint, buf, sizeof(dev->endpoint));
    if (ipc_xml_find_first(xml, len, "HttpPort", buf, sizeof(buf))) dev->http_port = ipc_parse_int_str(buf, 0);
    if (ipc_xml_find_first(xml, len, "RtspPort", buf, sizeof(buf)) ||
        ipc_xml_find_first(xml, len, "RTSPPort", buf, sizeof(buf))) {
        dev->rtsp_port = ipc_parse_int_str(buf, 0);
    }
    if (ipc_xml_find_first(xml, len, "CommandPort", buf, sizeof(buf))) dev->command_port = ipc_parse_int_str(buf, 0);
    if (ipc_xml_find_first(xml, len, "Activated", buf, sizeof(buf))) dev->activated = ipc_parse_bool_str(buf);
    if (ipc_xml_find_first(xml, len, "DHCP", buf, sizeof(buf))) dev->dhcp = ipc_parse_bool_str(buf);
    if (ipc_xml_find_first(xml, len, "IPv4SubnetMask", buf, sizeof(buf))) ipc_strlcpy(dev->subnet_mask, buf, sizeof(dev->subnet_mask));
    if (ipc_xml_find_first(xml, len, "IPv4Gateway", buf, sizeof(buf))) ipc_strlcpy(dev->gateway, buf, sizeof(dev->gateway));

    char *raw = ipc_strndup(xml, len);
    if (raw) { ipc_extract_rtsp_urls(raw, &dev->rtsp_urls); free(raw); }
    if (dev->ip[0]) ipc_build_web_url(dev->ip, dev->http_port, "http", dev->web_url, sizeof(dev->web_url));
    if (is_dahua_switch_device(NULL, dev->model, dev->name)) {
        sv_free(&dev->protocols);
        sv_add_unique(&dev->protocols, "dahua-switch");
    }

    out_list[0] = dev;
    return 1;
}

/* ---------------- ONVIF / Uniview WS-Discovery Parser ---------------- */

struct onvif_parse_ctx {
    const char    *protocol;
    const char    *source_ip;
    const char    *header_msg_id;
    uint64_t       now_ms;
    ipc_device_t **out_list;
    size_t         max_out;
    size_t         count;
};

static void onvif_match_cb(const char *inner, size_t inner_len, void *vctx)
{
    struct onvif_parse_ctx *c = (struct onvif_parse_ctx *)vctx;
    if (c->count >= c->max_out) return;

    ipc_device_t *dev = ipc_device_new(c->protocol, c->source_ip, c->now_ms);
    if (!dev) return;

    /* XAddrs */
    strvec_t xblocks;
    sv_init(&xblocks);
    ipc_xml_find_all(inner, inner_len, "XAddrs", &xblocks);
    for (size_t i = 0; i < xblocks.count; i++) {
        char *cp = strdup(xblocks.items[i]);
        if (!cp) continue;
        char *save = NULL;
        for (char *tok = ipc_strtok_r(cp, " \t\r\n", &save); tok; tok = ipc_strtok_r(NULL, " \t\r\n", &save)) {
            sv_add_unique(&dev->xaddrs, tok);
            ipc_extract_rtsp_urls(tok, &dev->rtsp_urls);
        }
        free(cp);
    }
    sv_free(&xblocks);

    /* Types */
    strvec_t tblocks;
    sv_init(&tblocks);
    ipc_xml_find_all(inner, inner_len, "Types", &tblocks);
    for (size_t i = 0; i < tblocks.count; i++) {
        char *cp = strdup(tblocks.items[i]);
        if (!cp) continue;
        char *save = NULL;
        for (char *tok = ipc_strtok_r(cp, " \t\r\n", &save); tok; tok = ipc_strtok_r(NULL, " \t\r\n", &save)) {
            sv_add_unique(&dev->device_types, tok);
        }
        free(cp);
    }
    sv_free(&tblocks);

    /* Scopes */
    strvec_t sblocks;
    sv_init(&sblocks);
    ipc_xml_find_all(inner, inner_len, "Scopes", &sblocks);
    for (size_t i = 0; i < sblocks.count; i++) {
        ipc_parse_onvif_scopes(sblocks.items[i], &dev->scopes, dev);
    }
    sv_free(&sblocks);
    if (!dev->manufacturer[0] && c->protocol && !strcmp(c->protocol, "uniview-wsdiscovery")) {
        ipc_strlcpy(dev->manufacturer, "Uniview", sizeof(dev->manufacturer));
        ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
    }

    char buf[257];
    if (ipc_xml_find_first(inner, inner_len, "Address", buf, sizeof(buf))) {
        ipc_strlcpy(dev->endpoint, buf, sizeof(dev->endpoint));
    } else if (c->header_msg_id && c->header_msg_id[0]) {
        ipc_strlcpy(dev->endpoint, c->header_msg_id, sizeof(dev->endpoint));
    }
    if (ipc_xml_find_first(inner, inner_len, "MetadataVersion", buf, sizeof(buf))) {
        dev->metadata_version = ipc_parse_int_str(buf, -1);
    }

    /* Extract RTSP URLs from full match text */
    char *raw = ipc_strndup(inner, inner_len);
    if (raw) { ipc_extract_rtsp_urls(raw, &dev->rtsp_urls); free(raw); }

    for (size_t i = 0; i < dev->rtsp_urls.count && dev->rtsp_port <= 0; i++) {
        char rh[128];
        int rp = 0;
        if (ipc_extract_url_host(dev->rtsp_urls.items[i], rh, sizeof(rh), &rp) && rp > 0) {
            dev->rtsp_port = rp;
        }
    }

    /* Resolve IP, HTTP port, web_url from XAddrs */
    char host[128] = "";
    int url_port = 0;
    const char *url_scheme = "http";
    for (size_t i = 0; i < dev->xaddrs.count; i++) {
        const char *u = dev->xaddrs.items[i];
        if (!strncasecmp(u, "rtsp://", 7) || !strncasecmp(u, "rtsps://", 8)) continue;
        char ch[128];
        int cp = 0;
        if (ipc_extract_url_host(u, ch, sizeof(ch), &cp) && ch[0]) {
            ipc_strlcpy(host, ch, sizeof(host));
            url_port = cp;
            url_scheme = (!strncasecmp(u, "https://", 8)) ? "https" : "http";
            if (ipc_is_ipv4(ch)) break;
        }
    }
    if (!host[0] && dev->rtsp_urls.count > 0) {
        int rp = 0;
        ipc_extract_url_host(dev->rtsp_urls.items[0], host, sizeof(host), &rp);
    }
    if (ipc_is_ipv4(host)) ipc_strlcpy(dev->ip, host, sizeof(dev->ip));
    else if (c->source_ip) ipc_strlcpy(dev->ip, c->source_ip, sizeof(dev->ip));
    if (url_port > 0) dev->http_port = url_port;
    const char *w_host = dev->ip[0] ? dev->ip : host;
    if (w_host[0]) ipc_build_web_url(w_host, url_port, url_scheme, dev->web_url, sizeof(dev->web_url));

    c->out_list[c->count++] = dev;
}

static size_t parse_onvif_xml(const char *xml, size_t len, const char *source_ip,
                              uint64_t now_ms, ipc_device_t **out_list, size_t max_out)
{
    char action[257] = "", msg_id[257] = "";
    ipc_xml_find_first(xml, len, "Action", action, sizeof(action));
    ipc_xml_find_first(xml, len, "MessageID", msg_id, sizeof(msg_id));

    bool is_uniview = (strstr(action, "UniviewProbeMatches") != NULL) ||
                      (ipc_memmem(xml, len, "UniviewProbeMatches", 19) != NULL);

    struct onvif_parse_ctx ctx = {
        .protocol = is_uniview ? "uniview-wsdiscovery" : "onvif-wsdiscovery",
        .source_ip = source_ip,
        .header_msg_id = msg_id,
        .now_ms = now_ms,
        .out_list = out_list,
        .max_out = max_out,
        .count = 0,
    };
    xml_scan_elements(xml, len, "ProbeMatch", false, onvif_match_cb, &ctx);
    return ctx.count;
}

/* ---------------- Xiongmai / NetSurveillance UDP/34569 Parser ---------------- */

static void parse_xm_ipv4(const char *raw, char out[46])
{
    out[0] = '\0';
    if (!raw || !*raw) return;
    if (ipc_is_ipv4(raw)) {
        if (strcmp(raw, "0.0.0.0") != 0) ipc_strlcpy(out, raw, 46);
        return;
    }
    if (!strncasecmp(raw, "0x", 2)) {
        unsigned long v = strtoul(raw + 2, NULL, 16);
        if (v != 0 && v <= 0xFFFFFFFFUL) {
            uint8_t b[4] = {
                (uint8_t)(v & 0xFF),
                (uint8_t)((v >> 8) & 0xFF),
                (uint8_t)((v >> 16) & 0xFF),
                (uint8_t)((v >> 24) & 0xFF)
            };
            packed_ipv4(b, out);
        }
    }
}

static size_t parse_xiongmai_udp(const uint8_t *payload, size_t len, const char *source_ip,
                                 uint64_t now_ms, ipc_device_t **out_list, size_t max_out)
{
    if (max_out == 0 || len <= 20 || payload[0] != 0xff) return 0;
    uint16_t msg_id = rd_le16(payload + 14);
    if (msg_id != 1531 && msg_id != 0x05fb) return 0;
    uint32_t jlen = rd_le32(payload + 16);
    size_t avail = len - 20;
    if (jlen == 0 || jlen > avail) jlen = (uint32_t)avail;
    while (jlen > 0 && (payload[20 + jlen - 1] == 0 || payload[20 + jlen - 1] == '\n' || payload[20 + jlen - 1] == '\r'))
        jlen--;
    if (jlen < 2) return 0;

    jval_t *root = json_parse((const char *)(payload + 20), jlen);
    if (!root || root->type != J_OBJECT) { json_free(root); return 0; }

    const jval_t *nc = jval_get(root, "NetWork.NetCommon");
    if (!nc || nc->type != J_OBJECT) nc = root;

    char ip[46] = "", mask[46] = "", gw[46] = "", mac[18] = "";
    parse_xm_ipv4(jval_str(jval_get(nc, "HostIP"), ""), ip);
    if (!ip[0] && source_ip && ipc_is_ipv4(source_ip)) ipc_strlcpy(ip, source_ip, sizeof(ip));
    parse_xm_ipv4(jval_str(jval_get(nc, "Submask"), ""), mask);
    parse_xm_ipv4(jval_str(jval_get(nc, "GateWay"), ""), gw);
    ipc_normalize_mac(jval_str(jval_get(nc, "MAC"), ""), mac);
    const char *sn = jval_str(jval_get(nc, "SN"), "");
    if (!ip[0] && !mac[0] && !sn[0]) { json_free(root); return 0; }

    ipc_device_t *dev = ipc_device_new("xiongmai-dvrip", source_ip, now_ms);
    if (!dev) { json_free(root); return 0; }
    ipc_strlcpy(dev->ip, ip, sizeof(dev->ip));
    ipc_strlcpy(dev->mac, mac, sizeof(dev->mac));
    ipc_strlcpy(dev->subnet_mask, mask, sizeof(dev->subnet_mask));
    ipc_strlcpy(dev->gateway, gw, sizeof(dev->gateway));
    ipc_strlcpy(dev->manufacturer, "Xiongmai", sizeof(dev->manufacturer));
    ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
    ipc_strlcpy(dev->model, jval_str(jval_get(nc, "DeviceModel"), ""), sizeof(dev->model));
    ipc_strlcpy(dev->name, jval_str(jval_get(nc, "HostName"), ""), sizeof(dev->name));
    ipc_strlcpy(dev->serial, sn, sizeof(dev->serial));
    ipc_strlcpy(dev->firmware, jval_str(jval_get(nc, "BuildDate"), ""), sizeof(dev->firmware));

    bool ok = false;
    int hp = jval_as_int(jval_get(nc, "HttpPort"), 0, &ok);
    if (ok && hp > 0) dev->http_port = hp;
    int cp = jval_as_int(jval_get(nc, "TCPPort"), 0, &ok);
    if (ok && cp > 0) dev->command_port = cp;
    if (dev->ip[0]) ipc_build_web_url(dev->ip, dev->http_port, "http", dev->web_url, sizeof(dev->web_url));

    json_free(root);
    out_list[0] = dev;
    return 1;
}

/* ---------------- TP-Link Easy Smart ESCP (UDP 29808/29809) ---------------- */

void ipc_tplink_escp_rc4(const uint8_t *in, uint8_t *out, size_t len)
{
    static const uint8_t STATIC_SBOX[256] = {
        191,155,227,202, 99,162, 79,104, 49, 18,190,164, 30, 76,189,131,
         23, 52, 86,106,207,125,126,169,196, 28,172, 58,188,132,160,  3,
         36,120,144,168, 12,231,116, 44, 41, 97,108,213, 42,198, 32,148,
        218,107,247,112,204, 14, 66, 68, 91,224,206,235, 33,130,203,178,
          1,134,199, 78,249,123,  7,145, 73,208,209,100, 74,115, 72,118,
          8, 22,243,147, 64, 96,  5, 87, 60,113,233,152, 31,219,143,174,
        232,153,245,158,254, 70,170, 75, 77,215,211, 59, 71,133,214,157,
        151,  6, 46, 81, 94,136,166,210,  4, 43,241, 29,223,176, 67, 63,
        186,137,129, 40,248,255, 55, 15, 62,183,222,105,236,197,127, 54,
        179,194,229,185, 37, 90,237,184, 25,156,173, 26,187,220,  2,225,
          0,240, 50,251,212,253,167, 17,193,205,177, 21,181,246, 82,226,
         38,101,163,182,242, 92, 20, 11, 95, 13,230, 16,121,124,109,195,
        117, 39, 98,239, 84, 56,139,161, 47,201, 51,135,250, 10, 19,150,
         45,111, 27, 24,142, 80, 85, 83,234,138,216, 57, 93, 65,154,141,
        122, 34,140,128,238, 88, 89,  9,146,171,149, 53,102, 61,114, 69,
        217,175,103,228, 35,180,252,200,192,165,159,221,244,110,119, 48
    };
    uint8_t s[256];
    memcpy(s, STATIC_SBOX, 256);
    uint8_t i = 0, j = 0;
    for (size_t k = 0; k < len; k++) {
        i = (uint8_t)(i + 1);
        j = (uint8_t)(j + s[i]);
        uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
        out[k] = (uint8_t)(in[k] ^ s[(uint8_t)(s[i] + s[j])]);
    }
}

static size_t parse_tplink_escp(const uint8_t *payload, size_t len, const char *source_ip,
                                uint64_t now_ms, ipc_device_t **out_list, size_t max_out)
{
    if (max_out == 0 || len < 36 || len > 4096) return 0;
    uint8_t *dec = malloc(len);
    if (!dec) return 0;
    ipc_tplink_escp_rc4(payload, dec, len);

    /* ESCP response header: ver == 1, opcode == 2 (GET/discovery response) */
    uint16_t pkt_len = rd_be16(dec + 20);
    if (dec[0] != 0x01 || dec[1] != 0x02 || pkt_len < 36 || pkt_len > len) {
        free(dec);
        return 0;
    }

    ipc_device_t *dev = ipc_device_new("tplink-escp", source_ip, now_ms);
    if (!dev) { free(dec); return 0; }
    ipc_strlcpy(dev->manufacturer, "TP-Link", sizeof(dev->manufacturer));
    ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
    ipc_format_mac_bytes(dec + 2, dev->mac);
    if (!strcmp(dev->mac, "00:00:00:00:00:00")) dev->mac[0] = '\0';

    bool saw_tlv = false;
    size_t off = 32;
    while (off + 4 <= pkt_len) {
        uint16_t t = rd_be16(dec + off);
        uint16_t l = rd_be16(dec + off + 2);
        off += 4;
        if (t == 0xFFFF) break;
        if (off + l > pkt_len) break;
        const uint8_t *v = dec + off;
        off += l;

        if (t == 1 && l > 0) { /* Model / Device type */
            size_t n = l < sizeof(dev->model) - 1 ? l : sizeof(dev->model) - 1;
            memcpy(dev->model, v, n); dev->model[n] = '\0'; ipc_trim(dev->model);
            saw_tlv = true;
        } else if (t == 2 && l > 0) { /* Hostname / description */
            size_t n = l < sizeof(dev->name) - 1 ? l : sizeof(dev->name) - 1;
            memcpy(dev->name, v, n); dev->name[n] = '\0'; ipc_trim(dev->name);
            saw_tlv = true;
        } else if (t == 3 && l == 6) {
            ipc_format_mac_bytes(v, dev->mac);
            saw_tlv = true;
        } else if (t == 4 && l == 4) {
            packed_ipv4(v, dev->ip);
            saw_tlv = true;
        } else if (t == 5 && l == 4) {
            packed_ipv4(v, dev->subnet_mask);
        } else if (t == 6 && l == 4) {
            packed_ipv4(v, dev->gateway);
        } else if (t == 7 && l > 0) { /* Firmware version */
            size_t n = l < sizeof(dev->firmware) - 1 ? l : sizeof(dev->firmware) - 1;
            memcpy(dev->firmware, v, n); dev->firmware[n] = '\0'; ipc_trim(dev->firmware);
            saw_tlv = true;
        } else if (t == 8 && l > 0 && !dev->model[0]) { /* Hardware version */
            size_t n = l < sizeof(dev->model) - 1 ? l : sizeof(dev->model) - 1;
            memcpy(dev->model, v, n); dev->model[n] = '\0'; ipc_trim(dev->model);
            saw_tlv = true;
        } else if (t == 9 && l >= 1) {
            dev->dhcp = (v[l - 1] != 0) ? 1 : 0;
        }
    }
    free(dec);

    if (!saw_tlv && !dev->mac[0]) {
        ipc_device_free(dev);
        return 0;
    }
    if (!dev->ip[0] && source_ip && ipc_is_ipv4(source_ip)) {
        ipc_strlcpy(dev->ip, source_ip, sizeof(dev->ip));
    }
    dev->http_port = 80;
    if (dev->ip[0]) ipc_build_web_url(dev->ip, 80, "http", dev->web_url, sizeof(dev->web_url));
    out_list[0] = dev;
    return 1;
}

/* ---------------- Tiandy / SANNCE NVSS UDP Discovery (SEEKNVSS / NEWM4V00) ---------------- */

static bool reverse_colon_mac(const char *rev, char out[18])
{
    if (!out) return false;
    out[0] = '\0';
    if (!rev || strlen(rev) != 17) return false;
    char o[6][3];
    for (int i = 0; i < 6; i++) {
        size_t pos = (size_t)i * 3;
        if (!isxdigit((unsigned char)rev[pos]) || !isxdigit((unsigned char)rev[pos + 1])) return false;
        if (i < 5 && rev[pos + 2] != ':') return false;
        o[i][0] = (char)tolower((unsigned char)rev[pos]);
        o[i][1] = (char)tolower((unsigned char)rev[pos + 1]);
        o[i][2] = '\0';
    }
    snprintf(out, 18, "%s:%s:%s:%s:%s:%s", o[5], o[4], o[3], o[2], o[1], o[0]);
    return strcmp(out, "00:00:00:00:00:00") != 0 && strcmp(out, "ff:ff:ff:ff:ff:ff") != 0;
}

static size_t parse_tiandy_nvss(const uint8_t *payload, size_t len, const char *source_ip,
                                uint64_t now_ms, ipc_device_t **out_list, size_t max_out)
{
    if (max_out == 0 || len < 22 || len > 4096) return 0;
    if (rd_le32(payload) != 0xE5E5BEBEU) return 0;

    const char *body = (const char *)(payload + 10);
    size_t blen = len - 10;
    static const char MARKER[] = "NEWM4V00\t";
    const size_t mlen = sizeof(MARKER) - 1;

    const char *scan = body;
    size_t rem = blen;
    while (rem >= mlen) {
        const char *hit = ipc_memmem(scan, rem, MARKER, mlen);
        if (!hit) break;
        const char *fstart = hit + mlen;
        size_t frem = (size_t)((body + blen) - fstart);
        const char *term = ipc_memmem(fstart, frem, "\n\n\n", 3);
        size_t ulen = term ? (size_t)(term - fstart) : frem;

        /* Split tab-separated fields safely (up to 48 fields) */
        const char *fptr[48];
        size_t      flen[48];
        size_t      nf = 0;
        const char *cur = fstart;
        const char *end = fstart + ulen;
        while (nf < 48) {
            const char *tab = memchr(cur, '\t', (size_t)(end - cur));
            fptr[nf] = cur;
            flen[nf] = tab ? (size_t)(tab - cur) : (size_t)(end - cur);
            nf++;
            if (!tab) break;
            cur = tab + 1;
        }

        if (nf >= 3 &&
            flen[0] == 3 && !memcmp(fptr[0], "CMD", 3) &&
            flen[1] == 4 && !memcmp(fptr[1], "NVSS", 4)) {
            char tmp[193];
            char mac[18] = "", ip[46] = "", mask[46] = "", gw[46] = "";
            char factory_id[129] = "", serial24[129] = "", fw[193] = "", model[129] = "";
            int channels = -1, srv_port = 0, http_port = 0, activated = -1;

            #define COPY_NVSS_FIELD(idx, dst) do { \
                if ((idx) < nf && flen[(idx)] > 0) { \
                    size_t _n = flen[(idx)] < sizeof(dst) - 1 ? flen[(idx)] : sizeof(dst) - 1; \
                    memcpy((dst), fptr[(idx)], _n); (dst)[_n] = '\0'; ipc_trim(dst); \
                } \
            } while (0)

            tmp[0] = '\0'; COPY_NVSS_FIELD(2, tmp);
            reverse_colon_mac(tmp, mac);

            tmp[0] = '\0'; COPY_NVSS_FIELD(3, tmp);
            if (ipc_is_ipv4(tmp) && strcmp(tmp, "0.0.0.0") != 0) ipc_strlcpy(mask, tmp, sizeof(mask));

            tmp[0] = '\0'; COPY_NVSS_FIELD(4, tmp);
            if (ipc_is_ipv4(tmp) && strcmp(tmp, "0.0.0.0") != 0) ipc_strlcpy(gw, tmp, sizeof(gw));

            tmp[0] = '\0'; COPY_NVSS_FIELD(6, tmp);
            if (tmp[0]) { int v = ipc_parse_int_str(tmp, -1); if (v >= 0 && v <= 512) channels = v; }

            tmp[0] = '\0'; COPY_NVSS_FIELD(7, tmp);
            if (tmp[0]) { int v = ipc_parse_int_str(tmp, 0); if (v > 0 && v <= 65535) srv_port = v; }

            tmp[0] = '\0'; COPY_NVSS_FIELD(10, tmp);
            if (tmp[0]) { int v = ipc_parse_int_str(tmp, 0); if (v > 0 && v <= 65535) http_port = v; }

            COPY_NVSS_FIELD(12, factory_id);
            COPY_NVSS_FIELD(13, fw);

            tmp[0] = '\0'; COPY_NVSS_FIELD(20, tmp);
            if (!strcmp(tmp, "0")) activated = 0;
            else if (!strcmp(tmp, "1")) activated = 1;

            COPY_NVSS_FIELD(22, model);
            COPY_NVSS_FIELD(24, serial24);

            tmp[0] = '\0'; COPY_NVSS_FIELD(32, tmp);
            if (ipc_is_ipv4(tmp) && strcmp(tmp, "0.0.0.0") != 0) ipc_strlcpy(ip, tmp, sizeof(ip));
            else if (source_ip && ipc_is_ipv4(source_ip)) ipc_strlcpy(ip, source_ip, sizeof(ip));

            #undef COPY_NVSS_FIELD

            if (ip[0] || mac[0] || serial24[0] || factory_id[0]) {
                ipc_device_t *dev = ipc_device_new("tiandy-nvss", source_ip, now_ms);
                if (!dev) return 0;
                ipc_strlcpy(dev->ip, ip, sizeof(dev->ip));
                ipc_strlcpy(dev->mac, mac, sizeof(dev->mac));
                ipc_strlcpy(dev->subnet_mask, mask, sizeof(dev->subnet_mask));
                ipc_strlcpy(dev->gateway, gw, sizeof(dev->gateway));
                ipc_strlcpy(dev->manufacturer, "Tiandy", sizeof(dev->manufacturer));
                ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
                ipc_strlcpy(dev->model, model, sizeof(dev->model));
                /* Field 12 is Factory ID (出厂编号); Field 24 is actual Serial Number (序列号) */
                if (factory_id[0]) ipc_strlcpy(dev->factory_id, factory_id, sizeof(dev->factory_id));
                if (serial24[0]) ipc_strlcpy(dev->serial, serial24, sizeof(dev->serial));
                ipc_strlcpy(dev->firmware, fw, sizeof(dev->firmware));
                if (http_port > 0) dev->http_port = http_port;
                if (srv_port > 0) dev->command_port = srv_port;
                if (channels >= 0) dev->video_sources = channels;
                if (activated >= 0) dev->activated = activated;
                if (dev->ip[0]) ipc_build_web_url(dev->ip, dev->http_port, "http", dev->web_url, sizeof(dev->web_url));
                out_list[0] = dev;
                return 1;
            }
        }

        if (!term) break;
        scan = term + 3;
        rem = (size_t)((body + blen) - scan);
    }
    return 0;
}

/* ---------------- UDP Entry Point ---------------- */

size_t ipc_parse_udp_payload(const uint8_t *payload, size_t len, const char *source_ip,
                             uint64_t now_ms, ipc_device_t **out_list, size_t max_out)
{
    if (!payload || len == 0 || len > 65535 || !out_list || max_out == 0) return 0;

    size_t n = parse_dahua_dvrip(payload, len, source_ip, now_ms, out_list, max_out);
    if (n > 0) return n;

    n = parse_dahua_dhip(payload, len, source_ip, now_ms, out_list, max_out);
    if (n > 0) return n;

    n = parse_xiongmai_udp(payload, len, source_ip, now_ms, out_list, max_out);
    if (n > 0) return n;

    n = parse_tiandy_nvss(payload, len, source_ip, now_ms, out_list, max_out);
    if (n > 0) return n;

    n = parse_tplink_escp(payload, len, source_ip, now_ms, out_list, max_out);
    if (n > 0) return n;

    /* Skip leading whitespace; ignore non-XML payloads quickly */
    size_t skip = 0;
    while (skip < len && isspace(payload[skip])) skip++;
    if (skip >= len || payload[skip] != '<') return 0;

    const char *xml = (const char *)(payload + skip);
    size_t xlen = len - skip;

    n = parse_sadp_xml(xml, xlen, source_ip, now_ms, out_list, max_out);
    if (n > 0) return n;

    return parse_onvif_xml(xml, xlen, source_ip, now_ms, out_list, max_out);
}

/* ---------------- Hikvision CSADP (Native SADP over Ethernet 0x8033) ---------------- */

static uint16_t csadp_checksum(const uint8_t *frame, size_t len)
{
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        if (i == 12) continue; /* checksum field is zeroed while summing */
        sum += ((uint32_t)frame[i] << 8) | frame[i + 1];
    }
    if (len & 1) sum += (uint32_t)frame[len - 1] << 8;
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)(~sum & 0xFFFFu);
}

size_t ipc_build_hik_csadp_probe(uint8_t out[80], const char *src_mac,
                                 const uint8_t src_ipv4[4], const uint8_t src_ipv6[16],
                                 uint32_t counter)
{
    if (!out || !src_mac || !src_ipv4) return 0;
    unsigned m0, m1, m2, m3, m4, m5;
    if (sscanf(src_mac, "%x:%x:%x:%x:%x:%x", &m0, &m1, &m2, &m3, &m4, &m5) != 6) return 0;
    if (m0 > 0xFF || m1 > 0xFF || m2 > 0xFF || m3 > 0xFF || m4 > 0xFF || m5 > 0xFF) return 0;
    if ((m0 | m1 | m2 | m3 | m4 | m5) == 0 || (m0 & m1 & m2 & m3 & m4 & m5) == 0xFF) return 0;
    uint8_t mac[6] = { (uint8_t)m0, (uint8_t)m1, (uint8_t)m2,
                       (uint8_t)m3, (uint8_t)m4, (uint8_t)m5 };

    memset(out, 0, 80);
    memset(out, 0xFF, 6);
    memcpy(out + 6, mac, 6);
    out[12] = 0x80; out[13] = 0x33;
    uint8_t *f = out + 14;
    f[0] = 0x21; f[1] = 0x02; f[2] = 0x01; f[3] = 0x42;
    f[4] = (uint8_t)(counter >> 24); f[5] = (uint8_t)(counter >> 16);
    f[6] = (uint8_t)(counter >> 8);  f[7] = (uint8_t)counter;
    f[8] = 0x06; f[9] = 0x04;
    f[10] = 0x03; f[11] = 0x00; /* Inquiry */
    memcpy(f + 14, mac, 6);
    memcpy(f + 20, src_ipv4, 4);
    memset(f + 24, 0xFF, 6);
    if (src_ipv6) memcpy(f + 38, src_ipv6, 16);
    uint16_t csum = csadp_checksum(f, 80 - 14);
    f[12] = (uint8_t)(csum & 0xFF);
    f[13] = (uint8_t)(csum >> 8);
    return 80;
}

static void csadp_copy_str(const uint8_t *p, size_t max_len, char *out, size_t out_sz)
{
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if (!p) return;
    size_t w = 0;
    while (w < max_len && w + 1 < out_sz) {
        unsigned char c = p[w];
        if (c == 0) break;
        if (c < 0x20 || c > 0x7E) break;
        out[w++] = (char)c;
    }
    out[w] = '\0';
    ipc_trim(out);
}

static ipc_device_t *parse_hik_csadp_frame(const uint8_t *cs, size_t clen, uint64_t now_ms)
{
    if (clen < 38 + 48) return NULL;
    if (cs[0] != 0x21 || (cs[1] != 0x01 && cs[1] != 0x02) ||
        cs[8] != 0x06 || cs[9] != 0x04 || cs[10] != 0x04) return NULL; /* InquiryResponse */
    char mac[18], ip[46], mask[46], gw[46];
    ipc_format_mac_bytes(cs + 14, mac);
    if (!strcmp(mac, "00:00:00:00:00:00") || !strcmp(mac, "ff:ff:ff:ff:ff:ff")) return NULL;
    packed_ipv4(cs + 20, ip);
    if (ip[0] && (!strncmp(ip, "224.", 4) || !strncmp(ip, "239.", 4) || !strcmp(ip, "255.255.255.255"))) {
        ip[0] = '\0';
    }
    packed_ipv4(cs + 34, mask);

    const uint8_t *pl = cs + 38;
    size_t plen = clen - 38;
    char sn[129] = "", model[129] = "", fw[193] = "";
    csadp_copy_str(pl, plen < 48 ? plen : 48, sn, sizeof(sn));
    if (!sn[0]) return NULL;
    if (plen > 64) csadp_copy_str(pl + 64, plen - 64 > 48 ? 48 : plen - 64, fw, sizeof(fw));
    if (plen > 316) csadp_copy_str(pl + 316, plen - 316 > 48 ? 48 : plen - 316, model, sizeof(model));
    if (!model[0] && plen > 292) csadp_copy_str(pl + 292, plen - 292 > 24 ? 24 : plen - 292, model, sizeof(model));

    ipc_device_t *dev = ipc_device_new("hikvision-csadp", ip, now_ms);
    if (!dev) return NULL;
    ipc_strlcpy(dev->mac, mac, sizeof(dev->mac));
    if (ip[0]) ipc_strlcpy(dev->ip, ip, sizeof(dev->ip));
    ipc_strlcpy(dev->serial, sn, sizeof(dev->serial));
    if (model[0]) ipc_strlcpy(dev->model, model, sizeof(dev->model));
    if (fw[0]) ipc_strlcpy(dev->firmware, fw, sizeof(dev->firmware));
    if (mask[0]) ipc_strlcpy(dev->subnet_mask, mask, sizeof(dev->subnet_mask));
    if (plen >= 216) {
        packed_ipv4(pl + 212, gw);
        if (gw[0]) ipc_strlcpy(dev->gateway, gw, sizeof(dev->gateway));
    }
    if (plen >= 56) {
        uint32_t cp = rd_be32(pl + 52);
        if (cp > 0 && cp <= 65535) dev->command_port = (int)cp;
    }
    if (plen >= 282) {
        uint16_t hp = rd_be16(pl + 280);
        if (hp > 0) dev->http_port = (int)hp;
    }
    if (ipc_strcasestr(model, "ezviz") || !strncasecmp(model, "CS-", 3) ||
        ipc_strcasestr(sn, "ezviz") || !strncasecmp(sn, "CS-", 3)) {
        ipc_strlcpy(dev->manufacturer, "EZVIZ", sizeof(dev->manufacturer));
    } else if (ipc_strcasestr(model, "hilook") || ipc_strcasestr(sn, "hilook")) {
        ipc_strlcpy(dev->manufacturer, "HiLook", sizeof(dev->manufacturer));
    } else {
        ipc_strlcpy(dev->manufacturer, "Hikvision", sizeof(dev->manufacturer));
    }
    ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
    if (dev->ip[0]) ipc_build_web_url(dev->ip, dev->http_port, "http", dev->web_url, sizeof(dev->web_url));
    return dev;
}

/* ---------------- Layer-2 Raw Ethernet Frame Parser (ARP & DHCP Discover) ---------------- */

ipc_device_t *ipc_parse_layer2_frame(const uint8_t *frame, size_t len, uint64_t now_ms,
                                     const char **proto_out)
{
    if (proto_out) *proto_out = NULL;
    if (!frame || len < 14) return NULL;
    uint16_t ethertype = rd_be16(frame + 12);
    size_t off = 14;
    int vlan_tags = 0;
    while ((ethertype == ETH_P_8021Q_VAL || ethertype == ETH_P_8021AD_VAL) && vlan_tags < 2) {
        if (len < off + 4) return NULL;
        ethertype = rd_be16(frame + off + 2);
        off += 4;
        vlan_tags++;
    }

    if (ethertype == ETH_P_HIK_CSADP) {
        ipc_device_t *dev = parse_hik_csadp_frame(frame + off, len - off, now_ms);
        if (dev && proto_out) *proto_out = "hikvision-csadp";
        return dev;
    }

    if (ethertype == ETH_P_ARP_VAL) {
        if (len < off + 28) return NULL;
        const uint8_t *arp = frame + off;
        uint16_t htype = rd_be16(arp + 0);
        uint16_t ptype = rd_be16(arp + 2);
        uint8_t hlen = arp[4], plen = arp[5];
        uint16_t op = rd_be16(arp + 6);
        if (htype != 1 || ptype != ETH_P_IP_VAL || hlen != 6 || plen != 4 || (op != 1 && op != 2))
            return NULL;
        char mac[18], ip[46];
        ipc_format_mac_bytes(arp + 8, mac);
        packed_ipv4(arp + 14, ip);
        if (!strcmp(mac, "00:00:00:00:00:00") || !strcmp(mac, "ff:ff:ff:ff:ff:ff")) return NULL;
        if (!ip[0] || !strncmp(ip, "224.", 4) || !strncmp(ip, "239.", 4)) return NULL;
        ipc_device_t *dev = ipc_device_new("arp", ip, now_ms);
        if (!dev) return NULL;
        ipc_strlcpy(dev->ip, ip, sizeof(dev->ip));
        ipc_strlcpy(dev->mac, mac, sizeof(dev->mac));
        if (proto_out) *proto_out = "arp";
        return dev;
    }

    if (ethertype == ETH_P_LLDP_VAL) {
        const uint8_t *p = frame + off;
        size_t rem = len - off;
        char mac[18] = "", ip[46] = "", sys_name[129] = "", sys_desc[193] = "";
        ipc_format_mac_bytes(frame + 6, mac); /* source MAC fallback */

        size_t pos = 0;
        while (pos + 2 <= rem) {
            uint16_t tl = rd_be16(p + pos);
            pos += 2;
            uint8_t ttype = (uint8_t)(tl >> 9);
            uint16_t tlen = (uint16_t)(tl & 0x01FF);
            if (ttype == 0) break;
            if (pos + tlen > rem) break;
            const uint8_t *v = p + pos;
            pos += tlen;

            if (ttype == 1 && tlen == 7 && v[0] == 4) { /* Chassis ID: MAC */
                ipc_format_mac_bytes(v + 1, mac);
            } else if (ttype == 5 && tlen > 0) { /* System Name */
                size_t n = tlen < sizeof(sys_name) - 1 ? tlen : sizeof(sys_name) - 1;
                memcpy(sys_name, v, n); sys_name[n] = '\0'; ipc_trim(sys_name);
            } else if (ttype == 6 && tlen > 0) { /* System Description */
                size_t n = tlen < sizeof(sys_desc) - 1 ? tlen : sizeof(sys_desc) - 1;
                memcpy(sys_desc, v, n); sys_desc[n] = '\0'; ipc_trim(sys_desc);
            } else if (ttype == 8 && tlen >= 6 && v[0] == 5 && v[1] == 1) { /* Mgmt Addr IPv4 */
                packed_ipv4(v + 2, ip);
            }
        }
        if (!mac[0] || !strcmp(mac, "00:00:00:00:00:00") || !strcmp(mac, "ff:ff:ff:ff:ff:ff"))
            return NULL;
        ipc_device_t *dev = ipc_device_new("lldp", ip, now_ms);
        if (!dev) return NULL;
        ipc_strlcpy(dev->mac, mac, sizeof(dev->mac));
        if (ip[0]) {
            ipc_strlcpy(dev->ip, ip, sizeof(dev->ip));
            ipc_build_web_url(ip, 80, "http", dev->web_url, sizeof(dev->web_url));
        }
        if (sys_name[0]) ipc_strlcpy(dev->name, sys_name, sizeof(dev->name));
        if (sys_desc[0]) {
            /* Use first line of System Description as model/firmware summary */
            char *nl = strpbrk(sys_desc, "\r\n");
            if (nl) *nl = '\0';
            ipc_strlcpy(dev->model, sys_desc, sizeof(dev->model));
            static const struct { const char *kw; const char *vendor; } vendors[] = {
                {"tp-link","TP-Link"},{"tl-sg","TP-Link"},{"tl-sl","TP-Link"},
                {"h3c","H3C"},{"huawei","Huawei"},{"ruijie","Ruijie"},
                {"cisco","Cisco"},{"mikrotik","MikroTik"},{"ubiquiti","Ubiquiti"},
                {"unifi","Ubiquiti"},{"netgear","Netgear"},{"d-link","D-Link"},
                {"hikvision","Hikvision"},{"dahua","Dahua"},{NULL,NULL}
            };
            for (int i = 0; vendors[i].kw; i++) {
                if (ipc_strcasestr(sys_desc, vendors[i].kw) || ipc_strcasestr(sys_name, vendors[i].kw)) {
                    ipc_strlcpy(dev->manufacturer, vendors[i].vendor, sizeof(dev->manufacturer));
                    ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
                    break;
                }
            }
        }
        if (proto_out) *proto_out = "lldp";
        return dev;
    }

    if (ethertype == ETH_P_IP_VAL) {
        const uint8_t *ip = frame + off;
        size_t iplen = len - off;
        if (iplen < 20 || (ip[0] >> 4) != 4) return NULL;
        size_t ihl = (size_t)(ip[0] & 0x0F) * 4;
        if (ihl < 20 || iplen < ihl + 8 || ip[9] != IPPROTO_UDP) return NULL;
        if (rd_be16(ip + 6) & 0x3FFF) return NULL; /* fragmented */
        size_t total_len = rd_be16(ip + 2);
        if (total_len < ihl + 8 || iplen < total_len) return NULL;
        uint16_t sport = rd_be16(ip + ihl + 0);
        uint16_t dport = rd_be16(ip + ihl + 2);
        uint16_t ulen = rd_be16(ip + ihl + 4);
        if (sport != 68 || dport != 67 || ulen < 8 + 240) return NULL;
        size_t bootp_end = total_len < (ihl + ulen) ? total_len : (ihl + ulen);
        const uint8_t *bootp = ip + ihl + 8;
        size_t blen = bootp_end - (ihl + 8);
        if (blen < 240 || bootp[0] != 1 || bootp[1] != 1 || bootp[2] != 6) return NULL;
        if (memcmp(bootp + 236, "\x63\x82\x53\x63", 4) != 0) return NULL;

        /* Parse DHCP options (Discover=1 and Request=3) */
        int msg_type = -1;
        char req_ip[46] = "";
        char dhcp_host[129] = "";
        char dhcp_vendor[129] = "";
        size_t p = 240;
        while (p < blen) {
            uint8_t code = bootp[p++];
            if (code == 0) continue;
            if (code == 255) break;
            if (p >= blen) break;
            uint8_t olen = bootp[p++];
            if (p + olen > blen) break;
            if (code == 53 && olen == 1) {
                msg_type = bootp[p];
            } else if (code == 50 && olen == 4) {
                packed_ipv4(bootp + p, req_ip);
            } else if (code == 12 && olen > 0) { /* Host Name */
                size_t w = 0;
                for (size_t i = 0; i < olen && w + 1 < sizeof(dhcp_host); i++) {
                    unsigned char ch = bootp[p + i];
                    if (ch == '\0') break;
                    if (ch >= 0x20 && ch <= 0x7E) dhcp_host[w++] = (char)ch;
                }
                dhcp_host[w] = '\0';
                ipc_trim(dhcp_host);
            } else if (code == 60 && olen > 0) { /* Vendor Class Identifier */
                size_t w = 0;
                for (size_t i = 0; i < olen && w + 1 < sizeof(dhcp_vendor); i++) {
                    unsigned char ch = bootp[p + i];
                    if (ch == '\0') break;
                    if (ch >= 0x20 && ch <= 0x7E) dhcp_vendor[w++] = (char)ch;
                }
                dhcp_vendor[w] = '\0';
                ipc_trim(dhcp_vendor);
            }
            p += olen;
        }
        if (msg_type != 1 && msg_type != 3) return NULL; /* DHCP Discover / Request */

        char mac[18], cip[46];
        ipc_format_mac_bytes(bootp + 28, mac);
        if (!strcmp(mac, "00:00:00:00:00:00") || !strcmp(mac, "ff:ff:ff:ff:ff:ff")) return NULL;
        packed_ipv4(bootp + 12, cip);
        if (!cip[0]) ipc_strlcpy(cip, req_ip, sizeof(cip));

        ipc_device_t *dev = ipc_device_new("dhcp", cip, now_ms);
        if (!dev) return NULL;
        ipc_strlcpy(dev->ip, cip, sizeof(dev->ip));
        ipc_strlcpy(dev->mac, mac, sizeof(dev->mac));
        dev->dhcp = 1;
        if (dhcp_host[0]) {
            ipc_strlcpy(dev->name, dhcp_host, sizeof(dev->name));
            if (ipc_hostname_looks_like_model(dhcp_host)) {
                ipc_strlcpy(dev->model, dhcp_host, sizeof(dev->model));
            }
        }
        if (dhcp_vendor[0]) {
            static const struct { const char *kw; const char *vendor; } dhcp_vendors[] = {
                {"tp-link", "TP-Link"}, {"tplink", "TP-Link"}, {"tl-sg", "TP-Link"},
                {"hikvision", "Hikvision"}, {"dahua", "Dahua"}, {"uniview", "Uniview"},
                {"tiandy", "Tiandy"}, {"xiongmai", "Xiongmai"},
                {"huawei", "Huawei"}, {"h3c", "H3C"}, {"ruijie", "Ruijie"},
                {"cisco", "Cisco"}, {"mikrotik", "MikroTik"}, {"ubiquiti", "Ubiquiti"},
                {"ubnt", "Ubiquiti"}, {"netgear", "Netgear"}, {"d-link", "D-Link"},
                {"axis", "Axis"}, {"reolink", "Reolink"}, {NULL, NULL}
            };
            for (int i = 0; dhcp_vendors[i].kw; i++) {
                if (ipc_strcasestr(dhcp_vendor, dhcp_vendors[i].kw)) {
                    ipc_strlcpy(dev->manufacturer, dhcp_vendors[i].vendor, sizeof(dev->manufacturer));
                    ipc_strlcpy(dev->manufacturer_source, "dhcp-vendor", sizeof(dev->manufacturer_source));
                    break;
                }
            }
        }
        if (proto_out) *proto_out = "dhcp";
        return dev;
    }

    return NULL;
}
