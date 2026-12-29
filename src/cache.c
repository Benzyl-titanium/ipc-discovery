/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ipc.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool ipc_is_generic_model(const char *m)
{
    if (!m || !*m) return true;
    return !strcmp(m, "TP-Link 网管交换机") ||
           !strcmp(m, "Mercury 网管交换机") ||
           !strcmp(m, "FAST 网管交换机") ||
           !strcmp(m, "网管交换机") ||
           !strcasecmp(m, "switch") ||
           !strcasecmp(m, "unknown");
}

static bool is_generic_mfg(const char *v)
{
    if (!v || !*v) return true;
    return !strcasecmp(v, "general") || !strcasecmp(v, "generic") ||
           !strcasecmp(v, "private") || !strcasecmp(v, "unknown");
}

static int mfg_rank(const char *val, const char *src)
{
    if (!val || !*val) return 0;
    if (is_generic_mfg(val)) return 1;
    return (src && !strcmp(src, "protocol")) ? 3 : 2;
}

static void apply_oui_metadata(ipc_device_t *dev, const oui_db_t *db)
{
    const char *vendor = oui_db_lookup(db, dev->mac);
    if (!vendor || !*vendor) {
        if (dev->manufacturer[0] && !dev->manufacturer_source[0]) {
            ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
        }
        return;
    }
    ipc_strlcpy(dev->oui_vendor, vendor, sizeof(dev->oui_vendor));
    if (!dev->manufacturer[0]) {
        ipc_strlcpy(dev->manufacturer, vendor, sizeof(dev->manufacturer));
        ipc_strlcpy(dev->manufacturer_source, "mac-oui", sizeof(dev->manufacturer_source));
    } else if (!dev->manufacturer_source[0]) {
        ipc_strlcpy(dev->manufacturer_source, "protocol", sizeof(dev->manufacturer_source));
    }
}

static void normalize_device_serial(ipc_device_t *dev)
{
    if (!dev || !dev->serial[0]) return;
    char cleaned[129];
    ipc_normalize_serial(dev->serial, dev->model, cleaned, sizeof(cleaned));
    if (cleaned[0] && strcmp(cleaned, dev->serial) != 0) {
        if (!dev->raw_serial[0]) {
            ipc_strlcpy(dev->raw_serial, dev->serial, sizeof(dev->raw_serial));
        }
        ipc_strlcpy(dev->serial, cleaned, sizeof(dev->serial));
    }
}

static bool same_device(const ipc_device_t *a, const ipc_device_t *b)
{
    if (a->mac[0] && b->mac[0]) return strcmp(a->mac, b->mac) == 0;
    if (a->serial[0] && b->serial[0] && !strcmp(a->serial, b->serial)) return true;
    if (a->endpoint[0] && b->endpoint[0] && !strcmp(a->endpoint, b->endpoint)) return true;
    if (a->ip[0] && b->ip[0] && !strcmp(a->ip, b->ip)) return true;
    return false;
}

static void merge_device(ipc_device_t *dst, const ipc_device_t *src)
{
    uint64_t dst_seen = dst->last_seen_ms;
    uint64_t src_seen = src->last_seen_ms;

    sv_merge(&dst->protocols, &src->protocols);
    sv_merge(&dst->xaddrs, &src->xaddrs);
    sv_merge(&dst->rtsp_urls, &src->rtsp_urls);
    sv_merge(&dst->device_types, &src->device_types);
    sv_merge(&dst->scopes, &src->scopes);
    sv_merge(&dst->source_ips, &src->source_ips);

    dst->responses += src->responses;
    if (src->first_seen_ms < dst->first_seen_ms) dst->first_seen_ms = src->first_seen_ms;
    if (src->last_seen_ms > dst->last_seen_ms) dst->last_seen_ms = src->last_seen_ms;

    if (src->ip[0] && (!dst->ip[0] || src_seen >= dst_seen))
        ipc_strlcpy(dst->ip, src->ip, sizeof(dst->ip));
    if (!dst->mac[0] && src->mac[0]) ipc_strlcpy(dst->mac, src->mac, sizeof(dst->mac));
    if (!dst->oui_vendor[0] && src->oui_vendor[0]) ipc_strlcpy(dst->oui_vendor, src->oui_vendor, sizeof(dst->oui_vendor));
    if (src->model[0] && (!dst->model[0] ||
        (ipc_is_generic_model(dst->model) && !ipc_is_generic_model(src->model)))) {
        ipc_strlcpy(dst->model, src->model, sizeof(dst->model));
    }
    if (!dst->name[0] && src->name[0]) ipc_strlcpy(dst->name, src->name, sizeof(dst->name));
    if (!dst->serial[0] && src->serial[0]) ipc_strlcpy(dst->serial, src->serial, sizeof(dst->serial));
    if (!dst->raw_serial[0] && src->raw_serial[0]) ipc_strlcpy(dst->raw_serial, src->raw_serial, sizeof(dst->raw_serial));
    if (!dst->firmware[0] && src->firmware[0]) ipc_strlcpy(dst->firmware, src->firmware, sizeof(dst->firmware));
    if (!dst->endpoint[0] && src->endpoint[0]) ipc_strlcpy(dst->endpoint, src->endpoint, sizeof(dst->endpoint));
    if (!dst->web_url[0] && src->web_url[0]) ipc_strlcpy(dst->web_url, src->web_url, sizeof(dst->web_url));
    if (!dst->subnet_mask[0] && src->subnet_mask[0]) ipc_strlcpy(dst->subnet_mask, src->subnet_mask, sizeof(dst->subnet_mask));
    if (!dst->gateway[0] && src->gateway[0]) ipc_strlcpy(dst->gateway, src->gateway, sizeof(dst->gateway));

    if (dst->http_port <= 0 && src->http_port > 0) dst->http_port = src->http_port;
    if (dst->rtsp_port <= 0 && src->rtsp_port > 0) dst->rtsp_port = src->rtsp_port;
    if (dst->command_port <= 0 && src->command_port > 0) dst->command_port = src->command_port;
    if (dst->activated < 0 && src->activated >= 0) dst->activated = src->activated;
    if (dst->dhcp < 0 && src->dhcp >= 0) dst->dhcp = src->dhcp;
    if (dst->video_sources < 0 && src->video_sources >= 0) dst->video_sources = src->video_sources;
    if (dst->metadata_version < 0 && src->metadata_version >= 0) dst->metadata_version = src->metadata_version;
    if (src->rtsp_probed) dst->rtsp_probed = true;
    if (src->http_probed) dst->http_probed = true;
    if (src->dns_probed) dst->dns_probed = true;

    if (mfg_rank(src->manufacturer, src->manufacturer_source) >
        mfg_rank(dst->manufacturer, dst->manufacturer_source)) {
        ipc_strlcpy(dst->manufacturer, src->manufacturer, sizeof(dst->manufacturer));
        ipc_strlcpy(dst->manufacturer_source,
                    src->manufacturer_source[0] ? src->manufacturer_source : "protocol",
                    sizeof(dst->manufacturer_source));
    }
    normalize_device_serial(dst);
}

void ipc_cache_init(ipc_cache_t *c, double online_window, double cache_ttl,
                    size_t max_entries, const char *oui_file)
{
    memset(c, 0, sizeof(*c));
    c->online_window_ms = (uint64_t)(online_window * 1000.0);
    c->cache_ttl_ms = (uint64_t)(cache_ttl * 1000.0);
    c->max_entries = max_entries > 0 ? max_entries : 1024;
    oui_db_init(&c->oui_db, oui_file);
}

void ipc_cache_free(ipc_cache_t *c)
{
    if (!c) return;
    for (size_t i = 0; i < c->count; i++) ipc_device_free(c->items[i]);
    free(c->items);
    c->items = NULL;
    c->count = 0;
    c->cap = 0;
    oui_db_free(&c->oui_db);
}

static int cmp_last_seen_desc(const void *a, const void *b)
{
    const ipc_device_t *da = *(const ipc_device_t *const *)a;
    const ipc_device_t *db = *(const ipc_device_t *const *)b;
    if (da->last_seen_ms > db->last_seen_ms) return -1;
    if (da->last_seen_ms < db->last_seen_ms) return 1;
    return 0;
}

void ipc_cache_observe(ipc_cache_t *c, ipc_device_t *incoming)
{
    if (!c || !incoming) return;
    apply_oui_metadata(incoming, &c->oui_db);
    normalize_device_serial(incoming);

    ipc_device_t *primary = NULL;
    for (size_t i = 0; i < c->count; i++) {
        if (same_device(c->items[i], incoming)) {
            merge_device(c->items[i], incoming);
            primary = c->items[i];
            break;
        }
    }

    if (!primary) {
        if (c->count == c->cap) {
            size_t nc = c->cap ? c->cap * 2 : 32;
            ipc_device_t **ni = realloc(c->items, nc * sizeof(ipc_device_t *));
            if (!ni) { ipc_device_free(incoming); return; }
            c->items = ni;
            c->cap = nc;
        }
        c->items[c->count++] = incoming;
    } else {
        ipc_device_free(incoming);
        /* Transitive coalesce */
        bool changed = true;
        while (changed) {
            changed = false;
            for (size_t i = 0; i < c->count; i++) {
                if (c->items[i] == primary || !same_device(primary, c->items[i])) continue;
                merge_device(primary, c->items[i]);
                ipc_device_free(c->items[i]);
                memmove(&c->items[i], &c->items[i + 1], (c->count - i - 1) * sizeof(ipc_device_t *));
                c->count--;
                changed = true;
                break;
            }
        }
    }

    if (c->count > c->max_entries) {
        qsort(c->items, c->count, sizeof(ipc_device_t *), cmp_last_seen_desc);
        for (size_t i = c->max_entries; i < c->count; i++) {
            ipc_device_free(c->items[i]);
        }
        c->count = c->max_entries;
    }
}

void ipc_cache_prune(ipc_cache_t *c, uint64_t now_ms)
{
    if (!c) return;
    uint64_t cutoff = (now_ms > c->cache_ttl_ms) ? (now_ms - c->cache_ttl_ms) : 0;
    size_t w = 0;
    for (size_t i = 0; i < c->count; i++) {
        if (c->items[i]->last_seen_ms >= cutoff) {
            c->items[w++] = c->items[i];
        } else {
            ipc_device_free(c->items[i]);
        }
    }
    c->count = w;
}

size_t ipc_cache_clear(ipc_cache_t *c)
{
    if (!c) return 0;
    size_t n = c->count;
    for (size_t i = 0; i < c->count; i++) ipc_device_free(c->items[i]);
    c->count = 0;
    return n;
}

static bool dev_is_confirmed_camera(const ipc_device_t *dev)
{
    for (size_t i = 0; i < dev->protocols.count; i++) {
        if (ipc_is_active_camera_protocol(dev->protocols.items[i])) return true;
    }
    return false;
}

static bool dev_is_network_device(const ipc_device_t *dev)
{
    for (size_t i = 0; i < dev->protocols.count; i++) {
        if (ipc_is_network_device_protocol(dev->protocols.items[i])) return true;
    }
    return false;
}

static bool str_contains_ci(const char *hay, const char *needle)
{
    if (!hay || !needle || !*needle) return false;
    return ipc_strcasestr(hay, needle) != NULL;
}

void ipc_build_rtsp_hints(const ipc_device_t *dev, strvec_t *hints)
{
    sv_init(hints);
    if (!dev || !dev->ip[0] || !dev_is_confirmed_camera(dev)) return;
    int port = (dev->rtsp_port > 0) ? dev->rtsp_port : 554;
    char base[128];
    if (port != 554) snprintf(base, sizeof(base), "rtsp://%s:%d", dev->ip, port);
    else snprintf(base, sizeof(base), "rtsp://%s", dev->ip);

    const char *mfg = dev->manufacturer[0] ? dev->manufacturer : dev->oui_vendor;
    char url[256];
    if (str_contains_ci(mfg, "hikvision") || sv_contains(&dev->protocols, "hikvision-sadp")) {
        snprintf(url, sizeof(url), "%s/Streaming/Channels/101", base); sv_add_unique(hints, url);
        snprintf(url, sizeof(url), "%s/Streaming/Channels/102", base); sv_add_unique(hints, url);
    } else if (str_contains_ci(mfg, "dahua") ||
               sv_contains(&dev->protocols, "dahua-dvrip") ||
               sv_contains(&dev->protocols, "dahua-dhip")) {
        snprintf(url, sizeof(url), "%s/cam/realmonitor?channel=1&subtype=0", base); sv_add_unique(hints, url);
        snprintf(url, sizeof(url), "%s/cam/realmonitor?channel=1&subtype=1", base); sv_add_unique(hints, url);
    } else if (str_contains_ci(mfg, "uniview") || str_contains_ci(mfg, "unv") ||
               sv_contains(&dev->protocols, "uniview-wsdiscovery")) {
        snprintf(url, sizeof(url), "%s/unicast/c1/s0/live", base); sv_add_unique(hints, url);
        snprintf(url, sizeof(url), "%s/unicast/c1/s1/live", base); sv_add_unique(hints, url);
        snprintf(url, sizeof(url), "%s/media/video1", base); sv_add_unique(hints, url);
    } else if (str_contains_ci(mfg, "tiandy") || sv_contains(&dev->protocols, "tiandy-nvss")) {
        snprintf(url, sizeof(url), "%s/1", base); sv_add_unique(hints, url);
        snprintf(url, sizeof(url), "%s/2", base); sv_add_unique(hints, url);
    } else if (str_contains_ci(mfg, "xiongmai") || sv_contains(&dev->protocols, "xiongmai-dvrip")) {
        snprintf(url, sizeof(url), "%s/user=admin&password=&channel=1&stream=0.sdp", base); sv_add_unique(hints, url);
        snprintf(url, sizeof(url), "%s/user=admin&password=&channel=1&stream=1.sdp", base); sv_add_unique(hints, url);
    } else {
        snprintf(url, sizeof(url), "%s/", base); sv_add_unique(hints, url);
    }
}

static int cmp_device_ip(const void *a, const void *b)
{
    const ipc_device_t *da = *(const ipc_device_t *const *)a;
    const ipc_device_t *db = *(const ipc_device_t *const *)b;
    struct in_addr ia, ib;
    bool va = (inet_pton(AF_INET, da->ip, &ia) == 1);
    bool vb = (inet_pton(AF_INET, db->ip, &ib) == 1);
    if (va != vb) return va ? -1 : 1;
    if (va) {
        uint32_t na = ntohl(ia.s_addr), nb = ntohl(ib.s_addr);
        if (na < nb) return -1;
        if (na > nb) return 1;
        return 0;
    }
    return strcmp(da->ip, db->ip);
}

static void sb_strvec_json(strbuf_t *sb, const strvec_t *v)
{
    sb_append(sb, "[");
    for (size_t i = 0; i < v->count; i++) {
        if (i > 0) sb_append(sb, ",");
        sb_json_str(sb, v->items[i]);
    }
    sb_append(sb, "]");
}

static void sb_opt_int(strbuf_t *sb, int v, bool valid)
{
    if (valid) sb_appendf(sb, "%d", v);
    else sb_append(sb, "null");
}

static void sb_opt_bool(strbuf_t *sb, int v)
{
    if (v < 0) sb_append(sb, "null");
    else sb_append(sb, v ? "true" : "false");
}

static uint64_t stat_diff(uint64_t cur, uint64_t base)
{
    return (cur >= base) ? (cur - base) : 0;
}

void ipc_build_result_json(ipc_cache_t *cache, const ipc_iface_t *iface,
                           const strvec_t *warnings, const ipc_stats_t *stats,
                           const ipc_stats_t *baseline, uint64_t started_mono,
                           uint64_t started_wall, int probe_rounds,
                           const char *l3_subnet, int l3_hosts_probed,
                           const strvec_t *temp_routes, const ipc_stats_t *total_stats,
                           int cleared_count, const char *service_json,
                           strbuf_t *sb)
{
    uint64_t now_ms = ipc_now_ms();
    ipc_cache_prune(cache, now_ms);

    ipc_device_t **sorted = NULL;
    if (cache->count > 0) {
        sorted = malloc(cache->count * sizeof(ipc_device_t *));
        if (sorted) {
            memcpy(sorted, cache->items, cache->count * sizeof(ipc_device_t *));
            qsort(sorted, cache->count, sizeof(ipc_device_t *), cmp_device_ip);
        }
    }

    size_t online_cnt = 0, recent_cnt = 0, cam_cnt = 0, netdev_cnt = 0, cand_cnt = 0, oui_cnt = 0;
    for (size_t i = 0; i < cache->count; i++) {
        const ipc_device_t *d = sorted ? sorted[i] : cache->items[i];
        uint64_t age = (now_ms > d->last_seen_ms) ? (now_ms - d->last_seen_ms) : 0;
        if (age <= cache->online_window_ms) online_cnt++;
        else recent_cnt++;
        if (dev_is_confirmed_camera(d)) cam_cnt++;
        else if (dev_is_network_device(d)) netdev_cnt++;
        else cand_cnt++;
        if (d->oui_vendor[0]) oui_cnt++;
    }

    ipc_stats_t z = {0};
    const ipc_stats_t *b = baseline ? baseline : &z;
    const ipc_stats_t *s = stats ? stats : &z;
    uint64_t dur_ms = (started_mono > 0 && ipc_mono_ms() >= started_mono)
        ? (ipc_mono_ms() - started_mono) : 0;
    uint64_t swall = started_wall > 0 ? started_wall : now_ms;

    sb_append(sb, "{\"ok\":true,\"version\":");
    sb_json_str(sb, IPC_VERSION);
    if (service_json && *service_json) {
        sb_append(sb, ",\"service\":");
        sb_append(sb, service_json);
    }
    sb_append(sb, ",\"interface\":");
    ipc_iface_to_json(iface, sb);
    sb_appendf(sb,
               ",\"started_ms\":%llu,\"finished_ms\":%llu,\"duration_ms\":%llu,"
               "\"probe_rounds\":%d,\"probes_sent\":%llu,\"datagrams_received\":%llu,"
               "\"datagrams_ignored\":%llu,\"arp_packets\":%llu,\"dhcp_packets\":%llu",
               (unsigned long long)swall,
               (unsigned long long)now_ms,
               (unsigned long long)dur_ms,
               probe_rounds,
               (unsigned long long)stat_diff(s->probes_sent, b->probes_sent),
               (unsigned long long)stat_diff(s->datagrams_received, b->datagrams_received),
               (unsigned long long)stat_diff(s->datagrams_ignored, b->datagrams_ignored),
               (unsigned long long)stat_diff(s->arp_packets, b->arp_packets),
               (unsigned long long)stat_diff(s->dhcp_packets, b->dhcp_packets));

    if (total_stats) {
        sb_appendf(sb,
                   ",\"total_stats\":{\"probes_sent\":%llu,\"datagrams_received\":%llu,"
                   "\"datagrams_ignored\":%llu,\"arp_packets\":%llu,\"dhcp_packets\":%llu}",
                   (unsigned long long)total_stats->probes_sent,
                   (unsigned long long)total_stats->datagrams_received,
                   (unsigned long long)total_stats->datagrams_ignored,
                   (unsigned long long)total_stats->arp_packets,
                   (unsigned long long)total_stats->dhcp_packets);
    }
    if (l3_subnet && *l3_subnet) {
        sb_append(sb, ",\"l3_subnet\":");
        sb_json_str(sb, l3_subnet);
        sb_appendf(sb, ",\"l3_hosts_probed\":%d", l3_hosts_probed);
    }
    if (temp_routes && temp_routes->count > 0) {
        sb_append(sb, ",\"temp_routes\":");
        sb_strvec_json(sb, temp_routes);
    }
    if (cleared_count >= 0) {
        sb_appendf(sb, ",\"cleared\":%d", cleared_count);
    }

    sb_append(sb, ",\"warnings\":");
    if (warnings) sb_strvec_json(sb, warnings);
    else sb_append(sb, "[]");

    sb_appendf(sb,
               ",\"count\":%zu,\"online_count\":%zu,\"recent_count\":%zu,"
               "\"camera_count\":%zu,\"netdev_count\":%zu,\"candidate_count\":%zu,\"oui_match_count\":%zu,"
               "\"cache_size\":%zu,\"devices\":[",
               cache->count, online_cnt, recent_cnt, cam_cnt, netdev_cnt, cand_cnt, oui_cnt, cache->count);

    for (size_t i = 0; i < cache->count; i++) {
        const ipc_device_t *d = sorted ? sorted[i] : cache->items[i];
        uint64_t age = (now_ms > d->last_seen_ms) ? (now_ms - d->last_seen_ms) : 0;
        bool is_cam = dev_is_confirmed_camera(d);
        bool is_net = !is_cam && dev_is_network_device(d);
        const char *presence = (age <= cache->online_window_ms) ? "online" : "recent";
        const char *cls = is_cam ? "camera" : (is_net ? "network-device" : "layer2-candidate");
        const char *basis = is_cam ? "discovery-protocol" :
                            (is_net ? "network-device-fingerprint" :
                             (d->oui_vendor[0] ? "arp-dhcp-vendor-oui" : "arp-dhcp-only"));
        strvec_t hints;
        ipc_build_rtsp_hints(d, &hints);

        if (i > 0) sb_append(sb, ",");
        sb_append(sb, "{\"protocols\":"); sb_strvec_json(sb, &d->protocols);
        sb_append(sb, ",\"ip\":"); sb_json_str(sb, d->ip);
        sb_append(sb, ",\"mac\":"); sb_json_str(sb, d->mac);
        sb_append(sb, ",\"manufacturer\":"); sb_json_str(sb, d->manufacturer);
        sb_append(sb, ",\"manufacturer_source\":"); sb_json_str(sb, d->manufacturer_source);
        sb_append(sb, ",\"oui_vendor\":"); sb_json_str(sb, d->oui_vendor);
        sb_append(sb, ",\"model\":"); sb_json_str(sb, d->model);
        sb_append(sb, ",\"name\":"); sb_json_str(sb, d->name);
        sb_append(sb, ",\"serial\":"); sb_json_str(sb, d->serial);
        if (d->raw_serial[0]) {
            sb_append(sb, ",\"raw_serial\":"); sb_json_str(sb, d->raw_serial);
        }
        sb_append(sb, ",\"firmware\":"); sb_json_str(sb, d->firmware);
        sb_append(sb, ",\"endpoint\":"); sb_json_str(sb, d->endpoint);
        sb_append(sb, ",\"xaddrs\":"); sb_strvec_json(sb, &d->xaddrs);
        sb_append(sb, ",\"rtsp_urls\":"); sb_strvec_json(sb, &d->rtsp_urls);
        sb_append(sb, ",\"rtsp_url_hints\":"); sb_strvec_json(sb, &hints);
        sb_append(sb, ",\"web_url\":"); sb_json_str(sb, d->web_url);
        sb_append(sb, ",\"http_port\":"); sb_opt_int(sb, d->http_port, d->http_port > 0);
        sb_append(sb, ",\"rtsp_port\":"); sb_opt_int(sb, d->rtsp_port, d->rtsp_port > 0);
        sb_append(sb, ",\"command_port\":"); sb_opt_int(sb, d->command_port, d->command_port > 0);
        sb_append(sb, ",\"activated\":"); sb_opt_bool(sb, d->activated);
        sb_append(sb, ",\"dhcp\":"); sb_opt_bool(sb, d->dhcp);
        sb_append(sb, ",\"subnet_mask\":"); sb_json_str(sb, d->subnet_mask);
        sb_append(sb, ",\"gateway\":"); sb_json_str(sb, d->gateway);
        sb_append(sb, ",\"video_sources\":"); sb_opt_int(sb, d->video_sources, d->video_sources >= 0);
        sb_append(sb, ",\"device_types\":"); sb_strvec_json(sb, &d->device_types);
        sb_append(sb, ",\"scopes\":"); sb_strvec_json(sb, &d->scopes);
        sb_append(sb, ",\"metadata_version\":"); sb_opt_int(sb, d->metadata_version, d->metadata_version >= 0);
        sb_append(sb, ",\"source_ips\":"); sb_strvec_json(sb, &d->source_ips);
        sb_appendf(sb,
                   ",\"first_seen_ms\":%llu,\"last_seen_ms\":%llu,\"responses\":%u,"
                   "\"age_ms\":%llu,\"presence\":",
                   (unsigned long long)d->first_seen_ms,
                   (unsigned long long)d->last_seen_ms,
                   d->responses,
                   (unsigned long long)age);
        sb_json_str(sb, presence);
        sb_append(sb, ",\"classification\":"); sb_json_str(sb, cls);
        sb_append(sb, ",\"classification_basis\":"); sb_json_str(sb, basis);
        sb_append(sb, "}");
        sv_free(&hints);
    }

    sb_append(sb, "]}");
    free(sorted);
}

void ipc_error_json(const char *msg, const char *service_json, strbuf_t *sb)
{
    sb_append(sb, "{\"ok\":false,\"version\":");
    sb_json_str(sb, IPC_VERSION);
    if (service_json && *service_json) {
        sb_append(sb, ",\"service\":");
        sb_append(sb, service_json);
    }
    sb_append(sb, ",\"error\":");
    sb_json_str(sb, msg ? msg : "unknown error");
    sb_append(sb, ",\"warnings\":[],\"devices\":[],\"count\":0,\"online_count\":0,"
                  "\"recent_count\":0,\"camera_count\":0,\"netdev_count\":0,\"candidate_count\":0,"
                  "\"oui_match_count\":0,\"cache_size\":0}");
}
