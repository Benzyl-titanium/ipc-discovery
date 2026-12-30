/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ipc.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- L3 Target & Port Spec Parsing ---------------- */

static bool add_l3_ip(uint32_t ip, strvec_t *out, char *err, size_t err_sz)
{
    char s[46];
    ipc_u32_to_ipv4(ip, s);
    if (ip == 0xFFFFFFFFU) {
        if (err) ipc_strlcpy(err, "三层扫描不支持全网受限广播地址 255.255.255.255", err_sz);
        return false;
    }
    if (ipc_is_bad_l3_ip(ip)) {
        if (err) snprintf(err, err_sz, "三层扫描不支持回环、组播或未指定地址: %s", s);
        return false;
    }
    if (!sv_contains(out, s)) {
        if (out->count >= MAX_L3_TARGET_IPS) {
            if (err) snprintf(err, err_sz,
                              "选定网段包含的主机数超过单次三层扫描上限 (%d 个 IP，约 /22 网段)，请缩小网段范围",
                              MAX_L3_TARGET_IPS);
            return false;
        }
        sv_add_unique(out, s);
    }
    return true;
}

bool ipc_parse_l3_targets(const char *spec, strvec_t *ips_out, char *err, size_t err_sz)
{
    sv_init(ips_out);
    if (!spec) {
        if (err) ipc_strlcpy(err, "必须指定三层扫描目标网段（例如 192.168.2.0/24 或 192.168.2.1-100）", err_sz);
        return false;
    }
    char *copy = strdup(spec);
    if (!copy) return false;
    ipc_trim(copy);
    if (!copy[0]) {
        free(copy);
        if (err) ipc_strlcpy(err, "必须指定三层扫描目标网段（例如 192.168.2.0/24 或 192.168.2.1-100）", err_sz);
        return false;
    }

    bool ok = true;
    char *save = NULL;
    for (char *tok = ipc_strtok_r(copy, ",; \t\r\n", &save); tok && ok;
         tok = ipc_strtok_r(NULL, ",; \t\r\n", &save)) {
        char *slash = strchr(tok, '/');
        char *dash = strchr(tok, '-');
        if (slash) {
            *slash = '\0';
            uint32_t base = 0;
            if (!ipc_parse_ipv4_u32(tok, &base)) {
                if (err) snprintf(err, err_sz, "无效的 CIDR 网段 '%s/%s'", tok, slash + 1);
                ok = false; break;
            }
            int plen = ipc_parse_int_str(slash + 1, -1);
            if (plen < 0 || plen > 32) {
                if (err) snprintf(err, err_sz, "无效的 CIDR 掩码长度 '/%s'", slash + 1);
                ok = false; break;
            }
            if (plen < 22) {
                if (err) snprintf(err, err_sz,
                                  "网段 '%s/%d' 范围过大（掩码 /%d < /22），单次最多支持 /22（%d 台主机）",
                                  tok, plen, plen, MAX_L3_TARGET_IPS);
                ok = false; break;
            }
            uint32_t mask = (plen == 0) ? 0 : (~0U << (32 - plen));
            uint32_t net = base & mask;
            uint32_t bcast = net | (~mask);
            uint32_t first = (plen <= 30) ? (net + 1) : net;
            uint32_t last = (plen <= 30) ? (bcast - 1) : bcast;
            for (uint64_t ip = first; ip <= last; ip++) {
                if (!add_l3_ip((uint32_t)ip, ips_out, err, err_sz)) { ok = false; break; }
            }
        } else if (dash) {
            *dash = '\0';
            char *s_str = tok, *e_str = dash + 1;
            ipc_trim(s_str);
            ipc_trim(e_str);
            uint32_t sip = 0, eip = 0;
            if (!ipc_parse_ipv4_u32(s_str, &sip)) {
                if (err) snprintf(err, err_sz, "无效的起始 IP '%s'", s_str);
                ok = false; break;
            }
            if (!strchr(e_str, '.')) {
                int lo = ipc_parse_int_str(e_str, -1);
                if (lo < 0 || lo > 255) {
                    if (err) snprintf(err, err_sz, "无效的结束主机号 '%s'", e_str);
                    ok = false; break;
                }
                eip = (sip & 0xFFFFFF00U) | (uint32_t)lo;
            } else if (!ipc_parse_ipv4_u32(e_str, &eip)) {
                if (err) snprintf(err, err_sz, "无效的结束 IP '%s'", e_str);
                ok = false; break;
            }
            if (eip < sip) {
                if (err) snprintf(err, err_sz, "IP 范围结束地址不能小于起始地址");
                ok = false; break;
            }
            uint64_t cnt = (uint64_t)eip - (uint64_t)sip + 1;
            if (cnt > MAX_L3_TARGET_IPS) {
                if (err) snprintf(err, err_sz, "IP 范围包含 %llu 个地址，超过上限 (%d)",
                                  (unsigned long long)cnt, MAX_L3_TARGET_IPS);
                ok = false; break;
            }
            for (uint64_t ip = sip; ip <= eip; ip++) {
                if (!add_l3_ip((uint32_t)ip, ips_out, err, err_sz)) { ok = false; break; }
            }
        } else {
            uint32_t ip = 0;
            if (!ipc_parse_ipv4_u32(tok, &ip)) {
                if (err) snprintf(err, err_sz, "无效的 IPv4 地址或网段 '%s'", tok);
                ok = false; break;
            }
            if (!add_l3_ip(ip, ips_out, err, err_sz)) { ok = false; break; }
        }
    }

    free(copy);
    if (ok && ips_out->count == 0) {
        if (err) ipc_strlcpy(err, "选定网段内没有可探测的主机 IP", err_sz);
        ok = false;
    }
    if (!ok) sv_free(ips_out);
    return ok;
}

void ipc_extract_subnet_broadcasts(const char *spec, strvec_t *bcasts_out)
{
    sv_init(bcasts_out);
    if (!spec) return;
    char *copy = strdup(spec);
    if (!copy) return;
    char *save = NULL;
    for (char *tok = ipc_strtok_r(copy, ",; \t\r\n", &save); tok; tok = ipc_strtok_r(NULL, ",; \t\r\n", &save)) {
        char *slash = strchr(tok, '/');
        if (!slash) continue;
        *slash = '\0';
        uint32_t base = 0;
        int plen = ipc_parse_int_str(slash + 1, -1);
        if (plen < 22 || plen > 30 || !ipc_parse_ipv4_u32(tok, &base)) continue;
        uint32_t mask = ~0U << (32 - plen);
        uint32_t bcast = (base & mask) | (~mask);
        if (bcast != 0xFFFFFFFFU) {
            char s[46];
            ipc_u32_to_ipv4(bcast, s);
            sv_add_unique(bcasts_out, s);
        }
    }
    free(copy);
}

/* ---------------- L3 Unicast UDP Batch Probing ---------------- */

static ipc_sock_t pick_l3_temp_fd(const char *target_ip,
                                  const ipc_sock_t *l3_fds, const strvec_t *l3_ips,
                                  size_t l3_fd_cnt)
{
    if (!l3_fds || !l3_ips || l3_fd_cnt == 0 || !target_ip) return IPC_INVALID_SOCK;
    uint32_t tu = 0;
    if (!ipc_parse_ipv4_u32(target_ip, &tu)) return IPC_INVALID_SOCK;
    size_t n = l3_fd_cnt < l3_ips->count ? l3_fd_cnt : l3_ips->count;
    for (size_t i = 0; i < n; i++) {
        uint32_t su = 0;
        if (IPC_SOCK_VALID(l3_fds[i]) && ipc_parse_ipv4_u32(l3_ips->items[i], &su) &&
            (tu & 0xFFFFFF00U) == (su & 0xFFFFFF00U)) {
            return l3_fds[i];
        }
    }
    for (size_t i = 0; i < n; i++) {
        uint32_t su = 0;
        if (IPC_SOCK_VALID(l3_fds[i]) && ipc_parse_ipv4_u32(l3_ips->items[i], &su) &&
            (tu & 0xFFFFFC00U) == (su & 0xFFFFFC00U)) {
            return l3_fds[i];
        }
    }
    return IPC_INVALID_SOCK;
}

uint64_t ipc_send_l3_unicast_batch(const ipc_sockset_t *socks, const ipc_probes_t *probes,
                                   const strvec_t *targets, size_t start_idx, size_t batch_len,
                                   const char *local_ip, const strvec_t *skip_ips,
                                   const ipc_sock_t *l3_udp_fds, const strvec_t *l3_udp_ips,
                                   size_t l3_udp_cnt,
                                   const ipc_config_t *cfg, strvec_t *warnings)
{
    uint64_t sent = 0;
    ipc_sock_t dhip_fd = IPC_SOCK_VALID(socks->dhip_fds[0]) ? socks->dhip_fds[0] : socks->dhip_fds[1];
    size_t end = start_idx + batch_len;
    if (end > targets->count) end = targets->count;

    for (size_t i = start_idx; i < end; i++) {
        const char *ip = targets->items[i];
        if (!ip || !*ip) continue;
        if (local_ip && !strcmp(ip, local_ip)) continue;
        if (skip_ips && sv_contains(skip_ips, ip)) continue;

        ipc_sock_t tfd = pick_l3_temp_fd(ip, l3_udp_fds, l3_udp_ips, l3_udp_cnt);
        ipc_sock_t onvif_s = IPC_SOCK_VALID(tfd) ? (cfg->no_onvif ? IPC_INVALID_SOCK : tfd) : socks->onvif_fd;
        ipc_sock_t sadp_s  = IPC_SOCK_VALID(tfd) ? (cfg->no_sadp  ? IPC_INVALID_SOCK : tfd) : socks->sadp_fd;
        ipc_sock_t dvrip_s = IPC_SOCK_VALID(tfd) ? (cfg->no_dahua ? IPC_INVALID_SOCK : tfd) : socks->dvrip_fd;
        ipc_sock_t dhip_s  = IPC_SOCK_VALID(tfd) ? (cfg->no_dahua ? IPC_INVALID_SOCK : tfd) : dhip_fd;
        ipc_sock_t xm_s    = IPC_SOCK_VALID(tfd) ? (cfg->no_xiongmai ? IPC_INVALID_SOCK : tfd) : socks->xiongmai_fd;
        ipc_sock_t td_s    = IPC_SOCK_VALID(tfd) ? (cfg->no_tiandy ? IPC_INVALID_SOCK : tfd) : socks->tiandy_fd;
        ipc_sock_t escp_s  = IPC_SOCK_VALID(tfd) ? tfd : socks->escp_fd;

        if (IPC_SOCK_VALID(onvif_s)) {
            sent += (uint64_t)ipc_sendto_nb(onvif_s, probes->onvif, probes->onvif_len,
                                            ip, WS_DISCOVERY_PORT, "L3 ONVIF unicast", warnings);
            if (!cfg->no_uniview) {
                sent += (uint64_t)ipc_sendto_nb(onvif_s, probes->uniview, probes->uniview_len,
                                                ip, WS_DISCOVERY_PORT, "L3 Uniview unicast", warnings);
            }
        }
        if (IPC_SOCK_VALID(sadp_s)) {
            sent += (uint64_t)ipc_sendto_nb(sadp_s, probes->sadp_unicast, probes->sadp_unicast_len,
                                            ip, SADP_PORT, "L3 SADP unicast", warnings);
            sent += (uint64_t)ipc_sendto_nb(sadp_s, probes->sadp, probes->sadp_len,
                                            ip, SADP_PORT, "L3 SADP unicast", warnings);
        }
        if (IPC_SOCK_VALID(dvrip_s)) {
            sent += (uint64_t)ipc_sendto_nb(dvrip_s, probes->dvrip, probes->dvrip_len,
                                            ip, DAHUA_DVRIP_PORT, "L3 Dahua DVRIP unicast", warnings);
        }
        if (IPC_SOCK_VALID(dhip_s)) {
            sent += (uint64_t)ipc_sendto_nb(dhip_s, probes->dhip, probes->dhip_len,
                                            ip, 37810, "L3 Dahua DHIP unicast", warnings);
        }
        if (IPC_SOCK_VALID(xm_s)) {
            sent += (uint64_t)ipc_sendto_nb(xm_s, probes->xiongmai, probes->xiongmai_len,
                                            ip, XIONGMAI_PORT, "L3 Xiongmai unicast", warnings);
        }
        if (IPC_SOCK_VALID(td_s) && probes->tiandy_len > 0) {
            sent += (uint64_t)ipc_sendto_nb(td_s, probes->tiandy, probes->tiandy_len,
                                            ip, TIANDY_NVSS_PORT, "L3 Tiandy NVSS unicast", warnings);
            sent += (uint64_t)ipc_sendto_nb(td_s, probes->tiandy, probes->tiandy_len,
                                            ip, TIANDY_NVSS_PORT_ALT, "L3 Tiandy NVSS unicast", warnings);
        }
        if (IPC_SOCK_VALID(escp_s) && probes->escp_len > 0) {
            sent += (uint64_t)ipc_sendto_nb(escp_s, probes->escp, probes->escp_len,
                                            ip, TPLINK_ESCP_PORT, "L3 TP-Link ESCP unicast", warnings);
        }
    }
    return sent;
}

size_t ipc_parse_port_list(const char *spec, int *ports_out, size_t max_ports)
{
    if (!spec || !*spec || !ports_out || max_ports == 0) return 0;
    char *copy = strdup(spec);
    if (!copy) return 0;
    size_t count = 0;
    char *save = NULL;
    for (char *tok = ipc_strtok_r(copy, ",; \t\r\n", &save); tok && count < max_ports;
         tok = ipc_strtok_r(NULL, ",; \t\r\n", &save)) {
        int p = ipc_parse_int_str(tok, 0);
        if (p < 1 || p > 65535) continue;
        bool dup = false;
        for (size_t i = 0; i < count; i++) {
            if (ports_out[i] == p) { dup = true; break; }
        }
        if (!dup) ports_out[count++] = p;
    }
    free(copy);
    return count;
}

typedef struct {
    const strvec_t  *candidates;
    size_t           next_idx;
    ipc_mutex_t      lock;
    int              ports[16];
    size_t           nports;
    volatile int    *cancel_flag;
    volatile size_t *done_counter;
    ipc_device_t   **out_list;
    size_t           max_out;
    size_t           out_count;
    uint64_t         now_ms;
    oui_db_t         oui_db;
} http_pool_ctx_t;

static void *http_probe_worker(void *arg)
{
    http_pool_ctx_t *ctx = (http_pool_ctx_t *)arg;
    for (;;) {
        if (ctx->cancel_flag && *ctx->cancel_flag) break;
        ipc_mutex_lock(&ctx->lock);
        if (ctx->next_idx >= ctx->candidates->count) {
            ipc_mutex_unlock(&ctx->lock);
            break;
        }
        const char *ip = ctx->candidates->items[ctx->next_idx++];
        ipc_mutex_unlock(&ctx->lock);

        ipc_device_t *dev = NULL;
        for (size_t p = 0; p < ctx->nports; p++) {
            if (ctx->cancel_flag && *ctx->cancel_flag) break;
            dev = ipc_probe_http_endpoint(ip, ctx->ports[p], ctx->now_ms, &ctx->oui_db);
            if (dev) break;
        }
        if (dev) {
            ipc_mutex_lock(&ctx->lock);
            if (ctx->out_count < ctx->max_out) ctx->out_list[ctx->out_count++] = dev;
            else ipc_device_free(dev);
            ipc_mutex_unlock(&ctx->lock);
        }
        if (ctx->done_counter) __sync_add_and_fetch(ctx->done_counter, 1);
    }
    return NULL;
}

size_t ipc_probe_l3_http_targets(const strvec_t *target_ips, const char *local_ip,
                                 const strvec_t *skip_ips, const int *ports, size_t nports,
                                 volatile int *cancel_flag, volatile size_t *done_counter,
                                 ipc_device_t **out_list, size_t max_out, int max_workers)
{
    if (!target_ips || target_ips->count == 0 || !out_list || max_out == 0) return 0;

    strvec_t cands;
    sv_init(&cands);
    for (size_t i = 0; i < target_ips->count; i++) {
        const char *ip = target_ips->items[i];
        if (local_ip && !strcmp(ip, local_ip)) continue;
        if (skip_ips && sv_contains(skip_ips, ip)) continue;
        sv_add_unique(&cands, ip);
    }
    if (cands.count == 0) { sv_free(&cands); return 0; }

    int nworkers = max_workers > 0 ? max_workers : 32;
    if ((size_t)nworkers > cands.count) nworkers = (int)cands.count;
    if (nworkers < 1) nworkers = 1;
    if (nworkers > 48) nworkers = 48;

    http_pool_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.candidates = &cands;
    ctx.cancel_flag = cancel_flag;
    ctx.done_counter = done_counter;
    ctx.out_list = out_list;
    ctx.max_out = max_out;
    ctx.now_ms = ipc_now_ms();
    if (ports && nports > 0) {
        size_t cp = nports > 16 ? 16 : nports;
        memcpy(ctx.ports, ports, cp * sizeof(int));
        ctx.nports = cp;
    } else {
        ctx.ports[0] = 80;
        ctx.nports = 1;
    }
    ipc_mutex_init(&ctx.lock);
    oui_db_init(&ctx.oui_db, NULL);

    ipc_thread_t tids[48];
    int launched = 0;
    for (int i = 0; i < nworkers; i++) {
        if (ipc_thread_create(&tids[launched], http_probe_worker, &ctx, false)) launched++;
    }

    for (int i = 0; i < launched; i++) ipc_thread_join(tids[i]);

    oui_db_free(&ctx.oui_db);
    ipc_mutex_destroy(&ctx.lock);
    sv_free(&cands);
    return ctx.out_count;
}

ipc_device_t *ipc_probe_single_ip_ports(const char *ip, const int *ports, size_t nports)
{
    if (!ip || !ipc_is_ipv4(ip)) return NULL;
    static const int default_ports[] = { 80, 8080, 8000 };
    if (!ports || nports == 0) {
        ports = default_ports;
        nports = sizeof(default_ports) / sizeof(default_ports[0]);
    }
    oui_db_t oui_db;
    oui_db_init(&oui_db, NULL);
    uint64_t now_ms = ipc_now_ms();
    ipc_device_t *found = NULL;
    for (size_t i = 0; i < nports; i++) {
        if (ports[i] < 1 || ports[i] > 65535) continue;
        found = ipc_probe_http_endpoint(ip, ports[i], now_ms, &oui_db);
        if (found) break;
    }
    oui_db_free(&oui_db);
    return found;
}

/* ---------------- Automatic LAN Enrichment (RTSP/554 + OUI HTTP + Reverse DNS PTR) ---------------- */

typedef struct {
    char          ip[46];
    char          mac[18];
    int           http_port;
    bool          check_rtsp;
    bool          check_http;
    bool          check_cam_serial;
    bool          check_dns;
    bool          rtsp_ok;
    char          rtsp_banner[193];
    char          dns_host[129];
    char          extra_serial[129];
    char          extra_firmware[193];
    char          extra_model[129];
    ipc_device_t *http_dev;
} enrich_item_t;

typedef struct {
    enrich_item_t *items;
    size_t         count;
    size_t         next_idx;
    ipc_mutex_t    lock;
    uint64_t       now_ms;
    oui_db_t       oui_db;
} enrich_pool_t;

static void *enrich_worker_fn(void *arg)
{
    enrich_pool_t *pool = (enrich_pool_t *)arg;
    for (;;) {
        ipc_mutex_lock(&pool->lock);
        if (pool->next_idx >= pool->count) {
            ipc_mutex_unlock(&pool->lock);
            break;
        }
        enrich_item_t *it = &pool->items[pool->next_idx++];
        ipc_mutex_unlock(&pool->lock);

        if (it->check_rtsp) {
            it->rtsp_ok = ipc_probe_rtsp_port(it->ip, 554, it->rtsp_banner, sizeof(it->rtsp_banner));
        }
        if (it->check_http) {
            it->http_dev = ipc_probe_http_endpoint(it->ip, 80, pool->now_ms, &pool->oui_db);
        }
        if (it->check_cam_serial) {
            ipc_probe_camera_serial_unauth(it->ip, it->http_port,
                                           it->extra_serial, sizeof(it->extra_serial),
                                           it->extra_firmware, sizeof(it->extra_firmware),
                                           it->extra_model, sizeof(it->extra_model));
        }
        if (it->check_dns && !(it->http_dev && it->http_dev->name[0])) {
            ipc_resolve_lan_hostname(it->ip, it->mac, it->dns_host, sizeof(it->dns_host));
        }
    }
    return NULL;
}

void ipc_enrich_lan_devices(ipc_cache_t *cache, const char *local_ip, const strvec_t *skip_ips)
{
    if (!cache || cache->count == 0) return;

    enrich_item_t items[24];
    size_t nitems = 0;

    for (size_t i = 0; i < cache->count && nitems < 24; i++) {
        ipc_device_t *d = cache->items[i];
        if (!d->ip[0] || !ipc_is_ipv4(d->ip)) continue;
        if (local_ip && !strcmp(d->ip, local_ip)) continue;
        if (skip_ips && sv_contains(skip_ips, d->ip)) continue;

        bool is_cam = false, is_net = false;
        for (size_t p = 0; p < d->protocols.count; p++) {
            if (ipc_is_active_camera_protocol(d->protocols.items[p])) is_cam = true;
            if (ipc_is_network_device_protocol(d->protocols.items[p])) is_net = true;
        }

        bool want_rtsp = is_cam && !d->rtsp_probed && d->rtsp_port <= 0;
        bool want_http = !is_cam && !is_net && !d->http_probed && d->oui_vendor[0] != '\0';
        bool want_cam_serial = is_cam && !d->http_probed && !d->serial[0];
        bool want_dns = !d->dns_probed && (!d->name[0] || (is_net && ipc_is_generic_model(d->model))) &&
                        (is_net || want_http || d->oui_vendor[0] != '\0');
        if (!want_rtsp && !want_http && !want_cam_serial && !want_dns) continue;

        memset(&items[nitems], 0, sizeof(items[nitems]));
        ipc_strlcpy(items[nitems].ip, d->ip, sizeof(items[nitems].ip));
        ipc_strlcpy(items[nitems].mac, d->mac, sizeof(items[nitems].mac));
        items[nitems].http_port = d->http_port > 0 ? d->http_port : 80;
        items[nitems].check_rtsp = want_rtsp;
        items[nitems].check_http = want_http;
        items[nitems].check_cam_serial = want_cam_serial;
        items[nitems].check_dns = want_dns;
        if (want_rtsp) d->rtsp_probed = true;
        if (want_http || want_cam_serial) d->http_probed = true;
        if (want_dns) d->dns_probed = true;
        nitems++;
    }

    if (nitems == 0) return;

    enrich_pool_t pool;
    memset(&pool, 0, sizeof(pool));
    pool.items = items;
    pool.count = nitems;
    pool.now_ms = ipc_now_ms();
    ipc_mutex_init(&pool.lock);
    oui_db_init(&pool.oui_db, NULL);

    int nworkers = (nitems < 12) ? (int)nitems : 12;
    ipc_thread_t tids[12];
    int launched = 0;
    for (int i = 0; i < nworkers; i++) {
        if (ipc_thread_create(&tids[launched], enrich_worker_fn, &pool, false)) launched++;
    }
    for (int i = 0; i < launched; i++) ipc_thread_join(tids[i]);

    oui_db_free(&pool.oui_db);
    ipc_mutex_destroy(&pool.lock);

    for (size_t i = 0; i < nitems; i++) {
        if (items[i].rtsp_ok || items[i].extra_serial[0] || items[i].extra_firmware[0] || items[i].extra_model[0]) {
            for (size_t c = 0; c < cache->count; c++) {
                ipc_device_t *d = cache->items[c];
                if (!strcmp(d->ip, items[i].ip)) {
                    if (items[i].rtsp_ok) {
                        if (d->rtsp_port <= 0) d->rtsp_port = 554;
                        if (!d->firmware[0] && items[i].rtsp_banner[0]) {
                            ipc_strlcpy(d->firmware, items[i].rtsp_banner, sizeof(d->firmware));
                        }
                    }
                    if (!d->model[0] && items[i].extra_model[0]) {
                        ipc_strlcpy(d->model, items[i].extra_model, sizeof(d->model));
                    }
                    if (!d->firmware[0] && items[i].extra_firmware[0]) {
                        ipc_strlcpy(d->firmware, items[i].extra_firmware, sizeof(d->firmware));
                    }
                    if (!d->serial[0] && items[i].extra_serial[0]) {
                        ipc_strlcpy(d->serial, items[i].extra_serial, sizeof(d->serial));
                    }
                }
            }
        }
        if (items[i].http_dev) {
            ipc_cache_observe(cache, items[i].http_dev);
        }
        if (items[i].dns_host[0]) {
            for (size_t c = 0; c < cache->count; c++) {
                ipc_device_t *d = cache->items[c];
                if (!strcmp(d->ip, items[i].ip)) {
                    if (!d->name[0]) ipc_strlcpy(d->name, items[i].dns_host, sizeof(d->name));
                    bool d_is_net = false;
                    for (size_t p = 0; p < d->protocols.count; p++) {
                        if (ipc_is_network_device_protocol(d->protocols.items[p])) d_is_net = true;
                    }
                    if ((d_is_net || !d->model[0]) && ipc_is_generic_model(d->model) &&
                        ipc_hostname_looks_like_model(items[i].dns_host)) {
                        ipc_strlcpy(d->model, items[i].dns_host, sizeof(d->model));
                    }
                }
            }
        }
    }
}
