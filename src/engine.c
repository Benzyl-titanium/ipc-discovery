/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ipc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <linux/if_packet.h>
#endif

typedef enum {
    CMD_STATUS = 0,
    CMD_SCAN,
    CMD_L3_SCAN,
    CMD_CANCEL_SCAN,
    CMD_CLEAR,
    CMD_OBSERVE_DEVICE,
    CMD_STOP
} cmd_type_t;

typedef struct cmd_node {
    cmd_type_t       type;
    /* L3 scan payload */
    char             subnet[512];
    char             gateway[46];
    bool             temp_route;
    bool             temp_ip;
    double           wait_sec;
    int              http_ports[16];
    size_t           n_http_ports;
    strvec_t         udp_targets;
    strvec_t         http_targets;
    /* Single-device observe payload */
    ipc_device_t    *observed_dev;

    /* Ref-counted sync reply */
    ipc_mutex_t      lock;
    ipc_cond_t       cond;
    bool             done;
    bool             ok;
    int              refcount;
    strbuf_t         reply_json;
    struct cmd_node *next;
} cmd_node_t;

static cmd_node_t *cmd_node_new(cmd_type_t type)
{
    cmd_node_t *n = calloc(1, sizeof(*n));
    if (!n) return NULL;
    n->type = type;
    n->refcount = 2; /* 1 caller + 1 worker */
    ipc_mutex_init(&n->lock);
    ipc_cond_init(&n->cond);
    sv_init(&n->udp_targets);
    sv_init(&n->http_targets);
    sb_init(&n->reply_json);
    return n;
}

static void cmd_node_unref(cmd_node_t *n)
{
    if (!n) return;
    ipc_mutex_lock(&n->lock);
    int left = --n->refcount;
    ipc_mutex_unlock(&n->lock);
    if (left <= 0) {
        sv_free(&n->udp_targets);
        sv_free(&n->http_targets);
        ipc_device_free(n->observed_dev);
        sb_free(&n->reply_json);
        ipc_cond_destroy(&n->cond);
        ipc_mutex_destroy(&n->lock);
        free(n);
    }
}

static void cmd_node_reply(cmd_node_t *n, bool ok, const char *json_str)
{
    ipc_mutex_lock(&n->lock);
    n->ok = ok;
    if (json_str) sb_append(&n->reply_json, json_str);
    n->done = true;
    ipc_cond_signal(&n->cond);
    ipc_mutex_unlock(&n->lock);
    cmd_node_unref(n);
}

struct ipc_engine {
    ipc_mutex_t     lock;
    ipc_mutex_t     op_lock;
    ipc_config_t    config;

    ipc_thread_t    worker;
    bool            has_worker;
    ipc_sock_t      wakeup_r;
    ipc_sock_t      wakeup_w;

    ipc_mutex_t     q_lock;
    cmd_node_t     *q_head;
    cmd_node_t     *q_tail;

    bool            running;
    bool            scanning;
    bool            user_stopped;
    uint64_t        started_at_ms;
    char            last_error[256];

    /* Live scan progress & cancel flag */
    char            scan_mode[16];
    char            scan_subnet[256];
    size_t          scan_total;
    volatile size_t scan_completed;
    volatile int    scan_cancel;

    /* Startup sync */
    ipc_mutex_t     start_lock;
    ipc_cond_t      start_cond;
    bool            start_ready;
    bool            start_ok;
    char            start_err[256];
};

static void signal_wakeup(ipc_sock_t wfd)
{
    ipc_wakeup_signal(wfd);
}

static void drain_wakeup(ipc_sock_t rfd)
{
    ipc_wakeup_drain(rfd);
}

static void service_json_unlocked(const ipc_engine_t *e, strbuf_t *sb)
{
    sb_appendf(sb, "{\"running\":%s,\"scanning\":%s,\"started_at_ms\":",
               e->running ? "true" : "false",
               e->scanning ? "true" : "false");
    if (e->started_at_ms > 0) sb_appendf(sb, "%llu", (unsigned long long)e->started_at_ms);
    else sb_append(sb, "null");
    sb_append(sb, ",\"last_error\":");
    sb_json_str(sb, e->last_error);
    sb_appendf(sb, ",\"is_root\":%s,\"platform\":\"" IPC_PLATFORM_NAME "\",\"npcap_available\":%s,\"scan_progress\":{\"active\":%s,\"mode\":",
               ipc_is_root() ? "true" : "false",
               ipc_npcap_available() ? "true" : "false",
               e->scanning ? "true" : "false");
    sb_json_str(sb, e->scan_mode);
    sb_append(sb, ",\"subnet\":");
    sb_json_str(sb, e->scan_subnet);
    size_t comp = e->scan_completed;
    if (e->scan_total > 0 && comp > e->scan_total) comp = e->scan_total;
    sb_appendf(sb, ",\"total\":%zu,\"completed\":%zu,\"cancelled\":%s},\"config\":",
               e->scan_total, comp, e->scan_cancel ? "true" : "false");
    ipc_config_to_json(&e->config, sb);
    sb_append(sb, "}");
}

static void get_service_json(ipc_engine_t *e, strbuf_t *sb)
{
    ipc_mutex_lock(&e->lock);
    service_json_unlocked(e, sb);
    ipc_mutex_unlock(&e->lock);
}

static bool apply_config_updates(const ipc_config_t *base, const jval_t *updates,
                                 ipc_config_t *out, char *err, size_t err_sz)
{
    *out = *base;
    if (!updates || updates->type != J_OBJECT) return true;

    const jval_t *v;
    if ((v = jval_get(updates, "interface")) != NULL) {
        const char *s = jval_str(v, "");
        ipc_strlcpy(out->interface, s ? s : "", sizeof(out->interface));
        ipc_trim(out->interface);
    }
    if ((v = jval_get(updates, "probe_interval")) != NULL && v->type != J_NULL) {
        bool ok = false;
        double d = jval_as_double(v, 0, &ok);
        if (!ok || d < 3.0 || d > 3600.0) {
            ipc_strlcpy(err, "probe_interval 需在 3 到 3600 秒之间", err_sz);
            return false;
        }
        out->probe_interval = d;
    }
    if ((v = jval_get(updates, "scan_wait")) != NULL && v->type != J_NULL) {
        bool ok = false;
        double d = jval_as_double(v, 0, &ok);
        if (!ok || d < 1.0 || d > 30.0) {
            ipc_strlcpy(err, "scan_wait 需在 1 到 30 秒之间", err_sz);
            return false;
        }
        out->scan_wait = d;
    }
    if ((v = jval_get(updates, "retries")) != NULL && v->type != J_NULL) {
        bool ok = false;
        int iv = jval_as_int(v, 0, &ok);
        if (!ok || iv < 1 || iv > 10) {
            ipc_strlcpy(err, "retries 需在 1 到 10 之间", err_sz);
            return false;
        }
        out->retries = iv;
    }
    if ((v = jval_get(updates, "online_window")) != NULL && v->type != J_NULL) {
        bool ok = false;
        double d = jval_as_double(v, 0, &ok);
        if (!ok || d < 5.0 || d > 86400.0) {
            ipc_strlcpy(err, "online_window 需在 5 到 86400 秒之间", err_sz);
            return false;
        }
        out->online_window = d;
    }
    if ((v = jval_get(updates, "cache_ttl")) != NULL && v->type != J_NULL) {
        bool ok = false;
        double d = jval_as_double(v, 0, &ok);
        if (!ok || d < 10.0 || d > 86400.0) {
            ipc_strlcpy(err, "cache_ttl 需在 10 到 86400 秒之间", err_sz);
            return false;
        }
        out->cache_ttl = d;
    }
    if (out->cache_ttl < out->online_window) {
        ipc_strlcpy(err, "缓存淘汰时间 (cache_ttl) 必须大于或等于在线窗口 (online_window)", err_sz);
        return false;
    }

    bool pres = false;
    if ((v = jval_get(updates, "enable_onvif")) != NULL) {
        bool b = jval_as_bool(v, true, &pres);
        if (pres) out->no_onvif = !b;
    }
    if ((v = jval_get(updates, "enable_uniview")) != NULL) {
        bool b = jval_as_bool(v, true, &pres);
        if (pres) out->no_uniview = !b;
    }
    if ((v = jval_get(updates, "enable_sadp")) != NULL) {
        bool b = jval_as_bool(v, true, &pres);
        if (pres) out->no_sadp = !b;
    }
    if ((v = jval_get(updates, "enable_dahua")) != NULL) {
        bool b = jval_as_bool(v, true, &pres);
        if (pres) out->no_dahua = !b;
    }
    if ((v = jval_get(updates, "enable_xiongmai")) != NULL) {
        bool b = jval_as_bool(v, true, &pres);
        if (pres) out->no_xiongmai = !b;
    }
    if ((v = jval_get(updates, "enable_tiandy")) != NULL) {
        bool b = jval_as_bool(v, true, &pres);
        if (pres) out->no_tiandy = !b;
    }
    if ((v = jval_get(updates, "directed_broadcast")) != NULL) {
        bool b = jval_as_bool(v, true, &pres);
        if (pres) out->no_directed_broadcast = !b;
    }

    if (out->no_onvif && out->no_sadp && out->no_dahua && out->no_xiongmai && out->no_tiandy) {
        ipc_strlcpy(err, "不能同时禁用所有主动发现协议 (ONVIF / SADP / Dahua / Xiongmai / Tiandy)", err_sz);
        return false;
    }
    return true;
}

/* ---------------- L3 HTTP Background Thread State ---------------- */

typedef struct {
    strvec_t        targets;
    char            local_ip[46];
    strvec_t        skip_ips;
    int             ports[16];
    size_t          nports;
    volatile int   *cancel_flag;
    volatile size_t *done_counter;
    ipc_device_t  **devices;
    size_t          count;
    bool            done;
    ipc_sock_t      wakeup_w;
    ipc_mutex_t     lock;
    ipc_thread_t    tid;
    bool            started;
} l3_http_job_t;

static void *l3_http_job_fn(void *arg)
{
    l3_http_job_t *job = (l3_http_job_t *)arg;
    ipc_device_t **found = calloc(MAX_L3_TARGET_IPS, sizeof(ipc_device_t *));
    size_t n = 0;
    if (found) {
        n = ipc_probe_l3_http_targets(&job->targets, job->local_ip, &job->skip_ips,
                                      job->nports > 0 ? job->ports : NULL, job->nports,
                                      job->cancel_flag, job->done_counter,
                                      found, MAX_L3_TARGET_IPS, 24);
    }
    ipc_mutex_lock(&job->lock);
    job->devices = found;
    job->count = n;
    job->done = true;
    ipc_sock_t wfd = job->wakeup_w;
    ipc_mutex_unlock(&job->lock);
    signal_wakeup(wfd);
    return NULL;
}

/* ---------------- Socket Draining Helper ---------------- */

static void drain_socket(const ipc_sock_entry_t *entry, const ipc_iface_t *iface,
                         uint8_t *pkt_buf, ipc_cache_t *cache, const strvec_t *self_ips,
                         ipc_stats_t *stats, strvec_t *warnings)
{
    (void)iface;
    for (int pkt = 0; pkt < MAX_SOCKET_DRAIN; pkt++) {
        struct sockaddr_storage ss;
        socklen_t slen = sizeof(ss);
        ptrdiff_t n = ipc_recvfrom_data(entry->fd, pkt_buf, 65535, (struct sockaddr *)&ss, &slen);
        if (n < 0) {
            int e = ipc_sock_errno();
            if (ipc_sock_is_wouldblock(e) || ipc_sock_is_eintr(e)) break;
            char ebuf[128], msg[192];
            snprintf(msg, sizeof(msg), "receive failed on %s: %s", entry->name,
                     ipc_sock_strerror(e, ebuf, sizeof(ebuf)));
            ipc_warning_once(warnings, msg);
            break;
        }
        if (n == 0) break;
        pkt_buf[n] = '\0';

        uint64_t now_ms = ipc_now_ms();
#ifdef __linux__
        if (entry->is_layer2) {
            struct sockaddr_ll *sll = (struct sockaddr_ll *)&ss;
            if (sll->sll_pkttype == PACKET_OUTGOING) continue;
            const char *l2p = NULL;
            ipc_device_t *dev = ipc_parse_layer2_frame(pkt_buf, (size_t)n, now_ms, &l2p);
            if (!dev) continue;
            if (iface->mac[0] && !strcmp(dev->mac, iface->mac)) {
                ipc_device_free(dev);
                continue;
            }
            if (self_ips && dev->ip[0] && sv_contains(self_ips, dev->ip)) {
                ipc_device_free(dev);
                continue;
            }
            if (l2p && !strcmp(l2p, "dhcp")) stats->dhcp_packets++;
            else if (l2p && !strcmp(l2p, "hikvision-csadp")) stats->datagrams_received++;
            else stats->arp_packets++;
            ipc_cache_observe(cache, dev);
            continue;
        }
#endif

        char src_ip[46] = "";
        if (ss.ss_family == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
            inet_ntop(AF_INET, &sin->sin_addr, src_ip, sizeof(src_ip));
        } else if (ss.ss_family == AF_INET6) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
            inet_ntop(AF_INET6, &sin6->sin6_addr, src_ip, sizeof(src_ip));
        }
        if (src_ip[0] && ((iface->address[0] && !strcmp(src_ip, iface->address)) ||
                          (self_ips && sv_contains(self_ips, src_ip)))) {
            continue;
        }
        stats->datagrams_received++;
        ipc_device_t *parsed[16];
        size_t cnt = ipc_parse_udp_payload(pkt_buf, (size_t)n, src_ip, now_ms, parsed, 16);
        if (cnt == 0) {
            stats->datagrams_ignored++;
            continue;
        }
        for (size_t i = 0; i < cnt; i++) {
            if (self_ips && parsed[i]->ip[0] && sv_contains(self_ips, parsed[i]->ip)) {
                ipc_device_free(parsed[i]);
            } else {
                ipc_cache_observe(cache, parsed[i]);
            }
        }
    }
}

static void drain_pcap_l2(void *pcap_handle, const ipc_iface_t *iface, uint8_t *pkt_buf,
                          ipc_cache_t *cache, const strvec_t *self_ips, ipc_stats_t *stats)
{
    if (!pcap_handle) return;
    for (int pkt = 0; pkt < MAX_SOCKET_DRAIN; pkt++) {
        int n = ipc_pcap_recv_frame(pcap_handle, pkt_buf, 65535);
        if (n <= 0) break;
        if (n < 14) continue;
        if (iface->mac[0]) {
            char smac[18];
            ipc_format_mac_bytes(pkt_buf + 6, smac);
            if (!strcmp(smac, iface->mac)) continue;
        }
        uint64_t now_ms = ipc_now_ms();
        const char *l2p = NULL;
        ipc_device_t *dev = ipc_parse_layer2_frame(pkt_buf, (size_t)n, now_ms, &l2p);
        if (!dev) continue;
        if (iface->mac[0] && !strcmp(dev->mac, iface->mac)) {
            ipc_device_free(dev);
            continue;
        }
        if (self_ips && dev->ip[0] && sv_contains(self_ips, dev->ip)) {
            ipc_device_free(dev);
            continue;
        }
        if (l2p && !strcmp(l2p, "dhcp")) stats->dhcp_packets++;
        else if (l2p && !strcmp(l2p, "hikvision-csadp")) stats->datagrams_received++;
        else stats->arp_packets++;
        ipc_cache_observe(cache, dev);
    }
}

static void absorb_proc_arp(const ipc_iface_t *iface, ipc_sock_t l2_fd,
                            uint64_t min_seen_ms, bool send_verify,
                            const strvec_t *self_ips, ipc_cache_t *cache, ipc_stats_t *stats)
{
    bool has_l2 = IPC_SOCK_VALID(l2_fd);
    ipc_device_t *arp_list[512];
    strvec_t stale_ips;
    sv_init(&stale_ips);

    size_t n = ipc_read_kernel_neighbors(iface->name, iface->mac, arp_list, 512,
                                         ipc_now_ms(), min_seen_ms, cache->cache_ttl_ms,
                                         !has_l2, has_l2 ? &stale_ips : NULL);
    for (size_t i = 0; i < n; i++) {
        if (self_ips && arp_list[i]->ip[0] && sv_contains(self_ips, arp_list[i]->ip)) {
            ipc_device_free(arp_list[i]);
            continue;
        }
        if (!has_l2) stats->arp_packets++;
        ipc_cache_observe(cache, arp_list[i]);
    }

    if (has_l2 && send_verify) {
        for (size_t i = 0; i < cache->count; i++) {
            if (cache->items[i]->ip[0]) sv_add_unique(&stale_ips, cache->items[i]->ip);
        }
        if (stale_ips.count > 0) {
            ipc_send_arp_verify(l2_fd, iface, &stale_ips);
        }
    }
    sv_free(&stale_ips);
}

/* ---------------- L3 Temp-IP UDP Socket Helpers ---------------- */

#define MAX_L3_TEMP_SOCKS 8

typedef struct {
    ipc_sock_entry_t entries[MAX_L3_TEMP_SOCKS];
    ipc_sock_t       fds[MAX_L3_TEMP_SOCKS];
    strvec_t         ips;
    strvec_t         bcasts;
    size_t           count;
} l3_temp_sockset_t;

static void l3_temp_sockset_init(l3_temp_sockset_t *s)
{
    memset(s, 0, sizeof(*s));
    for (size_t i = 0; i < MAX_L3_TEMP_SOCKS; i++) {
        s->entries[i].fd = IPC_INVALID_SOCK;
        s->fds[i] = IPC_INVALID_SOCK;
    }
    sv_init(&s->ips);
    sv_init(&s->bcasts);
}

static void l3_temp_sockset_close(l3_temp_sockset_t *s)
{
    for (size_t i = 0; i < s->count; i++) {
        if (IPC_SOCK_VALID(s->fds[i])) {
            ipc_close_sock(s->fds[i]);
            s->fds[i] = IPC_INVALID_SOCK;
            s->entries[i].fd = IPC_INVALID_SOCK;
        }
    }
    s->count = 0;
    sv_free(&s->ips);
    sv_free(&s->bcasts);
}

static ipc_sock_t open_l3_temp_udp_socket(const char *iface_name, const char *temp_ip)
{
    if (!temp_ip || !*temp_ip) return IPC_INVALID_SOCK;
    struct in_addr addr;
    if (inet_pton(AF_INET, temp_ip, &addr) != 1) return IPC_INVALID_SOCK;

    ipc_sock_t fd = (ipc_sock_t)socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (!IPC_SOCK_VALID(fd)) return IPC_INVALID_SOCK;
    ipc_sock_disable_udp_connreset(fd);

    int one = 1;
    ipc_setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    int buf_sz = 512 * 1024;
    ipc_setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    ipc_setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
#if defined(SO_BINDTODEVICE) && !defined(_WIN32)
    if (iface_name && *iface_name) {
        setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface_name, (socklen_t)(strlen(iface_name) + 1));
    }
#else
    (void)iface_name;
#endif
    ipc_setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &addr, sizeof(addr));
#ifdef _WIN32
    DWORD ttl = 1, loop = 0;
#else
    unsigned char ttl = 1, loop = 0;
#endif
    ipc_setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
    ipc_setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr = addr;
    sa.sin_port = 0;
    if (bind((SOCKET_CAST)fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        ipc_sleep_ms(30);
        if (bind((SOCKET_CAST)fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
            ipc_close_sock(fd);
            return IPC_INVALID_SOCK;
        }
    }
    ipc_sock_set_nonblock(fd);
    ipc_sock_set_cloexec(fd);
    return fd;
}

static void l3_temp_sockset_open(l3_temp_sockset_t *s, const char *iface_name,
                                 const strvec_t *temp_ips, const char *subnet_spec)
{
    l3_temp_sockset_close(s);
    if (!temp_ips || temp_ips->count == 0) return;
    if (subnet_spec && *subnet_spec) ipc_extract_subnet_broadcasts(subnet_spec, &s->bcasts);
    for (size_t i = 0; i < temp_ips->count && s->count < MAX_L3_TEMP_SOCKS; i++) {
        ipc_sock_t fd = open_l3_temp_udp_socket(iface_name, temp_ips->items[i]);
        if (!IPC_SOCK_VALID(fd)) continue;
        size_t idx = s->count++;
        s->fds[idx] = fd;
        s->entries[idx].fd = fd;
        snprintf(s->entries[idx].name, sizeof(s->entries[idx].name), "l3-temp-%zu", idx);
        s->entries[idx].is_layer2 = false;
        sv_add_unique(&s->ips, temp_ips->items[i]);
    }
}

static uint64_t l3_temp_send_bcast_round(const l3_temp_sockset_t *s, const ipc_probes_t *probes,
                                         const ipc_config_t *cfg, strvec_t *warnings)
{
    uint64_t sent = 0;
    for (size_t i = 0; i < s->count; i++) {
        ipc_sock_t fd = s->fds[i];
        if (!IPC_SOCK_VALID(fd)) continue;
        uint32_t su = 0;
        bool has_su = (i < s->ips.count && ipc_parse_ipv4_u32(s->ips.items[i], &su));

        /* Find matching directed subnet broadcast(s) for this temp IP */
        const char *match_bcast = NULL;
        for (size_t b = 0; b < s->bcasts.count; b++) {
            uint32_t bu = 0;
            if (has_su && ipc_parse_ipv4_u32(s->bcasts.items[b], &bu) &&
                ((bu & 0xFFFFFF00U) == (su & 0xFFFFFF00U) ||
                 (bu & 0xFFFFFC00U) == (su & 0xFFFFFC00U))) {
                match_bcast = s->bcasts.items[b];
                break;
            }
        }
        if (!match_bcast && s->count == 1 && s->bcasts.count == 1) {
            match_bcast = s->bcasts.items[0];
        }

        if (!cfg->no_onvif) {
            sent += (uint64_t)ipc_sendto_nb(fd, probes->onvif, probes->onvif_len,
                                            WS_DISCOVERY_GROUP, WS_DISCOVERY_PORT,
                                            "L3 temp ONVIF multicast", warnings);
            if (!cfg->no_uniview) {
                sent += (uint64_t)ipc_sendto_nb(fd, probes->uniview, probes->uniview_len,
                                                "255.255.255.255", WS_DISCOVERY_PORT,
                                                "L3 temp Uniview broadcast", warnings);
                if (match_bcast && !cfg->no_directed_broadcast) {
                    sent += (uint64_t)ipc_sendto_nb(fd, probes->uniview, probes->uniview_len,
                                                    match_bcast, WS_DISCOVERY_PORT,
                                                    "L3 temp Uniview directed broadcast", warnings);
                }
            }
        }
        if (!cfg->no_sadp) {
            sent += (uint64_t)ipc_sendto_nb(fd, probes->sadp_unicast, probes->sadp_unicast_len,
                                            WS_DISCOVERY_GROUP, SADP_PORT,
                                            "L3 temp SADP multicast", warnings);
            sent += (uint64_t)ipc_sendto_nb(fd, probes->sadp, probes->sadp_len,
                                            WS_DISCOVERY_GROUP, SADP_PORT,
                                            "L3 temp SADP multicast", warnings);
        }
        if (!cfg->no_dahua) {
            sent += (uint64_t)ipc_sendto_nb(fd, probes->dvrip, probes->dvrip_len,
                                            "255.255.255.255", DAHUA_DVRIP_PORT,
                                            "L3 temp DVRIP broadcast", warnings);
            sent += (uint64_t)ipc_sendto_nb(fd, probes->dhip, probes->dhip_len,
                                            DAHUA_DHIP_GROUP, 37810,
                                            "L3 temp DHIP multicast", warnings);
            sent += (uint64_t)ipc_sendto_nb(fd, probes->dhip, probes->dhip_len,
                                            "255.255.255.255", 37810,
                                            "L3 temp DHIP broadcast", warnings);
            if (probes->dhip_bcast_len > 0) {
                sent += (uint64_t)ipc_sendto_nb(fd, probes->dhip_bcast, probes->dhip_bcast_len,
                                                DAHUA_DHIP_GROUP, 37810,
                                                "L3 temp DHIP multicast (uni=0)", warnings);
                sent += (uint64_t)ipc_sendto_nb(fd, probes->dhip_bcast, probes->dhip_bcast_len,
                                                "255.255.255.255", 37810,
                                                "L3 temp DHIP broadcast (uni=0)", warnings);
            }
            if (match_bcast && !cfg->no_directed_broadcast) {
                sent += (uint64_t)ipc_sendto_nb(fd, probes->dvrip, probes->dvrip_len,
                                                match_bcast, DAHUA_DVRIP_PORT,
                                                "L3 temp DVRIP directed broadcast", warnings);
                sent += (uint64_t)ipc_sendto_nb(fd, probes->dhip, probes->dhip_len,
                                                match_bcast, 37810,
                                                "L3 temp DHIP directed broadcast", warnings);
                if (probes->dhip_bcast_len > 0) {
                    sent += (uint64_t)ipc_sendto_nb(fd, probes->dhip_bcast, probes->dhip_bcast_len,
                                                    match_bcast, 37810,
                                                    "L3 temp DHIP directed broadcast (uni=0)", warnings);
                }
            }
        }
        if (!cfg->no_xiongmai) {
            sent += (uint64_t)ipc_sendto_nb(fd, probes->xiongmai, probes->xiongmai_len,
                                            "255.255.255.255", XIONGMAI_PORT,
                                            "L3 temp Xiongmai broadcast", warnings);
            if (match_bcast && !cfg->no_directed_broadcast) {
                sent += (uint64_t)ipc_sendto_nb(fd, probes->xiongmai, probes->xiongmai_len,
                                                match_bcast, XIONGMAI_PORT,
                                                "L3 temp Xiongmai directed broadcast", warnings);
            }
        }
        if (!cfg->no_tiandy && probes->tiandy_len > 0) {
            sent += (uint64_t)ipc_sendto_nb(fd, probes->tiandy, probes->tiandy_len,
                                            TIANDY_NVSS_GROUP, TIANDY_NVSS_PORT,
                                            "L3 temp Tiandy multicast", warnings);
            sent += (uint64_t)ipc_sendto_nb(fd, probes->tiandy, probes->tiandy_len,
                                            WS_DISCOVERY_GROUP, TIANDY_NVSS_PORT,
                                            "L3 temp Tiandy multicast", warnings);
            sent += (uint64_t)ipc_sendto_nb(fd, probes->tiandy, probes->tiandy_len,
                                            "255.255.255.255", TIANDY_NVSS_PORT,
                                            "L3 temp Tiandy broadcast", warnings);
            if (match_bcast && !cfg->no_directed_broadcast) {
                sent += (uint64_t)ipc_sendto_nb(fd, probes->tiandy, probes->tiandy_len,
                                                match_bcast, TIANDY_NVSS_PORT,
                                                "L3 temp Tiandy directed broadcast", warnings);
            }
        }
        if (probes->escp_len > 0) {
            sent += (uint64_t)ipc_sendto_nb(fd, probes->escp, probes->escp_len,
                                            "255.255.255.255", TPLINK_ESCP_PORT,
                                            "L3 temp ESCP broadcast", warnings);
            if (match_bcast && !cfg->no_directed_broadcast) {
                sent += (uint64_t)ipc_sendto_nb(fd, probes->escp, probes->escp_len,
                                                match_bcast, TPLINK_ESCP_PORT,
                                                "L3 temp ESCP directed broadcast", warnings);
            }
        }
    }
    return sent;
}

/* ---------------- Worker Event Loop ---------------- */

typedef struct {
    ipc_engine_t *eng;
    ipc_config_t  cfg;
    ipc_sock_t    wakeup_r;
    ipc_sock_t    wakeup_w;
} worker_arg_t;

static void *worker_thread_fn(void *arg)
{
    worker_arg_t *wa = (worker_arg_t *)arg;
    ipc_engine_t *eng = wa->eng;
    ipc_config_t cfg = wa->cfg;
    ipc_sock_t wakeup_r = wa->wakeup_r;
    ipc_sock_t wakeup_w = wa->wakeup_w;
    free(wa);

    ipc_iface_t iface;
    ipc_sockset_t socks;
    strvec_t warnings;
    sv_init(&warnings);
    char err[256] = "";

    ipc_lock_t lock_fd = ipc_acquire_lock(err, sizeof(err));
    bool opened = false;
    if (lock_fd != IPC_INVALID_LOCK) {
        opened = ipc_open_sockets(&cfg, &iface, &socks, &warnings, err, sizeof(err));
    }

    if (lock_fd == IPC_INVALID_LOCK || !opened) {
        if (lock_fd != IPC_INVALID_LOCK) ipc_release_lock(lock_fd);
        sv_free(&warnings);
        ipc_mutex_lock(&eng->start_lock);
        eng->start_ok = false;
        ipc_strlcpy(eng->start_err, err[0] ? err : "启动发现引擎失败", sizeof(eng->start_err));
        eng->start_ready = true;
        ipc_cond_signal(&eng->start_cond);
        ipc_mutex_unlock(&eng->start_lock);
        return NULL;
    }

    ipc_mutex_lock(&eng->start_lock);
    eng->start_ok = true;
    eng->start_ready = true;
    ipc_cond_signal(&eng->start_cond);
    ipc_mutex_unlock(&eng->start_lock);

    uint8_t *pkt_buf = malloc(65536);
    if (!pkt_buf) {
        ipc_close_sockets(&socks);
        ipc_release_lock(lock_fd);
        sv_free(&warnings);
        return NULL;
    }

    ipc_stats_t stats = {0};
    ipc_stats_t zero_stats = {0};
    ipc_cache_t cache;
    ipc_cache_init(&cache, cfg.online_window, cfg.cache_ttl, (size_t)cfg.max_entries, cfg.oui_file);

    cmd_node_t *pending_scans[32];
    size_t pending_scan_cnt = 0;

    bool scan_active = false;
    uint64_t scan_deadline = 0;
    uint64_t scan_next_send = 0;
    int scan_rounds_left = 0;
    ipc_probes_t scan_probes;
    ipc_stats_t scan_baseline = {0};
    uint64_t scan_started_mono = 0;
    uint64_t scan_started_wall = 0;

    bool is_l3_scan = false;
    strvec_t l3_targets;
    sv_init(&l3_targets);
    size_t l3_index = 0;
    int l3_host_count = 0;
    uint64_t l3_next_send = 0;
    char l3_subnet_label[512] = "";
    temp_route_mgr_t *l3_route_mgr = NULL;
    l3_http_job_t *l3_http_job = NULL;
    strvec_t l3_self_ips;
    sv_init(&l3_self_ips);
    l3_temp_sockset_t l3_temp_socks;
    l3_temp_sockset_init(&l3_temp_socks);
    int l3_bcast_rounds_left = 0;
    uint64_t l3_bcast_next = 0;

    uint64_t next_periodic = ipc_mono_ms();
    uint64_t next_enrich = 0;
    uint64_t cleared_at_ms = 0;
    bool stop_flag = false;

    while (!stop_flag) {
        uint64_t now = ipc_mono_ms();
        ipc_cache_prune(&cache, ipc_now_ms());

        if (scan_active) {
            bool cancelled = (eng->scan_cancel != 0);
            if (!cancelled && scan_rounds_left > 0 && now >= scan_next_send) {
                stats.probes_sent += ipc_send_round(&socks, &scan_probes, &iface, &cfg, &warnings);
                scan_rounds_left--;
                scan_next_send = now + (uint64_t)(cfg.retry_interval * 1000.0);
                continue;
            }
            if (!cancelled && is_l3_scan && l3_bcast_rounds_left > 0 && now >= l3_bcast_next) {
                stats.probes_sent += l3_temp_send_bcast_round(&l3_temp_socks, &scan_probes, &cfg, &warnings);
                l3_bcast_rounds_left--;
                l3_bcast_next = now + 700;
                continue;
            }
            if (!cancelled && is_l3_scan && l3_index < l3_targets.count && now >= l3_next_send) {
                stats.probes_sent += ipc_send_l3_unicast_batch(
                    &socks, &scan_probes, &l3_targets, l3_index, L3_BATCH_HOSTS,
                    iface.address, &l3_self_ips,
                    l3_temp_socks.fds, &l3_temp_socks.ips, l3_temp_socks.count,
                    &cfg, &warnings);
                l3_index += L3_BATCH_HOSTS;
                if (l3_index > l3_targets.count) l3_index = l3_targets.count;
                l3_next_send = now + L3_BATCH_INTERVAL_MS;
                continue;
            }
            bool http_done = true;
            if (l3_http_job) {
                ipc_mutex_lock(&l3_http_job->lock);
                http_done = l3_http_job->done;
                ipc_mutex_unlock(&l3_http_job->lock);
            }
            if ((cancelled || (now >= scan_deadline && (!is_l3_scan || l3_index >= l3_targets.count))) && http_done) {
                if (l3_http_job) {
                    if (l3_http_job->started) ipc_thread_join(l3_http_job->tid);
                    for (size_t i = 0; i < l3_http_job->count; i++) {
                        ipc_device_t *hd = l3_http_job->devices[i];
                        if (!hd) continue;
                        if (sv_contains(&l3_self_ips, hd->ip)) ipc_device_free(hd);
                        else {
                            stats.datagrams_received++;
                            ipc_cache_observe(&cache, hd);
                        }
                    }
                    free(l3_http_job->devices);
                    sv_free(&l3_http_job->targets);
                    sv_free(&l3_http_job->skip_ips);
                    ipc_mutex_destroy(&l3_http_job->lock);
                    free(l3_http_job);
                    l3_http_job = NULL;
                }

                absorb_proc_arp(&iface, socks.layer2_fd, cleared_at_ms, false, &l3_self_ips, &cache, &stats);
                if (!cancelled) {
                    ipc_enrich_lan_devices(&cache, iface.address, &l3_self_ips);
                }

                l3_temp_sockset_close(&l3_temp_socks);
                l3_bcast_rounds_left = 0;

                strvec_t applied_routes;
                sv_init(&applied_routes);
                if (l3_route_mgr) {
                    sv_copy(&applied_routes, &l3_route_mgr->applied_items);
                    temp_route_free(l3_route_mgr);
                    free(l3_route_mgr);
                    l3_route_mgr = NULL;
                }

                ipc_mutex_lock(&eng->lock);
                eng->scanning = false;
                eng->scan_mode[0] = '\0';
                eng->scan_subnet[0] = '\0';
                eng->scan_total = 0;
                eng->scan_completed = 0;
                eng->scan_cancel = 0;
                strbuf_t svc_sb;
                sb_init(&svc_sb);
                service_json_unlocked(eng, &svc_sb);
                ipc_mutex_unlock(&eng->lock);

                strbuf_t res_sb;
                sb_init(&res_sb);
                ipc_build_result_json(&cache, &iface, &warnings, &stats, &scan_baseline,
                                      scan_started_mono, scan_started_wall,
                                      is_l3_scan ? 1 : cfg.retries,
                                      is_l3_scan ? l3_subnet_label : NULL,
                                      l3_host_count,
                                      applied_routes.count > 0 ? &applied_routes : NULL,
                                      &stats, -1, svc_sb.data, &res_sb);
                sb_free(&svc_sb);
                sv_free(&applied_routes);

                for (size_t i = 0; i < pending_scan_cnt; i++) {
                    cmd_node_reply(pending_scans[i], true, res_sb.data);
                }
                pending_scan_cnt = 0;
                sb_free(&res_sb);

                scan_active = false;
                is_l3_scan = false;
                sv_free(&l3_targets);
                sv_free(&l3_self_ips);
                l3_index = 0;
                l3_host_count = 0;
                l3_subnet_label[0] = '\0';
                next_periodic = ipc_mono_ms() + (uint64_t)(cfg.probe_interval * 1000.0);
                continue;
            }
        } else if (now >= next_periodic) {
            ipc_probes_t p;
            ipc_build_probes(&p);
            stats.probes_sent += ipc_send_round(&socks, &p, &iface, &cfg, &warnings);
            absorb_proc_arp(&iface, socks.layer2_fd, cleared_at_ms, true, NULL, &cache, &stats);
            next_periodic = now + (uint64_t)(cfg.probe_interval * 1000.0);
            next_enrich = now + 1500;
        } else if (next_enrich > 0 && now >= next_enrich) {
            next_enrich = 0;
            ipc_enrich_lan_devices(&cache, iface.address, NULL);
        }

        uint64_t wake_at = now + 1000;
        if (scan_active) {
            if (scan_deadline < wake_at) wake_at = scan_deadline;
            if (scan_rounds_left > 0 && scan_next_send < wake_at) wake_at = scan_next_send;
            if (is_l3_scan && l3_bcast_rounds_left > 0 && l3_bcast_next < wake_at)
                wake_at = l3_bcast_next;
            if (is_l3_scan && l3_index < l3_targets.count && l3_next_send < wake_at)
                wake_at = l3_next_send;
        } else {
            if (next_periodic < wake_at) wake_at = next_periodic;
            if (next_enrich > 0 && next_enrich < wake_at) wake_at = next_enrich;
        }

        ipc_pollfd_t pfds[MAX_SOCKETS + MAX_L3_TEMP_SOCKS + 1];
        ipc_nfds_t nfds = 0;
        for (size_t i = 0; i < socks.count; i++) {
            pfds[nfds].fd = (SOCKET_CAST)socks.entries[i].fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        ipc_nfds_t l3_pfd_start = nfds;
        for (size_t i = 0; i < l3_temp_socks.count; i++) {
            pfds[nfds].fd = (SOCKET_CAST)l3_temp_socks.fds[i];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        ipc_nfds_t wake_idx = nfds;
        pfds[nfds].fd = (SOCKET_CAST)wakeup_r;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        uint64_t cur = ipc_mono_ms();
        int timeout_ms = (wake_at > cur) ? (int)(wake_at - cur) : 0;
        if (socks.pcap_handle) {
            int cap = scan_active ? 20 : 250;
            if (timeout_ms > cap) timeout_ms = cap;
        }
        int rc = ipc_poll(pfds, nfds, timeout_ms);
        if (rc < 0) {
            if (ipc_sock_is_eintr(ipc_sock_errno())) continue;
            break;
        }
        if (socks.pcap_handle) {
            drain_pcap_l2(socks.pcap_handle, &iface, pkt_buf, &cache, &l3_self_ips, &stats);
        }
        if (rc == 0) continue;

        /* Handle commands */
        if (pfds[wake_idx].revents & POLLIN) {
            drain_wakeup(wakeup_r);
            for (;;) {
                ipc_mutex_lock(&eng->q_lock);
                cmd_node_t *cmd = eng->q_head;
                if (cmd) {
                    eng->q_head = cmd->next;
                    if (!eng->q_head) eng->q_tail = NULL;
                }
                ipc_mutex_unlock(&eng->q_lock);
                if (!cmd) break;

                if (cmd->type == CMD_STOP) {
                    eng->scan_cancel = 1;
                    stop_flag = true;
                    cmd_node_reply(cmd, true, "{\"ok\":true}");
                    break;
                } else if (cmd->type == CMD_CANCEL_SCAN) {
                    eng->scan_cancel = 1;
                    strbuf_t svc_sb, res_sb;
                    sb_init(&svc_sb); sb_init(&res_sb);
                    get_service_json(eng, &svc_sb);
                    sb_append(&res_sb, "{\"ok\":true,\"cancelled\":true,\"service\":");
                    sb_append(&res_sb, svc_sb.data);
                    sb_append(&res_sb, "}");
                    cmd_node_reply(cmd, true, res_sb.data);
                    sb_free(&svc_sb); sb_free(&res_sb);
                } else if (cmd->type == CMD_STATUS) {
                    strbuf_t svc_sb, res_sb;
                    sb_init(&svc_sb); sb_init(&res_sb);
                    get_service_json(eng, &svc_sb);
                    ipc_build_result_json(&cache, &iface, &warnings, &stats, &zero_stats,
                                          0, 0, 0, NULL, 0, NULL, &stats, -1, svc_sb.data, &res_sb);
                    cmd_node_reply(cmd, true, res_sb.data);
                    sb_free(&svc_sb); sb_free(&res_sb);
                } else if (cmd->type == CMD_OBSERVE_DEVICE) {
                    if (cmd->observed_dev) {
                        stats.datagrams_received++;
                        ipc_cache_observe(&cache, cmd->observed_dev);
                        cmd->observed_dev = NULL;
                    }
                    strbuf_t svc_sb, res_sb;
                    sb_init(&svc_sb); sb_init(&res_sb);
                    get_service_json(eng, &svc_sb);
                    ipc_build_result_json(&cache, &iface, &warnings, &stats, &zero_stats,
                                          0, 0, 0, NULL, 0, NULL, &stats, -1, svc_sb.data, &res_sb);
                    cmd_node_reply(cmd, true, res_sb.data);
                    sb_free(&svc_sb); sb_free(&res_sb);
                } else if (cmd->type == CMD_CLEAR) {
                    size_t cleared = ipc_cache_clear(&cache);
                    cleared_at_ms = ipc_now_ms();
                    next_periodic = ipc_mono_ms() + (uint64_t)(cfg.probe_interval * 1000.0);
                    strbuf_t svc_sb, res_sb;
                    sb_init(&svc_sb); sb_init(&res_sb);
                    get_service_json(eng, &svc_sb);
                    ipc_build_result_json(&cache, &iface, &warnings, &stats, &zero_stats,
                                          0, 0, 0, NULL, 0, NULL, &stats, (int)cleared, svc_sb.data, &res_sb);
                    cmd_node_reply(cmd, true, res_sb.data);
                    sb_free(&svc_sb); sb_free(&res_sb);
                } else if (cmd->type == CMD_SCAN) {
                    if (pending_scan_cnt < 32) {
                        pending_scans[pending_scan_cnt++] = cmd;
                    } else {
                        strbuf_t esb; sb_init(&esb);
                        ipc_error_json("扫描队列已满", NULL, &esb);
                        cmd_node_reply(cmd, false, esb.data);
                        sb_free(&esb);
                        continue;
                    }
                    if (!scan_active) {
                        ipc_mutex_lock(&eng->lock);
                        eng->scanning = true;
                        ipc_strlcpy(eng->scan_mode, "l2", sizeof(eng->scan_mode));
                        eng->scan_subnet[0] = '\0';
                        eng->scan_total = 0;
                        eng->scan_completed = 0;
                        eng->scan_cancel = 0;
                        ipc_mutex_unlock(&eng->lock);
                        scan_active = true;
                        is_l3_scan = false;
                        scan_started_mono = ipc_mono_ms();
                        scan_started_wall = ipc_now_ms();
                        scan_deadline = scan_started_mono + (uint64_t)(cfg.scan_wait * 1000.0);
                        scan_next_send = scan_started_mono;
                        scan_rounds_left = cfg.retries;
                        ipc_build_probes(&scan_probes);
                        scan_baseline = stats;
                        absorb_proc_arp(&iface, socks.layer2_fd, cleared_at_ms, true, NULL, &cache, &stats);
                    }
                } else if (cmd->type == CMD_L3_SCAN) {
                    if (scan_active) {
                        strbuf_t svc_sb, esb;
                        sb_init(&svc_sb); sb_init(&esb);
                        get_service_json(eng, &svc_sb);
                        ipc_error_json("当前已有扫描任务正在进行，请稍候再试", svc_sb.data, &esb);
                        cmd_node_reply(cmd, false, esb.data);
                        sb_free(&svc_sb); sb_free(&esb);
                        continue;
                    }
                    ipc_mutex_lock(&eng->lock);
                    eng->scanning = true;
                    ipc_strlcpy(eng->scan_mode, "l3", sizeof(eng->scan_mode));
                    ipc_strlcpy(eng->scan_subnet, cmd->subnet, sizeof(eng->scan_subnet));
                    eng->scan_total = cmd->http_targets.count;
                    eng->scan_completed = 0;
                    eng->scan_cancel = 0;
                    ipc_mutex_unlock(&eng->lock);

                    sv_free(&l3_self_ips);
                    if (cmd->temp_route && cmd->subnet[0]) {
                        l3_route_mgr = calloc(1, sizeof(*l3_route_mgr));
                        if (l3_route_mgr) {
                            temp_route_init(l3_route_mgr, &iface, cmd->subnet, cmd->gateway, cmd->temp_ip);
                            char rerr[256] = "";
                            if (!temp_route_setup(l3_route_mgr, &warnings, rerr, sizeof(rerr))) {
                                temp_route_free(l3_route_mgr);
                                free(l3_route_mgr);
                                l3_route_mgr = NULL;
                                ipc_mutex_lock(&eng->lock);
                                eng->scanning = false;
                                ipc_mutex_unlock(&eng->lock);
                                strbuf_t svc_sb, esb;
                                sb_init(&svc_sb); sb_init(&esb);
                                get_service_json(eng, &svc_sb);
                                ipc_error_json(rerr, svc_sb.data, &esb);
                                cmd_node_reply(cmd, false, esb.data);
                                sb_free(&svc_sb); sb_free(&esb);
                                continue;
                            }
                            sv_copy(&l3_self_ips, &l3_route_mgr->temp_ips);
                        }
                    }

                    /* Fast raw L2 ARP sweep for same-wire L3 scans: discovers all live hosts
                     * without flooding the kernel ARP table with hundreds of FAILED entries. */
                    strvec_t arp_alive;
                    sv_init(&arp_alive);
                    bool arp_swept = false;
                    if (!cmd->gateway[0] && l3_self_ips.count > 0 && iface.mac[0]) {
                        ipc_device_t **arp_devs = calloc(MAX_L3_TARGET_IPS, sizeof(ipc_device_t *));
                        if (arp_devs) {
                            size_t arp_cnt = 0;
                            arp_swept = ipc_arp_sweep_targets(iface.name, &l3_self_ips, iface.mac,
                                                              &cmd->http_targets, &eng->scan_cancel,
                                                              arp_devs, MAX_L3_TARGET_IPS, &arp_cnt);
                            for (size_t i = 0; i < arp_cnt; i++) {
                                if (!arp_devs[i]) continue;
                                if (sv_contains(&l3_self_ips, arp_devs[i]->ip) ||
                                    (iface.address[0] && !strcmp(arp_devs[i]->ip, iface.address))) {
                                    ipc_device_free(arp_devs[i]);
                                } else {
                                    sv_add_unique(&arp_alive, arp_devs[i]->ip);
                                    stats.arp_packets++;
                                    ipc_cache_observe(&cache, arp_devs[i]);
                                }
                            }
                            free(arp_devs);
                        }
                    }

                    /* Open temporary same-subnet UDP socket(s) bound to temp IP(s) so multicast,
                     * broadcast, and unicast L3 probes originate from the target subnet IP. */
                    l3_temp_sockset_open(&l3_temp_socks, iface.name, &l3_self_ips, cmd->subnet);

                    pending_scans[pending_scan_cnt++] = cmd;
                    scan_active = true;
                    is_l3_scan = true;
                    scan_started_mono = ipc_mono_ms();
                    scan_started_wall = ipc_now_ms();
                    double eff_wait = cmd->wait_sec;
                    if (arp_swept && arp_alive.count > 0) {
                        double fast_wait = (cfg.scan_wait > 2.5) ? cfg.scan_wait : 2.5;
                        if (eff_wait > fast_wait) eff_wait = fast_wait;
                    }
                    scan_deadline = scan_started_mono + (uint64_t)(eff_wait * 1000.0);
                    scan_rounds_left = 0;
                    l3_bcast_rounds_left = (l3_temp_socks.count > 0) ? 2 : 0;
                    l3_bcast_next = scan_started_mono;
                    ipc_build_probes(&scan_probes);
                    scan_baseline = stats;
                    sv_free(&l3_targets);
                    if (arp_swept && arp_alive.count > 0) {
                        strvec_t bcasts;
                        ipc_extract_subnet_broadcasts(cmd->subnet, &bcasts);
                        for (size_t i = 0; i < bcasts.count; i++) sv_add_unique(&l3_targets, bcasts.items[i]);
                        for (size_t i = 0; i < arp_alive.count; i++) sv_add_unique(&l3_targets, arp_alive.items[i]);
                        sv_free(&bcasts);
                    } else {
                        sv_copy(&l3_targets, &cmd->udp_targets);
                    }
                    l3_host_count = (int)cmd->http_targets.count;
                    l3_index = 0;
                    l3_next_send = scan_started_mono;
                    ipc_strlcpy(l3_subnet_label, cmd->subnet, sizeof(l3_subnet_label));

                    l3_http_job = calloc(1, sizeof(*l3_http_job));
                    if (l3_http_job) {
                        if (arp_swept && arp_alive.count > 0) {
                            sv_copy(&l3_http_job->targets, &arp_alive);
                            if (cmd->http_targets.count > arp_alive.count) {
                                eng->scan_completed = cmd->http_targets.count - arp_alive.count;
                            }
                        } else {
                            sv_copy(&l3_http_job->targets, &cmd->http_targets);
                        }
                        ipc_strlcpy(l3_http_job->local_ip, iface.address, sizeof(l3_http_job->local_ip));
                        sv_copy(&l3_http_job->skip_ips, &l3_self_ips);
                        if (cmd->n_http_ports > 0) {
                            memcpy(l3_http_job->ports, cmd->http_ports, cmd->n_http_ports * sizeof(int));
                            l3_http_job->nports = cmd->n_http_ports;
                        }
                        l3_http_job->cancel_flag = &eng->scan_cancel;
                        l3_http_job->done_counter = &eng->scan_completed;
                        l3_http_job->wakeup_w = wakeup_w;
                        ipc_mutex_init(&l3_http_job->lock);
                        if (ipc_thread_create(&l3_http_job->tid, l3_http_job_fn, l3_http_job, false)) {
                            l3_http_job->started = true;
                        } else {
                            l3_http_job->done = true;
                        }
                    }
                    sv_free(&arp_alive);
                }
            }
        }

        if (stop_flag) break;

        /* Drain ready discovery sockets */
        for (size_t i = 0; i < socks.count; i++) {
            if (pfds[i].revents & POLLIN) {
                drain_socket(&socks.entries[i], &iface, pkt_buf, &cache, &l3_self_ips, &stats, &warnings);
            }
        }
        for (size_t i = 0; i < l3_temp_socks.count; i++) {
            if (pfds[l3_pfd_start + i].revents & POLLIN) {
                drain_socket(&l3_temp_socks.entries[i], &iface, pkt_buf, &cache, &l3_self_ips, &stats, &warnings);
            }
        }
    }

    /* Clean teardown */
    if (l3_http_job) {
        if (l3_http_job->started) ipc_thread_join(l3_http_job->tid);
        for (size_t i = 0; i < l3_http_job->count; i++) ipc_device_free(l3_http_job->devices[i]);
        free(l3_http_job->devices);
        sv_free(&l3_http_job->targets);
        sv_free(&l3_http_job->skip_ips);
        ipc_mutex_destroy(&l3_http_job->lock);
        free(l3_http_job);
    }
    l3_temp_sockset_close(&l3_temp_socks);
    if (l3_route_mgr) {
        temp_route_free(l3_route_mgr);
        free(l3_route_mgr);
    }
    for (size_t i = 0; i < pending_scan_cnt; i++) {
        strbuf_t esb; sb_init(&esb);
        ipc_error_json("发现引擎正在停止", NULL, &esb);
        cmd_node_reply(pending_scans[i], false, esb.data);
        sb_free(&esb);
    }
    /* Flush remaining queued commands */
    ipc_mutex_lock(&eng->q_lock);
    while (eng->q_head) {
        cmd_node_t *c = eng->q_head;
        eng->q_head = c->next;
        ipc_mutex_unlock(&eng->q_lock);
        strbuf_t esb; sb_init(&esb);
        ipc_error_json("发现引擎正在停止", NULL, &esb);
        cmd_node_reply(c, false, esb.data);
        sb_free(&esb);
        ipc_mutex_lock(&eng->q_lock);
    }
    eng->q_tail = NULL;
    ipc_mutex_unlock(&eng->q_lock);

    sv_free(&l3_targets);
    sv_free(&l3_self_ips);
    ipc_cache_free(&cache);
    ipc_close_sockets(&socks);
    ipc_release_lock(lock_fd);
    sv_free(&warnings);
    free(pkt_buf);

    ipc_mutex_lock(&eng->lock);
    eng->scanning = false;
    if (!stop_flag) eng->running = false;
    ipc_mutex_unlock(&eng->lock);
    return NULL;
}

/* ---------------- Engine Public Control API ---------------- */

ipc_engine_t *ipc_engine_create(const ipc_config_t *initial_cfg)
{
    ipc_engine_t *e = calloc(1, sizeof(*e));
    if (!e) return NULL;
    ipc_mutex_init(&e->lock);
    ipc_mutex_init(&e->op_lock);
    ipc_mutex_init(&e->q_lock);
    ipc_mutex_init(&e->start_lock);
    ipc_cond_init(&e->start_cond);
    e->config = *initial_cfg;
    e->wakeup_r = IPC_INVALID_SOCK;
    e->wakeup_w = IPC_INVALID_SOCK;
    return e;
}

static void stop_worker_locked(ipc_engine_t *e);

void ipc_engine_destroy(ipc_engine_t *e)
{
    if (!e) return;
    ipc_mutex_lock(&e->op_lock);
    stop_worker_locked(e);
    ipc_mutex_unlock(&e->op_lock);
    ipc_cond_destroy(&e->start_cond);
    ipc_mutex_destroy(&e->start_lock);
    ipc_mutex_destroy(&e->q_lock);
    ipc_mutex_destroy(&e->op_lock);
    ipc_mutex_destroy(&e->lock);
    free(e);
}

static bool send_cmd_wait(ipc_engine_t *e, cmd_node_t *cmd, int timeout_sec, strbuf_t *out_sb)
{
    ipc_mutex_lock(&e->lock);
    if (!e->running || !e->has_worker || !IPC_SOCK_VALID(e->wakeup_w)) {
        strbuf_t svc_sb;
        sb_init(&svc_sb);
        service_json_unlocked(e, &svc_sb);
        const char *msg = e->last_error[0] ? e->last_error : "发现引擎已停止";
        ipc_error_json(msg, svc_sb.data, out_sb);
        sb_free(&svc_sb);
        ipc_mutex_unlock(&e->lock);
        cmd_node_unref(cmd);
        cmd_node_unref(cmd);
        return false;
    }
    ipc_sock_t wfd = e->wakeup_w;
    ipc_mutex_unlock(&e->lock);

    ipc_mutex_lock(&e->q_lock);
    if (e->q_tail) { e->q_tail->next = cmd; e->q_tail = cmd; }
    else { e->q_head = e->q_tail = cmd; }
    ipc_mutex_unlock(&e->q_lock);

    signal_wakeup(wfd);

    uint64_t deadline = ipc_mono_ms() + (uint64_t)(timeout_sec > 0 ? timeout_sec : 5) * 1000ULL;
    bool got_reply = false;
    bool ok = false;
    ipc_mutex_lock(&cmd->lock);
    while (!cmd->done) {
        uint64_t now = ipc_mono_ms();
        if (now >= deadline) break;
        if (!ipc_cond_timedwait_ms(&cmd->cond, &cmd->lock, (unsigned int)(deadline - now))) break;
    }
    if (cmd->done) {
        got_reply = true;
        ok = cmd->ok;
        if (cmd->reply_json.data) sb_append_n(out_sb, cmd->reply_json.data, cmd->reply_json.len);
    }
    ipc_mutex_unlock(&cmd->lock);
    cmd_node_unref(cmd);

    if (!got_reply) {
        strbuf_t svc_sb; sb_init(&svc_sb);
        get_service_json(e, &svc_sb);
        ipc_error_json("等待发现引擎响应超时", svc_sb.data, out_sb);
        sb_free(&svc_sb);
        return false;
    }
    return ok;
}

static void close_wakeup_pipes(ipc_engine_t *e)
{
    ipc_wakeup_close(&e->wakeup_r, &e->wakeup_w);
}

static bool start_worker_locked(ipc_engine_t *e, strbuf_t *out_sb)
{
    ipc_sock_t wr = IPC_INVALID_SOCK, ww = IPC_INVALID_SOCK;
    if (!ipc_wakeup_open(&wr, &ww)) {
        ipc_mutex_lock(&e->lock);
        ipc_strlcpy(e->last_error, "创建唤醒通道失败", sizeof(e->last_error));
        strbuf_t svc; sb_init(&svc);
        service_json_unlocked(e, &svc);
        sb_append(out_sb, "{\"ok\":false,\"error\":\"创建唤醒通道失败\",\"service\":");
        sb_append(out_sb, svc.data);
        sb_append(out_sb, "}");
        sb_free(&svc);
        ipc_mutex_unlock(&e->lock);
        return false;
    }

    worker_arg_t *wa = calloc(1, sizeof(*wa));
    if (!wa) { ipc_wakeup_close(&wr, &ww); return false; }

    ipc_mutex_lock(&e->lock);
    wa->eng = e;
    wa->cfg = e->config;
    wa->wakeup_r = wr;
    wa->wakeup_w = ww;
    e->wakeup_r = wr;
    e->wakeup_w = ww;
    e->last_error[0] = '\0';
    ipc_mutex_unlock(&e->lock);

    ipc_mutex_lock(&e->start_lock);
    e->start_ready = false;
    e->start_ok = false;
    e->start_err[0] = '\0';
    ipc_mutex_unlock(&e->start_lock);

    if (!ipc_thread_create(&e->worker, worker_thread_fn, wa, false)) {
        free(wa);
        close_wakeup_pipes(e);
        return false;
    }

    uint64_t deadline = ipc_mono_ms() + 10000ULL;
    ipc_mutex_lock(&e->start_lock);
    while (!e->start_ready) {
        uint64_t now = ipc_mono_ms();
        if (now >= deadline) break;
        if (!ipc_cond_timedwait_ms(&e->start_cond, &e->start_lock, (unsigned int)(deadline - now))) break;
    }
    bool ok = e->start_ready && e->start_ok;
    char serr[256];
    ipc_strlcpy(serr, e->start_err, sizeof(serr));
    ipc_mutex_unlock(&e->start_lock);

    if (!ok) {
        ipc_thread_join(e->worker);
        ipc_mutex_lock(&e->lock);
        e->running = false;
        e->scanning = false;
        e->has_worker = false;
        e->started_at_ms = 0;
        ipc_strlcpy(e->last_error, serr[0] ? serr : "启动发现引擎超时或失败", sizeof(e->last_error));
        close_wakeup_pipes(e);
        strbuf_t svc; sb_init(&svc);
        service_json_unlocked(e, &svc);
        sb_append(out_sb, "{\"ok\":false,\"error\":");
        sb_json_str(out_sb, e->last_error);
        sb_append(out_sb, ",\"service\":");
        sb_append(out_sb, svc.data);
        sb_append(out_sb, "}");
        sb_free(&svc);
        ipc_mutex_unlock(&e->lock);
        return false;
    }

    ipc_mutex_lock(&e->lock);
    e->running = true;
    e->has_worker = true;
    e->started_at_ms = ipc_now_ms();
    strbuf_t svc; sb_init(&svc);
    service_json_unlocked(e, &svc);
    sb_append(out_sb, "{\"ok\":true,\"service\":");
    sb_append(out_sb, svc.data);
    sb_append(out_sb, "}");
    sb_free(&svc);
    ipc_mutex_unlock(&e->lock);
    return true;
}

static void stop_worker_locked(ipc_engine_t *e)
{
    e->scan_cancel = 1;
    ipc_mutex_lock(&e->lock);
    bool has = e->has_worker;
    ipc_sock_t wfd = e->wakeup_w;
    ipc_mutex_unlock(&e->lock);

    if (has && IPC_SOCK_VALID(wfd)) {
        cmd_node_t *stop_cmd = cmd_node_new(CMD_STOP);
        if (stop_cmd) {
            strbuf_t dummy; sb_init(&dummy);
            send_cmd_wait(e, stop_cmd, 5, &dummy);
            sb_free(&dummy);
        }
        ipc_thread_join(e->worker);
    }

    ipc_mutex_lock(&e->lock);
    e->running = false;
    e->scanning = false;
    e->has_worker = false;
    e->started_at_ms = 0;
    close_wakeup_pipes(e);
    ipc_mutex_unlock(&e->lock);
}

void ipc_engine_list_interfaces_json(ipc_engine_t *eng, strbuf_t *sb)
{
    ipc_iface_t list[MAX_IFACES];
    size_t n = ipc_available_interfaces(list, MAX_IFACES);
    ipc_iface_t def;
    bool has_def = ipc_select_interface(NULL, &def, NULL, 0);

    char cfg_if[32];
    ipc_mutex_lock(&eng->lock);
    ipc_strlcpy(cfg_if, eng->config.interface, sizeof(cfg_if));
    ipc_mutex_unlock(&eng->lock);

    sb_append(sb, "{\"ok\":true,\"interfaces\":[");
    for (size_t i = 0; i < n; i++) {
        if (i > 0) sb_append(sb, ",");
        ipc_iface_to_json(&list[i], sb);
    }
    sb_append(sb, "],\"default_interface\":");
    sb_json_str(sb, has_def ? def.name : (n > 0 ? list[0].name : ""));
    sb_append(sb, ",\"configured_interface\":");
    sb_json_str(sb, cfg_if);
    sb_appendf(sb, ",\"is_root\":%s,\"platform\":\"" IPC_PLATFORM_NAME "\",\"npcap_available\":%s}",
               ipc_is_root() ? "true" : "false",
               ipc_npcap_available() ? "true" : "false");
}

void ipc_engine_get_config_json(ipc_engine_t *eng, strbuf_t *sb)
{
    ipc_mutex_lock(&eng->lock);
    sb_append(sb, "{\"ok\":true,\"config\":");
    ipc_config_to_json(&eng->config, sb);
    sb_append(sb, ",\"service\":");
    service_json_unlocked(eng, sb);
    sb_append(sb, "}");
    ipc_mutex_unlock(&eng->lock);
}

void ipc_engine_health_json(ipc_engine_t *eng, strbuf_t *sb)
{
    sb_append(sb, "{\"ok\":true,\"version\":");
    sb_json_str(sb, IPC_VERSION);
    sb_append(sb, ",\"service\":");
    strbuf_t svc; sb_init(&svc);
    get_service_json(eng, &svc);
    sb_append(sb, svc.data);
    sb_append(sb, "}");
    sb_free(&svc);
}

bool ipc_engine_start(ipc_engine_t *eng, const jval_t *updates, strbuf_t *sb)
{
    ipc_mutex_lock(&eng->op_lock);
    ipc_mutex_lock(&eng->lock);
    eng->user_stopped = false;
    ipc_config_t ncfg = eng->config;
    bool has_updates = (updates && updates->type == J_OBJECT && updates->u.obj.count > 0);
    if (has_updates) {
        char err[256] = "";
        if (!apply_config_updates(&eng->config, updates, &ncfg, err, sizeof(err))) {
            ipc_mutex_unlock(&eng->lock);
            ipc_mutex_unlock(&eng->op_lock);
            sb_append(sb, "{\"ok\":false,\"error\":");
            sb_json_str(sb, err);
            sb_append(sb, "}");
            return false;
        }
        eng->config = ncfg;
    }
    bool running = eng->running && eng->has_worker;
    if (running && !has_updates) {
        sb_append(sb, "{\"ok\":true,\"service\":");
        service_json_unlocked(eng, sb);
        sb_append(sb, "}");
        ipc_mutex_unlock(&eng->lock);
        ipc_mutex_unlock(&eng->op_lock);
        return true;
    }
    ipc_mutex_unlock(&eng->lock);

    if (running) stop_worker_locked(eng);
    bool ok = start_worker_locked(eng, sb);
    ipc_mutex_unlock(&eng->op_lock);
    return ok;
}

bool ipc_engine_stop(ipc_engine_t *eng, strbuf_t *sb)
{
    ipc_mutex_lock(&eng->op_lock);
    ipc_mutex_lock(&eng->lock);
    eng->user_stopped = true;
    ipc_mutex_unlock(&eng->lock);

    stop_worker_locked(eng);

    ipc_mutex_lock(&eng->lock);
    sb_append(sb, "{\"ok\":true,\"service\":");
    service_json_unlocked(eng, sb);
    sb_append(sb, "}");
    ipc_mutex_unlock(&eng->lock);
    ipc_mutex_unlock(&eng->op_lock);
    return true;
}

bool ipc_engine_update_config(ipc_engine_t *eng, const jval_t *updates,
                              bool auto_start, strbuf_t *sb)
{
    ipc_mutex_lock(&eng->op_lock);
    ipc_mutex_lock(&eng->lock);
    ipc_config_t ncfg;
    char err[256] = "";
    if (!apply_config_updates(&eng->config, updates, &ncfg, err, sizeof(err))) {
        ipc_mutex_unlock(&eng->lock);
        ipc_mutex_unlock(&eng->op_lock);
        sb_append(sb, "{\"ok\":false,\"error\":");
        sb_json_str(sb, err);
        sb_append(sb, "}");
        return false;
    }
    bool was_running = eng->running && eng->has_worker;
    bool should_start = was_running || auto_start || !eng->user_stopped;
    if (auto_start) eng->user_stopped = false;
    ipc_mutex_unlock(&eng->lock);

    if (was_running) stop_worker_locked(eng);

    ipc_mutex_lock(&eng->lock);
    eng->config = ncfg;
    ipc_mutex_unlock(&eng->lock);

    bool ok = true;
    if (should_start) {
        ok = start_worker_locked(eng, sb);
    } else {
        ipc_mutex_lock(&eng->lock);
        sb_append(sb, "{\"ok\":true,\"service\":");
        service_json_unlocked(eng, sb);
        sb_append(sb, "}");
        ipc_mutex_unlock(&eng->lock);
    }
    ipc_mutex_unlock(&eng->op_lock);
    return ok;
}

void ipc_engine_status(ipc_engine_t *eng, strbuf_t *sb)
{
    ipc_mutex_lock(&eng->lock);
    bool running = eng->running && eng->has_worker;
    if (!running) {
        sb_append(sb, "{\"ok\":true,\"version\":");
        sb_json_str(sb, IPC_VERSION);
        sb_append(sb, ",\"service\":");
        service_json_unlocked(eng, sb);
        sb_append(sb,
                  ",\"interface\":null,\"warnings\":[],\"devices\":[],\"count\":0,"
                  "\"online_count\":0,\"recent_count\":0,\"camera_count\":0,\"netdev_count\":0,"
                  "\"candidate_count\":0,\"oui_match_count\":0,\"cache_size\":0,"
                  "\"probes_sent\":0,\"datagrams_received\":0,\"arp_packets\":0,\"dhcp_packets\":0}");
        ipc_mutex_unlock(&eng->lock);
        return;
    }
    ipc_mutex_unlock(&eng->lock);

    cmd_node_t *cmd = cmd_node_new(CMD_STATUS);
    if (!cmd) { ipc_error_json("内存不足", NULL, sb); return; }
    send_cmd_wait(eng, cmd, 10, sb);
}

bool ipc_engine_scan(ipc_engine_t *eng, strbuf_t *sb)
{
    ipc_mutex_lock(&eng->lock);
    double sw = eng->config.scan_wait;
    ipc_mutex_unlock(&eng->lock);
    int timeout = (int)(sw + 12.0);
    if (timeout < 15) timeout = 15;
    cmd_node_t *cmd = cmd_node_new(CMD_SCAN);
    if (!cmd) { ipc_error_json("内存不足", NULL, sb); return false; }
    return send_cmd_wait(eng, cmd, timeout, sb);
}

bool ipc_engine_l3_scan(ipc_engine_t *eng, const char *subnet,
                        bool temp_route, const char *gateway, bool temp_ip,
                        const int *http_ports, size_t n_http_ports,
                        strbuf_t *sb, int *http_status_out)
{
    strvec_t http_targets, bcasts;
    char err[256] = "";
    if (!ipc_parse_l3_targets(subnet, &http_targets, err, sizeof(err))) {
        sb_append(sb, "{\"ok\":false,\"error\":");
        sb_json_str(sb, err);
        sb_append(sb, "}");
        if (http_status_out) *http_status_out = 400;
        return false;
    }
    char gw_clean[46] = "";
    if (gateway) { ipc_strlcpy(gw_clean, gateway, sizeof(gw_clean)); ipc_trim(gw_clean); }
    if (gw_clean[0] && !ipc_is_ipv4(gw_clean)) {
        sv_free(&http_targets);
        sb_append(sb, "{\"ok\":false,\"error\":\"无效的下一跳网关 IPv4 地址\"}");
        if (http_status_out) *http_status_out = 400;
        return false;
    }

    ipc_extract_subnet_broadcasts(subnet, &bcasts);
    cmd_node_t *cmd = cmd_node_new(CMD_L3_SCAN);
    if (!cmd) { sv_free(&http_targets); sv_free(&bcasts); if (http_status_out) *http_status_out = 500; return false; }

    ipc_strlcpy(cmd->subnet, subnet, sizeof(cmd->subnet));
    ipc_strlcpy(cmd->gateway, gw_clean, sizeof(cmd->gateway));
    cmd->temp_route = temp_route;
    cmd->temp_ip = temp_ip;
    if (http_ports && n_http_ports > 0) {
        size_t cp = n_http_ports > 16 ? 16 : n_http_ports;
        memcpy(cmd->http_ports, http_ports, cp * sizeof(int));
        cmd->n_http_ports = cp;
    }
    for (size_t i = 0; i < bcasts.count; i++) sv_add_unique(&cmd->udp_targets, bcasts.items[i]);
    for (size_t i = 0; i < http_targets.count; i++) {
        sv_add_unique(&cmd->udp_targets, http_targets.items[i]);
        sv_add_unique(&cmd->http_targets, http_targets.items[i]);
    }
    sv_free(&bcasts);
    sv_free(&http_targets);

    ipc_mutex_lock(&eng->lock);
    double sw = eng->config.scan_wait;
    ipc_mutex_unlock(&eng->lock);

    size_t batches = (cmd->udp_targets.count + L3_BATCH_HOSTS - 1) / L3_BATCH_HOSTS;
    if (batches < 1) batches = 1;
    double est_send = (double)batches * ((double)L3_BATCH_INTERVAL_MS / 1000.0);
    cmd->wait_sec = (sw > est_send + 2.5) ? sw : (est_send + 2.5);
    size_t port_mult = cmd->n_http_ports > 0 ? cmd->n_http_ports : 1;
    double http_est = ((double)cmd->http_targets.count * (double)port_mult / 24.0) * 1.5 + 4.0;
    int timeout = (int)(cmd->wait_sec + http_est + 15.0);
    if (timeout < 30) timeout = 30;

    bool ok = send_cmd_wait(eng, cmd, timeout, sb);
    if (http_status_out) *http_status_out = ok ? 200 : 409;
    return ok;
}

bool ipc_engine_cancel_scan(ipc_engine_t *eng, strbuf_t *sb)
{
    if (!eng) return false;
    eng->scan_cancel = 1;
    cmd_node_t *cmd = cmd_node_new(CMD_CANCEL_SCAN);
    if (!cmd) {
        if (sb) ipc_error_json("内存不足", NULL, sb);
        return false;
    }
    if (sb) return send_cmd_wait(eng, cmd, 5, sb);
    strbuf_t dummy;
    sb_init(&dummy);
    bool ok = send_cmd_wait(eng, cmd, 5, &dummy);
    sb_free(&dummy);
    return ok;
}

bool ipc_engine_clear(ipc_engine_t *eng, strbuf_t *sb)
{
    cmd_node_t *cmd = cmd_node_new(CMD_CLEAR);
    if (!cmd) { ipc_error_json("内存不足", NULL, sb); return false; }
    return send_cmd_wait(eng, cmd, 10, sb);
}

bool ipc_engine_probe_device(ipc_engine_t *eng, const char *ip,
                             const int *ports, size_t nports,
                             strbuf_t *sb, int *http_status_out)
{
    if (!ip || !ipc_is_ipv4(ip)) {
        sb_append(sb, "{\"ok\":false,\"error\":\"无效的目标 IPv4 地址\"}");
        if (http_status_out) *http_status_out = 400;
        return false;
    }
    ipc_device_t *dev = ipc_probe_single_ip_ports(ip, ports, nports);
    if (!dev) {
        strbuf_t svc_sb; sb_init(&svc_sb);
        get_service_json(eng, &svc_sb);
        ipc_error_json("未在指定端口探测到支持的摄像机 HTTP/ONVIF/ISAPI/LAPI 服务", svc_sb.data, sb);
        sb_free(&svc_sb);
        if (http_status_out) *http_status_out = 200;
        return false;
    }
    cmd_node_t *cmd = cmd_node_new(CMD_OBSERVE_DEVICE);
    if (!cmd) {
        ipc_device_free(dev);
        ipc_error_json("内存不足", NULL, sb);
        if (http_status_out) *http_status_out = 500;
        return false;
    }
    cmd->observed_dev = dev;
    bool ok = send_cmd_wait(eng, cmd, 10, sb);
    if (http_status_out) *http_status_out = ok ? 200 : 409;
    return ok;
}

/* ---------------- Standalone CLI One-Shot Mode ---------------- */

int ipc_run_oneshot_cli(const ipc_config_t *cfg, const char *subnet,
                        const char *gateway, bool no_temp_route,
                        const int *http_ports, size_t n_http_ports,
                        double timeout_sec, bool json_out, bool pretty)
{
    (void)pretty;
    strvec_t http_targets, l3_targets;
    sv_init(&http_targets);
    sv_init(&l3_targets);
    char err[256] = "";

    if (subnet && *subnet) {
        if (!ipc_parse_l3_targets(subnet, &http_targets, err, sizeof(err))) {
            if (json_out) {
                strbuf_t esb; sb_init(&esb);
                ipc_error_json(err, NULL, &esb);
                puts(esb.data);
                sb_free(&esb);
            } else {
                fprintf(stderr, "error: %s\n", err);
            }
            return 1;
        }
        strvec_t bcasts;
        ipc_extract_subnet_broadcasts(subnet, &bcasts);
        for (size_t i = 0; i < bcasts.count; i++) sv_add_unique(&l3_targets, bcasts.items[i]);
        for (size_t i = 0; i < http_targets.count; i++) sv_add_unique(&l3_targets, http_targets.items[i]);
        sv_free(&bcasts);
    }

    ipc_lock_t lock_fd = ipc_acquire_lock(err, sizeof(err));
    if (lock_fd == IPC_INVALID_LOCK) {
        sv_free(&http_targets); sv_free(&l3_targets);
        fprintf(stderr, "error: %s\n", err);
        return 1;
    }

    ipc_iface_t iface;
    ipc_sockset_t socks;
    strvec_t warnings;
    sv_init(&warnings);
    if (!ipc_open_sockets(cfg, &iface, &socks, &warnings, err, sizeof(err))) {
        ipc_release_lock(lock_fd);
        sv_free(&http_targets); sv_free(&l3_targets); sv_free(&warnings);
        fprintf(stderr, "error: %s\n", err);
        return 1;
    }

    uint8_t *pkt_buf = malloc(65536);
    ipc_probes_t probes;
    ipc_build_probes(&probes);
    ipc_stats_t stats = {0};
    ipc_cache_t cache;
    ipc_cache_init(&cache, cfg->online_window, cfg->cache_ttl, (size_t)cfg->max_entries, cfg->oui_file);

    temp_route_mgr_t mgr;
    bool use_mgr = (l3_targets.count > 0 && !no_temp_route);
    if (use_mgr) {
        temp_route_init(&mgr, &iface, subnet, gateway, true);
        if (!temp_route_setup(&mgr, &warnings, err, sizeof(err))) {
            temp_route_free(&mgr);
            ipc_cache_free(&cache);
            ipc_close_sockets(&socks);
            ipc_release_lock(lock_fd);
            free(pkt_buf);
            sv_free(&http_targets); sv_free(&l3_targets); sv_free(&warnings);
            fprintf(stderr, "error: %s\n", err);
            return 1;
        }
    }

    uint64_t started_mono = ipc_mono_ms();
    uint64_t started_wall = ipc_now_ms();
    const strvec_t *self_ips = use_mgr ? &mgr.temp_ips : NULL;

    strvec_t cli_arp_alive;
    sv_init(&cli_arp_alive);
    bool cli_arp_swept = false;
    if (use_mgr && (!gateway || !*gateway) && mgr.temp_ips.count > 0 && iface.mac[0] && http_targets.count > 0) {
        ipc_device_t **arp_devs = calloc(MAX_L3_TARGET_IPS, sizeof(ipc_device_t *));
        if (arp_devs) {
            size_t arp_cnt = 0;
            cli_arp_swept = ipc_arp_sweep_targets(iface.name, &mgr.temp_ips, iface.mac,
                                                  &http_targets, NULL,
                                                  arp_devs, MAX_L3_TARGET_IPS, &arp_cnt);
            for (size_t i = 0; i < arp_cnt; i++) {
                if (!arp_devs[i]) continue;
                if (sv_contains(&mgr.temp_ips, arp_devs[i]->ip) ||
                    (iface.address[0] && !strcmp(arp_devs[i]->ip, iface.address))) {
                    ipc_device_free(arp_devs[i]);
                } else {
                    sv_add_unique(&cli_arp_alive, arp_devs[i]->ip);
                    stats.arp_packets++;
                    ipc_cache_observe(&cache, arp_devs[i]);
                }
            }
            free(arp_devs);
        }
    }
    if (cli_arp_swept && cli_arp_alive.count > 0) {
        strvec_t bcasts;
        ipc_extract_subnet_broadcasts(subnet, &bcasts);
        sv_free(&l3_targets);
        for (size_t i = 0; i < bcasts.count; i++) sv_add_unique(&l3_targets, bcasts.items[i]);
        for (size_t i = 0; i < cli_arp_alive.count; i++) sv_add_unique(&l3_targets, cli_arp_alive.items[i]);
        sv_free(&bcasts);
    }

    l3_temp_sockset_t cli_temp_socks;
    l3_temp_sockset_init(&cli_temp_socks);
    if (use_mgr && mgr.temp_ips.count > 0) {
        l3_temp_sockset_open(&cli_temp_socks, iface.name, &mgr.temp_ips, subnet);
    }

    uint64_t next_send = ipc_mono_ms();
    int rounds_left = cfg->retries;
    absorb_proc_arp(&iface, socks.layer2_fd, 0, true, self_ips, &cache, &stats);
    int cli_bcast_left = (cli_temp_socks.count > 0) ? 2 : 0;
    uint64_t cli_bcast_next = next_send;
    size_t l3_idx = 0;
    uint64_t l3_next = next_send;
    double l3_est = (double)((l3_targets.count + L3_BATCH_HOSTS - 1) / L3_BATCH_HOSTS) *
                    ((double)L3_BATCH_INTERVAL_MS / 1000.0);
    double dur = (l3_targets.count > 0 && l3_est + 2.0 > timeout_sec) ? (l3_est + 2.0) : timeout_sec;
    uint64_t deadline = next_send + (uint64_t)(dur * 1000.0);

    while (pkt_buf) {
        uint64_t now = ipc_mono_ms();
        if (rounds_left > 0 && now >= next_send) {
            stats.probes_sent += ipc_send_round(&socks, &probes, &iface, cfg, &warnings);
            rounds_left--;
            next_send = now + (uint64_t)(cfg->retry_interval * 1000.0);
            continue;
        }
        if (cli_bcast_left > 0 && now >= cli_bcast_next) {
            stats.probes_sent += l3_temp_send_bcast_round(&cli_temp_socks, &probes, cfg, &warnings);
            cli_bcast_left--;
            cli_bcast_next = now + 700;
            continue;
        }
        if (l3_idx < l3_targets.count && now >= l3_next) {
            stats.probes_sent += ipc_send_l3_unicast_batch(
                &socks, &probes, &l3_targets, l3_idx, L3_BATCH_HOSTS,
                iface.address, self_ips,
                cli_temp_socks.fds, &cli_temp_socks.ips, cli_temp_socks.count,
                cfg, &warnings);
            l3_idx += L3_BATCH_HOSTS;
            if (l3_idx > l3_targets.count) l3_idx = l3_targets.count;
            l3_next = now + L3_BATCH_INTERVAL_MS;
            continue;
        }
        if (now >= deadline && l3_idx >= l3_targets.count) break;

        uint64_t wake = deadline;
        if (rounds_left > 0 && next_send < wake) wake = next_send;
        if (cli_bcast_left > 0 && cli_bcast_next < wake) wake = cli_bcast_next;
        if (l3_idx < l3_targets.count && l3_next < wake) wake = l3_next;

        ipc_pollfd_t pfds[MAX_SOCKETS + MAX_L3_TEMP_SOCKS];
        ipc_nfds_t nfds = 0;
        for (size_t i = 0; i < socks.count; i++) {
            pfds[nfds].fd = (SOCKET_CAST)socks.entries[i].fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        ipc_nfds_t cli_l3_start = nfds;
        for (size_t i = 0; i < cli_temp_socks.count; i++) {
            pfds[nfds].fd = (SOCKET_CAST)cli_temp_socks.fds[i];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        int rem = (wake > now) ? (int)(wake - now) : 0;
        if (socks.pcap_handle && rem > 20) rem = 20;
        int rc = ipc_poll(pfds, nfds, rem);
        if (socks.pcap_handle) {
            drain_pcap_l2(socks.pcap_handle, &iface, pkt_buf, &cache, self_ips, &stats);
        }
        if (rc > 0) {
            for (size_t i = 0; i < socks.count; i++) {
                if (pfds[i].revents & POLLIN) {
                    drain_socket(&socks.entries[i], &iface, pkt_buf, &cache, self_ips, &stats, &warnings);
                }
            }
            for (size_t i = 0; i < cli_temp_socks.count; i++) {
                if (pfds[cli_l3_start + i].revents & POLLIN) {
                    drain_socket(&cli_temp_socks.entries[i], &iface, pkt_buf, &cache, self_ips, &stats, &warnings);
                }
            }
        }
    }

    const strvec_t *eff_http_targets = (cli_arp_swept && cli_arp_alive.count > 0) ? &cli_arp_alive : &http_targets;
    if (eff_http_targets->count > 0) {
        strvec_t skip;
        sv_init(&skip);
        if (self_ips) sv_merge(&skip, self_ips);
        for (size_t i = 0; i < cache.count; i++) {
            for (size_t p = 0; p < cache.items[i]->protocols.count; p++) {
                if (ipc_is_active_camera_protocol(cache.items[i]->protocols.items[p])) {
                    sv_add_unique(&skip, cache.items[i]->ip);
                    break;
                }
            }
        }
        ipc_device_t **hdevs = calloc(MAX_L3_TARGET_IPS, sizeof(ipc_device_t *));
        if (hdevs) {
            size_t hn = ipc_probe_l3_http_targets(eff_http_targets, iface.address, &skip,
                                                  http_ports, n_http_ports, NULL, NULL,
                                                  hdevs, MAX_L3_TARGET_IPS, 24);
            for (size_t i = 0; i < hn; i++) {
                stats.datagrams_received++;
                ipc_cache_observe(&cache, hdevs[i]);
            }
            free(hdevs);
        }
        sv_free(&skip);
    }

    absorb_proc_arp(&iface, socks.layer2_fd, 0, false, self_ips, &cache, &stats);
    ipc_enrich_lan_devices(&cache, iface.address, self_ips);

    l3_temp_sockset_close(&cli_temp_socks);
    sv_free(&cli_arp_alive);

    strvec_t applied;
    sv_init(&applied);
    if (use_mgr) {
        sv_copy(&applied, &mgr.applied_items);
        temp_route_free(&mgr);
    }

    if (json_out) {
        strbuf_t sb;
        sb_init(&sb);
        ipc_build_result_json(&cache, &iface, &warnings, &stats, NULL,
                              started_mono, started_wall, cfg->retries,
                              (subnet && *subnet) ? subnet : NULL,
                              (int)http_targets.count,
                              applied.count > 0 ? &applied : NULL,
                              NULL, -1, NULL, &sb);
        puts(sb.data);
        sb_free(&sb);
    } else {
        printf("Interface: %s  IPv4: %s/%s  Broadcast: %s\n",
               iface.name, iface.address, iface.netmask, iface.broadcast);
        printf("Found %zu device(s) in %.3f s; sent %llu probe(s), received %llu datagram(s).\n",
               cache.count, (double)(ipc_mono_ms() - started_mono) / 1000.0,
               (unsigned long long)stats.probes_sent,
               (unsigned long long)stats.datagrams_received);
        for (size_t i = 0; i < warnings.count; i++) {
            fprintf(stderr, "warning: %s\n", warnings.items[i]);
        }
        if (cache.count > 0) {
            printf("\n%-15s  %-17s  %-12s  %-22s  %-22s  %s\n",
                   "IP", "MAC", "VENDOR", "MODEL", "SERIAL", "WEB_URL");
            printf("%-15s  %-17s  %-12s  %-22s  %-22s  %s\n",
                   "---------------", "-----------------", "------------",
                   "----------------------", "----------------------", "-------------------------");
            for (size_t i = 0; i < cache.count; i++) {
                const ipc_device_t *d = cache.items[i];
                printf("%-15s  %-17s  %-12s  %-22s  %-22s  %s\n",
                       d->ip[0] ? d->ip : "-",
                       d->mac[0] ? d->mac : "-",
                       d->manufacturer[0] ? d->manufacturer : (d->oui_vendor[0] ? d->oui_vendor : "-"),
                       d->model[0] ? d->model : (d->name[0] ? d->name : "-"),
                       d->serial[0] ? d->serial : "-",
                       d->web_url[0] ? d->web_url : "-");
            }
        }
    }

    sv_free(&applied);
    ipc_cache_free(&cache);
    ipc_close_sockets(&socks);
    ipc_release_lock(lock_fd);
    sv_free(&warnings);
    sv_free(&http_targets);
    sv_free(&l3_targets);
    free(pkt_buf);
    return 0;
}
