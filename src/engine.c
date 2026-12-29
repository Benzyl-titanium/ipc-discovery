/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ipc.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_packet.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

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
    pthread_mutex_t  lock;
    pthread_cond_t   cond;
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
    pthread_mutex_init(&n->lock, NULL);
    pthread_cond_init(&n->cond, NULL);
    sv_init(&n->udp_targets);
    sv_init(&n->http_targets);
    sb_init(&n->reply_json);
    return n;
}

static void cmd_node_unref(cmd_node_t *n)
{
    if (!n) return;
    pthread_mutex_lock(&n->lock);
    int left = --n->refcount;
    pthread_mutex_unlock(&n->lock);
    if (left <= 0) {
        sv_free(&n->udp_targets);
        sv_free(&n->http_targets);
        ipc_device_free(n->observed_dev);
        sb_free(&n->reply_json);
        pthread_cond_destroy(&n->cond);
        pthread_mutex_destroy(&n->lock);
        free(n);
    }
}

static void cmd_node_reply(cmd_node_t *n, bool ok, const char *json_str)
{
    pthread_mutex_lock(&n->lock);
    n->ok = ok;
    if (json_str) sb_append(&n->reply_json, json_str);
    n->done = true;
    pthread_cond_signal(&n->cond);
    pthread_mutex_unlock(&n->lock);
    cmd_node_unref(n);
}

struct ipc_engine {
    pthread_mutex_t lock;
    pthread_mutex_t op_lock;
    ipc_config_t    config;

    pthread_t       worker;
    bool            has_worker;
    int             wakeup_r;
    int             wakeup_w;

    pthread_mutex_t q_lock;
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
    pthread_mutex_t start_lock;
    pthread_cond_t  start_cond;
    bool            start_ready;
    bool            start_ok;
    char            start_err[256];
};

static void signal_wakeup(int wfd)
{
    if (wfd < 0) return;
    char b = 1;
    ssize_t r = write(wfd, &b, 1);
    (void)r;
}

static void drain_wakeup(int rfd)
{
    if (rfd < 0) return;
    char tmp[256];
    while (read(rfd, tmp, sizeof(tmp)) > 0) {}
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
    sb_appendf(sb, ",\"is_root\":%s,\"platform\":\"linux\",\"npcap_available\":false,\"scan_progress\":{\"active\":%s,\"mode\":",
               ipc_is_root() ? "true" : "false",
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
    pthread_mutex_lock(&e->lock);
    service_json_unlocked(e, sb);
    pthread_mutex_unlock(&e->lock);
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
    if ((v = jval_get(updates, "directed_broadcast")) != NULL) {
        bool b = jval_as_bool(v, true, &pres);
        if (pres) out->no_directed_broadcast = !b;
    }

    if (out->no_onvif && out->no_sadp && out->no_dahua && out->no_xiongmai) {
        ipc_strlcpy(err, "不能同时禁用所有主动发现协议 (ONVIF / SADP / Dahua / Xiongmai)", err_sz);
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
    int             wakeup_w;
    pthread_mutex_t lock;
    pthread_t       tid;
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
    pthread_mutex_lock(&job->lock);
    job->devices = found;
    job->count = n;
    job->done = true;
    int wfd = job->wakeup_w;
    pthread_mutex_unlock(&job->lock);
    signal_wakeup(wfd);
    return NULL;
}

/* ---------------- Socket Draining Helper ---------------- */

static void drain_socket(const ipc_sock_entry_t *entry, const ipc_iface_t *iface,
                         uint8_t *pkt_buf, ipc_cache_t *cache, const strvec_t *self_ips,
                         ipc_stats_t *stats, strvec_t *warnings)
{
    for (int pkt = 0; pkt < MAX_SOCKET_DRAIN; pkt++) {
        struct sockaddr_storage ss;
        socklen_t slen = sizeof(ss);
        ssize_t n = recvfrom(entry->fd, pkt_buf, 65535, 0, (struct sockaddr *)&ss, &slen);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
            char msg[192];
            snprintf(msg, sizeof(msg), "receive failed on %s: %s", entry->name, strerror(errno));
            ipc_warning_once(warnings, msg);
            break;
        }
        if (n == 0) break;
        pkt_buf[n] = '\0';

        uint64_t now_ms = ipc_now_ms();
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
            else stats->arp_packets++;
            ipc_cache_observe(cache, dev);
            continue;
        }

        char src_ip[46] = "";
        if (ss.ss_family == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
            inet_ntop(AF_INET, &sin->sin_addr, src_ip, sizeof(src_ip));
        } else if (ss.ss_family == AF_INET6) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
            inet_ntop(AF_INET6, &sin6->sin6_addr, src_ip, sizeof(src_ip));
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

static void absorb_proc_arp(const ipc_iface_t *iface, bool count_as_arp,
                            const strvec_t *self_ips, ipc_cache_t *cache, ipc_stats_t *stats)
{
    ipc_device_t *arp_list[512];
    size_t n = ipc_read_proc_arp(iface->name, iface->mac, arp_list, 512, ipc_now_ms());
    for (size_t i = 0; i < n; i++) {
        if (self_ips && arp_list[i]->ip[0] && sv_contains(self_ips, arp_list[i]->ip)) {
            ipc_device_free(arp_list[i]);
            continue;
        }
        if (count_as_arp) stats->arp_packets++;
        ipc_cache_observe(cache, arp_list[i]);
    }
}

/* ---------------- Worker Event Loop ---------------- */

typedef struct {
    ipc_engine_t *eng;
    ipc_config_t  cfg;
    int           wakeup_r;
    int           wakeup_w;
} worker_arg_t;

static void *worker_thread_fn(void *arg)
{
    worker_arg_t *wa = (worker_arg_t *)arg;
    ipc_engine_t *eng = wa->eng;
    ipc_config_t cfg = wa->cfg;
    int wakeup_r = wa->wakeup_r;
    int wakeup_w = wa->wakeup_w;
    free(wa);

    ipc_iface_t iface;
    ipc_sockset_t socks;
    strvec_t warnings;
    sv_init(&warnings);
    char err[256] = "";

    int lock_fd = ipc_acquire_lock(err, sizeof(err));
    bool opened = false;
    if (lock_fd >= 0) {
        opened = ipc_open_sockets(&cfg, &iface, &socks, &warnings, err, sizeof(err));
    }

    if (lock_fd < 0 || !opened) {
        if (lock_fd >= 0) ipc_release_lock(lock_fd);
        sv_free(&warnings);
        pthread_mutex_lock(&eng->start_lock);
        eng->start_ok = false;
        ipc_strlcpy(eng->start_err, err[0] ? err : "启动发现引擎失败", sizeof(eng->start_err));
        eng->start_ready = true;
        pthread_cond_signal(&eng->start_cond);
        pthread_mutex_unlock(&eng->start_lock);
        return NULL;
    }

    pthread_mutex_lock(&eng->start_lock);
    eng->start_ok = true;
    eng->start_ready = true;
    pthread_cond_signal(&eng->start_cond);
    pthread_mutex_unlock(&eng->start_lock);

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

    uint64_t next_periodic = ipc_mono_ms();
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
            if (!cancelled && is_l3_scan && l3_index < l3_targets.count && now >= l3_next_send) {
                stats.probes_sent += ipc_send_l3_unicast_batch(
                    &socks, &scan_probes, &l3_targets, l3_index, L3_BATCH_HOSTS,
                    iface.address, &l3_self_ips, &cfg, &warnings);
                l3_index += L3_BATCH_HOSTS;
                if (l3_index > l3_targets.count) l3_index = l3_targets.count;
                l3_next_send = now + L3_BATCH_INTERVAL_MS;
                continue;
            }
            bool http_done = true;
            if (l3_http_job) {
                pthread_mutex_lock(&l3_http_job->lock);
                http_done = l3_http_job->done;
                pthread_mutex_unlock(&l3_http_job->lock);
            }
            if ((cancelled || (now >= scan_deadline && (!is_l3_scan || l3_index >= l3_targets.count))) && http_done) {
                if (l3_http_job) {
                    if (l3_http_job->started) pthread_join(l3_http_job->tid, NULL);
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
                    pthread_mutex_destroy(&l3_http_job->lock);
                    free(l3_http_job);
                    l3_http_job = NULL;
                }

                absorb_proc_arp(&iface, socks.layer2_fd < 0, &l3_self_ips, &cache, &stats);

                strvec_t applied_routes;
                sv_init(&applied_routes);
                if (l3_route_mgr) {
                    sv_copy(&applied_routes, &l3_route_mgr->applied_items);
                    temp_route_free(l3_route_mgr);
                    free(l3_route_mgr);
                    l3_route_mgr = NULL;
                }

                pthread_mutex_lock(&eng->lock);
                eng->scanning = false;
                eng->scan_mode[0] = '\0';
                eng->scan_subnet[0] = '\0';
                eng->scan_total = 0;
                eng->scan_completed = 0;
                eng->scan_cancel = 0;
                strbuf_t svc_sb;
                sb_init(&svc_sb);
                service_json_unlocked(eng, &svc_sb);
                pthread_mutex_unlock(&eng->lock);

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
            if (socks.layer2_fd < 0) {
                absorb_proc_arp(&iface, true, NULL, &cache, &stats);
            }
            next_periodic = now + (uint64_t)(cfg.probe_interval * 1000.0);
        }

        uint64_t wake_at = now + 1000;
        if (scan_active) {
            if (scan_deadline < wake_at) wake_at = scan_deadline;
            if (scan_rounds_left > 0 && scan_next_send < wake_at) wake_at = scan_next_send;
            if (is_l3_scan && l3_index < l3_targets.count && l3_next_send < wake_at)
                wake_at = l3_next_send;
        } else if (next_periodic < wake_at) {
            wake_at = next_periodic;
        }

        struct pollfd pfds[MAX_SOCKETS + 1];
        nfds_t nfds = 0;
        for (size_t i = 0; i < socks.count; i++) {
            pfds[nfds].fd = socks.entries[i].fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        nfds_t wake_idx = nfds;
        pfds[nfds].fd = wakeup_r;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        uint64_t cur = ipc_mono_ms();
        int timeout_ms = (wake_at > cur) ? (int)(wake_at - cur) : 0;
        int rc = poll(pfds, nfds, timeout_ms);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) continue;

        /* Handle commands */
        if (pfds[wake_idx].revents & POLLIN) {
            drain_wakeup(wakeup_r);
            for (;;) {
                pthread_mutex_lock(&eng->q_lock);
                cmd_node_t *cmd = eng->q_head;
                if (cmd) {
                    eng->q_head = cmd->next;
                    if (!eng->q_head) eng->q_tail = NULL;
                }
                pthread_mutex_unlock(&eng->q_lock);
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
                        pthread_mutex_lock(&eng->lock);
                        eng->scanning = true;
                        ipc_strlcpy(eng->scan_mode, "l2", sizeof(eng->scan_mode));
                        eng->scan_subnet[0] = '\0';
                        eng->scan_total = 0;
                        eng->scan_completed = 0;
                        eng->scan_cancel = 0;
                        pthread_mutex_unlock(&eng->lock);
                        scan_active = true;
                        is_l3_scan = false;
                        scan_started_mono = ipc_mono_ms();
                        scan_started_wall = ipc_now_ms();
                        scan_deadline = scan_started_mono + (uint64_t)(cfg.scan_wait * 1000.0);
                        scan_next_send = scan_started_mono;
                        scan_rounds_left = cfg.retries;
                        ipc_build_probes(&scan_probes);
                        scan_baseline = stats;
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
                    pthread_mutex_lock(&eng->lock);
                    eng->scanning = true;
                    ipc_strlcpy(eng->scan_mode, "l3", sizeof(eng->scan_mode));
                    ipc_strlcpy(eng->scan_subnet, cmd->subnet, sizeof(eng->scan_subnet));
                    eng->scan_total = cmd->http_targets.count;
                    eng->scan_completed = 0;
                    eng->scan_cancel = 0;
                    pthread_mutex_unlock(&eng->lock);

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
                                pthread_mutex_lock(&eng->lock);
                                eng->scanning = false;
                                pthread_mutex_unlock(&eng->lock);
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

                    pending_scans[pending_scan_cnt++] = cmd;
                    scan_active = true;
                    is_l3_scan = true;
                    scan_started_mono = ipc_mono_ms();
                    scan_started_wall = ipc_now_ms();
                    scan_deadline = scan_started_mono + (uint64_t)(cmd->wait_sec * 1000.0);
                    scan_rounds_left = 0;
                    ipc_build_probes(&scan_probes);
                    scan_baseline = stats;
                    sv_free(&l3_targets);
                    sv_copy(&l3_targets, &cmd->udp_targets);
                    l3_host_count = (int)cmd->http_targets.count;
                    l3_index = 0;
                    l3_next_send = scan_started_mono;
                    ipc_strlcpy(l3_subnet_label, cmd->subnet, sizeof(l3_subnet_label));

                    l3_http_job = calloc(1, sizeof(*l3_http_job));
                    if (l3_http_job) {
                        sv_copy(&l3_http_job->targets, &cmd->http_targets);
                        ipc_strlcpy(l3_http_job->local_ip, iface.address, sizeof(l3_http_job->local_ip));
                        sv_copy(&l3_http_job->skip_ips, &l3_self_ips);
                        if (cmd->n_http_ports > 0) {
                            memcpy(l3_http_job->ports, cmd->http_ports, cmd->n_http_ports * sizeof(int));
                            l3_http_job->nports = cmd->n_http_ports;
                        }
                        l3_http_job->cancel_flag = &eng->scan_cancel;
                        l3_http_job->done_counter = &eng->scan_completed;
                        l3_http_job->wakeup_w = wakeup_w;
                        pthread_mutex_init(&l3_http_job->lock, NULL);
                        pthread_attr_t hattr;
                        pthread_attr_init(&hattr);
                        pthread_attr_setstacksize(&hattr, 256 * 1024);
                        if (pthread_create(&l3_http_job->tid, &hattr, l3_http_job_fn, l3_http_job) == 0) {
                            l3_http_job->started = true;
                        } else {
                            l3_http_job->done = true;
                        }
                        pthread_attr_destroy(&hattr);
                    }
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
    }

    /* Clean teardown */
    if (l3_http_job) {
        if (l3_http_job->started) pthread_join(l3_http_job->tid, NULL);
        for (size_t i = 0; i < l3_http_job->count; i++) ipc_device_free(l3_http_job->devices[i]);
        free(l3_http_job->devices);
        sv_free(&l3_http_job->targets);
        sv_free(&l3_http_job->skip_ips);
        pthread_mutex_destroy(&l3_http_job->lock);
        free(l3_http_job);
    }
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
    pthread_mutex_lock(&eng->q_lock);
    while (eng->q_head) {
        cmd_node_t *c = eng->q_head;
        eng->q_head = c->next;
        pthread_mutex_unlock(&eng->q_lock);
        strbuf_t esb; sb_init(&esb);
        ipc_error_json("发现引擎正在停止", NULL, &esb);
        cmd_node_reply(c, false, esb.data);
        sb_free(&esb);
        pthread_mutex_lock(&eng->q_lock);
    }
    eng->q_tail = NULL;
    pthread_mutex_unlock(&eng->q_lock);

    sv_free(&l3_targets);
    sv_free(&l3_self_ips);
    ipc_cache_free(&cache);
    ipc_close_sockets(&socks);
    ipc_release_lock(lock_fd);
    sv_free(&warnings);
    free(pkt_buf);

    pthread_mutex_lock(&eng->lock);
    eng->scanning = false;
    if (!stop_flag) eng->running = false;
    pthread_mutex_unlock(&eng->lock);
    return NULL;
}

/* ---------------- Engine Public Control API ---------------- */

ipc_engine_t *ipc_engine_create(const ipc_config_t *initial_cfg)
{
    ipc_engine_t *e = calloc(1, sizeof(*e));
    if (!e) return NULL;
    pthread_mutex_init(&e->lock, NULL);
    pthread_mutex_init(&e->op_lock, NULL);
    pthread_mutex_init(&e->q_lock, NULL);
    pthread_mutex_init(&e->start_lock, NULL);
    pthread_cond_init(&e->start_cond, NULL);
    e->config = *initial_cfg;
    e->wakeup_r = -1;
    e->wakeup_w = -1;
    return e;
}

static void stop_worker_locked(ipc_engine_t *e);

void ipc_engine_destroy(ipc_engine_t *e)
{
    if (!e) return;
    pthread_mutex_lock(&e->op_lock);
    stop_worker_locked(e);
    pthread_mutex_unlock(&e->op_lock);
    pthread_cond_destroy(&e->start_cond);
    pthread_mutex_destroy(&e->start_lock);
    pthread_mutex_destroy(&e->q_lock);
    pthread_mutex_destroy(&e->op_lock);
    pthread_mutex_destroy(&e->lock);
    free(e);
}

static bool send_cmd_wait(ipc_engine_t *e, cmd_node_t *cmd, int timeout_sec, strbuf_t *out_sb)
{
    pthread_mutex_lock(&e->lock);
    if (!e->running || !e->has_worker || e->wakeup_w < 0) {
        strbuf_t svc_sb;
        sb_init(&svc_sb);
        service_json_unlocked(e, &svc_sb);
        const char *msg = e->last_error[0] ? e->last_error : "发现引擎已停止";
        ipc_error_json(msg, svc_sb.data, out_sb);
        sb_free(&svc_sb);
        pthread_mutex_unlock(&e->lock);
        cmd_node_unref(cmd);
        cmd_node_unref(cmd);
        return false;
    }
    int wfd = e->wakeup_w;
    pthread_mutex_unlock(&e->lock);

    pthread_mutex_lock(&e->q_lock);
    if (e->q_tail) { e->q_tail->next = cmd; e->q_tail = cmd; }
    else { e->q_head = e->q_tail = cmd; }
    pthread_mutex_unlock(&e->q_lock);

    signal_wakeup(wfd);

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_sec;

    bool got_reply = false;
    bool ok = false;
    pthread_mutex_lock(&cmd->lock);
    while (!cmd->done) {
        int rc = pthread_cond_timedwait(&cmd->cond, &cmd->lock, &ts);
        if (rc == ETIMEDOUT) break;
    }
    if (cmd->done) {
        got_reply = true;
        ok = cmd->ok;
        if (cmd->reply_json.data) sb_append_n(out_sb, cmd->reply_json.data, cmd->reply_json.len);
    }
    pthread_mutex_unlock(&cmd->lock);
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
    if (e->wakeup_r >= 0) { close(e->wakeup_r); e->wakeup_r = -1; }
    if (e->wakeup_w >= 0) { close(e->wakeup_w); e->wakeup_w = -1; }
}

static bool start_worker_locked(ipc_engine_t *e, strbuf_t *out_sb)
{
    int pfd[2];
    if (pipe(pfd) != 0) {
        pthread_mutex_lock(&e->lock);
        ipc_strlcpy(e->last_error, "创建唤醒管道失败", sizeof(e->last_error));
        strbuf_t svc; sb_init(&svc);
        service_json_unlocked(e, &svc);
        sb_append(out_sb, "{\"ok\":false,\"error\":\"创建唤醒管道失败\",\"service\":");
        sb_append(out_sb, svc.data);
        sb_append(out_sb, "}");
        sb_free(&svc);
        pthread_mutex_unlock(&e->lock);
        return false;
    }
    fcntl(pfd[0], F_SETFL, O_NONBLOCK); fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    fcntl(pfd[1], F_SETFL, O_NONBLOCK); fcntl(pfd[1], F_SETFD, FD_CLOEXEC);

    worker_arg_t *wa = calloc(1, sizeof(*wa));
    if (!wa) { close(pfd[0]); close(pfd[1]); return false; }

    pthread_mutex_lock(&e->lock);
    wa->eng = e;
    wa->cfg = e->config;
    wa->wakeup_r = pfd[0];
    wa->wakeup_w = pfd[1];
    e->wakeup_r = pfd[0];
    e->wakeup_w = pfd[1];
    e->last_error[0] = '\0';
    pthread_mutex_unlock(&e->lock);

    pthread_mutex_lock(&e->start_lock);
    e->start_ready = false;
    e->start_ok = false;
    e->start_err[0] = '\0';
    pthread_mutex_unlock(&e->start_lock);

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    int rc = pthread_create(&e->worker, &attr, worker_thread_fn, wa);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        free(wa);
        close_wakeup_pipes(e);
        return false;
    }

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 10;
    pthread_mutex_lock(&e->start_lock);
    while (!e->start_ready) {
        if (pthread_cond_timedwait(&e->start_cond, &e->start_lock, &ts) == ETIMEDOUT) break;
    }
    bool ok = e->start_ready && e->start_ok;
    char serr[256];
    ipc_strlcpy(serr, e->start_err, sizeof(serr));
    pthread_mutex_unlock(&e->start_lock);

    if (!ok) {
        pthread_join(e->worker, NULL);
        pthread_mutex_lock(&e->lock);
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
        pthread_mutex_unlock(&e->lock);
        return false;
    }

    pthread_mutex_lock(&e->lock);
    e->running = true;
    e->has_worker = true;
    e->started_at_ms = ipc_now_ms();
    strbuf_t svc; sb_init(&svc);
    service_json_unlocked(e, &svc);
    sb_append(out_sb, "{\"ok\":true,\"service\":");
    sb_append(out_sb, svc.data);
    sb_append(out_sb, "}");
    sb_free(&svc);
    pthread_mutex_unlock(&e->lock);
    return true;
}

static void stop_worker_locked(ipc_engine_t *e)
{
    e->scan_cancel = 1;
    pthread_mutex_lock(&e->lock);
    bool has = e->has_worker;
    int wfd = e->wakeup_w;
    pthread_mutex_unlock(&e->lock);

    if (has && wfd >= 0) {
        cmd_node_t *stop_cmd = cmd_node_new(CMD_STOP);
        if (stop_cmd) {
            strbuf_t dummy; sb_init(&dummy);
            send_cmd_wait(e, stop_cmd, 5, &dummy);
            sb_free(&dummy);
        }
        pthread_join(e->worker, NULL);
    }

    pthread_mutex_lock(&e->lock);
    e->running = false;
    e->scanning = false;
    e->has_worker = false;
    e->started_at_ms = 0;
    close_wakeup_pipes(e);
    pthread_mutex_unlock(&e->lock);
}

void ipc_engine_list_interfaces_json(ipc_engine_t *eng, strbuf_t *sb)
{
    ipc_iface_t list[MAX_IFACES];
    size_t n = ipc_available_interfaces(list, MAX_IFACES);
    ipc_iface_t def;
    bool has_def = ipc_select_interface(NULL, &def, NULL, 0);

    char cfg_if[32];
    pthread_mutex_lock(&eng->lock);
    ipc_strlcpy(cfg_if, eng->config.interface, sizeof(cfg_if));
    pthread_mutex_unlock(&eng->lock);

    sb_append(sb, "{\"ok\":true,\"interfaces\":[");
    for (size_t i = 0; i < n; i++) {
        if (i > 0) sb_append(sb, ",");
        ipc_iface_to_json(&list[i], sb);
    }
    sb_append(sb, "],\"default_interface\":");
    sb_json_str(sb, has_def ? def.name : (n > 0 ? list[0].name : ""));
    sb_append(sb, ",\"configured_interface\":");
    sb_json_str(sb, cfg_if);
    sb_appendf(sb, ",\"is_root\":%s,\"platform\":\"linux\",\"npcap_available\":false}",
               ipc_is_root() ? "true" : "false");
}

void ipc_engine_get_config_json(ipc_engine_t *eng, strbuf_t *sb)
{
    pthread_mutex_lock(&eng->lock);
    sb_append(sb, "{\"ok\":true,\"config\":");
    ipc_config_to_json(&eng->config, sb);
    sb_append(sb, ",\"service\":");
    service_json_unlocked(eng, sb);
    sb_append(sb, "}");
    pthread_mutex_unlock(&eng->lock);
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
    pthread_mutex_lock(&eng->op_lock);
    pthread_mutex_lock(&eng->lock);
    eng->user_stopped = false;
    ipc_config_t ncfg = eng->config;
    bool has_updates = (updates && updates->type == J_OBJECT && updates->u.obj.count > 0);
    if (has_updates) {
        char err[256] = "";
        if (!apply_config_updates(&eng->config, updates, &ncfg, err, sizeof(err))) {
            pthread_mutex_unlock(&eng->lock);
            pthread_mutex_unlock(&eng->op_lock);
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
        pthread_mutex_unlock(&eng->lock);
        pthread_mutex_unlock(&eng->op_lock);
        return true;
    }
    pthread_mutex_unlock(&eng->lock);

    if (running) stop_worker_locked(eng);
    bool ok = start_worker_locked(eng, sb);
    pthread_mutex_unlock(&eng->op_lock);
    return ok;
}

bool ipc_engine_stop(ipc_engine_t *eng, strbuf_t *sb)
{
    pthread_mutex_lock(&eng->op_lock);
    pthread_mutex_lock(&eng->lock);
    eng->user_stopped = true;
    pthread_mutex_unlock(&eng->lock);

    stop_worker_locked(eng);

    pthread_mutex_lock(&eng->lock);
    sb_append(sb, "{\"ok\":true,\"service\":");
    service_json_unlocked(eng, sb);
    sb_append(sb, "}");
    pthread_mutex_unlock(&eng->lock);
    pthread_mutex_unlock(&eng->op_lock);
    return true;
}

bool ipc_engine_update_config(ipc_engine_t *eng, const jval_t *updates,
                              bool auto_start, strbuf_t *sb)
{
    pthread_mutex_lock(&eng->op_lock);
    pthread_mutex_lock(&eng->lock);
    ipc_config_t ncfg;
    char err[256] = "";
    if (!apply_config_updates(&eng->config, updates, &ncfg, err, sizeof(err))) {
        pthread_mutex_unlock(&eng->lock);
        pthread_mutex_unlock(&eng->op_lock);
        sb_append(sb, "{\"ok\":false,\"error\":");
        sb_json_str(sb, err);
        sb_append(sb, "}");
        return false;
    }
    bool was_running = eng->running && eng->has_worker;
    bool should_start = was_running || auto_start || !eng->user_stopped;
    if (auto_start) eng->user_stopped = false;
    pthread_mutex_unlock(&eng->lock);

    if (was_running) stop_worker_locked(eng);

    pthread_mutex_lock(&eng->lock);
    eng->config = ncfg;
    pthread_mutex_unlock(&eng->lock);

    bool ok = true;
    if (should_start) {
        ok = start_worker_locked(eng, sb);
    } else {
        pthread_mutex_lock(&eng->lock);
        sb_append(sb, "{\"ok\":true,\"service\":");
        service_json_unlocked(eng, sb);
        sb_append(sb, "}");
        pthread_mutex_unlock(&eng->lock);
    }
    pthread_mutex_unlock(&eng->op_lock);
    return ok;
}

void ipc_engine_status(ipc_engine_t *eng, strbuf_t *sb)
{
    pthread_mutex_lock(&eng->lock);
    bool running = eng->running && eng->has_worker;
    if (!running) {
        sb_append(sb, "{\"ok\":true,\"version\":");
        sb_json_str(sb, IPC_VERSION);
        sb_append(sb, ",\"service\":");
        service_json_unlocked(eng, sb);
        sb_append(sb,
                  ",\"interface\":null,\"warnings\":[],\"devices\":[],\"count\":0,"
                  "\"online_count\":0,\"recent_count\":0,\"camera_count\":0,"
                  "\"candidate_count\":0,\"oui_match_count\":0,\"cache_size\":0,"
                  "\"probes_sent\":0,\"datagrams_received\":0,\"arp_packets\":0,\"dhcp_packets\":0}");
        pthread_mutex_unlock(&eng->lock);
        return;
    }
    pthread_mutex_unlock(&eng->lock);

    cmd_node_t *cmd = cmd_node_new(CMD_STATUS);
    if (!cmd) { ipc_error_json("内存不足", NULL, sb); return; }
    send_cmd_wait(eng, cmd, 10, sb);
}

bool ipc_engine_scan(ipc_engine_t *eng, strbuf_t *sb)
{
    pthread_mutex_lock(&eng->lock);
    double sw = eng->config.scan_wait;
    pthread_mutex_unlock(&eng->lock);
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

    pthread_mutex_lock(&eng->lock);
    double sw = eng->config.scan_wait;
    pthread_mutex_unlock(&eng->lock);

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

    int lock_fd = ipc_acquire_lock(err, sizeof(err));
    if (lock_fd < 0) {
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
    uint64_t next_send = started_mono;
    int rounds_left = cfg->retries;
    size_t l3_idx = 0;
    uint64_t l3_next = started_mono;
    double l3_est = (double)((l3_targets.count + L3_BATCH_HOSTS - 1) / L3_BATCH_HOSTS) *
                    ((double)L3_BATCH_INTERVAL_MS / 1000.0);
    double dur = (l3_targets.count > 0 && l3_est + 2.0 > timeout_sec) ? (l3_est + 2.0) : timeout_sec;
    uint64_t deadline = started_mono + (uint64_t)(dur * 1000.0);
    const strvec_t *self_ips = use_mgr ? &mgr.temp_ips : NULL;

    while (pkt_buf) {
        uint64_t now = ipc_mono_ms();
        if (rounds_left > 0 && now >= next_send) {
            stats.probes_sent += ipc_send_round(&socks, &probes, &iface, cfg, &warnings);
            rounds_left--;
            next_send = now + (uint64_t)(cfg->retry_interval * 1000.0);
            continue;
        }
        if (l3_idx < l3_targets.count && now >= l3_next) {
            stats.probes_sent += ipc_send_l3_unicast_batch(
                &socks, &probes, &l3_targets, l3_idx, L3_BATCH_HOSTS,
                iface.address, self_ips, cfg, &warnings);
            l3_idx += L3_BATCH_HOSTS;
            if (l3_idx > l3_targets.count) l3_idx = l3_targets.count;
            l3_next = now + L3_BATCH_INTERVAL_MS;
            continue;
        }
        if (now >= deadline && l3_idx >= l3_targets.count) break;

        uint64_t wake = deadline;
        if (rounds_left > 0 && next_send < wake) wake = next_send;
        if (l3_idx < l3_targets.count && l3_next < wake) wake = l3_next;

        struct pollfd pfds[MAX_SOCKETS];
        for (size_t i = 0; i < socks.count; i++) {
            pfds[i].fd = socks.entries[i].fd;
            pfds[i].events = POLLIN;
            pfds[i].revents = 0;
        }
        int rem = (wake > now) ? (int)(wake - now) : 0;
        if (poll(pfds, (nfds_t)socks.count, rem) > 0) {
            for (size_t i = 0; i < socks.count; i++) {
                if (pfds[i].revents & POLLIN) {
                    drain_socket(&socks.entries[i], &iface, pkt_buf, &cache, self_ips, &stats, &warnings);
                }
            }
        }
    }

    if (http_targets.count > 0) {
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
            size_t hn = ipc_probe_l3_http_targets(&http_targets, iface.address, &skip,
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

    absorb_proc_arp(&iface, socks.layer2_fd < 0, self_ips, &cache, &stats);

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
