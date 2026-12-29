/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ipc.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#endif

/* ---------------- IPv4 Helpers ---------------- */

static bool parse_ipv4_u32(const char *s, uint32_t *out)
{
    if (!ipc_is_ipv4(s)) return false;
    struct in_addr a;
    if (inet_pton(AF_INET, s, &a) != 1) return false;
    *out = ntohl(a.s_addr);
    return true;
}

static void u32_to_ipv4(uint32_t ip, char out[46])
{
    struct in_addr a = { .s_addr = htonl(ip) };
    inet_ntop(AF_INET, &a, out, 46);
}

static bool is_bad_l3_ip(uint32_t ip)
{
    uint8_t b0 = (uint8_t)(ip >> 24);
    if (ip == 0 || ip == 0xFFFFFFFFU) return true;
    if (b0 == 127) return true;            /* loopback */
    if (b0 >= 224 && b0 <= 239) return true; /* multicast */
    return false;
}

static bool add_l3_ip(uint32_t ip, strvec_t *out, char *err, size_t err_sz)
{
    char s[46];
    u32_to_ipv4(ip, s);
    if (ip == 0xFFFFFFFFU) {
        if (err) ipc_strlcpy(err, "三层扫描不支持全网受限广播地址 255.255.255.255", err_sz);
        return false;
    }
    if (is_bad_l3_ip(ip)) {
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
            if (!parse_ipv4_u32(tok, &base)) {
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
            if (!parse_ipv4_u32(s_str, &sip)) {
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
            } else if (!parse_ipv4_u32(e_str, &eip)) {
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
            if (!parse_ipv4_u32(tok, &ip)) {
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
        if (plen < 22 || plen > 30 || !parse_ipv4_u32(tok, &base)) continue;
        uint32_t mask = ~0U << (32 - plen);
        uint32_t bcast = (base & mask) | (~mask);
        if (bcast != 0xFFFFFFFFU) {
            char s[46];
            u32_to_ipv4(bcast, s);
            sv_add_unique(bcasts_out, s);
        }
    }
    free(copy);
}

/* ---------------- Temporary Route & Secondary IP Manager ---------------- */

typedef struct {
    uint32_t net;
    int      prefixlen;
} net_cidr_t;

static size_t extract_l3_networks(const char *spec, net_cidr_t *out, size_t max_out)
{
    if (!spec) return 0;
    char *copy = strdup(spec);
    if (!copy) return 0;
    size_t count = 0;
    char *save = NULL;

    for (char *tok = ipc_strtok_r(copy, ",; \t\r\n", &save); tok && count < max_out;
         tok = ipc_strtok_r(NULL, ",; \t\r\n", &save)) {
        uint32_t net = 0;
        int plen = 24;
        char *slash = strchr(tok, '/');
        char *dash = strchr(tok, '-');
        if (slash) {
            *slash = '\0';
            uint32_t base = 0;
            plen = ipc_parse_int_str(slash + 1, -1);
            if (plen < 22 || plen > 32 || !parse_ipv4_u32(tok, &base)) continue;
            uint32_t mask = ~0U << (32 - plen);
            net = base & mask;
        } else if (dash) {
            *dash = '\0';
            uint32_t sip = 0, eip = 0;
            if (!parse_ipv4_u32(tok, &sip)) continue;
            char *es = dash + 1;
            if (!strchr(es, '.')) {
                int lo = ipc_parse_int_str(es, -1);
                if (lo < 0 || lo > 255) continue;
                eip = (sip & 0xFFFFFF00U) | (uint32_t)lo;
            } else if (!parse_ipv4_u32(es, &eip)) {
                continue;
            }
            if ((sip & 0xFFFFFF00U) == (eip & 0xFFFFFF00U)) {
                net = sip & 0xFFFFFF00U;
                plen = 24;
            } else {
                /* Cover cross-/24 range with /22 or /24 blocks */
                for (uint32_t cur = sip & 0xFFFFFF00U; cur <= (eip & 0xFFFFFF00U) && count < max_out; cur += 256) {
                    bool dup = false;
                    for (size_t k = 0; k < count; k++) {
                        if (out[k].net == cur && out[k].prefixlen == 24) { dup = true; break; }
                    }
                    if (!dup) { out[count].net = cur; out[count].prefixlen = 24; count++; }
                }
                continue;
            }
        } else {
            uint32_t ip = 0;
            if (!parse_ipv4_u32(tok, &ip)) continue;
            net = ip & 0xFFFFFF00U;
            plen = 24;
        }
        bool dup = false;
        for (size_t k = 0; k < count; k++) {
            if (out[k].net == net && out[k].prefixlen == plen) { dup = true; break; }
        }
        if (!dup) { out[count].net = net; out[count].prefixlen = plen; count++; }
    }
    free(copy);
    return count;
}

static bool arp_probe_ip_free(const char *iface_name, const char *target_ip,
                              const char *sender_mac_hex, int timeout_ms)
{
#ifdef _WIN32
    (void)iface_name; (void)sender_mac_hex; (void)timeout_ms;
    if (!target_ip || !*target_ip) return true;
    struct in_addr tip;
    if (inet_pton(AF_INET, target_ip, &tip) != 1) return true;
    ULONG mac_buf[2] = { 0, 0 };
    ULONG mac_len = 6;
    DWORD rc = SendARP((IPAddr)tip.s_addr, 0, mac_buf, &mac_len);
    return (rc != NO_ERROR);
#elif defined(__APPLE__)
    (void)iface_name; (void)target_ip; (void)sender_mac_hex; (void)timeout_ms;
    return true;
#else
    if (!iface_name || !target_ip || !sender_mac_hex || strlen(sender_mac_hex) != 17) return true;
    uint8_t mac[6];
    unsigned m0, m1, m2, m3, m4, m5;
    if (sscanf(sender_mac_hex, "%x:%x:%x:%x:%x:%x", &m0, &m1, &m2, &m3, &m4, &m5) != 6) return true;
    mac[0]=(uint8_t)m0; mac[1]=(uint8_t)m1; mac[2]=(uint8_t)m2;
    mac[3]=(uint8_t)m3; mac[4]=(uint8_t)m4; mac[5]=(uint8_t)m5;

    struct in_addr tip;
    if (inet_pton(AF_INET, target_ip, &tip) != 1) return true;

    unsigned int ifidx = if_nametoindex(iface_name);
    if (ifidx == 0) return true;

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (fd < 0) return true;

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ARP);
    sll.sll_ifindex = (int)ifidx;
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) != 0) { close(fd); return true; }
    fcntl(fd, F_SETFL, O_NONBLOCK);

    uint8_t frame[42];
    memset(frame, 0, sizeof(frame));
    memset(frame, 0xFF, 6);
    memcpy(frame + 6, mac, 6);
    frame[12] = 0x08; frame[13] = 0x06;
    /* ARP request: sender IP = 0.0.0.0 (RFC 5227 probe), target IP = candidate */
    frame[14] = 0x00; frame[15] = 0x01; /* HTYPE=1 */
    frame[16] = 0x08; frame[17] = 0x00; /* PTYPE=IPv4 */
    frame[18] = 6;    frame[19] = 4;
    frame[20] = 0x00; frame[21] = 0x01; /* OP=REQUEST */
    memcpy(frame + 22, mac, 6);
    memset(frame + 28, 0, 4);
    memset(frame + 32, 0, 6);
    memcpy(frame + 38, &tip.s_addr, 4);

    if (send(fd, frame, sizeof(frame), 0) < 0) { close(fd); return true; }

    bool is_free = true;
    uint64_t deadline = ipc_mono_ms() + (uint64_t)timeout_ms;
    uint8_t rbuf[512];
    while (1) {
        uint64_t now = ipc_mono_ms();
        if (now >= deadline) break;
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int rc = poll(&pfd, 1, (int)(deadline - now));
        if (rc <= 0) break;
        ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);
        if (n < 42) continue;
        uint16_t etype = (uint16_t)((rbuf[12] << 8) | rbuf[13]);
        size_t off = 14;
        if (etype == 0x8100 || etype == 0x88A8) {
            if (n < 46) continue;
            etype = (uint16_t)((rbuf[16] << 8) | rbuf[17]);
            off = 18;
        }
        if (etype != 0x0806) continue;
        const uint8_t *arp = rbuf + off;
        uint16_t op = (uint16_t)((arp[6] << 8) | arp[7]);
        if (op == 2 && memcmp(arp + 14, &tip.s_addr, 4) == 0 && memcmp(arp + 8, mac, 6) != 0) {
            is_free = false;
            break;
        }
    }
    close(fd);
    return is_free;
#endif
}

static bool pick_temp_source_ip(net_cidr_t net, const char *iface_name, const char *local_mac,
                                const strvec_t *existing_arp_ips, char out[46])
{
    out[0] = '\0';
    if (net.prefixlen > 30) return false;
    uint32_t mask = ~0U << (32 - net.prefixlen);
    uint32_t bcast = net.net | (~mask);
    static const uint32_t offsets[] = { 2, 3, 6, 16, 26 };
    char first_cand[46] = "";
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
        if (bcast <= offsets[i]) continue;
        uint32_t cand = bcast - offsets[i];
        if (cand <= net.net || cand >= bcast) continue;
        char cstr[46];
        u32_to_ipv4(cand, cstr);
        if (sv_contains(existing_arp_ips, cstr)) continue;
        if (!first_cand[0]) ipc_strlcpy(first_cand, cstr, sizeof(first_cand));
        if (arp_probe_ip_free(iface_name, cstr, local_mac, 180)) {
            ipc_strlcpy(out, cstr, 46);
            return true;
        }
    }
    if (first_cand[0]) { ipc_strlcpy(out, first_cand, 46); return true; }
    return false;
}

static ipc_mutex_t g_route_mgr_lock = IPC_MUTEX_INITIALIZER;
static temp_route_mgr_t *g_active_mgrs[16];
static size_t g_active_mgr_count = 0;

static void register_active_mgr(temp_route_mgr_t *m)
{
    ipc_mutex_lock(&g_route_mgr_lock);
    if (g_active_mgr_count < 16) g_active_mgrs[g_active_mgr_count++] = m;
    ipc_mutex_unlock(&g_route_mgr_lock);
}

static void unregister_active_mgr(temp_route_mgr_t *m)
{
    ipc_mutex_lock(&g_route_mgr_lock);
    for (size_t i = 0; i < g_active_mgr_count; i++) {
        if (g_active_mgrs[i] == m) {
            memmove(&g_active_mgrs[i], &g_active_mgrs[i + 1],
                    (g_active_mgr_count - i - 1) * sizeof(temp_route_mgr_t *));
            g_active_mgr_count--;
            break;
        }
    }
    ipc_mutex_unlock(&g_route_mgr_lock);
}

void temp_route_cleanup_all_active(void)
{
    ipc_mutex_lock(&g_route_mgr_lock);
    temp_route_mgr_t *copy[16];
    size_t n = g_active_mgr_count;
    memcpy(copy, g_active_mgrs, n * sizeof(temp_route_mgr_t *));
    ipc_mutex_unlock(&g_route_mgr_lock);
    for (size_t i = 0; i < n; i++) temp_route_cleanup(copy[i]);
}

void temp_route_init(temp_route_mgr_t *mgr, const ipc_iface_t *iface,
                     const char *subnet_spec, const char *gateway, bool add_temp_ip)
{
    memset(mgr, 0, sizeof(*mgr));
    if (iface) mgr->iface = *iface;
    if (subnet_spec) ipc_strlcpy(mgr->subnet_spec, subnet_spec, sizeof(mgr->subnet_spec));
    if (gateway) {
        ipc_strlcpy(mgr->gateway, gateway, sizeof(mgr->gateway));
        ipc_trim(mgr->gateway);
    }
    mgr->add_temp_ip = add_temp_ip;
    sv_init(&mgr->temp_ips);
    sv_init(&mgr->applied_items);
}

#ifdef _WIN32

bool temp_route_setup(temp_route_mgr_t *mgr, strvec_t *warnings, char *err, size_t err_sz)
{
    if (!mgr->iface.name[0] || mgr->iface.ifindex == 0) return true;
    if (!ipc_is_root()) {
        ipc_warning_once(warnings,
            "非管理员权限无法创建 Windows 临时路由/辅助 IP（请右键以管理员身份运行）；当前仅依赖系统已有路由");
        return true;
    }

    uint32_t gw_u32 = 0;
    if (mgr->gateway[0]) {
        if (!parse_ipv4_u32(mgr->gateway, &gw_u32) || is_bad_l3_ip(gw_u32)) {
            if (err) snprintf(err, err_sz, "无效的临时路由网关地址: %s", mgr->gateway);
            return false;
        }
    }

    uint32_t local_ip = 0, local_mask = 0;
    bool has_local_net = parse_ipv4_u32(mgr->iface.address, &local_ip) &&
                         parse_ipv4_u32(mgr->iface.netmask, &local_mask);
    uint32_t local_net = local_ip & local_mask;

    strvec_t existing_arp;
    sv_init(&existing_arp);
    ipc_device_t *arp_devs[256];
    size_t an = ipc_read_proc_arp(NULL, "", arp_devs, 256, ipc_now_ms());
    for (size_t i = 0; i < an; i++) {
        sv_add_unique(&existing_arp, arp_devs[i]->ip);
        ipc_device_free(arp_devs[i]);
    }

    net_cidr_t nets[32];
    size_t ncnt = extract_l3_networks(mgr->subnet_spec, nets, 32);
    register_active_mgr(mgr);

    for (size_t i = 0; i < ncnt && mgr->change_count < 32; i++) {
        uint32_t nmask = ~0U << (32 - nets[i].prefixlen);
        if (has_local_net && (nets[i].net & local_mask) == local_net && nmask >= local_mask)
            continue;

        char nstr[46], cidr[64];
        u32_to_ipv4(nets[i].net, nstr);
        snprintf(cidr, sizeof(cidr), "%s/%d", nstr, nets[i].prefixlen);

        if (mgr->gateway[0]) {
            MIB_IPFORWARDROW row;
            memset(&row, 0, sizeof(row));
            row.dwForwardDest = htonl(nets[i].net);
            row.dwForwardMask = htonl(nmask);
            row.dwForwardNextHop = htonl(gw_u32);
            row.dwForwardIfIndex = mgr->iface.ifindex;
            row.dwForwardType = MIB_IPROUTE_TYPE_INDIRECT;
            row.dwForwardProto = MIB_IPPROTO_NETMGMT;
            row.dwForwardMetric1 = 2048;
            DWORD rc = CreateIpForwardEntry(&row);
            if (rc == NO_ERROR) {
                temp_net_change_t *ch = &mgr->changes[mgr->change_count++];
                memset(ch, 0, sizeof(*ch));
                ipc_strlcpy(ch->cidr, cidr, sizeof(ch->cidr));
                ch->is_addr = false;
                ch->win_dest = row.dwForwardDest;
                ch->win_mask = row.dwForwardMask;
                ch->win_gw = row.dwForwardNextHop;
                ch->win_ifidx = row.dwForwardIfIndex;
                char label[160];
                snprintf(label, sizeof(label), "route %s via %s", cidr, mgr->gateway);
                sv_add_unique(&mgr->applied_items, label);
            } else if (rc != ERROR_OBJECT_ALREADY_EXISTS) {
                char msg[256];
                snprintf(msg, sizeof(msg), "添加 Windows 临时网关路由 %s via %s 失败 (err=%lu)",
                         cidr, mgr->gateway, (unsigned long)rc);
                ipc_warning_once(warnings, msg);
            }
        } else if (mgr->add_temp_ip && nets[i].prefixlen <= 30) {
            char cand[46];
            if (pick_temp_source_ip(nets[i], mgr->iface.name, mgr->iface.mac, &existing_arp, cand)) {
                struct in_addr ca;
                if (inet_pton(AF_INET, cand, &ca) == 1) {
                    ULONG nte_ctx = 0, nte_inst = 0;
                    DWORD rc = AddIPAddress((IPAddr)ca.s_addr, (IPMask)htonl(nmask),
                                            mgr->iface.ifindex, &nte_ctx, &nte_inst);
                    if (rc == NO_ERROR) {
                        temp_net_change_t *ch = &mgr->changes[mgr->change_count++];
                        memset(ch, 0, sizeof(*ch));
                        snprintf(ch->cidr, sizeof(ch->cidr), "%s/%d", cand, nets[i].prefixlen);
                        ch->is_addr = true;
                        ch->win_nte_ctx = (uint32_t)nte_ctx;
                        sv_add_unique(&mgr->temp_ips, cand);
                        char label[160];
                        snprintf(label, sizeof(label), "temp-ip %s", ch->cidr);
                        sv_add_unique(&mgr->applied_items, label);
                        ipc_sleep_ms(300); /* allow Windows IP stack to settle */
                    } else if (rc != ERROR_OBJECT_ALREADY_EXISTS) {
                        char msg[256];
                        snprintf(msg, sizeof(msg), "添加 Windows 临时辅助 IP %s/%d 失败 (err=%lu)",
                                 cand, nets[i].prefixlen, (unsigned long)rc);
                        ipc_warning_once(warnings, msg);
                    }
                }
            }
        }
    }

    sv_free(&existing_arp);
    return true;
}

void temp_route_cleanup(temp_route_mgr_t *mgr)
{
    if (!mgr || mgr->cleaned) return;
    mgr->cleaned = true;
    for (size_t k = mgr->change_count; k > 0; k--) {
        temp_net_change_t *ch = &mgr->changes[k - 1];
        if (ch->is_addr) {
            DeleteIPAddress((ULONG)ch->win_nte_ctx);
        } else {
            MIB_IPFORWARDROW row;
            memset(&row, 0, sizeof(row));
            row.dwForwardDest = ch->win_dest;
            row.dwForwardMask = ch->win_mask;
            row.dwForwardNextHop = ch->win_gw;
            row.dwForwardIfIndex = ch->win_ifidx;
            row.dwForwardType = MIB_IPROUTE_TYPE_INDIRECT;
            row.dwForwardProto = MIB_IPPROTO_NETMGMT;
            DeleteIpForwardEntry(&row);
        }
    }
    mgr->change_count = 0;
    unregister_active_mgr(mgr);
}

#elif defined(__APPLE__)

bool temp_route_setup(temp_route_mgr_t *mgr, strvec_t *warnings, char *err, size_t err_sz)
{
    if (!mgr->iface.name[0]) return true;
    if (!ipc_is_root()) {
        ipc_warning_once(warnings,
            "非 root 权限无法创建 macOS 临时路由/辅助 IP（如需免路由跨网段请使用 sudo 运行）；当前仅依赖系统已有路由");
        return true;
    }

    if (mgr->gateway[0]) {
        uint32_t gw = 0;
        if (!parse_ipv4_u32(mgr->gateway, &gw) || is_bad_l3_ip(gw)) {
            if (err) snprintf(err, err_sz, "无效的临时路由网关地址: %s", mgr->gateway);
            return false;
        }
    }

    uint32_t local_ip = 0, local_mask = 0;
    bool has_local_net = parse_ipv4_u32(mgr->iface.address, &local_ip) &&
                         parse_ipv4_u32(mgr->iface.netmask, &local_mask);
    uint32_t local_net = local_ip & local_mask;

    strvec_t existing_arp;
    sv_init(&existing_arp);
    ipc_device_t *arp_devs[256];
    size_t an = ipc_read_proc_arp(NULL, "", arp_devs, 256, ipc_now_ms());
    for (size_t i = 0; i < an; i++) {
        sv_add_unique(&existing_arp, arp_devs[i]->ip);
        ipc_device_free(arp_devs[i]);
    }

    net_cidr_t nets[32];
    size_t ncnt = extract_l3_networks(mgr->subnet_spec, nets, 32);
    register_active_mgr(mgr);

    for (size_t i = 0; i < ncnt && mgr->change_count < 32; i++) {
        uint32_t nmask = ~0U << (32 - nets[i].prefixlen);
        if (has_local_net && (nets[i].net & local_mask) == local_net && nmask >= local_mask)
            continue;
        char nstr[46], cidr[64], cmd_err[256];
        u32_to_ipv4(nets[i].net, nstr);
        snprintf(cidr, sizeof(cidr), "%s/%d", nstr, nets[i].prefixlen);

        if (mgr->gateway[0]) {
            char *av[] = { "/sbin/route", "-n", "add", "-net", cidr, mgr->gateway, NULL };
            int rc = ipc_run_cmd_argv("/sbin/route", av, NULL, 0, cmd_err, sizeof(cmd_err), 3000);
            if (rc == 0) {
                temp_net_change_t *ch = &mgr->changes[mgr->change_count++];
                ipc_strlcpy(ch->cidr, cidr, sizeof(ch->cidr));
                ipc_strlcpy(ch->dev, mgr->iface.name, sizeof(ch->dev));
                ipc_strlcpy(ch->gw, mgr->gateway, sizeof(ch->gw));
                ch->is_addr = false;
                char label[256];
                snprintf(label, sizeof(label), "route %s via %s", cidr, mgr->gateway);
                sv_add_unique(&mgr->applied_items, label);
            } else if (!strstr(cmd_err, "File exists")) {
                char msg[512];
                snprintf(msg, sizeof(msg), "添加 macOS 临时网关路由 %s via %s 失败: %s", cidr, mgr->gateway, cmd_err);
                ipc_warning_once(warnings, msg);
            }
        } else if (mgr->add_temp_ip && nets[i].prefixlen <= 30) {
            char cand[46];
            if (pick_temp_source_ip(nets[i], mgr->iface.name, mgr->iface.mac, &existing_arp, cand)) {
                char ac[64];
                snprintf(ac, sizeof(ac), "%s/%d", cand, nets[i].prefixlen);
                char *av[] = { "/sbin/ifconfig", mgr->iface.name, "alias", ac, "up", NULL };
                int rc = ipc_run_cmd_argv("/sbin/ifconfig", av, NULL, 0, cmd_err, sizeof(cmd_err), 3000);
                if (rc == 0) {
                    temp_net_change_t *ch = &mgr->changes[mgr->change_count++];
                    ipc_strlcpy(ch->cidr, cand, sizeof(ch->cidr));
                    ipc_strlcpy(ch->dev, mgr->iface.name, sizeof(ch->dev));
                    ch->is_addr = true;
                    sv_add_unique(&mgr->temp_ips, cand);
                    char label[256];
                    snprintf(label, sizeof(label), "temp-ip %s on %s", ac, mgr->iface.name);
                    sv_add_unique(&mgr->applied_items, label);
                    ipc_sleep_ms(200);
                } else {
                    char msg[512];
                    snprintf(msg, sizeof(msg), "添加 macOS 临时辅助 IP %s 失败: %s", ac, cmd_err);
                    ipc_warning_once(warnings, msg);
                }
            }
        }
    }

    sv_free(&existing_arp);
    return true;
}

void temp_route_cleanup(temp_route_mgr_t *mgr)
{
    if (!mgr || mgr->cleaned) return;
    mgr->cleaned = true;
    for (size_t k = mgr->change_count; k > 0; k--) {
        temp_net_change_t *ch = &mgr->changes[k - 1];
        if (ch->is_addr) {
            char *av[] = { "/sbin/ifconfig", ch->dev, "-alias", ch->cidr, NULL };
            ipc_run_cmd_argv("/sbin/ifconfig", av, NULL, 0, NULL, 0, 2500);
        } else {
            char *av[] = { "/sbin/route", "-n", "delete", "-net", ch->cidr, ch->gw, NULL };
            ipc_run_cmd_argv("/sbin/route", av, NULL, 0, NULL, 0, 2500);
        }
    }
    mgr->change_count = 0;
    unregister_active_mgr(mgr);
}

#else /* Linux */

static bool route_exists_in_output(const char *route_out, const char *net_cidr)
{
    size_t clen = strlen(net_cidr);
    const char *p = route_out;
    while (p && *p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if ((llen == clen && !memcmp(p, net_cidr, clen)) ||
            (llen > clen && !memcmp(p, net_cidr, clen) && p[clen] == ' ')) {
            return true;
        }
        p = nl ? nl + 1 : NULL;
    }
    return false;
}

static bool dev_has_ip_in_net(const char *addr_out, net_cidr_t net)
{
    uint32_t mask = ~0U << (32 - net.prefixlen);
    const char *p = addr_out;
    while ((p = strstr(p, "inet ")) != NULL) {
        p += 5;
        char ip[46];
        size_t n = 0;
        while (*p && *p != '/' && !isspace((unsigned char)*p) && n + 1 < sizeof(ip))
            ip[n++] = *p++;
        ip[n] = '\0';
        uint32_t v = 0;
        if (parse_ipv4_u32(ip, &v) && (v & mask) == net.net) return true;
    }
    return false;
}

bool temp_route_setup(temp_route_mgr_t *mgr, strvec_t *warnings, char *err, size_t err_sz)
{
    if (!mgr->iface.name[0]) return true;
    if (!ipc_is_root()) {
        ipc_warning_once(warnings,
            "非 root 权限无法创建临时内核路由/辅助 IP（需 root 或 CAP_NET_ADMIN）；当前仅依赖系统已有路由");
        return true;
    }

    if (mgr->gateway[0]) {
        uint32_t gw = 0;
        if (!parse_ipv4_u32(mgr->gateway, &gw) || is_bad_l3_ip(gw)) {
            if (err) snprintf(err, err_sz, "无效的临时路由网关地址: %s", mgr->gateway);
            return false;
        }
    }

    const char *ip_bin = ipc_find_ip_bin();
    if (!ip_bin) {
        ipc_warning_once(warnings, "未找到 ip 命令 (iproute2)，无法配置临时路由/辅助 IP");
        return true;
    }

    uint32_t local_ip = 0, local_mask = 0;
    bool has_local_net = parse_ipv4_u32(mgr->iface.address, &local_ip) &&
                         parse_ipv4_u32(mgr->iface.netmask, &local_mask);
    uint32_t local_net = local_ip & local_mask;

    char *addr_out = calloc(1, 8192);
    char *route_out = calloc(1, 16384);
    if (!addr_out || !route_out) { free(addr_out); free(route_out); return true; }

    char *argv_addr[] = { (char *)ip_bin, "-4", "-o", "addr", "show", "dev", mgr->iface.name, NULL };
    char *argv_route[] = { (char *)ip_bin, "-4", "route", "show", NULL };
    ipc_run_cmd_argv(ip_bin, argv_addr, addr_out, 8192, NULL, 0, 2500);
    ipc_run_cmd_argv(ip_bin, argv_route, route_out, 16384, NULL, 0, 2500);

    /* Existing ARP IPs */
    strvec_t existing_arp;
    sv_init(&existing_arp);
    ipc_device_t *arp_devs[256];
    size_t an = ipc_read_proc_arp(NULL, "", arp_devs, 256, ipc_now_ms());
    for (size_t i = 0; i < an; i++) {
        sv_add_unique(&existing_arp, arp_devs[i]->ip);
        ipc_device_free(arp_devs[i]);
    }

    net_cidr_t nets[32];
    size_t ncnt = extract_l3_networks(mgr->subnet_spec, nets, 32);
    register_active_mgr(mgr);

    for (size_t i = 0; i < ncnt && mgr->change_count < 32; i++) {
        uint32_t nmask = ~0U << (32 - nets[i].prefixlen);
        /* Skip if covered by primary interface subnet */
        if (has_local_net && (nets[i].net & local_mask) == local_net && nmask >= local_mask) {
            continue;
        }
        char nstr[46], cidr[64], cmd_err[256];
        u32_to_ipv4(nets[i].net, nstr);
        snprintf(cidr, sizeof(cidr), "%s/%d", nstr, nets[i].prefixlen);

        if (mgr->gateway[0]) {
            if (route_exists_in_output(route_out, cidr)) continue;
            char *av[] = { (char *)ip_bin, "route", "add", cidr, "via", mgr->gateway,
                           "dev", mgr->iface.name, "metric", "2048", NULL };
            int rc = ipc_run_cmd_argv(ip_bin, av, NULL, 0, cmd_err, sizeof(cmd_err), 3000);
            if (rc == 0) {
                temp_net_change_t *ch = &mgr->changes[mgr->change_count++];
                ipc_strlcpy(ch->cidr, cidr, sizeof(ch->cidr));
                ipc_strlcpy(ch->dev, mgr->iface.name, sizeof(ch->dev));
                ipc_strlcpy(ch->gw, mgr->gateway, sizeof(ch->gw));
                ch->is_addr = false;
                ch->is_link_route = false;
                char label[256];
                snprintf(label, sizeof(label), "route %s via %s dev %s", cidr, mgr->gateway, mgr->iface.name);
                sv_add_unique(&mgr->applied_items, label);
            } else if (!strstr(cmd_err, "File exists")) {
                char msg[512];
                snprintf(msg, sizeof(msg), "添加临时网关路由 %s via %s 失败: %s", cidr, mgr->gateway, cmd_err);
                ipc_warning_once(warnings, msg);
            }
        } else {
            bool added_ip_ok = false;
            if (mgr->add_temp_ip && nets[i].prefixlen <= 30) {
                if (dev_has_ip_in_net(addr_out, nets[i])) {
                    added_ip_ok = true;
                } else {
                    char cand[46];
                    if (pick_temp_source_ip(nets[i], mgr->iface.name, mgr->iface.mac, &existing_arp, cand)) {
                        char ac[64];
                        snprintf(ac, sizeof(ac), "%s/%d", cand, nets[i].prefixlen);
                        char *av[] = { (char *)ip_bin, "addr", "add", ac, "brd", "+", "dev", mgr->iface.name, NULL };
                        int rc = ipc_run_cmd_argv(ip_bin, av, NULL, 0, cmd_err, sizeof(cmd_err), 3000);
                        if (rc == 0) {
                            temp_net_change_t *ch = &mgr->changes[mgr->change_count++];
                            ipc_strlcpy(ch->cidr, ac, sizeof(ch->cidr));
                            ipc_strlcpy(ch->dev, mgr->iface.name, sizeof(ch->dev));
                            ch->is_addr = true;
                            sv_add_unique(&mgr->temp_ips, cand);
                            char label[256];
                            snprintf(label, sizeof(label), "temp-ip %s dev %s", ac, mgr->iface.name);
                            sv_add_unique(&mgr->applied_items, label);
                            added_ip_ok = true;
                        } else if (!strstr(cmd_err, "File exists")) {
                            char msg[512];
                            snprintf(msg, sizeof(msg), "添加临时辅助 IP %s 失败: %s", ac, cmd_err);
                            ipc_warning_once(warnings, msg);
                        }
                    }
                }
            }
            if (!added_ip_ok && mgr->change_count < 32 && !route_exists_in_output(route_out, cidr)) {
                char *av[] = { (char *)ip_bin, "route", "add", cidr, "dev", mgr->iface.name,
                               "scope", "link", "metric", "2048", NULL };
                int rc = ipc_run_cmd_argv(ip_bin, av, NULL, 0, cmd_err, sizeof(cmd_err), 3000);
                if (rc == 0) {
                    temp_net_change_t *ch = &mgr->changes[mgr->change_count++];
                    ipc_strlcpy(ch->cidr, cidr, sizeof(ch->cidr));
                    ipc_strlcpy(ch->dev, mgr->iface.name, sizeof(ch->dev));
                    ch->is_addr = false;
                    ch->is_link_route = true;
                    char label[256];
                    snprintf(label, sizeof(label), "route %s dev %s scope link", cidr, mgr->iface.name);
                    sv_add_unique(&mgr->applied_items, label);
                } else if (!strstr(cmd_err, "File exists")) {
                    char msg[512];
                    snprintf(msg, sizeof(msg), "添加临时直连路由 %s dev %s 失败: %s", cidr, mgr->iface.name, cmd_err);
                    ipc_warning_once(warnings, msg);
                }
            }
        }
    }

    sv_free(&existing_arp);
    free(addr_out);
    free(route_out);
    return true;
}

void temp_route_cleanup(temp_route_mgr_t *mgr)
{
    if (!mgr || mgr->cleaned) return;
    mgr->cleaned = true;
    const char *ip_bin = ipc_find_ip_bin();
    if (ip_bin) {
        for (size_t k = mgr->change_count; k > 0; k--) {
            temp_net_change_t *ch = &mgr->changes[k - 1];
            if (ch->is_addr) {
                char *av[] = { (char *)ip_bin, "addr", "del", ch->cidr, "dev", ch->dev, NULL };
                ipc_run_cmd_argv(ip_bin, av, NULL, 0, NULL, 0, 2500);
            } else if (ch->is_link_route) {
                char *av[] = { (char *)ip_bin, "route", "del", ch->cidr, "dev", ch->dev, NULL };
                ipc_run_cmd_argv(ip_bin, av, NULL, 0, NULL, 0, 2500);
            } else {
                char *av[] = { (char *)ip_bin, "route", "del", ch->cidr, "via", ch->gw, "dev", ch->dev, NULL };
                ipc_run_cmd_argv(ip_bin, av, NULL, 0, NULL, 0, 2500);
            }
        }
    }
    mgr->change_count = 0;
    unregister_active_mgr(mgr);
}

#endif /* _WIN32 */

void temp_route_free(temp_route_mgr_t *mgr)
{
    if (!mgr) return;
    temp_route_cleanup(mgr);
    sv_free(&mgr->temp_ips);
    sv_free(&mgr->applied_items);
}

/* ---------------- L3 Unicast UDP Batch Probing ---------------- */

uint64_t ipc_send_l3_unicast_batch(const ipc_sockset_t *socks, const ipc_probes_t *probes,
                                   const strvec_t *targets, size_t start_idx, size_t batch_len,
                                   const char *local_ip, const strvec_t *skip_ips,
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

        if (IPC_SOCK_VALID(socks->onvif_fd)) {
            sent += (uint64_t)ipc_sendto_nb(socks->onvif_fd, probes->onvif, probes->onvif_len,
                                            ip, WS_DISCOVERY_PORT, "L3 ONVIF unicast", warnings);
            if (!cfg->no_uniview) {
                sent += (uint64_t)ipc_sendto_nb(socks->onvif_fd, probes->uniview, probes->uniview_len,
                                                ip, WS_DISCOVERY_PORT, "L3 Uniview unicast", warnings);
            }
        }
        if (IPC_SOCK_VALID(socks->sadp_fd)) {
            sent += (uint64_t)ipc_sendto_nb(socks->sadp_fd, probes->sadp_unicast, probes->sadp_unicast_len,
                                            ip, SADP_PORT, "L3 SADP unicast", warnings);
            sent += (uint64_t)ipc_sendto_nb(socks->sadp_fd, probes->sadp, probes->sadp_len,
                                            ip, SADP_PORT, "L3 SADP unicast", warnings);
        }
        if (IPC_SOCK_VALID(socks->dvrip_fd)) {
            sent += (uint64_t)ipc_sendto_nb(socks->dvrip_fd, probes->dvrip, probes->dvrip_len,
                                            ip, DAHUA_DVRIP_PORT, "L3 Dahua DVRIP unicast", warnings);
        }
        if (IPC_SOCK_VALID(dhip_fd)) {
            sent += (uint64_t)ipc_sendto_nb(dhip_fd, probes->dhip, probes->dhip_len,
                                            ip, 37810, "L3 Dahua DHIP unicast", warnings);
        }
        if (IPC_SOCK_VALID(socks->tiandy_fd) && probes->tiandy_len > 0) {
            sent += (uint64_t)ipc_sendto_nb(socks->tiandy_fd, probes->tiandy, probes->tiandy_len,
                                            ip, TIANDY_NVSS_PORT, "L3 Tiandy NVSS unicast", warnings);
            sent += (uint64_t)ipc_sendto_nb(socks->tiandy_fd, probes->tiandy, probes->tiandy_len,
                                            ip, TIANDY_NVSS_PORT_ALT, "L3 Tiandy NVSS unicast", warnings);
        }
    }
    return sent;
}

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
    if (!parse_ipv4_u32(ip, &v)) return false;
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
    if (!parse_ipv4_u32(ip, &v) || buf_sz < 64) return 0;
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

static ipc_device_t *probe_single_http_endpoint(const char *ip, int port, uint64_t now_ms,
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
            dev = probe_single_http_endpoint(ip, ctx->ports[p], ctx->now_ms, &ctx->oui_db);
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
        found = probe_single_http_endpoint(ip, ports[i], now_ms, &oui_db);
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

static void probe_camera_serial_unauth(enrich_item_t *it)
{
    int port = (it->http_port > 0 && it->http_port <= 65535) ? it->http_port : 80;
    http_resp_t r;

    /* 1. Standard ONVIF GetDeviceInformation (fast single POST; exits quickly on HTTP 401) */
    if (http_raw_request(it->ip, port, "POST", "/onvif/device_service", SOAP_DEVICE_INFO, SOAP_CTYPE, 600, &r)) {
        if (r.status == 200 && r.body && strstr(r.body, "GetDeviceInformationResponse")) {
            char buf[193];
            if (ipc_xml_find_first(r.body, r.body_len, "SerialNumber", buf, sizeof(buf)) ||
                ipc_xml_find_first(r.body, r.body_len, "HardwareId", buf, sizeof(buf))) {
                ipc_strlcpy(it->extra_serial, buf, sizeof(it->extra_serial));
            }
            if (ipc_xml_find_first(r.body, r.body_len, "FirmwareVersion", buf, sizeof(buf))) {
                ipc_strlcpy(it->extra_firmware, buf, sizeof(it->extra_firmware));
            }
            if (ipc_xml_find_first(r.body, r.body_len, "Model", buf, sizeof(buf))) {
                ipc_strlcpy(it->extra_model, buf, sizeof(it->extra_model));
            }
        }
        http_resp_free(&r);
    }

    /* 2. Uniview LAPI unauthenticated DeviceBasicInfo fallback */
    if (!it->extra_serial[0] &&
        http_raw_request(it->ip, port, "GET", "/LAPI/V1.0/System/DeviceBasicInfo", NULL, NULL, 550, &r)) {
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
                        ipc_strlcpy(it->extra_serial, v, sizeof(it->extra_serial));
                    if (!it->extra_firmware[0] &&
                        ((v = jval_str(jval_get(data, "FirmwareVersion"), NULL)) ||
                         (v = jval_str(jval_get(data, "SoftwareVersion"), NULL))))
                        ipc_strlcpy(it->extra_firmware, v, sizeof(it->extra_firmware));
                    if (!it->extra_model[0] &&
                        ((v = jval_str(jval_get(data, "DeviceModel"), NULL)) ||
                         (v = jval_str(jval_get(data, "Model"), NULL))))
                        ipc_strlcpy(it->extra_model, v, sizeof(it->extra_model));
                }
            }
            json_free(root);
        }
        http_resp_free(&r);
    }
}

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
            it->http_dev = probe_single_http_endpoint(it->ip, 80, pool->now_ms, &pool->oui_db);
        }
        if (it->check_cam_serial) {
            probe_camera_serial_unauth(it);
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
                        char clean_sn[129];
                        ipc_normalize_serial(items[i].extra_serial, d->model, clean_sn, sizeof(clean_sn));
                        if (clean_sn[0] && strcmp(clean_sn, items[i].extra_serial) != 0 && !d->raw_serial[0]) {
                            ipc_strlcpy(d->raw_serial, items[i].extra_serial, sizeof(d->raw_serial));
                        }
                        ipc_strlcpy(d->serial, clean_sn[0] ? clean_sn : items[i].extra_serial, sizeof(d->serial));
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
