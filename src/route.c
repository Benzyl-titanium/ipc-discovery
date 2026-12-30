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
            if (plen < 22 || plen > 32 || !ipc_parse_ipv4_u32(tok, &base)) continue;
            uint32_t mask = ~0U << (32 - plen);
            net = base & mask;
        } else if (dash) {
            *dash = '\0';
            uint32_t sip = 0, eip = 0;
            if (!ipc_parse_ipv4_u32(tok, &sip)) continue;
            char *es = dash + 1;
            if (!strchr(es, '.')) {
                int lo = ipc_parse_int_str(es, -1);
                if (lo < 0 || lo > 255) continue;
                eip = (sip & 0xFFFFFF00U) | (uint32_t)lo;
            } else if (!ipc_parse_ipv4_u32(es, &eip)) {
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
            if (!ipc_parse_ipv4_u32(tok, &ip)) continue;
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
        ipc_u32_to_ipv4(cand, cstr);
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
        if (!ipc_parse_ipv4_u32(mgr->gateway, &gw_u32) || ipc_is_bad_l3_ip(gw_u32)) {
            if (err) snprintf(err, err_sz, "无效的临时路由网关地址: %s", mgr->gateway);
            return false;
        }
    }

    uint32_t local_ip = 0, local_mask = 0;
    bool has_local_net = ipc_parse_ipv4_u32(mgr->iface.address, &local_ip) &&
                         ipc_parse_ipv4_u32(mgr->iface.netmask, &local_mask);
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
        ipc_u32_to_ipv4(nets[i].net, nstr);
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
        if (!ipc_parse_ipv4_u32(mgr->gateway, &gw) || ipc_is_bad_l3_ip(gw)) {
            if (err) snprintf(err, err_sz, "无效的临时路由网关地址: %s", mgr->gateway);
            return false;
        }
    }

    uint32_t local_ip = 0, local_mask = 0;
    bool has_local_net = ipc_parse_ipv4_u32(mgr->iface.address, &local_ip) &&
                         ipc_parse_ipv4_u32(mgr->iface.netmask, &local_mask);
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
        ipc_u32_to_ipv4(nets[i].net, nstr);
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
        if (ipc_parse_ipv4_u32(ip, &v) && (v & mask) == net.net) return true;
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
        if (!ipc_parse_ipv4_u32(mgr->gateway, &gw) || ipc_is_bad_l3_ip(gw)) {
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
    bool has_local_net = ipc_parse_ipv4_u32(mgr->iface.address, &local_ip) &&
                         ipc_parse_ipv4_u32(mgr->iface.netmask, &local_mask);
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
        ipc_u32_to_ipv4(nets[i].net, nstr);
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

/* ---------------- Fast Raw L2 ARP Sweep (Same-Wire L3 Scan) ---------------- */

#ifdef __linux__
static void arp_sweep_drain(int fd, const uint8_t local_mac[6],
                            const uint32_t *t_ips, bool *seen, size_t valid_n,
                            uint64_t wait_ms, volatile int *cancel_flag,
                            ipc_device_t **out_list, size_t max_out, size_t *found)
{
    uint64_t deadline = ipc_mono_ms() + wait_ms;
    uint8_t rbuf[512];
    for (;;) {
        if (cancel_flag && *cancel_flag) break;
        uint64_t now = ipc_mono_ms();
        if (now >= deadline) break;
        int rem = (int)(deadline - now);
        if (rem > 50) rem = 50;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int rc = poll(&pfd, 1, rem);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) continue;

        for (int k = 0; k < 64; k++) {
            struct sockaddr_ll from;
            socklen_t flen = sizeof(from);
            ssize_t rn = recvfrom(fd, rbuf, sizeof(rbuf), 0, (struct sockaddr *)&from, &flen);
            if (rn < 0) break;
            if (from.sll_pkttype == PACKET_OUTGOING) continue;
            if (rn < 42) continue;
            uint16_t etype = (uint16_t)((rbuf[12] << 8) | rbuf[13]);
            size_t off = 14;
            if (etype == 0x8100 || etype == 0x88A8) {
                if (rn < 46) continue;
                etype = (uint16_t)((rbuf[16] << 8) | rbuf[17]);
                off = 18;
            }
            if (etype != 0x0806 || (size_t)rn < off + 28) continue;
            const uint8_t *arp = rbuf + off;
            uint16_t htype = (uint16_t)((arp[0] << 8) | arp[1]);
            uint16_t ptype = (uint16_t)((arp[2] << 8) | arp[3]);
            uint16_t op    = (uint16_t)((arp[6] << 8) | arp[7]);
            if (htype != 1 || ptype != 0x0800 || arp[4] != 6 || arp[5] != 4 || op != 2) continue;
            if (memcmp(arp + 8, local_mac, 6) == 0) continue;
            bool all0 = true, allf = true;
            for (int b = 0; b < 6; b++) {
                if (arp[8 + b] != 0x00) all0 = false;
                if (arp[8 + b] != 0xFF) allf = false;
            }
            if (all0 || allf) continue;

            uint32_t sip_n = 0;
            memcpy(&sip_n, arp + 14, 4);
            uint32_t sip = ntohl(sip_n);
            for (size_t i = 0; i < valid_n; i++) {
                if (t_ips[i] == sip) {
                    if (!seen[i] && *found < max_out) {
                        seen[i] = true;
                        char ip_str[46], mac_str[18];
                        ipc_u32_to_ipv4(sip, ip_str);
                        ipc_format_mac_bytes(arp + 8, mac_str);
                        ipc_device_t *dev = ipc_device_new("arp", ip_str, ipc_now_ms());
                        if (dev) {
                            ipc_strlcpy(dev->ip, ip_str, sizeof(dev->ip));
                            ipc_strlcpy(dev->mac, mac_str, sizeof(dev->mac));
                            out_list[(*found)++] = dev;
                        }
                    }
                    break;
                }
            }
        }
    }
}
#endif

bool ipc_arp_sweep_targets(const char *iface_name, const strvec_t *sender_ips,
                           const char *sender_mac_hex, const strvec_t *targets,
                           volatile int *cancel_flag,
                           ipc_device_t **out_list, size_t max_out, size_t *out_count)
{
    if (out_count) *out_count = 0;
#ifndef __linux__
    (void)iface_name; (void)sender_ips; (void)sender_mac_hex;
    (void)targets; (void)cancel_flag; (void)out_list; (void)max_out;
    return false;
#else
    if (!iface_name || !*iface_name || !sender_mac_hex || strlen(sender_mac_hex) != 17 ||
        !targets || targets->count == 0 || !out_list || max_out == 0) {
        return false;
    }

    uint8_t mac[6];
    unsigned m0, m1, m2, m3, m4, m5;
    if (sscanf(sender_mac_hex, "%x:%x:%x:%x:%x:%x", &m0, &m1, &m2, &m3, &m4, &m5) != 6) {
        return false;
    }
    mac[0] = (uint8_t)m0; mac[1] = (uint8_t)m1; mac[2] = (uint8_t)m2;
    mac[3] = (uint8_t)m3; mac[4] = (uint8_t)m4; mac[5] = (uint8_t)m5;

    unsigned int ifidx = if_nametoindex(iface_name);
    if (ifidx == 0) return false;

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (fd < 0) return false;

    int rbuf_sz = 256 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rbuf_sz, sizeof(rbuf_sz));

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ARP);
    sll.sll_ifindex = (int)ifidx;
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) != 0) {
        close(fd);
        return false;
    }
    ipc_sock_set_nonblock(fd);
    ipc_sock_set_cloexec(fd);

    size_t n = targets->count;
    if (n > MAX_L3_TARGET_IPS) n = MAX_L3_TARGET_IPS;
    uint32_t *t_ips = calloc(n, sizeof(uint32_t));
    bool *seen = calloc(n, sizeof(bool));
    if (!t_ips || !seen) {
        free(t_ips);
        free(seen);
        close(fd);
        return false;
    }
    size_t valid_n = 0;
    for (size_t i = 0; i < n; i++) {
        uint32_t ip_u = 0;
        if (!ipc_parse_ipv4_u32(targets->items[i], &ip_u)) continue;
        if (sender_ips && sv_contains(sender_ips, targets->items[i])) continue;
        t_ips[valid_n++] = ip_u;
    }

    uint32_t s_ips[32];
    size_t s_cnt = 0;
    if (sender_ips) {
        for (size_t i = 0; i < sender_ips->count && s_cnt < 32; i++) {
            uint32_t su = 0;
            if (ipc_parse_ipv4_u32(sender_ips->items[i], &su)) s_ips[s_cnt++] = su;
        }
    }

    size_t found = 0;
    uint8_t frame[42];
    memset(frame, 0, sizeof(frame));
    memset(frame, 0xFF, 6);
    memcpy(frame + 6, mac, 6);
    frame[12] = 0x08; frame[13] = 0x06;
    frame[14] = 0x00; frame[15] = 0x01; /* HTYPE=Ethernet */
    frame[16] = 0x08; frame[17] = 0x00; /* PTYPE=IPv4 */
    frame[18] = 6;    frame[19] = 4;    /* HLEN=6, PLEN=4 */
    frame[20] = 0x00; frame[21] = 0x01; /* OP=REQUEST */
    memcpy(frame + 22, mac, 6);

    for (int pass = 0; pass < 2; pass++) {
        if (cancel_flag && *cancel_flag) break;
        size_t sent_in_batch = 0;
        for (size_t i = 0; i < valid_n; i++) {
            if (cancel_flag && *cancel_flag) break;
            if (seen[i]) continue;
            uint32_t spa = 0;
            for (size_t s = 0; s < s_cnt; s++) {
                if ((s_ips[s] & 0xFFFFFF00U) == (t_ips[i] & 0xFFFFFF00U)) { spa = s_ips[s]; break; }
            }
            if (spa == 0) {
                for (size_t s = 0; s < s_cnt; s++) {
                    if ((s_ips[s] & 0xFFFFFC00U) == (t_ips[i] & 0xFFFFFC00U)) { spa = s_ips[s]; break; }
                }
            }
            if (spa == 0 && s_cnt > 0) spa = s_ips[0];

            uint32_t spa_n = htonl(spa);
            uint32_t tpa_n = htonl(t_ips[i]);
            memcpy(frame + 28, &spa_n, 4);
            memset(frame + 32, 0, 6);
            memcpy(frame + 38, &tpa_n, 4);
            (void)send(fd, frame, sizeof(frame), 0);
            sent_in_batch++;
            if (sent_in_batch >= 24) {
                sent_in_batch = 0;
                arp_sweep_drain(fd, mac, t_ips, seen, valid_n, 10,
                                cancel_flag, out_list, max_out, &found);
            }
        }
        arp_sweep_drain(fd, mac, t_ips, seen, valid_n, (pass == 0) ? 150 : 220,
                        cancel_flag, out_list, max_out, &found);
    }

    free(t_ips);
    free(seen);
    close(fd);
    if (out_count) *out_count = found;
    return true;
#endif
}
