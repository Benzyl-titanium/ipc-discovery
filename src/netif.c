/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ipc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <dirent.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#elif defined(__APPLE__)
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#if defined(__has_include)
#if __has_include(<net/if_media.h>)
#include <net/if_media.h>
#endif
#endif
#ifndef IFM_NMASK
#define IFM_NMASK     0x000000e0
#define IFM_TYPE(x)   ((x) & IFM_NMASK)
#define IFM_ETHER     0x00000020
#define IFM_IEEE80211 0x00000080
#define IFM_AVALID    0x00000001
#define IFM_ACTIVE    0x00000002
#endif
#endif

static void calc_broadcast(const char *addr, const char *mask, char out[46])
{
    struct in_addr a, m, b;
    if (inet_pton(AF_INET, addr, &a) == 1 && inet_pton(AF_INET, mask, &m) == 1) {
        b.s_addr = a.s_addr | (~m.s_addr);
        if (inet_ntop(AF_INET, &b, out, 46)) return;
    }
    ipc_strlcpy(out, "255.255.255.255", 46);
}

static bool is_docker_hex_bridge(const char *name)
{
    if (!name || strncmp(name, "br-", 3) != 0) return false;
    const char *p = name + 3;
    size_t len = strlen(p);
    if (len < 8) return false;
    for (size_t i = 0; i < len; i++) {
        if (!isxdigit((unsigned char)p[i])) return false;
    }
    return true;
}

static bool is_virtual_iface_text(const char *s)
{
    if (!s || !*s) return false;
    static const char *const kws[] = {
        "docker", "podman", "veth", "virbr", "cni", "flannel", "calico", "kube",
        "lxc", "lxd", "incus", "vbox", "virtualbox", "vmnet", "vmenet", "vmware",
        "vethernet", "hyper-v", "wsl", "tailscale", "wireguard", "wintun",
        "zerotier", "radmin", "hamachi", "npcap", "loopback", "bluetooth",
        "wan miniport", "openvpn", "tap-windows", "anyconnect", "sangfor",
        "fortinet", "easytier", "clash", "mihomo", "sing-box", "virtual",
        "km-test", "tunnel", NULL
    };
    for (int i = 0; kws[i]; i++) {
        if (ipc_strcasestr(s, kws[i])) return true;
    }
    return false;
}

static bool is_virtual_iface_name(const char *name)
{
    if (!name || !*name) return true;
    if (is_docker_hex_bridge(name) || is_virtual_iface_text(name)) return true;
    if (!strcmp(name, "lo") || !strcmp(name, "Meta")) return true;
    if (!strncmp(name, "bridge", 6) || !strncmp(name, "utun", 4) ||
        !strncmp(name, "awdl", 4) || !strncmp(name, "llw", 3) ||
        !strncmp(name, "anpi", 4) || !strncmp(name, "feth", 4) ||
        !strncmp(name, "ipsec", 5) || !strncmp(name, "gif", 3) ||
        !strncmp(name, "stf", 3) || !strncmp(name, "tun", 3) ||
        !strncmp(name, "tap", 3) || !strncmp(name, "wg", 2) ||
        !strncmp(name, "zt", 2) || !strncmp(name, "dummy", 5) ||
        !strncmp(name, "sit", 3) || !strncmp(name, "gre", 3) ||
        !strncmp(name, "ip6tnl", 6) || !strncmp(name, "xfrm", 4) ||
        !strncmp(name, "ifb", 3) || !strncmp(name, "meta", 4)) {
        return true;
    }
    if (!strncmp(name, "ap", 2) && isdigit((unsigned char)name[2])) return true;
    return false;
}

static bool is_wan_iface_name(const char *name)
{
    if (!name || !*name) return false;
    return !strncmp(name, "wan", 3) || !strncmp(name, "wwan", 4) ||
           !strncmp(name, "ppp", 3) || !strncmp(name, "rmnet", 5) ||
           !strncmp(name, "ccmni", 5) || !strncmp(name, "wwp", 3);
}

int ipc_iface_rank(const ipc_iface_t *iface, int *subrank_out)
{
    if (subrank_out) *subrank_out = 50;
    if (!iface || !iface->name[0]) return 9;

    const char *name = iface->name;
    const char *kind = iface->kind;
    char inferred[16] = "";
    if (!kind[0]) {
        if (is_wan_iface_name(name)) ipc_strlcpy(inferred, "wan", sizeof(inferred));
        else if (is_virtual_iface_name(name) || is_virtual_iface_text(iface->description))
            ipc_strlcpy(inferred, "virtual", sizeof(inferred));
        else if (!strcmp(name, "br-lan") || !strcmp(name, "br0") || !strcmp(name, "lan"))
            ipc_strlcpy(inferred, "bridge", sizeof(inferred));
        else if (!strncmp(name, "wl", 2) || ipc_strcasestr(name, "wi-fi") ||
                 ipc_strcasestr(name, "wlan") || strstr(name, "无线"))
            ipc_strlcpy(inferred, "wifi", sizeof(inferred));
        else if (!strncmp(name, "en", 2) || !strncmp(name, "eth", 3) || !strncmp(name, "em", 2) ||
                 ipc_strcasestr(name, "ethernet") || strstr(name, "以太网"))
            ipc_strlcpy(inferred, "ethernet", sizeof(inferred));
        else
            ipc_strlcpy(inferred, "other", sizeof(inferred));
        kind = inferred;
    }

    if (!strcmp(kind, "wan")) return 9;
    if (!strcmp(kind, "virtual")) return 8;

    bool is_apipa = !strncmp(iface->address, "169.254.", 8);
    bool active = iface->has_carrier && !is_apipa;

    if (subrank_out) {
        static const char *const pref[] = {
            "br-lan", "eth0", "eno1", "enp0s3", "en0", "br0", "lan", "wlan0", NULL
        };
        int sr = 50;
        for (int i = 0; pref[i]; i++) {
            if (!strcmp(name, pref[i])) { sr = i + 1; break; }
        }
        *subrank_out = sr;
    }

    /* OpenWrt / router physical LAN bridge br-lan stays #1 ahead of WAN eth0 */
    if (!strcmp(kind, "bridge") && !strcmp(name, "br-lan") && active) {
        if (subrank_out) *subrank_out = 0;
        return 0;
    }
    if (!strcmp(kind, "ethernet")) return active ? 0 : 4;
    if (!strcmp(kind, "bridge"))   return active ? 1 : 4;
    if (!strcmp(kind, "wifi"))     return active ? 2 : 5;
    return active ? 3 : 5;
}

static int iface_rank_cmp(const void *a, const void *b)
{
    const ipc_iface_t *ia = (const ipc_iface_t *)a;
    const ipc_iface_t *ib = (const ipc_iface_t *)b;
    int sa = 0, sb = 0;
    int ra = ipc_iface_rank(ia, &sa);
    int rb = ipc_iface_rank(ib, &sb);
    if (ra != rb) return (ra < rb) ? -1 : 1;
    if (sa != sb) return (sa < sb) ? -1 : 1;
    return strcmp(ia->name, ib->name);
}

#ifdef _WIN32

size_t ipc_available_interfaces(ipc_iface_t *out, size_t max_out)
{
    ULONG buf_sz = 32768;
    IP_ADAPTER_ADDRESSES *addrs = (IP_ADAPTER_ADDRESSES *)malloc(buf_sz);
    if (!addrs) return 0;
    ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST |
                  GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG rc = GetAdaptersAddresses(AF_INET, flags, NULL, addrs, &buf_sz);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        free(addrs);
        addrs = (IP_ADAPTER_ADDRESSES *)malloc(buf_sz);
        if (!addrs) return 0;
        rc = GetAdaptersAddresses(AF_INET, flags, NULL, addrs, &buf_sz);
    }
    if (rc != NO_ERROR) {
        free(addrs);
        return 0;
    }

    size_t count = 0;
    for (IP_ADAPTER_ADDRESSES *aa = addrs; aa && count < max_out; aa = aa->Next) {
        if (aa->OperStatus != IfOperStatusUp) continue;
        if (aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;

        /* Find first usable IPv4 unicast address */
        IP_ADAPTER_UNICAST_ADDRESS *ua = NULL;
        char ip_str[46] = "";
        int prefix_len = 24;
        for (IP_ADAPTER_UNICAST_ADDRESS *u = aa->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) continue;
            struct sockaddr_in *sin = (struct sockaddr_in *)u->Address.lpSockaddr;
            if (!inet_ntop(AF_INET, &sin->sin_addr, ip_str, sizeof(ip_str))) continue;
            if (!strcmp(ip_str, "0.0.0.0") || !strncmp(ip_str, "127.", 4)) continue;
            ua = u;
            prefix_len = (int)u->OnLinkPrefixLength;
            break;
        }
        if (!ua) continue;

        ipc_iface_t item;
        memset(&item, 0, sizeof(item));
        if (aa->FriendlyName) {
            WideCharToMultiByte(CP_UTF8, 0, aa->FriendlyName, -1,
                                item.name, (int)sizeof(item.name), NULL, NULL);
        }
        if (!item.name[0] && aa->AdapterName) {
            ipc_strlcpy(item.name, aa->AdapterName, sizeof(item.name));
        }
        if (aa->AdapterName) {
            ipc_strlcpy(item.adapter_guid, aa->AdapterName, sizeof(item.adapter_guid));
        }
        if (aa->Description) {
            WideCharToMultiByte(CP_UTF8, 0, aa->Description, -1,
                                item.description, (int)sizeof(item.description), NULL, NULL);
        }
        ipc_strlcpy(item.address, ip_str, sizeof(item.address));
        uint32_t mask_h = (prefix_len <= 0) ? 0U :
                          (prefix_len >= 32 ? 0xFFFFFFFFU : (~0U << (32 - prefix_len)));
        struct in_addr ma;
        ma.s_addr = htonl(mask_h);
        if (!inet_ntop(AF_INET, &ma, item.netmask, sizeof(item.netmask))) {
            ipc_strlcpy(item.netmask, "255.255.255.0", sizeof(item.netmask));
        }
        calc_broadcast(item.address, item.netmask, item.broadcast);
        if (aa->PhysicalAddressLength == 6) {
            ipc_format_mac_bytes(aa->PhysicalAddress, item.mac);
        }
        item.ifindex = (uint32_t)aa->IfIndex;
        item.has_carrier = true;
        if (is_virtual_iface_name(item.name) || is_virtual_iface_text(item.description) ||
            aa->IfType == IF_TYPE_TUNNEL || aa->IfType == IF_TYPE_PROP_VIRTUAL) {
            ipc_strlcpy(item.kind, "virtual", sizeof(item.kind));
        } else if (aa->IfType == IF_TYPE_PPP || is_wan_iface_name(item.name)) {
            ipc_strlcpy(item.kind, "wan", sizeof(item.kind));
        } else if (aa->IfType == IF_TYPE_IEEE80211 ||
                   ipc_strcasestr(item.name, "wi-fi") || ipc_strcasestr(item.name, "wlan") ||
                   strstr(item.name, "无线") ||
                   ipc_strcasestr(item.description, "wi-fi") ||
                   ipc_strcasestr(item.description, "wireless") ||
                   ipc_strcasestr(item.description, "802.11")) {
            ipc_strlcpy(item.kind, "wifi", sizeof(item.kind));
        } else if (aa->IfType == IF_TYPE_ETHERNET_CSMACD || aa->IfType == IF_TYPE_GIGABITETHERNET) {
            ipc_strlcpy(item.kind, "ethernet", sizeof(item.kind));
        } else {
            ipc_strlcpy(item.kind, "other", sizeof(item.kind));
        }
        out[count++] = item;
    }

    free(addrs);
    if (count > 1) qsort(out, count, sizeof(ipc_iface_t), iface_rank_cmp);
    return count;
}

bool ipc_interface_details(const char *name, ipc_iface_t *out, char *err, size_t err_sz)
{
    memset(out, 0, sizeof(*out));
    if (!name || !*name) {
        if (err) ipc_strlcpy(err, "invalid interface name", err_sz);
        return false;
    }
    ipc_iface_t list[MAX_IFACES];
    size_t n = ipc_available_interfaces(list, MAX_IFACES);
    for (size_t i = 0; i < n; i++) {
        if (!strcasecmp(list[i].name, name) || !strcmp(list[i].address, name)) {
            *out = list[i];
            return true;
        }
    }
    if (err) snprintf(err, err_sz, "interface not found or down: %s", name);
    return false;
}

#elif defined(__APPLE__)

size_t ipc_available_interfaces(ipc_iface_t *out, size_t max_out)
{
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0 || !ifas) return 0;

    size_t count = 0;
    for (struct ifaddrs *ifa = ifas; ifa && count < max_out; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK)) continue;

        char ip_str[46] = "";
        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        if (!inet_ntop(AF_INET, &sin->sin_addr, ip_str, sizeof(ip_str))) continue;
        if (!strcmp(ip_str, "0.0.0.0") || !strncmp(ip_str, "127.", 4)) continue;

        bool dup = false;
        for (size_t i = 0; i < count; i++) {
            if (!strcmp(out[i].name, ifa->ifa_name)) { dup = true; break; }
        }
        if (dup) continue;

        ipc_iface_t item;
        memset(&item, 0, sizeof(item));
        ipc_strlcpy(item.name, ifa->ifa_name, sizeof(item.name));
        ipc_strlcpy(item.address, ip_str, sizeof(item.address));
        if (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET) {
            struct sockaddr_in *nm = (struct sockaddr_in *)ifa->ifa_netmask;
            inet_ntop(AF_INET, &nm->sin_addr, item.netmask, sizeof(item.netmask));
        }
        if (!item.netmask[0]) ipc_strlcpy(item.netmask, "255.255.255.0", sizeof(item.netmask));
        if ((ifa->ifa_flags & IFF_BROADCAST) && ifa->ifa_broadaddr &&
            ifa->ifa_broadaddr->sa_family == AF_INET) {
            struct sockaddr_in *br = (struct sockaddr_in *)ifa->ifa_broadaddr;
            inet_ntop(AF_INET, &br->sin_addr, item.broadcast, sizeof(item.broadcast));
        }
        if (!item.broadcast[0] || !strcmp(item.broadcast, "0.0.0.0")) {
            calc_broadcast(item.address, item.netmask, item.broadcast);
        }
        item.ifindex = (uint32_t)if_nametoindex(ifa->ifa_name);
        item.has_carrier = (ifa->ifa_flags & IFF_RUNNING) != 0;
        if (is_wan_iface_name(item.name)) {
            ipc_strlcpy(item.kind, "wan", sizeof(item.kind));
        } else if (is_virtual_iface_name(item.name)) {
            ipc_strlcpy(item.kind, "virtual", sizeof(item.kind));
        } else {
            int mfd = socket(AF_INET, SOCK_DGRAM, 0);
            bool media_ok = false;
            if (mfd >= 0) {
                struct ifmediareq ifmr;
                memset(&ifmr, 0, sizeof(ifmr));
                ipc_strlcpy(ifmr.ifm_name, item.name, sizeof(ifmr.ifm_name));
                if (ioctl(mfd, SIOCGIFMEDIA, &ifmr) == 0) {
                    int mtype = IFM_TYPE(ifmr.ifm_active);
                    if (mtype == 0) mtype = IFM_TYPE(ifmr.ifm_current);
                    if (mtype == IFM_IEEE80211) {
                        ipc_strlcpy(item.kind, "wifi", sizeof(item.kind));
                        media_ok = true;
                    } else if (mtype == IFM_ETHER) {
                        ipc_strlcpy(item.kind, "ethernet", sizeof(item.kind));
                        media_ok = true;
                    }
                    if (ifmr.ifm_status & IFM_AVALID) {
                        item.has_carrier = (ifmr.ifm_status & IFM_ACTIVE) != 0;
                    }
                }
                close(mfd);
            }
            if (!media_ok) {
                ipc_strlcpy(item.kind, !strncmp(item.name, "en", 2) ? "ethernet" : "other",
                            sizeof(item.kind));
            }
        }
        out[count++] = item;
    }

    /* Second pass: attach link-layer MAC addresses from AF_LINK */
    for (struct ifaddrs *ifa = ifas; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_LINK) continue;
        struct sockaddr_dl *sdl = (struct sockaddr_dl *)ifa->ifa_addr;
        if (sdl->sdl_alen != 6) continue;
        const uint8_t *ll = (const uint8_t *)LLADDR(sdl);
        for (size_t i = 0; i < count; i++) {
            if (!strcmp(out[i].name, ifa->ifa_name) && !out[i].mac[0]) {
                ipc_format_mac_bytes(ll, out[i].mac);
                break;
            }
        }
    }

    freeifaddrs(ifas);
    if (count > 1) qsort(out, count, sizeof(ipc_iface_t), iface_rank_cmp);
    return count;
}

bool ipc_interface_details(const char *name, ipc_iface_t *out, char *err, size_t err_sz)
{
    memset(out, 0, sizeof(*out));
    if (!name || !*name) {
        if (err) ipc_strlcpy(err, "invalid interface name", err_sz);
        return false;
    }
    ipc_iface_t list[MAX_IFACES];
    size_t n = ipc_available_interfaces(list, MAX_IFACES);
    for (size_t i = 0; i < n; i++) {
        if (!strcmp(list[i].name, name) || !strcmp(list[i].address, name)) {
            *out = list[i];
            return true;
        }
    }
    if (err) snprintf(err, err_sz, "interface not found or down: %s", name);
    return false;
}

#else /* Linux */

static bool ioctl_ipv4(const char *iface, unsigned long req, char out[46])
{
    out[0] = '\0';
    if (!iface || !*iface || strlen(iface) >= IFNAMSIZ) return false;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ipc_strlcpy(ifr.ifr_name, iface, IFNAMSIZ);
    bool ok = false;
    if (ioctl(fd, req, &ifr) == 0) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
        if (inet_ntop(AF_INET, &sin->sin_addr, out, 46)) ok = true;
    }
    close(fd);
    return ok;
}

static bool ioctl_flags(const char *iface, short *flags_out)
{
    if (!iface || !*iface || strlen(iface) >= IFNAMSIZ) return false;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ipc_strlcpy(ifr.ifr_name, iface, IFNAMSIZ);
    bool ok = (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0);
    if (ok && flags_out) *flags_out = ifr.ifr_flags;
    close(fd);
    return ok;
}

static void read_iface_mac(const char *iface, char out[18])
{
    out[0] = '\0';
    char path[128];
    snprintf(path, sizeof(path), "/sys/class/net/%s/address", iface);
    FILE *fp = fopen(path, "r");
    if (!fp) return;
    char buf[64];
    if (fgets(buf, sizeof(buf), fp)) {
        ipc_trim(buf);
        ipc_normalize_mac(buf, out);
    }
    fclose(fp);
}

static bool linux_is_physical_dev(const char *iface)
{
    if (!iface || !*iface) return false;
    char dev_link[160], resolved[PATH_MAX];
    snprintf(dev_link, sizeof(dev_link), "/sys/class/net/%s/device", iface);
    if (realpath(dev_link, resolved) && !strstr(resolved, "/virtual/")) return true;
    /* Support VLAN sub-interfaces such as eth0.100 / enp3s0.20 */
    const char *dot = strchr(iface, '.');
    if (dot && dot > iface && (size_t)(dot - iface) < 64) {
        char base[64];
        size_t bl = (size_t)(dot - iface);
        memcpy(base, iface, bl);
        base[bl] = '\0';
        snprintf(dev_link, sizeof(dev_link), "/sys/class/net/%s/device", base);
        if (realpath(dev_link, resolved) && !strstr(resolved, "/virtual/")) return true;
    }
    return false;
}

static bool linux_is_wireless(const char *iface)
{
    char p1[160], p2[160];
    struct stat st;
    snprintf(p1, sizeof(p1), "/sys/class/net/%s/wireless", iface);
    snprintf(p2, sizeof(p2), "/sys/class/net/%s/phy80211", iface);
    return (stat(p1, &st) == 0) || (stat(p2, &st) == 0);
}

static bool linux_is_bridge(const char *iface)
{
    char p[160];
    struct stat st;
    snprintf(p, sizeof(p), "/sys/class/net/%s/bridge", iface);
    return stat(p, &st) == 0;
}

static bool linux_bridge_has_physical_port(const char *iface)
{
    char p[160];
    snprintf(p, sizeof(p), "/sys/class/net/%s/brif", iface);
    DIR *d = opendir(p);
    if (!d) return false;
    bool found = false;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (linux_is_physical_dev(de->d_name)) { found = true; break; }
    }
    closedir(d);
    return found;
}

static bool linux_has_carrier(const char *iface, short flags)
{
    char p[160];
    snprintf(p, sizeof(p), "/sys/class/net/%s/carrier", iface);
    FILE *fp = fopen(p, "r");
    if (fp) {
        int val = -1;
        if (fscanf(fp, "%d", &val) == 1) {
            fclose(fp);
            return val > 0;
        }
        fclose(fp);
    }
    return (flags & IFF_RUNNING) != 0;
}

bool ipc_interface_details(const char *name, ipc_iface_t *out, char *err, size_t err_sz)
{
    memset(out, 0, sizeof(*out));
    if (!name || !*name || strlen(name) >= IFNAMSIZ) {
        if (err) snprintf(err, err_sz, "invalid interface name: %s", name ? name : "");
        return false;
    }
    short flags = 0;
    if (!ioctl_flags(name, &flags)) {
        if (err) snprintf(err, err_sz, "cannot inspect interface %s: %s", name, strerror(errno));
        return false;
    }
    if (!(flags & IFF_UP)) {
        if (err) snprintf(err, err_sz, "interface %s is down", name);
        return false;
    }
    if (flags & IFF_LOOPBACK) {
        if (err) snprintf(err, err_sz, "interface %s is loopback", name);
        return false;
    }
    if (!ioctl_ipv4(name, SIOCGIFADDR, out->address) || !strcmp(out->address, "0.0.0.0")) {
        if (err) snprintf(err, err_sz, "interface %s has no usable IPv4 address", name);
        return false;
    }
    if (!ioctl_ipv4(name, SIOCGIFNETMASK, out->netmask)) {
        ipc_strlcpy(out->netmask, "255.255.255.0", sizeof(out->netmask));
    }
    if (!ioctl_ipv4(name, SIOCGIFBRDADDR, out->broadcast) || !strcmp(out->broadcast, "0.0.0.0")) {
        calc_broadcast(out->address, out->netmask, out->broadcast);
    }
    ipc_strlcpy(out->name, name, sizeof(out->name));
    read_iface_mac(name, out->mac);
    out->ifindex = (uint32_t)if_nametoindex(name);
    out->has_carrier = linux_has_carrier(name, flags);

    if (is_wan_iface_name(name)) {
        ipc_strlcpy(out->kind, "wan", sizeof(out->kind));
    } else if (is_virtual_iface_name(name)) {
        ipc_strlcpy(out->kind, "virtual", sizeof(out->kind));
    } else if (linux_is_bridge(name)) {
        ipc_strlcpy(out->kind, linux_bridge_has_physical_port(name) ? "bridge" : "virtual",
                    sizeof(out->kind));
    } else if (linux_is_wireless(name) || !strncmp(name, "wl", 2)) {
        ipc_strlcpy(out->kind, "wifi", sizeof(out->kind));
    } else if (linux_is_physical_dev(name)) {
        ipc_strlcpy(out->kind, "ethernet", sizeof(out->kind));
    } else {
        ipc_strlcpy(out->kind, "virtual", sizeof(out->kind));
    }
    return true;
}

size_t ipc_available_interfaces(ipc_iface_t *out, size_t max_out)
{
    DIR *dir = opendir("/sys/class/net");
    if (!dir) return 0;
    size_t count = 0;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL && count < max_out) {
        if (de->d_name[0] == '.' || !strcmp(de->d_name, "lo")) continue;
        ipc_iface_t item;
        if (ipc_interface_details(de->d_name, &item, NULL, 0)) {
            out[count++] = item;
        }
    }
    closedir(dir);
    if (count > 1) qsort(out, count, sizeof(ipc_iface_t), iface_rank_cmp);
    return count;
}

#endif /* _WIN32 */

bool ipc_select_interface(const char *requested, ipc_iface_t *out, char *err, size_t err_sz)
{
    if (requested && *requested) {
        return ipc_interface_details(requested, out, err, err_sz);
    }
    ipc_iface_t list[MAX_IFACES];
    size_t n = ipc_available_interfaces(list, MAX_IFACES);
    if (n == 0) {
        if (err) ipc_strlcpy(err, "no UP, non-loopback interface with an IPv4 address was found", err_sz);
        return false;
    }
    /* list[] is already sorted by iface_rank_cmp (Wired > Physical Bridge > Wi-Fi > Virtual) */
    *out = list[0];
    return true;
}

static void bind_to_device(ipc_sock_t fd, const char *iface, strvec_t *warnings)
{
#if defined(SO_BINDTODEVICE) && !defined(_WIN32)
    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface, (socklen_t)(strlen(iface) + 1)) != 0) {
        if (errno == EPERM || errno == EACCES) {
            ipc_warning_once(warnings, "SO_BINDTODEVICE 未授权（非 root 模式）：已退回标准多播/路由绑定");
        } else {
            char msg[160];
            snprintf(msg, sizeof(msg), "SO_BINDTODEVICE(%s) failed: %s", iface, strerror(errno));
            ipc_warning_once(warnings, msg);
        }
    }
#else
    (void)fd; (void)iface; (void)warnings;
#endif
}

static ipc_sock_t make_udp_socket(const char *iface, const char *local_ip, uint16_t port,
                                  bool reuse_addr, bool fallback_ephemeral,
                                  const char *mcast_group, strvec_t *warnings, char *err, size_t err_sz)
{
    char ebuf[128];
    ipc_sock_t fd = (ipc_sock_t)socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (!IPC_SOCK_VALID(fd)) {
        if (err) snprintf(err, err_sz, "socket(): %s", ipc_sock_strerror(ipc_sock_errno(), ebuf, sizeof(ebuf)));
        return IPC_INVALID_SOCK;
    }
    ipc_sock_disable_udp_connreset(fd);
    int one = 1;
    if (reuse_addr) ipc_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    ipc_setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    int buf_sz = 1024 * 1024;
    ipc_setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    ipc_setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    bind_to_device(fd, iface, warnings);

    struct in_addr local_addr;
    inet_pton(AF_INET, local_ip, &local_addr);
    ipc_setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &local_addr, sizeof(local_addr));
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
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(port);
    if (bind((SOCKET_CAST)fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        int berr = ipc_sock_errno();
        if (fallback_ephemeral) {
            char msg[256];
            snprintf(msg, sizeof(msg),
                     "Dahua UDP/%u could not be bound; using a temporary source port: %s",
                     port, ipc_sock_strerror(berr, ebuf, sizeof(ebuf)));
            ipc_warning_once(warnings, msg);
            sa.sin_port = 0;
            if (bind((SOCKET_CAST)fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
                if (err) snprintf(err, err_sz, "bind(0): %s",
                                  ipc_sock_strerror(ipc_sock_errno(), ebuf, sizeof(ebuf)));
                ipc_close_sock(fd);
                return IPC_INVALID_SOCK;
            }
        } else {
            if (err) snprintf(err, err_sz, "bind(%u): %s", port,
                              ipc_sock_strerror(berr, ebuf, sizeof(ebuf)));
            ipc_close_sock(fd);
            return IPC_INVALID_SOCK;
        }
    }

    if (mcast_group && *mcast_group) {
        struct ip_mreq mreq;
        memset(&mreq, 0, sizeof(mreq));
        inet_pton(AF_INET, mcast_group, &mreq.imr_multiaddr);
        mreq.imr_interface = local_addr;
        if (ipc_setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) != 0) {
            if (!fallback_ephemeral) {
                if (err) snprintf(err, err_sz, "IP_ADD_MEMBERSHIP(%s): %s", mcast_group,
                                  ipc_sock_strerror(ipc_sock_errno(), ebuf, sizeof(ebuf)));
                ipc_close_sock(fd);
                return IPC_INVALID_SOCK;
            }
        }
    }

    ipc_sock_set_nonblock(fd);
    ipc_sock_set_cloexec(fd);
    return fd;
}

static ipc_sock_t make_sadp6_socket(uint32_t ifidx)
{
    if (ifidx == 0) return IPC_INVALID_SOCK;
    ipc_sock_t fd = (ipc_sock_t)socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (!IPC_SOCK_VALID(fd)) return IPC_INVALID_SOCK;
    ipc_sock_disable_udp_connreset(fd);
    int one = 1, hops = 1, loop = 0;
    ipc_setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    ipc_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef _WIN32
    DWORD widx = (DWORD)ifidx;
    ipc_setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &widx, sizeof(widx));
#else
    unsigned int uidx = (unsigned int)ifidx;
    ipc_setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &uidx, sizeof(uidx));
#endif
    ipc_setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops));
    ipc_setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &loop, sizeof(loop));

    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(SADP_PORT);
    sa.sin6_addr = in6addr_any;
    if (bind((SOCKET_CAST)fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        ipc_close_sock(fd);
        return IPC_INVALID_SOCK;
    }
    struct ipv6_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    inet_pton(AF_INET6, SADP_IPV6_GROUP, &mreq.ipv6mr_multiaddr);
    mreq.ipv6mr_interface = ifidx;
    if (ipc_setsockopt(fd, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) != 0) {
        ipc_close_sock(fd);
        return IPC_INVALID_SOCK;
    }
    ipc_sock_set_nonblock(fd);
    ipc_sock_set_cloexec(fd);
    return fd;
}

#ifdef _WIN32
/* Runtime dynamic loader for Npcap / WinPcap (wpcap.dll): zero link-time DLL dependency.
 * Enables native L2 Hikvision CSADP (0x8033) and real-time ARP/DHCP/LLDP sniffing on Windows
 * whenever Npcap or WinPcap is installed; falls back cleanly to GetIpNetTable otherwise. */
typedef struct ipc_pcap_handle ipc_pcap_t;

struct ipc_pcap_pkthdr {
    struct timeval ts;   /* Winsock2: long tv_sec, long tv_usec (8 bytes on Win32/Win64) */
    uint32_t       caplen;
    uint32_t       len;
};

struct ipc_bpf_program {
    unsigned int bf_len;
    void        *bf_insns;
};

_Static_assert(sizeof(struct timeval) == 8, "Windows struct timeval must be 8 bytes");
_Static_assert(sizeof(struct ipc_pcap_pkthdr) == 16, "Windows pcap_pkthdr must be 16 bytes");

typedef ipc_pcap_t *(*fn_pcap_open_live)(const char *device, int snaplen, int promisc, int to_ms, char *errbuf);
typedef void        (*fn_pcap_close)(ipc_pcap_t *p);
typedef int         (*fn_pcap_datalink)(ipc_pcap_t *p);
typedef int         (*fn_pcap_setnonblock)(ipc_pcap_t *p, int nonblock, char *errbuf);
typedef int         (*fn_pcap_setmintocopy)(ipc_pcap_t *p, int size);
typedef int         (*fn_pcap_next_ex)(ipc_pcap_t *p, struct ipc_pcap_pkthdr **pkt_header, const uint8_t **pkt_data);
typedef int         (*fn_pcap_sendpacket)(ipc_pcap_t *p, const uint8_t *buf, int size);
typedef int         (*fn_pcap_compile)(ipc_pcap_t *p, struct ipc_bpf_program *fp, const char *str, int optimize, uint32_t netmask);
typedef int         (*fn_pcap_setfilter)(ipc_pcap_t *p, struct ipc_bpf_program *fp);
typedef void        (*fn_pcap_freecode)(struct ipc_bpf_program *fp);

typedef struct {
    bool                 loaded;
    bool                 ready;
    HMODULE              mod;
    fn_pcap_open_live    open_live;
    fn_pcap_close        close;
    fn_pcap_datalink     datalink;
    fn_pcap_setnonblock  setnonblock;
    fn_pcap_setmintocopy setmintocopy;
    fn_pcap_next_ex      next_ex;
    fn_pcap_sendpacket   sendpacket;
    fn_pcap_compile      compile;
    fn_pcap_setfilter    setfilter;
    fn_pcap_freecode     freecode;
} win_pcap_api_t;

static win_pcap_api_t g_wpcap;
static ipc_mutex_t    g_wpcap_lock = IPC_MUTEX_INITIALIZER;

static bool win_pcap_load(void)
{
    ipc_mutex_lock(&g_wpcap_lock);
    if (g_wpcap.loaded) {
        bool ok = g_wpcap.ready;
        ipc_mutex_unlock(&g_wpcap_lock);
        return ok;
    }
    g_wpcap.loaded = true;

    char sysdir[MAX_PATH] = "";
    UINT n = GetSystemDirectoryA(sysdir, sizeof(sysdir));
    HMODULE mod = NULL;
    if (n > 0 && n < sizeof(sysdir) - 32) {
        char dllpath[MAX_PATH];
        snprintf(dllpath, sizeof(dllpath), "%s\\Npcap\\wpcap.dll", sysdir);
        mod = LoadLibraryExA(dllpath, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
        if (!mod) {
            snprintf(dllpath, sizeof(dllpath), "%s\\wpcap.dll", sysdir);
            mod = LoadLibraryExA(dllpath, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
        }
    }
    if (!mod) {
        ipc_mutex_unlock(&g_wpcap_lock);
        return false;
    }

    g_wpcap.mod          = mod;
    g_wpcap.open_live    = (fn_pcap_open_live)(uintptr_t)GetProcAddress(mod, "pcap_open_live");
    g_wpcap.close        = (fn_pcap_close)(uintptr_t)GetProcAddress(mod, "pcap_close");
    g_wpcap.datalink     = (fn_pcap_datalink)(uintptr_t)GetProcAddress(mod, "pcap_datalink");
    g_wpcap.setnonblock  = (fn_pcap_setnonblock)(uintptr_t)GetProcAddress(mod, "pcap_setnonblock");
    g_wpcap.setmintocopy = (fn_pcap_setmintocopy)(uintptr_t)GetProcAddress(mod, "pcap_setmintocopy");
    g_wpcap.next_ex      = (fn_pcap_next_ex)(uintptr_t)GetProcAddress(mod, "pcap_next_ex");
    g_wpcap.sendpacket   = (fn_pcap_sendpacket)(uintptr_t)GetProcAddress(mod, "pcap_sendpacket");
    g_wpcap.compile      = (fn_pcap_compile)(uintptr_t)GetProcAddress(mod, "pcap_compile");
    g_wpcap.setfilter    = (fn_pcap_setfilter)(uintptr_t)GetProcAddress(mod, "pcap_setfilter");
    g_wpcap.freecode     = (fn_pcap_freecode)(uintptr_t)GetProcAddress(mod, "pcap_freecode");

    if (g_wpcap.open_live && g_wpcap.close && g_wpcap.datalink &&
        g_wpcap.setnonblock && g_wpcap.next_ex && g_wpcap.sendpacket) {
        g_wpcap.ready = true;
    } else {
        FreeLibrary(mod);
        g_wpcap.mod = NULL;
    }
    bool ok = g_wpcap.ready;
    ipc_mutex_unlock(&g_wpcap_lock);
    return ok;
}

static void *win_pcap_open_iface(const ipc_iface_t *iface, char *err, size_t err_sz)
{
    if (err && err_sz > 0) err[0] = '\0';
    if (!iface || !iface->adapter_guid[0] || !win_pcap_load()) return NULL;

    char devname[128];
    if (!strncmp(iface->adapter_guid, "\\Device\\NPF_", 12)) {
        ipc_strlcpy(devname, iface->adapter_guid, sizeof(devname));
    } else {
        snprintf(devname, sizeof(devname), "\\Device\\NPF_%s", iface->adapter_guid);
    }

    char ebuf[256] = "";
    ipc_pcap_t *h = g_wpcap.open_live(devname, 2048, 1, 10, ebuf);
    if (!h) {
        /* Some Wi-Fi/virtual drivers reject promiscuous mode; retry non-promiscuous */
        h = g_wpcap.open_live(devname, 2048, 0, 10, ebuf);
    }
    if (!h) {
        if (err && err_sz > 0) ipc_strlcpy(err, ebuf[0] ? ebuf : "open failed", err_sz);
        return NULL;
    }

    if (g_wpcap.datalink(h) != 1) { /* 1 == DLT_EN10MB (Ethernet) */
        g_wpcap.close(h);
        if (err && err_sz > 0) ipc_strlcpy(err, "non-Ethernet datalink", err_sz);
        return NULL;
    }

    if (g_wpcap.setmintocopy) (void)g_wpcap.setmintocopy(h, 1);

    if (g_wpcap.setnonblock(h, 1, ebuf) != 0) {
        g_wpcap.close(h);
        if (err && err_sz > 0) ipc_strlcpy(err, ebuf[0] ? ebuf : "setnonblock failed", err_sz);
        return NULL;
    }

    if (g_wpcap.compile && g_wpcap.setfilter && g_wpcap.freecode) {
        static const char FILTER_VLAN[] =
            "(ether proto 0x8033 or arp or ether proto 0x88cc or (udp and src port 68 and dst port 67)) or "
            "(vlan and (ether proto 0x8033 or arp or ether proto 0x88cc or (udp and src port 68 and dst port 67)))";
        static const char FILTER_BASIC[] =
            "ether proto 0x8033 or arp or ether proto 0x88cc or (udp and port 67)";
        struct ipc_bpf_program fp;
        memset(&fp, 0, sizeof(fp));
        if (g_wpcap.compile(h, &fp, FILTER_VLAN, 1, 0xFFFFFFFFU) == 0 ||
            g_wpcap.compile(h, &fp, FILTER_BASIC, 1, 0xFFFFFFFFU) == 0) {
            (void)g_wpcap.setfilter(h, &fp);
            g_wpcap.freecode(&fp);
        }
    }
    return (void *)h;
}

static void win_pcap_close(void *handle)
{
    if (handle && g_wpcap.ready && g_wpcap.close) {
        g_wpcap.close((ipc_pcap_t *)handle);
    }
}
#endif /* _WIN32 */

bool ipc_npcap_available(void)
{
#ifdef _WIN32
    return win_pcap_load();
#else
    return false;
#endif
}

bool ipc_l2_send_frame(const ipc_sockset_t *socks, const uint8_t *frame, size_t len)
{
    if (!socks || !frame || len < 14) return false;
#ifdef _WIN32
    if (socks->pcap_handle && g_wpcap.ready && g_wpcap.sendpacket) {
        return g_wpcap.sendpacket((ipc_pcap_t *)socks->pcap_handle, frame, (int)len) == 0;
    }
    return false;
#else
    if (IPC_SOCK_VALID(socks->layer2_fd)) {
        return ipc_send_nosig(socks->layer2_fd, frame, len) == (ptrdiff_t)len;
    }
    return false;
#endif
}

int ipc_pcap_recv_frame(void *pcap_handle, uint8_t *out, size_t out_sz)
{
#ifdef _WIN32
    if (!pcap_handle || !out || out_sz == 0 || !g_wpcap.ready || !g_wpcap.next_ex) return 0;
    struct ipc_pcap_pkthdr *hdr = NULL;
    const uint8_t *data = NULL;
    int r = g_wpcap.next_ex((ipc_pcap_t *)pcap_handle, &hdr, &data);
    if (r == 1 && hdr && data && hdr->caplen > 0) {
        size_t n = hdr->caplen < out_sz ? (size_t)hdr->caplen : out_sz;
        memcpy(out, data, n);
        return (int)n;
    }
    return (r == 0) ? 0 : -1;
#else
    (void)pcap_handle; (void)out; (void)out_sz;
    return 0;
#endif
}

static ipc_sock_t make_layer2_socket(const char *iface, int *err_no)
{
#ifndef __linux__
    (void)iface;
    if (err_no) *err_no = 0;
    return IPC_INVALID_SOCK;
#else
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        if (err_no) *err_no = errno;
        return -1;
    }
    unsigned int idx = if_nametoindex(iface);
    if (idx == 0) {
        if (err_no) *err_no = errno ? errno : ENODEV;
        close(fd);
        return -1;
    }
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = (int)idx;
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) != 0) {
        if (err_no) *err_no = errno;
        close(fd);
        return -1;
    }
    ipc_sock_set_nonblock(fd);
    ipc_sock_set_cloexec(fd);
    return fd;
#endif
}

static void add_sock_entry(ipc_sockset_t *socks, ipc_sock_t fd, const char *name, bool is_l2)
{
    if (!IPC_SOCK_VALID(fd) || socks->count >= MAX_SOCKETS) return;
    socks->entries[socks->count].fd = fd;
    ipc_strlcpy(socks->entries[socks->count].name, name, sizeof(socks->entries[0].name));
    socks->entries[socks->count].is_layer2 = is_l2;
    socks->count++;
}

bool ipc_open_sockets(const ipc_config_t *cfg, ipc_iface_t *iface_out,
                      ipc_sockset_t *socks, strvec_t *warnings, char *err, size_t err_sz)
{
    memset(socks, 0, sizeof(*socks));
    socks->onvif_fd = IPC_INVALID_SOCK;
    socks->sadp_fd = IPC_INVALID_SOCK;
    socks->sadp6_fd = IPC_INVALID_SOCK;
    socks->dvrip_fd = IPC_INVALID_SOCK;
    socks->dhip_fds[0] = socks->dhip_fds[1] = socks->dhip_fds[2] = IPC_INVALID_SOCK;
    socks->xiongmai_fd = IPC_INVALID_SOCK;
    socks->tiandy_fd = IPC_INVALID_SOCK;
    socks->escp_fd = IPC_INVALID_SOCK;
    socks->layer2_fd = IPC_INVALID_SOCK;

    if (!ipc_select_interface(cfg->interface, iface_out, err, err_sz)) {
        return false;
    }

    char serr[160];
    if (!cfg->no_onvif) {
        ipc_sock_t fd = make_udp_socket(iface_out->name, iface_out->address, WS_DISCOVERY_SOURCE_PORT,
                                        true, false, NULL, warnings, serr, sizeof(serr));
        if (IPC_SOCK_VALID(fd)) {
            socks->onvif_fd = fd;
            add_sock_entry(socks, fd, "onvif", false);
        } else {
            char msg[220];
            snprintf(msg, sizeof(msg), "ONVIF listener UDP/%d could not be opened: %s",
                     WS_DISCOVERY_SOURCE_PORT, serr);
            ipc_warning_once(warnings, msg);
        }
    }

    if (!cfg->no_sadp) {
        ipc_sock_t fd = make_udp_socket(iface_out->name, iface_out->address, SADP_PORT,
                                        true, false, WS_DISCOVERY_GROUP, warnings, serr, sizeof(serr));
        if (IPC_SOCK_VALID(fd)) {
            socks->sadp_fd = fd;
            add_sock_entry(socks, fd, "sadp", false);
        } else {
            char msg[220];
            snprintf(msg, sizeof(msg), "SADP listener UDP/%d could not be opened: %s",
                     SADP_PORT, serr);
            ipc_warning_once(warnings, msg);
        }
        ipc_sock_t fd6 = make_sadp6_socket(iface_out->ifindex);
        if (IPC_SOCK_VALID(fd6)) {
            socks->sadp6_fd = fd6;
            add_sock_entry(socks, fd6, "sadp6", false);
        }
    }

    if (!cfg->no_dahua) {
        ipc_sock_t fd = make_udp_socket(iface_out->name, iface_out->address, DAHUA_DVRIP_SOURCE_PORT,
                                        false, true, NULL, warnings, serr, sizeof(serr));
        if (IPC_SOCK_VALID(fd)) {
            socks->dvrip_fd = fd;
            add_sock_entry(socks, fd, "dahua-dvrip", false);
        } else {
            char msg[220];
            snprintf(msg, sizeof(msg), "Dahua DVRIP listener could not be opened: %s", serr);
            ipc_warning_once(warnings, msg);
        }

        static const uint16_t dhip_src_ports[3] = { 37809, 37810, 37811 };
        for (int i = 0; i < 3; i++) {
            const char *mgroup = (dhip_src_ports[i] == 37810) ? DAHUA_DHIP_GROUP : NULL;
            ipc_sock_t dfd = make_udp_socket(iface_out->name, iface_out->address, dhip_src_ports[i],
                                             false, true, mgroup, warnings, serr, sizeof(serr));
            if (IPC_SOCK_VALID(dfd)) {
                socks->dhip_fds[i] = dfd;
                char sname[32];
                snprintf(sname, sizeof(sname), "dahua-dhip-%u", dhip_src_ports[i]);
                add_sock_entry(socks, dfd, sname, false);
            } else {
                char msg[220];
                snprintf(msg, sizeof(msg), "Dahua DHIP listener UDP/%u could not be opened: %s",
                         dhip_src_ports[i], serr);
                ipc_warning_once(warnings, msg);
            }
        }
    }

    if (!cfg->no_xiongmai) {
        ipc_sock_t xfd = make_udp_socket(iface_out->name, iface_out->address, XIONGMAI_PORT,
                                         true, true, NULL, warnings, serr, sizeof(serr));
        if (IPC_SOCK_VALID(xfd)) {
            socks->xiongmai_fd = xfd;
            add_sock_entry(socks, xfd, "xiongmai", false);
        }
    }

    if (!cfg->no_tiandy) {
        ipc_sock_t tfd = make_udp_socket(iface_out->name, iface_out->address, TIANDY_NVSS_SOURCE_PORT,
                                         true, true, TIANDY_NVSS_GROUP, warnings, serr, sizeof(serr));
        if (IPC_SOCK_VALID(tfd)) {
            /* Tiandy devices also answer on WS-Discovery multicast group 239.255.255.250 */
            struct ip_mreq mreq2;
            memset(&mreq2, 0, sizeof(mreq2));
            if (inet_pton(AF_INET, WS_DISCOVERY_GROUP, &mreq2.imr_multiaddr) == 1 &&
                inet_pton(AF_INET, iface_out->address, &mreq2.imr_interface) == 1) {
                ipc_setsockopt(tfd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq2, sizeof(mreq2));
            }
            socks->tiandy_fd = tfd;
            add_sock_entry(socks, tfd, "tiandy-nvss", false);
        }
    }

    /* TP-Link Easy Smart ESCP switch discovery listener (UDP 29809 -> 29808) */
    {
        ipc_sock_t efd = make_udp_socket(iface_out->name, iface_out->address, TPLINK_ESCP_SOURCE_PORT,
                                         true, true, NULL, warnings, serr, sizeof(serr));
        if (IPC_SOCK_VALID(efd)) {
            socks->escp_fd = efd;
            add_sock_entry(socks, efd, "tplink-escp", false);
        }
    }

    int l2_err = 0;
    ipc_sock_t l2fd = make_layer2_socket(iface_out->name, &l2_err);
    if (IPC_SOCK_VALID(l2fd)) {
        socks->layer2_fd = l2fd;
        add_sock_entry(socks, l2fd, "layer2", true);
    } else {
#ifdef _WIN32
        char perr[256] = "";
        if (win_pcap_load()) {
            socks->pcap_handle = win_pcap_open_iface(iface_out, perr, sizeof(perr));
            if (!socks->pcap_handle) {
                if (!ipc_is_root() &&
                    (ipc_strcasestr(perr, "denied") || ipc_strcasestr(perr, "access") ||
                     ipc_strcasestr(perr, "privilege") || ipc_strcasestr(perr, "admin"))) {
                    ipc_warning_once(warnings,
                        "检测到 Npcap 但打开网卡权限不足（可能开启了仅管理员模式）：请右键以管理员身份运行以启用海康 CSADP 二层发现与实时 ARP/DHCP/LLDP 嗅探，当前二层邻居回退为系统 ARP 表");
                } else {
                    char msg[320];
                    snprintf(msg, sizeof(msg),
                             "Npcap 打开网卡失败 (%s)：海康 CSADP 二层发现与实时二层嗅探已跳过，当前二层邻居回退为系统 ARP 表 (GetIpNetTable)",
                             perr[0] ? perr : "未知错误");
                    ipc_warning_once(warnings, msg);
                }
            }
        } else {
            ipc_warning_once(warnings,
                "未检测到 Npcap/WinPcap：UDP 主动协议与系统 ARP 表 (GetIpNetTable) 正常可用；如需在 Windows 上使用海康 CSADP 二层发现 (0x8033) 与实时 ARP/DHCP/LLDP 嗅探，请安装 Npcap（npcap.com，Wireshark / 海康 SADP 工具自带）");
        }
#elif defined(__APPLE__)
        ipc_warning_once(warnings,
            "macOS 原生模式：UDP 主动协议全部可用，二层邻居已自动读取系统 ARP 表（海康 CSADP 原始二层发现暂仅支持 Linux / Windows Npcap）");
#else
        if (l2_err == EPERM || l2_err == EACCES) {
            ipc_warning_once(warnings,
                "AF_PACKET 未授权（非 root 模式）：无法实时嗅探 ARP/DHCP/CSADP 帧或发送海康 CSADP 二层发现，已自动切换为读取内核邻居表 (Netlink)");
        } else {
            char msg[220];
            snprintf(msg, sizeof(msg), "ARP/DHCP listener could not be opened: %s", strerror(l2_err));
            ipc_warning_once(warnings, msg);
        }
#endif
    }

    if (socks->count == 0 && !socks->pcap_handle) {
        if (err) ipc_strlcpy(err, "no discovery listener could be opened", err_sz);
        return false;
    }
    return true;
}

void ipc_close_sockets(ipc_sockset_t *socks)
{
    if (!socks) return;
#ifdef _WIN32
    if (socks->pcap_handle) {
        win_pcap_close(socks->pcap_handle);
        socks->pcap_handle = NULL;
    }
#endif
    for (size_t i = 0; i < socks->count; i++) {
        if (IPC_SOCK_VALID(socks->entries[i].fd)) {
            ipc_close_sock(socks->entries[i].fd);
            socks->entries[i].fd = IPC_INVALID_SOCK;
        }
    }
    socks->count = 0;
    socks->onvif_fd = socks->sadp_fd = socks->sadp6_fd = socks->dvrip_fd =
        socks->xiongmai_fd = socks->tiandy_fd = socks->escp_fd = socks->layer2_fd = IPC_INVALID_SOCK;
    socks->dhip_fds[0] = socks->dhip_fds[1] = socks->dhip_fds[2] = IPC_INVALID_SOCK;
    socks->pcap_handle = NULL;
}

static size_t format_onvif_probe(char *buf, size_t sz, const char *uuid, bool uniview)
{
    const char *body_name = uniview ? "UniviewProbe" : "Probe";
    int n = snprintf(buf, sz,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<SOAP-ENV:Envelope "
        "xmlns:SOAP-ENV=\"http://www.w3.org/2003/05/soap-envelope\" "
        "xmlns:SOAP-ENC=\"http://www.w3.org/2003/05/soap-encoding\" "
        "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" "
        "xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" "
        "xmlns:xop=\"http://www.w3.org/2004/08/xop/include\" "
        "xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" "
        "xmlns:tns=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" "
        "xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\" "
        "xmlns:wsa5=\"http://www.w3.org/2005/08/addressing\">"
        "<SOAP-ENV:Header>"
        "<wsa:MessageID>urn:uuid:%s</wsa:MessageID>"
        "<wsa:To SOAP-ENV:mustUnderstand=\"true\">"
        "urn:schemas-xmlsoap-org:ws:2005:04:discovery"
        "</wsa:To>"
        "<wsa:Action SOAP-ENV:mustUnderstand=\"true\">"
        "http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe"
        "</wsa:Action>"
        "</SOAP-ENV:Header>"
        "<SOAP-ENV:Body>"
        "<tns:%s><tns:Types>dn:NetworkVideoTransmitter</tns:Types></tns:%s>"
        "</SOAP-ENV:Body>"
        "</SOAP-ENV:Envelope>",
        uuid, body_name, body_name);
    return (n > 0 && (size_t)n < sz) ? (size_t)n : 0;
}

static size_t format_sadp_probe(char *buf, size_t sz, const char *uuid, int mode)
{
    int n = snprintf(buf, sz,
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
        "<Probe><Uuid>%s</Uuid><Types>inquiry</Types>"
        "<ResponseMode>%d</ResponseMode></Probe>",
        uuid, mode);
    return (n > 0 && (size_t)n < sz) ? (size_t)n : 0;
}

static void write_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

void ipc_build_probes(ipc_probes_t *p)
{
    memset(p, 0, sizeof(*p));
    char u1[37], u2[37], u3[37], u4[37];
    ipc_uuid4(u1, false);
    ipc_uuid4(u2, false);
    ipc_uuid4(u3, true);
    ipc_uuid4(u4, true);

    p->onvif_len = format_onvif_probe(p->onvif, sizeof(p->onvif), u1, false);
    p->uniview_len = format_onvif_probe(p->uniview, sizeof(p->uniview), u2, true);
    p->sadp_len = format_sadp_probe(p->sadp, sizeof(p->sadp), u3, 2);
    p->sadp_unicast_len = format_sadp_probe(p->sadp_unicast, sizeof(p->sadp_unicast), u4, 1);

    static const uint8_t dvrip_bytes[32] = {
        0xa3,0x01,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    };
    memcpy(p->dvrip, dvrip_bytes, 32);
    p->dvrip_len = 32;

    const char *dhip_body = "{ \"method\" : \"DHDiscover.search\", \"params\" : { \"mac\" : \"\", \"uni\" : 1 } }\n";
    uint32_t blen = (uint32_t)strlen(dhip_body);
    memset(p->dhip, 0, sizeof(p->dhip));
    write_le32(p->dhip + 0, DHIP_HEADER_SIZE);
    memcpy(p->dhip + 4, "DHIP", 4);
    write_le32(p->dhip + 16, blen);
    write_le32(p->dhip + 24, blen);
    memcpy(p->dhip + DHIP_HEADER_SIZE, dhip_body, blen);
    p->dhip_len = DHIP_HEADER_SIZE + blen;

    const char *dhip_bcast_body = "{ \"method\" : \"DHDiscover.search\", \"params\" : { \"mac\" : \"\", \"uni\" : 0 } }\n";
    uint32_t bblen = (uint32_t)strlen(dhip_bcast_body);
    memset(p->dhip_bcast, 0, sizeof(p->dhip_bcast));
    write_le32(p->dhip_bcast + 0, DHIP_HEADER_SIZE);
    memcpy(p->dhip_bcast + 4, "DHIP", 4);
    write_le32(p->dhip_bcast + 16, bblen);
    write_le32(p->dhip_bcast + 24, bblen);
    memcpy(p->dhip_bcast + DHIP_HEADER_SIZE, dhip_bcast_body, bblen);
    p->dhip_bcast_len = DHIP_HEADER_SIZE + bblen;

    /* Xiongmai / NetSurveillance IPSEARCH_REQ (20-byte header, msg_id=0x05fa=1530) */
    static const uint8_t xm_bytes[20] = {
        0xff,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00, 0x00,0x00,0xfa,0x05,
        0x00,0x00,0x00,0x00
    };
    memcpy(p->xiongmai, xm_bytes, 20);
    p->xiongmai_len = 20;

    /* Tiandy / SANNCE NVSS discovery probe (10-byte 0xE5E5BEBE envelope + SEEKNVSS command) */
    static const char td_body[] = "IP\tIP\tNEWM4V00\tCMD\tSEEKNVSS\n\n\n";
    uint16_t td_blen = (uint16_t)(sizeof(td_body) - 1);
    memset(p->tiandy, 0, sizeof(p->tiandy));
    write_le32(p->tiandy + 0, 0xE5E5BEBEU);
    p->tiandy[8] = (uint8_t)(td_blen & 0xFF);
    p->tiandy[9] = (uint8_t)(td_blen >> 8);
    memcpy(p->tiandy + 10, td_body, td_blen);
    p->tiandy_len = 10 + td_blen;

    /* TP-Link Easy Smart ESCP discovery probe (36 bytes, op=0, incremented seq, RC4 encrypted) */
    static uint16_t escp_seq = 1;
    uint16_t seq = escp_seq++;
    if (seq == 0) seq = escp_seq++;
    uint8_t escp_plain[36];
    memset(escp_plain, 0, sizeof(escp_plain));
    escp_plain[0] = 0x01; /* version */
    escp_plain[1] = 0x00; /* op = discovery */
    escp_plain[8] = 0x02; escp_plain[9] = 0x11; escp_plain[10] = 0x22;
    escp_plain[11] = 0x33; escp_plain[12] = 0x44; escp_plain[13] = 0x55;
    escp_plain[14] = (uint8_t)(seq >> 8);
    escp_plain[15] = (uint8_t)(seq & 0xFF);
    escp_plain[20] = 0x00; escp_plain[21] = 36; /* total length */
    escp_plain[32] = 0xFF; escp_plain[33] = 0xFF; /* TLV terminator */
    ipc_tplink_escp_rc4(escp_plain, p->escp, sizeof(escp_plain));
    p->escp_len = sizeof(escp_plain);
}

int ipc_sendto_nb(ipc_sock_t fd, const void *buf, size_t len, const char *ip, uint16_t port,
                  const char *label, strvec_t *warnings)
{
    if (!IPC_SOCK_VALID(fd) || !buf || len == 0 || !ip) return 0;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &dst.sin_addr) != 1) return 0;

    for (int attempt = 0; attempt < 3; attempt++) {
        ptrdiff_t r = ipc_sendto_data(fd, buf, len, (struct sockaddr *)&dst, sizeof(dst));
        if (r >= 0) return 1;
        int e = ipc_sock_errno();
        if (ipc_sock_is_wouldblock(e)) {
            if (attempt < 2) {
                ipc_pollfd_t pfd = { .fd = (SOCKET_CAST)fd, .events = POLLOUT, .revents = 0 };
                ipc_poll(&pfd, 1, 15);
                continue;
            }
            return 0;
        }
        char ebuf[128], msg[220];
        snprintf(msg, sizeof(msg), "%s send failed: %s", label, ipc_sock_strerror(e, ebuf, sizeof(ebuf)));
        ipc_warning_once(warnings, msg);
        return 0;
    }
    return 0;
}

uint64_t ipc_send_round(const ipc_sockset_t *socks, const ipc_probes_t *probes,
                        const ipc_iface_t *iface, const ipc_config_t *cfg, strvec_t *warnings)
{
    uint64_t sent = 0;
    if (IPC_SOCK_VALID(socks->onvif_fd)) {
        sent += (uint64_t)ipc_sendto_nb(socks->onvif_fd, probes->onvif, probes->onvif_len,
                                        WS_DISCOVERY_GROUP, WS_DISCOVERY_PORT, "ONVIF multicast", warnings);
        if (!cfg->no_uniview) {
            sent += (uint64_t)ipc_sendto_nb(socks->onvif_fd, probes->uniview, probes->uniview_len,
                                            "255.255.255.255", WS_DISCOVERY_PORT, "Uniview broadcast", warnings);
            if (!cfg->no_directed_broadcast && iface->broadcast[0] &&
                strcmp(iface->broadcast, "255.255.255.255") != 0) {
                sent += (uint64_t)ipc_sendto_nb(socks->onvif_fd, probes->uniview, probes->uniview_len,
                                                iface->broadcast, WS_DISCOVERY_PORT, "Uniview directed broadcast", warnings);
            }
        }
    }
    if (IPC_SOCK_VALID(socks->sadp_fd)) {
        sent += (uint64_t)ipc_sendto_nb(socks->sadp_fd, probes->sadp, probes->sadp_len,
                                        WS_DISCOVERY_GROUP, SADP_PORT, "SADP multicast", warnings);
    }
    if (IPC_SOCK_VALID(socks->sadp6_fd)) {
        struct sockaddr_in6 dst6;
        memset(&dst6, 0, sizeof(dst6));
        dst6.sin6_family = AF_INET6;
        dst6.sin6_port = htons(SADP_PORT);
        dst6.sin6_scope_id = iface->ifindex;
        if (inet_pton(AF_INET6, SADP_IPV6_GROUP, &dst6.sin6_addr) == 1) {
            if (ipc_sendto_data(socks->sadp6_fd, probes->sadp, probes->sadp_len,
                                (struct sockaddr *)&dst6, sizeof(dst6)) >= 0) {
                sent++;
            }
        }
    }
    /* Hikvision CSADP: L2 SADP Inquiry (EtherType 0x8033), works without IP/ONVIF/SADP UDP */
    if (!cfg->no_sadp && (IPC_SOCK_VALID(socks->layer2_fd) || socks->pcap_handle != NULL)) {
        struct in_addr a4;
        uint8_t ip4[4] = {0}, ip6[16] = {0}, frame[80];
        if (iface->address[0] && inet_pton(AF_INET, iface->address, &a4) == 1) {
            memcpy(ip4, &a4, 4);
        }
        static uint32_t csadp_seq;
        if (csadp_seq == 0) csadp_seq = (uint32_t)ipc_now_ms();
        csadp_seq++;
        size_t flen = ipc_build_hik_csadp_probe(frame, iface->mac, ip4, ip6, csadp_seq);
        if (flen > 0 && ipc_l2_send_frame(socks, frame, flen)) {
            sent++;
        }
    }
    if (IPC_SOCK_VALID(socks->xiongmai_fd)) {
        sent += (uint64_t)ipc_sendto_nb(socks->xiongmai_fd, probes->xiongmai, probes->xiongmai_len,
                                        "255.255.255.255", XIONGMAI_PORT, "Xiongmai broadcast", warnings);
        if (!cfg->no_directed_broadcast && iface->broadcast[0] &&
            strcmp(iface->broadcast, "255.255.255.255") != 0) {
            sent += (uint64_t)ipc_sendto_nb(socks->xiongmai_fd, probes->xiongmai, probes->xiongmai_len,
                                            iface->broadcast, XIONGMAI_PORT, "Xiongmai directed broadcast", warnings);
        }
    }
    if (IPC_SOCK_VALID(socks->tiandy_fd) && probes->tiandy_len > 0) {
        sent += (uint64_t)ipc_sendto_nb(socks->tiandy_fd, probes->tiandy, probes->tiandy_len,
                                        TIANDY_NVSS_GROUP, TIANDY_NVSS_PORT, "Tiandy NVSS multicast", warnings);
        sent += (uint64_t)ipc_sendto_nb(socks->tiandy_fd, probes->tiandy, probes->tiandy_len,
                                        TIANDY_NVSS_GROUP, TIANDY_NVSS_PORT_ALT, "Tiandy NVSS multicast", warnings);
        sent += (uint64_t)ipc_sendto_nb(socks->tiandy_fd, probes->tiandy, probes->tiandy_len,
                                        WS_DISCOVERY_GROUP, TIANDY_NVSS_PORT, "Tiandy NVSS multicast", warnings);
        sent += (uint64_t)ipc_sendto_nb(socks->tiandy_fd, probes->tiandy, probes->tiandy_len,
                                        WS_DISCOVERY_GROUP, TIANDY_NVSS_PORT_ALT, "Tiandy NVSS multicast", warnings);
        sent += (uint64_t)ipc_sendto_nb(socks->tiandy_fd, probes->tiandy, probes->tiandy_len,
                                        "255.255.255.255", TIANDY_NVSS_PORT, "Tiandy NVSS broadcast", warnings);
        if (!cfg->no_directed_broadcast && iface->broadcast[0] &&
            strcmp(iface->broadcast, "255.255.255.255") != 0) {
            sent += (uint64_t)ipc_sendto_nb(socks->tiandy_fd, probes->tiandy, probes->tiandy_len,
                                            iface->broadcast, TIANDY_NVSS_PORT, "Tiandy NVSS directed broadcast", warnings);
        }
    }
    if (IPC_SOCK_VALID(socks->escp_fd) && probes->escp_len > 0) {
        sent += (uint64_t)ipc_sendto_nb(socks->escp_fd, probes->escp, probes->escp_len,
                                        "255.255.255.255", TPLINK_ESCP_PORT, "TP-Link ESCP broadcast", warnings);
        if (!cfg->no_directed_broadcast && iface->broadcast[0] &&
            strcmp(iface->broadcast, "255.255.255.255") != 0) {
            sent += (uint64_t)ipc_sendto_nb(socks->escp_fd, probes->escp, probes->escp_len,
                                            iface->broadcast, TPLINK_ESCP_PORT, "TP-Link ESCP directed broadcast", warnings);
        }
    }
    if (IPC_SOCK_VALID(socks->dvrip_fd)) {
        sent += (uint64_t)ipc_sendto_nb(socks->dvrip_fd, probes->dvrip, probes->dvrip_len,
                                        "255.255.255.255", DAHUA_DVRIP_PORT, "Dahua DVRIP broadcast", warnings);
    }
    static const struct { uint16_t dst_port; int repeat; } dhip_ep[3] = {
        { 37810, 1 }, { 37820, 1 }, { 8087, 2 }
    };
    for (int i = 0; i < 3; i++) {
        if (!IPC_SOCK_VALID(socks->dhip_fds[i])) continue;
        for (int r = 0; r < dhip_ep[i].repeat; r++) {
            sent += (uint64_t)ipc_sendto_nb(socks->dhip_fds[i], probes->dhip, probes->dhip_len,
                                            DAHUA_DHIP_GROUP, dhip_ep[i].dst_port, "Dahua DHIP multicast", warnings);
        }
        if (dhip_ep[i].dst_port == 37810) {
            if (probes->dhip_bcast_len > 0) {
                sent += (uint64_t)ipc_sendto_nb(socks->dhip_fds[i], probes->dhip_bcast, probes->dhip_bcast_len,
                                                DAHUA_DHIP_GROUP, 37810, "Dahua DHIP multicast (uni=0)", warnings);
                sent += (uint64_t)ipc_sendto_nb(socks->dhip_fds[i], probes->dhip_bcast, probes->dhip_bcast_len,
                                                "255.255.255.255", 37810, "Dahua DHIP broadcast (uni=0)", warnings);
            }
            sent += (uint64_t)ipc_sendto_nb(socks->dhip_fds[i], probes->dhip, probes->dhip_len,
                                            "255.255.255.255", 37810, "Dahua DHIP broadcast", warnings);
        }
    }
    return sent;
}

#ifdef __linux__
size_t ipc_parse_netlink_neigh_buf(const void *buf, size_t len, unsigned int filter_ifidx,
                                   const char *local_mac, uint64_t now_ms,
                                   uint64_t min_seen_ms, uint64_t max_stale_age_ms,
                                   bool include_stale, long clk_tck,
                                   ipc_device_t **out_list, size_t max_out,
                                   size_t cur_count, strvec_t *stale_ips_out,
                                   bool *done_out)
{
    if (!buf || len == 0) return cur_count;
    if (clk_tck <= 0) clk_tck = 100;
    const uint8_t *p = (const uint8_t *)buf;
    size_t rem = len;
    size_t count = cur_count;

    while (rem >= sizeof(struct nlmsghdr)) {
        struct nlmsghdr nh;
        memcpy(&nh, p, sizeof(nh));
        if (nh.nlmsg_len < sizeof(struct nlmsghdr) || nh.nlmsg_len > rem) break;
        if (nh.nlmsg_type == NLMSG_DONE || nh.nlmsg_type == NLMSG_ERROR) {
            if (done_out) *done_out = true;
            break;
        }
        if (!(nh.nlmsg_flags & NLM_F_MULTI)) {
            if (done_out) *done_out = true;
        }
        if (nh.nlmsg_type == RTM_NEWNEIGH &&
            nh.nlmsg_len >= (uint32_t)NLMSG_LENGTH(sizeof(struct ndmsg))) {
            struct ndmsg ndm;
            memcpy(&ndm, p + NLMSG_HDRLEN, sizeof(ndm));
            if (ndm.ndm_family == AF_INET &&
                (filter_ifidx == 0 || (unsigned int)ndm.ndm_ifindex == filter_ifidx)) {
                uint16_t st = ndm.ndm_state;
                bool is_live = (st & (NUD_REACHABLE | NUD_DELAY | NUD_PROBE | NUD_PERMANENT)) != 0;
                bool is_stale = (!is_live && (st & NUD_STALE) != 0);
                if (is_live || is_stale) {
                    bool has_ip = false, has_mac = false, has_ci = false;
                    uint8_t ip_bytes[4] = {0}, mac_bytes[6] = {0};
                    struct nda_cacheinfo ci;
                    memset(&ci, 0, sizeof(ci));

                    size_t attr_off = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(struct ndmsg));
                    size_t msg_end = nh.nlmsg_len;
                    while (attr_off + sizeof(struct rtattr) <= msg_end) {
                        struct rtattr rta;
                        memcpy(&rta, p + attr_off, sizeof(rta));
                        if (rta.rta_len < sizeof(struct rtattr) || attr_off + rta.rta_len > msg_end) break;
                        size_t hdr_len = RTA_LENGTH(0);
                        if (rta.rta_len >= hdr_len) {
                            const uint8_t *val = p + attr_off + hdr_len;
                            size_t vlen = (size_t)rta.rta_len - hdr_len;
                            if (rta.rta_type == NDA_DST && vlen >= 4) {
                                memcpy(ip_bytes, val, 4);
                                has_ip = true;
                            } else if (rta.rta_type == NDA_LLADDR && vlen >= 6) {
                                memcpy(mac_bytes, val, 6);
                                has_mac = true;
                            } else if (rta.rta_type == NDA_CACHEINFO && vlen >= sizeof(ci)) {
                                memcpy(&ci, val, sizeof(ci));
                                has_ci = true;
                            }
                        }
                        size_t astep = RTA_ALIGN(rta.rta_len);
                        if (astep == 0 || attr_off + astep > msg_end) break;
                        attr_off += astep;
                    }

                    if (has_ip && has_mac) {
                        uint32_t ip_n = 0;
                        memcpy(&ip_n, ip_bytes, 4);
                        uint32_t ip_u = ntohl(ip_n);
                        bool bad_ip = (ip_u == 0 || ip_u == 0xFFFFFFFFU ||
                                       (ip_u & 0xF0000000U) == 0xE0000000U);
                        char mac[18], ip[46];
                        ipc_format_mac_bytes(mac_bytes, mac);
                        bool bad_mac = (!strcmp(mac, "00:00:00:00:00:00") ||
                                        !strcmp(mac, "ff:ff:ff:ff:ff:ff") ||
                                        (local_mac && *local_mac && !strcmp(mac, local_mac)));
                        if (!bad_ip && !bad_mac) {
                            ipc_u32_to_ipv4(ip_u, ip);
                            if (is_stale && stale_ips_out) {
                                sv_add_unique(stale_ips_out, ip);
                            }

                            uint64_t confirmed_ms = 0;
                            if (has_ci && !(st & NUD_PERMANENT)) {
                                confirmed_ms = ((uint64_t)ci.ndm_confirmed * 1000ULL) / (uint64_t)clk_tck;
                            }
                            uint64_t seen_ms = (confirmed_ms < now_ms) ? (now_ms - confirmed_ms) : now_ms;

                            bool emit = false;
                            if (is_live) {
                                if (min_seen_ms == 0 || (st & NUD_PERMANENT) || seen_ms >= min_seen_ms) {
                                    emit = true;
                                } else if (stale_ips_out) {
                                    /* Pre-clear REACHABLE entry: don't blindly resurrect, re-verify live via ARP */
                                    sv_add_unique(stale_ips_out, ip);
                                }
                            } else if (is_stale && include_stale) {
                                if (max_stale_age_ms == 0) {
                                    /* Conflict-avoidance mode (route.c): list all cached entries */
                                    emit = true;
                                } else if (has_ci && confirmed_ms <= max_stale_age_ms &&
                                           (min_seen_ms == 0 || seen_ms >= min_seen_ms)) {
                                    emit = true;
                                }
                            }

                            if (emit && out_list && count < max_out) {
                                ipc_device_t *d = ipc_device_new("arp", ip, seen_ms);
                                if (d) {
                                    ipc_strlcpy(d->ip, ip, sizeof(d->ip));
                                    ipc_strlcpy(d->mac, mac, sizeof(d->mac));
                                    out_list[count++] = d;
                                }
                            }
                        }
                    }
                }
            }
        }
        size_t step = NLMSG_ALIGN(nh.nlmsg_len);
        if (step == 0 || step > rem) break;
        p += step;
        rem -= step;
    }
    return count;
}

static bool read_linux_netlink_neighbors(const char *iface_name, const char *local_mac,
                                         ipc_device_t **out_list, size_t max_out,
                                         uint64_t now_ms, uint64_t min_seen_ms,
                                         uint64_t max_stale_age_ms, bool include_stale,
                                         strvec_t *stale_ips_out, size_t *count_out)
{
    if (count_out) *count_out = 0;
    unsigned int filter_ifidx = 0;
    if (iface_name && *iface_name) {
        filter_ifidx = if_nametoindex(iface_name);
        if (filter_ifidx == 0) return false;
    }

    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0) return false;
    ipc_sock_set_cloexec(fd);

    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return false;
    }

    struct {
        struct nlmsghdr nh;
        struct ndmsg    ndm;
    } req;
    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len   = NLMSG_LENGTH(sizeof(struct ndmsg));
    req.nh.nlmsg_type  = RTM_GETNEIGH;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nh.nlmsg_seq   = 1;
    req.ndm.ndm_family = AF_INET;
    if (send(fd, &req, req.nh.nlmsg_len, 0) < 0) {
        close(fd);
        return false;
    }

    long hz = sysconf(_SC_CLK_TCK);
    if (hz <= 0) hz = 100;

    uint64_t buf[2048]; /* 16 KB, 8-byte aligned */
    size_t count = 0;
    bool done = false;
    uint64_t deadline = ipc_mono_ms() + 350;

    while (!done) {
        uint64_t cur = ipc_mono_ms();
        if (cur >= deadline) break;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int rc = poll(&pfd, 1, (int)(deadline - cur));
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) break;
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        count = ipc_parse_netlink_neigh_buf(buf, (size_t)n, filter_ifidx, local_mac,
                                            now_ms, min_seen_ms, max_stale_age_ms,
                                            include_stale, hz, out_list, max_out,
                                            count, stale_ips_out, &done);
    }

    close(fd);
    if (count_out) *count_out = count;
    return true;
}
#endif /* __linux__ */

size_t ipc_send_arp_verify(ipc_sock_t l2_fd, const ipc_iface_t *iface,
                           const strvec_t *target_ips)
{
#ifndef __linux__
    (void)l2_fd; (void)iface; (void)target_ips;
    return 0;
#else
    if (!IPC_SOCK_VALID(l2_fd) || !iface || !target_ips || target_ips->count == 0) return 0;
    if (!iface->address[0] || !iface->netmask[0] || strlen(iface->mac) != 17) return 0;

    uint32_t local_u = 0, mask_u = 0;
    if (!ipc_parse_ipv4_u32(iface->address, &local_u) ||
        !ipc_parse_ipv4_u32(iface->netmask, &mask_u) || mask_u == 0) {
        return 0;
    }

    uint8_t mac[6];
    unsigned m0, m1, m2, m3, m4, m5;
    if (sscanf(iface->mac, "%x:%x:%x:%x:%x:%x", &m0, &m1, &m2, &m3, &m4, &m5) != 6) return 0;
    mac[0] = (uint8_t)m0; mac[1] = (uint8_t)m1; mac[2] = (uint8_t)m2;
    mac[3] = (uint8_t)m3; mac[4] = (uint8_t)m4; mac[5] = (uint8_t)m5;

    uint8_t frame[42];
    memset(frame, 0, sizeof(frame));
    memset(frame, 0xFF, 6);
    memcpy(frame + 6, mac, 6);
    frame[12] = 0x08; frame[13] = 0x06;
    frame[14] = 0x00; frame[15] = 0x01;
    frame[16] = 0x08; frame[17] = 0x00;
    frame[18] = 6;    frame[19] = 4;
    frame[20] = 0x00; frame[21] = 0x01;
    memcpy(frame + 22, mac, 6);
    uint32_t spa_n = htonl(local_u);
    memcpy(frame + 28, &spa_n, 4);

    size_t sent = 0;
    size_t limit = target_ips->count > 128 ? 128 : target_ips->count;
    for (size_t i = 0; i < limit; i++) {
        uint32_t tip_u = 0;
        if (!ipc_parse_ipv4_u32(target_ips->items[i], &tip_u)) continue;
        if (tip_u == local_u) continue;
        if ((tip_u & mask_u) != (local_u & mask_u)) continue;
        uint32_t tpa_n = htonl(tip_u);
        memcpy(frame + 38, &tpa_n, 4);
        if (send(l2_fd, frame, sizeof(frame), 0) >= 0) sent++;
    }
    return sent;
#endif
}

size_t ipc_read_kernel_neighbors(const char *iface_name, const char *local_mac,
                                 ipc_device_t **out_list, size_t max_out,
                                 uint64_t now_ms, uint64_t min_seen_ms,
                                 uint64_t max_stale_age_ms, bool include_stale,
                                 strvec_t *stale_ips_out)
{
#ifdef __linux__
    size_t nl_cnt = 0;
    if (read_linux_netlink_neighbors(iface_name, local_mac, out_list, max_out,
                                     now_ms, min_seen_ms, max_stale_age_ms,
                                     include_stale, stale_ips_out, &nl_cnt)) {
        return nl_cnt;
    }
    /* Fallback to /proc/net/arp only when Netlink is unavailable and stale entries are permitted */
    if (!include_stale) return 0;
#else
    (void)min_seen_ms; (void)max_stale_age_ms; (void)include_stale; (void)stale_ips_out;
#endif
    return ipc_read_proc_arp(iface_name, local_mac, out_list, max_out, now_ms);
}

size_t ipc_read_proc_arp(const char *iface_name, const char *local_mac,
                         ipc_device_t **out_list, size_t max_out, uint64_t now_ms)
{
#ifdef _WIN32
    uint32_t filter_idx = 0;
    if (iface_name && *iface_name) {
        ipc_iface_t det;
        if (ipc_interface_details(iface_name, &det, NULL, 0)) filter_idx = det.ifindex;
    }
    ULONG sz = 0;
    GetIpNetTable(NULL, &sz, FALSE);
    if (sz == 0) return 0;
    MIB_IPNETTABLE *tbl = (MIB_IPNETTABLE *)malloc(sz);
    if (!tbl) return 0;
    if (GetIpNetTable(tbl, &sz, FALSE) != NO_ERROR) {
        free(tbl);
        return 0;
    }
    size_t count = 0;
    for (DWORD i = 0; i < tbl->dwNumEntries && count < max_out; i++) {
        const MIB_IPNETROW *row = &tbl->table[i];
        if (filter_idx != 0 && row->dwIndex != filter_idx) continue;
        if (row->dwType != MIB_IPNET_TYPE_DYNAMIC && row->dwType != MIB_IPNET_TYPE_STATIC) continue;
        if (row->dwPhysAddrLen != 6) continue;
        char mac[18], ip[46];
        ipc_format_mac_bytes(row->bPhysAddr, mac);
        if (!strcmp(mac, "00:00:00:00:00:00") || !strcmp(mac, "ff:ff:ff:ff:ff:ff")) continue;
        if (local_mac && *local_mac && !strcmp(mac, local_mac)) continue;
        struct in_addr a;
        a.s_addr = row->dwAddr;
        if (!inet_ntop(AF_INET, &a, ip, sizeof(ip))) continue;
        if (!strcmp(ip, "0.0.0.0") || !strncmp(ip, "224.", 4) || !strncmp(ip, "239.", 4)) continue;
        ipc_device_t *d = ipc_device_new("arp", ip, now_ms);
        if (!d) continue;
        ipc_strlcpy(d->ip, ip, sizeof(d->ip));
        ipc_strlcpy(d->mac, mac, sizeof(d->mac));
        out_list[count++] = d;
    }
    free(tbl);
    return count;
#elif defined(__APPLE__)
    char *out_buf = calloc(1, 32768);
    if (!out_buf) return 0;
    char *av[] = { "/usr/sbin/arp", "-an", NULL };
    ipc_run_cmd_argv("/usr/sbin/arp", av, out_buf, 32768, NULL, 0, 2500);

    size_t count = 0;
    char *save = NULL;
    for (char *line = ipc_strtok_r(out_buf, "\r\n", &save); line && count < max_out;
         line = ipc_strtok_r(NULL, "\r\n", &save)) {
        /* Format: "? (192.168.1.64) at 84:9a:40:c:49:a on en0 ifscope [ethernet]" */
        const char *lp = strchr(line, '(');
        const char *rp = lp ? strchr(lp + 1, ')') : NULL;
        const char *at = rp ? strstr(rp + 1, " at ") : NULL;
        if (!lp || !rp || !at) continue;
        char ip[46];
        size_t iplen = (size_t)(rp - (lp + 1));
        if (iplen == 0 || iplen >= sizeof(ip)) continue;
        memcpy(ip, lp + 1, iplen); ip[iplen] = '\0';
        if (!ipc_is_ipv4(ip) || !strcmp(ip, "0.0.0.0") ||
            !strncmp(ip, "224.", 4) || !strncmp(ip, "239.", 4)) continue;

        const char *mstart = at + 4;
        const char *onp = strstr(mstart, " on ");
        if (!onp) continue;
        if (iface_name && *iface_name) {
            const char *dev = onp + 4;
            size_t dlen = strlen(iface_name);
            if (strncmp(dev, iface_name, dlen) != 0 ||
                (dev[dlen] != '\0' && dev[dlen] != ' ' && dev[dlen] != '\t')) continue;
        }
        /* macOS arp strips leading zeros (e.g. a:b:c:d:e:f); parse 6 hex octets cleanly */
        unsigned b0, b1, b2, b3, b4, b5;
        if (sscanf(mstart, "%x:%x:%x:%x:%x:%x", &b0, &b1, &b2, &b3, &b4, &b5) != 6) continue;
        if (b0 > 255 || b1 > 255 || b2 > 255 || b3 > 255 || b4 > 255 || b5 > 255) continue;
        uint8_t mb[6] = { (uint8_t)b0, (uint8_t)b1, (uint8_t)b2, (uint8_t)b3, (uint8_t)b4, (uint8_t)b5 };
        char mac[18];
        ipc_format_mac_bytes(mb, mac);
        if (!strcmp(mac, "00:00:00:00:00:00") || !strcmp(mac, "ff:ff:ff:ff:ff:ff")) continue;
        if (local_mac && *local_mac && !strcmp(mac, local_mac)) continue;

        ipc_device_t *d = ipc_device_new("arp", ip, now_ms);
        if (!d) continue;
        ipc_strlcpy(d->ip, ip, sizeof(d->ip));
        ipc_strlcpy(d->mac, mac, sizeof(d->mac));
        out_list[count++] = d;
    }
    free(out_buf);
    return count;
#else /* Linux */
    FILE *fp = fopen("/proc/net/arp", "r");
    if (!fp) return 0;
    char line[256];
    size_t count = 0;
    if (!fgets(line, sizeof(line), fp)) { fclose(fp); return 0; } /* skip header */
    while (fgets(line, sizeof(line), fp) && count < max_out) {
        char ip[64], hw[32], flags_s[32], mac_raw[64], mask[32], dev[64];
        if (sscanf(line, "%63s %31s %31s %63s %31s %63s", ip, hw, flags_s, mac_raw, mask, dev) != 6)
            continue;
        if (iface_name && *iface_name && strcmp(dev, iface_name) != 0) continue;
        unsigned long flags = strtoul(flags_s, NULL, 16);
        if (!(flags & 0x2)) continue; /* ATF_COM */
        char mac[18];
        if (!ipc_normalize_mac(mac_raw, mac)) continue;
        if (!strcmp(mac, "00:00:00:00:00:00") || !strcmp(mac, "ff:ff:ff:ff:ff:ff")) continue;
        if (local_mac && *local_mac && !strcmp(mac, local_mac)) continue;
        if (!ipc_is_ipv4(ip) || !strcmp(ip, "0.0.0.0") ||
            !strncmp(ip, "224.", 4) || !strncmp(ip, "239.", 4)) continue;
        ipc_device_t *d = ipc_device_new("arp", ip, now_ms);
        if (!d) continue;
        ipc_strlcpy(d->ip, ip, sizeof(d->ip));
        ipc_strlcpy(d->mac, mac, sizeof(d->mac));
        out_list[count++] = d;
    }
    fclose(fp);
    return count;
#endif
}

ipc_lock_t ipc_acquire_lock(char *err, size_t err_sz)
{
#ifdef _WIN32
    HANDLE h = CreateMutexA(NULL, FALSE, "Local\\ipc-discovery-scan-lock");
    if (!h) {
        if (err) ipc_strlcpy(err, "cannot create Windows scan mutex", err_sz);
        return IPC_INVALID_LOCK;
    }
    DWORD w = WaitForSingleObject(h, 0);
    if (w != WAIT_OBJECT_0 && w != WAIT_ABANDONED) {
        CloseHandle(h);
        if (err) ipc_strlcpy(err, "another IP camera discovery scan is already running", err_sz);
        return IPC_INVALID_LOCK;
    }
    return (ipc_lock_t)h;
#else
    const char *path = (access("/run", W_OK) == 0) ? "/run/ipc-discovery.lock" : "/tmp/ipc-discovery.lock";
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (err) snprintf(err, err_sz, "cannot open scan lock %s: %s", path, strerror(errno));
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        if (err) ipc_strlcpy(err, "another IP camera discovery scan is already running", err_sz);
        return -1;
    }
    return fd;
#endif
}

void ipc_release_lock(ipc_lock_t lock)
{
#ifdef _WIN32
    if (lock) {
        ReleaseMutex((HANDLE)lock);
        CloseHandle((HANDLE)lock);
    }
#else
    if (lock >= 0) {
        flock(lock, LOCK_UN);
        close(lock);
    }
#endif
}
