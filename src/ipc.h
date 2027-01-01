/* SPDX-License-Identifier: MIT */
#ifndef IPC_DISCOVERY_C_H
#define IPC_DISCOVERY_C_H

#include "compat.h"

#define IPC_VERSION              "1.4.5-c"
#define WS_DISCOVERY_GROUP       "239.255.255.250"
#define WS_DISCOVERY_PORT        3702
#define WS_DISCOVERY_SOURCE_PORT 3705
#define SADP_PORT                37020
#define SADP_IPV6_GROUP          "ff02::c"
#define DAHUA_DVRIP_PORT         5050
#define DAHUA_DVRIP_SOURCE_PORT  5051
#define DAHUA_DHIP_GROUP         "239.255.255.251"
#define DHIP_HEADER_SIZE         32
#define XIONGMAI_PORT            34569
#define TIANDY_NVSS_GROUP        "234.56.78.9"
#define TIANDY_NVSS_PORT         3000
#define TIANDY_NVSS_PORT_ALT     4000
#define TIANDY_NVSS_SOURCE_PORT  6001
#define TPLINK_ESCP_PORT         29808
#define TPLINK_ESCP_SOURCE_PORT  29809

#ifdef _WIN32
#define DEFAULT_OUI_PATH         "C:\\ProgramData\\ipc-discovery\\oui-camera.txt"
#else
#define DEFAULT_OUI_PATH         "/etc/ipc-discovery/oui-camera.txt"
#endif
#define MAX_SOCKET_DRAIN         256
#define MAX_L3_TARGET_IPS        1024
#define L3_BATCH_HOSTS           12
#define L3_BATCH_INTERVAL_MS     40
#define MAX_JSON_DEPTH           32
#define MAX_WARNINGS             64
#define MAX_IFACES               64
#define MAX_SOCKETS              16

/* Dynamic string buffer */
typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} strbuf_t;

void  sb_init(strbuf_t *sb);
void  sb_free(strbuf_t *sb);
bool  sb_reserve(strbuf_t *sb, size_t extra);
bool  sb_append_n(strbuf_t *sb, const char *s, size_t n);
bool  sb_append(strbuf_t *sb, const char *s);
bool  sb_appendf(strbuf_t *sb, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
bool  sb_json_str(strbuf_t *sb, const char *s);

/* String vector */
typedef struct {
    char **items;
    size_t count;
    size_t cap;
} strvec_t;

void  sv_init(strvec_t *v);
void  sv_free(strvec_t *v);
bool  sv_add_unique(strvec_t *v, const char *s);
bool  sv_contains(const strvec_t *v, const char *s);
bool  sv_copy(strvec_t *dst, const strvec_t *src);
void  sv_merge(strvec_t *dst, const strvec_t *src);

/* Minimal safe JSON DOM */
typedef enum {
    J_NULL = 0,
    J_BOOL,
    J_NUM,
    J_STR,
    J_ARRAY,
    J_OBJECT
} jtype_t;

typedef struct jval jval_t;
typedef struct {
    char   *key;
    jval_t *val;
} jpair_t;

struct jval {
    jtype_t type;
    union {
        bool   b;
        double num;
        char  *str;
        struct { jval_t **items; size_t count; size_t cap; } arr;
        struct { jpair_t *pairs; size_t count; size_t cap; } obj;
    } u;
};

jval_t       *json_parse(const char *text, size_t len);
void          json_free(jval_t *v);
const jval_t *jval_get(const jval_t *obj, const char *key);
const char   *jval_str(const jval_t *v, const char *def);
bool          jval_as_bool(const jval_t *v, bool def, bool *present);
double        jval_as_double(const jval_t *v, double def, bool *ok);
int           jval_as_int(const jval_t *v, int def, bool *ok);

/* OUI table */
typedef struct {
    char prefix[9]; /* "aa:bb:cc" */
    char vendor[129];
} oui_entry_t;

typedef struct {
    oui_entry_t *entries;
    size_t       count;
    size_t       cap;
} oui_db_t;

void        oui_db_init(oui_db_t *db, const char *override_path);
void        oui_db_free(oui_db_t *db);
const char *oui_db_lookup(const oui_db_t *db, const char *mac);

/* Network interface info */
typedef struct {
    char     name[64];
    char     address[46];
    char     netmask[46];
    char     broadcast[46];
    char     mac[18];
    char     kind[16];        /* "ethernet", "bridge", "wifi", "virtual", "wan", "other" */
    char     description[96]; /* optional OS adapter description */
    char     adapter_guid[64];/* Windows adapter GUID ({...}) for Npcap \Device\NPF_<guid> */
    uint32_t ifindex;
    bool     has_carrier;
} ipc_iface_t;

/* Engine configuration */
typedef struct {
    char   interface[64];
    double probe_interval;
    double scan_wait;
    int    retries;
    double retry_interval;
    double online_window;
    double cache_ttl;
    int    max_entries;
    char   oui_file[256];
    bool   no_onvif;
    bool   no_uniview;
    bool   no_sadp;
    bool   no_dahua;
    bool   no_xiongmai;
    bool   no_tiandy;
    bool   no_directed_broadcast;
} ipc_config_t;

/* Discovery statistics */
typedef struct {
    uint64_t probes_sent;
    uint64_t datagrams_received;
    uint64_t datagrams_ignored;
    uint64_t arp_packets;
    uint64_t dhcp_packets;
} ipc_stats_t;

/* Device record */
typedef struct {
    strvec_t protocols;
    char     ip[46];
    char     mac[18];
    char     manufacturer[129];
    char     manufacturer_source[32];
    char     oui_vendor[129];
    char     model[129];
    char     name[129];
    char     serial[129];
    char     factory_id[129];
    char     firmware[193];
    char     endpoint[257];
    char     web_url[257];
    char     subnet_mask[46];
    char     gateway[46];
    int      http_port;        /* <= 0 means null */
    int      rtsp_port;        /* <= 0 means null */
    int      command_port;     /* <= 0 means null */
    int      activated;        /* -1=null, 0=false, 1=true */
    int      dhcp;             /* -1=null, 0=false, 1=true */
    int      video_sources;    /* < 0 means null */
    int      metadata_version; /* < 0 means null */
    strvec_t xaddrs;
    strvec_t rtsp_urls;
    strvec_t device_types;
    strvec_t scopes;
    strvec_t source_ips;
    uint64_t first_seen_ms;
    uint64_t last_seen_ms;
    uint32_t responses;
    bool     rtsp_probed;
    bool     http_probed;
    bool     dns_probed;
} ipc_device_t;

/* Device cache */
typedef struct {
    ipc_device_t **items;
    size_t         count;
    size_t         cap;
    size_t         max_entries;
    uint64_t       online_window_ms;
    uint64_t       cache_ttl_ms;
    oui_db_t       oui_db;
} ipc_cache_t;

/* Probe payloads */
typedef struct {
    char   onvif[1024];
    size_t onvif_len;
    char   uniview[1024];
    size_t uniview_len;
    char   sadp[256];
    size_t sadp_len;
    char   sadp_unicast[256];
    size_t sadp_unicast_len;
    uint8_t dvrip[32];
    size_t  dvrip_len;
    uint8_t dhip[128];
    size_t  dhip_len;
    uint8_t dhip_bcast[128];
    size_t  dhip_bcast_len;
    uint8_t xiongmai[20];
    size_t  xiongmai_len;
    uint8_t tiandy[64];
    size_t  tiandy_len;
    uint8_t escp[40];
    size_t  escp_len;
} ipc_probes_t;

/* Socket set */
typedef struct {
    ipc_sock_t fd;
    char       name[32];
    bool       is_layer2;
} ipc_sock_entry_t;

typedef struct {
    ipc_sock_entry_t entries[MAX_SOCKETS];
    size_t           count;
    ipc_sock_t       onvif_fd;
    ipc_sock_t       sadp_fd;
    ipc_sock_t       sadp6_fd;
    ipc_sock_t       dvrip_fd;
    ipc_sock_t       dhip_fds[3];
    ipc_sock_t       xiongmai_fd;
    ipc_sock_t       tiandy_fd;
    ipc_sock_t       escp_fd;
    ipc_sock_t       layer2_fd;
    void            *pcap_handle; /* Windows Npcap/WinPcap runtime-loaded L2 handle */
} ipc_sockset_t;

/* L3 temporary route/IP manager */
typedef struct {
    char     cidr[32];
    char     dev[64];
    char     gw[46];
    bool     is_addr;
    bool     is_link_route;
    uint32_t win_nte_ctx;
    uint32_t win_dest;
    uint32_t win_mask;
    uint32_t win_gw;
    uint32_t win_ifidx;
} temp_net_change_t;

typedef struct {
    ipc_iface_t       iface;
    char              subnet_spec[512];
    char              gateway[46];
    bool              add_temp_ip;
    temp_net_change_t changes[32];
    size_t            change_count;
    strvec_t          temp_ips;
    strvec_t          applied_items;
    bool              cleaned;
} temp_route_mgr_t;

/* Engine manager (thread-safe control plane for HTTP API) */
typedef struct ipc_engine ipc_engine_t;

/* ---------- util.c ---------- */
uint64_t ipc_now_ms(void);
uint64_t ipc_mono_ms(void);
void     ipc_strlcpy(char *dst, const char *src, size_t dst_size);
void     ipc_trim(char *s);
bool     ipc_is_ipv4(const char *s);
bool     ipc_parse_ipv4_u32(const char *s, uint32_t *out);
void     ipc_u32_to_ipv4(uint32_t ip, char out[46]);
bool     ipc_is_bad_l3_ip(uint32_t ip);
bool     ipc_normalize_mac(const char *in, char out[18]);
bool     ipc_normalize_oui(const char *in, char out[9]);
void     ipc_format_mac_bytes(const uint8_t mac[6], char out[18]);
void     ipc_uuid4(char out[37], bool upper);
int      ipc_parse_bool_str(const char *s);
int      ipc_parse_int_str(const char *s, int def);
void     ipc_build_web_url(const char *ip, int port, const char *scheme, char *out, size_t out_sz);
bool     ipc_extract_url_host(const char *url, char *host, size_t host_sz, int *port_out);
void     ipc_extract_rtsp_urls(const char *text, strvec_t *out);
void     ipc_percent_decode(char *s);
void     ipc_warning_once(strvec_t *warnings, const char *msg);
bool     ipc_is_active_camera_protocol(const char *proto);
bool     ipc_is_network_device_protocol(const char *proto);
void     ipc_config_defaults(ipc_config_t *cfg);
void     ipc_config_to_json(const ipc_config_t *cfg, strbuf_t *sb);
void     ipc_iface_to_json(const ipc_iface_t *iface, strbuf_t *sb);
bool     ipc_is_root(void);
int      ipc_run_cmd_argv(const char *bin, char *const argv[], char *out_buf, size_t out_sz,
                          char *err_buf, size_t err_sz, int timeout_ms);
const char *ipc_find_ip_bin(void);

/* ---------- netif.c ---------- */
int    ipc_iface_rank(const ipc_iface_t *iface, int *subrank_out);
size_t ipc_available_interfaces(ipc_iface_t *out, size_t max_out);
bool   ipc_interface_details(const char *name, ipc_iface_t *out, char *err, size_t err_sz);
bool   ipc_select_interface(const char *requested, ipc_iface_t *out, char *err, size_t err_sz);
bool   ipc_open_sockets(const ipc_config_t *cfg, ipc_iface_t *iface_out,
                        ipc_sockset_t *socks, strvec_t *warnings, char *err, size_t err_sz);
void   ipc_close_sockets(ipc_sockset_t *socks);
void   ipc_build_probes(ipc_probes_t *p);
int    ipc_sendto_nb(ipc_sock_t fd, const void *buf, size_t len, const char *ip, uint16_t port,
                     const char *label, strvec_t *warnings);
uint64_t ipc_send_round(const ipc_sockset_t *socks, const ipc_probes_t *probes,
                        const ipc_iface_t *iface, const ipc_config_t *cfg, strvec_t *warnings);
bool   ipc_npcap_available(void);
bool   ipc_l2_send_frame(const ipc_sockset_t *socks, const uint8_t *frame, size_t len);
int    ipc_pcap_recv_frame(void *pcap_handle, uint8_t *out, size_t out_sz);
size_t ipc_read_proc_arp(const char *iface_name, const char *local_mac,
                         ipc_device_t **out_list, size_t max_out, uint64_t now_ms);
size_t ipc_read_kernel_neighbors(const char *iface_name, const char *local_mac,
                                 ipc_device_t **out_list, size_t max_out,
                                 uint64_t now_ms, uint64_t min_seen_ms,
                                 uint64_t max_stale_age_ms, bool include_stale,
                                 strvec_t *stale_ips_out);
size_t ipc_send_arp_verify(ipc_sock_t l2_fd, const ipc_iface_t *iface,
                           const strvec_t *target_ips);
#ifdef __linux__
size_t ipc_parse_netlink_neigh_buf(const void *buf, size_t len, unsigned int filter_ifidx,
                                   const char *local_mac, uint64_t now_ms,
                                   uint64_t min_seen_ms, uint64_t max_stale_age_ms,
                                   bool include_stale, long clk_tck,
                                   ipc_device_t **out_list, size_t max_out,
                                   size_t cur_count, strvec_t *stale_ips_out,
                                   bool *done_out);
#endif
ipc_lock_t ipc_acquire_lock(char *err, size_t err_sz);
void       ipc_release_lock(ipc_lock_t lock);

/* ---------- protocols.c ---------- */
void   ipc_device_init(ipc_device_t *dev, const char *proto, const char *source_ip, uint64_t now_ms);
void   ipc_device_free(ipc_device_t *dev);
ipc_device_t *ipc_device_new(const char *proto, const char *source_ip, uint64_t now_ms);
void   ipc_parse_onvif_scopes(const char *scope_text, strvec_t *raw_out, ipc_device_t *dev);
void   ipc_tplink_escp_rc4(const uint8_t *in, uint8_t *out, size_t len);
size_t ipc_parse_udp_payload(const uint8_t *payload, size_t len, const char *source_ip,
                             uint64_t now_ms, ipc_device_t **out_list, size_t max_out);
ipc_device_t *ipc_parse_layer2_frame(const uint8_t *frame, size_t len, uint64_t now_ms,
                                     const char **proto_out);
size_t ipc_build_hik_csadp_probe(uint8_t out[80], const char *src_mac,
                                 const uint8_t src_ipv4[4], const uint8_t src_ipv6[16],
                                 uint32_t counter);
bool   ipc_xml_find_first(const char *xml, size_t xml_len, const char *local_tag,
                          char *out, size_t out_sz);
void   ipc_xml_find_all(const char *xml, size_t xml_len, const char *local_tag, strvec_t *out);

/* ---------- cache.c ---------- */
void   ipc_cache_init(ipc_cache_t *c, double online_window, double cache_ttl,
                      size_t max_entries, const char *oui_file);
bool   ipc_is_generic_model(const char *model);
void   ipc_cache_free(ipc_cache_t *c);
void   ipc_cache_observe(ipc_cache_t *c, ipc_device_t *incoming);
void   ipc_cache_prune(ipc_cache_t *c, uint64_t now_ms);
size_t ipc_cache_clear(ipc_cache_t *c);
void   ipc_build_rtsp_hints(const ipc_device_t *dev, strvec_t *hints);
void   ipc_build_result_json(ipc_cache_t *cache, const ipc_iface_t *iface,
                             const strvec_t *warnings, const ipc_stats_t *stats,
                             const ipc_stats_t *baseline, uint64_t started_mono,
                             uint64_t started_wall, int probe_rounds,
                             const char *l3_subnet, int l3_hosts_probed,
                             const strvec_t *temp_routes, const ipc_stats_t *total_stats,
                             int cleared_count, const char *service_json,
                             strbuf_t *sb);
void   ipc_error_json(const char *msg, const char *service_json, strbuf_t *sb);

/* ---------- route.c ---------- */
void   temp_route_init(temp_route_mgr_t *mgr, const ipc_iface_t *iface,
                       const char *subnet_spec, const char *gateway, bool add_temp_ip);
bool   temp_route_setup(temp_route_mgr_t *mgr, strvec_t *warnings, char *err, size_t err_sz);
void   temp_route_cleanup(temp_route_mgr_t *mgr);
void   temp_route_free(temp_route_mgr_t *mgr);
void   temp_route_cleanup_all_active(void);
bool   ipc_arp_sweep_targets(const char *iface_name, const strvec_t *sender_ips,
                             const char *sender_mac_hex, const strvec_t *targets,
                             volatile int *cancel_flag,
                             ipc_device_t **out_list, size_t max_out, size_t *out_count);

/* ---------- probe.c ---------- */
bool   ipc_probe_rtsp_port(const char *ip, int port, char *banner_out, size_t banner_sz);
bool   ipc_hostname_looks_like_model(const char *host);
bool   ipc_parse_dns_ptr_reply(const uint8_t *pkt, size_t len, uint16_t txid,
                               char *host_out, size_t host_sz, int *rcode_out);
bool   ipc_resolve_lan_hostname(const char *ip, const char *mac, char *host_out, size_t host_sz);
ipc_device_t *ipc_probe_http_endpoint(const char *ip, int port, uint64_t now_ms,
                                      const oui_db_t *oui_db);
void   ipc_probe_camera_serial_unauth(const char *ip, int http_port,
                                      char *serial_out, size_t serial_sz,
                                      char *fw_out, size_t fw_sz,
                                      char *model_out, size_t model_sz);

/* ---------- l3scan.c ---------- */
bool   ipc_parse_l3_targets(const char *spec, strvec_t *ips_out, char *err, size_t err_sz);
void   ipc_extract_subnet_broadcasts(const char *spec, strvec_t *bcasts_out);
size_t ipc_parse_port_list(const char *spec, int *ports_out, size_t max_ports);
uint64_t ipc_send_l3_unicast_batch(const ipc_sockset_t *socks, const ipc_probes_t *probes,
                                   const strvec_t *targets, size_t start_idx, size_t batch_len,
                                   const char *local_ip, const strvec_t *skip_ips,
                                   const ipc_sock_t *l3_udp_fds, const strvec_t *l3_udp_ips,
                                   size_t l3_udp_cnt,
                                   const ipc_config_t *cfg, strvec_t *warnings);
size_t ipc_probe_l3_http_targets(const strvec_t *target_ips, const char *local_ip,
                                 const strvec_t *skip_ips, const int *ports, size_t nports,
                                 volatile int *cancel_flag, volatile size_t *done_counter,
                                 ipc_device_t **out_list, size_t max_out, int max_workers);
ipc_device_t *ipc_probe_single_ip_ports(const char *ip, const int *ports, size_t nports);
void   ipc_enrich_lan_devices(ipc_cache_t *cache, const char *local_ip, const strvec_t *skip_ips);

/* ---------- engine.c ---------- */
ipc_engine_t *ipc_engine_create(const ipc_config_t *initial_cfg);
void          ipc_engine_destroy(ipc_engine_t *eng);
void          ipc_engine_list_interfaces_json(ipc_engine_t *eng, strbuf_t *sb);
void          ipc_engine_get_config_json(ipc_engine_t *eng, strbuf_t *sb);
void          ipc_engine_health_json(ipc_engine_t *eng, strbuf_t *sb);
bool          ipc_engine_start(ipc_engine_t *eng, const jval_t *updates, strbuf_t *sb);
bool          ipc_engine_stop(ipc_engine_t *eng, strbuf_t *sb);
bool          ipc_engine_update_config(ipc_engine_t *eng, const jval_t *updates,
                                       bool auto_start, strbuf_t *sb);
void          ipc_engine_status(ipc_engine_t *eng, strbuf_t *sb);
bool          ipc_engine_scan(ipc_engine_t *eng, strbuf_t *sb);
bool          ipc_engine_l3_scan(ipc_engine_t *eng, const char *subnet,
                                 bool temp_route, const char *gateway, bool temp_ip,
                                 const int *http_ports, size_t n_http_ports,
                                 strbuf_t *sb, int *http_status_out);
bool          ipc_engine_cancel_scan(ipc_engine_t *eng, strbuf_t *sb);
bool          ipc_engine_clear(ipc_engine_t *eng, strbuf_t *sb);
bool          ipc_engine_probe_device(ipc_engine_t *eng, const char *ip,
                                      const int *ports, size_t nports,
                                      strbuf_t *sb, int *http_status_out);
int           ipc_run_oneshot_cli(const ipc_config_t *cfg, const char *subnet,
                                  const char *gateway, bool no_temp_route,
                                  const int *http_ports, size_t n_http_ports,
                                  double timeout_sec, bool json_out, bool pretty);

/* ---------- http.c ---------- */
typedef struct {
    const char *host;
    int         port;
    const char *static_dir;
    const char *basic_auth;        /* optional "user:pass" */
    bool        access_log;
    bool        readonly_mode;
    bool        disable_temp_route;
} ipc_http_opts_t;

typedef struct ipc_http_server ipc_http_server_t;
ipc_http_server_t *ipc_http_start(const ipc_http_opts_t *opts, ipc_engine_t *engine,
                                  char *err, size_t err_sz);
void               ipc_http_serve_forever(ipc_http_server_t *srv, volatile int *stop_flag);
void               ipc_http_close(ipc_http_server_t *srv);

#endif /* IPC_DISCOVERY_C_H */
