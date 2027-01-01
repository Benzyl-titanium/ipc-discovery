/* SPDX-License-Identifier: MIT
 * Comprehensive unit & malformed-packet regression test suite for ipc-discovery-c.
 */
#define _GNU_SOURCE
#include "ipc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#endif

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

static void expect_streq_fn(const char *a, const char *b, const char *msg, const char *file, int line)
{
    const char *sa = a ? a : "";
    const char *sb = b ? b : "";
    if (strcmp(sa, sb) == 0) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "[FAIL] %s:%d: %s (got '%s', want '%s')\n", file, line, msg, sa, sb);
    }
}

#define EXPECT_STREQ(a, b, msg) expect_streq_fn((a), (b), (msg), __FILE__, __LINE__)

static void wr_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v & 0xFF); p[1] = (uint8_t)(v >> 8); }
static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFF); p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF); p[3] = (uint8_t)((v >> 24) & 0xFF);
}
static void wr_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v & 0xFF); }

static void test_util_and_json(void)
{
    char mac[18];
    EXPECT(ipc_normalize_mac("AA-BB-CC-DD-EE-FF", mac), "normalize dash MAC");
    EXPECT_STREQ(mac, "aa:bb:cc:dd:ee:ff", "dash MAC lowercase");
    EXPECT(ipc_normalize_mac("849A40112233", mac), "normalize raw hex MAC");
    EXPECT_STREQ(mac, "84:9a:40:11:22:33", "raw hex MAC");
    EXPECT(!ipc_normalize_mac("not-a-mac", mac), "reject invalid MAC");

    EXPECT(ipc_is_ipv4("192.168.1.100"), "valid IPv4");
    EXPECT(!ipc_is_ipv4("999.1.1.1"), "invalid IPv4");
    EXPECT(!ipc_is_ipv4("fe80::1"), "IPv6 rejected by is_ipv4");

    char dec[64] = "HIKVISION%20DS-IPC-B12H%2FI";
    ipc_percent_decode(dec);
    EXPECT_STREQ(dec, "HIKVISION DS-IPC-B12H/I", "percent decode");

    char host[64];
    int port = 0;
    EXPECT(ipc_extract_url_host("http://192.168.10.20:8080/onvif/device_service", host, sizeof(host), &port),
           "extract URL host/port");
    EXPECT_STREQ(host, "192.168.10.20", "URL host");
    EXPECT(port == 8080, "URL port");

    /* JSON parser normal + malformed + excessive depth */
    const char *js = "{\"ok\":true,\"n\":42,\"arr\":[1,2,\"hi\"],\"esc\":\"a\\nb\\\"c\"}";
    jval_t *v = json_parse(js, strlen(js));
    EXPECT(v != NULL && v->type == J_OBJECT, "parse valid JSON");
    bool present = false, ok = false;
    EXPECT(jval_as_bool(jval_get(v, "ok"), false, &present) && present, "json bool");
    EXPECT(jval_as_int(jval_get(v, "n"), 0, &ok) == 42 && ok, "json int");
    EXPECT_STREQ(jval_str(jval_get(v, "esc"), ""), "a\nb\"c", "json escape");
    json_free(v);

    /* Deeply nested JSON (> MAX_JSON_DEPTH) must cleanly return NULL without stack overflow */
    char deep[256];
    memset(deep, '[', 100);
    memset(deep + 100, ']', 100);
    deep[200] = '\0';
    jval_t *dv = json_parse(deep, 200);
    EXPECT(dv == NULL, "reject excessive JSON nesting depth");
    json_free(dv);

    /* OUI database lookups */
    oui_db_t db;
    oui_db_init(&db, "/nonexistent/oui-test.txt");
    EXPECT_STREQ(oui_db_lookup(&db, "84:9a:40:11:22:33"), "Hikvision", "OUI Hikvision");
    EXPECT_STREQ(oui_db_lookup(&db, "e4:e6:6c:11:22:33"), "Tiandy", "OUI Tiandy");
    EXPECT_STREQ(oui_db_lookup(&db, "00:12:12:aa:bb:cc"), "Xiongmai", "OUI Xiongmai");
    EXPECT_STREQ(oui_db_lookup(&db, "74:39:89:11:22:33"), "TP-Link", "OUI TP-Link TL-SG2008D");
    EXPECT_STREQ(oui_db_lookup(&db, "ac:cc:8e:01:02:03"), "Axis", "OUI Axis");
    EXPECT_STREQ(oui_db_lookup(&db, "ec:71:db:01:02:03"), "Reolink", "OUI Reolink");
    EXPECT_STREQ(oui_db_lookup(&db, "02:00:00:00:00:01"), "", "OUI unknown");
    oui_db_free(&db);
}

static void test_onvif_and_uniview(void)
{
    /* Include bare scope without '/' ("onvif://www.onvif.org/mac") to guard against .rodata SIGSEGV! */
    const char *xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://www.w3.org/2003/05/soap-envelope\""
        " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
        " xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">"
        "<SOAP-ENV:Header>"
        "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>"
        "<wsa:MessageID>urn:uuid:11111111-2222-3333-4444-555555555555</wsa:MessageID>"
        "</SOAP-ENV:Header>"
        "<SOAP-ENV:Body><d:ProbeMatches><d:ProbeMatch>"
        "<wsa:EndpointReference><wsa:Address>urn:uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</wsa:Address></wsa:EndpointReference>"
        "<d:Types>dn:NetworkVideoTransmitter</d:Types>"
        "<d:Scopes>onvif://www.onvif.org/hardware/TC-C130N%20PRO "
        "onvif://www.onvif.org/name/Tiandy%20Cam "
        "onvif://www.onvif.org/mac "
        "onvif://www.onvif.org/MAC/e4:e6:6c:11:22:33 "
        "onvif://www.onvif.org/firmware/V3.3.0</d:Scopes>"
        "<d:XAddrs>http://10.0.0.50:8080/onvif/device_service</d:XAddrs>"
        "<d:MetadataVersion>10</d:MetadataVersion>"
        "</d:ProbeMatch></d:ProbeMatches></SOAP-ENV:Body></SOAP-ENV:Envelope>";

    ipc_device_t *list[4] = {0};
    size_t n = ipc_parse_udp_payload((const uint8_t *)xml, strlen(xml), "10.0.0.50", 1000, list, 4);
    EXPECT(n == 1, "parse ONVIF ProbeMatch");
    if (n == 1) {
        EXPECT_STREQ(list[0]->ip, "10.0.0.50", "ONVIF IP");
        EXPECT_STREQ(list[0]->mac, "e4:e6:6c:11:22:33", "ONVIF MAC");
        EXPECT_STREQ(list[0]->model, "TC-C130N PRO", "ONVIF model decoded");
        EXPECT_STREQ(list[0]->name, "Tiandy Cam", "ONVIF name decoded");
        EXPECT_STREQ(list[0]->firmware, "V3.3.0", "ONVIF firmware");
        EXPECT(list[0]->http_port == 8080, "ONVIF HTTP port");
        EXPECT(list[0]->metadata_version == 10, "ONVIF metadata version");
        EXPECT(sv_contains(&list[0]->protocols, "onvif-wsdiscovery"), "ONVIF protocol tag");
        ipc_device_free(list[0]);
    }

    const char *unv =
        "<Envelope><Header><Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/UniviewProbeMatches</Action></Header>"
        "<Body><ProbeMatches><ProbeMatch>"
        "<XAddrs>http://10.0.0.51/onvif/device_service</XAddrs>"
        "<Scopes>onvif://www.onvif.org/hardware/IPC2122SR3</Scopes>"
        "</ProbeMatch></ProbeMatches></Body></Envelope>";
    n = ipc_parse_udp_payload((const uint8_t *)unv, strlen(unv), "10.0.0.51", 1000, list, 4);
    EXPECT(n == 1, "parse Uniview ProbeMatch");
    if (n == 1) {
        EXPECT(sv_contains(&list[0]->protocols, "uniview-wsdiscovery"), "Uniview protocol tag");
        EXPECT_STREQ(list[0]->model, "IPC2122SR3", "Uniview model");
        EXPECT_STREQ(list[0]->manufacturer, "Uniview", "Uniview manufacturer");
        EXPECT_STREQ(list[0]->manufacturer_source, "protocol", "Uniview manufacturer source");
        ipc_device_free(list[0]);
    }
}

static void test_sadp_dvrip_dhip_xiongmai(void)
{
    ipc_device_t *list[4] = {0};

    /* 1. Hikvision SADP XML */
    const char *sadp =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<ProbeMatch><Uuid>992E42E0-2A65-41C0-9513-0DA8B26891D9</Uuid>"
        "<DeviceType>DS-2CD2043G2-I</DeviceType>"
        "<DeviceDescription>DS-2CD2043G2-I</DeviceDescription>"
        "<DeviceSN>DS-2CD2043G2-I20240101AAWR12345678</DeviceSN>"
        "<MAC>84-9A-40-12-34-56</MAC>"
        "<IPv4Address>10.10.1.20</IPv4Address>"
        "<IPv4SubnetMask>255.255.255.0</IPv4SubnetMask>"
        "<IPv4Gateway>10.10.1.1</IPv4Gateway>"
        "<HttpPort>80</HttpPort><RtspPort>554</RtspPort><CommandPort>8000</CommandPort>"
        "<SoftwareVersion>V5.7.12</SoftwareVersion>"
        "<Activated>true</Activated><DHCP>false</DHCP></ProbeMatch>";
    size_t n = ipc_parse_udp_payload((const uint8_t *)sadp, strlen(sadp), "10.10.1.20", 2000, list, 4);
    EXPECT(n == 1, "parse Hikvision SADP");
    if (n == 1) {
        EXPECT_STREQ(list[0]->ip, "10.10.1.20", "SADP IP");
        EXPECT_STREQ(list[0]->mac, "84:9a:40:12:34:56", "SADP MAC");
        EXPECT_STREQ(list[0]->serial, "DS-2CD2043G2-I20240101AAWR12345678", "SADP SN");
        EXPECT_STREQ(list[0]->manufacturer, "Hikvision", "SADP manufacturer");
        EXPECT_STREQ(list[0]->manufacturer_source, "protocol", "SADP manufacturer source");
        EXPECT(list[0]->http_port == 80 && list[0]->rtsp_port == 554 && list[0]->command_port == 8000, "SADP ports");
        EXPECT(list[0]->activated == 1 && list[0]->dhcp == 0, "SADP flags");
        ipc_device_free(list[0]);
    }

    /* 2. Dahua DVRIP binary (0xb3 0x00) */
    uint8_t dvrip[256];
    memset(dvrip, 0, sizeof(dvrip));
    dvrip[0] = 0xb3; dvrip[1] = 0x00;
    uint8_t *fixed = dvrip + 32;
    wr_le16(fixed + 0, 2); wr_le16(fixed + 2, 820); wr_le16(fixed + 4, 0); wr_le16(fixed + 6, 1);
    fixed[24] = 10; fixed[25] = 20; fixed[26] = 30; fixed[27] = 40;
    fixed[28] = 255; fixed[29] = 255; fixed[30] = 255; fixed[31] = 0;
    fixed[32] = 10; fixed[33] = 20; fixed[34] = 30; fixed[35] = 1;
    wr_le16(fixed + 62, 8080);
    wr_le16(fixed + 66, 37777);
    const char *tr = "3c:ef:8c:11:22:33IPC-HDW2431T\r\nName:FrontDoor\r\nSerialNo:DH123456\r\nRtspPort:554\r\n";
    memcpy(dvrip + 120, tr, strlen(tr));
    n = ipc_parse_udp_payload(dvrip, 120 + strlen(tr), "10.20.30.40", 3000, list, 4);
    EXPECT(n == 1, "parse Dahua DVRIP");
    if (n == 1) {
        EXPECT_STREQ(list[0]->ip, "10.20.30.40", "DVRIP IP");
        EXPECT_STREQ(list[0]->mac, "3c:ef:8c:11:22:33", "DVRIP MAC");
        EXPECT_STREQ(list[0]->model, "IPC-HDW2431T", "DVRIP model");
        EXPECT_STREQ(list[0]->name, "FrontDoor", "DVRIP name");
        EXPECT_STREQ(list[0]->serial, "DH123456", "DVRIP serial");
        EXPECT(list[0]->http_port == 8080 && list[0]->command_port == 37777 && list[0]->rtsp_port == 554, "DVRIP ports");
        ipc_device_free(list[0]);
    }

    /* 3. Dahua DHIP JSON packet */
    const char *dhip_json =
        "{\"method\":\"client.notifyDevInfo\",\"mac\":\"3c:ef:8c:aa:bb:cc\",\"params\":{\"deviceInfo\":{"
        "\"DeviceType\":\"IPC-HFW3849T1\",\"MachineName\":\"GateCam\",\"SerialNo\":\"8J012345\","
        "\"Version\":\"2.840.0000000.18.R\",\"HttpPort\":80,\"RtspPort\":554,\"Port\":37777,"
        "\"VideoInputChannels\":1,\"IPv4Address\":{\"IPAddress\":\"10.20.30.41\",\"SubnetMask\":\"255.255.255.0\","
        "\"DefaultGateway\":\"10.20.30.1\",\"DhcpEnable\":true}}}}";
    size_t dlen = strlen(dhip_json);
    uint8_t dhip[512];
    memset(dhip, 0, sizeof(dhip));
    wr_le32(dhip + 0, DHIP_HEADER_SIZE);
    memcpy(dhip + 4, "DHIP", 4);
    wr_le32(dhip + 16, (uint32_t)dlen);
    wr_le32(dhip + 24, (uint32_t)dlen);
    wr_le32(dhip + 28, 0);
    memcpy(dhip + DHIP_HEADER_SIZE, dhip_json, dlen);
    n = ipc_parse_udp_payload(dhip, DHIP_HEADER_SIZE + dlen, "10.20.30.41", 4000, list, 4);
    EXPECT(n == 1, "parse Dahua DHIP");
    if (n == 1) {
        EXPECT_STREQ(list[0]->ip, "10.20.30.41", "DHIP IP");
        EXPECT_STREQ(list[0]->mac, "3c:ef:8c:aa:bb:cc", "DHIP MAC");
        EXPECT_STREQ(list[0]->model, "IPC-HFW3849T1", "DHIP model");
        EXPECT(list[0]->dhcp == 1 && list[0]->video_sources == 1, "DHIP flags");
        ipc_device_free(list[0]);
    }

    /* 4. Xiongmai UDP/34569 binary + JSON (little-endian hex IP 0x4001A8C0 -> 192.168.1.64) */
    const char *xm_json =
        "{\"NetWork.NetCommon\":{\"HostIP\":\"0x4001A8C0\",\"Submask\":\"0x00FFFFFF\","
        "\"GateWay\":\"0x0101A8C0\",\"MAC\":\"00:12:12:de:ad:be\",\"HostName\":\"XM-Cam\","
        "\"DeviceModel\":\"IPC_530\",\"SN\":\"XM99887766\",\"HttpPort\":80,\"TCPPort\":34567,\"BuildDate\":\"2023-05-01\"}}";
    size_t xlen = strlen(xm_json);
    uint8_t xm[512];
    memset(xm, 0, sizeof(xm));
    xm[0] = 0xff;
    wr_le16(xm + 14, 1531);
    wr_le32(xm + 16, (uint32_t)xlen);
    memcpy(xm + 20, xm_json, xlen);
    n = ipc_parse_udp_payload(xm, 20 + xlen, "192.168.1.64", 5000, list, 4);
    EXPECT(n == 1, "parse Xiongmai UDP/34569");
    if (n == 1) {
        EXPECT_STREQ(list[0]->ip, "192.168.1.64", "Xiongmai hex IP decoded");
        EXPECT_STREQ(list[0]->subnet_mask, "255.255.255.0", "Xiongmai hex mask decoded");
        EXPECT_STREQ(list[0]->gateway, "192.168.1.1", "Xiongmai hex gateway decoded");
        EXPECT_STREQ(list[0]->mac, "00:12:12:de:ad:be", "Xiongmai MAC");
        EXPECT_STREQ(list[0]->manufacturer, "Xiongmai", "Xiongmai manufacturer");
        EXPECT(list[0]->command_port == 34567, "Xiongmai TCPPort");
        ipc_device_free(list[0]);
    }
    /* 5. TP-Link Easy Smart ESCP response (RC4 encrypted UDP 29809) */
    uint8_t escp_plain[128];
    memset(escp_plain, 0, sizeof(escp_plain));
    escp_plain[0] = 0x01; /* ver */
    escp_plain[1] = 0x02; /* op = discovery/get response */
    escp_plain[2] = 0x74; escp_plain[3] = 0x39; escp_plain[4] = 0x89;
    escp_plain[5] = 0x11; escp_plain[6] = 0x22; escp_plain[7] = 0x33;
    size_t epos = 32;
    /* TLV 1: Model "TL-SG108E" */
    wr_be16(escp_plain + epos, 1); wr_be16(escp_plain + epos + 2, 10);
    memcpy(escp_plain + epos + 4, "TL-SG108E\0", 10); epos += 14;
    /* TLV 4: IP 10.0.0.76 */
    wr_be16(escp_plain + epos, 4); wr_be16(escp_plain + epos + 2, 4);
    escp_plain[epos + 4] = 10; escp_plain[epos + 5] = 0; escp_plain[epos + 6] = 0; escp_plain[epos + 7] = 76;
    epos += 8;
    /* TLV 7: Firmware "1.0.0" */
    wr_be16(escp_plain + epos, 7); wr_be16(escp_plain + epos + 2, 6);
    memcpy(escp_plain + epos + 4, "1.0.0\0", 6); epos += 10;
    /* End TLV */
    wr_be16(escp_plain + epos, 0xFFFF); wr_be16(escp_plain + epos + 2, 0); epos += 4;
    wr_be16(escp_plain + 20, (uint16_t)epos);
    uint8_t escp_enc[128];
    ipc_tplink_escp_rc4(escp_plain, escp_enc, epos);
    n = ipc_parse_udp_payload(escp_enc, epos, "10.0.0.76", 5500, list, 4);
    EXPECT(n == 1, "parse TP-Link ESCP switch response");
    if (n == 1) {
        EXPECT_STREQ(list[0]->ip, "10.0.0.76", "ESCP IP");
        EXPECT_STREQ(list[0]->mac, "74:39:89:11:22:33", "ESCP MAC");
        EXPECT_STREQ(list[0]->manufacturer, "TP-Link", "ESCP vendor");
        EXPECT_STREQ(list[0]->model, "TL-SG108E", "ESCP model");
        EXPECT_STREQ(list[0]->firmware, "1.0.0", "ESCP firmware");
        EXPECT(ipc_is_network_device_protocol("tplink-escp"), "ESCP classified as network-device");
        ipc_device_free(list[0]);
    }
}

static void test_hikvision_csadp_layer2(void)
{
    /* Probe builder must reproduce the capture's Hikvision CSADP checksum. */
    uint8_t src_ip[4] = { 192, 168, 124, 78 };
    uint8_t src_ip6[16] = {
        0xfe, 0x80, 0, 0, 0, 0, 0, 0,
        0xed, 0x85, 0xf8, 0xfe, 0x00, 0x2c, 0x5b, 0x4d
    };
    uint8_t req[80];
    size_t rl = ipc_build_hik_csadp_probe(req, "f4:7b:09:47:1d:e6", src_ip, src_ip6, 0x59);
    EXPECT(rl == 80, "build CSADP inquiry length");
    EXPECT(req[12] == 0x80 && req[13] == 0x33, "CSADP EtherType 0x8033");
    EXPECT(req[14] == 0x21 && req[15] == 0x02 && req[24] == 0x03, "CSADP inquiry header");
    EXPECT(req[14 + 12] == 0x3f && req[14 + 13] == 0x3b,
           "CSADP inquiry checksum matches captured frame");

    /* Captured DS-IPC-B12H-I CSADP InquiryResponse (EtherType 0x8033, 416 bytes). */
    static const char hex_resp[] =
        "f47b09471de6849a409c490a8033210101f60000005e060404008581849a409c"
        "490ac0a87c7dffffffffffff00000000ffffff0044532d4950432d423132482d"
        "4932303139313030384141434844363935393333383700000000000000000000"
        "000000000002342100001f40000000000000000056352e352e3830336275696c"
        "6420323130383137000000000000000000000000000000000000000000000000"
        "0000000056372e31206275696c64203231303332360000000000000000000000"
        "0000000000000000000000000000000000000000313937302d30312d30312030"
        "303a30303a313600000000000000000000000000000000000000000000000000"
        "00000000029cb52ec0a87c01fd9fac5c33960000869a40fffe9c490a00000000"
        "000000000000000000000000404f000b00000000000000000000000000000000"
        "00000000000000000000000000500000000000000000000044532d3243445654"
        "2d434d502d530000000000000000000044532d4950432d423132482d49000000"
        "0000000000000000000000000000000000000000000000000000000000000000";
    uint8_t resp[416];
    for (size_t i = 0; i < sizeof(resp); i++) {
        unsigned v = 0;
        sscanf(hex_resp + i * 2, "%2x", &v);
        resp[i] = (uint8_t)v;
    }

    EXPECT(ipc_build_hik_csadp_probe(req, "00:00:00:00:00:00", src_ip, NULL, 1) == 0,
           "reject zero MAC in CSADP probe");
    EXPECT(ipc_build_hik_csadp_probe(req, "ff:ff:ff:ff:ff:ff", src_ip, NULL, 1) == 0,
           "reject broadcast MAC in CSADP probe");

    const char *proto = NULL;
    ipc_device_t *dev = ipc_parse_layer2_frame(resp, sizeof(resp), 5000, &proto);
    EXPECT(dev != NULL, "parse Hikvision CSADP InquiryResponse");
    if (dev) {
        EXPECT(proto && !strcmp(proto, "hikvision-csadp"), "CSADP proto_out");
        EXPECT(sv_contains(&dev->protocols, "hikvision-csadp"), "CSADP protocol tag");
        EXPECT_STREQ(dev->ip, "192.168.124.125", "CSADP IP");
        EXPECT_STREQ(dev->mac, "84:9a:40:9c:49:0a", "CSADP MAC");
        EXPECT_STREQ(dev->model, "DS-IPC-B12H-I", "CSADP model");
        EXPECT_STREQ(dev->serial, "DS-IPC-B12H-I20191008AACHD69593387", "CSADP serial");
        EXPECT_STREQ(dev->firmware, "V5.5.803build 210817", "CSADP firmware");
        EXPECT_STREQ(dev->subnet_mask, "255.255.255.0", "CSADP subnet mask");
        EXPECT_STREQ(dev->gateway, "192.168.124.1", "CSADP gateway");
        EXPECT(dev->http_port == 80 && dev->command_port == 8000, "CSADP ports");
        EXPECT_STREQ(dev->manufacturer, "Hikvision", "CSADP manufacturer");
        EXPECT(ipc_is_active_camera_protocol("hikvision-csadp"), "CSADP classified as active camera");
        strvec_t hints;
        ipc_build_rtsp_hints(dev, &hints);
        EXPECT(hints.count == 2 && strstr(hints.items[0], "/Streaming/Channels/101") != NULL,
               "CSADP generates Hikvision RTSP hints");
        sv_free(&hints);
        ipc_device_free(dev);
    }

    /* 802.1Q VLAN-tagged CSADP response with unconfigured IP (0.0.0.0) */
    uint8_t vlan_resp[420];
    memcpy(vlan_resp, resp, 12);
    wr_be16(vlan_resp + 12, 0x8100);
    wr_be16(vlan_resp + 14, 10);
    memcpy(vlan_resp + 16, resp + 12, sizeof(resp) - 12);
    memset(vlan_resp + 18 + 20, 0, 4); /* zero IPv4 */
    ipc_device_t *vdev = ipc_parse_layer2_frame(vlan_resp, sizeof(vlan_resp), 5003, &proto);
    EXPECT(vdev != NULL, "parse VLAN-tagged unconfigured-IP CSADP response");
    if (vdev) {
        EXPECT_STREQ(vdev->ip, "", "CSADP 0.0.0.0 yields empty IP");
        EXPECT_STREQ(vdev->web_url, "", "CSADP empty IP skips web_url");
        EXPECT_STREQ(vdev->mac, "84:9a:40:9c:49:0a", "VLAN CSADP MAC");
        EXPECT_STREQ(vdev->model, "DS-IPC-B12H-I", "VLAN CSADP model");
        ipc_device_free(vdev);
    }

    /* Invalid MAC/IP length fields in CSADP header must be rejected */
    uint8_t bad_hdr[416];
    memcpy(bad_hdr, resp, sizeof(resp));
    bad_hdr[14 + 8] = 4; /* invalid hlen */
    EXPECT(ipc_parse_layer2_frame(bad_hdr, sizeof(bad_hdr), 5004, NULL) == NULL,
           "reject CSADP response with invalid hlen");

    EXPECT(ipc_parse_layer2_frame(req, sizeof(req), 5001, NULL) == NULL, "ignore CSADP request frame");
    EXPECT(ipc_parse_layer2_frame(resp, 14 + 40, 5002, NULL) == NULL, "reject truncated CSADP response");
}

static void test_layer2_vlan_arp_and_dhcp(void)
{
    /* 802.1Q VLAN-tagged ARP reply frame */
    uint8_t arp[64];
    memset(arp, 0, sizeof(arp));
    memset(arp, 0xff, 6);
    wr_be16(arp + 12, 0x8100); /* 802.1Q */
    wr_be16(arp + 14, 100);    /* VLAN 100 */
    wr_be16(arp + 16, 0x0806); /* ARP */
    uint8_t *a = arp + 18;
    wr_be16(a + 0, 1);         /* Ethernet */
    wr_be16(a + 2, 0x0800);    /* IPv4 */
    a[4] = 6; a[5] = 4;
    wr_be16(a + 6, 2);         /* Reply */
    a[8] = 0xe4; a[9] = 0xe6; a[10] = 0x6c; a[11] = 0x01; a[12] = 0x02; a[13] = 0x03;
    a[14] = 172; a[15] = 16; a[16] = 5; a[17] = 9;
    const char *proto = NULL;
    ipc_device_t *dev = ipc_parse_layer2_frame(arp, 18 + 28, 6000, &proto);
    EXPECT(dev != NULL && proto && strcmp(proto, "arp") == 0, "parse 802.1Q ARP frame");
    if (dev) {
        EXPECT_STREQ(dev->ip, "172.16.5.9", "ARP sender IP");
        EXPECT_STREQ(dev->mac, "e4:e6:6c:01:02:03", "ARP sender MAC");
        ipc_device_free(dev);
    }

    /* Raw DHCP Discover frame */
    uint8_t dhcp[320];
    memset(dhcp, 0, sizeof(dhcp));
    wr_be16(dhcp + 12, 0x0800); /* IPv4 */
    uint8_t *ip = dhcp + 14;
    uint16_t ip_tot = 20 + 8 + 250;
    ip[0] = 0x45;
    wr_be16(ip + 2, ip_tot);
    ip[9] = 17; /* UDP */
    uint8_t *udp = ip + 20;
    wr_be16(udp + 0, 68);
    wr_be16(udp + 2, 67);
    wr_be16(udp + 4, 8 + 250);
    uint8_t *bootp = udp + 8;
    bootp[0] = 1; bootp[1] = 1; bootp[2] = 6;
    bootp[28] = 0x84; bootp[29] = 0x9a; bootp[30] = 0x40;
    bootp[31] = 0xaa; bootp[32] = 0xbb; bootp[33] = 0xcc;
    memcpy(bootp + 236, "\x63\x82\x53\x63", 4);
    /* Option 53 = DHCP Request (3), Option 50 = Requested IP, Option 12 = Host Name, Option 60 = Vendor */
    uint8_t opts[] = {
        53, 1, 3,
        50, 4, 192, 168, 99, 77,
        12, 10, 'T', 'L', '-', 'S', 'G', '2', '0', '0', '8', 'D',
        60, 7, 'T', 'P', '-', 'L', 'I', 'N', 'K',
        255
    };
    uint16_t dhcp_ip_tot = (uint16_t)(20 + 8 + 240 + sizeof(opts));
    wr_be16(ip + 2, dhcp_ip_tot);
    wr_be16(udp + 4, (uint16_t)(8 + 240 + sizeof(opts)));
    memcpy(bootp + 240, opts, sizeof(opts));

    proto = NULL;
    dev = ipc_parse_layer2_frame(dhcp, 14 + dhcp_ip_tot, 7000, &proto);
    EXPECT(dev != NULL && proto && strcmp(proto, "dhcp") == 0, "parse DHCP Request with Opt 12/60");
    if (dev) {
        EXPECT_STREQ(dev->ip, "192.168.99.77", "DHCP requested IP");
        EXPECT_STREQ(dev->mac, "84:9a:40:aa:bb:cc", "DHCP client MAC");
        EXPECT_STREQ(dev->name, "TL-SG2008D", "DHCP Option 12 hostname");
        EXPECT_STREQ(dev->model, "TL-SG2008D", "DHCP Option 12 model promotion");
        EXPECT_STREQ(dev->manufacturer, "TP-Link", "DHCP Option 60 vendor");
        EXPECT(dev->dhcp == 1, "DHCP flag");
        ipc_device_free(dev);
    }

    /* Raw LLDP (0x88CC) switch broadcast frame */
    uint8_t lldp[128];
    memset(lldp, 0, sizeof(lldp));
    lldp[0] = 0x01; lldp[1] = 0x80; lldp[2] = 0xc2; lldp[3] = 0x00; lldp[4] = 0x00; lldp[5] = 0x0e;
    wr_be16(lldp + 12, 0x88CC);
    size_t lp = 14;
    /* TLV 1 (Chassis ID): subtype 4 (MAC) + 6 bytes */
    wr_be16(lldp + lp, (uint16_t)((1 << 9) | 7)); lp += 2;
    lldp[lp++] = 4;
    lldp[lp++] = 0x74; lldp[lp++] = 0x39; lldp[lp++] = 0x89;
    lldp[lp++] = 0x11; lldp[lp++] = 0x22; lldp[lp++] = 0x33;
    /* TLV 5 (System Name): "TL-SG2008D" */
    const char *sname = "TL-SG2008D";
    wr_be16(lldp + lp, (uint16_t)((5 << 9) | (uint16_t)strlen(sname))); lp += 2;
    memcpy(lldp + lp, sname, strlen(sname)); lp += strlen(sname);
    /* TLV 6 (System Desc): "TP-Link 8-Port Gigabit Switch" */
    const char *sdesc = "TP-Link 8-Port Gigabit Switch";
    wr_be16(lldp + lp, (uint16_t)((6 << 9) | (uint16_t)strlen(sdesc))); lp += 2;
    memcpy(lldp + lp, sdesc, strlen(sdesc)); lp += strlen(sdesc);
    /* TLV 8 (Mgmt Addr): addrlen=5, subtype=1 (IPv4), 10.0.0.76 */
    wr_be16(lldp + lp, (uint16_t)((8 << 9) | 6)); lp += 2;
    lldp[lp++] = 5; lldp[lp++] = 1;
    lldp[lp++] = 10; lldp[lp++] = 0; lldp[lp++] = 0; lldp[lp++] = 76;
    /* End TLV */
    wr_be16(lldp + lp, 0); lp += 2;

    proto = NULL;
    dev = ipc_parse_layer2_frame(lldp, lp, 7500, &proto);
    EXPECT(dev != NULL && proto && strcmp(proto, "lldp") == 0, "parse LLDP frame");
    if (dev) {
        EXPECT_STREQ(dev->ip, "10.0.0.76", "LLDP mgmt IP");
        EXPECT_STREQ(dev->mac, "74:39:89:11:22:33", "LLDP chassis MAC");
        EXPECT_STREQ(dev->name, "TL-SG2008D", "LLDP system name");
        EXPECT_STREQ(dev->manufacturer, "TP-Link", "LLDP vendor inferred");
        ipc_device_free(dev);
    }
}

static void test_malformed_and_fuzz_inputs(void)
{
    ipc_device_t *list[4] = {0};
    const char *cases[] = {
        "",
        "<",
        "<!-- unclosed comment",
        "<ProbeMatch><![CDATA[unclosed cdata",
        "<ProbeMatch><Scopes>onvif://www.onvif.org/bare %%% %ZZ</Scopes></ProbeMatch>",
        "\xb3\x00short",
        "\xff\x00\x00\x00truncated_xiongmai",
        "    \r\n\t<<<>>><<<",
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t n = ipc_parse_udp_payload((const uint8_t *)cases[i], strlen(cases[i]), "1.2.3.4", 8000, list, 4);
        for (size_t j = 0; j < n; j++) ipc_device_free(list[j]);
        g_pass++; /* survived without crash / ASan error */
    }

    /* Truncated / corrupted Layer 2 frames */
    uint8_t tiny[32];
    memset(tiny, 0x81, sizeof(tiny));
    for (size_t sz = 0; sz <= sizeof(tiny); sz++) {
        ipc_device_t *d = ipc_parse_layer2_frame(tiny, sz, 8000, NULL);
        if (d) ipc_device_free(d);
    }
    g_pass++;
}

static void test_cache_merge_and_l3_parsers(void)
{
    /* Test transitive identity merge: ARP(ip+mac) + ONVIF(ip+endpoint) + SADP(mac+serial) -> 1 merged device */
    ipc_cache_t cache;
    ipc_cache_init(&cache, 60.0, 300.0, 64, "/nonexistent/oui.txt");

    ipc_device_t *d1 = ipc_device_new("arp", "10.0.0.10", 10000);
    ipc_strlcpy(d1->ip, "10.0.0.10", sizeof(d1->ip));
    ipc_strlcpy(d1->mac, "e4:e6:6c:aa:bb:cc", sizeof(d1->mac));
    ipc_cache_observe(&cache, d1);

    ipc_device_t *d2 = ipc_device_new("onvif-wsdiscovery", "10.0.0.10", 10500);
    ipc_strlcpy(d2->ip, "10.0.0.10", sizeof(d2->ip));
    ipc_strlcpy(d2->endpoint, "urn:uuid:tiandy-1", sizeof(d2->endpoint));
    ipc_strlcpy(d2->model, "TC-C130N", sizeof(d2->model));
    ipc_cache_observe(&cache, d2);

    ipc_device_t *d3 = ipc_device_new("onvif-http", "10.0.0.10", 11000);
    ipc_strlcpy(d3->mac, "e4:e6:6c:aa:bb:cc", sizeof(d3->mac));
    ipc_strlcpy(d3->serial, "SN-001", sizeof(d3->serial));
    ipc_cache_observe(&cache, d3);

    EXPECT(cache.count == 1, "cache merges 3 observations into 1 device");
    if (cache.count == 1) {
        EXPECT_STREQ(cache.items[0]->oui_vendor, "Tiandy", "cache resolves Tiandy OUI");
        EXPECT_STREQ(cache.items[0]->manufacturer, "Tiandy", "cache fills manufacturer from OUI");
        EXPECT_STREQ(cache.items[0]->model, "TC-C130N", "cache preserves ONVIF model");
        EXPECT_STREQ(cache.items[0]->serial, "SN-001", "cache preserves serial");

        strvec_t hints;
        sv_init(&hints);
        ipc_build_rtsp_hints(cache.items[0], &hints);
        EXPECT(hints.count == 2 && strstr(hints.items[0], "rtsp://10.0.0.10/1") != NULL, "Tiandy RTSP hints");
        sv_free(&hints);
    }
    ipc_cache_free(&cache);

    /* L3 target parser */
    strvec_t ips;
    char err[128] = "";
    EXPECT(ipc_parse_l3_targets("192.168.50.10-12, 10.0.0.5", &ips, err, sizeof(err)), "parse L3 IP range + single");
    EXPECT(ips.count == 4, "L3 target count == 4");
    sv_free(&ips);

    EXPECT(ipc_parse_l3_targets("192.168.99.0/30", &ips, err, sizeof(err)), "parse L3 /30 CIDR");
    EXPECT(ips.count == 2, "L3 /30 yields 2 host IPs");
    sv_free(&ips);

    EXPECT(!ipc_parse_l3_targets("10.0.0.0/8", &ips, err, sizeof(err)), "reject oversized /8 L3 range");
    sv_free(&ips);

    /* L3 port list parser */
    int ports[16];
    size_t np = ipc_parse_port_list("80, 8080, 80, 99999, 8000, abc", ports, 16);
    EXPECT(np == 3 && ports[0] == 80 && ports[1] == 8080 && ports[2] == 8000, "parse/dedupe L3 port list");

    /* Generic switch model upgrade in cache merge */
    ipc_cache_t sw_cache;
    ipc_cache_init(&sw_cache, 60.0, 300.0, 16, "/nonexistent/oui.txt");
    ipc_device_t *s1 = ipc_device_new("tplink-switch-http", "10.0.0.76", 12000);
    ipc_strlcpy(s1->ip, "10.0.0.76", sizeof(s1->ip));
    ipc_strlcpy(s1->mac, "74:39:89:11:22:33", sizeof(s1->mac));
    ipc_strlcpy(s1->model, "TP-Link 网管交换机", sizeof(s1->model));
    ipc_cache_observe(&sw_cache, s1);

    ipc_device_t *s2 = ipc_device_new("lldp", "10.0.0.76", 12100);
    ipc_strlcpy(s2->ip, "10.0.0.76", sizeof(s2->ip));
    ipc_strlcpy(s2->mac, "74:39:89:11:22:33", sizeof(s2->mac));
    ipc_strlcpy(s2->model, "TL-SG2008D", sizeof(s2->model));
    ipc_cache_observe(&sw_cache, s2);
    EXPECT(sw_cache.count == 1, "switch observations merged");
    if (sw_cache.count == 1) {
        EXPECT_STREQ(sw_cache.items[0]->model, "TL-SG2008D", "specific model upgrades generic placeholder");
    }
    ipc_cache_free(&sw_cache);
}

static void test_dns_ptr_and_hostname_heuristics(void)
{
    /* Valid DNS PTR reply for 76.0.0.10.in-addr.arpa -> TL-SG2008D.lan */
    static const uint8_t ptr_pkt[] = {
        0xab, 0xcd, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        2, '7', '6', 1, '0', 1, '0', 2, '1', '0',
        7, 'i', 'n', '-', 'a', 'd', 'd', 'r', 4, 'a', 'r', 'p', 'a', 0,
        0x00, 0x0c, 0x00, 0x01,
        0xc0, 0x0c, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x10,
        10, 'T', 'L', '-', 'S', 'G', '2', '0', '0', '8', 'D', 3, 'l', 'a', 'n', 0
    };
    char host[129] = "";
    int rcode = -1;
    EXPECT(ipc_parse_dns_ptr_reply(ptr_pkt, sizeof(ptr_pkt), 0xabcd, host, sizeof(host), &rcode),
           "parse valid DNS PTR reply");
    EXPECT(rcode == 0, "DNS PTR rcode == 0");
    EXPECT_STREQ(host, "TL-SG2008D", "DNS PTR strips .lan suffix");
    EXPECT(ipc_hostname_looks_like_model(host), "TL-SG2008D recognized as device model");

    /* Reject generic client hostnames as hardware models */
    EXPECT(!ipc_hostname_looks_like_model("DESKTOP-12345"), "reject Windows desktop hostname as model");
    EXPECT(!ipc_hostname_looks_like_model("localhost"), "reject localhost as model");
    EXPECT(!ipc_hostname_looks_like_model("10.0.0.76"), "reject IP literal as model");
    EXPECT(ipc_hostname_looks_like_model("RG-NBS3100"), "accept Ruijie switch model");

    /* Malformed DNS PTR with compression pointer loop (0xC0 0x0C pointing to itself) */
    static const uint8_t loop_pkt[] = {
        0xab, 0xcd, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0xc0, 0x0c, 0x00, 0x0c, 0x00, 0x01,
        0xc0, 0x0c, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x02, 0xc0, 0x0c
    };
    EXPECT(!ipc_parse_dns_ptr_reply(loop_pkt, sizeof(loop_pkt), 0xabcd, host, sizeof(host), &rcode),
           "reject DNS compression loop safely");

    /* NXDOMAIN reply */
    static const uint8_t nx_pkt[] = {
        0x11, 0x22, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    EXPECT(!ipc_parse_dns_ptr_reply(nx_pkt, sizeof(nx_pkt), 0x1122, host, sizeof(host), &rcode),
           "handle DNS NXDOMAIN");
    EXPECT(rcode == 3, "DNS NXDOMAIN rcode == 3");
}

static void test_iface_ranking(void)
{
    ipc_iface_t wired = {0}, wifi = {0}, docker_br = {0}, compose_br = {0},
                openwrt_br = {0}, win_wsl = {0}, apipa_eth = {0}, mac_usb_eth = {0}, mac_wifi = {0};

    ipc_strlcpy(wired.name, "enp0s31f6", sizeof(wired.name));
    ipc_strlcpy(wired.address, "192.168.1.10", sizeof(wired.address));
    ipc_strlcpy(wired.kind, "ethernet", sizeof(wired.kind));
    wired.has_carrier = true;

    ipc_strlcpy(wifi.name, "wlan0", sizeof(wifi.name));
    ipc_strlcpy(wifi.address, "192.168.1.11", sizeof(wifi.address));
    ipc_strlcpy(wifi.kind, "wifi", sizeof(wifi.kind));
    wifi.has_carrier = true;

    ipc_strlcpy(docker_br.name, "docker0", sizeof(docker_br.name));
    ipc_strlcpy(docker_br.address, "10.250.0.1", sizeof(docker_br.address));
    docker_br.has_carrier = true;

    ipc_strlcpy(compose_br.name, "br-25692e649ea5", sizeof(compose_br.name));
    ipc_strlcpy(compose_br.address, "10.250.1.1", sizeof(compose_br.address));
    compose_br.has_carrier = false;

    ipc_strlcpy(openwrt_br.name, "br-lan", sizeof(openwrt_br.name));
    ipc_strlcpy(openwrt_br.address, "192.168.1.1", sizeof(openwrt_br.address));
    ipc_strlcpy(openwrt_br.kind, "bridge", sizeof(openwrt_br.kind));
    openwrt_br.has_carrier = true;

    ipc_strlcpy(win_wsl.name, "vEthernet (WSL)", sizeof(win_wsl.name));
    ipc_strlcpy(win_wsl.address, "172.24.0.1", sizeof(win_wsl.address));
    win_wsl.has_carrier = true;

    ipc_strlcpy(apipa_eth.name, "eth0", sizeof(apipa_eth.name));
    ipc_strlcpy(apipa_eth.address, "169.254.10.20", sizeof(apipa_eth.address));
    ipc_strlcpy(apipa_eth.kind, "ethernet", sizeof(apipa_eth.kind));
    apipa_eth.has_carrier = true;

    ipc_strlcpy(mac_usb_eth.name, "en5", sizeof(mac_usb_eth.name));
    ipc_strlcpy(mac_usb_eth.address, "192.168.1.30", sizeof(mac_usb_eth.address));
    ipc_strlcpy(mac_usb_eth.kind, "ethernet", sizeof(mac_usb_eth.kind));
    mac_usb_eth.has_carrier = true;

    ipc_strlcpy(mac_wifi.name, "en0", sizeof(mac_wifi.name));
    ipc_strlcpy(mac_wifi.address, "192.168.1.31", sizeof(mac_wifi.address));
    ipc_strlcpy(mac_wifi.kind, "wifi", sizeof(mac_wifi.kind));
    mac_wifi.has_carrier = true;

    int s_br = 0, s_eth = 0;
    EXPECT(ipc_iface_rank(&wired, &s_eth) < ipc_iface_rank(&wifi, NULL), "wired Ethernet ranks above Wi-Fi");
    EXPECT(ipc_iface_rank(&wifi, NULL) < ipc_iface_rank(&compose_br, NULL), "Wi-Fi ranks above Docker br-xxxx bridge");
    EXPECT(ipc_iface_rank(&wifi, NULL) < ipc_iface_rank(&docker_br, NULL), "Wi-Fi ranks above docker0");
    EXPECT(ipc_iface_rank(&wifi, NULL) < ipc_iface_rank(&win_wsl, NULL), "Wi-Fi ranks above Windows vEthernet (WSL)");
    EXPECT(ipc_iface_rank(&wifi, NULL) < ipc_iface_rank(&apipa_eth, NULL), "active Wi-Fi ranks above 169.254 APIPA Ethernet");
    EXPECT(ipc_iface_rank(&mac_usb_eth, NULL) < ipc_iface_rank(&mac_wifi, NULL), "macOS USB Ethernet en5 ranks above Wi-Fi en0");
    EXPECT(ipc_iface_rank(&openwrt_br, &s_br) == 0 && s_br < s_eth, "OpenWrt br-lan stays #1 ahead of WAN eth");
}

static void test_tiandy_nvss_and_firmware_merge(void)
{
    /* 1. Tiandy NVSS native UDP response: Field 12 = Factory ID, Field 24 = blank Serial, Field 20 = Activated */
    const char *nvss_body =
        "IP\tIP\tNEWM4V00\tCMD\tNVSS\t33:22:11:6c:e6:e4\t255.255.255.0\t10.0.0.1\t10.0.0.1\t"
        "1\t3000\t6000\t4\t80\t1000\tID2282000000000000123456\tNVSS_V26.2.01\t6.1.22\t"
        "0\t0\t1\t0\t0\t1\t0\tTC-C130N\t\t\t\t\t\t\t\t\t\t10.0.0.126\n\n\n";
    size_t blen = strlen(nvss_body);
    uint8_t pkt[512];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0xbe; pkt[1] = 0xbe; pkt[2] = 0xe5; pkt[3] = 0xe5; /* 0xE5E5BEBE LE */
    pkt[8] = (uint8_t)(blen & 0xFF); pkt[9] = (uint8_t)(blen >> 8);
    memcpy(pkt + 10, nvss_body, blen);

    ipc_device_t *list[4] = {0};
    size_t n = ipc_parse_udp_payload(pkt, 10 + blen, "10.0.0.126", 9000, list, 4);
    EXPECT(n == 1, "parse Tiandy NVSS UDP reply");
    if (n == 1) {
        EXPECT_STREQ(list[0]->ip, "10.0.0.126", "Tiandy NVSS IP");
        EXPECT_STREQ(list[0]->mac, "e4:e6:6c:11:22:33", "Tiandy NVSS un-reversed MAC");
        EXPECT_STREQ(list[0]->subnet_mask, "255.255.255.0", "Tiandy NVSS mask");
        EXPECT_STREQ(list[0]->gateway, "10.0.0.1", "Tiandy NVSS gateway");
        EXPECT_STREQ(list[0]->manufacturer, "Tiandy", "Tiandy NVSS vendor");
        EXPECT_STREQ(list[0]->model, "TC-C130N", "Tiandy NVSS model");
        EXPECT_STREQ(list[0]->factory_id, "ID2282000000000000123456", "Tiandy NVSS Factory ID (field 12)");
        EXPECT_STREQ(list[0]->serial, "", "Tiandy NVSS keeps blank serial when field 24 is empty");
        EXPECT_STREQ(list[0]->firmware, "NVSS_V26.2.01", "Tiandy NVSS kernel firmware");
        EXPECT(list[0]->activated == 1, "Tiandy NVSS activated flag (field 20)");
        EXPECT(list[0]->http_port == 80 && list[0]->command_port == 3000 && list[0]->video_sources == 1,
               "Tiandy NVSS ports and channels");
        EXPECT(ipc_is_active_camera_protocol("tiandy-nvss"), "tiandy-nvss classified as active camera");
        ipc_device_free(list[0]);
    }

    /* 2. Tiandy/SANNCE NVSS reply WITH field 24 serial populated */
    const char *nvss_sn =
        "IP\tIP\tNEWM4V00\tCMD\tNVSS\t33:22:11:6c:e6:e4\t255.255.255.0\t10.0.0.1\t10.0.0.1\t"
        "1\t3000\t4000\t4\t80\t0\tID0001\tNVSS_V26.2\t6.1\t"
        "0\t0\t1\t0\t0\t1\t0\tTC-C130N\t\tSN489495000001\t\t\t\t\t\t\t\t10.0.0.126\n\n\n";
    blen = strlen(nvss_sn);
    pkt[8] = (uint8_t)(blen & 0xFF); pkt[9] = (uint8_t)(blen >> 8);
    memcpy(pkt + 10, nvss_sn, blen);
    n = ipc_parse_udp_payload(pkt, 10 + blen, "10.0.0.126", 9001, list, 4);
    EXPECT(n == 1, "parse Tiandy NVSS with field 24 serial");
    if (n == 1) {
        EXPECT_STREQ(list[0]->factory_id, "ID0001", "NVSS factory_id");
        EXPECT_STREQ(list[0]->serial, "SN489495000001", "NVSS field 24 serial");
        ipc_device_free(list[0]);
    }

    /* 3. Ignore echoed SEEKNVSS probe packet */
    const char *seek = "IP\tIP\tNEWM4V00\tCMD\tSEEKNVSS\n\n\n";
    size_t slen = strlen(seek);
    pkt[8] = (uint8_t)slen; pkt[9] = 0;
    memcpy(pkt + 10, seek, slen);
    n = ipc_parse_udp_payload(pkt, 10 + slen, "10.0.0.10", 9000, list, 4);
    EXPECT(n == 0, "ignore echoed Tiandy SEEKNVSS probe");

    /* 4. Cache preserves exact Hikvision DeviceSN & prefers NVSS_V over APP_V deterministically */
    ipc_cache_t hcache;
    ipc_cache_init(&hcache, 60.0, 300.0, 16, "/nonexistent/oui.txt");
    ipc_device_t *hd = ipc_device_new("hikvision-sadp", "10.0.0.125", 9500);
    ipc_strlcpy(hd->ip, "10.0.0.125", sizeof(hd->ip));
    ipc_strlcpy(hd->mac, "84:9a:40:11:22:33", sizeof(hd->mac));
    ipc_strlcpy(hd->model, "DS-IPC-B12H-I", sizeof(hd->model));
    ipc_strlcpy(hd->serial, "DS-IPC-B12H-I20191015AACHD12345678", sizeof(hd->serial));
    ipc_cache_observe(&hcache, hd);

    ipc_device_t *td1 = ipc_device_new("onvif-wsdiscovery", "10.0.0.126", 9500);
    ipc_strlcpy(td1->ip, "10.0.0.126", sizeof(td1->ip));
    ipc_strlcpy(td1->mac, "e4:e6:6c:11:22:33", sizeof(td1->mac));
    ipc_strlcpy(td1->firmware, "APP_V3.3.0.20220623", sizeof(td1->firmware));
    ipc_cache_observe(&hcache, td1);

    ipc_device_t *td2 = ipc_device_new("tiandy-nvss", "10.0.0.126", 9510);
    ipc_strlcpy(td2->ip, "10.0.0.126", sizeof(td2->ip));
    ipc_strlcpy(td2->mac, "e4:e6:6c:11:22:33", sizeof(td2->mac));
    ipc_strlcpy(td2->firmware, "NVSS_V26.2.01.20240604", sizeof(td2->firmware));
    ipc_cache_observe(&hcache, td2);

    EXPECT(hcache.count == 2, "two distinct cameras in cache");
    if (hcache.count == 2) {
        EXPECT_STREQ(hcache.items[0]->serial, "DS-IPC-B12H-I20191015AACHD12345678", "preserve full Hikvision DeviceSN");
        EXPECT_STREQ(hcache.items[1]->firmware, "NVSS_V26.2.01.20240604", "NVSS kernel firmware upgrades APP_V deterministically");
    }
    ipc_cache_free(&hcache);
}

static void test_dahua_switch_dhip_and_probes(void)
{
    ipc_device_t *list[4] = {0};

    /* 1. Real Dahua DH-IS4100 managed switch DHIP reply */
    const char *sw_json =
        "{\"mac\":\"8c:e9:b4:11:22:33\",\"method\":\"client.notifyDevInfo\",\"params\":{\"deviceInfo\":{"
        "\"MachineName\":\"SWITCH\",\"DeviceClass\":\"TS\",\"DeviceType\":\"DH-IS4100\","
        "\"HttpPort\":80,\"Init\":2,\"SerialNo\":\"SW07711PAJ4A001\",\"Version\":\"1.000.0000001.1.R\","
        "\"IPv4Address\":{\"DefaultGateway\":\"192.168.1.1\",\"IPAddress\":\"192.168.1.110\","
        "\"SubnetMask\":\"255.255.255.0\",\"DhcpEnable\":false}}}}";
    size_t slen = strlen(sw_json);
    uint8_t pkt[512];
    memset(pkt, 0, sizeof(pkt));
    wr_le32(pkt + 0, DHIP_HEADER_SIZE);
    memcpy(pkt + 4, "DHIP", 4);
    wr_le32(pkt + 16, (uint32_t)slen);
    wr_le32(pkt + 24, (uint32_t)slen);
    wr_le32(pkt + 28, 0);
    memcpy(pkt + DHIP_HEADER_SIZE, sw_json, slen);

    uint64_t now_ms = ipc_now_ms();
    size_t n = ipc_parse_udp_payload(pkt, DHIP_HEADER_SIZE + slen, "192.168.1.110", now_ms, list, 4);
    EXPECT(n == 1, "parse Dahua DH-IS4100 switch DHIP");
    if (n == 1) {
        EXPECT_STREQ(list[0]->ip, "192.168.1.110", "Dahua switch IP");
        EXPECT_STREQ(list[0]->mac, "8c:e9:b4:11:22:33", "Dahua switch MAC");
        EXPECT_STREQ(list[0]->manufacturer, "Dahua", "Dahua switch manufacturer");
        EXPECT_STREQ(list[0]->manufacturer_source, "protocol", "Dahua switch mfg source");
        EXPECT_STREQ(list[0]->model, "DH-IS4100", "Dahua switch model");
        EXPECT_STREQ(list[0]->name, "SWITCH", "Dahua switch name");
        EXPECT_STREQ(list[0]->serial, "SW07711PAJ4A001", "Dahua switch serial");
        EXPECT(list[0]->activated == 1 && list[0]->dhcp == 0, "Dahua switch Init=2 -> activated, DhcpEnable=false");
        EXPECT(sv_contains(&list[0]->protocols, "dahua-switch"), "Dahua switch tagged as dahua-switch");
        EXPECT(!sv_contains(&list[0]->protocols, "dahua-dhip"), "Dahua switch not tagged as dahua-dhip camera");
        EXPECT(ipc_is_network_device_protocol("dahua-switch") && !ipc_is_active_camera_protocol("dahua-switch"),
               "dahua-switch classified as network-device, not camera");

        strvec_t hints;
        sv_init(&hints);
        ipc_build_rtsp_hints(list[0], &hints);
        EXPECT(hints.count == 0, "Dahua switch produces no bogus RTSP hints");
        sv_free(&hints);

        ipc_cache_t cache;
        ipc_cache_init(&cache, 60.0, 300.0, 16, "/nonexistent/oui.txt");
        ipc_cache_observe(&cache, list[0]);
        ipc_iface_t iface = {0};
        ipc_strlcpy(iface.name, "br-lan", sizeof(iface.name));
        ipc_strlcpy(iface.address, "192.168.124.253", sizeof(iface.address));
        strvec_t warns;
        sv_init(&warns);
        strbuf_t sb;
        sb_init(&sb);
        ipc_build_result_json(&cache, &iface, &warns, NULL, NULL, 0, 0, 1,
                              NULL, 0, NULL, NULL, -1, NULL, &sb);
        EXPECT(strstr(sb.data, "\"classification\":\"network-device\"") != NULL,
               "JSON classification is network-device");
        EXPECT(strstr(sb.data, "\"netdev_count\":1") != NULL && strstr(sb.data, "\"camera_count\":0") != NULL,
               "JSON counts netdev=1 camera=0");
        sb_free(&sb);
        sv_free(&warns);
        ipc_cache_free(&cache);
    }

    /* 2. Uninitialized Dahua switch (Init=3 -> bit 0 set -> not activated) */
    const char *sw_uninit =
        "{\"mac\":\"8c:e9:b4:44:55:66\",\"method\":\"client.notifyDevInfo\",\"params\":{\"deviceInfo\":{"
        "\"MachineName\":\"SW\",\"DeviceClass\":\"TS\",\"DeviceType\":\"DH-CS4010-8GT-110\","
        "\"HttpPort\":80,\"Init\":3,\"IPv4Address\":{\"IPAddress\":\"192.168.1.111\"}}}}";
    slen = strlen(sw_uninit);
    memset(pkt, 0, sizeof(pkt));
    wr_le32(pkt + 0, DHIP_HEADER_SIZE);
    memcpy(pkt + 4, "DHIP", 4);
    wr_le32(pkt + 16, (uint32_t)slen);
    wr_le32(pkt + 24, (uint32_t)slen);
    memcpy(pkt + DHIP_HEADER_SIZE, sw_uninit, slen);
    n = ipc_parse_udp_payload(pkt, DHIP_HEADER_SIZE + slen, "192.168.1.111", 9601, list, 4);
    EXPECT(n == 1, "parse uninitialized Dahua CS switch DHIP");
    if (n == 1) {
        EXPECT(sv_contains(&list[0]->protocols, "dahua-switch"), "DH-CS switch tagged as dahua-switch");
        EXPECT(list[0]->activated == 0, "Dahua switch Init=3 -> activated == 0");
        ipc_device_free(list[0]);
    }

    /* 3. Verify ipc_build_probes generates both uni=1 and uni=0 DHIP probes */
    ipc_probes_t probes;
    ipc_build_probes(&probes);
    EXPECT(probes.dhip_len > DHIP_HEADER_SIZE && memcmp(probes.dhip + 4, "DHIP", 4) == 0,
           "DHIP uni=1 probe built");
    EXPECT(probes.dhip_bcast_len > DHIP_HEADER_SIZE && memcmp(probes.dhip_bcast + 4, "DHIP", 4) == 0,
           "DHIP uni=0 broadcast probe built");
    EXPECT(strstr((const char *)(probes.dhip + DHIP_HEADER_SIZE), "\"uni\" : 1") != NULL,
           "DHIP probe has uni=1");
    EXPECT(strstr((const char *)(probes.dhip_bcast + DHIP_HEADER_SIZE), "\"uni\" : 0") != NULL,
           "DHIP bcast probe has uni=0");
}

#ifdef __linux__
static size_t append_nl_neigh(uint8_t *buf, size_t off, int ifidx, uint16_t state,
                              const uint8_t ip4[4], const uint8_t mac6[6],
                              uint32_t confirmed_ticks)
{
    size_t start = off;
    struct nlmsghdr nh;
    memset(&nh, 0, sizeof(nh));
    nh.nlmsg_type = RTM_NEWNEIGH;
    nh.nlmsg_flags = NLM_F_MULTI;

    struct ndmsg ndm;
    memset(&ndm, 0, sizeof(ndm));
    ndm.ndm_family = AF_INET;
    ndm.ndm_ifindex = ifidx;
    ndm.ndm_state = state;

    size_t pos = start + NLMSG_HDRLEN;
    memcpy(buf + pos, &ndm, sizeof(ndm));
    pos = start + NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(ndm));

    /* NDA_DST */
    struct rtattr rta;
    rta.rta_type = NDA_DST;
    rta.rta_len = (unsigned short)RTA_LENGTH(4);
    memcpy(buf + pos, &rta, sizeof(rta));
    memcpy(buf + pos + RTA_LENGTH(0), ip4, 4);
    pos += RTA_ALIGN(rta.rta_len);

    /* NDA_LLADDR */
    rta.rta_type = NDA_LLADDR;
    rta.rta_len = (unsigned short)RTA_LENGTH(6);
    memcpy(buf + pos, &rta, sizeof(rta));
    memcpy(buf + pos + RTA_LENGTH(0), mac6, 6);
    pos += RTA_ALIGN(rta.rta_len);

    /* NDA_CACHEINFO */
    struct nda_cacheinfo ci;
    memset(&ci, 0, sizeof(ci));
    ci.ndm_confirmed = confirmed_ticks;
    rta.rta_type = NDA_CACHEINFO;
    rta.rta_len = (unsigned short)RTA_LENGTH(sizeof(ci));
    memcpy(buf + pos, &rta, sizeof(rta));
    memcpy(buf + pos + RTA_LENGTH(0), &ci, sizeof(ci));
    pos += RTA_ALIGN(rta.rta_len);

    nh.nlmsg_len = (uint32_t)(pos - start);
    memcpy(buf + start, &nh, sizeof(nh));
    return start + NLMSG_ALIGN(nh.nlmsg_len);
}

static void test_linux_netlink_neighbor_staleness(void)
{
    uint8_t buf[2048];
    memset(buf, 0, sizeof(buf));
    size_t off = 0;

    static const uint8_t ip_live[4]   = {192, 168, 124, 10};
    static const uint8_t mac_live[6]  = {0xf4, 0x7b, 0x09, 0x11, 0x22, 0x33};
    static const uint8_t ip_stale[4]  = {192, 168, 1, 110};
    static const uint8_t mac_stale[6] = {0x8c, 0xe9, 0xb4, 0x72, 0x02, 0x0e};
    static const uint8_t ip_old[4]    = {192, 168, 1, 189};
    static const uint8_t mac_old[6]   = {0xf4, 0x7b, 0x09, 0xaa, 0xbb, 0xcc};
    static const uint8_t ip_fail[4]   = {192, 168, 1, 200};
    static const uint8_t mac_fail[6]  = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};

    /* 1. NUD_REACHABLE confirmed 5s ago (500 ticks @ 100Hz) */
    off = append_nl_neigh(buf, off, 8, NUD_REACHABLE, ip_live, mac_live, 500);
    /* 2. NUD_STALE confirmed 120s ago (12000 ticks @ 100Hz) */
    off = append_nl_neigh(buf, off, 8, NUD_STALE, ip_stale, mac_stale, 12000);
    /* 3. NUD_STALE confirmed 400s ago (40000 ticks > 300s cache_ttl) */
    off = append_nl_neigh(buf, off, 8, NUD_STALE, ip_old, mac_old, 40000);
    /* 4. NUD_FAILED must always be ignored */
    off = append_nl_neigh(buf, off, 8, NUD_FAILED, ip_fail, mac_fail, 100);

    uint64_t now_ms = 10000000ULL;
    ipc_device_t *out[16] = {0};
    strvec_t stale_ips;
    sv_init(&stale_ips);
    bool done = false;

    /* Case A: AF_PACKET active (include_stale=false) -> ONLY live REACHABLE emitted; STALE collected for ARP verify */
    size_t cnt = ipc_parse_netlink_neigh_buf(buf, off, 8, "", now_ms, 0, 300000ULL,
                                             false, 100, out, 16, 0, &stale_ips, &done);
    EXPECT(cnt == 1, "AF_PACKET mode emits only NUD_REACHABLE neighbor");
    if (cnt == 1) {
        EXPECT_STREQ(out[0]->ip, "192.168.124.10", "reachable neighbor IP");
        EXPECT(out[0]->last_seen_ms == now_ms - 5000ULL, "reachable neighbor uses real confirmed age");
        ipc_device_free(out[0]);
    }
    EXPECT(sv_contains(&stale_ips, "192.168.1.110") && sv_contains(&stale_ips, "192.168.1.189"),
           "STALE neighbors collected in stale_ips_out for verification");
    EXPECT(!sv_contains(&stale_ips, "192.168.1.200"), "FAILED neighbor not collected");
    sv_free(&stale_ips);

    /* Case B: Non-root fallback (include_stale=true, max_stale_age=300s) -> emits REACHABLE + 120s STALE (aged), drops 400s STALE */
    cnt = ipc_parse_netlink_neigh_buf(buf, off, 8, "", now_ms, 0, 300000ULL,
                                      true, 100, out, 16, 0, NULL, &done);
    EXPECT(cnt == 2, "non-root mode includes within-TTL STALE and drops expired STALE");
    if (cnt == 2) {
        EXPECT_STREQ(out[1]->ip, "192.168.1.110", "within-TTL stale IP");
        EXPECT(out[1]->last_seen_ms == now_ms - 120000ULL, "stale neighbor preserves real 120s historical age");
    }
    for (size_t i = 0; i < cnt; i++) ipc_device_free(out[i]);

    /* Case C: After cache clear (min_seen_ms = now_ms - 2000) -> pre-clear REACHABLE (5s ago) is NOT resurrected,
     * but IS queued into stale_ips_out so an active ARP probe can confirm if it is still plugged in. */
    strvec_t verify_ips;
    sv_init(&verify_ips);
    cnt = ipc_parse_netlink_neigh_buf(buf, off, 8, "", now_ms, now_ms - 2000ULL, 300000ULL,
                                      false, 100, out, 16, 0, &verify_ips, &done);
    EXPECT(cnt == 0, "min_seen_ms prevents resurrecting pre-clear kernel neighbors");
    EXPECT(sv_contains(&verify_ips, "192.168.124.10"), "pre-clear REACHABLE queued for live ARP verify");
    sv_free(&verify_ips);
    for (size_t i = 0; i < cnt; i++) ipc_device_free(out[i]);
}
#endif

int main(void)
{
    test_util_and_json();
    test_onvif_and_uniview();
    test_sadp_dvrip_dhip_xiongmai();
    test_hikvision_csadp_layer2();
    test_layer2_vlan_arp_and_dhcp();
    test_malformed_and_fuzz_inputs();
    test_cache_merge_and_l3_parsers();
    test_dns_ptr_and_hostname_heuristics();
    test_iface_ranking();
    test_tiandy_nvss_and_firmware_merge();
    test_dahua_switch_dhip_and_probes();
#ifdef __linux__
    test_linux_netlink_neighbor_staleness();
#endif

    printf("Unit test summary: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
