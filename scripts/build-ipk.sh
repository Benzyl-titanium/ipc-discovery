#!/bin/sh
# SPDX-License-Identifier: MIT
# Build an OpenWrt .ipk package from a pre-compiled static ipc-discovery-web binary.
# Zero OpenWrt SDK required — uses standard POSIX tar + gzip.
#
# Usage:
#   scripts/build-ipk.sh <binary_path> <version> <arch_label> <output_ipk> [control_arch]
# Example:
#   scripts/build-ipk.sh ./ipc-discovery-web 1.3.0 aarch64 dist/ipc-discovery-web_1.3.0_aarch64.ipk

set -eu

if [ "$#" -lt 4 ]; then
    echo "Usage: $0 <binary_path> <version> <arch_label> <output_ipk> [control_arch]" >&2
    exit 2
fi

BIN_PATH="$1"
VERSION="$2"
ARCH_LABEL="$3"
OUT_IPK="$4"
# Static musl binaries work across all OpenWrt sub-architectures of the same ISA;
# default control Architecture to "all" so opkg does not reject cortex-a53 vs generic.
CONTROL_ARCH="${5:-all}"

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_DIR="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

[ -f "$BIN_PATH" ] || { echo "error: binary not found: $BIN_PATH" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

DATA_DIR="$WORK/data"
CTRL_DIR="$WORK/control"
mkdir -p "$DATA_DIR/usr/sbin" "$DATA_DIR/usr/bin" \
         "$DATA_DIR/etc/init.d" "$DATA_DIR/etc/config" \
         "$CTRL_DIR"

install -m 0755 "$BIN_PATH" "$DATA_DIR/usr/sbin/ipc-discovery-web"
ln -sf ../sbin/ipc-discovery-web "$DATA_DIR/usr/bin/ipc-discovery"
install -m 0755 "$REPO_DIR/openwrt/ipc-discovery-web.init" "$DATA_DIR/etc/init.d/ipc-discovery-web"
install -m 0644 "$REPO_DIR/openwrt/ipc-discovery-web.config" "$DATA_DIR/etc/config/ipc-discovery-web"

INSTALLED_SIZE="$(du -sk "$DATA_DIR" | awk '{print $1 * 1024}')"

cat > "$CTRL_DIR/control" <<EOF
Package: ipc-discovery-web
Version: ${VERSION}
Depends: libc
Section: net
Architecture: ${CONTROL_ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: Benzyl-titanium
License: MIT
Description: Zero-dependency C11 IP camera LAN/L3 discovery Web UI & CLI (${ARCH_LABEL} static musl)
 Supports ONVIF WS-Discovery, Uniview, Hikvision SADP (IPv4/IPv6), Dahua DVRIP/DHIP,
 Xiongmai UDP/34569, L2 ARP/DHCP, and L3 cross-subnet active HTTP/ONVIF/ISAPI/LAPI/RTSP probing.
EOF

cat > "$CTRL_DIR/conffiles" <<'EOF'
/etc/config/ipc-discovery-web
EOF

cat > "$CTRL_DIR/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
if [ -x /etc/init.d/ipc-discovery-web ]; then
    /etc/init.d/ipc-discovery-web enable >/dev/null 2>&1 || true
    /etc/init.d/ipc-discovery-web restart >/dev/null 2>&1 || true
fi
exit 0
EOF

cat > "$CTRL_DIR/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
if [ -x /etc/init.d/ipc-discovery-web ]; then
    /etc/init.d/ipc-discovery-web stop >/dev/null 2>&1 || true
    /etc/init.d/ipc-discovery-web disable >/dev/null 2>&1 || true
fi
exit 0
EOF

chmod 0755 "$CTRL_DIR/postinst" "$CTRL_DIR/prerm"
printf '2.0\n' > "$WORK/debian-binary"

TAR_OPTS="--format=gnu --numeric-owner --owner=0 --group=0"
(cd "$DATA_DIR" && tar $TAR_OPTS -czf "$WORK/data.tar.gz" .)
(cd "$CTRL_DIR" && tar $TAR_OPTS -czf "$WORK/control.tar.gz" .)

OUT_DIR="$(dirname -- "$OUT_IPK")"
mkdir -p "$OUT_DIR"
OUT_ABS="$(CDPATH= cd -- "$OUT_DIR" && pwd)/$(basename -- "$OUT_IPK")"
(cd "$WORK" && tar $TAR_OPTS -czf "$OUT_ABS" ./debian-binary ./data.tar.gz ./control.tar.gz)

echo "Built OpenWrt IPK: $OUT_IPK ($(du -h "$OUT_ABS" | awk '{print $1}'))"
