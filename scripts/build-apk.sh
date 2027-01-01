#!/bin/sh
# SPDX-License-Identifier: MIT
# Build an OpenWrt 25.12+ .apk package (apk-tools v3 ADB format) from a
# pre-compiled static ipc-discovery-web binary.
#
# OpenWrt 25.12 replaced opkg with apk; the old .ipk container is not readable
# by `apk add`. An apk v3 package is written by `apk mkpkg` (the same command
# OpenWrt's include/package-pack.mk uses), so this script needs either an
# apk-tools v3 binary on PATH or Docker (default image alpine:3.23).
#
# Usage:
#   scripts/build-apk.sh <binary_path> <version> <arch_label> <output_apk> [apk_arch]
# Example:
#   scripts/build-apk.sh ./ipc-discovery-web 1.4.2 aarch64 dist/ipc-discovery-web_1.4.2_linux-aarch64.apk
#
# The package metadata defaults to arch:noarch so a static musl binary works on
# every OpenWrt sub-architecture of the same ISA (aarch64_cortex-a53,
# aarch64_generic, ...), matching the .ipk's Architecture: all. Pass the fifth
# argument (e.g. aarch64_cortex-a53) to pin the metadata to one OpenWrt arch.

set -eu

if [ "$#" -lt 4 ]; then
    echo "Usage: $0 <binary_path> <version> <arch_label> <output_apk> [apk_arch]" >&2
    exit 2
fi

BIN_PATH="$1"
VERSION="$2"
ARCH_LABEL="$3"
OUT_APK="$4"
APK_ARCH="${5:-noarch}"

case "$VERSION" in
    *-r[0-9]*) APK_VERSION="$VERSION" ;;
    *) APK_VERSION="${VERSION}-r${PKGREL:-1}" ;;
esac

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_DIR="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

[ -f "$BIN_PATH" ] || { echo "error: binary not found: $BIN_PATH" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

DATA="$WORK/root"
SCRIPTS="$WORK/scripts"
mkdir -p "$DATA/usr/sbin" "$DATA/usr/bin" \
         "$DATA/etc/init.d" "$DATA/etc/config" \
         "$DATA/lib/apk/packages" \
         "$SCRIPTS"

install -m 0755 "$BIN_PATH" "$DATA/usr/sbin/ipc-discovery-web"
ln -sf ../sbin/ipc-discovery-web "$DATA/usr/bin/ipc-discovery"
install -m 0755 "$REPO_DIR/openwrt/ipc-discovery-web.init" "$DATA/etc/init.d/ipc-discovery-web"
install -m 0644 "$REPO_DIR/openwrt/ipc-discovery-web.config" "$DATA/etc/config/ipc-discovery-web"

# OpenWrt's /lib/functions.sh (default_postinst/default_prerm) discovers init
# scripts through this file list; keep it limited to payload files/symlinks.
# Write to a temp path first so the list itself is not found and listed.
(cd "$DATA" && find . -type f -o -type l) | sed 's|^\.||' | LC_ALL=C sort \
    > "$WORK/ipc-discovery-web.list"
mv "$WORK/ipc-discovery-web.list" "$DATA/lib/apk/packages/ipc-discovery-web.list"

# apk mkpkg discovers conffiles from /lib/apk/packages/<name>.conffiles inside
# the payload tree (same as OpenWrt's package-pack.mk), preserving local UCI
# edits across upgrades.
printf '/etc/config/ipc-discovery-web\n' \
    > "$DATA/lib/apk/packages/ipc-discovery-web.conffiles"
printf '/etc/config/ipc-discovery-web %s\n' \
    "$(sha256sum "$DATA/etc/config/ipc-discovery-web" | awk '{print $1}')" \
    > "$DATA/lib/apk/packages/ipc-discovery-web.conffiles_static"

# apk-tools v3 script stage names differ from opkg's; follow OpenWrt's
# package-pack.mk wrappers so enable/start/stop/disable go through
# /lib/functions.sh and procd. pre-upgrade stops the service before files are
# replaced because procd treats a no-op start of the old command line as
# already running.
cat > "$SCRIPTS/post-install" <<'EOF'
#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. "${IPKG_INSTROOT}/lib/functions.sh"
export root="${IPKG_INSTROOT}"
export pkgname="ipc-discovery-web"
add_group_and_user
default_postinst
EOF

cat > "$SCRIPTS/post-upgrade" <<'EOF'
#!/bin/sh
export PKG_UPGRADE=1
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. "${IPKG_INSTROOT}/lib/functions.sh"
export root="${IPKG_INSTROOT}"
export pkgname="ipc-discovery-web"
add_group_and_user
default_postinst
EOF

cat > "$SCRIPTS/pre-upgrade" <<'EOF'
#!/bin/sh
export PKG_UPGRADE=1
[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. "${IPKG_INSTROOT}/lib/functions.sh"
export root="${IPKG_INSTROOT}"
export pkgname="ipc-discovery-web"
default_prerm
EOF

cat > "$SCRIPTS/pre-deinstall" <<'EOF'
#!/bin/sh
[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. "${IPKG_INSTROOT}/lib/functions.sh"
export root="${IPKG_INSTROOT}"
export pkgname="ipc-discovery-web"
default_prerm
EOF

chmod 0755 "$SCRIPTS/post-install" "$SCRIPTS/post-upgrade" \
           "$SCRIPTS/pre-upgrade" "$SCRIPTS/pre-deinstall"

DESCRIPTION="Zero-dependency C11 IP camera LAN/L3 discovery Web UI & CLI (${ARCH_LABEL} static musl)"
PKG_OUT="$WORK/pkg.apk"

set -- \
    --info "name:ipc-discovery-web" \
    --info "version:$APK_VERSION" \
    --info "arch:$APK_ARCH" \
    --info "license:MIT" \
    --info "origin:ipc-discovery-web" \
    --info "url:https://github.com/Benzyl-titanium/ipc-discovery" \
    --info "maintainer:Benzyl-titanium" \
    --info "description:$DESCRIPTION" \
    --script "post-install:$SCRIPTS/post-install" \
    --script "post-upgrade:$SCRIPTS/post-upgrade" \
    --script "pre-upgrade:$SCRIPTS/pre-upgrade" \
    --script "pre-deinstall:$SCRIPTS/pre-deinstall" \
    --files "$DATA" \
    --output "$PKG_OUT"

if command -v apk >/dev/null 2>&1 && apk mkpkg --help >/dev/null 2>&1; then
    if command -v fakeroot >/dev/null 2>&1; then
        FAKEROOT=fakeroot
    else
        FAKEROOT=
        [ "$(id -u)" -eq 0 ] || echo "warning: fakeroot not found; packaged files will keep uid $(id -u)" >&2
    fi
    if [ -n "$FAKEROOT" ]; then
        fakeroot sh -c 'd=$1; s=$2; shift 2; chown -R 0:0 "$d" "$s"; exec apk mkpkg "$@"' \
            sh "$DATA" "$SCRIPTS" "$@"
    else
        apk mkpkg "$@"
    fi
elif command -v docker >/dev/null 2>&1; then
    APK_DOCKER_IMAGE="${APK_DOCKER_IMAGE:-alpine:3.23}"
    # Copy inside the container and chown 0:0: bind-mounted files keep the
    # caller's uid, which mkpkg would record as user/group nobody on the router.
    docker run --rm -v "$WORK:$WORK" -w "$WORK" \
        -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
        "$APK_DOCKER_IMAGE" sh -c '
            set -eu
            work=$1; arch=$2; ver=$3; desc=$4; out=$5
            cp -a "$work/root" /tmp/pkgroot
            chown -R 0:0 /tmp/pkgroot
            find /tmp/pkgroot -type d -exec chmod 0755 {} +
            mkdir -p /tmp/pkgscripts
            cp -a "$work/scripts/." /tmp/pkgscripts/
            chown -R 0:0 /tmp/pkgscripts
            apk mkpkg \
                --info "name:ipc-discovery-web" \
                --info "version:$ver" \
                --info "arch:$arch" \
                --info "license:MIT" \
                --info "origin:ipc-discovery-web" \
                --info "url:https://github.com/Benzyl-titanium/ipc-discovery" \
                --info "maintainer:Benzyl-titanium" \
                --info "description:$desc" \
                --script "post-install:/tmp/pkgscripts/post-install" \
                --script "post-upgrade:/tmp/pkgscripts/post-upgrade" \
                --script "pre-upgrade:/tmp/pkgscripts/pre-upgrade" \
                --script "pre-deinstall:/tmp/pkgscripts/pre-deinstall" \
                --files /tmp/pkgroot \
                --output "$out"
            chown "$HOST_UID:$HOST_GID" "$out"
        ' sh "$WORK" "$APK_ARCH" "$APK_VERSION" "$DESCRIPTION" "$PKG_OUT"
else
    echo "error: need apk-tools v3 ('apk mkpkg', e.g. Arch package apk-tools) or Docker" >&2
    exit 1
fi

OUT_DIR="$(dirname -- "$OUT_APK")"
mkdir -p "$OUT_DIR"
cp "$PKG_OUT" "$OUT_APK"

echo "Built OpenWrt APK: $OUT_APK ($(du -h "$OUT_APK" | awk '{print $1}'), version $APK_VERSION, arch $APK_ARCH)"
