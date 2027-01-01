#!/bin/sh
# SPDX-License-Identifier: MIT
# Synchronize project version across src/ipc.h, static/index.html, README.md,
# and regenerate embedded static assets (src/static_assets.h).
#
# Usage:
#   ./scripts/bump-version.sh 1.4.0
#   ./scripts/bump-version.sh v1.4.0

set -eu

if [ "$#" -ne 1 ]; then
    echo "Usage: $0 <version>  (e.g. 1.4.0 or v1.4.0)" >&2
    exit 2
fi

VER="${1#v}"
case "$VER" in
    *[!0-9.]*|""|.*|*.)
        echo "error: invalid version format '$1' (expected e.g. 1.4.0)" >&2
        exit 2
        ;;
esac

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_DIR="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

python3 - "$REPO_DIR" "$VER" <<'PY'
import os, re, sys

repo, ver = sys.argv[1], sys.argv[2]

def sub_file(rel_path, replacements):
    p = os.path.join(repo, rel_path)
    with open(p, "r", encoding="utf-8") as f:
        text = f.read()
    updated = text
    total = 0
    for pattern, repl in replacements:
        updated, n = re.subn(pattern, repl, updated)
        total += n
    if total == 0:
        raise SystemExit(f"error: no version pattern matched in {rel_path}")
    if updated != text:
        with open(p, "w", encoding="utf-8") as f:
            f.write(updated)
    print(f"Updated {rel_path} ({total} occurrence(s) -> {ver})")

sub_file("src/ipc.h", [
    (r'(#define\s+IPC_VERSION\s+")[^"]+(")', rf'\g<1>{ver}-c\g<2>'),
])

sub_file("static/index.html", [
    (r'(<span id="version-badge" class="version-badge">)v?[0-9]+(?:\.[0-9]+)+-c(</span>)', rf'\g<1>v{ver}-c\g<2>'),
])

sub_file("README.md", [
    (r'(ipc-discovery-web_)[0-9]+(?:\.[0-9]+)+(_linux-[a-z0-9_]+\.(?:ipk|apk))', rf'\g<1>{ver}\g<2>'),
    (r'(ipc-discovery-web-v)[0-9]+(?:\.[0-9]+)+(-(windows|macos|linux)-[a-z0-9_]+)', rf'\g<1>{ver}\g<2>'),
    (r'(build-(?:ipk|apk)\.sh\s+\./ipc-discovery-web\s+)[0-9]+(?:\.[0-9]+)+(\s+)', rf'\g<1>{ver}\g<2>'),
])
PY

python3 "$REPO_DIR/scripts/gen_assets.py"
echo "Done: synced version to ${VER} (IPC_VERSION=${VER}-c)"
