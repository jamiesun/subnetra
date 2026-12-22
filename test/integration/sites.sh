#!/usr/bin/env bash
# From the repository root, with Zig 0.16.0 and the two release commits available.
set -euo pipefail
bash test/integration/exporter.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# std.testing.tmpDir uses cwd/.zig-cache/tmp even with ZIG_LOCAL_CACHE_DIR.
# Keep the unprivileged builds independent of the earlier root-owned cache.
mkdir "$tmp/candidate"
cp -R build.zig build.zig.zon src tools tests config.example.json "$tmp/candidate/"
(
    cd "$tmp/candidate"
    zig build install tool:config-gen tool:config-lint test tools-test -Dmax-peers=128 --prefix "$tmp/hub"
    zig build --prefix "$tmp/spoke"
    for cap in 32 128; do
        zig build vectors -Dmax-peers="$cap" | cmp - tests/protocol-vectors.json
    done
)

build_old() {
    local dest="$tmp/$1"
    mkdir "$dest"
    git archive "$2" build.zig build.zig.zon src tests | tar xf - -C "$dest"
    cmp tests/protocol-vectors.json "$dest/tests/protocol-vectors.json"
    (cd "$dest" && zig build --prefix "$dest")
}
build_old v09 613df6b2f6c756c23116f132ee0ce6936b7c7574
build_old v10 cd521a48470ecbe2f35444fd83da24f9a14122fe

root=()
if (( EUID != 0 )); then root=(sudo); fi
"${root[@]}" python3 -u test/integration/sites.py "$tmp/hub" "$tmp/spoke" "$tmp/v09" "$tmp/v10"
