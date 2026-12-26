#!/usr/bin/env bash
# From the repository root, with Zig 0.17.0 and the two historical release commits available.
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

# Historical v0.9 / v0.10 commits were written for Zig 0.16.0 (pre-0.17 build.zig
# and `**` removal). Use OLD_ZIG if provided, or fetch the pinned Zig 0.16.0
# tarball once into $tmp so mixed-version wire compatibility keeps testing the
# real historical binaries.
old_zig="${OLD_ZIG:-}"
if [[ -z "$old_zig" ]]; then
    if [[ "$(zig version)" == 0.16.* ]]; then
        old_zig="zig"
    elif [[ -x /opt/zig-0.16.0/zig ]]; then
        old_zig="/opt/zig-0.16.0/zig"
    else
        case "$(uname -m)" in
            x86_64)  zarch=x86_64;  zsha=70e49664a74374b48b51e6f3fdfbf437f6395d42509050588bd49abe52ba3d00 ;;
            aarch64) zarch=aarch64; zsha=ea4b09bfb22ec6f6c6ceac57ab63efb6b46e17ab08d21f69f3a48b38e1534f17 ;;
            *) echo "unsupported arch for historical Zig 0.16.0 build: $(uname -m)" >&2; exit 1 ;;
        esac
        curl -fsSL "https://ziglang.org/download/0.16.0/zig-${zarch}-linux-0.16.0.tar.xz" -o "$tmp/zig016.tar.xz"
        echo "${zsha}  $tmp/zig016.tar.xz" | sha256sum -c -
        mkdir -p "$tmp/zig016"
        tar -xJf "$tmp/zig016.tar.xz" -C "$tmp/zig016" --strip-components=1
        old_zig="$tmp/zig016/zig"
    fi
fi

build_old() {
    local dest="$tmp/$1"
    mkdir "$dest"
    git archive "$2" build.zig build.zig.zon src tests | tar xf - -C "$dest"
    cmp tests/protocol-vectors.json "$dest/tests/protocol-vectors.json"
    (cd "$dest" && "$old_zig" build --prefix "$dest")
}
build_old v09 613df6b2f6c756c23116f132ee0ce6936b7c7574
build_old v10 cd521a48470ecbe2f35444fd83da24f9a14122fe

root=()
if (( EUID != 0 )); then root=(sudo); fi
"${root[@]}" python3 -u test/integration/sites.py "$tmp/hub" "$tmp/spoke" "$tmp/v09" "$tmp/v10"
