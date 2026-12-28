#!/usr/bin/env bash
# Isolated Linux acceptance for the inventory-generated management overlay.
# Usage: sudo bash test/integration/management.sh DAEMON CLI CONFIG_GEN [V090_DAEMON]
# Set SUBNETRA_RECOVERY_CYCLES=20 for the release sample. No external network used.
set -euo pipefail
umask 077

DAEMON=${1:?candidate subnetrad required}
CLI=${2:?candidate subnetra required}
GEN=${3:?config-gen required}
OLD=${4:-}
CYCLES=${SUBNETRA_RECOVERY_CYCLES:-1}
[[ $CYCLES =~ ^[1-9][0-9]?$ ]] || { echo 'invalid SUBNETRA_RECOVERY_CYCLES' >&2; exit 1; }
[ "$(id -u)" -eq 0 ] && [ -c /dev/net/tun ] || { echo 'need root + TUN in an isolated Linux environment' >&2; exit 1; }
for tool in ip ping python3 nft tcpdump; do command -v "$tool" >/dev/null; done

WORK=$(mktemp -d /tmp/snr-mgmt.XXXXXXXX)
HUB=snr-$$-hub; A=snr-$$-noc; B=snr-$$-branch; NAT=snr-$$-nat
declare -A PID=() NS=([hub]="$HUB" [noc]="$A" [branch]="$B")
CAP_PID=
cleanup() {
    if [[ -n $CAP_PID ]]; then kill "$CAP_PID" 2>/dev/null || true; wait "$CAP_PID" 2>/dev/null || true; fi
    for pid in "${PID[@]}"; do kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done
    for ns in "$A" "$B" "$HUB" "$NAT"; do ip netns del "$ns" 2>/dev/null || true; done
    rm -rf -- "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

die() {
    echo "management e2e: $*" >&2
    status >&2 || true
    exit 1
}
ns() { ip netns exec "$@"; }
status() { ns "$HUB" env SUBNETRA_SOCK="$WORK/hub.sock" "$CLI" status --json; }
json_assert() { status | python3 -c "import json,sys; d=json.load(sys.stdin); assert $1"; }
now_ms() { python3 -c 'import time; print(time.monotonic_ns()//10**6)'; }

cat >"$WORK/inventory.json" <<'JSON'
{"hub":"10.100.1.1:18020","subnet":"10.70.0.0/24","spokes":["noc","branch"],
 "underlay_subnets":["10.100.1.0/24","10.100.3.0/24"]}
JSON
"$GEN" --inventory "$WORK/inventory.json" --out "$WORK/mesh"

# Make the test program executable by both principals even if the CI checkout
# is private. Only the program, not any generated file, is copied here.
install -m 0755 "$GEN" "$WORK/config-gen"
# A competing non-owner cannot read keys or overwrite the allocations. The
# owner can still render the same nodes after a failed update.
python3 - "$WORK/config-gen" "$WORK" <<'PY'
import json, os, pathlib, stat, subprocess, sys

exe, work = sys.argv[1], pathlib.Path(sys.argv[2])
mesh = work / 'mesh'
paths = [mesh / n for n in ('hub.json', 'spoke-noc.json', 'spoke-branch.json', '.provisioning.json')]
assert stat.S_IMODE(mesh.stat().st_mode) == 0o700
assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in paths)
before = [p.read_bytes() for p in paths]
# Grant traversal only to reach the 0700 output directory, and read access to
# the non-secret inventory. The generated secret files/dir remain unchanged.
work.chmod(0o711)
(work / 'inventory.json').chmod(0o644)
pid = os.fork()
if pid == 0:
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    try:
        for path in paths:
            try:
                path.read_bytes()
            except PermissionError:
                continue
            os._exit(1)
        result = subprocess.run([exe, '--inventory', str(work / 'inventory.json'), '--out', str(mesh)], capture_output=True)
        assert result.returncode != 0 and (b'AccessDenied' in result.stderr or b'PermissionDenied' in result.stderr)
    except Exception:
        os._exit(1)
    os._exit(0)
_, result = os.waitpid(pid, 0)
assert os.waitstatus_to_exitcode(result) == 0, 'non-owner provisioning denial failed'
work.chmod(0o700)
assert before == [p.read_bytes() for p in paths]
bad = work / 'duplicate.json'
inv = json.loads((work / 'inventory.json').read_text())
inv['spokes'] = ['noc', 'noc']
bad.write_text(json.dumps(inv))
result = subprocess.run([exe, '--inventory', str(bad), '--out', str(mesh)], capture_output=True)
assert result.returncode != 0 and b'DuplicateSpokeName' in result.stderr
assert before == [p.read_bytes() for p in paths]
for n in ('noc', 'branch'):  # force a rerender in a changed input order
    assert (mesh / f'spoke-{n}.json').is_file()
inv['spokes'] = ['branch', 'noc']
bad.write_text(json.dumps(inv))
subprocess.run([exe, '--inventory', str(bad), '--out', str(mesh)], check=True)
assert before == [p.read_bytes() for p in paths]
PY
echo 'management e2e: owner can provision, non-owner denied, rejected input leaves keys and node files intact'

# Two spoke paths reach the same hub listener; branch is actually source-NATed.
for target in "$HUB" "$A" "$B" "$NAT"; do ip netns add "$target"; ns "$target" ip link set lo up; done
pair() {
    # Create the pair directly inside its isolated namespaces.
    ns "$1" ip link add "$2" type veth peer name "$4" netns "$3"
    ns "$1" ip link set "$2" up
    ns "$3" ip link set "$4" up
}
pair "$HUB" ha "$A" ah
pair "$HUB" hn "$NAT" nh
pair "$NAT" nb "$B" bn
# One advertised hub address, so replies retain the source address expected by NAT.
ns "$HUB" ip link add uplink type bridge
ns "$HUB" ip link set ha master uplink
ns "$HUB" ip link set hn master uplink
ns "$HUB" ip link set uplink up
ns "$HUB" ip addr add 10.100.1.1/24 dev uplink
ns "$A" ip addr add 10.100.1.2/24 dev ah
ns "$A" ip route add default via 10.100.1.1
ns "$NAT" ip addr add 10.100.1.3/24 dev nh
ns "$NAT" ip addr add 10.100.3.1/24 dev nb
ns "$B" ip addr add 10.100.3.2/24 dev bn
ns "$B" ip route add default via 10.100.3.1
ns "$NAT" sh -ec 'printf "1\n" > /proc/sys/net/ipv4/ip_forward'
ns "$NAT" nft -f - <<'NFT'
table ip mgmt_test {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "nh" ip saddr 10.100.3.0/24 masquerade
    }
}
NFT

start() {
    local node=$1 bin=$2 cfg=$3 mtu=${4:-1500} scope=${NS[$1]}
    "$bin" --check --config "$cfg"
    local plan
    # Older v0.9.0 prints the plan on stderr; take only actual plan commands.
    plan=$("$bin" --print-network-plan --path-mtu "$mtu" --config "$cfg" 2>&1)
    local before
    before=$(ns "$scope" ip -4 route show default)
    # Start the external command directly; $! must be the daemon, not a
    # background shell waiting on the ns() wrapper's child.
    ip netns exec "$scope" env SUBNETRA_SOCK="$WORK/$node.sock" "$bin" --config "$cfg" >"$WORK/$node.log" 2>&1 &
    PID[$node]=$!
    local i
    for ((i=0; i<100; i++)); do
        if [[ -S $WORK/$node.sock ]] && ns "$scope" ip link show snr0 >/dev/null 2>&1; then break; fi
        if ! kill -0 "${PID[$node]}" 2>/dev/null; then
            cat "$WORK/$node.log" >&2
            die "$node failed to start"
        fi
        sleep .02
    done
    [[ -S $WORK/$node.sock ]] || die "$node control socket missing"
    while IFS= read -r line; do
        if [[ $line == 'ip '* ]]; then
            read -r -a cmd <<<"$line"
            ns "$scope" "${cmd[@]}"
        fi
    done <<<"$plan"
    [[ $(ns "$scope" ip -4 route show default) == "$before" ]] || die "$node default route changed"
}

stop() {
    local node=$1
    kill "${PID[$node]}"; wait "${PID[$node]}" 2>/dev/null || true
    unset 'PID[$node]'
    # SIGTERM stops the process without a graceful UDS unlink.
    rm -f -- "$WORK/$node.sock"
}

cfg_hub=$WORK/mesh/hub.json
cfg_a=$WORK/mesh/spoke-noc.json
cfg_b=$WORK/mesh/spoke-branch.json
start hub "$DAEMON" "$cfg_hub"
json_assert "all(not p['endpoint_known'] and p['endpoint']=='' and not p['online'] for p in d['peers'])"
start noc "$DAEMON" "$cfg_a"
if ns "$A" ping -q -c1 -W1 10.70.0.3 >/dev/null; then die 'traffic reached a spoke that was not yet running'; fi
json_assert "d['counters']['drop_udp_no_endpoint'] >= 1 and not d['peers'][1]['endpoint_known']"
start branch "$DAEMON" "$cfg_b"
# Branch actively establishes its return address; NOC already learned above.
ns "$B" ping -q -c1 -W1 10.70.0.2 || die 'branch via NAT could not reach NOC'
ns "$A" ping -q -c1 -W1 10.70.0.3 || die 'NOC could not reach learned NAT address'
json_assert "d['peers'][1]['endpoint'].startswith('10.100.1.3:') and d['peers'][1]['online']"
echo 'management e2e: generated /32 overlay, no default-route changes, pending/learned NAT endpoint verified'

check_mtu() {
    local path_mtu=$1 inner=$(( $1 - 64 )) payload=$(( $1 - 92 ))
    local cap="$WORK/mtu-$path_mtu.capture"
    ip netns exec "$HUB" tcpdump -lnni ha -c 2 'ip and ((udp and dst port 18020) or (ip[6:2] & 0x3fff != 0))' >"$cap" 2>"$cap.err" &
    CAP_PID=$!
    for ((i=0; i<100; i++)); do grep -q 'listening on' "$cap.err" && break; sleep .02; done
    grep -q 'listening on' "$cap.err" || die 'MTU capture did not start'
    ns "$A" ping -q -M do -s "$payload" -c2 -W1 10.70.0.3 >/dev/null
    kill "$CAP_PID" 2>/dev/null || true; wait "$CAP_PID" 2>/dev/null || true; CAP_PID=
    [ "$(grep -c "UDP, length $((path_mtu - 28))$" "$cap")" -eq 2 ] || die "missing unfragmented boundary datagrams for MTU $path_mtu"
    if ns "$A" ping -q -M do -s "$((payload+1))" -c1 -W1 10.70.0.3 >/dev/null 2>&1; then
        die "host sent beyond its configured inner MTU $inner"
    fi
    python3 - "$cfg_a" "$WORK/oversized.json" "$((inner+1))" <<'PY'
import json, sys
src, dest, mtu = sys.argv[1:]
with open(src) as f:
    config = json.load(f)
config['local_tun_mtu'] = int(mtu)
with open(dest, 'w') as f:
    json.dump(config, f)
PY
    local plan
    plan=$("$DAEMON" --print-network-plan --path-mtu "$path_mtu" --config "$WORK/oversized.json" 2>&1)
    grep -q "exceeds the recommended max $inner" <<<"$plan" || die "no oversize warning at path MTU $path_mtu"
    echo "management e2e: path_mtu=$path_mtu inner_mtu=$inner no fragments at boundary; +1 byte rejected/warned"
}
check_mtu 1500
for pair_desc in "$HUB:ha" "$A:ah" "$HUB:hn" "$HUB:uplink" "$NAT:nh" "$NAT:nb" "$B:bn"; do
    ns "${pair_desc%:*}" ip link set "${pair_desc#*:}" mtu 1420
done
for scope in "$HUB" "$A" "$B"; do ns "$scope" ip link set snr0 mtu 1356; done
check_mtu 1420

# Smoke-test recovery on every CI run. Sample more cycles when benchmarking a release.
recover() {
    local start=$1 deadline_ms=$2 elapsed
    while true; do
        if ns "$B" ping -q -c1 -W1 10.70.0.2 >/dev/null 2>&1; then
            elapsed=$(( $(now_ms) - start )); echo "$elapsed"; return
        fi
        [ "$(( $(now_ms) - start ))" -lt "$deadline_ms" ] || return 1
    done
}
for ((cycle=1; cycle<=CYCLES; cycle++)); do
    # Removing the sole WAN address causes masquerade to drop its old mapping.
    old=10.100.1.$((3 + (cycle-1) % 2)); new=10.100.1.$((3 + cycle % 2))
    # Cycle 1 starts at .3, then alternates .4/.3.
    ns "$NAT" ip addr del "$old/24" dev nh
    ns "$NAT" ip addr add "$new/24" dev nh
    ms=$(recover "$(now_ms)" 3000) || die 'NAT mapping did not recover'
    printf '%s\n' "$ms" >>"$WORK/nat-ms"
    json_assert "d['peers'][1]['endpoint'].startswith('$new:')"

    ns "$B" ip link set bn down
    if ns "$B" ping -q -c1 -W1 10.70.0.2 >/dev/null 2>&1; then die 'test outage did not break connectivity'; fi
    ns "$B" ip link set bn up
    ns "$B" ip route replace default via 10.100.3.1
    ms=$(recover "$(now_ms)" 3000) || die 'path outage did not recover'
    printf '%s\n' "$ms" >>"$WORK/outage-ms"

    stop branch
    start branch "$DAEMON" "$cfg_b" 1420
    ms=$(recover "$(now_ms)" 3000) || die 'one-sided restart did not recover'
    printf '%s\n' "$ms" >>"$WORK/restart-ms"
done
python3 - "$WORK" <<'PY'
from pathlib import Path
from math import ceil
import sys
for fault in ('nat', 'outage', 'restart'):
    x = sorted(map(int, (Path(sys.argv[1]) / f'{fault}-ms').read_text().splitlines()))
    p95 = x[ceil(len(x) * .95) - 1]
    print(f'management e2e: {fault}: n={len(x)} p95_ms={p95} max_ms={max(x)}')
    assert p95 <= 3000
PY

# Restart the Hub with the branch idle. On the clean path it must learn
# the branch from the unchanged default 20 s one-way keepalive.
stop hub
start hub "$DAEMON" "$cfg_hub" 1420
json_assert "not d['peers'][1]['endpoint_known']"
start_ms=$(now_ms)
became_ready=0
while [ "$(( $(now_ms) - start_ms ))" -lt 22000 ]; do
    # Spoke timers are independent. The final relay ping needs both return paths.
    if json_assert "all(p['endpoint_known'] for p in d['peers']) and d['counters']['keepalive_rx'] >= 2" 2>/dev/null; then became_ready=1; break; fi
    sleep .2
done
[ "$became_ready" -eq 1 ] || die 'idle spoke keepalives did not restore both return paths'
echo "management e2e: idle keepalives restored both endpoints in $(( $(now_ms) - start_ms )) ms"
ns "$B" ping -q -c1 -W1 10.70.0.2 >/dev/null

if [[ -n $OLD ]]; then
    # Stage compatibility with actual prior binaries and explicit seed configs
    # (old Hub cannot parse endpointless config). Then revert the same scope.
    python3 - "$WORK/inventory.json" "$WORK/legacy.json" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    inv = json.load(f)
inv.update(path_mtu=1420, legacy_endpoints=[
    {'name':'noc', 'endpoint':'10.100.1.2:18020'},
    {'name':'branch', 'endpoint':'10.100.1.3:18020'},
])
with open(sys.argv[2], 'w') as f:
    json.dump(inv, f)
PY
    if "$OLD" --check --config "$cfg_hub" >/dev/null 2>&1; then die 'old Hub accepted endpointless config unexpectedly'; fi
    "$GEN" --inventory "$WORK/legacy.json" --out "$WORK/mesh"
    stop hub
    start hub "$OLD" "$cfg_hub" 1420
    ns "$B" ping -q -c1 -W1 10.70.0.2 >/dev/null
    ns "$A" ping -q -c1 -W1 10.70.0.3 >/dev/null
    echo 'management e2e: old Hub / new spokes passed and preserved keys'
    stop noc; stop hub
    start hub "$DAEMON" "$cfg_hub" 1420
    start noc "$OLD" "$cfg_a" 1420
    ns "$A" ping -q -c1 -W1 10.70.0.3 >/dev/null
    ns "$B" ping -q -c1 -W1 10.70.0.2 >/dev/null
    echo 'management e2e: new Hub / old spoke passed'
    stop hub; stop branch
    start hub "$OLD" "$cfg_hub" 1420
    start branch "$OLD" "$cfg_b" 1420
    ns "$B" ping -q -c1 -W1 10.70.0.2 >/dev/null
    ns "$A" ping -q -c1 -W1 10.70.0.3 >/dev/null
    echo 'management e2e: coordinated binary/config rollback passed'
fi
