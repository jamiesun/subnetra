# Recovery after one-way UDP loss

Extract `subnetra-v0.15.1-spoke-recovery.tar.gz` and run the installation
commands from the extracted directory. To upgrade from v0.13.x or v0.15.0, replace
the separately installed watcher and restart its supervisor after checking
for pending recovery. Keep the existing journal and cooldown. Updating the
daemon alone leaves the old probe timing in place.
The optional [watcher](../deploy/subnetra-watch.py) runs on a single spoke.
It needs no management server. No background probes, path manager or new
handshake run in the Zig daemon. Wire v1 and existing control
operations stay compatible. Large hubs can request extended status explicitly.

## When to use it

An overlay can stop working even though packets from the hub still arrive.
`online` describes recent inbound activity. A successful local send tells you
that the kernel accepted the datagram. Two failed overlay round trips plus a
successful TCP connection to the same hub address justify a bounded trial of
the other approved source port. They cannot locate the dropping device or
prove NAT failure. A failed hub UDP service or two unavailable targets can
produce the same signals.

Use this only on a **dedicated, locally managed spoke**. A service restart
briefly interrupts forwarding and may interrupt existing sessions. This tool
does not handle a failed hub, a total outage, a dead daemon or cold-start
failure. It never changes a remote destination, key, IP address or route.
Do not run it alongside another recovery job or against an externally signed
or synchronized configuration. A controller must coordinate ownership first.

## Prepare the spoke

1. Build matching binaries with Zig 0.17.0 (`zig build install`). Use
   root-owned, non-writable-by-others files in trusted directories. The
   separate script needs Python 3.9+ and system ping. The default daemon
   installation has no Python dependency.
2. Choose two distinct remote overlay addresses permitted to answer ICMP,
   ideally on different hosts. A pure relay hub normally has no reachable
   overlay address. Identify an existing, approved TCP service on the
   configured hub IPv4 endpoint, outside the overlay. The witness check
   connects and closes without sending application data.
3. Configure `spoke` or `routed_spoke` with a single static hub peer,
   explicit `virtual_subnet` and `local_tun_ip`, and exactly two approved
   UDP source ports. Add these fields to the existing private configuration.

   ```json
   {
     "listen_ports": [18020, 18023],
     "pin_spoke_tx": true
   }
   ```

   With pinning enabled, both sockets receive. All outbound data and
   keepalives start on the first port. Only an explicit live switch can
   change the pinned selection during a daemon lifetime. Authenticated remote address learning continues normally. Without
   pinning the original last-receive-socket behavior applies. Upgrade the
   daemon before using this option. Older legacy parsers can ignore new
   fields and older routed parsers reject them.
4. Use a root-owned `0700` config directory and a regular root-owned `0600`
   config. Validate the file with `subnetrad --check --config /etc/subnetra/config.json`.
   Activate it using the site's normal supervisor. Confirm the local
   owner-only socket, the expected node ID, `pin_spoke_tx: true`, the hub
   endpoint, `listen_port` and `peers[0].local_port` with `subnetra status --json`.
   Older status replies cannot authorize recovery.

## Observe first

Install the script as a root-owned regular file. Substitute the site's paths,
overlay addresses and approved TCP port. The following command only observes.
It takes an exclusive lock next to the config and never restarts a daemon.

```sh
sudo install -d -m 0755 /usr/local/libexec
sudo install -m 0755 deploy/subnetra-watch.py /usr/local/libexec/subnetra-watch.py
sudo /usr/bin/python3 -I /usr/local/libexec/subnetra-watch.py \
  --config /etc/subnetra/config.json --socket /run/subnetra/subnetra.sock \
  --target 10.70.0.3 10.70.0.4 --witness-port 443
```

The [systemd example](../deploy/subnetra-watch.service) also starts in
observation mode. Adjust its arguments before installing. The script emits
JSON lines on transitions. `witness: null` means the TCP test was unnecessary.
No config contents are logged.

| Event | Interpretation and action |
|---|---|
| `healthy` | Both targets answered. Establish a baseline for this config, interface and process. |
| `partial` | Only one target answered. Check the missing target. Do not switch. |
| `unarmed`, `unavailable` | No trusted baseline, unexpected file or socket state, probe error or incompatible daemon. Check setup. |
| `underlay_unknown`, `no_egress` | Witness failed or no successful local sends. Check the host and underlay first. |
| `suspect`, `would_switch` | Both probes failed with TX progress and a successful witness. Observation stops short of applying changes. |
| `attempt`, `cancelled` | Validate the candidate and recheck the live instance. A last-second recovery or failed precondition cancels activation. |
| `recovered` | The selected process answered, both targets replied, counters advanced and the new port was observed in both directions. |
| `rolled_back`, `interrupted_rollback` | Original configuration restored and supervisor status checked. Wait for `healthy` before declaring connectivity restored. |
| `cooldown`, `blocked` | No repeat switch during cooldown. A blocked invocation exits and needs inspection. |

## Live port switching

Use a matching daemon and CLI from v0.15.0 or later and the v0.15.1 watcher. Inspect `subnetra status --json`:
a pinned single-peer spoke with two approved ports must advertise the second
port as `standby_port`. Install and validate as above. Observe first by adding
`--hot-switch` to the observation command. Then add `--apply` deliberately.

```sh
sudo /usr/bin/python3 -I /usr/local/libexec/subnetra-watch.py \
  --config /etc/subnetra/config.json --socket /run/subnetra/subnetra.sock \
  --target 10.70.0.3 10.70.0.4 --witness-port 443 --hot-switch --apply
```

On macOS choose the site's control socket and Python installation. Remove
`--restart-hook` when selecting this mode. It requires the live daemon and
will never fall back to a restart. The existing service example remains
observation-only. Stop other writers and check for pending transactions
before changing modes.

**Low-latency paths only.** Opt into `--fast-probes` with `--hot-switch` for
a 250 ms sampling period and 250 ms reply window. First observe normal traffic,
jitter and transient loss. Check that the Linux ping utility accepts fractional
seconds. Older versions can interpret 0.25 as zero. Use `--linux-integer-ping`
instead to select a one-second timeout without editing the script. The default probe
windows and the legacy restart mode remain unchanged.

**macOS low-latency mode (v0.15.1).** Use the updated watcher with
`--hot-switch --mac-low-latency` in place of `--fast-probes`. This option is
not included in the v0.15.0 watcher archive. The v0.15.0 daemon and CLI
support it without an upgrade. Observe first without `--apply`. Measure both
targets under load and use this profile only if both normally reply well
within 110 ms. A brief period of high latency affecting both targets can
look like a failed path and consume the cooldown.

For this profile the watcher queries `status --json` directly on the owner-only
control socket. Each query uses a fresh private reply address and checks the
sender. Validation and live switching still use the installed binaries.

The watcher sends two interface-bound ICMP datagrams per round using
Darwin datagram sockets. It checks the source, echo reply, checksum and
per-request random data. A socket error other than a missed reply cancels the sample.
Healthy and
partial paths are sampled about every 100 ms (up to 20 requests per second
in total). The first double miss triggers a TCP witness check. Subsequent
misses and the final recheck run a fresh witness in parallel with the
probes. Three consecutive double misses still require TX progress and
successful witnesses. A 160 ms final probe window allows a late recovery
to cancel the change. After a switch both targets must reply within 250 ms.
Measure overlay recovery and application response separately. TCP
retransmission timers can delay an established stream after the path returns.

The watcher journals the swap and atomically publishes the validated file.
It requests the [guarded live change](CONTROL-PROTOCOL.md#36-port-switch-started_ns-from-to--live-pinned-tx)
using the observed daemon lifetime and port pair. Data and keepalives move
together. Recovery requires the same process and TUN name, both target replies,
counter progress and reception on the selected port. The event includes
`switch_ms` and reports zero `restart_ms`. Verify end-to-end traffic independently.

On rejection, timeout or failed verification, the watcher restores the original
bytes and reads the live selection before switching back if needed. After an
interruption start the same watcher in the same mode. A mode mismatch, unrelated
edit or failed reconciliation requires operator attention. Never clear the journal
to force another attempt. The 30-minute cooldown still applies.

## Enable recovery with a restart hook

Supply `--apply --restart-hook /usr/local/libexec/restart-subnetra-spoke`
only after checking the observation events and rehearsing recovery locally.
Use an absolute path to a trusted root-owned executable. The hook takes no
arguments. It must restart **only** the service for this config and socket,
restore the interface address and routes and return successfully within
15 seconds once the new control socket is ready. Do not make the watcher a
child of the service that the hook restarts.

On Linux with a correctly configured `ExecStartPost` that restores the TUN
network, a suitable hook for the default service is:

```sh
#!/bin/sh
set -eu
exec /usr/bin/systemctl restart subnetrad.service
```

The stock daemon unit leaves network setup commented out. Verify the site's
hook before enabling writes. On macOS use the actual Python installation,
`/var/run/subnetra.sock` or the instance's custom socket and a launchd hook
which discovers the new `utunN` and reapplies the existing network plan.
A bare launchd kickstart is insufficient. The Linux lab does not qualify
macOS route restoration.

## Failure and recovery semantics

By default the watcher runs two interface-bound pings concurrently with a 700 ms
reply window. The v0.13.0 release archive samples about once per second.
On macOS the v0.13.1 watcher samples healthy paths every 500 ms. It sets
`ping -c 1 -i 0.02` to avoid the extra one-second send interval Darwin
otherwise waits on loss. Each target still gets one
request per round. When a suspect round overruns its period, the next
round starts immediately. Linux scheduling is unchanged.

The watcher requires three consecutive failed rounds after a healthy
baseline. Gaps over five seconds, status failures or identity changes
invalidate the baseline. Any successful reply cancels the streak. A final
pair of probes and witness check precede activation.

In v0.13.1, `attempt.detection_ms` starts at the first missed
probe pair. The `recovered` event reports `recheck_ms` through configuration
replacement, `restart_ms` through service and route setup, and `verify_ms`
through successful traffic checks and journal completion. These timings
exclude the wait for the first sample. Measure end-to-end recovery from
fault injection until a new endpoint answers a round trip at the Hub.

Only the two numeric tokens in `listen_ports` trade places. Candidate files
are private, validated with `--check`, synced and renamed in the same
directory. In restart mode, a failed restart or verification triggers byte-exact
restoration and another supervised restart. A persistent 30-minute cooldown
and a fresh healthy baseline prevent a restart loop. No automatic failback
occurs. All other configuration writers must respect the exclusive
`<config>.watch.lock` or stop the watcher before editing.

The private `<config>.watch.json` stores digests, transaction phase and a
cooldown deadline. It contains no configuration copy. After interruption,
restart the same watcher in apply mode. It reverts a pending swap when the
current digest matches. It refuses to overwrite unrelated edits. A rollback
restart failure leaves a latch. Stop the watcher, compare the file and
journal digests, validate the intended configuration, restore the correct
service, check both paths and archive the journal privately before rearming.
Never clear a pending journal to force another switch.

## Local acceptance

Use a disposable Linux container with TUN, network namespaces, nftables,
iproute2, iputils ping, setpriv, Python 3 and Zig. No external network is
required. Run the following from the checkout as the container's root.

```sh
zig build install tool:mtu-probe --prefix /tmp/verify
zig build test -Dmax-peers=128
zig build test -Doptimize=safe
zig build tools-test
python3 -B test/integration/watch-test.py
python3 test/integration/status-client.py /tmp/verify
python3 -u test/integration/recovery.py /tmp/verify
bash test/integration/run.sh
```

The [four-node fixture](../test/integration/recovery.py) uses synthetic keys,
one hub, one supervised spoke and two independent target spokes. It drops
one UDP source port at hub ingress while reverse traffic continues every
5 ms. This catches regressions where arrivals on the old socket redirect TX
after restart. It also exercises observation-only mode, a blocked local
send, one failed target, a missing TCP witness, concurrent watchers, both
ports lost, exact rollback and restored connectivity. The PMTU check runs
on a separate UDP port. The native client test can run unprivileged on macOS
against a private fixture.

### Development acceptance for live switching

The Linux fixture exercises an existing TCP echo connection through one-way
loss and checks that the daemon start time, PID, link index and route stay
unchanged on success and rollback. For optional kernel observations see
[the TCX guide](ebpf.md).

On a disposable macOS test host, build native binaries into a trusted prefix.
Run `sudo /usr/bin/python3 -I test/integration/mac-hot-switch.py /trusted/prefix`
from a trusted checkout. This temporary spoke uses synthetic keys, a private
control socket and a loopback receiver. It observes keepalives before switching,
on the alternate socket and after switching back. It assigns no routes or IPs.
It does not simulate WAN failure.

### Live-switch development results, 2026-12-28

Three Linux ARM64 trials on a single kernel used four network namespaces,
the optional TCX observer and the fast-probe profile. The fixture varied the
delay before fault injection by 75 ms per run. It measured from immediately
before adding the loss rule until the original TCP socket echoed data, the
watcher verified recovery and both directions passed additional pings.

| Trial | Elapsed | Original TCP stream after observer exit | Both paths lost |
|---|---:|---|---|
| 1 | 1.343 s | Passed | Rolled back in place |
| 2 | 1.288 s | Passed | Rolled back in place |
| 3 | 1.234 s | Passed | Rolled back in place |

The separate macOS ARM64 loopback trial confirmed keepalives on the first,
second and first port again under the same process and utun. Neither fixture
establishes a WAN bound. The historical restart trials below used different
probe windows and completion criteria.

### macOS one-way loss trial, 2026-12-28

In a live Mac Studio trial with the v0.13.0 daemon, the v0.13.1 watcher
restored a Hub-verified round trip in **4.419 s**. The original watcher
took **9.249 s** in the earlier trial. Both measurements started just
before the Hub began dropping the active source port. Reverse traffic
continued and the drop rule remained active through verification. The
trials used opposite port orders and one sample per script. Timing will
vary with the network, sample alignment and the local restart hook.

### Development evidence, 2026-12-28

Source based on v0.11.3 at `27ee34e`, built locally as `0.13.0-dev.1`
with Zig 0.17.0. All keys and paths in the network fixtures were synthetic.
The isolated Linux ARM64 container shared a single kernel. Three runs of
the four-node test and the integrated run produced these times from fault
injection through observed recovery.

| Trial | Seconds | Both directions after switch | Dual failure rollback |
|---|---:|---|---|
| 1 | 4.478 | Passed | Passed |
| 2 | 4.474 | Passed | Passed |
| 3 | 4.502 | Passed | Passed |
| Integrated | 4.508 | Passed | Passed |

Without static TX pinning the same 5 ms reverse flow caused the trial to
roll back to the original port. With pinning, the hub learned the second
port and both targets answered. The test expired the cooldown only in the
disposable fixture before the separate dual-failure trial. That trial
checked byte-for-byte file restoration, the original port in live status
and traffic after removing the fault.

- Linux integration passed 21 checks with zero skips in strict mode. This
  development run used a 15-second soak and two management recovery cycles.
  Release qualification still needs the longer runs. The static ARM64 and
  x86-64 daemons measured 251,424 and 268,848 bytes respectively.
- Linux passed 131 tests in the 128-peer profile and 131 in the default safe
  profile, 32 tool tests and 15 watcher tests. The unchanged Subgrid status
  parser read a live three-peer hub sample with per-peer traffic and rule counts.
- macOS ARM64 passed 112 tests with 19 platform skips. The native status client
  handled a private responder, timeout and cleanup. A separate unprivileged
  native control fixture reported a fresh peer with different RX and TX
  sockets. The daemon linked only libSystem. No production service, privileged
  macOS TUN, physical WAN or production supervisor was exercised.

### Relay baseline

The local [benchmark](../test/integration/bench.sh) used the small profile,
a pinned hub and five seconds per pattern on Linux ARM64. The payload settings
were 36 and 1,372 bytes. Each row is one sample per build. The conventional
RTT measurement is separate from the load run.

| Inner bytes | Delivered pps, v0.11.3 → development | Delivered Gbit/s | Hub CPU µs/delivery | Relay p95 RTT ms |
|---:|---:|---:|---:|---:|
| 64 | 290,013 → 328,066 | 0.148 → 0.168 | 3.398 → 3.004 | 0.270 → 0.543 |
| 1,400 | 133,357 → 144,584 | 1.494 → 1.619 | 7.374 → 6.802 | 0.837 → 0.648 |

Small-packet p95 rose in this sample. Repeat paired trials on dedicated
hardware before attributing a regression or claiming a throughput gain.
