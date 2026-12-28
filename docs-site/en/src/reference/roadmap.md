# Roadmap

**Wire v1 Direct remains the default for the long term.** Future releases
must continue to maintain and optimize it alongside optional Wire v2 recovery.
Software upgrades preserve existing Direct links. A software release number
does not select a packet format.

## v1 — delivered

The shipping data plane is `raw_direct`: a stateless, allocation-free,
handshake-free tunnel with:

- ChaCha20-Poly1305 full encryption with per-link keys + per-restart session epoch,
- 64-bit monotonic nonce + sliding-window anti-replay,
- a CIDR longest-prefix policy engine with lock-free RCU hot updates,
- a single-threaded reactor (Linux `epoll` / macOS `poll(2)`),
- a normative [wire protocol](wire-protocol.md) pinned by known-answer vectors.

See [Development](../project/development.md) for the module layout and test harness.

## 0.10.0 — wire-v1 management overlay

The [management overlay design](https://github.com/jamiesun/subnetra/blob/main/docs/next-release-plan.md)
keeps the existing wire format and separates the v1 codec from socket I/O. The
[management inventory](../configuration/management-inventory.md) generates linked
node configs and lets a hub learn preconfigured peers without endpoint seeds.
See [rolling upgrade](../operations/upgrade.md#rolling-upgrade-from-090) for the
configuration boundary and rollback. v2 recovery modes remain unapproved.

## 0.11.0 — more spokes and routed IPv4 sites

The [routed sites plan](https://github.com/jamiesun/subnetra/blob/main/docs/routed-sites-plan.md)
keeps wire v1 and the existing management profile. The [routed inventory](../configuration/routed-sites.md)
adds explicit LAN groups and up to 128 exports, with at most eight per site.
The Linux `hub128` build profile supports 128 spokes. The default remains 32.
The 128-site tests use isolated Linux namespaces. Physical gateway and WAN
canaries remain deployment checks.

## v0.12.0 — diagnose the path before acting

**Included in v0.13.0.** This milestone ships with supervised recovery in a
single release. Wire v1 and schema v1 stay compatible. An authenticated packet arriving from a hub proves inbound traffic.
It cannot prove that packets from this spoke reach the hub.

- [Peer telemetry](../operations/observability.md) reports accepted RX, successful
  local TX, wire bytes, the selected source port, process start time and
  attributable rule drops. Keep unverified input and aggregate drops at hub scope.
  Compare deltas only within the same daemon lifetime.
- Support native macOS control requests and wall-clock freshness. Keep Linux
  abstract autobind and the private single-datagram control boundary.
- Expose the standalone DF probe result as JSON. Test small paths and missing
  responders separately from reachability. Keep PMTU changes operator-controlled.
- Record the 64-byte and 1,400-byte relay baselines on the same host and build
  profile. Verify full-width 128-peer JSON and old-reader compatibility.

## v0.13.0 — recover a failed spoke source port

**Included in v0.13.0, opt-in.** Linux lab validation covers one-way loss.
The v0.13.1 watcher also passed one live macOS port-switch trial.
The [watcher and runbook](https://github.com/jamiesun/subnetra/blob/main/docs/spoke-recovery.md)
target a spoke which can still receive traffic while outbound UDP from one
configured port disappears upstream. The watcher runs outside the daemon, even
when the management console is unavailable.

1. Start in observe-only mode. Require a known healthy path to two independent
   overlay targets, three consecutive failed rounds, local send progress and a
   reachable TCP service at the configured hub address. Cancel on partial success,
   config drift, daemon change, missing evidence or late recovery.
2. In v0.13.x a pinned spoke always transmits on the first listed port.
   The supervisor can swap two approved ports without letting arrivals on the
   old socket revert TX. Normal spokes retain learned return paths.
3. Stage, validate, journal and atomically replace the configuration. Restart
   only the selected spoke with its network setup hook. Confirm a new process,
   both targets, bidirectional traffic and the expected port. Restore the
   original bytes and restart on failure. Cool down for 30 minutes.
4. Target recovery within 5 seconds on a low-latency test path. Time from fault
   injection through verified traffic. Record restart interruption, false
   switches and failures separately. Before production rollout repeat on
   independent hosts and a macOS spoke with route restoration, including
   sustained reverse traffic, intermittent loss and both ports unavailable.

## v0.13.1 — faster macOS failure detection

The separate watcher samples healthy macOS paths every 500 ms and avoids
an extra second of waiting per lost ping. One Mac Studio trial with the
v0.13.0 daemon measured 4.419 s from fault injection to a verified Hub
round trip. The previous script took 9.249 s. Repeat across independent
sites before treating five seconds as a general bound.

## v0.14.0 — recover without restarting the spoke

**Included in v0.15.0.** The external
[watcher](https://github.com/jamiesun/subnetra/blob/main/docs/spoke-recovery.md)
makes the decision. For one pinned spoke with two bound sockets, the owner can
change the TX selection for both data and keepalives through a guarded
[local command](https://github.com/jamiesun/subnetra/blob/main/docs/CONTROL-PROTOCOL.md).
Keep the TUN, routes, keys, epoch, replay windows and counters alive. Wire v1
remains unchanged. No daemon-side health monitor or new network service is needed.

- Require a healthy baseline, three missed rounds, TX progress, an independent
  witness and a final recheck. Verify both directions after switching. On failure,
  reconcile runtime selection and configuration under the existing journal and
  cooldown. Never silently fall back to a restart.
- Exercise a live TCP stream, continuous reverse traffic, stale requests,
  dual-port loss and exact rollback. Target ≤2 s on low-latency paths with
  explicitly selected faster probes. Report the distribution and false positives
  on physical WANs before setting a service objective. The native macOS fixture
  covers real utun and keepalive switching. See the v0.15.1 field trial below.

## v0.15.0 — optional Linux eBPF network observations

**Included in v0.15.0.** Install the standalone
[TCX observer](https://github.com/jamiesun/subnetra/blob/main/docs/ebpf.md)
separately. It counts IPv4 UDP ingress and egress per local port with an optional
remote tuple filter. Compare its monotonic activity timestamps with kernel UDP
socket drops and authenticated peer counters. Report missing evidence explicitly.
A packet at a hook cannot establish peer identity or explain an upstream outage.

- Use process-owned links, bounded maps and pass-through programs. No keys,
  payload export, persistent kernel objects, routing changes or daemon dependency.
- Validate actual Linux ingress and egress, a queue overflow, denied privileges,
  interface removal and observer termination during tunnel traffic. Deployment
  checks include kernel support, NIC offloads, existing TC policy and overhead.
  Other platforms retain the native status and watcher paths.

## v0.15.1 — low-latency macOS spoke recovery

The optional `--mac-low-latency` watcher profile requires `--hot-switch`.
It uses interface-bound ICMP, reads status directly from the private control
socket and overlaps later probe rounds with fresh TCP witness checks. The
three-miss rule, final recheck, validation, rollback and cooldown still apply.

One live macOS trial on a v0.15.0 daemon with the updated watcher measured
712 ms from one-way loss to a verified round trip on the new endpoint.
The same TCP connection completed another exchange by 966 ms. The process,
utun and routes stayed in place. The previous profile measured 2.097 s
and 2.648 s in one trial. These samples do not establish a worst-case bound.

## Subsequent milestones

These milestones are proposals. Timing and throughput figures are targets.
The earlier policy, dual-hub, profiling and scaling work remains in the backlog.

| Milestone | Scope and evidence required |
|---|---|
| v0.16.0 | Check backup path readiness without moving the learned endpoint. Correlate independent host evidence and compare ≤1 s recovery against false switches, controller loss and stale observations. Keep probes external and preserve wire v1. |
| v0.17.0 | Correlate interface, socket, PMTU and authenticated peer evidence in Subgrid. Show freshness, confidence and unknown causes. Validate one-way, local queue and shared Hub outages. Keep decisions local when the console is down. |
| v0.18.0 | Evaluate XDP and AF_XDP separately against the existing UDP path. Measure CPU, latency, throughput and fallback on unsupported drivers. Preserve authentication, source ownership, policy and silent drops. Evaluate OS-level QoS separately. |
| v0.19.0 | Transactional policy and peer updates after a control-protocol RFC. Preserve unaffected links across 100 add/remove cycles, reject invalid revisions and verify rollback. Keep identity and key changes separately reviewed. |
| v0.20.0 | Externally supervised dual-hub failover. Exercise independent identities, stale-epoch fencing, reverse paths, regional outages and recovery without the console. Target ≤10 s with a working backup. Measure SSH, remote desktop, TCP and UDP interruption. |
| v0.21.0 | Profile Linux outer UDP batching, multi-flow GRO and ARM64 costs against paired runs. Explore 2 Gbit/s then 5 Gbit/s and 500k then 1M small-packet pps per core. Measure delivered traffic, control p99, RSS and size. |
| v0.22.0 | Shard independent single-threaded hubs across cores. Validate cross-hub grants, capacity and isolation at 1,000 nodes. Map overlapping site LANs to unique RFC 1918 exports at managed gateways, with no change to source ownership checks. |
| v1.0.0 | Long soaks, physical WAN and gateway trials, recovery drills, rolling compatibility, rollback and reproducible installation evidence. |
| v2.0.0 (proposed) | Evaluate optional Wire v2 on selected links. Keep Wire v1 Direct as the default. Each recovery mode needs design approval and independent evidence before release. |

## v2 — reserved interface points only

The [reliability RFC](https://github.com/jamiesun/subnetra/blob/main/docs/v2-reliability-rfc.md)
is a design draft. Today only Direct ships. Both reserved modes in
`src/reactor.zig` return `error.NotImplemented`. Their source names and
1428-byte placeholder do not define configuration syntax or a usable MTU.

### Choosing a transport

| Link and application | Direction | What to measure |
|---|---|---|
| Management, constrained routers, high-throughput sites or applications already meeting their deadlines | Keep Wire v1 Direct (`raw_direct`) | Goodput, CPU, memory and interaction latency |
| Residual loss on a high-RTT path with spare bandwidth, such as remote desktop | Study low-delay FEC first (`fec_xor` reservation) | Frame freezes, timely recovery, parity bytes and delay at low packet rates |
| Transactions that can still complete after a retry | Study selective ARQ second (`kcp_arq` reservation) | Deadline success, retry cost and the effect on simultaneous SSH traffic |

### Coexistence requirements

- Preserve the [Wire v1 contract](wire-protocol.md), original Direct configs
  and existing management clients. A dual-version binary must interoperate
  with compatible v1-only peers in either upgrade order.
- Serve mixed peers on one Hub UDP port. Select the same mode statically at
  both ends of each link. Relay permitted IP traffic across unlike links.
  Incompatible ends on **one** link must reject traffic without negotiation
  or fallback. A software upgrade alone must never enable recovery.
- Stage and verify one link at a time. Check both binaries and the effective
  MTU across both hops. Restore Direct on both ends after failure, even if
  the controller is unreachable. Protect unrelated peers throughout.

### Research and release criteria

1. Establish a Direct baseline after correcting routing, PMTU, NAT and
   congestion issues. Reproduce an application deadline miss. Include clean
   paths, RTTs of 20/80/150 ms, 1/3/5% random loss and 100–300 ms bursts.
2. Compare each candidate against Direct under equal load. Include sparse
   and saturated traffic. Report interaction p95/p99, freezes, deadline misses,
   goodput, wire overhead, CPU and memory. Reject a mode if improved packet
   recovery fails to improve the target application within its cost budget.
3. Test both upgrade orders, mismatches, simultaneous mixed relay, recovery
   after one-sided restart, and rollback on real daemons. Verify zero recovery
   buffers on Direct links and measure Direct performance under peer overload.
4. Publish evidence in the [acceptance matrix](#acceptance-matrix-capability-coverage-matrix)
   with each implemented capability. All Wire v2 results are currently unverified.

## Explicit non-goals

These are not "not yet" — they are **never**, because they would break the
[design principles](../concepts/design-principles.md):

- **No on-wire handshake / challenge-response / capability exchange.** The
  per-packet epoch *is* session establishment.
- **No in-daemon health-probe or auto-switching path manager.** The data plane is
  single-path; failover is an **external** decision (see
  [Production Deployment → HA](../operations/deployment.md#8-high-availability)).
- **No in-tunnel scheduler / adaptive rate controller.** Traffic shaping is done at
  the OS layer with `tc`.
- **No third-party dependencies.** Not even for v2 reliability — the ARQ must be
  in-house.
- **No in-daemon DNS resolver.** Endpoints are numeric; a dynamic hub is solved
  operationally (DDNS watcher) on the spoke.

Changing any non-goal is an **RFC that amends the iron laws**, not a feature PR —
and is intentionally not on the backlog.

## The keepalive exception (already in v1)

The only addition under `wire_version = 1` is the one-way, never-acknowledged
spoke→hub NAT keepalive (`flags` bit 0). It is backward-compatible and is **not** a
handshake — see the [Security Model](../concepts/security-model.md#nat-keepalive-one-way-never-acknowledged).

## Acceptance matrix (Capability Coverage Matrix)

This section is the **acceptance chapter** of the roadmap. It registers, per
top-level business capability, how far it is verified and where the evidence
lives. The full matrix is maintained **only here**;
[`AGENT.md` §6](https://github.com/jamiesun/subnetra/blob/main/AGENT.md) and the
README carry the rules and a link, never a copy.

> **Coverage floor (hard rules — MUST level, never downgraded to advice):**
>
> 1. Every top-level capability has at least one **Happy-Path E2E** verification.
> 2. Every **high-risk** capability covers at least one **failure path**.
> 3. Every **permission-touching** capability is verified with at least **two
>    roles/principals**.
> 4. Every operation that **mutates system state** verifies at least one
>    **recovery or rollback after failure**.
> 5. Every **new top-level business capability** lands together with its E2E
>    **and** a new row in this matrix — a feature change without them is
>    incomplete.
>
> The matrix constrains *what must be proven and to what depth* — never the
> framework, directory layout, or test style. Evidence cells point at real test
> paths; a missing test is recorded as an explicit `❌ gap`, never invented.

**Role note:** Subnetra has no in-product user accounts. The permission checks
compare the **owner with another local principal** for the `0600` UDS control
socket and for the offline generator's private state and node files.

The primary E2E harness is [`test/integration/run.sh`](https://github.com/jamiesun/subnetra/blob/main/test/integration/run.sh)
(3-node netns hub-and-spoke star), run by the CI `integration` job on every PR
and by the release gate (where a SKIP is a hard failure).

| Capability | Risk | Happy-Path E2E | Failure path | Role coverage | Failure recovery / rollback | Evidence |
|---|---|---|---|---|---|---|
| Encrypted L3 data plane (spoke → hub relay → spoke) | High | ✅ end-to-end ping delivery across the 3-node star | ✅ delivery under 10% underlay loss + 20 ms delay (netem) | n/a (no roles on the data path) | ✅ clean delivery resumes after the impairment is removed | `test/integration/run.sh` |
| Transport security (per-link keys, anti-replay, silent-drop stealth) | High | ✅ on-wire encryption proven by capture (plaintext marker absent on underlay) | ✅ junk + forged datagrams: zero replies on the wire, daemon survives | n/a | n/a — the verdict path is read-only (drop); nothing to roll back | `test/integration/run.sh` (active-probe), `src/crypto.zig`, `src/protocol_vectors.zig` + `tests/protocol-vectors.json` |
| Policy engine & zero-downtime route updates (RCU) | High (mutates live routing state) | ✅ rule injected mid-stream, 20/20 pings delivered | ✅ malformed control datagram is rejected | ✅ owner access and non-owner denial on the same live socket | ✅ a rejected update leaves the active tree unchanged and serving | `test/integration/run.sh`, `test/integration/sites.py`, `src/uds.zig`, `src/policy.zig` |
| 128-spoke Linux hub | High | ✅ 128 round trips with mixed versions and after hub restart | ✅ 129th spoke rejected with original files intact | ✅ control socket owner vs other uid | ✅ all endpoints relearned, original configurations restored | [`test/integration/sites.py`](https://github.com/jamiesun/subnetra/blob/main/test/integration/sites.py), `test/integration/sites.sh` |
| Routed IPv4 sites | High | ✅ NOC reaches both LANs; LAN hosts exchange TCP with original addresses | ✅ denied site pair, overlapping networks and capacity overflow; old binaries reject new roles | ✅ explicit member vs unrelated peer | ✅ grant, revoke on hub with old spoke routes still in place, restore management files | `test/integration/sites.py`, `tools/provision.zig`, `src/config.zig` |
| Declarative config & role derivation (hub/spoke, `--check`) | Medium | ✅ role-only 3-node E2E with zero runtime policy commands (#21) | ✅ invalid configs rejected: MTU range, missing/duplicate PSK, subnet overlap, bad role shapes | n/a | n/a — validation is read-only; the daemon refuses to start | `test/integration/run.sh` (role-config), `src/config.zig` |
| Offline inventory provisioning | High (writes node configs and private keys) | ✅ one inventory provisions an actual hub and two reachable management spokes without modifying default routes | ✅ duplicate site input is rejected; existing files remain byte-identical | ✅ owner renders and reads; a different uid cannot read or overwrite the private output | ✅ owner re-renders after rejection, with unchanged IDs, IPs and keys | [`test/integration/management.sh`](https://github.com/jamiesun/subnetra/blob/main/test/integration/management.sh), `tools/provision.zig` |
| NAT traversal (receive-first peers, keepalive and endpoint roaming) | High | ✅ hub learns an endpointless branch through real source NAT and relays in both directions | ✅ pending peer receives no traffic; spoofed source and malformed keepalive do not move the return path | n/a | ✅ NAT remap, link recovery and one-sided restart resume traffic; an idle spoke relearns via keepalive | [`test/integration/management.sh`](https://github.com/jamiesun/subnetra/blob/main/test/integration/management.sh), `test/integration/run.sh`, `src/reactor.zig` |
| Peer traffic and native status client | Medium | Relay counters and active port on real peers, native UDS replies | Timeout, overlong path, unrelated global drops | Socket owner vs unrelated uid | Read-only, private reply path removed on success and timeout | `test/integration/recovery.py`, `test/integration/status-client.py`, `src/uds.zig` |
| Machine-readable PMTU | Medium | 1,420-byte underlay gives 1,356-byte recommendation | Missing responder exits nonzero | n/a | Read-only | `test/integration/recovery.py`, `tools/mtu-probe.zig` |
| Supervised spoke recovery and pinned TX | High | One-way loss with continuing inbound traffic switches to the other approved port | One target missing, local send failure, no witness, both ports lost, invalid pin | Owner vs unrelated uid | Restore original bytes, verify daemon and traffic after fault removal, recover interrupted journal, hold on operator changes | `test/integration/recovery.py`, `test/integration/watch-test.py`, `src/config.zig`, `src/reactor.zig` |
| Live pinned TX switch | High | Existing TCP echo and both overlay targets recover with unchanged process, link and route. Native Mac keepalives move both ways | Stale epoch, wrong port, Hub, missing acknowledgement, both paths down | UDS owner vs unrelated uid | Runtime and file restored without restart, interrupted journal and mode mismatch tested | `test/integration/recovery.py`, `test/integration/mac-hot-switch.py`, `test/integration/watch-test.py`, `src/uds.zig` |
| Optional Linux TCX observation | High | Real UDP traffic, port migration, remote filter and socket overflow | Missing interface, invalid port, denied access, lost device | Privileged loader vs unrelated uid | Kill and reattach, keep the existing TCP stream and tunnel alive | `test/integration/ebpf.py`, `test/integration/recovery.py` with `SUBNETRA_TEST_EBPF=1` |
| Observability (status text/JSON, drop taxonomy, Prometheus exporter) | Medium | ✅ counters move for real events; additive LAN sources preserve metrics labels | ✅ absent daemon / timeout, empty status emits down | ✅ socket owner vs other uid | n/a — read-only | `test/integration/run.sh`, `test/integration/sites.py`, `test/integration/exporter.sh`, `src/uds.zig` |
| Packaging & delivery (static ≤ 512 KB binary, container, OpenWrt / RouterOS / macOS) | Medium | ✅ static + size gates on native and foreign arch; OpenWrt procd smoke under qemu (nightly) | ✅ release gate turns any SKIP into a hard failure | n/a | n/a — build artifacts, no runtime state | `test/integration/run.sh`, `test/openwrt/run.sh`, `.github/workflows/release.yml`; macOS spoke: manual runbook `docs/macos-spoke-acceptance.md`; `❌ gap` — `deploy/routeros/` scripts verified manually only |

**Minimum expectation for each open gap:**

- *RouterOS scripts:* a scripted smoke, or a recorded manual acceptance per
  release, for the `deploy/routeros/` bring-up/teardown.

**Maintenance:** adding a top-level capability adds a row (with its E2E, rule 5);
removing a capability removes its row. Cells cite real paths or say `❌ gap` /
"unverified" — this table must never be more optimistic than the tree.
