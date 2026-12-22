# Roadmap

Subnetra deliberately ships a small, finished **v1** and reserves a narrow set of
**v2** interface points. This page describes what is delivered, what is reserved,
and — just as importantly — what will **never** be built.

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

## v2 — reserved interface points only

The PRD reserves two **in-house** egress modes for lossy/long-haul leased lines.
They are **design-only** today — the branches return `error.NotImplemented` and no
code is authorized until the maintainer signs off on the design RFC
([`docs/v2-reliability-rfc.md`](https://github.com/jamiesun/subnetra/blob/main/docs/v2-reliability-rfc.md)):

| Mode | Idea | Reserved inner MTU (not a path guarantee) |
|---|---|---|
| `kcp_arq` | Arena-based selective-repeat ARQ to absorb small, sporadic leased-line loss (no `ikcp.c` — in-house) | 1428 |
| `fec_xor` | Forward error correction (naïve 4:1 XOR is known to be inadequate; the real design must do better) | 1428 |

The reservation points that already exist in the tree:

| Reservation | Where it lives |
|---|---|
| `EgressMode { raw_direct, kcp_arq, fec_xor }` | `src/reactor.zig` (v2 ⇒ `error.NotImplemented`) |
| `mtuFor(mode)` → 1452 / 1428 / 1428 | `src/reactor.zig` |
| `flags` header byte (MUST be `0` in v1, except `KEEPALIVE`) | `src/reactor.zig`, `docs/PROTOCOL.md` |
| `negotiation_version` (per-config) | `src/config.zig` |

Crucially, a v2 mode is selected by **static per-link config**, never by an on-wire
handshake. The `negotiation_version` / `flags` fields exist for *static* mode
selection only.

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
| Observability (status text/JSON, drop taxonomy, Prometheus exporter) | Medium | ✅ counters move for real events; additive LAN sources preserve metrics labels | ✅ absent daemon / timeout, empty status emits down | ✅ socket owner vs other uid | n/a — read-only | `test/integration/run.sh`, `test/integration/sites.py`, `test/integration/exporter.sh`, `src/uds.zig` |
| Packaging & delivery (static ≤ 512 KB binary, container, OpenWrt / RouterOS / macOS) | Medium | ✅ static + size gates on native and foreign arch; OpenWrt procd smoke under qemu (nightly) | ✅ release gate turns any SKIP into a hard failure | n/a | n/a — build artifacts, no runtime state | `test/integration/run.sh`, `test/openwrt/run.sh`, `.github/workflows/release.yml`; macOS spoke: manual runbook `docs/macos-spoke-acceptance.md`; `❌ gap` — `deploy/routeros/` scripts verified manually only |

**Minimum expectation for each open gap:**

- *RouterOS scripts:* a scripted smoke, or a recorded manual acceptance per
  release, for the `deploy/routeros/` bring-up/teardown.

**Maintenance:** adding a top-level capability adds a row (with its E2E, rule 5);
removing a capability removes its row. Cells cite real paths or say `❌ gap` /
"unverified" — this table must never be more optimistic than the tree.
