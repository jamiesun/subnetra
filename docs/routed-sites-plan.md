# More spokes and routed IPv4 sites on wire v1

**Implemented in source, based on `v0.10.0` (`cd521a4`).** See the
[operator guide](../docs-site/en/src/configuration/routed-sites.md) for current
syntax and rollout steps. Existing management deployments can keep their files.
Production rollout still requires a site-specific canary.

## Decision

Keep one reachable hub, one link per spoke and one management address per site.
`virtual_subnet` remains the management pool. Route separate LAN prefixes over
the same links, preserving each packet's original IPv4 addresses.
Qualify a **128-spoke Linux hub** independently of **opt-in LAN routing**. An
operator should be able to add two VLANs behind a branch, reach both from the
operations site, and keep managing older spokes without changing their binaries,
addresses or keys. A second branch gets access only when explicitly included.
The host's Internet gateway and the path to the hub stay in place.

- Keep the 32-peer default for existing packages and small routers. Offer a
  matched 128-peer daemon, CLI and provisioning toolchain for Linux arm64 and
  amd64 hubs. A spoke still configures one peer. A monitoring spoke counts
  toward the hub limit: 127 branches plus one NOC fill a 128-peer hub.
- Target up to **8 exported IPv4 prefixes per spoke, 128 exports across the
  hub**, in addition to management addresses. This permits 128 sites with one
  LAN each, 64 with two each, or 16 with eight each. Unused slots can serve
  management-only spokes. Both limits apply simultaneously.
- Keep `raw_direct`, single-threaded forwarding, fixed resident packet-path
  storage and the existing static Linux size gate. No route exchange, new
  packet type, dynamic registration, automatic failover or new dependency.
  Overlapping site address spaces, L2 bridging, IPv6 and inter-hub routing
  need separate designs.

## What the baseline proves

One-off checks used Zig 0.16.0 on macOS arm64. Traffic tests ran `ReleaseSmall`
binaries in an isolated Linux arm64 container with no external network. These
results describe the released code; the first milestone makes the checks
repeatable in CI.

| Check | Observation | Limit of the evidence |
|---|---|---|
| Wire fixtures | `v0.9.0`, `v0.10.0` and `zig build vectors` at 32 and 128 peers matched [the golden file](../tests/protocol-vectors.json) byte for byte. | The vectors do not cover routing or endpoint learning. |
| Inventory growth | A 128-capacity `config-gen --inventory` grew 32 → 128 with existing peer records unchanged. All 129 node files passed `--check`; adding a 129th spoke failed. | The separate `--spokes` scaffold is limited to 32. |
| Mixed versions | A `v0.10.0` hub built with `-Dmax-peers=128` served 64 `v0.9.0` and 64 `v0.10.0` spokes. Each spoke pinged its successor, wrapping at the end. Before and after a hub restart: 128/128 replies and 256 relay packets per round. | Separate TUNs and VRFs, loopback UDP, distinct ports, eight concurrent pings. This samples 128 paths, without certifying sustained load or a WAN. |
| Endpoint recovery | With default 20 s keepalives all 128 endpoints were known within 19.98 s of finishing setup and 18.68 s of hub restart. The ping rounds also passed with a 2 s interval. | One restart per setting, default header mode. These samples do not establish a percentile. |
| Local control | Both CLI builds read 128 peers (25,012 B JSON) and 128 rules (9,772 B). The saved policy matched `policy show`. | Short names, one prefix per peer. |
| Single LAN per link | Hosts on veths behind two spoke VRFs exchanged traffic both ways between `192.168.10.0/24` and `192.168.20.0/24`. Both hub versions worked with explicit seeds and each matching header mode. | The LAN occupied the sole source binding. No separate management `/32` on those links. |
| Packaging | The static 128-capacity Linux daemon measured 400,312 B on arm64 and 412,904 B on amd64. | Recheck the 512 KiB gate after adding routing. |

The [existing management tests](../test/integration/management.sh) and
[validation record](management-overlay-validation.md) cover a two-spoke topology.
The [expanded suite](../test/integration/sites.sh) adds 128 spokes, two LAN host
namespaces, old/new swaps and rollback. Run it on isolated Linux with the two
release commits in the local repository, Zig 0.16.0, Python 3, iproute2, iputils,
jq, TUN and privileges for network namespaces.

## Implementation evidence

Local Linux arm64 tests used isolated namespaces in a shared VM. Both swap
orders with `v0.9.0` and `v0.10.0` transferred packets in both matching header
modes. Both prior versions rejected the routed files. The new generator also
re-rendered the four-site management example from `v0.10.0` byte for byte.

The 128-site test exercised both 16 × 8 concentrated exports and a distributed
allocation. With all 128 exports installed, the hub served 256 derived rules
plus 112 operator additions. `save` matched the full `policy show` output.
Each ring round yielded 128 replies and 256 relays. Two LAN hosts exchanged
64 KiB in each direction over TCP with original source addresses. Withdrawing
only the hub grant blocked the path while the old spoke routes remained in
place. Reverting the inventory restored the original node files and management
round trips. The 128-peer daemon measured 271,536 B on arm64 and 287,544 B on
amd64 (static Linux musl, `ReleaseSmall`).

With default keepalives, the six rounds learned all endpoints in 17.66–19.73 s
after setup or restart. A separate synchronized restart trial sent management
requests from 128 sites at once, retrying once per second. The first successful
round trip took 1.04 s at p95 and 1.06 s at maximum across those sites. The hub
reported zero scan-budget drops. Reading 128-peer status took 10.11 ms at p95
over 20 samples, including namespace entry, CLI execution and JSON parsing.
These timings are local measurements. The Linux arm64 unit and tool suites
passed 156/156 checks in each of the 32- and 128-capacity builds.

The separate privileged release harness passed 20 checks with zero skips.
The default two-spoke relay's sampled RSS went from 824 to 632 KiB during
the warmed 600 s run. Across 20 cycles per fault, management recovery p95 was
9 ms after NAT remap, 16 ms after link restoration and 12 ms after spoke
restart, measured from readiness. The lab used the prior 0.9.0 daemon for
the harness's downgrade rehearsal. No production node was changed.

The [throughput harness](../test/integration/bench.sh) used its ordinary
two-spoke fixture, five paired 3-second runs per inner size in alternating
order, `SUBNETRA_BENCH_OPTIMIZE=ReleaseSmall`. These medians compare the
original workload with the new implementation. They do not predict throughput
with 128 simultaneously busy branches.

| Inner bytes | Hub relay pps, v0.10.0 → candidate | Delivered Gbit/s | Hub CPU µs/delivery | Relay p95 RTT ms |
|---|---:|---:|---:|---:|
| 64 | 263,220 → 257,260 | 0.134068 → 0.130940 | 3.816 → 3.907 | 0.359 → 0.142 |
| 1400 | 65,463 → 64,883 | 0.732592 → 0.724528 | 15.328 → 15.499 | 0.207 → 0.262 |

The separate mixed-destination lookup benchmark on macOS arm64 (`ReleaseSmall`,
15,000 iterations, 128 peers and 256 routes) went from 213.1 to 32.7 ns per
route, peer lookup and grant check after indexing. This excludes I/O and codec
work. Repeat the paired load comparison on a dedicated runner and verify the
target WAN and physical gateway before production rollout.

## Compatibility contract

| Surface | Promise and rejection rule |
|---|---|
| [Wire v1](PROTOCOL.md) | Keep the 20-byte header, 16-byte tag, `u16` sender ID, flags, per-link key schedule, epoch, sequence, replay window, keepalive and both header modes. Preserve the 64-byte outer IPv4 overhead and MTU calculation. Keep `obfuscate` consistent across the mesh. No capability exchange or downgrade. |
| Receiver | Preserve §5 ordering. For routed configs, clarify step 7 as membership in the authenticated peer's exact configured prefix set. A legacy binding is a singleton. Reject a disallowed source before learning the endpoint or arrival socket. Keep the authenticated empty keepalive path, scan budget, silent drops and no-reflection rule. |
| Existing daemon files | Keep `manual`, `hub` and `spoke` behavior, scalar `allowed_src`, defaults, route ordering and existing network-plan semantics. New binaries accept valid old files within the same build capacity. A `v0.9.0` hub still requires explicit numeric endpoint seeds. |
| New daemon files | Use explicit `routed_hub` and `routed_spoke` role values as a local format check. Both old versions rejected these with `InvalidRole` in offline tests. Require the primary `allowed_src` string, validate extra LAN sources strictly, and reject missing, conflicting or unknown routed fields. Reuse the corresponding hub/spoke port, endpoint and keepalive defaults. |
| Inventory and state | Preserve `spokes: ["name", …]`, legacy generation when routing is absent, and the append-only [provisioning state](../tools/provision.zig). Route edits do not rotate keys or reassign IDs/IPs. Store routing intent in the inventory. Keep keys and allocations owner-only on the provisioning machine. |
| [Local control v1](CONTROL-PROTOCOL.md) | Preserve socket permissions, request/reply behavior, command grammar, replayable policy lines and `schema_version: 1`. Keep one status row per peer, `allowed_src` as its primary CIDR string and existing [exporter](../deploy/subnetra-textfile-exporter.sh) labels. Expose extra CIDRs in an additive `lan_sources` array for routed peers. Never serialize keys. |

**Why use a role check?** The released [config parser](../src/config.zig)
ignores unknown JSON fields. With only a proposed `allowed_srcs` field, both
old versions rejected a hub but accepted a spoke or manual node with the
default `0.0.0.0/0`. With both fields they used only the scalar. A new optional
field or `negotiation_version` cannot enforce compatibility. Require the new
role for `lan_sources` and group rules. Generate routed files only for upgraded
nodes and run the actual target's `--check` before deployment. Keep the old
file for every downgrade.

**Release boundary:** §5 step 7 covers multiple local bindings on routed roles.
The sender still emits ordinary v1 IPv4 packets. An old receiver can only accept
sources covered by its original binding. The management hub can expand before
any site enables routed configuration.

## One inventory, three decisions

Input to `config-gen --inventory`:

```json
{
  "hub": "203.0.113.10:18020",
  "subnet": "10.70.0.0/24",
  "spokes": ["noc", "east", "west", "legacy"],
  "routing": {
    "exports": {
      "east": ["192.168.10.0/24", "172.16.10.0/24"],
      "west": ["192.168.20.0/24"]
    },
    "lan_groups": [["noc", "east"], ["noc", "west"]]
  }
}
```

1. **Ownership.** The hub binds each peer to its assigned management `/32`
   plus its exact exports. Use the same ownership data to derive one destination
   rule per prefix. Reject duplicates, containment and partial conflicts across
   exports, management space, documented underlays and hub/seed addresses.
   Require canonical private IPv4 networks for generated LANs. Reject `/0`,
   unknown sites, self-pairs and implicit widening to fill address gaps.
2. **Reachability.** Keep management `/32`-to-`/32` reachability unchanged.
   If either inner address is a LAN address, the routed hub requires a shared
   group between the authenticated ingress peer and the destination owner.
   Deny LAN traffic by default, including traffic from a management address.
   Groups are symmetric and non-transitive. Here the NOC can reach both LANs
   at east and the LAN at west; east and west cannot exchange LAN traffic.
   Adding `["east", "west"]` allows that path. `legacy` retains management
   only. Firewalls and service credentials still control ports, users and who
   may initiate connections.
3. **Forwarding.** Generate the following from the same validated inventory.
   Resolve names to stable peer IDs offline. Compile the group membership into
   a fixed peer-slot bit matrix (2 KiB for 128 × 128). Never expand every
   source/destination combination into a route.

| Node | Acceptable inbound sources | Local delivery | Destinations through the tunnel |
|---|---|---|---|
| Routed hub | Per peer: management `/32` + its `lan_sources` | None in this profile | Each owned prefix → its peer; relay needs no host routes |
| Routed spoke | From hub: management subnet + exact LANs of group neighbors | Own `/32` + own exports | Management subnet + those remote LANs, via the hub |
| Unaffected spoke | Existing single management subnet | Own `/32` | Existing management subnet |

Upgrade the hub and each site exporting or importing a LAN, including the NOC.
Keep the other spokes' existing files. On a routed spoke, emit the full
`local_routes` and `remote_routes` lists: nonempty
lists replace the [fallbacks](../src/policy.zig). Check source and destination
sets independently on the generated pair. For routed nodes derive
[`--print-network-plan`](../src/netplan.zig) from effective remote destinations,
excluding local or already connected networks. Today a spoke accepting a `/16`
with an explicit remote `/24` prints the `/16`. Warn about that difference on
legacy files in the linter. Provide rollback steps separately from the printed
setup commands. The daemon leaves host routes unchanged. Today's `--check` passes
an empty host subnet list to validation. Compare each plan with actual host
routes, including the path to the hub. Verify site forwarding, firewall rules
and LAN return routes to the gateway, including the RouterOS container's veth
path. Preserve LAN source addresses and the existing default route.

The [current policy matcher](../src/policy.zig) uses destination longest-prefix
match, first entry on a tie. `policy add --src` is parsed and serialized but
does not enforce isolation. Keep that behavior. Enforce LAN permissions against
the immutable owner and actual forwarding target in the [relay](../src/reactor.zig).
A live route must never grant new source rights, change the owner of a protected
prefix or bypass the group check. Keep RCU updates for forwarding rules.
Changing peers, ownership or groups requires a coordinated config restart.

## Capacity and implementation order

Let `P` be configured spokes and `E` the total LAN exports. The hub needs
`P + E` derived entries. A spoke needs at most `2 + E`: one local management
address, one remote management subnet, and disjoint local and imported LANs.
At `P=128, E=128` these maxima are **256 and 130**. A spoke may need 9 local
or 129 remote entries. Store prefixes in a bounded pool with per-peer ranges.
Avoid allocating 129 prefixes inside every peer.

Allowing eight LANs at **every** one of 128 sites would require 1,152 hub
entries. For example, use IDs 2–129, `10.70.0.<id>/32` and eight LANs
`172.<k>.<id-2>.0/24` per peer (`k` from 16 to 23). With `--src 0.0.0.0/0`
and the current [`policy show` format](../src/uds.zig), the calculated reply is
**88,940 bytes** before manual rules. This exceeds the documented 64 KiB client
buffer. The first release keeps complete single-datagram replies.

### A. Freeze compatibility and qualify the larger hub

- Pin the two prior tags, compare generated vectors and exercise both upgrade
  orders. Add repeatable scale tests alongside the existing management harness.
  Run both 32- and 128-capacity builds; label artifacts with their capacity.
- Decouple route limits from `MAX_ROUTES=8`. Keep the legacy policy capacities
  (272 / 368) and reply bounds (30,464 / 41,216 B). A full routed hub retains
  at least 112 operator rule slots. Count existing operator rules in migration
  preflight. The [startup buffer](../src/main.zig) now holds 160 / 256 entries
  in the respective profiles, up from 48 / 144. Run the same
  derivation in `--check`, [config-lint](../tools/config-lint.zig), generation
  and startup before opening devices.
- Test worst-case status names, counters, endpoint lengths, CLI reception,
  `policy show` and `save`. Reject oversize configurations and updates before
  publishing partial state. An old 32-peer CLI has a smaller receive buffer;
  install the matched CLI or use a 64 KiB client before expansion. Detect
  truncation in the new CLI. Check the 64 KiB input limits including inventory
  and state. The host plan reserves 2 KiB plus 128 bytes for each of up to
  129 remote destinations. Budget startup stack and memory on small targets.

### B. Deliver a complete routed-site workflow

- Implement the strict roles, source sets, hub permissions, inventory generation
  and host plan together. Stage files privately, validate the entire set, show
  a secret-free per-site diff, then distribute only changed node files. Verify
  interrupted generation can resume with identical allocations and keys.
- Peer IDs use a bounded open-addressed index. Endpoint hints are verified
  against the current address with a linear fallback on collision or roaming.
  Disjoint canonical bootstrap tables of at least 16 rules use a sorted slot
  index. Manual additions retain their order and longest-prefix precedence.
  The [microbenchmark](../tools/forward-bench.zig) rotates management and LAN
  destinations and checks the selected peer and group on every iteration.

### C. Gate any further expansion on evidence

**Decision: retain 128.** For 256 spokes, a new inventory needs at least a `/23`: the allocator reserves
the network, offset 1 and broadcast, leaving 253 slots in a `/24`. Existing
state rejects an implicit subnet change. Require a separate address migration,
proof of bounded control replies, binary size and overload recovery before
raising the cap. The current one-based peer indexes also need wider slots to
represent slot 256. A projected v1 status document with 256 five-digit IDs,
32-character JSON-escaped labels, known endpoints and zero counters already
reached 67,718 bytes before any LAN fields. That exceeds the documented 64 KiB
receive size. Before increasing the limit, design an opt-in local API for
larger installations while preserving all v1 consumers on supported profiles.
Do not silently paginate or truncate a v1 reply.

## Release gates and rollback

Run both [release checks](release.md) without skips. See the
[acceptance matrix](../docs-site/en/src/reference/roadmap.md#acceptance-matrix-capability-coverage-matrix)
for the mapped tests.

1. **Interoperability:** old hub/new spoke, new hub/old spoke, mixed spokes
   and all-new, against both tags with original configurations. Exercise each
   matching header mode, data, keepalive, restart and NAT remap. Old daemons
   must refuse routed files. Verify old CLI/new daemon and the reverse within
   matching capacities, including the existing exporter. Owner succeeds and a
   different uid is denied on the control socket and private inventory files.
2. **Routing:** NOC, two gateways, hosts behind each LAN and an unchanged old
   spoke. Test both directions with a real TCP transfer and verify original
   source IPs. Exercise a denied pair, grant it, withdraw it, then roll back.
   Disallowed sources must yield zero delivery and no endpoint move. Preserve
   management access, defaults and the hub underlay route. Reject overlapping
   networks, the 129th peer/export and ninth export at a site without changing
   the previous files. Test both a concentrated and a distributed export set.
3. **Load and recovery:** use default keepalives. At 128 active peers verify
   round trips per site after startup and hub restart, including simultaneous
   arrivals. Report the slowest site and `drop_udp_scan_budget` deltas. Keep the
   [management recovery gates](next-release-plan.md): 20 cycles per fault, active
   recovery p95 ≤3 s after readiness and idle return paths restored within one
   keepalive interval + 2 s on a clean path.
   On a dedicated runner compare five paired `ReleaseSmall` runs at 64/1400
   inner bytes against matched `v0.10.0` workloads: median relay pps and goodput
   ≥95% of baseline. Record p95 RTT, CPU and control latency. Require flat RSS
   in the warmed 10-minute raw relay soak and static Linux binaries ≤512 KiB.
4. **Canary:** back up the inventory and private state, binaries, configs,
   endpoint seeds, operator rules and host routes. Upgrade local clients and
   binaries with old files first. Verify management both ways. Enable the
   routed hub and one upgraded pair, then apply only reviewed host changes.
   Test on a representative branch gateway before rollout. An `online` flag
   alone cannot certify two-way delivery.
5. **Rollback:** withdraw the new LAN paths, restore matching files and
   binaries, reapply the prior host setup and replay only the extra operator
   rules. `save` writes a snapshot; startup derives policy from config and does
   not automatically reload it. Use a rollback hub sized for the deployed peer
   count, or revert the added cohort as well. Restore numeric seeds for an old
   `v0.9.0` hub. Restart with sane clocks, compare route tables and repeat the
   management transfer. Stop rollout on any compatibility or isolation failure.
