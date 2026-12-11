# Next release proposal: a management-network overlay

**Recommendation for the release after 0.9.0:** refactor the protocol implementation,
keep **wire v1**, and provision a site from one offline inventory. Ship when a NOC
operator can recover access to a branch router after a WAN change, not when a new
packet format exists. The wire-v1 implementation is in the working tree; see the
[operator guide](../docs-site/en/src/configuration/management-inventory.md) and
[validation record](management-overlay-validation.md). The real-site canary remains
a deployment gate. No v2 wire mode, automatic failover, or new default route is enabled.

## What the operator gets

A monitoring host reaches a branch router by its stable management IP through one
reachable hub. Only assigned management prefixes enter the overlay; ordinary Internet
traffic keeps its existing gateway. The hub is trusted: it decrypts and routes, then
encrypts for the next hop. The overlay controls IP reachability, not who may log in to
SSH or query SNMP; service credentials and host firewalls still matter.

Each site needs an **authorized IPv4/UDP path** to the hub. Where that path is denied,
arrange a firewall rule or an approved interconnect. A different encoding cannot make
a blocked path reliable. No traffic impersonation, proxy or Internet exit in this
management profile. The single hub remains a failure domain; standby hubs and route
failover are operational decisions outside the daemon. Existing manual setups remain valid.

## Protocol choice

| Path | Decision and trade-off |
|---|---|
| Refactor `raw_direct` | **Choose for this release.** Independent datagrams, no connect round trip, existing peers remain reachable. Recovery means useful traffic resumes after a fault; raw UDP does not promise to recover every lost packet. |
| Adopt WireGuard | A sound option on approved networks, especially if forward secrecy is required. Borrow its small peer configuration and binding of identity to permitted IPs. Its handshake, wire format and deployment dependencies do not fit Subnetra's existing peers and dependency-free router daemon. Recognizability is not a security guarantee for either protocol. |
| Add ARQ or FEC | **Defer.** Retries can help UDP transactions but can delay unrelated SSH traffic behind a missing packet; parity consumes bandwidth even on a clean path. First reproduce a missed application deadline after fixing MTU, routing and NAT. Compare bounded, statically selected per-link recovery against raw before approving either mode. |

**What to refactor.** Today [`reactor.zig`](../src/reactor.zig) both implements the wire
codec and pumps TUN/UDP. Extract its existing buffer-based encode/decode functions and
peer selection into a socket-free v1 codec shared by the reactor, tools and conformance
tests. [`peer.zig`](../src/peer.zig) owns per-link sessions; I/O, endpoint learning and
routing stay in the reactor. Keep Linux batching, one thread and zero packet-path
allocation. Future codec changes can then be checked against sender *and receiver*
vectors without rewriting the forwarding loop.

**What must not change.** Keep per-link PSKs, directional keys, boot epochs, monotonic
nonces and the replay window. Authenticate before updating receive state; check the
inner source on data before learning an endpoint; never reflect a packet to its source.
Preserve both v1 header modes and the mesh-wide `obfuscate` default. Masking is not
authentication: it adds no bytes but can cost the hub a key trial per configured peer.
Measure that cost; do not add another envelope. Keep rejects silent on the network
and visible through the [local control API](CONTROL-PROTOCOL.md).

**Security limits and wire-v2 gate.** A lower boot epoch after clock rollback is
rejected; ensure RTC/NTP before restart. A PSK compromise has no forward secrecy, and a
receiver cannot establish freshness for an epoch it has never observed. Rehearse key
rotation on both ends of one link. If changing wire semantics becomes necessary,
[v1](PROTOCOL.md) already assigns flag bit 0 to `KEEPALIVE` and uses empty AEAD
associated data. Do not assign `0x01` to ARQ or trust a new cleartext payload type.
Require a reviewed new `wire_version`, authenticated version/type, version-separated
keys, new vectors, and static selection at both ends with no downgrade. The
[reliability RFC](v2-reliability-rfc.md) reserves modes, not final bits or MTUs.
`negotiation_version` in a config is neither a handshake nor an old-binary safety fence.

## Simple provisioning

**Input to the offline generator**, not daemon JSON:

```json
{
  "hub": "203.0.113.10:18020",
  "subnet": "10.70.0.0/24",
  "spokes": ["noc", "branch-01"]
}
```

1. Extend the workstation-side [`config-gen`](../tools/config-gen.zig). It already
   generates paired PSKs but leaves endpoint placeholders. From the inventory, render
   roles, stable IDs/IPs, per-spoke `/32` source bindings on the hub, routes, MTU and
   keepalive. Store allocations and per-link keys in owner-only provisioning state;
   adding or reordering sites must not renumber or rekey existing links. Write node
   configs owner-only, never log secrets, and distribute only the relevant file to each node.
2. A NATed branch should not need to tell the operator its current public port. Today
   the [parser](../src/config.zig) requires numeric peer endpoints. Allow an upgraded
   **hub only** to start with a preconfigured peer whose endpoint is not yet known.
   Do not send or queue traffic for it until a valid source-checked data packet or a
   valid empty keepalive establishes the return address. Expose that waiting state
   locally. No discovery, registration or dummy endpoints. For an older hub, require
   explicit distinct numeric spoke endpoints instead. Spokes always need the hub address.
3. Keep the first profile to a management subnet. For a routed site, v1 binds **one**
   source prefix per peer: reject disjoint exports that cannot be represented, never
   widen to `0.0.0.0/0`. Validate the inventory strictly and cross-check generated pairs.
   Run the target binary's `--check` on the rendered files; review `--print-network-plan`
   against host routes and path MTU. This prints a plan; it does not change host routes.

## Milestones and acceptance

The numbers below are **proposed gates**, not measured results. Record hardware, commit,
build mode, MTU, packet size, peer count and header mode for each comparison.

1. **Baseline on 0.9.0.** Capture [conformance vectors](../tests/protocol-vectors.json),
   bidirectional traffic and recovery time on a NOC–hub–branch topology. The existing
   [Linux harness](../test/integration/run.sh) checks continued delivery at 10% loss +
   20 ms delay and recovery when the impairment clears; it does **not** certify lossless
   UDP. The [checked-in throughput baseline](../test/integration/bench-baseline.env)
   is from 0.5.1, not a 0.9.0 field measurement.
2. **Land the wire-compatible refactor.** `zig build test` passes with the v1 goldens
   unchanged. Test old hub/new spoke **and** new hub/old spoke, with matching header
   settings. Wrong key, replay in an observed session and disallowed inner source:
   zero payload delivery and no endpoint move; local drop counters rise.
3. **Prove the operator journey.** Run `zig build tools-test`. Generate a hub and two
   spokes with no hand-edited PSKs; check that each management `/32` is reachable and
   the host default route is unchanged. Duplicate assignments and overlapping prefixes
   fail before distribution. Exercise NAT remap, a brief path outage and one-sided
   restart with a sane clock. Run 20 cycles per fault with one management request/s
   from the affected spoke: p95 time to first successful round trip ≤3 s after the
   path/daemon is ready, no manual reconnect. On a clean path, an idle spoke must
   restore the return path within one configured keepalive interval + 2 s. A recent
   `last_seen` alone is not proof of two-way reachability.
4. **Prove low cost.** Keep raw overhead at **64 B** (20 header + 16 tag + 28 outer
   IPv4/UDP). At path MTU 1500 the safe inner MTU is **1436**, not the codec ceiling of
   1452. Verify delivery without fragmentation at the boundary, and the oversize warning
   one byte above it, including on a smaller path. Compare [peer selection cost](../tools/forward-bench.zig)
   at 1/8/32 peers, and [netns throughput](../test/integration/bench.sh) at 64/1400
   inner bytes, both to the hub and through it. On a dedicated runner, median of five
   paired runs: relay pps and delivered goodput ≥95% of baseline. Record CPU per delivered
   packet and p95 RTT at the same offered load. Retest the shipped `ReleaseSmall` build;
   shared-CI `ReleaseFast` numbers are not a substitute.
5. **Canary or stop.** Run the [release gate](../scripts/release-gate.sh) without skips,
   the 10-minute warmed raw relay soak (flat RSS), and the static Linux `ReleaseSmall`
   size gate (≤512 KiB). Include a constrained ARM spoke and macOS where deployed.
   Rehearse rollback at one managed site before expanding; keep redacted configs,
   counter deltas, recovery times and benchmark results with the release evidence.

**Migration:** save the old binaries, configs/keys and policy snapshot securely. Upgrade
with original configs first; keep the same mesh-wide header setting. Enable receive-first
provisioning only on an upgraded hub. Verify a bidirectional transfer and drop-counter
deltas after each change. Roll back the binary **and** its saved config/policy (including
endpoint seeds), restart with a sane clock and repeat the transfer. Any later wire-breaking
mode needs a separate compatibility matrix and a coordinated cutover/rollback of both ends.

**Remaining release decision:** choose a representative authorized link for the
real-site canary and ratify the recovery and cost gates there before rollout.
If the canary fails, keep the working v1 deployment. ARQ/FEC still needs separate
[design approval](../AGENT.md).
