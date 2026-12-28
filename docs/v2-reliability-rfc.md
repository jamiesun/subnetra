# RFC draft — Wire v2 recovery alongside Wire v1 Direct

> **Design only.** Wire v1 Direct is the only shipping transport. The v2
> branches return `error.NotImplemented`. No v2 packet layout, configuration
> syntax, mode identifier or MTU has been approved. This document authorizes
> no implementation. The [PRD](subnetra-develop.md) defines scope and the
> [Wire v1 specification](PROTOCOL.md) continues to govern every v1 packet.

## 1. Long-term support and use cases

Maintain **Wire v1 Direct and Wire v2 side by side**. Direct remains the default
in future releases, including those that support v2. Continue fixing, testing
and optimizing Direct. Shipping v2 creates no v1 end-of-life date or requirement
to migrate a working link.

| Decision | What it controls |
|---|---|
| Software release | Which codecs and modes a binary implements. Upgrading software alone preserves the configured transport. |
| Configuration schema | Which settings a binary understands. Parsing a file cannot establish remote support. |
| Wire version | The bytes, key derivation and receive rules for one hop. A v1 decoder accepts only Wire v1. |
| Transport mode | The statically selected behavior of one Hub–Spoke link in both directions. Each supported mode maps to one wire version. |

Direct (`raw_direct`, Wire v1) forwards independent IP datagrams without
tunnel retries or parity. Prefer it for management access, constrained routers,
high-throughput sites and any path already meeting its application targets.

Consider Wire v2 only on a working path where residual loss causes a measured
problem. For interactive traffic with spare bandwidth and expensive round trips,
study low-delay forward error correction (FEC) first. For transactions that
can still benefit from a retry before their deadline, study selective
retransmission (ARQ) second. The names `fec_xor` and `kcp_arq` are existing
source reservations. They do not commit the protocol to a codec, KCP
interoperability or public configuration strings.

Investigate PMTU, queue drops, congestion, routing and NAT first. Keep path
recovery, port changes and Hub failover independent of the transport choice.
A failed path cannot carry repair traffic either.

## 2. Compatibility contract

The following are requirements for future implementations. Only the first row
is available today. A dual-version endpoint explicitly implements both codecs.
Assume matching peer identities, keys, header masking and compatible network
settings. The [historical release boundaries](deployment.md) still apply.

| Hub configuration for this peer | Spoke configuration | Required outcome |
|---|---|---|
| v1-only binary, Direct | v1-only binary, Direct | Existing v1 behavior |
| Dual-version binary, Direct | v1-only binary, Direct | Bidirectional v1 traffic with the original config |
| v1-only binary, Direct | Dual-version binary, Direct | Same result with Spoke upgraded first |
| Dual-version binary, Direct | Dual-version binary, Direct | Byte-compatible v1, no recovery queues |
| Wire v2 FEC | Wire v2 FEC, compatible parameters | Bidirectional FEC on this link only |
| Wire v2 ARQ | Wire v2 ARQ, compatible parameters | Bidirectional ARQ on this link only |
| Direct | Any Wire v2 mode | Reject in both directions |
| Any Wire v2 mode | Direct | Reject in both directions |
| Wire v2 FEC | Wire v2 ARQ, or the reverse | Reject in both directions |
| Same v2 mode | Incompatible decoding parameters | Reject the configuration pair and reject incompatible frames |

An omitted mode means Direct. An explicitly unknown or unsupported mode must
fail validation in a future binary. Check both binaries and the exact proposed
configurations before activation. Some old readers ignore unknown fields and
others reject them. Neither a successful parse nor `negotiation_version`
proves that a binary implements the requested transport.

There is no handshake, capability probe, automatic mode switch or silent
downgrade. A mismatched datagram must be dropped without a reply, payload
delivery, endpoint migration or commitment of peer session or recovery state.
Count drops locally. Do not infer a specific mismatch or blame an individual
peer from unauthenticated input.

## 3. One Hub, independent links

A dual-version Hub must serve Direct, FEC and ARQ peers concurrently on
the **same UDP listening port**. Preserve existing multi-port operation and
the mesh-wide masking setting. Each peer has one configured wire version and
mode at a time. Bound peer selection work with masking enabled. The default
v1 header is masked, so the first received byte alone cannot select a codec.
Do not retry an invalid frame under a weaker or different mode.

```text
Spoke A (Direct) <-- Wire v1 --> Hub <-- Wire v2 FEC --> Spoke B
                                  |
                             Wire v2 ARQ
                                  |
                               Spoke C
```

For A to B, the Hub validates A's datagram, checks source ownership and
routing policy, then encodes the permitted IP packet for B's link. In reverse
it completes recovery on B's hop before applying the same IP checks and
sending Direct to A. Preserve no-reflection rules, LAN grants and local
delivery. Keep parity, acknowledgments and recovery state on their own hop.
FEC on B's link cannot recover a packet lost on A's Direct link.

Keep overlay addresses, peer IDs, routes, exports and the per-link PSK
management model independent of transport. No additional public listener,
controller in the forwarding path or change to application addresses is
required. Preserve existing local control requests and old status readers.
Expose additional diagnostics through compatible, bounded responses.

## 4. Wire design constraints

The earlier v1-flags framing sketch is withdrawn. **Do not reuse v1 bit
`0x01` for ARQ.** It already denotes a one-way, empty, unacknowledged
keepalive. All other v1 flag bits remain zero. Preserve v1's header, empty
AEAD associated data, key schedule, masking, send bytes and accept/drop
decisions, including its existing known-answer vectors.

Wire v2 requires a distinct wire version, version-separated keys and
authenticated version, frame type, mode and any parameters that affect
decoding. Preserve ChaCha20-Poly1305 and the per-link 256-bit PSK model.
Review whether existing PSKs can be retained during a mode change before
publishing a migration plan. The exact encoding and authentication coverage require separate
review. Keep independent per-link keys, authenticated encryption, a fresh
crypto sequence for every transmission, epoch handling and anti-replay.
Maintain separate receive and recovery state per peer, direction and
applicable session. Never carry replay windows, pending repairs or cached
session keys across a mode change.

The following are **logical roles**. No numeric assignments are reserved here.

| Role | Receiver behavior |
|---|---|
| Data | Process the IP datagram under the configured mode, then enforce normal source and route checks, including for reconstructed packets. |
| Keepalive | Maintain NAT reachability without a reply or IP delivery. |
| FEC repair | Use authenticated repair information within its bounded group or window. Never route it as IP. |
| ARQ acknowledgment | Update only the matching sender's outstanding data. Never acknowledge keepalives or establish a session. |

Separate the identity of a recoverable datagram from the crypto sequence.
A retry retains its recovery identity but uses a fresh crypto sequence.
Deduplicate originals, repairs and late retries before IP delivery. Specify
restart, expiry, reordering, sequence wrap and late-frame behavior before
freezing the format. A missing repair or ACK must never stall unrelated flows.

## 5. Recovery and resource limits

- **FEC first.** Send original traffic promptly. Bound both group size and
  time to emit repair data, including for sparse input. Compare simple XOR
  as a baseline with low-delay alternatives under bursts. One parity packet
  cannot recover two missing data packets in the same XOR group.
- **Selective ARQ second.** Bound the retry count, lifetime and outstanding
  bytes. Deliver usable IP datagrams independently. No tunnel-wide ordered
  stream or indefinite wait for a missing packet. Measure interaction with
  inner TCP and QUIC recovery.
- **Load limits.** Account for parity, retries and feedback in the link
  budget. Limit extra bytes and work per peer and across the Hub. Stop
  excess repairs at the configured limits and count expirations and drops.
  Test saturated links and competing traffic. A fixed memory window alone
  cannot prevent congestion. Keep traffic shaping external.
- **Direct isolation.** Allocate zero recovery buffers for Direct peers.
  Keep the packet path allocation-free and use separate, bounded recovery
  arenas. Limit timer and repair work per event-loop turn. Preserve the
  single thread, zero dependencies and Linux static ReleaseSmall size budget.
  One impaired peer must not starve Direct traffic or local control.

## 6. MTU and mixed paths

Compute the usable inner MTU for each direction from the measured underlay
PMTU and the largest applicable encapsulation overhead. Include outer IP,
UDP, wire header, authentication tag, mode metadata and any padding.
Verify that repair and feedback frames also fit. Keep configuration checks,
network plans, host interfaces and controller recommendations consistent.

For an IPv4 underlay of 1500 bytes, v1 allows 1436 inner bytes
(`1500 - 20 - 8 - 20 - 16`). If a future mode adds 24 bytes with all other
sizes unchanged, that hop would allow 1412. This is an example. The existing
1428 reservation is **not** a v2 deployment value.

For A → Hub → B, take the smaller effective inner limit of the two hops.
Calculate the reverse direction independently. In the example, a 1436-byte
packet from A cannot cross a 1412-byte egress intact. Advertise a safe common
MTU where needed or provide tested path MTU handling. Do not rely on outer
fragmentation. Test the limit and one byte above it in both directions,
including PPPoE and a smaller second hop. Reject unsafe plans before rollout.

## 7. Upgrade, activation and rollback

This is a future deployment requirement. There is no v2 switch today.

1. Save the working binaries, configurations and MTU plans for both ends.
   Establish independent recovery access or a local rollback deadline at
   each end in case the management path is the link being changed.
2. Upgrade software in either order with unchanged Direct settings. Verify
   real bidirectional traffic and existing management clients after each step.
3. Select one link. Verify actual mode support on both ends, paired decoding
   parameters, resource bounds, route MTUs and rollback readiness. Stage and
   validate both configurations before changing either end.
4. Coordinate activation on that link only. Expect a possible interruption
   while the ends disagree. Preserve unrelated peers and measure their traffic.
   Confirm both directions with small and full-size traffic, an application
   exchange and a relay across different modes. Local TX or inbound activity
   alone cannot establish success.
5. On timeout, partial activation, controller loss during an incomplete change
   or failed checks, restore both saved configurations and MTUs locally.
   Verify Direct service and unaffected peers before declaring recovery.
   Restore old software only with an old-reader-compatible configuration.
   An explicit operator rollback follows the same checks.

Subgrid may coordinate configuration, review and diagnostics. Running links
must remain usable without it. Report configured mode, original losses,
repairs, late drops, extra bytes and recovery delay separately where measurable.
Mark unknown observations explicitly.

## 8. Decisions and evidence required before release

Before writing v2 code, obtain maintainer approval for the chosen use case,
wire layout, authenticated fields, key separation, masked peer selection,
per-mode parameters, recovery deadlines, memory and bandwidth ceilings,
MTU handling and coordinated rollback. Define measurable acceptance thresholds
before trials. FEC and ARQ each need an independent decision.

The [roadmap](../docs-site/en/src/reference/roadmap.md#v2--reserved-interface-points-only)
sets the experiment order. Future implementation changes must add real E2E
tests and evidence to its acceptance matrix. No v2 evidence exists today.

- Keep v1 sender, receiver and masked vectors unchanged. Add separate v2
  vectors and negative cases for incompatible versions, modes and parameters.
  Verify silent rejection without state changes. With a deterministic clock,
  cover expiry, late originals, retransmission identity, duplicate suppression,
  window exhaustion and reset after a peer restart.
- Exercise every pairing in §2 with real daemons, both upgrade orders,
  simultaneous mixed relay on one port, masking on and off, one-sided restart,
  NAT rebinding, duplicates, delayed repairs and loss of management access.
- Test owner and unrelated principals for control changes. Inject failure at
  each activation step and verify restoration of files, MTUs and live traffic.
- Compare Direct alone with Direct beside saturated recovery peers. Measure
  throughput, interaction p95/p99, CPU, memory, control latency and binary size.
  Require bounded memory under sustained loss and no recovery allocation on
  Direct. Publish application results and costs for each supported mode.
