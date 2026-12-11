# Management overlay validation

This is implementation evidence from an isolated Linux lab, not field deployment.
Baseline: the upstream `v0.9.0` source tag (`613df6b`). The timings and throughput
below are from the original management implementation against `00386db`, before
integrating main's bounded masked-header lookup (#177). The released tree is
validated separately by the tag's GitHub Actions release gate.

The merged v0.10.0 candidate also passed 150 Linux tests and all 20 privileged
release-gate checks without skips. The management scenario exercised owner versus
non-owner provisioning, rejected inventory changes without modifying keys, and
verified both upgrade orders and rollback against the v0.9.0 binary. The wire
vectors remained unchanged. In this isolated run the fault recovery p95 for NAT
remap, link restoration, and spoke restart was 8, 12, and 10 ms respectively.

## Compatibility and operation

- Zig 0.16.0 regenerated the v1 conformance JSON byte-for-byte. SHA-256:
  `9e12af1d656e22db98cdd6a73f78786239d50d05f190cadd6c85dcb2dfaddbca`.
  Datagrams emitted by a conformant sender did not change. Separate receive-path
  tests cover a nonempty keepalive, replay, source-prefix rejection and return-path
  update ordering. A malformed packet is not a second protocol version.
- The [management integration test](../test/integration/management.sh) used a
  Linux arm64 host with network namespaces, TUN, veth and nftables masquerading.
  It generated all three configs from one inventory, validated them, applied the
  network plans, and checked that the original default routes were unchanged.
  Both explicit-endpoint and receive-first configurations were exercised.
- The prior daemon and the candidate carried two-way traffic in both upgrade
  orders with matching keys and header mode. The prior hub rejected the
  no-endpoint config as expected; restoring explicit seed configs and the old
  binary restored two-way traffic. No production system was changed.
- In the release-gate run with 20 fault cycles each, time to first successful
  round trip **after the path or daemon was ready** was p95 **7 ms** after NAT
  remap, **12 ms** after link restoration and **9 ms** after spoke restart. The
  idle branch's default keepalive reestablished the hub return address in **11.7 s**.
  These numbers are local lab measurements with a probe sent immediately, then
  retried on a one-second timeout; WAN RTT, NAT behavior and lost probes vary.
- Boundary captures delivered inner MTU 1436 on a 1500-byte path and 1356 on a
  1420-byte path without IPv4 fragmentation. One byte over was refused by the
  configured interface and warned on by the plan. IPv4 overhead remains 64 bytes.

## Cost

Same local arm64 Linux VM, Zig 0.16.0, hub pinned to one vCPU, matched two-spoke
fixtures. Five paired 3-second runs per packet size, alternating build order,
both daemons built `ReleaseSmall`. The saturation measurement counts successful
TUN writes at the receiving daemon; p95 RTT is measured separately at 100 ICMP
requests/s. Figures are medians across runs, not a throughput promise for a WAN.

| Inner packet | Hub relay pps, old → new | Destination pps, old → new | Inner Gbit/s delivered, old → new | Hub CPU µs per delivered packet, old → new | Relay p95 RTT ms, old → new |
|---|---:|---:|---:|---:|---:|
| 64 B | 280,788 → 283,281 | 279,371 → 283,049 | 0.1430 → 0.1449 | 3.58 → 3.53 | 0.84 → 0.86 |
| 1400 B | 66,506 → 66,862 | 66,359 → 66,849 | 0.7432 → 0.7487 | 15.09 → 14.95 | 0.84 → 0.91 |

The 95%-of-baseline requirements for relay packet rate and delivered goodput
passed. In the terminating spoke-to-hub case the 64-byte rate changed from
456,115 to 450,447 delivered pps and the 1400-byte rate from 124,816 to 125,584.
The standalone [peer selection microbenchmark](../tools/forward-bench.zig)
(`ReleaseFast`) measured a worst-case masked-header miss at approximately
0.31/2.36/9.54 µs for 1/8/32 peers. This confirms the existing per-peer cost, not
new per-packet overhead or a protection against traffic floods.

The [Linux release gate](../scripts/release-gate.sh) ran 20 checks, none
skipped, including the integrated management case and a 600-second relay soak.
The sampled hub RSS did not grow; the VM reported 816 KiB after warmup and
596 KiB after the run. A final rerun after provisioning and network-plan polish
passed 148 Linux tests and the gate again. Native Linux arm64 and cross-built
Linux amd64 daemons were static: 279,664 and 292,552 bytes respectively. The
armv7, armv5 and both MIPS daemons also passed the static/512 KiB size check.
Both macOS architectures built and linked only `libSystem`; 130 tests ran on
arm64 macOS with 18 Linux-only tests skipped. A privileged macOS `utun` field
test was not run.

## Reproduce and stage

1. Run `zig build test tools-test` and compare `zig build vectors` against the
   checked-in golden. Use Zig 0.16.0.
2. Build `v0.9.0` separately. In a privileged, isolated Linux test environment
   with the [dev-container tools](../.devcontainer/Dockerfile), run the release
   gate with `SUBNETRA_SOAK_SECS=600` and `SUBNETRA_V090_DAEMON` set to the old
   binary's absolute path. The release gate samples 20 cycles per fault; ordinary
   CI samples one. The prior binary is only used when explicitly supplied.
3. Use the same [benchmark harness](../test/integration/bench.sh) for both builds:
   set `SUBNETRA_BENCH_OPTIMIZE=ReleaseSmall`, choose payload sizes 36 and 1372
   (`SUBNETRA_BENCH_SIZE`, 64 and 1400 including inner headers), and alternate
   `SUBNETRA_BENCH_SOURCE_DIR` between the baseline and the candidate. Keep the
   runner idle and retain raw summaries for each pair.
4. Before rollout, still perform a **real-site canary** on the intended approved
   UDP path and target router hardware. Verify both directions and restore the
   matching previous binary/config during the rollback drill. If deployment uses
   macOS spokes, include a privileged `utun` acceptance run on a test spoke.
   See [Upgrade & Release](../docs-site/en/src/operations/upgrade.md#rolling-upgrade-from-090).
