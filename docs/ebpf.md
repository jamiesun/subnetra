# Linux eBPF observer

The optional `subnetra-ebpf` utility samples
outer IPv4 UDP traffic on one interface in its current network namespace.
The tool needs no Subnetra config, PSKs, control socket or Python runtime.
It runs independently of the tunnel and never makes a recovery decision.

## Run

Use a little-endian Linux host with [TCX](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_SCHED_CLS/#attachment)
(Linux 6.6 or newer with the relevant kernel features enabled) and permission
to load BPF programs and attach them to the selected interface. An older
kernel or restricted container may refuse even a root process. Keep the
daemon's permissions unchanged. Extract the separate `subnetra-v0.15.1-linux-amd64-ebpf.tar.gz` or
`subnetra-v0.15.1-linux-arm64-ebpf.tar.gz` archive. Check the release
checksums first. Run `sudo ./subnetra-ebpf eth0 18020 18023` inside the
extracted directory after choosing your interface and ports. To build
from source, use Zig 0.17.0.

```sh
zig build tool:subnetra-ebpf
sudo ./zig-out/tools/subnetra-ebpf eth0 18020 18023
```

Choose the actual underlay interface. List 1–16 distinct local UDP ports.
On a Hub, select a specific **observed** remote IPv4 address and source port
to isolate that endpoint. For example, use the tuple from local status.

```sh
sudo ./zig-out/tools/subnetra-ebpf eth0 18020 --remote 192.0.2.10:43000
```

An optional filter is fixed for this process. NAT remapping or roaming can
make the old filter silent. Refresh the tuple from authenticated daemon
status before interpreting a quiet sample. Omit the filter to follow both
sides of a source-port change. Consider addresses and ports as observed at
the selected interface, including any address translation.

## Interpret the JSON lines

One initial snapshot and then approximately one per second. A sample contains
`event=sample`, the network namespace's `ifindex`, a `remote_filtered` boolean
and a `ports` array. Each entry has the following fields.

| Field | Meaning |
|---|---|
| `port` | UDP destination at ingress and source at egress |
| `rx_packets`, `tx_packets` | Matching packets at each hook since attachment |
| `rx_bytes`, `tx_bytes` | Sum of declared IPv4 total lengths, including IPv4 and UDP headers |
| `last_rx_ns`, `last_tx_ns` | Kernel monotonic timestamp of recent activity, zero until observed |
| `socket_drops` | Linux /proc/net/udp drops for a unique IPv4 socket on this local port across the namespace, covering all interfaces and remote endpoints. Null if missing, ambiguous, inaccessible or the snapshot exceeds 256 KiB. |

Only unfragmented IPv4 UDP with a standard 20-byte IP header is counted.
Filters inspect header fields only. No payload, peer keys or identities
are exported. Offloads and hook order affect packet counts. Reads across
CPUs, directions and fields are approximate. Socket counters can predate
attachment and reset on socket replacement. Use deltas within each lifetime.
Compare activity intervals locally. The observer's monotonic timestamps and
the daemon's wall-clock timestamps have different origins.

1. Check that the device, ports and optional remote tuple still match.
2. Compare egress changes on the transmitting host with ingress on the
   receiving host, then compare with `subnetra status --json` peer deltas.
3. Ingress without authenticated progress warrants checking local filtering,
   socket drops and daemon drop counters. Egress alone cannot prove delivery.
   A capture point cannot identify a particular upstream dropping device.
4. A socket drop increase is local evidence. This counter does not cover
   all kernel drops, firewall policy, NIC errors or the remote host.

## Lifecycle and acceptance

Both TCX programs always return `TCX_NEXT` so subsequent processing continues.
The private hash map contains only preconfigured direction and port pairs.
There is no pinning, qdisc replacement or packet mutation. Stop with Ctrl-C.
Closing the process's file descriptors releases both links and the map.
A startup failure releases any partial attachment. A missing device, denied
operation or unsupported hook reports `event=unavailable` on Linux and exits
nonzero. Treat observation as unavailable and continue normal tunnel operation.

In a disposable, privileged Linux environment run:

```sh
zig build install tool:subnetra-ebpf tool:mtu-probe
python3 test/integration/ebpf.py zig-out
SUBNETRA_TEST_EBPF=1 python3 -u test/integration/recovery.py zig-out
```

The [observer test](../test/integration/ebpf.py) covers two-way UDP, a remote
filter, unrelated traffic, a small receive queue overflow, an unprivileged
user, interface deletion and forced exit. The [recovery fixture](../test/integration/recovery.py)
also follows the live port transition and checks the same TCP stream after
killing the observer. Set `SUBNETRA_TEST_EBPF=1` to require both tests in
the integration harness. Run the ordinary harness without this opt-in on
hosts that lack TCX. Validate physical NICs and existing TC policies separately.
