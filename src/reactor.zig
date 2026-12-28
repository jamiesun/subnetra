//! Task 6 (issue #5): Core reactor (data-plane reactor).
//!
//! Single-threaded epoll edge-triggered loop: non-blocking forwarding between
//! TUN_FD and UDP_FD across a multi-peer hub-and-spoke mesh. Routing is driven
//! by the policy tree's `target` (Model A): a matched entry names either the
//! local TUN (`target == LOCAL_TARGET`) or a peer id to forward/relay to. Egress
//! is dispatched uniformly via `egress(mode, pkt)`; adding a mode only adds a
//! branch, never touches the main loop. v1 ships raw_direct only; kcp_arq /
//! fec_xor are v2 roadmap and return NotImplemented for now.
//!
//! Iron laws honoured here:
//! - Zero data-plane allocation: every packet buffer is resident in `Reactor`
//!   (rx, tx, and the `UdpBatch` recv/send buffer set used for batched hub
//!   forwarding — issue #100).
//! - Single-threaded, lock-free, epoll edge-triggered (EPOLLET); fds are forced
//!   non-blocking and each readable fd is drained until EAGAIN. UDP ingress is
//!   drained a batch at a time (one `recvmmsg`) and egress is coalesced (one
//!   `sendmmsg`); macOS keeps single recvfrom/sendto behind the same surface.
//! - Crypto auth failure / replay / malformed input are dropped silently.
//!
//! Security model (issue #5):
//! - Each peer has its own directional keys (`crypto.deriveLinkKey`), so per-peer
//!   nonce counters can never collide under the shared PSK.
//! - The v1 header selects a candidate peer, not the UDP endpoint; the inner IPv4
//!   source must fall inside the source peer's `allowed_src` prefix, defeating
//!   inner-source spoofing by an authenticated spoke.
//! - The hub never reflects a packet back to its source peer (no-reflect guard).
//!   Topology is single-hub hub-and-spoke; spokes do not relay.
//!
//! Control plane (issue #6): an optional `*uds.Control` listener is registered
//! level-triggered so `subnetra` can hot-swap the policy tree at runtime; the data
//! plane only ever reads the tree atomically and never blocks on control I/O.

const std = @import("std");
const builtin = @import("builtin");
const sys = @import("sys.zig");
const os = @import("os/mod.zig");
const policy = @import("policy.zig");
const crypto = @import("crypto.zig");
const wire_v1 = @import("protocol_v1.zig");
const peer = @import("peer.zig");
const uds = @import("uds.zig");
const stats = @import("stats.zig");
const config = @import("config.zig");

/// Limit full-registry masked-header scans per UDP drain (#174). Steady-state
/// traffic needs only an address lookup and a single keyed trial; unrecognized
/// return paths, including receive-first peers, use the budgeted fallback.
pub const OBFS_SCAN_BUDGET: u32 = 8;

/// Egress flow-control mode. New modes add a branch here and in `egress`.
pub const EgressMode = enum {
    raw_direct, // v1: skip retransmission, MTU 1452
    kcp_arq, // v2: in-house arena-based ARQ, MTU 1428
    fec_xor, // v2: in-house forward error correction
};

pub fn mtuFor(mode: EgressMode) u16 {
    return switch (mode) {
        .raw_direct => wire_v1.MAX_PLAINTEXT,
        .kcp_arq => 1428,
        .fec_xor => 1428,
    };
}

/// Resident packet buffer size. Sized with headroom for jumbo-ish reads while
/// staying comfortably above wire_v1.MAX_WIRE.
pub const BUF_LEN: usize = 2048;

comptime {
    std.debug.assert(BUF_LEN >= wire_v1.MAX_WIRE);
    // The batch's per-datagram buffer must match the reactor's wire buffer size
    // so a decoded packet always fits when re-sealed into an egress slot.
    std.debug.assert(os.UdpBatch.BUF == BUF_LEN);
}

pub const EgressError = error{NotImplemented};

/// Egress mode guard. v1 ships raw_direct only; the rest are v2-reserved
/// branches. The actual `sendto` happens in the reactor pump after this guard
/// admits the packet.
pub fn egress(mode: EgressMode, pkt: []const u8) EgressError!void {
    switch (mode) {
        .raw_direct => {
            _ = pkt;
        },
        .kcp_arq, .fec_xor => return EgressError.NotImplemented,
    }
}

/// Maximum number of `recvmmsg` batches (or equivalent TUN packets) drained per
/// fd per reactor tick before yielding back to `poller.wait(..., 0)`. Prevents
/// a saturated UDP socket from starving the control socket (`subnetra status`),
/// sibling listen ports, TUN, or spoke keepalive under `EPOLLET`.
pub const MAX_DRAIN_BATCHES: usize = 16;

/// Extract both IPv4 source and destination addresses (host byte order) in one
/// header validation pass. Returns `null` for non-IPv4 or truncated packets.
inline fn ipv4SrcDst(pkt: []const u8) ?struct { src: u32, dst: u32 } {
    if (pkt.len < 20) return null;
    if ((pkt[0] >> 4) != 4) return null;
    const ihl = pkt[0] & 0x0f;
    if (ihl < 5) return null;
    if (pkt.len < @as(usize, ihl) * 4) return null;
    return .{
        .src = std.mem.readInt(u32, pkt[12..][0..4], .big),
        .dst = std.mem.readInt(u32, pkt[16..][0..4], .big),
    };
}

/// Extract the IPv4 destination address (host byte order) after validating the
/// header. Returns `null` for anything that is not a well-formed IPv4 packet.
/// `pub` so out-of-tree benchmarks (tools/forward-bench.zig, issue #101) can
/// time the live parser; read-only, no data-plane behavior change.
pub fn ipv4Dst(pkt: []const u8) ?u32 {
    if (pkt.len < 20) return null;
    if ((pkt[0] >> 4) != 4) return null; // version
    const ihl = pkt[0] & 0x0f;
    if (ihl < 5) return null;
    if (pkt.len < @as(usize, ihl) * 4) return null;
    return std.mem.readInt(u32, pkt[16..][0..4], .big);
}

/// Extract the IPv4 source address (host byte order) after validating the
/// header. Applies the **same** version/IHL/length checks as `ipv4Dst` so that
/// the inner-source binding check and endpoint learning (issue #34) only ever
/// run on a well-formed IPv4 packet, regardless of evaluation order.
/// `pub` for the same out-of-tree benchmark use as `ipv4Dst` (issue #101).
pub fn ipv4Src(pkt: []const u8) ?u32 {
    if (pkt.len < 20) return null;
    if ((pkt[0] >> 4) != 4) return null; // version
    const ihl = pkt[0] & 0x0f;
    if (ihl < 5) return null;
    if (pkt.len < @as(usize, ihl) * 4) return null;
    return std.mem.readInt(u32, pkt[12..][0..4], .big);
}

pub const Reactor = struct {
    tun_fd: sys.fd_t,
    /// Local UDP sockets, one per configured listen port (multi-port listening).
    /// The node accepts datagrams on ALL of them. By default a reply leaves
    /// by the socket that peer was last heard on (`Peer.rx_fd_index`) so the
    /// source port matches its NAT pinhole. Pinned TX starts at index 0 and can be switched by the owner.
    /// `init` seeds a single socket
    /// (`udp_fds[0]`); `main` registers the rest with `addListenFd`. Only the
    /// first `udp_fd_count` entries are valid.
    udp_fds: [config.MAX_LISTEN_PORTS]sys.fd_t = undefined,
    udp_fd_count: usize = 0,
    /// Optional AF_UNIX control listener (issue #6). When present its datagram
    /// socket is registered level-triggered in `run()` and drained via
    /// `Control.handle()`; the control plane owns the policy-tree storage and the
    /// data plane only reads `active` atomically.
    control: ?*uds.Control = null,
    active: *policy.ActiveTree,
    mode: EgressMode = .raw_direct,
    /// Multi-peer endpoint + crypto registry (per-peer keys, counters, windows).
    registry: *peer.PeerRegistry,
    /// Optional runtime counters (issue #24). Null in unit tests that don't care
    /// about observability; set by `main` so `subnetra status` can read them. Plain
    /// increments are safe under the single-threaded reactor (no atomics).
    counters: ?*stats.Counters = null,
    /// Spoke→hub keepalive (issue #96). `keepalive_ns == 0` disables it (the
    /// default, and the only setting for hub/manual roles); a NATed spoke sets a
    /// non-zero interval so it emits a tiny authenticated keepalive to its single
    /// hub peer, holding the NAT pinhole open and the hub's learned endpoint fresh
    /// with NO external sidecar. Wired by `main` for `role=spoke` only.
    keepalive_ns: u64 = 0,
    /// The hub peer id keepalives are sent to (the spoke's single hub). Only read
    /// when `keepalive_ns > 0`.
    keepalive_peer_id: u32 = 0,
    /// Monotonic-clock deadline (ns) of the next keepalive, armed in `run()`.
    keepalive_due_ns: u64 = 0,
    /// PRNG for keepalive interval jitter when `obfuscate` is on (issue #96 /
    /// stealth). Seeded in `run()` from the system clocks plus an ASLR sample (this
    /// std build has no OS CSPRNG); the comptime default keeps it valid for unit
    /// tests that bypass `run()`. Not security-sensitive — it only de-periodizes
    /// the NAT keepalive cadence.
    keepalive_prng: std.Random.DefaultPrng = std.Random.DefaultPrng.init(0),
    /// Header obfuscation (traffic-analysis countermeasure). When true, every
    /// datagram's 20-byte cleartext header is XOR-masked on egress with a
    /// per-packet pad derived from the link key and the datagram's AEAD tag
    /// (`wire_v1.obfuscateHeader`), and de-masked on ingress by trialing each peer's link
    /// key (`wire_v1.tryDeobfuscate`), so the wire carries no fixed protocol fingerprint;
    /// the spoke keepalive is also de-periodized (`nextKeepaliveDueNs`) so its
    /// cadence is not a fingerprint either. MUST be set identically on every mesh
    /// node (it is not negotiated — Subnetra performs no handshake): a mismatch
    /// makes all traffic fail to de-mask and then fail authentication, i.e. it
    /// fails closed and loudly. Wired by `main` from `config.obfuscate`, which
    /// defaults ON (stealth by default). This mechanism field is inert until
    /// wired, so a node with it off emits/accepts byte-identical v1 datagrams.
    obfuscate: bool = false,
    /// Remaining full-registry trial scans this UDP drain (issue #174). With
    /// obfuscation on, an inbound datagram whose SOURCE endpoint matches no
    /// peer's current endpoint must trial every configured peer's rx link key
    /// (one keyed-Blake2b each) before it can be dropped — an off-path attacker
    /// spoofing arbitrary sources can amplify one cheap junk datagram into
    /// O(MAX_PEERS) keyed hashes on this single-threaded reactor. This budget
    /// caps how many such full scans one `pumpUdpIngress` drain will perform;
    /// it refills at the top of every drain (see `OBFS_SCAN_BUDGET`), so the
    /// steady state is unaffected and only a flood hits the ceiling.
    obfs_scan_budget: u32 = OBFS_SCAN_BUDGET,
    /// True when `tun_fd` was opened with Linux `IFF_VNET_HDR` + `TUNSETOFFLOAD`
    /// so TUN reads/writes carry a 10-byte `VirtioNetHdr` for GSO/GRO batching.
    tun_vnet_hdr: bool = false,
    rx: [BUF_LEN]u8 = undefined,
    tx: [BUF_LEN]u8 = undefined,
    /// Resident Linux `IFF_VNET_HDR` GSO read buffer and TCPv4 GRO write coalescer.
    /// Zero-sized on non-Linux targets (comptime-eliminated).
    vnet_rx: if (builtin.os.tag == .linux) [os.backend.VNET_BUF_LEN]u8 else void align(if (builtin.os.tag == .linux) 4 else 1) = if (builtin.os.tag == .linux) undefined else {},
    vnet_gro: if (builtin.os.tag == .linux) os.backend.VnetGro else void = if (builtin.os.tag == .linux) .{} else {},
    /// Batched UDP datagram I/O (issue #100). Inbound datagrams are drained in
    /// groups with one `recvmmsg`, and relays/forwards are coalesced with one
    /// `sendmmsg` (macOS loops single recvfrom/sendto behind the same surface).
    /// Resident and fixed at startup, so the data plane stays allocation-free. An
    /// inbound datagram is decoded into `tx`, then re-sealed into one of the
    /// batch's own output buffers before forwarding, so the two never alias.
    udp: os.UdpBatch = .{},
    // Match each send result to its destination even when flush groups by fd.
    tx_peers: [os.UdpBatch.N]*peer.Peer = undefined,

    /// Initialize a `Reactor` in place at a stable address so startup avoids
    /// copying the ~140 KiB resident packet buffers by value.
    pub fn initInPlace(
        self: *Reactor,
        tun_fd: sys.fd_t,
        udp_fd: sys.fd_t,
        control: ?*uds.Control,
        active: *policy.ActiveTree,
        registry: *peer.PeerRegistry,
    ) void {
        self.tun_fd = tun_fd;
        self.udp_fds[0] = udp_fd;
        self.udp_fd_count = 1;
        self.control = control;
        self.active = active;
        self.mode = .raw_direct;
        self.registry = registry;
        self.counters = null;
        self.keepalive_ns = 0;
        self.keepalive_peer_id = 0;
        self.keepalive_due_ns = 0;
        self.keepalive_prng = std.Random.DefaultPrng.init(0);
        self.obfuscate = false;
        self.obfs_scan_budget = OBFS_SCAN_BUDGET;
        self.tun_vnet_hdr = false;
        self.udp = .{};
        if (comptime builtin.os.tag == .linux) {
            self.vnet_gro = .{};
        }
    }

    /// Construct a reactor with its FIRST (primary) UDP socket. Additional listen
    /// sockets are appended by `addListenFd` before `run`. Keeping the single-fd
    /// signature lets every existing unit test (and a single-port node) build a
    /// reactor unchanged; `udp_fds[0]` is the primary used for keepalive/relay
    /// cold-start before a peer's arrival socket is learned.
    pub fn init(
        tun_fd: sys.fd_t,
        udp_fd: sys.fd_t,
        control: ?*uds.Control,
        active: *policy.ActiveTree,
        registry: *peer.PeerRegistry,
    ) Reactor {
        var r = Reactor{
            .tun_fd = tun_fd,
            .control = control,
            .active = active,
            .registry = registry,
        };
        r.udp_fds[0] = udp_fd;
        r.udp_fd_count = 1;
        return r;
    }

    /// Register an additional UDP listen socket (multi-port listening). Called by
    /// `main` once per extra `config.listen_ports` entry after `init`. Silently
    /// ignores a fd past `MAX_LISTEN_PORTS` — config validation already caps the
    /// set, so this is only a defensive bound.
    pub fn addListenFd(self: *Reactor, fd: sys.fd_t) void {
        if (self.udp_fd_count >= config.MAX_LISTEN_PORTS) return;
        self.udp_fds[self.udp_fd_count] = fd;
        self.udp_fd_count += 1;
    }

    /// Index of `fd` within the active listen-socket set, or null if it is not a
    /// UDP listen socket (so `run` can dispatch a ready fd to the right pump and
    /// tag ingress with its arrival socket index).
    fn udpIndexOf(self: *const Reactor, fd: sys.fd_t) ?usize {
        var i: usize = 0;
        while (i < self.udp_fd_count) : (i += 1) {
            if (self.udp_fds[i] == fd) return i;
        }
        return null;
    }

    /// Single-threaded readiness loop. Forces TUN/UDP non-blocking, registers
    /// them edge-triggered and the optional control socket level-triggered on the
    /// comptime-selected `os.Poller`, and dispatches each ready fd to its drain
    /// pump. Runs until an unrecoverable poller error. The OS readiness mechanism
    /// (epoll on Linux, poll(2) on macOS) lives behind `os.Poller`; this loop has
    /// no runtime OS branch.
    pub fn run(self: *Reactor) !void {
        try sys.setNonblock(self.tun_fd);
        {
            var fi: usize = 0;
            while (fi < self.udp_fd_count) : (fi += 1) try sys.setNonblock(self.udp_fds[fi]);
        }

        var poller = try os.Poller.init();
        defer poller.deinit();

        try poller.add(self.tun_fd, .edge);
        {
            var fi: usize = 0;
            while (fi < self.udp_fd_count) : (fi += 1) try poller.add(self.udp_fds[fi], .edge);
        }
        // Control socket is level-triggered: handle() processes a bounded number
        // of commands per tick, and the poller re-notifies while datagrams remain.
        if (self.control) |c| try poller.add(c.fd, .level);

        // Seed the keepalive jitter PRNG. This std build exposes no OS CSPRNG, and
        // the value is not security-sensitive (it only de-periodizes the keepalive),
        // so mix the monotonic + wall clocks with a stack-address (ASLR) sample: the
        // result varies per process, avoiding lockstep across nodes.
        var seed_anchor: u8 = 0;
        // Widen the pointer to u64 BEFORE the multiply: on 32-bit targets `usize`
        // (the @intFromPtr result) is u32, which cannot represent the 64-bit
        // golden-ratio constant — the mix must happen in u64 on every target.
        const seed: u64 = monoNs() ^ wallNs() ^ (@as(u64, @intFromPtr(&seed_anchor)) *% 0x9E3779B97F4A7C15);
        self.keepalive_prng = std.Random.DefaultPrng.init(seed);

        // Arm the first keepalive (issue #96). When disabled (keepalive_ns == 0)
        // the poll blocks forever as before — zero timer overhead on the hub.
        if (self.keepalive_ns != 0) self.keepalive_due_ns = self.nextKeepaliveDueNs(monoNs());

        var ready: [16]sys.fd_t = undefined;
        var pending_tun: bool = false;
        var pending_udp_mask: u16 = 0;
        while (true) {
            // Emit a due keepalive, then derive the poll timeout from the next
            // deadline. Driven purely by the poll timeout in this single loop —
            // no threads, no timerfd, no second OS branch (issue #96). When
            // keepalive is disabled (hub), skip the monotonic clock read.
            var timeout_ms: i32 = if (self.keepalive_ns != 0) blk: {
                const now = monoNs();
                if (now >= self.keepalive_due_ns) {
                    self.sendKeepalive();
                    self.keepalive_due_ns = self.nextKeepaliveDueNs(now);
                }
                break :blk self.keepaliveTimeoutMs(now);
            } else -1;
            // If any fd hit its per-tick drain cap, poll non-blockingly so we
            // service control/sibling fds without losing EPOLLET readiness.
            if (pending_tun or pending_udp_mask != 0) timeout_ms = 0;

            const n = try poller.wait(&ready, timeout_ms);
            var i: usize = 0;
            while (i < n) : (i += 1) {
                const fd = ready[i];
                if (fd == self.tun_fd) {
                    pending_tun = true;
                } else if (self.udpIndexOf(fd)) |idx| {
                    pending_udp_mask |= (@as(u16, 1) << @intCast(idx));
                } else if (self.control != null and fd == self.control.?.fd) {
                    self.control.?.handle();
                }
            }
            if (pending_tun) {
                pending_tun = self.pumpTunToUdpBounded(MAX_DRAIN_BATCHES * os.UdpBatch.N);
            }
            if (pending_udp_mask != 0) {
                var fi: usize = 0;
                while (fi < self.udp_fd_count) : (fi += 1) {
                    const bit = @as(u16, 1) << @intCast(fi);
                    if (pending_udp_mask & bit != 0) {
                        if (!self.pumpUdpIngressBounded(self.udp_fds[fi], fi, MAX_DRAIN_BATCHES)) {
                            pending_udp_mask &= ~bit;
                        }
                    }
                }
            }
        }
    }

    /// Milliseconds the poll should block before the next keepalive is due, given
    /// the current monotonic `now_ns`; `-1` (block forever) when keepalive is
    /// disabled. Pure (takes the clock as an argument) so the schedule is
    /// unit-testable without sleeping. Rounds UP so the loop never busy-spins on a
    /// sub-millisecond remainder.
    fn keepaliveTimeoutMs(self: *const Reactor, now_ns: u64) i32 {
        if (self.keepalive_ns == 0) return -1;
        if (now_ns >= self.keepalive_due_ns) return 0;
        const ms = (self.keepalive_due_ns - now_ns + std.time.ns_per_ms - 1) / std.time.ns_per_ms;
        return if (ms > std.math.maxInt(i32)) std.math.maxInt(i32) else @intCast(ms);
    }

    /// Monotonic-clock deadline for the NEXT keepalive given the current `now_ns`.
    /// With obfuscation OFF this is the exact configured interval — deterministic
    /// and easy to reason about on the wire / in a capture. With obfuscation ON the
    /// interval is uniformly randomized within `[keepalive_ns/2, keepalive_ns]` so
    /// an idle spoke's NAT-keepalive carries NO fixed period for a passive observer
    /// to fingerprint, while NEVER exceeding the configured (NAT-safe) interval — it
    /// only ever fires the same or sooner, so the pinhole guarantee is preserved.
    /// The caller guarantees `keepalive_ns != 0` (keepalive enabled).
    fn nextKeepaliveDueNs(self: *Reactor, now_ns: u64) u64 {
        if (!self.obfuscate) return now_ns + self.keepalive_ns;
        const half = self.keepalive_ns / 2;
        return now_ns + half + self.keepalive_prng.random().uintLessThan(u64, half + 1);
    }

    /// Seal and send one keepalive to the configured hub peer (issue #96).
    /// Best-effort: a vanished hub or a transient send error is counted-or-ignored,
    /// never fatal — the next interval simply tries again. Reuses the resident `tx`
    /// buffer (idle between pump dispatches in the single-threaded loop).
    fn sendKeepalive(self: *Reactor) void {
        const hub = self.registry.findById(self.keepalive_peer_id) orelse return;
        const endpoint = hub.endpoint orelse return;
        const wire_len = wire_v1.encodeKeepalive(&hub.tx, self.localKeyId(), &self.tx);
        if (self.obfuscate) wire_v1.obfuscateHeaderState(hub.tx.obfs, self.tx[0..wire_len]);
        // Refresh the same NAT pinhole as data, including pinned spokes.
        if (self.sendTo(self.udp_fds[self.registry.txIndex(hub)], endpoint, self.tx[0..wire_len])) {
            hub.traffic.sent(wire_len, wallNs());
            self.cInc("keepalive_tx");
        }
    }

    inline fn cInc(self: *Reactor, comptime field: []const u8) void {
        if (self.counters) |c| c.inc(field);
    }

    inline fn cAdd(self: *Reactor, comptime field: []const u8, n: u64) void {
        if (self.counters) |c| c.add(field, n);
    }

    /// Drain the TUN fd (locally-originated traffic): read each IP packet, look
    /// up its destination in the policy tree to find the target peer, seal it
    /// with that peer's key, and forward. Packets with no route, a DROP rule, a
    /// LOCAL target (would loop to self), or an unknown target are dropped.
    /// Loops until EAGAIN.
    pub fn pumpTunToUdp(self: *Reactor) void {
        _ = self.pumpTunToUdpBounded(std.math.maxInt(usize));
    }

    fn forwardTunPacket(self: *Reactor, pkt: []const u8) void {
        self.cInc("tun_rx_packets");
        self.cAdd("tun_rx_bytes", @intCast(pkt.len));

        const dst = ipv4Dst(pkt) orelse {
            self.cInc("drop_tun_not_ipv4");
            return; // non-IPv4/malformed -> drop
        };
        const entry = self.active.load().match(dst) orelse {
            self.cInc("drop_tun_no_route");
            return; // no route -> drop
        };
        if (entry.action == .drop or self.registry.role == .routed_hub) {
            self.cInc("drop_tun_drop_rule");
            return;
        }
        if (entry.target == peer.LOCAL_TARGET) {
            self.cInc("drop_tun_local_loop");
            return; // local-origin to local -> drop
        }
        const dst_peer = self.registry.findById(entry.target) orelse {
            self.cInc("drop_tun_unknown_target");
            return; // unknown target
        };
        if (pkt.len > wire_v1.MAX_PLAINTEXT) {
            self.cInc("drop_tun_oversized");
            return; // oversized -> drop
        }
        egress(self.mode, pkt) catch {
            self.cInc("drop_tun_egress_err");
            return; // v2 modes not yet shipped -> drop
        };

        // Seal into the next coalesced egress slot; the flush below pushes the
        // whole drain with one sendmmsg (issue #100). Counters are attributed
        // per slot at flush time (so a short send is still counted honestly).
        self.stageEgress(dst_peer, pkt, TAG_TUN_FWD);
    }

    fn pumpTunToUdpBounded(self: *Reactor, max_packets: usize) bool {
        var count: usize = 0;
        var hit_cap = false;
        if (comptime builtin.os.tag == .linux) {
            if (self.tun_vnet_hdr) {
                const Ctx = struct {
                    r: *Reactor,
                    cnt: *usize,
                    pub fn onPacket(c: *@This(), seg: []const u8) void {
                        c.cnt.* += 1;
                        c.r.forwardTunPacket(seg);
                    }
                };
                var ctx = Ctx{ .r = self, .cnt = &count };
                while (true) {
                    if (count >= max_packets) {
                        hit_cap = true;
                        break;
                    }
                    const raw = os.tunRead(self.tun_fd, &self.vnet_rx) orelse break;
                    os.backend.vnetSplitGso(raw, &self.rx, &ctx);
                }
                self.flushEgress();
                return hit_cap;
            }
        }
        while (true) {
            if (count >= max_packets) {
                hit_cap = true;
                break;
            }
            const pkt = os.tunRead(self.tun_fd, &self.rx) orelse break;
            count += 1;
            self.forwardTunPacket(pkt);
        }
        self.flushEgress();
        return hit_cap;
    }

    /// Drain the UDP socket until EAGAIN. On Linux each `recvmmsg` pulls up to
    /// `UdpBatch.N` datagrams, which are authenticated and routed individually;
    /// egress is coalesced into `sendmmsg` batches.
    pub fn pumpUdpIngress(self: *Reactor, fd: sys.fd_t, fd_index: usize) void {
        _ = self.pumpUdpIngressBounded(fd, fd_index, std.math.maxInt(usize));
    }

    fn pumpUdpIngressBounded(self: *Reactor, fd: sys.fd_t, fd_index: usize, max_batches: usize) bool {
        // Refill the obfuscation full-scan budget (issue #174): each drain may
        // spend at most OBFS_SCAN_BUDGET full-registry key trials on datagrams
        // whose source endpoint matches no peer, capping the unauthenticated CPU
        // an off-path spoofed-source flood can extract from this single thread.
        self.obfs_scan_budget = OBFS_SCAN_BUDGET;
        // Sample the coarse observability wall clock once per drain tick rather
        // than per packet or per recvmmsg iteration.
        var drain_wall_ns: u64 = 0;
        var batches: usize = 0;
        var hit_cap = false;
        while (true) {
            if (batches >= max_batches) {
                hit_cap = true;
                break;
            }
            const got = self.udp.recv(fd);
            if (got == 0) break; // EAGAIN / drained -> done this tick
            if (batches == 0) drain_wall_ns = wallNs();
            batches += 1;
            var i: usize = 0;
            while (i < got) : (i += 1) {
                const dgram = self.udp.datagram(i);
                self.cInc("udp_rx_packets");
                self.cAdd("udp_rx_bytes", @intCast(dgram.len));
                self.processIngressAt(dgram, self.udp.source(i), fd_index, drain_wall_ns);
            }
        }
        if (comptime builtin.os.tag == .linux) {
            if (self.tun_vnet_hdr) {
                const st = self.vnet_gro.flush(self.tun_fd);
                if (st.packets > 0) {
                    self.cAdd("tun_tx_packets", st.packets);
                    self.cAdd("tun_tx_bytes", st.bytes);
                } else if (!st.ok) {
                    self.cInc("drop_udp_send_err");
                }
            }
        }
        self.flushEgress();
        return hit_cap;
    }

    /// Authenticate, anti-replay, inner-source-bind, and route ONE inbound
    /// datagram (`dgram`, received from `src`): deliver to the local TUN, refresh
    /// a keepalive, or stage a relay to another peer. Factored out of the batch
    /// drain in `pumpUdpIngress` so the per-packet security path is identical
    /// whether a batch holds one datagram or `UdpBatch.N` of them.
    fn processIngress(self: *Reactor, dgram: []u8, src: sys.sockaddr.in, fd_index: usize) void {
        self.processIngressAt(dgram, src, fd_index, wallNs());
    }

    fn processIngressAt(self: *Reactor, dgram: []u8, src: sys.sockaddr.in, fd_index: usize, now_wall_ns: u64) void {
        // A known UDP source is only a candidate-key hint, never authority.
        const selected = if (self.obfuscate)
            wire_v1.selectMaskedPeer(self.registry, dgram, src, &self.obfs_scan_budget)
        else
            wire_v1.selectClearPeer(self.registry, dgram);
        const src_peer = selected catch |err| {
            switch (err) {
                error.TooShort => self.cInc("drop_udp_auth_or_invalid"),
                error.UnknownPeer => self.cInc("drop_udp_unknown_peer"),
                error.ScanBudgetExhausted => self.cInc("drop_udp_scan_budget"),
            }
            return;
        };

        const plen = wire_v1.decodeIngress(&src_peer.rx, dgram, &self.tx) orelse {
            self.cInc("drop_udp_auth_or_invalid");
            return;
        };

        // An authenticated, unreplayed keepalive already passed the empty-body
        // check in the codec. It refreshes the return path without TUN delivery.
        if (dgram[1] & wire_v1.FLAG_KEEPALIVE != 0) {
            self.learnReturnPath(src_peer, src, fd_index, now_wall_ns, dgram.len);
            self.cInc("keepalive_rx");
            return;
        }
        const pkt = self.tx[0..plen];

        // Inner-source binding + destination extraction in a single IPv4
        // header validation pass (anti-spoofing).
        const addrs = ipv4SrcDst(pkt) orelse {
            self.cInc("drop_udp_not_ipv4");
            return;
        };
        const isrc = addrs.src;
        if (!self.registry.owns(src_peer, isrc)) {
            self.cInc("drop_udp_spoof");
            return;
        }

        // Endpoint roaming (issue #34): authenticated AND inner-source-checked, so
        // it is genuinely `src_peer`. Learn its current endpoint so replies / hub
        // relays follow a roamed/NATed spoke. Gated on full decode + the spoof
        // check, so a replayed/forged/spoofed packet can never move the endpoint.
        self.learnReturnPath(src_peer, src, fd_index, now_wall_ns, dgram.len);

        const dst = addrs.dst;
        const entry = self.active.load().match(dst) orelse {
            self.cInc("drop_udp_no_route");
            return; // no route -> drop
        };
        if (entry.action == .drop or (self.registry.role == .routed_hub and entry.target == peer.LOCAL_TARGET)) {
            src_peer.traffic.drop_rule +|= 1;
            self.cInc("drop_udp_drop_rule");
            return;
        }

        if (entry.target == peer.LOCAL_TARGET) {
            if (comptime builtin.os.tag == .linux) {
                if (self.tun_vnet_hdr) {
                    const st = self.vnet_gro.push(self.tun_fd, pkt);
                    if (st.packets > 0) {
                        self.cAdd("tun_tx_packets", st.packets);
                        self.cAdd("tun_tx_bytes", st.bytes);
                    }
                    if (!st.ok) self.cInc("drop_udp_send_err");
                    return;
                }
            }
            if (self.writeTun(pkt)) {
                self.cInc("tun_tx_packets");
                self.cAdd("tun_tx_bytes", @intCast(plen));
            } else {
                self.cInc("drop_udp_send_err");
            }
            return;
        }

        // Relay to another peer (hub forwarding) — the double-syscall path #100
        // targets. Sealed into a coalesced egress slot; flushed with one sendmmsg.
        const dst_peer = self.registry.findById(entry.target) orelse {
            self.cInc("drop_udp_unknown_target");
            return; // unknown target
        };
        if (dst_peer.id == src_peer.id) {
            self.cInc("drop_udp_no_reflect");
            return; // no-reflect guard
        }
        if (!self.registry.permitsRelay(src_peer, dst_peer, isrc, dst)) {
            src_peer.traffic.drop_rule +|= 1;
            self.cInc("drop_udp_drop_rule");
            return;
        }
        if (pkt.len > wire_v1.MAX_PLAINTEXT) {
            self.cInc("drop_udp_oversized");
            return;
        }
        self.stageEgress(dst_peer, pkt, TAG_RELAY);
    }

    /// Egress slot category for honest counter attribution at flush time:
    /// a locally-originated forward (`TAG_TUN_FWD`) bumps `udp_tx_*`, a relayed
    /// hub forward (`TAG_RELAY`) bumps `relay_*`; a short send bumps the matching
    /// `drop_*_send_err`.
    const TAG_TUN_FWD: u8 = 0;
    const TAG_RELAY: u8 = 1;

    /// Seal `pkt` for `dst_peer` straight into the next coalesced egress slot
    /// (issue #100). Flushes first if the batch is full, so a long drain still
    /// bounds the staged set at `UdpBatch.N`. The actual transmission and counter
    /// attribution happen in `flushEgress`.
    fn stageEgress(self: *Reactor, dst_peer: *peer.Peer, pkt: []const u8, comptime tag: u8) void {
        const endpoint = dst_peer.endpoint orelse {
            self.cInc(if (tag == TAG_RELAY) "drop_udp_no_endpoint" else "drop_tun_no_endpoint");
            return;
        };
        if (self.udp.isFull()) self.flushEgress();
        const buf = self.udp.nextOutBuf();
        const wire_len = wire_v1.encodeEgress(&dst_peer.tx, self.localKeyId(), pkt, buf);
        // Mask the cleartext header before it leaves the box so the wire shows no
        // fixed protocol fingerprint; the de-mask key is this link's tx key, which
        // the receiver mirrors as its rx key for us.
        if (self.obfuscate) wire_v1.obfuscateHeaderState(dst_peer.tx.obfs, buf[0..wire_len]);
        // Follow the learned return path unless the spoke pins primary TX.
        self.tx_peers[self.udp.pending()] = dst_peer;
        self.udp.commitOut(wire_len, endpoint, self.udp_fds[self.registry.txIndex(dst_peer)], tag);
    }

    /// Transmit all staged datagrams with one `sendmmsg` (macOS: a `sendto` loop)
    /// and attribute per-slot counters. `flush` returns how many leading
    /// datagrams the kernel accepted; the rest (if any) are counted as send
    /// errors, matching the old per-packet `sendTo` accounting.
    fn flushEgress(self: *Reactor) void {
        const n = self.udp.pending();
        if (n == 0) return;
        _ = self.udp.flush();
        const now = wallNs();
        var i: usize = 0;
        while (i < n) : (i += 1) {
            const ok = self.udp.wasSent(i);
            if (ok) self.tx_peers[i].traffic.sent(self.udp.lenAt(i), now);
            if (self.udp.tagAt(i) == TAG_RELAY) {
                if (ok) {
                    self.cInc("relay_packets");
                    self.cAdd("relay_bytes", self.udp.lenAt(i));
                } else self.cInc("drop_udp_send_err");
            } else {
                if (ok) {
                    self.cInc("udp_tx_packets");
                    self.cAdd("udp_tx_bytes", self.udp.lenAt(i));
                } else self.cInc("drop_tun_send_err");
            }
        }
    }

    /// Send `buf` to `endpoint` out the given local socket `fd`. Returns true if
    /// the datagram was handed to the kernel without error, false otherwise (so
    /// the caller can count send errors honestly rather than assuming success).
    /// Used for the single-shot keepalive (issue #96); bulk data egress is
    /// coalesced via `flushEgress`.
    fn sendTo(self: *Reactor, fd: sys.fd_t, endpoint: sys.sockaddr.in, buf: []const u8) bool {
        _ = self;
        var ep = endpoint;
        while (true) {
            const rc = sys.sendto(
                fd,
                buf.ptr,
                buf.len,
                0,
                @ptrCast(&ep),
                @sizeOf(sys.sockaddr.in),
            );
            if (sys.errno(rc) == .INTR) continue;
            return sys.errno(rc) == .SUCCESS;
        }
    }

    /// Write `buf` (a bare IP packet) to the local TUN. Returns true on success,
    /// false on a write error (counted by the caller). The backend handles any
    /// platform framing (e.g. macOS utun's 4-byte address-family prefix).
    fn writeTun(self: *Reactor, buf: []const u8) bool {
        return os.tunWrite(self.tun_fd, buf);
    }

    /// This node's own mesh id as the egress `key_id` selector (issue #34). The
    /// id is validated to fit `u16` at config/registry load (`PeerRegistry.add`),
    /// so the narrowing cast never loses information.
    inline fn localKeyId(self: *Reactor) u16 {
        return @intCast(self.registry.local_id);
    }

    /// Learn the remote address and the local arrival socket together, after
    /// auth + replay checks and either a source-checked packet or a valid empty
    /// keepalive. Preserve the local port on egress for NAT. Neither field is
    /// written back to config.
    fn learnReturnPath(self: *Reactor, p: *peer.Peer, src: sys.sockaddr.in, fd_index: usize, now_wall_ns: u64, bytes: usize) void {
        p.traffic.rx_packets +|= 1;
        p.traffic.rx_bytes +|= bytes;
        p.last_seen_wall_ns = now_wall_ns;
        p.rx_fd_index = fd_index;
        if (p.endpoint) |old| {
            if (old.addr == src.addr and old.port == src.port) return;
            p.traffic.endpoint_changes +|= 1;
        }
        self.registry.learnEndpoint(p, src);
        self.cInc("udp_endpoint_learned");
    }
};

/// Wall-clock nanoseconds for the observability-only `last_seen_wall_ns` field.
/// REALTIME (not MONOTONIC) so `subnetra status` shows a human-meaningful instant;
/// it is subject to NTP/clock jumps and MUST NOT drive any protocol logic. On a
/// supported host this is sampled once per batch.
fn wallNs() u64 {
    var ts: sys.timespec = undefined;
    const clk = if (builtin.os.tag == .linux) std.os.linux.CLOCK.REALTIME_COARSE else sys.CLOCK.REALTIME;
    if (sys.errno(sys.clock_gettime(clk, &ts)) != .SUCCESS) return 0;
    if (ts.sec < 0) return 0;
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

/// Monotonic nanoseconds for keepalive scheduling (issue #96). Unlike `wallNs`
/// (REALTIME, observability) this MUST work on every platform the
/// reactor runs on, including macOS spokes, because it drives a real timer; it is
/// also immune to wall-clock steps. Returns 0 only on an impossible clock failure,
/// which at worst makes one keepalive fire early.
fn monoNs() u64 {
    var ts: sys.timespec = undefined;
    if (sys.errno(sys.clock_gettime(sys.CLOCK.MONOTONIC, &ts)) != .SUCCESS) return 0;
    if (ts.sec < 0) return 0;
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

test "egress: v1 raw_direct works, v2 modes return NotImplemented" {
    try egress(.raw_direct, &.{});
    try std.testing.expectError(EgressError.NotImplemented, egress(.kcp_arq, &.{}));
    try std.testing.expectError(EgressError.NotImplemented, egress(.fec_xor, &.{}));
    try std.testing.expectEqual(@as(u16, 1452), mtuFor(.raw_direct));
}

test "keepalive: keepaliveTimeoutMs reflects the schedule (issue #96)" {
    var reg = peer.PeerRegistry.init(1);
    var tree = policy.PolicyTree{ .entries = &.{} };
    var active = policy.ActiveTree.init(&tree);
    var r = Reactor.init(-1, -1, null, &active, &reg);

    // Disabled -> block forever.
    r.keepalive_ns = 0;
    try std.testing.expectEqual(@as(i32, -1), r.keepaliveTimeoutMs(0));
    try std.testing.expectEqual(@as(i32, -1), r.keepaliveTimeoutMs(999));

    // Enabled, due in the future -> milliseconds remaining.
    r.keepalive_ns = 20 * std.time.ns_per_s;
    r.keepalive_due_ns = 1000 * std.time.ns_per_ms; // due at t=1000ms
    try std.testing.expectEqual(@as(i32, 1000), r.keepaliveTimeoutMs(0));
    try std.testing.expectEqual(@as(i32, 500), r.keepaliveTimeoutMs(500 * std.time.ns_per_ms));

    // Due now / overdue -> 0 (fire immediately, never negative).
    try std.testing.expectEqual(@as(i32, 0), r.keepaliveTimeoutMs(1000 * std.time.ns_per_ms));
    try std.testing.expectEqual(@as(i32, 0), r.keepaliveTimeoutMs(5000 * std.time.ns_per_ms));

    // A sub-millisecond remainder rounds UP so the loop never busy-spins on it.
    r.keepalive_due_ns = 1; // 1 ns from t=0
    try std.testing.expectEqual(@as(i32, 1), r.keepaliveTimeoutMs(0));
}

test "keepalive: obfuscation randomizes the interval within [half, full] (NAT-safe)" {
    var reg = peer.PeerRegistry.init(1);
    var tree = policy.PolicyTree{ .entries = &.{} };
    var active = policy.ActiveTree.init(&tree);
    var r = Reactor.init(-1, -1, null, &active, &reg);
    r.keepalive_ns = 20 * std.time.ns_per_s;

    // Obfuscation off: the schedule is exactly the configured interval.
    r.obfuscate = false;
    try std.testing.expectEqual(@as(u64, 1000 + 20 * std.time.ns_per_s), r.nextKeepaliveDueNs(1000));

    // Obfuscation on: every draw lands in [now+half, now+full] and never overshoots
    // the configured (NAT-safe) ceiling. Over many draws we must also see it fire
    // before the full interval (i.e. jitter is actually applied).
    r.obfuscate = true;
    const half = r.keepalive_ns / 2;
    var saw_below_full = false;
    var k: usize = 0;
    while (k < 2000) : (k += 1) {
        const due = r.nextKeepaliveDueNs(1000);
        try std.testing.expect(due >= 1000 + half);
        try std.testing.expect(due <= 1000 + r.keepalive_ns);
        if (due < 1000 + r.keepalive_ns) saw_below_full = true;
    }
    try std.testing.expect(saw_below_full);
}

// ---- Live-socket pump tests (Linux only; skip elsewhere / on permission gaps) ----

// Live-socket pump tests are Linux-gated: they assume synchronous loopback
// delivery (a Linux behaviour) so a datagram is readable immediately after
// sendto. macOS defers loopback delivery, so these would need explicit poll
// readiness; the production reactor never races (epoll/poll drive readiness).
// macOS data-plane behaviour is certified by the manual acceptance runbook
// (docs/macos-spoke-acceptance.md, issue #79) per the RFC.
fn makeUdpLoopback() !sys.fd_t {
    const fd = sys.socket(sys.AF.INET, sys.SOCK.DGRAM, 0, true, false) catch return error.SkipZigTest;
    var addr = sys.sockaddr.in{ .family = sys.AF.INET, .port = 0, .addr = 0x0100007f }; // 127.0.0.1:0
    if (sys.errno(sys.bind(fd, @ptrCast(&addr), @sizeOf(sys.sockaddr.in))) != .SUCCESS) {
        _ = sys.close(fd);
        return error.SkipZigTest;
    }
    return fd;
}

fn addrOf(fd: sys.fd_t) !sys.sockaddr.in {
    var a: sys.sockaddr.in = undefined;
    var l: sys.socklen_t = @sizeOf(sys.sockaddr.in);
    if (sys.errno(sys.getsockname(fd, @ptrCast(&a), &l)) != .SUCCESS) return error.SkipZigTest;
    return a;
}

fn ipPkt(src: [4]u8, dst: [4]u8) [28]u8 {
    var p = @as([28]u8, @splat(0));
    p[0] = 0x45; // IPv4, IHL=5
    p[3] = 28; // total length
    p[8] = 64; // TTL
    @memcpy(p[12..16], &src);
    @memcpy(p[16..20], &dst);
    return p;
}

const ANY_SRC = policy.Cidr{ .network = 0, .prefix = 0 };
const TEST_EPOCH: u64 = 1_700_000_000_000_000_000;

/// A synthetic UDP endpoint (127.0.0.1:`port`) used as a peer's *stale* configured
/// endpoint, so endpoint relearning (issue #34) is observable as a change away
/// from it. `port` is chosen below the ephemeral range so it never aliases a
/// loopback test socket.
fn fakeAddr(port: u16) sys.sockaddr.in {
    return .{ .family = sys.AF.INET, .port = std.mem.nativeToBig(u16, port), .addr = 0x0100007f };
}

fn sameEndpoint(endpoint: ?sys.sockaddr.in, b: sys.sockaddr.in) bool {
    const a = endpoint orelse return false;
    return a.addr == b.addr and a.port == b.port;
}

test "return path changes only for source-checked data or an empty keepalive" {
    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x73));
    const seed = fakeAddr(2000);
    const moved = fakeAddr(2001);
    const other = fakeAddr(2002);
    const link = crypto.deriveLinkKey(psk, 2, 1);
    const bound = try policy.parseCidr("10.0.0.2/32");
    const spoof = ipPkt(.{ 10, 0, 0, 9 }, .{ 10, 0, 0, 1 });

    for ([_]bool{ false, true }) |masked| {
        var registry = peer.PeerRegistry.init(1);
        const p = try registry.add(psk, 2, seed, bound, TEST_EPOCH);
        var tree = policy.PolicyTree{ .entries = &.{} };
        var active = policy.ActiveTree.init(&tree);
        var r = Reactor.init(-1, -1, null, &active, &registry);
        r.obfuscate = masked;
        var counters: stats.Counters = .{};
        r.counters = &counters;
        var tx = crypto.TxSession.init(link, TEST_EPOCH);
        var wire: [wire_v1.MAX_WIRE]u8 = undefined;

        const n = wire_v1.encodeEgress(&tx, 2, &spoof, &wire);
        if (masked) wire_v1.obfuscateHeader(link, wire[0..n]);
        r.processIngress(wire[0..n], moved, 1);
        try std.testing.expectEqual(@as(u64, 1), counters.drop_udp_spoof);
        try std.testing.expect(sameEndpoint(p.endpoint, seed));
        try std.testing.expectEqual(@as(usize, 0), p.rx_fd_index);

        const bad = wire_v1.encodeEgress(&tx, 2, &spoof, &wire);
        wire[1] = wire_v1.FLAG_KEEPALIVE; // not a v1 keepalive: body is not empty
        if (masked) wire_v1.obfuscateHeader(link, wire[0..bad]);
        r.processIngress(wire[0..bad], moved, 1);
        try std.testing.expectEqual(@as(u64, 1), counters.drop_udp_auth_or_invalid);
        try std.testing.expectEqual(@as(u64, 0), counters.keepalive_rx);
        try std.testing.expect(sameEndpoint(p.endpoint, seed));

        const ka = wire_v1.encodeKeepalive(&tx, 2, &wire);
        if (masked) wire_v1.obfuscateHeader(link, wire[0..ka]);
        var duplicate: [wire_v1.MAX_WIRE]u8 = undefined;
        @memcpy(duplicate[0..ka], wire[0..ka]);
        r.processIngress(wire[0..ka], moved, 1);
        r.processIngress(duplicate[0..ka], other, 0);
        try std.testing.expectEqual(@as(u64, 1), counters.keepalive_rx);
        try std.testing.expectEqual(@as(u64, 2), counters.drop_udp_auth_or_invalid);
        try std.testing.expectEqual(@as(u64, 0), counters.tun_tx_packets);
        try std.testing.expectEqual(@as(u64, 1), counters.udp_endpoint_learned);
        try std.testing.expect(sameEndpoint(p.endpoint, moved));
        try std.testing.expectEqual(@as(usize, 1), p.rx_fd_index);
        try std.testing.expectEqual(1, registry.txIndex(p));
        registry.pin_spoke_tx = true;
        try std.testing.expectEqual(0, registry.txIndex(p));
        try std.testing.expectEqual(1, p.traffic.rx_packets);
        try std.testing.expectEqual(ka, p.traffic.rx_bytes);
        try std.testing.expectEqual(1, p.traffic.endpoint_changes);
        try std.testing.expect(p.last_seen_wall_ns > 0);
    }
}

test "routed ingress learns only from an assigned LAN and rejects a wrong next hop" {
    var reg = peer.PeerRegistry.init(1);
    reg.role = .routed_hub;
    const p = try reg.add(@splat(1), 2, null, try policy.parseCidr("10.70.0.2/32"), TEST_EPOCH);
    _ = try reg.add(@splat(2), 3, null, try policy.parseCidr("10.70.0.3/32"), TEST_EPOCH);
    reg.lans.ends[1] = 1;
    reg.lans.ends[2] = 2;
    reg.lans.pool[0] = try policy.parseCidr("192.168.10.0/24");
    reg.lans.pool[1] = try policy.parseCidr("192.168.20.0/24");
    reg.lans.groups[0].set(1);
    const routes = [_]policy.PolicyEntry{.{
        .src = try policy.parseCidr("0.0.0.0/0"),
        .dst = try policy.parseCidr("192.168.30.0/24"),
        .action = .forward,
        .target = 3,
    }};
    const tree = policy.PolicyTree{ .entries = &routes };
    var active = policy.ActiveTree.init(&tree);
    var r = Reactor.init(-1, -1, null, &active, &reg);
    var counters: stats.Counters = .{};
    r.counters = &counters;
    var tx = crypto.TxSession.init(p.rx.link_key, TEST_EPOCH);
    var wire: [wire_v1.MAX_WIRE]u8 = undefined;
    for ([_]u8{ 10, 20 }, 0..) |lan, i| {
        const pkt = ipPkt(.{ 192, 168, lan, 1 }, .{ 192, 168, 30, 2 });
        const n = wire_v1.encodeEgress(&tx, 2, &pkt, &wire);
        r.processIngress(wire[0..n], fakeAddr(@intCast(3000 + i)), i);
    }
    try std.testing.expectEqual(1, counters.drop_udp_drop_rule);
    try std.testing.expectEqual(1, p.traffic.drop_rule);
    try std.testing.expectEqual(0, reg.findById(3).?.traffic.drop_rule);
    try std.testing.expectEqual(1, p.traffic.rx_packets);
    try std.testing.expectEqual(1, counters.drop_udp_spoof);
    try std.testing.expectEqual(0, counters.relay_packets);
    try std.testing.expect(sameEndpoint(p.endpoint, fakeAddr(3000)));
    try std.testing.expectEqual(0, p.rx_fd_index);
}

test "a pending hub link drops without sealing or buffering packets" {
    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x74));
    var registry = peer.PeerRegistry.init(1);
    const pending = try registry.add(psk, 2, null, try policy.parseCidr("10.0.0.2/32"), TEST_EPOCH);
    const other = try registry.add(@as([crypto.KEY_LEN]u8, @splat(0x75)), 3, null, try policy.parseCidr("10.0.0.3/32"), TEST_EPOCH);
    try std.testing.expect(registry.findByAddr(0, 0) == null);
    var tree = policy.PolicyTree{ .entries = &.{} };
    var active = policy.ActiveTree.init(&tree);
    var r = Reactor.init(-1, -1, null, &active, &registry);
    var counters: stats.Counters = .{};
    r.counters = &counters;
    const pkt = ipPkt(.{ 10, 0, 0, 1 }, .{ 10, 0, 0, 2 });
    r.stageEgress(pending, &pkt, Reactor.TAG_TUN_FWD);
    r.stageEgress(pending, &pkt, Reactor.TAG_RELAY);
    try std.testing.expectEqual(@as(usize, 0), r.udp.pending());
    try std.testing.expectEqual(@as(u64, 1), pending.tx.counter.value);
    try std.testing.expectEqual(@as(u64, 1), counters.drop_tun_no_endpoint);
    try std.testing.expectEqual(@as(u64, 1), counters.drop_udp_no_endpoint);

    var wire: [wire_v1.MAX_WIRE]u8 = undefined;
    var bad = crypto.TxSession.init(other.rx.link_key, TEST_EPOCH);
    const invalid = wire_v1.encodeKeepalive(&bad, 2, &wire);
    r.processIngress(wire[0..invalid], fakeAddr(2000), 0);
    try std.testing.expectEqual(@as(u64, 1), counters.drop_udp_auth_or_invalid);
    try std.testing.expect(pending.endpoint == null and other.endpoint == null);

    var tx = crypto.TxSession.init(pending.rx.link_key, TEST_EPOCH);
    const data = ipPkt(.{ 10, 0, 0, 2 }, .{ 10, 0, 0, 1 });
    const n = wire_v1.encodeEgress(&tx, 2, &data, &wire);
    r.processIngress(wire[0..n], fakeAddr(2001), 0);
    try std.testing.expect(sameEndpoint(pending.endpoint, fakeAddr(2001)));
    r.stageEgress(pending, &pkt, Reactor.TAG_TUN_FWD);
    try std.testing.expectEqual(@as(usize, 1), r.udp.pending());
    try std.testing.expect(other.endpoint == null);
}

test "pump: TUN->UDP seals to the policy-selected peer" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x33));

    // tun side: a pipe whose read end the reactor drains.
    const pipe_fds = sys.pipeNonblock() catch return error.SkipZigTest;
    defer _ = sys.close(pipe_fds[0]);
    defer _ = sys.close(pipe_fds[1]);

    const udp_hub = try makeUdpLoopback(); // reactor's udp_fd (local id 1)
    defer _ = sys.close(udp_hub);
    const udp_a = try makeUdpLoopback(); // peer A (id 2)
    defer _ = sys.close(udp_a);

    var reg = peer.PeerRegistry.init(1);
    _ = try reg.add(psk, 2, try addrOf(udp_a), ANY_SRC, TEST_EPOCH);

    // Route 10.0.0.2 -> peer 2.
    const entries = [_]policy.PolicyEntry{.{
        .src = try policy.parseCidr("0.0.0.0/0"),
        .dst = try policy.parseCidr("10.0.0.2/32"),
        .action = .forward,
        .target = 2,
    }};
    var tree = policy.PolicyTree{ .entries = &entries };
    var active = policy.ActiveTree.init(&tree);

    var r = Reactor.init(pipe_fds[0], udp_hub, null, &active, &reg);
    var ctr = stats.Counters{};
    r.counters = &ctr;

    const ip_pkt = ipPkt(.{ 10, 0, 0, 1 }, .{ 10, 0, 0, 2 });
    _ = sys.write(pipe_fds[1], &ip_pkt, ip_pkt.len);

    r.pumpTunToUdp();

    // Issue #24: a forwarded packet bumps the rx-from-tun and tx-to-udp counters.
    try std.testing.expectEqual(@as(u64, 1), ctr.tun_rx_packets);
    try std.testing.expectEqual(@as(u64, 1), ctr.udp_tx_packets);
    try std.testing.expect(ctr.udp_tx_bytes > 0);

    var buf: [wire_v1.MAX_WIRE]u8 = undefined;
    const rc = sys.recvfrom(udp_a, &buf, buf.len, 0, null, null);
    try std.testing.expect(sys.errno(rc) == .SUCCESS);

    // Peer A decodes with its rx key for traffic from the hub: derive(psk, 1, 2).
    const a_rx_key = crypto.deriveLinkKey(psk, 1, 2);
    var a_rx = crypto.RxSession.init(a_rx_key);
    var out: [wire_v1.MAX_PLAINTEXT]u8 = undefined;
    const plen = wire_v1.decodeIngress(&a_rx, buf[0..@intCast(rc)], &out) orelse return error.UnexpectedDrop;
    try std.testing.expectEqualSlices(u8, &ip_pkt, out[0..plen]);

    // A packet whose destination has no route is dropped (no default peer).
    const no_route = ipPkt(.{ 10, 0, 0, 1 }, .{ 10, 0, 0, 9 });
    _ = sys.write(pipe_fds[1], &no_route, no_route.len);
    r.pumpTunToUdp();
    const rc2 = sys.recvfrom(udp_a, &buf, buf.len, 0, null, null);
    try std.testing.expect(sys.errno(rc2) == .AGAIN);
    // The no-route packet was read but dropped: the drop counter records it.
    try std.testing.expectEqual(@as(u64, 2), ctr.tun_rx_packets);
    try std.testing.expectEqual(@as(u64, 1), ctr.drop_tun_no_route);
}

test "pump: obfuscated ingress trial-selects the sender, de-masks, and delivers (header obfuscation)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x33));

    // The reactor delivers LOCAL packets to its TUN; here the TUN is a pipe whose
    // read end the test inspects.
    const pipe_fds = sys.pipeNonblock() catch return error.SkipZigTest;
    defer _ = sys.close(pipe_fds[0]);
    defer _ = sys.close(pipe_fds[1]);

    const udp_hub = try makeUdpLoopback(); // reactor's udp_fd (local id 1)
    defer _ = sys.close(udp_hub);
    const udp_a = try makeUdpLoopback(); // spoke A (id 2)
    defer _ = sys.close(udp_a);

    const hub_addr = try addrOf(udp_hub);

    var reg = peer.PeerRegistry.init(1);
    _ = try reg.add(psk, 2, try addrOf(udp_a), try policy.parseCidr("10.0.0.2/32"), TEST_EPOCH);
    // A second peer (id 3) so the trial has more than one candidate key to reject.
    _ = try reg.add(psk, 3, fakeAddr(40003), try policy.parseCidr("10.0.0.3/32"), TEST_EPOCH);

    // Inner dst 10.0.0.1 is the hub's own TUN address (LOCAL delivery).
    const entries = [_]policy.PolicyEntry{.{
        .src = try policy.parseCidr("0.0.0.0/0"),
        .dst = try policy.parseCidr("10.0.0.1/32"),
        .action = .forward,
        .target = peer.LOCAL_TARGET,
    }};
    var tree = policy.PolicyTree{ .entries = &entries };
    var active = policy.ActiveTree.init(&tree);

    var r = Reactor.init(pipe_fds[1], udp_hub, null, &active, &reg);
    var ctr = stats.Counters{};
    r.counters = &ctr;
    r.obfuscate = true; // the node under test runs with header obfuscation enabled

    const a_tx_key = crypto.deriveLinkKey(psk, 2, 1); // spoke A -> hub direction
    var a_tx = crypto.TxSession.init(a_tx_key, TEST_EPOCH);
    const legit = ipPkt(.{ 10, 0, 0, 2 }, .{ 10, 0, 0, 1 });
    var wire: [wire_v1.MAX_WIRE]u8 = undefined;
    var buf: [wire_v1.MAX_PLAINTEXT]u8 = undefined;

    // A obfuscates its datagram exactly as an obfuscation-enabled spoke would.
    const wl = wire_v1.encodeEgress(&a_tx, 2, &legit, &wire);
    wire_v1.obfuscateHeader(a_tx_key, wire[0..wl]);
    _ = sys.sendto(udp_a, &wire, wl, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);

    // The hub trial-de-masked the header (against peers 2 and 3), selected peer 2,
    // authenticated, and delivered the inner packet to its TUN.
    const rc = sys.read(pipe_fds[0], &buf, buf.len);
    try std.testing.expect(sys.errno(rc) == .SUCCESS);
    try std.testing.expectEqualSlices(u8, &legit, buf[0..@intCast(rc)]);

    // A NON-obfuscated datagram is unintelligible to an obfuscation-enabled hub:
    // its cleartext header, treated as masked, de-masks to garbage that matches no
    // peer, so it is dropped and never reaches the TUN.
    var a_tx2 = crypto.TxSession.init(a_tx_key, TEST_EPOCH);
    a_tx2.counter.value = 9; // a fresh, unseen seq
    const wl_plain = wire_v1.encodeEgress(&a_tx2, 2, &legit, &wire);
    _ = sys.sendto(udp_a, &wire, wl_plain, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    try std.testing.expect(sys.errno(sys.read(pipe_fds[0], &buf, buf.len)) == .AGAIN);
    try std.testing.expectEqual(@as(u64, 1), ctr.drop_udp_unknown_peer);

    // A runt (too short to hold an obfuscated header + tag) is the ONLY drop an
    // outsider can push into auth_or_invalid once the selector is masked — every
    // full-length unmatched datagram lands in unknown_peer (above). This mirrors
    // the active-probe integration scenario so both layers assert the same taxonomy.
    const runt = [_]u8{ 1, 0, 2 };
    _ = sys.sendto(udp_a, &runt, runt.len, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    try std.testing.expect(sys.errno(sys.read(pipe_fds[0], &buf, buf.len)) == .AGAIN);
    try std.testing.expectEqual(@as(u64, 1), ctr.drop_udp_auth_or_invalid);
}

test "pump: obfuscated ingress fast path preserves the scan budget and roaming spends it (issue #174)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x35));

    const pipe_fds = sys.pipeNonblock() catch return error.SkipZigTest;
    defer _ = sys.close(pipe_fds[0]);
    defer _ = sys.close(pipe_fds[1]);

    const udp_hub = try makeUdpLoopback(); // reactor's udp_fd (local id 1)
    defer _ = sys.close(udp_hub);
    const udp_a = try makeUdpLoopback(); // spoke A (id 2), at its REGISTERED endpoint
    defer _ = sys.close(udp_a);
    const udp_roam = try makeUdpLoopback(); // spoke A again, from an UNKNOWN endpoint (roamed)
    defer _ = sys.close(udp_roam);
    const udp_junk = try makeUdpLoopback(); // off-path junk source (never registered)
    defer _ = sys.close(udp_junk);

    const hub_addr = try addrOf(udp_hub);

    var reg = peer.PeerRegistry.init(1);
    _ = try reg.add(psk, 2, try addrOf(udp_a), try policy.parseCidr("10.0.0.2/32"), TEST_EPOCH);
    _ = try reg.add(psk, 3, fakeAddr(40003), try policy.parseCidr("10.0.0.3/32"), TEST_EPOCH);

    const entries = [_]policy.PolicyEntry{.{
        .src = try policy.parseCidr("0.0.0.0/0"),
        .dst = try policy.parseCidr("10.0.0.1/32"),
        .action = .forward,
        .target = peer.LOCAL_TARGET,
    }};
    var tree = policy.PolicyTree{ .entries = &entries };
    var active = policy.ActiveTree.init(&tree);

    var r = Reactor.init(pipe_fds[1], udp_hub, null, &active, &reg);
    var ctr = stats.Counters{};
    r.counters = &ctr;
    r.obfuscate = true;

    const a_tx_key = crypto.deriveLinkKey(psk, 2, 1); // spoke A -> hub direction
    var a_tx = crypto.TxSession.init(a_tx_key, TEST_EPOCH);
    const legit = ipPkt(.{ 10, 0, 0, 2 }, .{ 10, 0, 0, 1 });
    var wire: [wire_v1.MAX_WIRE]u8 = undefined;
    var buf: [wire_v1.MAX_PLAINTEXT]u8 = undefined;

    // 1. Steady state: A sends from its registered endpoint. The source-endpoint
    //    fast path resolves it with ONE keyed trial — the full-scan budget is
    //    untouched and the packet is delivered.
    var wl = wire_v1.encodeEgress(&a_tx, 2, &legit, &wire);
    wire_v1.obfuscateHeader(a_tx_key, wire[0..wl]);
    _ = sys.sendto(udp_a, &wire, wl, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    try std.testing.expect(sys.errno(sys.read(pipe_fds[0], &buf, buf.len)) == .SUCCESS);
    try std.testing.expectEqual(OBFS_SCAN_BUDGET, r.obfs_scan_budget); // no scan slot spent

    // 2. Roaming: A sends from an endpoint no peer currently owns. The fast path
    //    misses, ONE budgeted full scan resolves it, the packet is delivered, and
    //    the new endpoint is learned back onto the fast path.
    wl = wire_v1.encodeEgress(&a_tx, 2, &legit, &wire);
    wire_v1.obfuscateHeader(a_tx_key, wire[0..wl]);
    _ = sys.sendto(udp_roam, &wire, wl, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    try std.testing.expect(sys.errno(sys.read(pipe_fds[0], &buf, buf.len)) == .SUCCESS);
    try std.testing.expectEqual(OBFS_SCAN_BUDGET - 1, r.obfs_scan_budget); // exactly one scan slot spent
    try std.testing.expect(sameEndpoint(reg.findById(2).?.endpoint, try addrOf(udp_roam)));

    // 3. Post-roam steady state: the next datagram from the roamed endpoint rides
    //    the fast path again (the drain-refilled budget stays full).
    wl = wire_v1.encodeEgress(&a_tx, 2, &legit, &wire);
    wire_v1.obfuscateHeader(a_tx_key, wire[0..wl]);
    _ = sys.sendto(udp_roam, &wire, wl, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    try std.testing.expect(sys.errno(sys.read(pipe_fds[0], &buf, buf.len)) == .SUCCESS);
    try std.testing.expectEqual(OBFS_SCAN_BUDGET, r.obfs_scan_budget);

    // 4. Off-path flood: unknown-source junk that no peer's key claims. One drain
    //    performs at most OBFS_SCAN_BUDGET full scans (each dropped unknown_peer);
    //    everything past the budget is dropped WITHOUT any keyed trials
    //    (drop_udp_scan_budget) — the amplification is capped per drain.
    var junk: [wire_v1.HEADER_LEN + crypto.TAG_LEN]u8 = undefined;
    for (&junk, 0..) |*b, i| b.* = @intCast((i *% 131 +% 7) & 0xff);
    const extra = 3;
    var n: usize = 0;
    while (n < OBFS_SCAN_BUDGET + extra) : (n += 1) {
        _ = sys.sendto(udp_junk, &junk, junk.len, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    }
    r.pumpUdpIngress(r.udp_fds[0], 0);
    try std.testing.expect(sys.errno(sys.read(pipe_fds[0], &buf, buf.len)) == .AGAIN);
    try std.testing.expectEqual(@as(u64, OBFS_SCAN_BUDGET), ctr.drop_udp_unknown_peer);
    try std.testing.expectEqual(@as(u64, extra), ctr.drop_udp_scan_budget);
    try std.testing.expectEqual(@as(u32, 0), r.obfs_scan_budget);

    // 5. The budget refills next drain: A (still at the roamed endpoint) is not
    //    locked out by the earlier flood — it delivers via the fast path anyway.
    wl = wire_v1.encodeEgress(&a_tx, 2, &legit, &wire);
    wire_v1.obfuscateHeader(a_tx_key, wire[0..wl]);
    _ = sys.sendto(udp_roam, &wire, wl, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    try std.testing.expect(sys.errno(sys.read(pipe_fds[0], &buf, buf.len)) == .SUCCESS);
    try std.testing.expectEqual(OBFS_SCAN_BUDGET, r.obfs_scan_budget);
}

test "pump: relay A -> hub -> B routes by policy target, no-reflect holds" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x44));

    const udp_hub = try makeUdpLoopback(); // reactor (local id 1)
    defer _ = sys.close(udp_hub);
    const udp_a = try makeUdpLoopback(); // spoke A (id 2)
    defer _ = sys.close(udp_a);
    const udp_b = try makeUdpLoopback(); // spoke B (id 3)
    defer _ = sys.close(udp_b);

    const hub_addr = try addrOf(udp_hub);

    var reg = peer.PeerRegistry.init(1);
    _ = try reg.add(psk, 2, try addrOf(udp_a), try policy.parseCidr("10.0.0.2/32"), TEST_EPOCH);
    _ = try reg.add(psk, 3, try addrOf(udp_b), try policy.parseCidr("10.0.0.3/32"), TEST_EPOCH);

    // 10.0.0.3 relays to peer 3; 10.0.0.2 would reflect back to the source.
    const entries = [_]policy.PolicyEntry{
        .{ .src = try policy.parseCidr("0.0.0.0/0"), .dst = try policy.parseCidr("10.0.0.3/32"), .action = .forward, .target = 3 },
        .{ .src = try policy.parseCidr("0.0.0.0/0"), .dst = try policy.parseCidr("10.0.0.2/32"), .action = .forward, .target = 2 },
    };
    var tree = policy.PolicyTree{ .entries = &entries };
    var active = policy.ActiveTree.init(&tree);

    // tun fd unused on the relay path; a throwaway pipe write end keeps it valid.
    const pipe_fds = sys.pipeNonblock() catch return error.SkipZigTest;
    defer _ = sys.close(pipe_fds[0]);
    defer _ = sys.close(pipe_fds[1]);

    var r = Reactor.init(pipe_fds[1], udp_hub, null, &active, &reg);

    // A seals with its tx key to the hub: derive(psk, 2, 1).
    const a_tx_key = crypto.deriveLinkKey(psk, 2, 1);
    var a_tx = crypto.TxSession.init(a_tx_key, TEST_EPOCH);
    const to_b = ipPkt(.{ 10, 0, 0, 2 }, .{ 10, 0, 0, 3 });
    var wire: [wire_v1.MAX_WIRE]u8 = undefined;
    const wlen = wire_v1.encodeEgress(&a_tx, 2, &to_b, &wire);
    _ = sys.sendto(udp_a, &wire, wlen, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));

    r.pumpUdpIngress(r.udp_fds[0], 0);

    // B receives the relayed packet, decodes with derive(psk, 1, 3).
    var buf: [wire_v1.MAX_WIRE]u8 = undefined;
    const rcb = sys.recvfrom(udp_b, &buf, buf.len, 0, null, null);
    try std.testing.expect(sys.errno(rcb) == .SUCCESS);
    const b_rx_key = crypto.deriveLinkKey(psk, 1, 3);
    var b_rx = crypto.RxSession.init(b_rx_key);
    var out: [wire_v1.MAX_PLAINTEXT]u8 = undefined;
    const plen = wire_v1.decodeIngress(&b_rx, buf[0..@intCast(rcb)], &out) orelse return error.UnexpectedDrop;
    try std.testing.expectEqualSlices(u8, &to_b, out[0..plen]);

    // No-reflect: A sends a packet destined to itself (target 2). The hub must
    // not bounce it back to A.
    const to_self = ipPkt(.{ 10, 0, 0, 2 }, .{ 10, 0, 0, 2 });
    const wlen2 = wire_v1.encodeEgress(&a_tx, 2, &to_self, &wire);
    _ = sys.sendto(udp_a, &wire, wlen2, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    const rca = sys.recvfrom(udp_a, &buf, buf.len, 0, null, null);
    try std.testing.expect(sys.errno(rca) == .AGAIN);
}

test "pump: ingress delivers LOCAL target, drops strangers and inner-source spoofs" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x55));

    const pipe_fds = sys.pipeNonblock() catch return error.SkipZigTest;
    defer _ = sys.close(pipe_fds[0]);
    defer _ = sys.close(pipe_fds[1]);

    const udp_hub = try makeUdpLoopback(); // reactor (local id 1)
    defer _ = sys.close(udp_hub);
    const udp_a = try makeUdpLoopback(); // spoke A (id 2), bound to 10.0.0.2/32
    defer _ = sys.close(udp_a);
    const udp_c = try makeUdpLoopback(); // an unregistered stranger
    defer _ = sys.close(udp_c);

    const hub_addr = try addrOf(udp_hub);

    var reg = peer.PeerRegistry.init(1);
    _ = try reg.add(psk, 2, try addrOf(udp_a), try policy.parseCidr("10.0.0.2/32"), TEST_EPOCH);

    // 10.0.0.1 is the hub's own TUN address (LOCAL delivery).
    const entries = [_]policy.PolicyEntry{.{
        .src = try policy.parseCidr("0.0.0.0/0"),
        .dst = try policy.parseCidr("10.0.0.1/32"),
        .action = .forward,
        .target = peer.LOCAL_TARGET,
    }};
    var tree = policy.PolicyTree{ .entries = &entries };
    var active = policy.ActiveTree.init(&tree);

    var r = Reactor.init(pipe_fds[1], udp_hub, null, &active, &reg);
    var ctr = stats.Counters{};
    r.counters = &ctr;

    const a_addr = try addrOf(udp_a);
    const a_tx_key = crypto.deriveLinkKey(psk, 2, 1);
    // A single per-peer session for everything peer A legitimately sends (mirrors
    // reality: one counter per peer, so sequence numbers never repeat against the
    // hub's per-peer replay window).
    var a_tx = crypto.TxSession.init(a_tx_key, TEST_EPOCH);

    const legit = ipPkt(.{ 10, 0, 0, 2 }, .{ 10, 0, 0, 1 });
    var wire: [wire_v1.MAX_WIRE]u8 = undefined;
    var buf: [wire_v1.MAX_PLAINTEXT]u8 = undefined;

    // Unknown `key_id` selector (issue #34): no peer has id 99, so the datagram is
    // dropped before any crypto runs. Sealed with A's real key but mislabelled.
    const wl_unk = wire_v1.encodeEgress(&a_tx, 99, &legit, &wire);
    _ = sys.sendto(udp_a, &wire, wl_unk, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    try std.testing.expect(sys.errno(sys.read(pipe_fds[0], &buf, buf.len)) == .AGAIN);
    try std.testing.expectEqual(@as(u64, 1), ctr.drop_udp_unknown_peer);

    // True stranger: a correct `key_id=2` but sealed with the WRONG key, arriving
    // from a brand-new endpoint (udp_c). It selects peer A, fails authentication,
    // and is dropped — and it MUST NOT move A's learned endpoint.
    const wrong_key: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x77));
    var bad_tx = crypto.TxSession.init(wrong_key, TEST_EPOCH);
    const wl_bad = wire_v1.encodeEgress(&bad_tx, 2, &legit, &wire);
    _ = sys.sendto(udp_c, &wire, wl_bad, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    try std.testing.expect(sys.errno(sys.read(pipe_fds[0], &buf, buf.len)) == .AGAIN);
    try std.testing.expectEqual(@as(u64, 1), ctr.drop_udp_auth_or_invalid);
    try std.testing.expectEqual(@as(u64, 0), ctr.udp_endpoint_learned);
    try std.testing.expect(sameEndpoint(reg.findById(2).?.endpoint, a_addr));

    // Inner-source spoof: A is bound to 10.0.0.2/32 but claims source 10.0.0.99.
    // It authenticates (so the replay window records it) but fails the inner-source
    // check — and an authenticated-but-spoofed packet MUST NOT move the endpoint.
    const spoof = ipPkt(.{ 10, 0, 0, 99 }, .{ 10, 0, 0, 1 });
    const wl1 = wire_v1.encodeEgress(&a_tx, 2, &spoof, &wire);
    _ = sys.sendto(udp_c, &wire, wl1, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    try std.testing.expect(sys.errno(sys.read(pipe_fds[0], &buf, buf.len)) == .AGAIN);
    try std.testing.expectEqual(@as(u64, 1), ctr.drop_udp_spoof);
    try std.testing.expectEqual(@as(u64, 0), ctr.udp_endpoint_learned);
    try std.testing.expect(sameEndpoint(reg.findById(2).?.endpoint, a_addr));

    // Legitimate packet from A's configured endpoint -> written to the TUN. The
    // endpoint is unchanged, so no relearn is recorded.
    const wl2 = wire_v1.encodeEgress(&a_tx, 2, &legit, &wire);
    _ = sys.sendto(udp_a, &wire, wl2, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    const rc = sys.read(pipe_fds[0], &buf, buf.len);
    try std.testing.expect(sys.errno(rc) == .SUCCESS);
    try std.testing.expectEqualSlices(u8, &legit, buf[0..@intCast(rc)]);
    try std.testing.expectEqual(@as(u64, 0), ctr.udp_endpoint_learned);
}

test "pump: an authenticated packet from a new endpoint relearns the peer (issue #34)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x55));

    const pipe_fds = sys.pipeNonblock() catch return error.SkipZigTest;
    defer _ = sys.close(pipe_fds[0]);
    defer _ = sys.close(pipe_fds[1]);

    const udp_hub = try makeUdpLoopback();
    defer _ = sys.close(udp_hub);
    const udp_a = try makeUdpLoopback(); // A's ACTUAL (roamed) endpoint
    defer _ = sys.close(udp_a);

    const hub_addr = try addrOf(udp_hub);
    const a_addr = try addrOf(udp_a);

    // A is CONFIGURED at a stale endpoint; it actually transmits from udp_a.
    var reg = peer.PeerRegistry.init(1);
    _ = try reg.add(psk, 2, fakeAddr(9), try policy.parseCidr("10.0.0.2/32"), TEST_EPOCH);
    try std.testing.expect(!sameEndpoint(reg.findById(2).?.endpoint, a_addr));

    const entries = [_]policy.PolicyEntry{.{
        .src = try policy.parseCidr("0.0.0.0/0"),
        .dst = try policy.parseCidr("10.0.0.1/32"),
        .action = .forward,
        .target = peer.LOCAL_TARGET,
    }};
    var tree = policy.PolicyTree{ .entries = &entries };
    var active = policy.ActiveTree.init(&tree);

    var r = Reactor.init(pipe_fds[1], udp_hub, null, &active, &reg);
    var ctr = stats.Counters{};
    r.counters = &ctr;

    const a_tx_key = crypto.deriveLinkKey(psk, 2, 1);
    var a_tx = crypto.TxSession.init(a_tx_key, TEST_EPOCH);
    const legit = ipPkt(.{ 10, 0, 0, 2 }, .{ 10, 0, 0, 1 });
    var wire: [wire_v1.MAX_WIRE]u8 = undefined;
    var buf: [wire_v1.MAX_PLAINTEXT]u8 = undefined;

    // First authenticated datagram from the new endpoint: delivered AND learned.
    const wl0 = wire_v1.encodeEgress(&a_tx, 2, &legit, &wire);
    _ = sys.sendto(udp_a, &wire, wl0, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    const rc0 = sys.read(pipe_fds[0], &buf, buf.len);
    try std.testing.expect(sys.errno(rc0) == .SUCCESS);
    try std.testing.expectEqualSlices(u8, &legit, buf[0..@intCast(rc0)]);
    try std.testing.expectEqual(@as(u64, 1), ctr.udp_endpoint_learned);
    try std.testing.expectEqual(@as(u64, 0), ctr.drop_udp_unknown_peer);
    try std.testing.expect(sameEndpoint(reg.findById(2).?.endpoint, a_addr));

    // A second datagram from the SAME (now learned) endpoint does not relearn.
    const wl1 = wire_v1.encodeEgress(&a_tx, 2, &legit, &wire);
    _ = sys.sendto(udp_a, &wire, wl1, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    const rc1 = sys.read(pipe_fds[0], &buf, buf.len);
    try std.testing.expect(sys.errno(rc1) == .SUCCESS);
    try std.testing.expectEqual(@as(u64, 1), ctr.udp_endpoint_learned);
}

test "pump: a replayed datagram from a new endpoint cannot move the endpoint (issue #34)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x55));

    const pipe_fds = sys.pipeNonblock() catch return error.SkipZigTest;
    defer _ = sys.close(pipe_fds[0]);
    defer _ = sys.close(pipe_fds[1]);

    const udp_hub = try makeUdpLoopback();
    defer _ = sys.close(udp_hub);
    const udp_a = try makeUdpLoopback();
    defer _ = sys.close(udp_a);
    const udp_c = try makeUdpLoopback(); // attacker replaying from elsewhere
    defer _ = sys.close(udp_c);

    const hub_addr = try addrOf(udp_hub);
    const a_addr = try addrOf(udp_a);

    var reg = peer.PeerRegistry.init(1);
    _ = try reg.add(psk, 2, a_addr, try policy.parseCidr("10.0.0.2/32"), TEST_EPOCH);

    const entries = [_]policy.PolicyEntry{.{
        .src = try policy.parseCidr("0.0.0.0/0"),
        .dst = try policy.parseCidr("10.0.0.1/32"),
        .action = .forward,
        .target = peer.LOCAL_TARGET,
    }};
    var tree = policy.PolicyTree{ .entries = &entries };
    var active = policy.ActiveTree.init(&tree);

    var r = Reactor.init(pipe_fds[1], udp_hub, null, &active, &reg);
    var ctr = stats.Counters{};
    r.counters = &ctr;

    const a_tx_key = crypto.deriveLinkKey(psk, 2, 1);
    var a_tx = crypto.TxSession.init(a_tx_key, TEST_EPOCH);
    const legit = ipPkt(.{ 10, 0, 0, 2 }, .{ 10, 0, 0, 1 });
    var wire: [wire_v1.MAX_WIRE]u8 = undefined;
    var buf: [wire_v1.MAX_PLAINTEXT]u8 = undefined;

    // A genuine datagram from A's real endpoint -> accepted, no endpoint change.
    const wl = wire_v1.encodeEgress(&a_tx, 2, &legit, &wire);
    _ = sys.sendto(udp_a, &wire, wl, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    try std.testing.expect(sys.errno(sys.read(pipe_fds[0], &buf, buf.len)) == .SUCCESS);
    try std.testing.expectEqual(@as(u64, 0), ctr.udp_endpoint_learned);

    // The attacker replays the identical bytes from udp_c. The replay window
    // rejects it (decode null) BEFORE any endpoint learning, so A stays put.
    _ = sys.sendto(udp_c, &wire, wl, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    try std.testing.expect(sys.errno(sys.read(pipe_fds[0], &buf, buf.len)) == .AGAIN);
    try std.testing.expectEqual(@as(u64, 1), ctr.drop_udp_auth_or_invalid);
    try std.testing.expectEqual(@as(u64, 0), ctr.udp_endpoint_learned);
    try std.testing.expect(sameEndpoint(reg.findById(2).?.endpoint, a_addr));
}

test "pump: a short datagram is counted and never crashes parseKeyId (issue #34)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x55));

    const udp_hub = try makeUdpLoopback();
    defer _ = sys.close(udp_hub);
    const udp_a = try makeUdpLoopback();
    defer _ = sys.close(udp_a);
    const hub_addr = try addrOf(udp_hub);

    var reg = peer.PeerRegistry.init(1);
    _ = try reg.add(psk, 2, try addrOf(udp_a), try policy.parseCidr("10.0.0.2/32"), TEST_EPOCH);

    const entries = [_]policy.PolicyEntry{.{
        .src = try policy.parseCidr("0.0.0.0/0"),
        .dst = try policy.parseCidr("10.0.0.1/32"),
        .action = .forward,
        .target = peer.LOCAL_TARGET,
    }};
    var tree = policy.PolicyTree{ .entries = &entries };
    var active = policy.ActiveTree.init(&tree);

    var r = Reactor.init(0, udp_hub, null, &active, &reg);
    var ctr = stats.Counters{};
    r.counters = &ctr;

    // 3 bytes: too short to even hold the key_id selector at [2..4].
    const runt = [_]u8{ 1, 0, 0 };
    _ = sys.sendto(udp_a, &runt, runt.len, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    try std.testing.expectEqual(@as(u64, 1), ctr.drop_udp_auth_or_invalid);
    try std.testing.expectEqual(@as(u64, 0), ctr.udp_endpoint_learned);
}
test "pump: relay learns the source's endpoint, leaves the destination's untouched (issue #34)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x44));

    const udp_hub = try makeUdpLoopback();
    defer _ = sys.close(udp_hub);
    const udp_a = try makeUdpLoopback(); // A's ACTUAL (roamed) endpoint
    defer _ = sys.close(udp_a);
    const udp_b = try makeUdpLoopback(); // B, at its configured endpoint
    defer _ = sys.close(udp_b);

    const hub_addr = try addrOf(udp_hub);
    const a_addr = try addrOf(udp_a);
    const b_addr = try addrOf(udp_b);

    // A (id 2) is CONFIGURED at a stale endpoint; B (id 3) at its real one.
    var reg = peer.PeerRegistry.init(1);
    _ = try reg.add(psk, 2, fakeAddr(9), try policy.parseCidr("10.0.0.2/32"), TEST_EPOCH);
    _ = try reg.add(psk, 3, b_addr, try policy.parseCidr("10.0.0.3/32"), TEST_EPOCH);

    const entries = [_]policy.PolicyEntry{
        .{ .src = try policy.parseCidr("0.0.0.0/0"), .dst = try policy.parseCidr("10.0.0.3/32"), .action = .forward, .target = 3 },
    };
    var tree = policy.PolicyTree{ .entries = &entries };
    var active = policy.ActiveTree.init(&tree);

    const pipe_fds = sys.pipeNonblock() catch return error.SkipZigTest;
    defer _ = sys.close(pipe_fds[0]);
    defer _ = sys.close(pipe_fds[1]);

    var r = Reactor.init(pipe_fds[1], udp_hub, null, &active, &reg);
    var ctr = stats.Counters{};
    r.counters = &ctr;

    const a_tx_key = crypto.deriveLinkKey(psk, 2, 1);
    var a_tx = crypto.TxSession.init(a_tx_key, TEST_EPOCH);
    const to_b = ipPkt(.{ 10, 0, 0, 2 }, .{ 10, 0, 0, 3 });
    var wire: [wire_v1.MAX_WIRE]u8 = undefined;
    const wlen = wire_v1.encodeEgress(&a_tx, 2, &to_b, &wire);
    _ = sys.sendto(udp_a, &wire, wlen, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);

    // B still receives the relayed packet at its (unchanged) endpoint.
    var buf: [wire_v1.MAX_WIRE]u8 = undefined;
    const rcb = sys.recvfrom(udp_b, &buf, buf.len, 0, null, null);
    try std.testing.expect(sys.errno(rcb) == .SUCCESS);

    // The hub learned A's real endpoint; B's endpoint was not disturbed.
    try std.testing.expectEqual(@as(u64, 1), ctr.udp_endpoint_learned);
    try std.testing.expect(sameEndpoint(reg.findById(2).?.endpoint, a_addr));
    try std.testing.expect(sameEndpoint(reg.findById(3).?.endpoint, b_addr));
}
test "pump: an authenticated non-IPv4 inner packet is dropped before endpoint learning (#41)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x55));

    const pipe_fds = sys.pipeNonblock() catch return error.SkipZigTest;
    defer _ = sys.close(pipe_fds[0]);
    defer _ = sys.close(pipe_fds[1]);

    const udp_hub = try makeUdpLoopback();
    defer _ = sys.close(udp_hub);
    const udp_a = try makeUdpLoopback();
    defer _ = sys.close(udp_a);
    const hub_addr = try addrOf(udp_hub);

    // A is configured at a stale endpoint; if learning ran it would move to udp_a.
    var reg = peer.PeerRegistry.init(1);
    _ = try reg.add(psk, 2, fakeAddr(9), try policy.parseCidr("10.0.0.2/32"), TEST_EPOCH);

    const entries = [_]policy.PolicyEntry{.{
        .src = try policy.parseCidr("0.0.0.0/0"),
        .dst = try policy.parseCidr("10.0.0.1/32"),
        .action = .forward,
        .target = peer.LOCAL_TARGET,
    }};
    var tree = policy.PolicyTree{ .entries = &entries };
    var active = policy.ActiveTree.init(&tree);

    var r = Reactor.init(pipe_fds[1], udp_hub, null, &active, &reg);
    var ctr = stats.Counters{};
    r.counters = &ctr;

    const a_tx_key = crypto.deriveLinkKey(psk, 2, 1);
    var a_tx = crypto.TxSession.init(a_tx_key, TEST_EPOCH);

    // Authenticated but malformed inner: version nibble is 0 (not 4). Bytes
    // [12..16] hold 10.0.0.2, which WOULD satisfy allowed_src if the source
    // parser skipped IPv4 validation — so this packet must be dropped at the
    // not_ipv4 gate, before any endpoint learning.
    var bad = @as([28]u8, @splat(0));
    bad[12] = 10;
    bad[13] = 0;
    bad[14] = 0;
    bad[15] = 2;
    var wire: [wire_v1.MAX_WIRE]u8 = undefined;
    const wl = wire_v1.encodeEgress(&a_tx, 2, &bad, &wire);
    _ = sys.sendto(udp_a, &wire, wl, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);

    var buf: [wire_v1.MAX_PLAINTEXT]u8 = undefined;
    try std.testing.expect(sys.errno(sys.read(pipe_fds[0], &buf, buf.len)) == .AGAIN);
    try std.testing.expectEqual(@as(u64, 1), ctr.drop_udp_not_ipv4);
    try std.testing.expectEqual(@as(u64, 0), ctr.udp_endpoint_learned);
    try std.testing.expect(sameEndpoint(reg.findById(2).?.endpoint, fakeAddr(9)));
}

test "keepalive: a spoke emits a sealed KEEPALIVE datagram to its hub with no host traffic (issue #96)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x55));

    const udp_hub = try makeUdpLoopback(); // the hub: receives the keepalive
    defer _ = sys.close(udp_hub);
    const udp_spoke = try makeUdpLoopback(); // the spoke's own UDP socket (egress)
    defer _ = sys.close(udp_spoke);

    const hub_addr = try addrOf(udp_hub);

    // A spoke (local_id=2) whose single hub peer is id=1 at hub_addr.
    var reg = peer.PeerRegistry.init(2);
    _ = try reg.add(psk, 1, hub_addr, ANY_SRC, TEST_EPOCH);

    var tree = policy.PolicyTree{ .entries = &.{} };
    var active = policy.ActiveTree.init(&tree);
    var r = Reactor.init(-1, udp_spoke, null, &active, &reg);
    var ctr = stats.Counters{};
    r.counters = &ctr;
    r.keepalive_ns = 20 * std.time.ns_per_s;
    r.keepalive_peer_id = 1;

    // Emit one keepalive directly (no TUN/host traffic involved).
    r.sendKeepalive();
    try std.testing.expectEqual(@as(u64, 1), ctr.keepalive_tx);

    // The hub receives exactly a header + tag, KEEPALIVE-flagged, and it
    // authenticates + decodes to a zero-length plaintext (no inner packet).
    var recv: [wire_v1.MAX_WIRE]u8 = undefined;
    const rc = sys.read(udp_hub, &recv, recv.len);
    try std.testing.expect(sys.errno(rc) == .SUCCESS);
    const got: usize = @intCast(rc);
    try std.testing.expectEqual(@as(usize, wire_v1.HEADER_LEN + crypto.TAG_LEN), got);
    try std.testing.expect(recv[1] & wire_v1.FLAG_KEEPALIVE != 0);

    var hub_rx = crypto.RxSession.init(crypto.deriveLinkKey(psk, 2, 1));
    var out: [wire_v1.MAX_PLAINTEXT]u8 = undefined;
    try std.testing.expectEqual(@as(?usize, 0), wire_v1.decodeIngress(&hub_rx, recv[0..got], &out));
}

test "keepalive: hub authenticated keepalive refreshes the endpoint and is not injected into the TUN (issue #96)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x55));

    const pipe_fds = sys.pipeNonblock() catch return error.SkipZigTest;
    defer _ = sys.close(pipe_fds[0]);
    defer _ = sys.close(pipe_fds[1]);

    const udp_hub = try makeUdpLoopback(); // hub's UDP socket (reactor udp_fd)
    defer _ = sys.close(udp_hub);
    const udp_spoke = try makeUdpLoopback(); // the spoke's ACTUAL (roamed) endpoint
    defer _ = sys.close(udp_spoke);

    const hub_addr = try addrOf(udp_hub);
    const spoke_addr = try addrOf(udp_spoke);

    // The hub (local_id=1) has the spoke (id=2) CONFIGURED at a stale endpoint;
    // the spoke really transmits from udp_spoke.
    var reg = peer.PeerRegistry.init(1);
    _ = try reg.add(psk, 2, fakeAddr(9), try policy.parseCidr("10.0.0.2/32"), TEST_EPOCH);
    try std.testing.expect(!sameEndpoint(reg.findById(2).?.endpoint, spoke_addr));

    var tree = policy.PolicyTree{ .entries = &.{} };
    var active = policy.ActiveTree.init(&tree);
    var r = Reactor.init(pipe_fds[1], udp_hub, null, &active, &reg);
    var ctr = stats.Counters{};
    r.counters = &ctr;

    var spoke_tx = crypto.TxSession.init(crypto.deriveLinkKey(psk, 2, 1), TEST_EPOCH);
    var wire: [wire_v1.MAX_WIRE]u8 = undefined;
    var buf: [wire_v1.MAX_PLAINTEXT]u8 = undefined;

    // The idle spoke sends one keepalive from its roamed endpoint.
    const wl = wire_v1.encodeKeepalive(&spoke_tx, 2, &wire);
    _ = sys.sendto(udp_spoke, &wire, wl, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);

    // It is counted as a keepalive, relearns the endpoint + refreshes last_seen,
    // and writes NOTHING to the TUN (it carries no inner packet).
    try std.testing.expect(sys.errno(sys.read(pipe_fds[0], &buf, buf.len)) == .AGAIN);
    try std.testing.expectEqual(@as(u64, 1), ctr.keepalive_rx);
    try std.testing.expectEqual(@as(u64, 0), ctr.tun_tx_packets);
    try std.testing.expectEqual(@as(u64, 1), ctr.udp_endpoint_learned);
    try std.testing.expect(sameEndpoint(reg.findById(2).?.endpoint, spoke_addr));
    try std.testing.expect(reg.findById(2).?.last_seen_wall_ns > 0);

    // A keepalive sealed with the WRONG key fails authentication: it is dropped
    // before the keepalive branch, so it moves nothing.
    const bad_psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x66));
    var bad_tx = crypto.TxSession.init(crypto.deriveLinkKey(bad_psk, 2, 1), TEST_EPOCH);
    const wlb = wire_v1.encodeKeepalive(&bad_tx, 2, &wire);
    _ = sys.sendto(udp_spoke, &wire, wlb, 0, @ptrCast(@constCast(&hub_addr)), @sizeOf(sys.sockaddr.in));
    r.pumpUdpIngress(r.udp_fds[0], 0);
    try std.testing.expect(sys.errno(sys.read(pipe_fds[0], &buf, buf.len)) == .AGAIN);
    try std.testing.expectEqual(@as(u64, 1), ctr.drop_udp_auth_or_invalid);
    try std.testing.expectEqual(@as(u64, 1), ctr.keepalive_rx);
    try std.testing.expectEqual(@as(u64, 1), ctr.udp_endpoint_learned);
    try std.testing.expect(sameEndpoint(reg.findById(2).?.endpoint, spoke_addr));
}
