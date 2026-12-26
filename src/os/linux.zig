//! Linux OS backend (issue #75): the real `/dev/net/tun` TUN device and the
//! epoll edge-triggered readiness primitive. Moved here byte-for-byte from
//! `tun.zig` and `reactor.zig` behind the backend interface in `os/mod.zig`;
//! Linux behaviour is unchanged.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const linux = std.os.linux;
const sys = @import("../sys.zig");
const Trigger = @import("mod.zig").Trigger;

// --- TUN device (/dev/net/tun) ------------------------------------------------

pub const CLONE_PATH = "/dev/net/tun";

// linux/if_tun.h
pub const IFF_TUN: u16 = 0x0001;
pub const IFF_NO_PI: u16 = 0x1000;
pub const IFF_VNET_HDR: u16 = 0x4000;
pub const IFNAMSIZ: usize = 16;

// _IOW('T', 202, int) / _IOW('T', 208, unsigned int) — see linux/if_tun.h.
pub const TUNSETIFF: u32 = 0x400454ca;
pub const TUNSETOFFLOAD: u32 = 0x400454d0;

// TUNSETOFFLOAD flags (linux/if_tun.h).
pub const TUN_F_CSUM: usize = 0x01;
pub const TUN_F_TSO4: usize = 0x02;
pub const TUN_F_USO4: usize = 0x20;

// virtio_net_hdr flags & GSO types (linux/virtio_net.h).
pub const VNET_HDR_LEN: usize = 10;
pub const VNET_BUF_LEN: usize = VNET_HDR_LEN + 65536;
pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
pub const VIRTIO_NET_HDR_GSO_UDP_L4: u8 = 5;

pub const VirtioNetHdr = extern struct {
    flags: u8 = 0,
    gso_type: u8 = 0,
    hdr_len: u16 = 0,
    gso_size: u16 = 0,
    csum_start: u16 = 0,
    csum_offset: u16 = 0,
};

comptime {
    std.debug.assert(@sizeOf(VirtioNetHdr) == VNET_HDR_LEN);
}

/// struct ifreq (linux/if.h), 40 bytes on LP64. We only touch the name and the
/// flags field; the rest is the ifr_ifru union padding, zeroed.
const ifreq = extern struct {
    name: [IFNAMSIZ]u8,
    flags: i16,
    _pad: [22]u8,
};

comptime {
    std.debug.assert(@sizeOf(ifreq) == 40);
}

pub const TunError = error{
    Unsupported,
    OpenFailed,
    IoctlFailed,
} || posix.OpenError;

pub const TunDevice = struct {
    fd: posix.fd_t,
    name: [IFNAMSIZ]u8,
    /// True when the kernel accepted `IFF_VNET_HDR` + `TUNSETOFFLOAD`, enabling
    /// multi-segment GSO reads and GRO writes over `/dev/net/tun`.
    vnet_hdr: bool = false,

    fn openWithFlags(if_name: []const u8, flags: u16) TunError!TunDevice {
        const orc = linux.open(CLONE_PATH, .{ .ACCMODE = .RDWR, .NONBLOCK = true }, 0);
        switch (linux.errno(orc)) {
            .SUCCESS => {},
            .ACCES, .PERM => return TunError.AccessDenied,
            .NOENT => return TunError.FileNotFound,
            else => return TunError.OpenFailed,
        }
        const fd: posix.fd_t = @intCast(orc);
        errdefer _ = linux.close(fd);

        var req = std.mem.zeroes(ifreq);
        const n = @min(if_name.len, IFNAMSIZ - 1);
        @memcpy(req.name[0..n], if_name[0..n]);
        req.flags = @bitCast(flags);

        const rc = linux.ioctl(fd, TUNSETIFF, @intFromPtr(&req));
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .PERM, .ACCES => return TunError.AccessDenied,
            else => return TunError.IoctlFailed,
        }

        return .{ .fd = fd, .name = req.name, .vnet_hdr = (flags & IFF_VNET_HDR) != 0 };
    }

    /// Open and configure an L3 TUN NIC in non-blocking mode. Probes
    /// `IFF_VNET_HDR` + `TUNSETOFFLOAD` (TSO4/USO4) first for multi-segment
    /// batching and falls back cleanly to plain `IFF_TUN | IFF_NO_PI` on older
    /// kernels or restricted containers that reject `IFF_VNET_HDR`.
    pub fn open(if_name: []const u8) TunError!TunDevice {
        if (openWithFlags(if_name, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR)) |dev| {
            // Try CSUM + TSO4 + USO4 (Linux >= 6.2); fall back to CSUM + TSO4.
            if (linux.errno(linux.ioctl(dev.fd, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_USO4)) == .SUCCESS or
                linux.errno(linux.ioctl(dev.fd, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4)) == .SUCCESS)
            {
                return dev;
            }
            var d = dev;
            d.close();
        } else |err| switch (err) {
            error.AccessDenied, error.FileNotFound => return err,
            else => {},
        }
        return openWithFlags(if_name, IFF_TUN | IFF_NO_PI);
    }

    /// NUL-terminated slice of the resolved interface name.
    pub fn ifname(self: *const TunDevice) []const u8 {
        const end = std.mem.indexOfScalar(u8, &self.name, 0) orelse self.name.len;
        return self.name[0..end];
    }

    pub fn close(self: *TunDevice) void {
        _ = linux.close(self.fd);
    }
};

/// Read one IP packet from the TUN fd into `buf`, returning the packet slice or
/// `null` on EAGAIN / EOF / transient error (i.e. "stop draining this tick").
/// Retries on EINTR. Linux `tun` with `IFF_NO_PI` already delivers a bare L3
/// packet, so this is a thin pass-through; the macOS backend strips utun's
/// 4-byte address-family header here so the reactor core stays platform-blind.
pub fn tunRead(fd: posix.fd_t, buf: []u8) ?[]u8 {
    while (true) {
        const rc = sys.read(fd, buf.ptr, buf.len);
        const e = sys.errno(rc);
        if (e == .INTR) continue;
        if (e != .SUCCESS) return null;
        if (rc == 0) return null;
        return buf[0..@intCast(rc)];
    }
}

/// Write one bare IP packet `pkt` to the TUN fd. Returns true once the kernel
/// accepts it. Retries on EINTR. Linux writes the packet verbatim; macOS
/// prepends the 4-byte AF header inside its own backend.
pub fn tunWrite(fd: posix.fd_t, pkt: []const u8) bool {
    while (true) {
        const rc = sys.write(fd, pkt.ptr, pkt.len);
        if (sys.errno(rc) == .INTR) continue;
        return sys.errno(rc) == .SUCCESS;
    }
}

/// Write one packet with a 10-byte `VirtioNetHdr` prefix via `writev` (zero copy).
pub fn tunWriteVnetRaw(fd: posix.fd_t, hdr: *const VirtioNetHdr, pkt: []const u8) bool {
    const hbytes = std.mem.asBytes(hdr);
    var iov = [2]posix.iovec_const{
        .{ .base = hbytes.ptr, .len = hbytes.len },
        .{ .base = pkt.ptr, .len = pkt.len },
    };
    while (true) {
        const rc = linux.writev(fd, &iov, iov.len);
        if (sys.errno(rc) == .INTR) continue;
        return sys.errno(rc) == .SUCCESS;
    }
}

// --- Pure-Zig IPv4/TCP/UDP checksum and GSO/GRO helpers (zero allocation) ----

fn csumAdd(sum_in: u32, data: []const u8) u32 {
    var sum: u32 = sum_in;
    var i: usize = 0;
    while (i + 1 < data.len) : (i += 2) {
        sum += std.mem.readInt(u16, data[i..][0..2], .big);
    }
    if (i < data.len) {
        sum += @as(u32, data[i]) << 8;
    }
    return sum;
}

fn csumFold(sum_in: u32) u16 {
    var sum = sum_in;
    while ((sum >> 16) != 0) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return @truncate(~sum);
}

fn ipv4PseudoSum(pkt: []const u8, proto: u8, l4_len: u16) u32 {
    var sum: u32 = 0;
    sum += std.mem.readInt(u16, pkt[12..14], .big);
    sum += std.mem.readInt(u16, pkt[14..16], .big);
    sum += std.mem.readInt(u16, pkt[16..18], .big);
    sum += std.mem.readInt(u16, pkt[18..20], .big);
    sum += proto;
    sum += l4_len;
    return sum;
}

/// Complete a partial virtio-net L4 checksum in place when `VIRTIO_NET_HDR_F_NEEDS_CSUM`
/// is set on a non-GSO packet.
pub fn completePartialChecksum(pkt: []u8, csum_start: u16, csum_offset: u16) void {
    const start: usize = csum_start;
    const off: usize = csum_offset;
    if (start >= pkt.len or start + off + 2 > pkt.len) return;
    const csum_pos = start + off;
    // The kernel placed the 1's-complement pseudo-header sum at `csum_pos`;
    // summing from `start` to `pkt.len` includes it automatically, so just fold.
    const final = csumFold(csumAdd(0, pkt[start..]));
    // For UDP (offset 6), RFC 768 encodes a zero checksum as 0xFFFF.
    const encoded: u16 = if (final == 0 and off == 6) 0xffff else final;
    std.mem.writeInt(u16, pkt[csum_pos..][0..2], encoded, .big);
}

/// Split a virtio-net buffer (`[VirtioNetHdr][IPv4 packet]`) into one or more
/// wire-ready IPv4 segments, invoking `ctx.onPacket(seg)` for each segment.
/// Strictly allocation-free: uses `seg_buf` (at least 2048B) for GSO segments.
pub fn vnetSplitGso(raw: []u8, seg_buf: []u8, ctx: anytype) void {
    if (raw.len <= VNET_HDR_LEN) return;
    const hdr: *const VirtioNetHdr = @ptrCast(@alignCast(raw.ptr));
    const pkt = raw[VNET_HDR_LEN..];
    const gso_type = hdr.gso_type & 0x7f;

    if (gso_type == VIRTIO_NET_HDR_GSO_NONE) {
        if ((hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0) {
            completePartialChecksum(pkt, hdr.csum_start, hdr.csum_offset);
        }
        ctx.onPacket(pkt);
        return;
    }

    if (pkt.len < 20 or (pkt[0] >> 4) != 4) {
        ctx.onPacket(pkt);
        return;
    }
    const ihl: usize = @as(usize, pkt[0] & 0x0f) * 4;
    if (ihl < 20 or ihl > pkt.len) {
        ctx.onPacket(pkt);
        return;
    }
    const proto = pkt[9];
    const gso_size: usize = hdr.gso_size;
    if (gso_size == 0) {
        ctx.onPacket(pkt);
        return;
    }

    if (gso_type == VIRTIO_NET_HDR_GSO_TCPV4 and proto == 6) {
        if (ihl + 20 > pkt.len) return;
        const tcp_hlen: usize = @as(usize, pkt[ihl + 12] >> 4) * 4;
        const hdr_total = ihl + tcp_hlen;
        if (tcp_hlen < 20 or hdr_total > pkt.len or hdr_total + gso_size > @min(seg_buf.len, 65535)) return;

        const base_id = std.mem.readInt(u16, pkt[4..6], .big);
        const base_seq = std.mem.readInt(u32, pkt[ihl + 4 ..][0..4], .big);
        const orig_flags = pkt[ihl + 13];
        const payload = pkt[hdr_total..];
        if (payload.len == 0) {
            ctx.onPacket(pkt);
            return;
        }

        var off: usize = 0;
        var seg_idx: u16 = 0;
        while (off < payload.len) : (seg_idx +%= 1) {
            const chunk = @min(gso_size, payload.len - off);
            const is_last = (off + chunk >= payload.len);
            const seg_len = hdr_total + chunk;
            const seg = seg_buf[0..seg_len];

            @memcpy(seg[0..hdr_total], pkt[0..hdr_total]);
            @memcpy(seg[hdr_total..seg_len], payload[off..][0..chunk]);

            // Update IPv4 total length, identification, and header checksum.
            std.mem.writeInt(u16, seg[2..4], @intCast(seg_len), .big);
            std.mem.writeInt(u16, seg[4..6], base_id +% seg_idx, .big);
            seg[10] = 0;
            seg[11] = 0;
            const ip_csum = csumFold(csumAdd(0, seg[0..ihl]));
            std.mem.writeInt(u16, seg[10..12], ip_csum, .big);

            // Update TCP sequence, FIN/PSH/CWR flags, and full TCP checksum.
            std.mem.writeInt(u32, seg[ihl + 4 ..][0..4], base_seq +% @as(u32, @intCast(off)), .big);
            var flags = orig_flags;
            if (!is_last) flags &= ~@as(u8, 0x09); // clear FIN (0x01) and PSH (0x08)
            if (seg_idx != 0) flags &= ~@as(u8, 0x80); // clear CWR (0x80)
            seg[ihl + 13] = flags;
            seg[ihl + 16] = 0;
            seg[ihl + 17] = 0;
            const l4_len: u16 = @intCast(tcp_hlen + chunk);
            const tcp_csum = csumFold(csumAdd(ipv4PseudoSum(seg, 6, l4_len), seg[ihl..seg_len]));
            std.mem.writeInt(u16, seg[ihl + 16 ..][0..2], tcp_csum, .big);

            ctx.onPacket(seg);
            off += chunk;
        }
        return;
    }

    if (gso_type == VIRTIO_NET_HDR_GSO_UDP_L4 and proto == 17) {
        const hdr_total = ihl + 8;
        if (hdr_total > pkt.len or hdr_total + gso_size > @min(seg_buf.len, 65535)) return;
        const base_id = std.mem.readInt(u16, pkt[4..6], .big);
        const payload = pkt[hdr_total..];
        if (payload.len == 0) {
            ctx.onPacket(pkt);
            return;
        }
        var off: usize = 0;
        var seg_idx: u16 = 0;
        while (off < payload.len) : (seg_idx +%= 1) {
            const chunk = @min(gso_size, payload.len - off);
            const seg_len = hdr_total + chunk;
            const seg = seg_buf[0..seg_len];

            @memcpy(seg[0..hdr_total], pkt[0..hdr_total]);
            @memcpy(seg[hdr_total..seg_len], payload[off..][0..chunk]);

            std.mem.writeInt(u16, seg[2..4], @intCast(seg_len), .big);
            std.mem.writeInt(u16, seg[4..6], base_id +% seg_idx, .big);
            seg[10] = 0;
            seg[11] = 0;
            std.mem.writeInt(u16, seg[10..12], csumFold(csumAdd(0, seg[0..ihl])), .big);

            const l4_len: u16 = @intCast(8 + chunk);
            std.mem.writeInt(u16, seg[ihl + 4 ..][0..2], l4_len, .big);
            seg[ihl + 6] = 0;
            seg[ihl + 7] = 0;
            const raw_csum = csumFold(csumAdd(ipv4PseudoSum(seg, 17, l4_len), seg[ihl..seg_len]));
            std.mem.writeInt(u16, seg[ihl + 6 ..][0..2], if (raw_csum == 0) 0xffff else raw_csum, .big);

            ctx.onPacket(seg);
            off += chunk;
        }
        return;
    }

    // Fallback for any other packet type.
    if ((hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0) {
        completePartialChecksum(pkt, hdr.csum_start, hdr.csum_offset);
    }
    ctx.onPacket(pkt);
}

/// Resident single-flow TCPv4 GRO coalescer for `IFF_VNET_HDR` TUN writes.
/// Coalesces consecutive in-order TCP segments arriving within a `recvmmsg`
/// batch into one `GSO_TCPV4` super-packet submitted in a single `write()`.
pub const VnetGro = struct {
    const MAX_COALESCED: usize = 65000;

    buf: [VNET_BUF_LEN]u8 align(4) = undefined,
    len: usize = 0,
    hdr_len: usize = 0,
    gso_size: u16 = 0,
    seg_count: u16 = 0,
    src_ip: u32 = 0,
    dst_ip: u32 = 0,
    src_port: u16 = 0,
    dst_port: u16 = 0,
    next_seq: u32 = 0,
    ack_num: u32 = 0,
    window: u16 = 0,

    pub const FlushStats = struct {
        ok: bool = true,
        packets: u64 = 0,
        bytes: u64 = 0,
    };

    fn canCoalesceTcpv4(pkt: []const u8) bool {
        if (pkt.len < 40) return false;
        if (pkt[0] != 0x45) return false; // IPv4, IHL == 5 (no IP options)
        if (pkt[9] != 6) return false; // TCP
        // Reject IP fragments (MF or non-zero fragment offset).
        const frag = std.mem.readInt(u16, pkt[6..8], .big);
        if ((frag & 0x3fff) != 0) return false;
        const ip_tot = std.mem.readInt(u16, pkt[2..4], .big);
        if (ip_tot != pkt.len) return false;
        const tcp_hlen: usize = @as(usize, pkt[20 + 12] >> 4) * 4;
        if (tcp_hlen < 20 or 20 + tcp_hlen >= pkt.len) return false; // must have payload
        // Only coalesce pure ACK or ACK+PSH (no SYN/FIN/RST/URG/ECE/CWR).
        const flags = pkt[20 + 13];
        if ((flags & ~@as(u8, 0x18)) != 0 or (flags & 0x10) == 0) return false;
        return true;
    }

    /// Push one decoded IPv4 packet destined for the local TUN. Flushes any
    /// incompatible pending GRO train first. Returns stats if a write occurred.
    pub fn push(self: *VnetGro, fd: posix.fd_t, pkt: []const u8) FlushStats {
        if (!canCoalesceTcpv4(pkt)) {
            const st = self.flush(fd);
            const zhdr = VirtioNetHdr{};
            const ok = tunWriteVnetRaw(fd, &zhdr, pkt);
            return .{
                .ok = st.ok and ok,
                .packets = st.packets + @as(u64, if (ok) 1 else 0),
                .bytes = st.bytes + @as(u64, if (ok) pkt.len else 0),
            };
        }

        const tcp_hlen: usize = @as(usize, pkt[20 + 12] >> 4) * 4;
        const hlen = 20 + tcp_hlen;
        const payload = pkt[hlen..];
        const src_ip = std.mem.readInt(u32, pkt[12..16], .big);
        const dst_ip = std.mem.readInt(u32, pkt[16..20], .big);
        const src_port = std.mem.readInt(u16, pkt[20..22], .big);
        const dst_port = std.mem.readInt(u16, pkt[22..24], .big);
        const seq = std.mem.readInt(u32, pkt[24..28], .big);
        const ack = std.mem.readInt(u32, pkt[28..32], .big);
        const win = std.mem.readInt(u16, pkt[34..36], .big);
        const has_psh = (pkt[20 + 13] & 0x08) != 0;

        if (self.seg_count > 0 and
            src_ip == self.src_ip and dst_ip == self.dst_ip and
            src_port == self.src_port and dst_port == self.dst_port and
            seq == self.next_seq and ack == self.ack_num and win == self.window and
            hlen == self.hdr_len and
            payload.len <= self.gso_size and
            self.len + payload.len <= MAX_COALESCED and
            // TCP options (if any) must match byte-for-byte.
            std.mem.eql(u8, self.buf[VNET_HDR_LEN + 40 .. VNET_HDR_LEN + hlen], pkt[40..hlen]))
        {
            @memcpy(self.buf[VNET_HDR_LEN + self.len ..][0..payload.len], payload);
            self.len += payload.len;
            self.seg_count += 1;
            self.next_seq +%= @intCast(payload.len);
            if (has_psh) self.buf[VNET_HDR_LEN + 20 + 13] |= 0x08;
            // A short trailing segment or PSH ends this GRO train.
            if (has_psh or payload.len < self.gso_size) {
                return self.flush(fd);
            }
            return .{};
        }

        const prev = self.flush(fd);

        // Start a new pending train.
        @memcpy(self.buf[VNET_HDR_LEN..][0..pkt.len], pkt);
        self.len = pkt.len;
        self.hdr_len = hlen;
        self.gso_size = @intCast(payload.len);
        self.seg_count = 1;
        self.src_ip = src_ip;
        self.dst_ip = dst_ip;
        self.src_port = src_port;
        self.dst_port = dst_port;
        self.next_seq = seq +% @as(u32, @intCast(payload.len));
        self.ack_num = ack;
        self.window = win;

        if (has_psh) {
            const cur = self.flush(fd);
            return .{
                .ok = prev.ok and cur.ok,
                .packets = prev.packets + cur.packets,
                .bytes = prev.bytes + cur.bytes,
            };
        }
        return prev;
    }

    pub fn flush(self: *VnetGro, fd: posix.fd_t) FlushStats {
        if (self.seg_count == 0) return .{};
        const segs = self.seg_count;
        const pkt_len = self.len;
        self.seg_count = 0;
        self.len = 0;

        const hdr: *VirtioNetHdr = @ptrCast(@alignCast(&self.buf[0]));
        if (segs == 1) {
            hdr.* = .{};
        } else {
            const pkt = self.buf[VNET_HDR_LEN .. VNET_HDR_LEN + pkt_len];
            // Update IPv4 total length and recompute IPv4 header checksum.
            std.mem.writeInt(u16, pkt[2..4], @intCast(pkt_len), .big);
            pkt[10] = 0;
            pkt[11] = 0;
            std.mem.writeInt(u16, pkt[10..12], csumFold(csumAdd(0, pkt[0..20])), .big);
            // Set partial pseudo-header checksum in TCP header per Linux virtio_net_hdr contract.
            const l4_len: u16 = @intCast(pkt_len - 20);
            const psum = ~csumFold(ipv4PseudoSum(pkt, 6, l4_len));
            std.mem.writeInt(u16, pkt[20 + 16 ..][0..2], psum, .big);

            hdr.* = .{
                .flags = VIRTIO_NET_HDR_F_NEEDS_CSUM,
                .gso_type = VIRTIO_NET_HDR_GSO_TCPV4,
                .hdr_len = @intCast(self.hdr_len),
                .gso_size = self.gso_size,
                .csum_start = 20,
                .csum_offset = 16,
            };
        }

        const total = VNET_HDR_LEN + pkt_len;
        while (true) {
            const rc = sys.write(fd, &self.buf, total);
            const e = sys.errno(rc);
            if (e == .INTR) continue;
            if (e == .SUCCESS) {
                return .{ .ok = true, .packets = segs, .bytes = pkt_len };
            }
            return .{ .ok = false, .packets = 0, .bytes = 0 };
        }
    }
};

// --- Readiness primitive (epoll) ----------------------------------------------
/// Single-threaded epoll readiness source. `.edge` registrations are EPOLLET
/// (the reactor drains each ready fd to EAGAIN); `.level` registrations are
/// level-triggered (the control handler processes a bounded number of commands
/// per tick and epoll re-notifies while datagrams remain).
pub const Poller = struct {
    epfd: i32,

    pub fn init() !Poller {
        const rc = linux.epoll_create1(0);
        if (sys.errno(rc) != .SUCCESS) return error.EpollCreateFailed;
        return .{ .epfd = @intCast(rc) };
    }

    pub fn deinit(self: *Poller) void {
        _ = sys.close(self.epfd);
    }

    pub fn add(self: *Poller, fd: sys.fd_t, trigger: Trigger) !void {
        const flags: u32 = switch (trigger) {
            .edge => linux.EPOLL.IN | linux.EPOLL.ET,
            .level => linux.EPOLL.IN,
        };
        var ev = linux.epoll_event{
            .events = flags,
            .data = .{ .fd = fd },
        };
        const rc = linux.epoll_ctl(self.epfd, linux.EPOLL.CTL_ADD, fd, &ev);
        if (sys.errno(rc) != .SUCCESS) return error.EpollCtlFailed;
    }

    /// Block until at least one fd is ready (or `timeout_ms` elapses), write the
    /// ready fds into `out`, and return the count (bounded by `out.len`). A
    /// negative `timeout_ms` blocks forever; `0` polls without blocking; otherwise
    /// it caps the wait so the reactor can fire a due keepalive (issue #96). On a
    /// finite deadline EINTR returns 0 (a spurious wake; the caller recomputes the
    /// deadline and its clock-gated keepalive self-corrects); an infinite wait
    /// retries on EINTR as before.
    pub fn wait(self: *Poller, out: []sys.fd_t, timeout_ms: i32) !usize {
        var events: [16]linux.epoll_event = undefined;
        const cap = @min(out.len, events.len);
        while (true) {
            const nrc = linux.epoll_wait(self.epfd, &events, @intCast(cap), timeout_ms);
            const e = sys.errno(nrc);
            if (e == .INTR) {
                if (timeout_ms < 0) continue;
                return 0;
            }
            if (e != .SUCCESS) return error.EpollWaitFailed;
            const n: usize = @intCast(nrc);
            var i: usize = 0;
            while (i < n) : (i += 1) out[i] = events[i].data.fd;
            return n;
        }
    }
};

test "TUN constants and struct" {
    try std.testing.expectEqual(@as(u16, 0x0001), IFF_TUN);
    try std.testing.expectEqual(@as(usize, 16), IFNAMSIZ);
    try std.testing.expectEqual(IFNAMSIZ, @sizeOf([IFNAMSIZ]u8));
    try std.testing.expectEqual(@as(usize, 40), @sizeOf(ifreq));
}

test "TUN: open instantiates a real L3 netdev" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    var dev = TunDevice.open("bttest0") catch |err| switch (err) {
        // No /dev/net/tun (e.g. plain CI) or no CAP_NET_ADMIN: not a code fault.
        error.FileNotFound, error.AccessDenied => return error.SkipZigTest,
        else => return err,
    };
    defer dev.close();

    try std.testing.expect(dev.fd >= 0);
    try std.testing.expectEqualStrings("bttest0", dev.ifname());

    // While the fd is open the kernel exposes the netdev under sysfs.
    var buf: [64]u8 = undefined;
    const sys_path = try std.fmt.bufPrint(buf[0 .. buf.len - 1], "/sys/class/net/{s}", .{dev.ifname()});
    buf[sys_path.len] = 0;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.access(@ptrCast(&buf), 0)));
}

test "vnetSplitGso: splits TCPv4 GSO super-packet with valid IP/TCP checksums and flags" {
    // Build a 3-segment TCPv4 GSO super-packet (gso_size = 100, payload = 250 -> 100 + 100 + 50).
    var raw: [VNET_HDR_LEN + 40 + 250]u8 align(4) = @splat(0);
    const hdr: *VirtioNetHdr = @ptrCast(@alignCast(&raw[0]));
    hdr.* = .{
        .flags = VIRTIO_NET_HDR_F_NEEDS_CSUM,
        .gso_type = VIRTIO_NET_HDR_GSO_TCPV4,
        .hdr_len = 40,
        .gso_size = 100,
        .csum_start = 20,
        .csum_offset = 16,
    };
    const pkt = raw[VNET_HDR_LEN..];
    pkt[0] = 0x45;
    std.mem.writeInt(u16, pkt[2..4], 290, .big);
    std.mem.writeInt(u16, pkt[4..6], 0x1234, .big);
    pkt[8] = 64;
    pkt[9] = 6; // TCP
    @memcpy(pkt[12..16], &[_]u8{ 10, 0, 0, 2 });
    @memcpy(pkt[16..20], &[_]u8{ 10, 0, 0, 3 });
    std.mem.writeInt(u16, pkt[20..22], 12345, .big);
    std.mem.writeInt(u16, pkt[22..24], 443, .big);
    std.mem.writeInt(u32, pkt[24..28], 1000, .big); // seq
    pkt[32] = 0x50; // data offset = 5 (20B)
    pkt[33] = 0x99; // CWR | ACK | PSH | FIN
    for (pkt[40..], 0..) |*b, i| b.* = @intCast(i & 0xff);

    const Collector = struct {
        count: usize = 0,
        lens: [4]usize = @splat(0),
        seqs: [4]u32 = @splat(0),
        ids: [4]u16 = @splat(0),
        flags: [4]u8 = @splat(0),
        ip_ok: bool = true,
        tcp_ok: bool = true,

        pub fn onPacket(self: *@This(), seg: []const u8) void {
            const idx = self.count;
            self.lens[idx] = seg.len;
            self.ids[idx] = std.mem.readInt(u16, seg[4..6], .big);
            self.seqs[idx] = std.mem.readInt(u32, seg[24..28], .big);
            self.flags[idx] = seg[33];
            if (csumFold(csumAdd(0, seg[0..20])) != 0) self.ip_ok = false;
            const l4_len: u16 = @intCast(seg.len - 20);
            if (csumFold(csumAdd(ipv4PseudoSum(seg, 6, l4_len), seg[20..])) != 0) self.tcp_ok = false;
            self.count += 1;
        }
    };
    var col = Collector{};
    var seg_buf: [2048]u8 = undefined;
    vnetSplitGso(&raw, &seg_buf, &col);

    try std.testing.expectEqual(@as(usize, 3), col.count);
    try std.testing.expectEqual(@as(usize, 140), col.lens[0]);
    try std.testing.expectEqual(@as(usize, 140), col.lens[1]);
    try std.testing.expectEqual(@as(usize, 90), col.lens[2]);
    try std.testing.expectEqual(@as(u16, 0x1234), col.ids[0]);
    try std.testing.expectEqual(@as(u16, 0x1235), col.ids[1]);
    try std.testing.expectEqual(@as(u16, 0x1236), col.ids[2]);
    try std.testing.expectEqual(@as(u32, 1000), col.seqs[0]);
    try std.testing.expectEqual(@as(u32, 1100), col.seqs[1]);
    try std.testing.expectEqual(@as(u32, 1200), col.seqs[2]);
    try std.testing.expectEqual(@as(u8, 0x90), col.flags[0]); // CWR | ACK
    try std.testing.expectEqual(@as(u8, 0x10), col.flags[1]); // ACK only
    try std.testing.expectEqual(@as(u8, 0x19), col.flags[2]); // ACK | PSH | FIN
    try std.testing.expect(col.ip_ok);
    try std.testing.expect(col.tcp_ok);
}

fn fuzzVnetSplitGso(_: void, smith: *std.testing.Smith) anyerror!void {
    // Arbitrary virtio_net_hdr + IPv4/TCP/UDP bytes must never panic, overflow,
    // or emit segments outside the caller's scratch buffer.
    var raw: [4096]u8 align(4) = undefined;
    const n = smith.slice(&raw);
    const Sink = struct {
        max_len: usize,
        pub fn onPacket(self: *const @This(), seg: []const u8) void {
            std.debug.assert(seg.len <= self.max_len);
        }
    };
    var seg_buf: [4096]u8 = undefined;
    var sink = Sink{ .max_len = seg_buf.len };
    vnetSplitGso(raw[0..n], &seg_buf, &sink);
}

test "fuzz: vnetSplitGso tolerates arbitrary virtio_net_hdr frames (#182)" {
    try std.testing.fuzz({}, fuzzVnetSplitGso, .{});
}
