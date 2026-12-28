//! Optional Linux TCX observer. Private, fixed-size maps and process-scoped
//! links. No access to daemon configuration, control sockets or packet payloads.
const std = @import("std");
const linux = std.os.linux;
const bpf = linux.BPF;
const I = bpf.Insn;
const fd_t = linux.fd_t;
const Count = extern struct { packets: u64 = 0, bytes: u64 = 0, last_ns: u64 = 0 };
const max_ports = 16;
const tx_bit = 1 << 16;

fn ifIndex(name: []const u8) !i32 {
    var req = std.mem.zeroes(linux.ifreq);
    if (name.len == 0 or name.len >= req.ifrn.name.len) return error.InvalidInterface;
    @memcpy(req.ifrn.name[0..name.len], name);
    const sock = linux.socket(linux.AF.INET, linux.SOCK.DGRAM, 0);
    if (linux.errno(sock) != .SUCCESS) return error.SocketUnavailable;
    const fd: fd_t = @intCast(sock);
    defer _ = linux.close(fd);
    if (linux.errno(linux.ioctl(fd, linux.SIOCGIFINDEX, @intFromPtr(&req))) != .SUCCESS) return error.InvalidInterface;
    return req.ifru.ivalue;
}

// Every early branch jumps to TCX_NEXT, including header read failures.
// Never consume a packet or skip another classifier.
fn attach(map: fd_t, index: i32, remote: ?std.Io.net.Ip4Address, comptime direction: bpf.AttachType) !fd_t {
    if (remote) |endpoint| return attachProgram(map, index, direction, true, endpoint);
    return attachProgram(map, index, direction, false, std.mem.zeroes(std.Io.net.Ip4Address));
}

fn attachProgram(map: fd_t, index: i32, comptime direction: bpf.AttachType, comptime filtered: bool, endpoint: std.Io.net.Ip4Address) !fd_t {
    const tx = direction == .tcx_egress;
    const done = std.math.maxInt(i16);

    var code = [_]I{
        I.ldx(.word, .r0, .r1, 16), // __sk_buff.protocol in network order
        I.jne(.r0, std.mem.nativeToBig(u16, 0x0800), done),
        I.mov(.r2, 0),
        I.mov(.r3, .r10),
        I.add(.r3, -32),
        I.mov(.r4, 28),
        I.mov(.r5, 1), // BPF_HDR_START_NET
        I.call(.skb_load_bytes_relative),
        I.jne(.r0, 0, done),
        I.ldx(.byte, .r0, .r10, -32),
        I.jne(.r0, 0x45, done), // IPv4, no options
        I.ldx(.byte, .r0, .r10, -23),
        I.jne(.r0, 17, done),
        I.ldx(.half_word, .r0, .r10, -26),
        I.jset(.r0, std.mem.nativeToBig(u16, 0x3fff), done), // skip all fragments
        I.ldx(.half_word, .r6, .r10, -30),
        I.be(.half_word, .r6),
        I.jlt(.r6, 28, done),
        // With an explicit remote filter compare the other end of the
        // datagram. A 32-bit move avoids sign extension for high IPv4 values.
    } ++ (if (filtered) [_]I{
        I.ldx(.word, .r0, .r10, if (tx) -16 else -20),
        I.alu(32, .mov, .r1, @as(i32, @bitCast(endpoint.bytes))),
        I.jne(.r0, .r1, done),
        I.ldx(.half_word, .r0, .r10, if (tx) -10 else -12),
        I.jne(.r0, std.mem.nativeToBig(u16, endpoint.port), done),
    } else [_]I{}) ++ [_]I{
        I.ldx(.half_word, .r0, .r10, if (tx) -12 else -10),
        I.be(.half_word, .r0),
        I.alu_or(.r0, if (tx) tx_bit else 0),
        I.stx(.word, .r10, -4, .r0),
        I.ld_map_fd1(.r1, map),
        I.ld_map_fd2(map),
        I.mov(.r2, .r10),
        I.add(.r2, -4),
        I.call(.map_lookup_elem),
        I.jeq(.r0, 0, done),
        I.mov(.r7, .r0),
        I.mov(.r1, 1),
        I.xadd(.r7, .r1),
        I.add(.r7, 8),
        I.xadd(.r7, .r6),
        I.call(.ktime_get_ns),
        I.stx(.double_word, .r7, 8, .r0),
        I.mov(.r0, -1), // TCX_NEXT
        I.exit(),
    };
    for (&code, 0..) |*op, i| {
        if (op.off == done) op.off = @intCast(code.len - 3 - i);
    }
    var attr = bpf.Attr{ .prog_load = std.mem.zeroes(bpf.ProgLoadAttr) };
    attr.prog_load.prog_type = @backingInt(bpf.ProgType.sched_cls);
    attr.prog_load.insns = @intFromPtr(&code);
    attr.prog_load.insn_cnt = code.len;
    attr.prog_load.license = @intFromPtr("MIT");
    attr.prog_load.expected_attach_type = @backingInt(direction);
    const prog = linux.bpf(.prog_load, &attr, @sizeOf(bpf.ProgLoadAttr));
    if (linux.errno(prog) != .SUCCESS) return error.ProgramUnavailable;
    defer _ = linux.close(@intCast(prog));
    attr = .{ .link_create = .{
        .prog_fd = @intCast(prog),
        .target_fd = index,
        .attach_type = @backingInt(direction),
        .flags = 0,
    } };
    const link = linux.bpf(.link_create, &attr, @sizeOf(bpf.LinkCreateAttr));
    if (linux.errno(link) != .SUCCESS) return error.TcxUnavailable;
    return @intCast(link);
}

fn lookup(fd: fd_t, key: u32) !Count {
    var value: Count = undefined;
    try bpf.map_lookup_elem(fd, std.mem.asBytes(&key), std.mem.asBytes(&value));
    return value;
}

fn output(bytes: []const u8) !void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        const n = linux.write(1, bytes[offset..].ptr, bytes.len - offset);
        if (linux.errno(n) == .INTR) continue;
        if (linux.errno(n) != .SUCCESS or n == 0) return error.OutputClosed;
        offset += n;
    }
}

// Socket drops are a distinct Linux counter. Return null when procfs is
// unavailable, the snapshot exceeds our bound or a port has multiple sockets.
const Drops = [max_ports]?u64;
fn socketDrops(ports: []const u16) Drops {
    const unknown: Drops = @splat(null);
    const rc = linux.open("/proc/net/udp", .{}, 0);
    if (linux.errno(rc) != .SUCCESS) return unknown;
    const fd: fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    var buf: [256 * 1024]u8 = undefined;
    var used: usize = 0;
    while (used < buf.len) {
        const n = linux.read(fd, buf[used..].ptr, buf.len - used);
        if (linux.errno(n) != .SUCCESS) return unknown;
        if (n == 0) break;
        used += n;
    }
    if (used == buf.len) return unknown;
    var lines = std.mem.tokenizeScalar(u8, buf[0..used], '\n');
    if (!std.mem.endsWith(u8, std.mem.trimEnd(u8, lines.next() orelse return unknown, " "), "drops")) return unknown;
    var drops = unknown;
    var seen: [max_ports]bool = @splat(false);
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeScalar(u8, line, ' ');
        _ = fields.next() orelse return unknown;
        const local = fields.next() orelse return unknown;
        if (local.len != 13 or local[8] != ':') return unknown;
        const port = std.fmt.parseInt(u16, local[9..], 16) catch return unknown;
        const i = std.mem.indexOfScalar(u16, ports, port) orelse continue;
        var last = fields.next() orelse return unknown;
        while (fields.next()) |f| last = f;
        drops[i] = if (seen[i]) null else std.fmt.parseInt(u64, last, 10) catch null;
        seen[i] = true;
    }
    return drops;
}

fn observe(args: std.process.Args) !void {
    var it = std.process.Args.Iterator.init(args);
    _ = it.skip();
    const name = it.next() orelse return error.MissingInterface;
    if (std.mem.eql(u8, name, "--help")) return output("Usage: subnetra-ebpf IFACE PORT [PORT ...] [--remote IPv4:PORT]\n");
    const index = try ifIndex(name);
    var remote: ?std.Io.net.Ip4Address = null;
    var list: [max_ports]u16 = undefined;
    var n: usize = 0;
    while (it.next()) |arg| {
        if (std.mem.eql(u8, arg, "--remote")) {
            if (remote != null) return error.InvalidRemote;
            const value = it.next() orelse return error.InvalidRemote;
            const sep = std.mem.indexOfScalar(u8, value, ':') orelse return error.InvalidRemote;
            const other = std.fmt.parseInt(u16, value[sep + 1 ..], 10) catch return error.InvalidRemote;
            if (other == 0) return error.InvalidRemote;
            remote = std.Io.net.Ip4Address.parse(value[0..sep], other) catch return error.InvalidRemote;
            continue;
        }
        const port = std.fmt.parseInt(u16, arg, 10) catch return error.InvalidPort;
        if (port == 0 or n == list.len or std.mem.indexOfScalar(u16, list[0..n], port) != null) return error.InvalidPort;
        list[n] = port;
        n += 1;
    }
    if (n == 0) return error.MissingPort;
    const ports = list[0..n];
    const map = try bpf.map_create(.hash, 4, @sizeOf(Count), max_ports * 2);
    defer _ = linux.close(map);
    for (ports) |port| {
        for ([_]u32{ port, @as(u32, port) | tx_bit }) |key| {
            const empty = Count{};
            try bpf.map_update_elem(map, std.mem.asBytes(&key), std.mem.asBytes(&empty), 0);
        }
    }
    const rx_link = try attach(map, index, remote, .tcx_ingress);
    defer _ = linux.close(rx_link);
    const tx_link = try attach(map, index, remote, .tcx_egress);
    defer _ = linux.close(tx_link);
    while (true) {
        if (try ifIndex(name) != index) return error.InterfaceChanged;
        const drops = socketDrops(ports);
        var buf: [8192]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        try w.print("{{\"event\":\"sample\",\"ifindex\":{d},\"remote_filtered\":{},\"ports\":[", .{ index, remote != null });
        for (ports, 0..) |port, i| {
            const rx = try lookup(map, port);
            const tx = try lookup(map, @as(u32, port) | tx_bit);
            if (i != 0) try w.writeByte(',');
            try w.print("{{\"port\":{d},\"rx_packets\":{d},\"tx_packets\":{d},\"rx_bytes\":{d},\"tx_bytes\":{d},\"last_rx_ns\":{d},\"last_tx_ns\":{d},\"socket_drops\":", .{
                port, rx.packets, tx.packets, rx.bytes, tx.bytes, rx.last_ns, tx.last_ns,
            });
            if (drops[i]) |d| try w.print("{d}", .{d}) else try w.writeAll("null");
            try w.writeByte('}');
        }
        try w.writeAll("]}\n");
        try output(w.buffered());
        _ = linux.nanosleep(&.{ .sec = 1, .nsec = 0 }, null);
    }
}

pub fn main(init: std.process.Init.Minimal) void {
    if (@import("builtin").os.tag != .linux or @import("builtin").cpu.arch.endian() != .little) {
        std.debug.print("subnetra-ebpf requires little-endian Linux\n", .{});
        std.process.exit(1);
    }
    observe(init.args) catch |err| {
        var buf: [256]u8 = undefined;
        output(std.fmt.bufPrint(&buf, "{{\"event\":\"unavailable\",\"reason\":\"{s}\"}}\n", .{@errorName(err)}) catch unreachable) catch {};
        std.process.exit(1);
    };
}
