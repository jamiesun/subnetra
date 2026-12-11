//! Offline management-network provisioning for config-gen. The inventory is
//! non-secret; the output directory is private and holds the stable allocations
//! and keys. Nothing here opens a network socket or runs in the daemon.

const std = @import("std");
const bt = @import("subnetra");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const config = bt.config;
const StateFile = ".provisioning.json";
const LockFile = ".provisioning.lock";
const MAX_INPUT = 64 * 1024;
const first_spoke = 2; // hub id = 1; host offset 1 is reserved
const private_file = Io.File.Permissions.fromMode(0o600);
const private_dir = Io.Dir.Permissions.fromMode(0o700);

const Seed = struct { name: []const u8, endpoint: []const u8 };
const Inventory = struct {
    hub: []const u8,
    subnet: []const u8,
    spokes: []const []const u8,
    path_mtu: u16 = bt.netplan.DEFAULT_PATH_MTU,
    underlay_subnets: []const []const u8 = &.{},
    // Explicit, complete set, only needed when the hub requires v0.9.0 JSON.
    legacy_endpoints: ?[]const Seed = null,
};

const Link = struct { name: []const u8, psk: []const u8 };
const State = struct {
    version: u8 = 1,
    subnet: []const u8,
    // Append-only. A link's position fixes both its id and its host offset.
    // The operator may reorder the inventory, but not this private file.
    links: []const Link,
};

const NodePeer = struct {
    id: u16,
    name: []const u8,
    endpoint: ?[]const u8 = null,
    allowed_src: []const u8,
    psk: []const u8,
};
const Node = struct {
    role: config.Role,
    local_id: u16,
    virtual_subnet: []const u8,
    local_tun_ip: ?[]const u8 = null,
    local_tun_mtu: u16,
    listen_port: u16,
    peers: []const NodePeer,
};

fn findName(names: []const []const u8, name: []const u8) ?usize {
    for (names, 0..) |n, i| if (std.mem.eql(u8, n, name)) return i;
    return null;
}

fn findLink(links: []const Link, name: []const u8) ?usize {
    for (links, 0..) |link, i| if (std.mem.eql(u8, link.name, name)) return i;
    return null;
}

fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > config.MAX_PEER_NAME_LEN or std.mem.eql(u8, name, "hub")) return false;
    if (name[0] < 'a' or name[0] > 'z') return false;
    for (name[1..]) |c| switch (c) {
        'a'...'z', '0'...'9', '-', '_' => {},
        else => return false,
    };
    return true;
}

fn privatePrefix(net: config.Cidr) bool {
    for ([_]config.Cidr{
        .{ .network = 0x0a000000, .prefix = 8 },
        .{ .network = 0xac100000, .prefix = 12 },
        .{ .network = 0xc0a80000, .prefix = 16 },
    }) |pool| {
        if (net.prefix >= pool.prefix and pool.contains(net.network)) return true;
    }
    return false;
}

fn parseSeed(text: []const u8, overlay: config.Cidr) !bt.sys.sockaddr.in {
    const ep = try config.parseEndpoint(text);
    const ip = std.mem.bigToNative(u32, ep.addr);
    if ((ip >> 24) == 0 or (ip >> 24) >= 224) return error.InvalidUnicastEndpoint;
    if (overlay.contains(ip)) return error.SubnetOverlap;
    return ep;
}

const Topology = struct {
    subnet: config.Cidr,
    port: u16,
    mtu: u16,
    underlay_subnets: []const config.Cidr,
    seed_by_spoke: []const ?[]const u8,
};

fn validateInventory(a: Allocator, inv: Inventory) !Topology {
    const n = inv.spokes.len;
    if (n == 0 or n > config.MAX_PEERS) return error.InvalidSpokeCount;
    for (inv.spokes, 0..) |name, i| {
        if (!validName(name)) return error.InvalidSpokeName;
        if (findName(inv.spokes[0..i], name) != null) return error.DuplicateSpokeName;
    }
    const subnet = try config.parseCidr(inv.subnet);
    if (!privatePrefix(subnet) or (subnet.network & subnet.mask()) != subnet.network) return error.InvalidManagementSubnet;
    // Last assignable offset is host_mask - 1; require space for all spokes.
    const host_mask = ~subnet.mask();
    if (n + 1 >= host_mask) return error.ManagementSubnetTooSmall;
    const hub = try parseSeed(inv.hub, subnet);
    const mtu = bt.netplan.maxTunMtu(inv.path_mtu);
    if (mtu < config.MTU_MIN) return error.PathMtuTooSmall;
    const underlay_subnets = try a.alloc(config.Cidr, inv.underlay_subnets.len);
    for (inv.underlay_subnets, underlay_subnets) |text, *net| {
        net.* = try config.parseCidr(text);
        if (net.overlaps(subnet)) return error.SubnetOverlap;
    }
    const seeds = try a.alloc(?[]const u8, n);
    @memset(seeds, null);
    if (inv.legacy_endpoints) |legacy| {
        if (legacy.len != n) return error.IncompleteLegacyEndpoints;
        var endpoints: [config.MAX_PEERS]bt.sys.sockaddr.in = undefined;
        for (legacy, 0..) |seed, i| {
            const index = findName(inv.spokes, seed.name) orelse return error.UnknownSpoke;
            if (seeds[index] != null) return error.DuplicateSpokeName;
            const ep = try parseSeed(seed.endpoint, subnet);
            if (ep.addr == hub.addr and ep.port == hub.port) return error.DuplicateEndpoint;
            for (endpoints[0..i]) |earlier| {
                if (ep.addr == earlier.addr and ep.port == earlier.port) return error.DuplicateEndpoint;
            }
            endpoints[i] = ep;
            seeds[index] = seed.endpoint;
        }
    }
    return .{
        .subnet = subnet,
        .port = std.mem.bigToNative(u16, hub.port),
        .mtu = mtu,
        .underlay_subnets = underlay_subnets,
        .seed_by_spoke = seeds,
    };
}

fn renderCidr(a: Allocator, addr: u32, prefix: u6) ![]const u8 {
    return std.fmt.allocPrint(a, "{d}.{d}.{d}.{d}/{d}", .{
        addr >> 24, (addr >> 16) & 255, (addr >> 8) & 255, addr & 255, prefix,
    });
}

fn readContents(io: Io, a: Allocator, dir: Io.Dir, name: []const u8, private: bool) ![]u8 {
    const file = try dir.openFile(io, name, .{ .allow_directory = false, .follow_symlinks = !private });
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file) return error.ExpectedRegularFile;
    if (private and (stat.permissions.toMode() & 0o077) != 0) return error.InsecureProvisioningState;
    var reader = file.reader(io, &.{});
    return reader.interface.allocRemaining(a, .limited(MAX_INPUT));
}

pub fn readInventory(io: Io, a: Allocator, path: []const u8) ![]u8 {
    return readContents(io, a, .cwd(), path, false);
}

fn readState(io: Io, a: Allocator, dir: Io.Dir, subnet: []const u8) !State {
    const text = readContents(io, a, dir, StateFile, true) catch |err| switch (err) {
        error.FileNotFound => {
            // Lost state must never silently rotate keys for an existing mesh.
            var iter = dir.iterate();
            while (try iter.next(io)) |entry| {
                if (!std.mem.eql(u8, entry.name, LockFile)) return error.MissingProvisioningState;
            }
            return .{ .subnet = subnet, .links = &.{} };
        },
        else => return err,
    };
    const state = try std.json.parseFromSliceLeaky(State, a, text, .{});
    if (state.version != 1 or state.links.len == 0 or state.links.len > config.MAX_PEERS) return error.InvalidProvisioningState;
    if (!std.mem.eql(u8, subnet, state.subnet)) return error.ManagementSubnetChanged;
    for (state.links, 0..) |link, i| {
        if (!validName(link.name) or findLink(state.links[0..i], link.name) != null) return error.InvalidProvisioningState;
    }
    return state;
}

fn newKey(io: Io, a: Allocator) ![]const u8 {
    var raw: config.Psk = undefined;
    try io.randomSecure(&raw);
    return a.dupe(u8, &std.fmt.bytesToHex(raw, .lower));
}

fn checkConfig(a: Allocator, doc: []const u8, t: Topology) !config.Config {
    const parsed = try config.Config.fromJson(a, doc);
    try parsed.validate(t.underlay_subnets);
    _ = try bt.peer.PeerRegistry.fromConfig(parsed, bt.protocol_vectors.MIN_EPOCH);
    return parsed;
}

const json_options: std.json.Stringify.Options = .{ .whitespace = .indent_2, .emit_null_optional_fields = false };

/// Restrict permissions at creation, then replace atomically rather than opening
/// an existing destination (which could leave partially written keys or follow
/// a symlink).
fn writePrivate(io: Io, dir: Io.Dir, filename: []const u8, bytes: []const u8) !void {
    var file = try dir.createFileAtomic(io, filename, .{ .permissions = private_file, .replace = true });
    defer file.deinit(io);
    try file.file.writeStreamingAll(io, bytes);
    if (!std.mem.endsWith(u8, bytes, "\n")) try file.file.writeStreamingAll(io, "\n");
    try file.file.sync(io);
    try file.replace(io);
}

fn syncDirectory(dir: Io.Dir) !void {
    while (true) {
        switch (bt.sys.errno(bt.sys.fsync(dir.handle))) {
            .SUCCESS => return,
            .INTR => continue,
            else => return error.ProvisioningDirectorySyncFailed,
        }
    }
}

fn lockOutput(io: Io, dir: Io.Dir) !Io.File {
    const options: Io.Dir.OpenFileOptions = .{
        .lock = .exclusive,
        .lock_nonblocking = true,
        .allow_directory = false,
        .follow_symlinks = false,
    };
    return dir.openFile(io, LockFile, options) catch |err| switch (err) {
        error.FileNotFound => dir.createFile(io, LockFile, .{
            .exclusive = true,
            .lock = .exclusive,
            .lock_nonblocking = true,
            .permissions = private_file,
        }) catch |create_err| switch (create_err) {
            error.PathAlreadyExists => dir.openFile(io, LockFile, options),
            else => return create_err,
        },
        else => return err,
    };
}

pub fn generate(io: Io, gpa: Allocator, parent: Io.Dir, path: []const u8, text: []const u8, rotate: ?[]const u8) !usize {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const inv = try std.json.parseFromSliceLeaky(Inventory, a, text, .{});
    const topo = try validateInventory(a, inv);
    const subnet = try renderCidr(a, topo.subnet.network, topo.subnet.prefix);
    parent.createDir(io, path, private_dir) catch |err| if (err != error.PathAlreadyExists) return err;
    const dir = try parent.openDir(io, path, .{ .iterate = true, .follow_symlinks = false });
    defer dir.close(io);
    if (((try dir.stat(io)).permissions.toMode() & 0o077) != 0) return error.InsecureOutputDirectory;
    const lock = try lockOutput(io, dir);
    defer lock.close(io);

    const state = try readState(io, a, dir, subnet);
    const links = try a.alloc(Link, inv.spokes.len);
    for (state.links) |link| {
        if (findName(inv.spokes, link.name) == null) return error.SpokesRemovedFromInventory;
    }
    @memcpy(links[0..state.links.len], state.links);
    var used = state.links.len;
    for (inv.spokes) |name| {
        if (findLink(links[0..used], name) != null) continue;
        links[used] = .{ .name = name, .psk = try newKey(io, a) };
        used += 1;
    }
    if (rotate) |name| {
        const index = findLink(state.links, name) orelse return error.UnknownExistingSpoke;
        links[index].psk = try newKey(io, a);
    }

    const peers = try a.alloc(NodePeer, links.len);
    for (links, peers, 0..) |link, *peer_cfg, i| {
        const id: u16 = @intCast(i + first_spoke);
        peer_cfg.* = .{
            .id = id,
            .name = link.name,
            .endpoint = topo.seed_by_spoke[findName(inv.spokes, link.name).?],
            .allowed_src = try renderCidr(a, topo.subnet.network | id, 32),
            .psk = link.psk,
        };
    }
    const hub_doc = try std.json.Stringify.valueAlloc(a, Node{
        .role = .hub,
        .local_id = 1,
        .virtual_subnet = subnet,
        .local_tun_mtu = topo.mtu,
        .listen_port = topo.port,
        .peers = peers,
    }, json_options);
    const parsed_hub = try checkConfig(a, hub_doc, topo);
    const spokes = try a.alloc([]const u8, links.len);
    const filenames = try a.alloc([]const u8, links.len);
    for (peers, spokes, filenames, 0..) |p, *doc, *filename, i| {
        doc.* = try std.json.Stringify.valueAlloc(a, Node{
            .role = .spoke,
            .local_id = p.id,
            .virtual_subnet = subnet,
            .local_tun_ip = p.allowed_src,
            .local_tun_mtu = topo.mtu,
            .listen_port = topo.port,
            .peers = &.{.{ .id = 1, .name = "hub", .endpoint = inv.hub, .allowed_src = subnet, .psk = p.psk }},
        }, json_options);
        const spoke = try checkConfig(a, doc.*, topo);
        const hub_link = parsed_hub.peers[i];
        if (spoke.local_id != hub_link.id or spoke.peers[0].id != parsed_hub.local_id or
            !std.mem.eql(u8, &spoke.peers[0].psk, &hub_link.psk) or
            !std.meta.eql(spoke.local_tun_ip.?, hub_link.allowed_src)) return error.GeneratedLinkMismatch;
        filename.* = try std.fmt.allocPrint(a, "spoke-{s}.json", .{p.name});
    }

    // Validate the entire set BEFORE replacing any config. Write state first;
    // if later output I/O fails, a plain rerun uses the same keys to converge.
    const state_doc = try std.json.Stringify.valueAlloc(a, State{ .subnet = subnet, .links = links }, json_options);
    try writePrivate(io, dir, StateFile, state_doc);
    try syncDirectory(dir);
    for (filenames, spokes) |filename, doc| try writePrivate(io, dir, filename, doc);
    try writePrivate(io, dir, "hub.json", hub_doc);
    try syncDirectory(dir);
    return links.len;
}

const fixture =
    \\{"hub":"203.0.113.10:18020","subnet":"10.70.0.0/24","spokes":["noc","branch-01"]}
;

fn readConfigForTest(dir: Io.Dir, filename: []const u8) !config.Config {
    const a = std.testing.allocator;
    const doc = try readContents(std.testing.io, a, dir, filename, true);
    defer a.free(doc);
    return config.Config.fromJson(a, doc);
}

test "one inventory renders private checked configs and supports only deliberate rotation" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try std.testing.expectEqual(@as(usize, 2), try generate(io, a, tmp.dir, "mesh", fixture, null));
    const dir = try tmp.dir.openDir(io, "mesh", .{ .iterate = true });
    defer dir.close(io);
    try std.testing.expectEqual(@as(std.posix.mode_t, 0o700), (try dir.stat(io)).permissions.toMode() & 0o777);
    for ([_][]const u8{ StateFile, "hub.json", "spoke-noc.json", "spoke-branch-01.json" }) |filename| {
        const f = try dir.statFile(io, filename, .{});
        try std.testing.expectEqual(@as(std.posix.mode_t, 0o600), f.permissions.toMode() & 0o777);
    }
    const initial = try readConfigForTest(dir, "hub.json");
    const noc = try readConfigForTest(dir, "spoke-noc.json");
    try std.testing.expectEqual(@as(u16, 1436), initial.local_tun_mtu);
    try std.testing.expectEqual(@as(u16, 18020), initial.primaryPort());
    try std.testing.expect(initial.peers[0].endpoint == null and initial.peers[1].endpoint == null);
    try std.testing.expectEqualStrings("noc", initial.peers[0].nameSlice());
    try std.testing.expectEqual(@as(u32, 2), noc.local_id);
    try std.testing.expectEqual(@as(u6, 32), noc.local_tun_ip.?.prefix);
    try std.testing.expectEqualSlices(u8, &initial.peers[0].psk, &noc.peers[0].psk);
    try std.testing.expect(!std.mem.eql(u8, &initial.peers[0].psk, &initial.peers[1].psk));

    const new_inventory =
        \\{"hub":"203.0.113.10:18020","subnet":"10.70.0.0/24","path_mtu":1420,"spokes":["branch-01","edge","noc"]}
    ;
    try std.testing.expectEqual(@as(usize, 3), try generate(io, a, tmp.dir, "mesh", new_inventory, null));
    const expanded = try readConfigForTest(dir, "hub.json");
    try std.testing.expectEqual(@as(u16, 1356), expanded.local_tun_mtu);
    for (initial.peers[0..2], expanded.peers[0..2]) |before, after| {
        try std.testing.expectEqual(before.id, after.id);
        try std.testing.expectEqual(before.allowed_src, after.allowed_src);
        try std.testing.expectEqualSlices(u8, &before.psk, &after.psk);
    }
    try std.testing.expectEqualStrings("edge", expanded.peers[2].nameSlice());
    try std.testing.expectError(error.SpokesRemovedFromInventory, generate(io, a, tmp.dir, "mesh", fixture, null));
    _ = try generate(io, a, tmp.dir, "mesh", new_inventory, "branch-01");
    const after_rotation = try readConfigForTest(dir, "hub.json");
    const branch = try readConfigForTest(dir, "spoke-branch-01.json");
    try std.testing.expectEqualSlices(u8, &expanded.peers[0].psk, &after_rotation.peers[0].psk);
    try std.testing.expectEqualSlices(u8, &expanded.peers[2].psk, &after_rotation.peers[2].psk);
    try std.testing.expect(!std.mem.eql(u8, &expanded.peers[1].psk, &after_rotation.peers[1].psk));
    try std.testing.expectEqualSlices(u8, &after_rotation.peers[1].psk, &branch.peers[0].psk);
}

test "inventory rejects ambiguity, bad routes and unrepresentable site exports" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const cases = .{
        .{ error.DuplicateSpokeName, "\"spokes\":[\"noc\",\"noc\"]" },
        .{ error.InvalidSpokeName, "\"spokes\":[\"../noc\"]" },
        .{ error.SubnetOverlap, "\"spokes\":[\"noc\"],\"underlay_subnets\":[\"10.70.0.0/16\"]" },
        .{ error.UnknownField, "\"spokes\":[\"noc\"],\"site_exports\":[\"192.168.10.0/24\",\"192.168.20.0/24\"]" },
        .{ error.IncompleteLegacyEndpoints, "\"spokes\":[\"noc\"],\"legacy_endpoints\":[]" },
    };
    inline for (cases) |c| {
        try std.testing.expectError(c[0], generate(io, a, tmp.dir, "mesh", "{\"hub\":\"203.0.113.10:18020\",\"subnet\":\"10.70.0.0/24\"," ++ c[1] ++ "}", null));
    }
    try std.testing.expectError(error.ManagementSubnetTooSmall, generate(io, a, tmp.dir, "mesh",
        \\{"hub":"203.0.113.10:18020","subnet":"10.70.0.0/30","spokes":["noc","branch-01"]}
    , null));
}

test "legacy seeds must be explicit, complete and distinct" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const duplicate =
        \\{"hub":"203.0.113.10:18020","subnet":"10.70.0.0/24","spokes":["a","b"],
        \\"legacy_endpoints":[{"name":"a","endpoint":"203.0.113.11:18020"},{"name":"b","endpoint":"203.0.113.11:18020"}]}
    ;
    try std.testing.expectError(error.DuplicateEndpoint, generate(io, a, tmp.dir, "mesh", duplicate, null));
    const legacy =
        \\{"hub":"203.0.113.10:18020","subnet":"10.70.0.0/24","spokes":["a","b"],
        \\"legacy_endpoints":[{"name":"b","endpoint":"203.0.113.11:18020"},{"name":"a","endpoint":"203.0.113.12:18020"}]}
    ;
    _ = try generate(io, a, tmp.dir, "mesh", legacy, null);
    const out = try tmp.dir.openDir(io, "mesh", .{});
    defer out.close(io);
    const hub = try readConfigForTest(out, "hub.json");
    try std.testing.expectEqual(try config.parseEndpoint("203.0.113.12:18020"), hub.peers[0].endpoint.?);
    try std.testing.expectEqual(try config.parseEndpoint("203.0.113.11:18020"), hub.peers[1].endpoint.?);
}

test "generation refuses a shared output directory or an existing mesh without its state" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "shared", private_dir);
    const out = try tmp.dir.openDir(io, "shared", .{ .iterate = true });
    defer out.close(io);
    try out.setPermissions(io, Io.Dir.Permissions.fromMode(0o755));
    try std.testing.expectError(error.InsecureOutputDirectory, generate(io, a, tmp.dir, "shared", fixture, null));
    try out.setPermissions(io, private_dir);
    try writePrivate(io, out, "hub.json", "existing configuration");
    try std.testing.expectError(error.MissingProvisioningState, generate(io, a, tmp.dir, "shared", fixture, null));
    const bytes = try readContents(io, a, out, "hub.json", true);
    defer a.free(bytes);
    try std.testing.expectEqualStrings("existing configuration\n", bytes);
}
