//! Task 2: Configuration snapshot & sanity check.
//!
//! Parse `config.json` once at startup via `std.json`; if the file is missing
//! the caller falls back to the comptime hard-coded default. Malformed JSON or
//! an out-of-range field aborts startup (the daemon never silently runs a
//! half-valid config). This module is pure (no file I/O) so it stays portable
//! and unit-testable on any host; the actual file read lives in `main.zig`.

const std = @import("std");
const build_options = @import("build_options");
const sys = @import("sys.zig");
const netplan = @import("netplan.zig");

pub const MTU_MIN: u16 = 68;
pub const MTU_MAX: u16 = 1500;

/// Default inner (TUN) MTU. Derived from the live wire constants so it stays the
/// largest inner packet that fits without fragmentation on the dominant 1500-byte
/// IPv4 underlay (issue #98) — never a second hard-coded literal that could drift.
/// Operators on jumbo / known-larger paths raise `local_tun_mtu` explicitly.
pub const DEFAULT_TUN_MTU: u16 = netplan.maxTunMtu(netplan.DEFAULT_PATH_MTU);

/// Maximum number of mesh peers a single node can be configured with. Fixed at
/// compile time so the registry and parsed config stay zero-allocation,
/// fixed-capacity arrays (issue #5). Set via the `-Dmax-peers` build option
/// (default 32, capped at 128); a hub manages at most this many spokes.
/// `uds.MAX_POLICY_ENTRIES` is derived from this value (default 32 → 272).
pub const MAX_PEERS: usize = build_options.max_peers;

/// Maximum length of an optional, human-readable peer name (e.g. `bj-office-gw`).
/// Bounded so the name lives in a fixed-capacity buffer with no heap allocation;
/// over-long values are rejected at parse. METADATA ONLY: the name is never an
/// identity/auth/routing input (it never feeds key derivation, the wire `key_id`,
/// peer matching, or policy), it only labels a peer in `subnetra status`.
pub const MAX_PEER_NAME_LEN: usize = 32;

/// Legacy route budget. Routed profiles share a separate pool of LANs.
pub const MAX_ROUTES: usize = 8;
pub const MAX_EXPORTS = 128;
pub const MAX_SITE_EXPORTS = 8;
pub const MAX_INPUT = 64 * 1024;
pub const MAX_INITIAL = @as(usize, @max(MAX_PEERS, 2)) + MAX_EXPORTS;

/// Maximum number of UDP ports a single node can listen on simultaneously
/// (multi-port listening). Fixed so the reactor's per-port socket set stays
/// resident and zero-allocation. The default is `DEFAULT_LISTEN_PORTS`; an
/// operator lists ports EXPLICITLY (an array — never a computed range) so the
/// set is auditable and reproducible across a mesh.
pub const MAX_LISTEN_PORTS: usize = 8;

/// Default UDP listen ports when the config omits `listen_ports`/`listen_port`.
/// DELIBERATELY NOT 51820 (WireGuard's well-known port): binding the canonical
/// VPN port is itself a protocol fingerprint that undermines header obfuscation.
/// Three non-adjacent high ports reduce the blast radius of a single blocked
/// port — a node stays reachable on the others — without resembling a scan-range.
pub const DEFAULT_LISTEN_PORTS = [_]u16{ 18020, 18023, 18026 };

/// `DEFAULT_LISTEN_PORTS` widened to the fixed `MAX_LISTEN_PORTS` array (trailing
/// entries zero), so it can be the comptime default of `Config.listen_ports`.
const default_listen_ports_padded: [MAX_LISTEN_PORTS]u16 = blk: {
    var a = @as([MAX_LISTEN_PORTS]u16, @splat(0));
    for (DEFAULT_LISTEN_PORTS, 0..) |p, i| a[i] = p;
    break :blk a;
};

/// 32-byte pre-shared key (PSK).
pub const Psk = [32]u8;

/// Deployment role for the simplified config (issue #21). `manual` (the default)
/// preserves the original low-level behavior: the policy tree starts empty and
/// the operator installs rules at runtime via `subnetra`. `hub`/`spoke` make the
/// daemon AUTO-DERIVE the initial policy from the peer/route declarations so no
/// hand-written forwarding rules are needed. Routed roles add local prefix
/// bindings and LAN group checks while keeping the wire format unchanged.
pub const Role = enum {
    manual,
    hub,
    spoke,
    routed_hub,
    routed_spoke,

    pub fn routed(self: Role) bool {
        return self == .routed_hub or self == .routed_spoke;
    }
    pub fn hubRole(self: Role) bool {
        return self == .hub or self == .routed_hub;
    }
    pub fn spokeRole(self: Role) bool {
        return self == .spoke or self == .routed_spoke;
    }
};

/// Default built-in keepalive interval (seconds) for `role=spoke` when the config
/// omits `keepalive_secs` (issue #96). Chosen well under the common ~30s UDP NAT
/// mapping timeout so the pinhole never lapses, while staying light (one ~36-byte
/// datagram per interval). Hub/manual roles default to 0 (disabled).
pub const DEFAULT_SPOKE_KEEPALIVE_SECS: u32 = 20;

/// The keepalive default for a role when the config omits `keepalive_secs`:
/// non-zero only for a spoke, which is the side that sits behind NAT.
fn defaultKeepaliveSecs(role: Role) u32 {
    return switch (role) {
        .spoke, .routed_spoke => DEFAULT_SPOKE_KEEPALIVE_SECS,
        else => 0,
    };
}

/// The listen-port set for a role when the config omits BOTH `listen_ports` and
/// `listen_port`. A spoke sits behind NAT and is never the targeted endpoint —
/// the hub always replies to the spoke's source port — so it only needs ONE
/// listen port; extra ports on a spoke would just sit idle (multi-port listening
/// is a fault-tolerance feature for the reachable side). A hub (and `manual`) IS
/// the reachable endpoint, so it binds the full default set so a single blocked
/// port does not take it offline. The spoke takes the primary (first) default
/// port; an explicit `listen_ports` always overrides this.
fn defaultListenPorts(role: Role) []const u16 {
    return switch (role) {
        .spoke, .routed_spoke => DEFAULT_LISTEN_PORTS[0..1],
        else => DEFAULT_LISTEN_PORTS[0..],
    };
}

pub const SanityError = error{
    InvalidRoutedConfig,
    MtuOutOfRange,
    SubnetOverlap,
    InvalidPsk,
    DuplicatePsk,
    /// A spoke or manual node cannot start without an initial return address.
    InvalidEndpoint,
    /// role=hub: a peer's `allowed_src` is the permissive 0.0.0.0/0, so it could
    /// claim (and source-spoof) the whole address space. Each hub peer must own
    /// a specific prefix.
    HubPeerNeedsAllowedSrc,
    /// role=hub: two peers' `allowed_src` prefixes overlap, so a packet's
    /// destination (and a peer's spoof surface) is ambiguous between them.
    HubAllowedSrcOverlap,
    /// role=spoke: a spoke must point at exactly one hub peer.
    SpokeNeedsOneHub,
    /// role=spoke: the spoke declares no local delivery target (neither
    /// `local_routes` nor `local_tun_ip`), so inbound tunnel traffic has nowhere
    /// to land.
    SpokeMissingLocal,
    /// role=spoke: a `local_routes` entry is 0.0.0.0/0, which would tie the
    /// default hub route and trap ALL traffic locally — almost always a mistake.
    SpokeLocalRouteTooBroad,
    /// A mesh id (this node's `local_id` or a peer's `id`) exceeds 65535 and so
    /// cannot fit the 16-bit on-wire `key_id` selector (issue #34).
    PeerIdOutOfRange,
    /// No UDP listen port configured (empty `listen_ports`). A node must bind at
    /// least one port to be reachable.
    NoListenPort,
    /// More listen ports configured than `MAX_LISTEN_PORTS`.
    TooManyListenPorts,
    /// A listen port is 0 (the kernel would pick an ephemeral port, defeating a
    /// fixed, peer-known endpoint).
    InvalidListenPort,
    /// The same listen port appears twice — the second bind to it always fails.
    DuplicateListenPort,
    InvalidSpokePortPin,
};

/// CIDR string parse errors (canonical home; re-exported by `policy.zig`).
pub const CidrError = error{
    MissingSlash,
    InvalidOctet,
    InvalidPrefix,
};

/// "IP:port" endpoint parse errors.
pub const EndpointError = error{
    MissingColon,
    InvalidOctet,
    InvalidPort,
};

/// A CIDR subnet (network address + prefix length).
pub const Cidr = struct {
    /// Network address in host byte order.
    network: u32,
    prefix: u6,

    pub fn mask(self: Cidr) u32 {
        if (self.prefix == 0) return 0;
        return @as(u32, 0xffff_ffff) << @intCast(32 - @as(u6, self.prefix));
    }

    /// Whether two subnets overlap in address space.
    pub fn overlaps(a: Cidr, b: Cidr) bool {
        const m = a.mask() & b.mask();
        return (a.network & m) == (b.network & m);
    }

    /// Whether a host-byte-order address falls inside this subnet. A /0 subnet
    /// (the permissive default) contains every address.
    pub fn contains(self: Cidr, ip: u32) bool {
        const m = self.mask();
        return (ip & m) == (self.network & m);
    }
};

/// A configured mesh peer: its mesh id, UDP endpoint (network byte order, ready
/// for `sendto`), and the inner source prefix bound to that endpoint. Inbound
/// packets whose inner IPv4 source falls outside `allowed_src` are dropped, so
/// an authenticated spoke cannot spoof another node's address (issue #5).
///
/// SECURITY NOTE: when `allowed_src` is omitted in config.json it defaults to
/// the permissive `0.0.0.0/0`, which accepts ANY inner source from that peer and
/// therefore disables the anti-spoofing guarantee for it. Operators should set a
/// tight prefix (typically the spoke's /32 or its assigned subnet) on every peer
/// of a hub. The default stays permissive only so single-link / trusted setups
/// keep working without extra configuration.
pub const PeerSpec = struct {
    id: u32,
    /// Numeric seed, or null for a hub that waits for authenticated traffic.
    endpoint: ?sys.sockaddr.in,
    allowed_src: Cidr = .{ .network = 0, .prefix = 0 },
    /// Private per-link pre-shared key (issue #13). Each peer link has its OWN
    /// secret, so compromising one spoke's PSK cannot derive any other link's
    /// keys. Both ends of a link must configure the SAME value for that link;
    /// distinct links must use DISTINCT keys (enforced by `validate`).
    psk: Psk = @as([32]u8, @splat(0)),
    /// Optional human-readable label for this peer (observability only). Stored
    /// in a fixed-capacity buffer; `name_len == 0` means unset. METADATA ONLY:
    /// never read by the data plane and never an identity/auth/routing input.
    name: [MAX_PEER_NAME_LEN]u8 = undefined,
    name_len: usize = 0,

    /// The configured peer name as a slice (empty when unset).
    pub fn nameSlice(self: *const PeerSpec) []const u8 {
        return self.name[0..self.name_len];
    }
};

/// Validate and copy an optional peer name into `dst`, returning its length.
/// Rejects over-long names and any non-printable byte: the value is echoed to a
/// terminal in `subnetra status`, so it must not carry escape/control sequences.
pub fn parsePeerName(dst: *[MAX_PEER_NAME_LEN]u8, text: []const u8) error{ PeerNameTooLong, PeerNameInvalidChar }!usize {
    if (text.len > MAX_PEER_NAME_LEN) return error.PeerNameTooLong;
    for (text) |ch| {
        // Printable ASCII only (0x20 space .. 0x7E '~'); reject control chars.
        if (ch < 0x20 or ch > 0x7e) return error.PeerNameInvalidChar;
    }
    @memcpy(dst[0..text.len], text);
    return text.len;
}

/// Parse "A.B.C.D/P" into a Cidr (network in host byte order).
pub fn parseCidr(text: []const u8) CidrError!Cidr {
    const slash = std.mem.indexOfScalar(u8, text, '/') orelse return CidrError.MissingSlash;
    const addr_str = text[0..slash];
    const prefix_str = text[slash + 1 ..];

    var octets: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, addr_str, '.');
    var i: usize = 0;
    while (it.next()) |part| : (i += 1) {
        if (i >= 4) return CidrError.InvalidOctet;
        octets[i] = std.fmt.parseInt(u8, part, 10) catch return CidrError.InvalidOctet;
    }
    if (i != 4) return CidrError.InvalidOctet;

    const prefix = std.fmt.parseInt(u8, prefix_str, 10) catch return CidrError.InvalidPrefix;
    if (prefix > 32) return CidrError.InvalidPrefix;

    const network = std.mem.readInt(u32, &octets, .big);
    return .{ .network = network, .prefix = @intCast(prefix) };
}

/// Parse "A.B.C.D:port" into a `sockaddr.in` (address + port in network byte
/// order, ready to hand to `sendto`).
pub fn parseEndpoint(text: []const u8) EndpointError!sys.sockaddr.in {
    const colon = std.mem.lastIndexOfScalar(u8, text, ':') orelse return EndpointError.MissingColon;
    const ip_str = text[0..colon];
    const port_str = text[colon + 1 ..];

    var octets: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, ip_str, '.');
    var i: usize = 0;
    while (it.next()) |part| : (i += 1) {
        if (i >= 4) return EndpointError.InvalidOctet;
        octets[i] = std.fmt.parseInt(u8, part, 10) catch return EndpointError.InvalidOctet;
    }
    if (i != 4) return EndpointError.InvalidOctet;

    const port = std.fmt.parseInt(u16, port_str, 10) catch return EndpointError.InvalidPort;
    if (port == 0) return EndpointError.InvalidPort;

    return .{
        .family = sys.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        // `octets` already hold the address in network byte order; reinterpret
        // their bytes as the u32 the kernel expects (memory layout preserved).
        .addr = @bitCast(octets),
    };
}

/// Immutable after parsing. Slot offsets survive Config and registry copies.
pub const Lans = struct {
    pool: [MAX_EXPORTS]Cidr = undefined,
    ends: [MAX_PEERS + 1]u8 = @splat(0),
    groups: [MAX_PEERS]std.StaticBitSet(MAX_PEERS) = @splat(.empty),

    pub fn sources(self: *const Lans, slot: usize) []const Cidr {
        return self.pool[self.ends[slot]..self.ends[slot + 1]];
    }
    pub fn contains(self: *const Lans, slot: usize, ip: u32) bool {
        for (self.sources(slot)) |net| if (net.contains(ip)) return true;
        return false;
    }
};

pub fn privatePrefix(net: Cidr) bool {
    return (net.prefix >= 8 and net.network >> 24 == 10) or
        (net.prefix >= 12 and net.network >> 20 == 0xac1) or
        (net.prefix >= 16 and net.network >> 16 == 0xc0a8);
}

pub const Config = struct {
    lans: Lans = .{},
    /// Reserved legacy config field. Not used to select a codec, authenticate
    /// a link, or gate old parsers; v1 wire version is independent.
    negotiation_version: u8 = 1,
    /// Tunnel MTU.
    local_tun_mtu: u16 = DEFAULT_TUN_MTU,
    /// Local UDP listen ports (multi-port listening). The node binds one UDP
    /// socket per port and is reachable on ALL of them; inbound datagrams are
    /// accepted from any. By default replies go back out the socket the
    /// peer was last heard on (NAT-correct return path). Only the first
    /// `listen_port_count` entries are valid. Defaults to `DEFAULT_LISTEN_PORTS`
    /// (NOT 51820). Listed EXPLICITLY in config — never a computed range.
    listen_ports: [MAX_LISTEN_PORTS]u16 = default_listen_ports_padded,
    listen_port_count: usize = DEFAULT_LISTEN_PORTS.len,
    /// Explicit static egress choice for an externally supervised multi-port spoke.
    pin_spoke_tx: bool = false,
    /// Virtual subnet (default 10.0.0.0/24).
    virtual_subnet: Cidr = .{ .network = 0x0A00_0000, .prefix = 24 },
    /// Optional local TUN interface address (host address + prefix), used only
    /// to emit `--print-network-plan` host setup commands. The daemon does NOT
    /// configure host addressing itself; this is operator guidance. `null` when
    /// unset (config field omitted), in which case the plan emits a placeholder.
    local_tun_ip: ?Cidr = null,
    /// This node's own mesh id, used to derive directional per-link keys. Must
    /// be non-zero and distinct from every peer id when `peers` is non-empty
    /// (issue #5). Zero means "single-node / no mesh configured".
    local_id: u32 = 0,
    /// Configured mesh peers (fixed-capacity, zero-allocation). Only the first
    /// `peer_count` entries are valid. Each peer carries its own private PSK
    /// (issue #13); there is no mesh-wide shared key.
    peers: [MAX_PEERS]PeerSpec = undefined,
    peer_count: usize = 0,

    /// Deployment role (issue #21). `manual` keeps the original behavior (empty
    /// initial policy); `hub`/`spoke` auto-derive the bootstrap policy.
    role: Role = .manual,
    /// role=spoke: subnets this node delivers LOCALLY (to its own TUN/host). When
    /// empty, `local_tun_ip` (as a /32) is used. Only the first
    /// `local_route_count` are valid.
    local_routes: [MAX_SITE_EXPORTS + 1]Cidr = undefined,
    local_route_count: usize = 0,
    /// role=spoke: subnets reachable THROUGH the hub. When empty, the spoke
    /// routes `virtual_subnet` to the hub (the overlay default). Only the first
    /// `remote_route_count` are valid.
    remote_routes: [MAX_EXPORTS + 1]Cidr = undefined,
    remote_route_count: usize = 0,

    /// Built-in spoke→hub NAT keepalive interval in seconds (issue #96). `0`
    /// disables it (the hub/manual default). A NATed `role=spoke` defaults to
    /// `DEFAULT_SPOKE_KEEPALIVE_SECS` so its UDP pinhole and the hub's learned
    /// endpoint stay fresh with no external pinger; set explicitly to override or
    /// to disable. Resolved in `fromJson` from the (optional) wire field. When
    /// `obfuscate` is on, the reactor randomizes each interval within
    /// `[secs/2, secs]` (never exceeding this NAT-safe ceiling) so the keepalive
    /// cadence carries no fixed period to fingerprint.
    keepalive_secs: u32 = 0,

    /// Header obfuscation (traffic-analysis countermeasure). When true, every
    /// datagram's 20-byte cleartext header is XOR-masked on the wire with a
    /// per-packet pad derived from the link key and the datagram's AEAD tag, so
    /// the protocol exposes no fixed fingerprint (constant version, repeated
    /// epoch, low monotonic seq) to a passive observer; the spoke also randomizes
    /// its keepalive cadence (see `Reactor.nextKeepaliveDueNs`) so the timing is
    /// not itself a fingerprint. It is NOT negotiated (Subnetra performs no
    /// handshake): every node in a mesh MUST set the same value, or all traffic
    /// fails to de-mask and then fails authentication (fail-closed). Defaults ON
    /// (stealth by default); set `false` to opt out, which leaves the wire
    /// byte-identical to a node that never had the feature (and keeps the header
    /// readable in a packet capture for debugging).
    obfuscate: bool = true,

    /// Compile-time hardcoded fallback config (used when config.json is
    /// missing). Note: it has zero peers, which `validate()` deliberately
    /// rejects — the default config is intentionally NON-RUNNABLE until real
    /// peers with private PSKs are provisioned via config.json (iron law #5).
    pub fn default() Config {
        return .{};
    }

    /// The valid listen ports as a slice (only the first `listen_port_count`).
    pub fn listenPorts(self: *const Config) []const u16 {
        return self.listen_ports[0..self.listen_port_count];
    }

    /// The primary listen port (the first configured), used for single-value
    /// display surfaces (startup banner, `subnetra status`) where listing every
    /// port would be noise. Returns 0 only on a (rejected) empty port set.
    pub fn primaryPort(self: *const Config) u16 {
        return if (self.listen_port_count == 0) 0 else self.listen_ports[0];
    }

    /// Foolproof boundary checks: at least one authenticated peer link with a
    /// non-zero, per-link-unique PSK (issue #13) + MTU range + virtual/host
    /// subnet overlap. A config without a usable per-peer PSK is rejected so the
    /// daemon can never start unauthenticated.
    pub fn validate(self: Config, host_subnets: []const Cidr) SanityError!void {
        // A runnable node must have at least one peer link, each with a real
        // (non-zero) private key. Zero peers keeps the compile-time default
        // non-runnable (iron law #5).
        if (self.peer_count == 0) return SanityError.InvalidPsk;
        var i: usize = 0;
        while (i < self.peer_count) : (i += 1) {
            if (std.mem.allEqual(u8, &self.peers[i].psk, 0)) return SanityError.InvalidPsk;
            // Reusing one PSK across links would let a single compromised peer
            // derive every other link's keys, defeating the per-peer model.
            var j: usize = i + 1;
            while (j < self.peer_count) : (j += 1) {
                if (std.mem.eql(u8, &self.peers[i].psk, &self.peers[j].psk)) {
                    return SanityError.DuplicatePsk;
                }
            }
        }
        if (self.local_tun_mtu < MTU_MIN or self.local_tun_mtu > MTU_MAX) {
            return SanityError.MtuOutOfRange;
        }
        // A runnable node must listen on at least one UDP port, each non-zero and
        // distinct (binding the same port twice always fails the second bind).
        if (self.pin_spoke_tx and (!self.role.spokeRole() or self.listen_port_count < 2)) return SanityError.InvalidSpokePortPin;
        if (self.listen_port_count == 0) return SanityError.NoListenPort;
        if (self.listen_port_count > MAX_LISTEN_PORTS) return SanityError.TooManyListenPorts;
        {
            var pi: usize = 0;
            while (pi < self.listen_port_count) : (pi += 1) {
                if (self.listen_ports[pi] == 0) return SanityError.InvalidListenPort;
                var pj: usize = pi + 1;
                while (pj < self.listen_port_count) : (pj += 1) {
                    if (self.listen_ports[pi] == self.listen_ports[pj]) return SanityError.DuplicateListenPort;
                }
            }
        }
        // Mesh ids ride the 16-bit on-wire key_id selector (issue #34), so this
        // node's id and every peer id must fit u16.
        if (self.local_id > 0xFFFF) return SanityError.PeerIdOutOfRange;
        i = 0;
        while (i < self.peer_count) : (i += 1) {
            if (self.peers[i].id > 0xFFFF) return SanityError.PeerIdOutOfRange;
            if (!self.role.hubRole() and self.peers[i].endpoint == null) return SanityError.InvalidEndpoint;
        }
        for (host_subnets) |hs| {
            if (self.virtual_subnet.overlaps(hs)) return SanityError.SubnetOverlap;
        }

        // Role-specific structural checks (issue #21). `manual` adds none.
        switch (self.role) {
            .manual => {},
            .hub, .routed_hub => {
                // Each hub peer must own a SPECIFIC, NON-OVERLAPPING source
                // prefix: it is reused as the relay destination AND the
                // anti-spoof source binding, so overlap makes both ambiguous.
                // Check every prefix first so a permissive 0.0.0.0/0 reports the
                // specific "needs allowed_src" error rather than a generic overlap.
                var hi: usize = 0;
                while (hi < self.peer_count) : (hi += 1) {
                    if (self.peers[hi].allowed_src.prefix == 0) {
                        return SanityError.HubPeerNeedsAllowedSrc;
                    }
                }
                hi = 0;
                while (hi < self.peer_count) : (hi += 1) {
                    var hj: usize = hi + 1;
                    while (hj < self.peer_count) : (hj += 1) {
                        if (self.peers[hi].allowed_src.overlaps(self.peers[hj].allowed_src)) {
                            return SanityError.HubAllowedSrcOverlap;
                        }
                    }
                }
            },
            .spoke, .routed_spoke => {
                if (self.peer_count != 1) return SanityError.SpokeNeedsOneHub;
                if (self.local_route_count == 0 and self.local_tun_ip == null) {
                    return SanityError.SpokeMissingLocal;
                }
                var si: usize = 0;
                while (si < self.local_route_count) : (si += 1) {
                    if (self.local_routes[si].prefix == 0) {
                        return SanityError.SpokeLocalRouteTooBroad;
                    }
                }
            },
        }
        if (self.role.routed()) try self.validateRouted(host_subnets);
    }

    fn validateRouted(self: *const Config, underlays: []const Cidr) SanityError!void {
        const invalid = error.InvalidRoutedConfig;
        const overlay = self.virtual_subnet;
        if (!privatePrefix(overlay) or overlay.network & ~overlay.mask() != 0) return invalid;
        const peers = self.peers[0..self.peer_count];
        const local = self.local_routes[0..self.local_route_count];
        const remote = self.remote_routes[0..self.remote_route_count];
        const imported = self.lans.pool[0..self.lans.ends[self.peer_count]];
        if (self.role == .routed_hub) {
            if (local.len != 0 or remote.len != 0 or self.local_tun_ip != null) return invalid;
            for (peers) |p| if (p.allowed_src.prefix != 32 or !overlay.contains(p.allowed_src.network)) return invalid;
        } else {
            const ip = self.local_tun_ip orelse return invalid;
            if (ip.prefix != 32 or !overlay.contains(ip.network) or !std.meta.eql(peers[0].allowed_src, overlay)) return invalid;
            if (local.len == 0 or !std.meta.eql(local[0], ip) or remote.len != imported.len + 1 or !std.meta.eql(remote[0], overlay)) return invalid;
            for (remote[1..], imported) |dst, src| if (!std.meta.eql(dst, src)) return invalid;
            if (imported.len + local.len - 1 > MAX_EXPORTS) return invalid;
        }
        const own = if (local.len == 0) local else local[1..];
        for (peers) |p| if (p.endpoint) |ep| {
            if (overlay.contains(std.mem.bigToNative(u32, ep.addr))) return error.SubnetOverlap;
        };
        for ([_][]const Cidr{ imported, own }) |nets| {
            for (nets, 0..) |net, idx| {
                if (!privatePrefix(net) or net.network & ~net.mask() != 0) return invalid;
                if (net.overlaps(overlay)) return error.SubnetOverlap;
                for (nets[0..idx]) |prev| if (net.overlaps(prev)) return error.SubnetOverlap;
                for (underlays) |u| if (net.overlaps(u)) return error.SubnetOverlap;
                for (peers) |p| if (p.endpoint) |ep| {
                    if (net.contains(std.mem.bigToNative(u32, ep.addr))) return error.SubnetOverlap;
                };
            }
        }
        for (own) |net| for (imported) |other| {
            if (net.overlaps(other)) return error.SubnetOverlap;
        };
    }

    fn slot(self: *const Config, id: u32) !usize {
        for (self.peers[0..self.peer_count], 0..) |p, i| if (p.id == id) return i;
        return error.UnknownGroupMember;
    }

    /// On-wire JSON schema. Defaults mirror `Config` so a partial document is
    /// valid; `virtual_subnet` is a CIDR string. The mesh-wide top-level `psk`
    /// was removed in issue #13 — it is kept here only as a tripwire so an old
    /// config that still carries it is loudly rejected (see `fromJson`). Unknown
    /// fields are otherwise ignored so forward-compatible keys do not break
    /// parsing.
    const Wire = struct {
        lan_groups: ?[]const []const u32 = null,
        negotiation_version: u8 = 1,
        psk: []const u8 = "",
        local_tun_mtu: u16 = DEFAULT_TUN_MTU,
        /// Multi-port listening (preferred): an EXPLICIT array of UDP ports to
        /// bind, e.g. `[18020, 18023, 18026]`. Omitted (`null`) falls back to the
        /// singular `listen_port`, then to `DEFAULT_LISTEN_PORTS`. Never a range —
        /// list ports individually so the set is auditable.
        listen_ports: ?[]const u16 = null,
        pin_spoke_tx: bool = false,
        /// Single-port back-compat / convenience. Omitted (`null`) and no
        /// `listen_ports` means `DEFAULT_LISTEN_PORTS`. Ignored when
        /// `listen_ports` is present.
        listen_port: ?u16 = null,
        virtual_subnet: []const u8 = "10.0.0.0/24",
        local_tun_ip: []const u8 = "",
        local_id: u32 = 0,
        peers: []const WirePeer = &.{},
        role: []const u8 = "manual",
        local_routes: []const []const u8 = &.{},
        remote_routes: []const []const u8 = &.{},
        /// Optional (issue #96): omitted (`null`) means "use the role default"
        /// (`defaultKeepaliveSecs`); present means an explicit override, including
        /// `0` to disable keepalive on a spoke.
        keepalive_secs: ?u32 = null,
        /// Optional header obfuscation toggle. Omitted defaults to `true`
        /// (stealth by default); set `false` to opt out. MUST be set identically
        /// on every node in a mesh (it is not negotiated).
        obfuscate: bool = true,
    };

    /// On-wire schema for a single mesh peer. `psk` is this link's private
    /// pre-shared key, a required 64-char hex string (issue #13).
    const WirePeer = struct {
        // Reject the ambiguous plural spelling even in legacy files.
        allowed_srcs: ?[]const []const u8 = null,
        lan_sources: ?[]const []const u8 = null,
        id: u32 = 0,
        endpoint: ?[]const u8 = null,
        allowed_src: []const u8 = "0.0.0.0/0",
        psk: []const u8 = "",
        /// Optional human-readable label (issue: peer name). Omitted (`""`) keeps
        /// the peer anonymous; over-long or non-printable values are rejected.
        name: []const u8 = "",
    };

    /// Parse a config.json document. Returns a fully-owned `Config` (no slices
    /// borrowed from the input or the parse arena). Propagates JSON syntax
    /// errors so the caller can abort startup. Does NOT run `validate`; the
    /// caller invokes it after loading.
    pub fn fromJson(allocator: std.mem.Allocator, slice: []const u8) !Config {
        var result: Config = undefined;
        try parseInto(allocator, slice, &result);
        return result;
    }

    // Keep the large fixed-capacity snapshot out of each error-union constant
    // in size-optimized hub builds. A failed parse never publishes the result.
    pub fn parseInto(allocator: std.mem.Allocator, slice: []const u8, cfg: *Config) !void {
        if (slice.len > MAX_INPUT) return error.ConfigTooLarge;
        const parsed = try std.json.parseFromSlice(Wire, allocator, slice, .{
            .ignore_unknown_fields = true,
        });
        defer parsed.deinit();
        const w = parsed.value;

        // The mesh-wide top-level PSK was removed in issue #13. Reject it loudly
        // rather than silently ignoring it, so operators migrate to per-peer
        // `peers[].psk` instead of believing a shared key is still in force.
        if (w.psk.len != 0) return error.InvalidPsk;

        // Parse the role up front: it is a primary attribute that selects the
        // per-role defaults below (listen ports, keepalive).
        const role = std.meta.stringToEnum(Role, w.role) orelse return error.InvalidRole;
        if (role.routed()) {
            // Old files allow extensions. Routed files must catch misspelled grants.
            const strict = try std.json.parseFromSlice(Wire, allocator, slice, .{});
            strict.deinit();
        }
        if ((role == .routed_hub) != (w.lan_groups != null)) return error.InvalidRoutedConfig;

        cfg.* = Config{
            .negotiation_version = w.negotiation_version,
            .pin_spoke_tx = w.pin_spoke_tx,
            .local_tun_mtu = w.local_tun_mtu,
            .virtual_subnet = parseCidr(w.virtual_subnet) catch return error.InvalidCidr,
            .local_tun_ip = if (w.local_tun_ip.len == 0)
                null
            else
                parseCidr(w.local_tun_ip) catch return error.InvalidCidr,
            .local_id = w.local_id,
            .role = role,
        };

        // Resolve the listen-port set: an explicit `listen_ports` array wins;
        // else the singular `listen_port`; else the role-aware default (a spoke
        // needs only one port — see `defaultListenPorts`). Listed explicitly —
        // never computed from a range (issue: multi-port listening).
        if (w.listen_ports) |ports| {
            if (ports.len == 0) return error.NoListenPort;
            if (ports.len > MAX_LISTEN_PORTS) return error.TooManyListenPorts;
            for (ports, 0..) |p, i| {
                if (p == 0) return error.InvalidListenPort;
                cfg.listen_ports[i] = p;
            }
            cfg.listen_port_count = ports.len;
        } else if (w.listen_port) |p| {
            if (p == 0) return error.InvalidListenPort;
            cfg.listen_ports[0] = p;
            cfg.listen_port_count = 1;
        } else {
            // Neither field present: fall back to the role-aware default set.
            const dflt = defaultListenPorts(role);
            for (dflt, 0..) |p, i| cfg.listen_ports[i] = p;
            cfg.listen_port_count = dflt.len;
        }

        if (w.peers.len > MAX_PEERS) return error.TooManyPeers;
        for (w.peers, 0..) |wp, i| {
            if (wp.allowed_srcs != null) return error.InvalidRoutedConfig;
            if (!role.routed() and wp.lan_sources != null) return error.InvalidRoutedConfig;
            const nets = wp.lan_sources orelse &.{};
            const start = cfg.lans.ends[i];
            if ((role == .routed_hub and nets.len > MAX_SITE_EXPORTS) or nets.len > MAX_EXPORTS - @as(usize, start)) return error.TooManyRoutes;
            cfg.lans.ends[i + 1] = @intCast(start + nets.len);
            for (nets, 0..) |text, j| cfg.lans.pool[start + j] = try parseCidr(text);
            // Every peer must carry a private 64-hex PSK; missing (empty) and
            // wrong-length both fail the length gate, malformed hex fails decode.
            if (wp.psk.len != 64) return error.InvalidPsk;
            var pk: Psk = undefined;
            _ = std.fmt.hexToBytes(pk[0..], wp.psk) catch return error.InvalidPsk;
            // Copy every field out by value so nothing borrows the parse arena.
            cfg.peers[i] = .{
                .id = wp.id,
                .endpoint = if (wp.endpoint) |text|
                    parseEndpoint(text) catch return error.InvalidEndpoint
                else if (role.hubRole())
                    null
                else
                    return error.InvalidEndpoint,
                .allowed_src = parseCidr(wp.allowed_src) catch return error.InvalidCidr,
                .psk = pk,
            };
            // Optional, bounded, printable-ASCII peer label (observability only).
            cfg.peers[i].name_len = parsePeerName(&cfg.peers[i].name, wp.name) catch
                return error.InvalidPeerName;
        }
        cfg.peer_count = w.peers.len;
        for (w.lan_groups orelse &.{}) |group| {
            if (group.len < 2 or group.len > cfg.peer_count) return error.InvalidGroup;
            var members = std.StaticBitSet(MAX_PEERS).empty;
            for (group) |id| {
                const index = try cfg.slot(id);
                if (members.isSet(index)) return error.InvalidGroup;
                members.set(index);
            }
            for (0..cfg.peer_count) |index| if (members.isSet(index)) {
                cfg.lans.groups[index].setUnion(members);
                cfg.lans.groups[index].unset(index);
            };
        }

        // Keepalive interval (issue #96): an explicit value wins; otherwise fall
        // back to the role default (spoke → DEFAULT_SPOKE_KEEPALIVE_SECS, else 0),
        // so a plain `role=spoke` config gets NAT keepalive with no extra knob.
        cfg.keepalive_secs = w.keepalive_secs orelse defaultKeepaliveSecs(role);
        cfg.obfuscate = w.obfuscate;

        // Simplified-config fields (issue #21). Parse-copy every route out by
        // value so nothing borrows the parse arena.
        const local_limit: usize = if (role.routed()) cfg.local_routes.len else MAX_ROUTES;
        if (w.local_routes.len > local_limit) return error.TooManyRoutes;
        for (w.local_routes, 0..) |r, i| {
            cfg.local_routes[i] = parseCidr(r) catch return error.InvalidCidr;
        }
        cfg.local_route_count = w.local_routes.len;

        const remote_limit: usize = if (role.routed()) cfg.remote_routes.len else MAX_ROUTES;
        if (w.remote_routes.len > remote_limit) return error.TooManyRoutes;
        for (w.remote_routes, 0..) |r, i| {
            cfg.remote_routes[i] = parseCidr(r) catch return error.InvalidCidr;
        }
        cfg.remote_route_count = w.remote_routes.len;
    }
};

const test_endpoint = sys.sockaddr.in{ .family = sys.AF.INET, .port = 1, .addr = 1 };

test "routed configs reject incomplete and ambiguous source declarations" {
    const a = std.testing.allocator;
    const peer = "\"peers\":[{\"id\":2,\"psk\":\"" ++ "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ++ "\",\"allowed_src\":\"10.0.0.2/32\",\"lan_sources\":[\"192.168.1.0/24\"]}]}";
    const hub = "{\"role\":\"routed_hub\",\"local_id\":1,";
    try std.testing.expectError(error.InvalidRoutedConfig, Config.fromJson(a, hub ++ peer));
    try std.testing.expectError(error.UnknownField, Config.fromJson(a, hub ++ "\"unknown\":true,\"lan_groups\":[]," ++ peer));
    try std.testing.expectError(error.InvalidRoutedConfig, Config.fromJson(a, "{\"role\":\"hub\"," ++ peer));
    try std.testing.expectError(error.InvalidGroup, Config.fromJson(a, hub ++ "\"lan_groups\":[[2,2]]," ++ peer));
    const cfg = try Config.fromJson(a, hub ++ "\"lan_groups\":[]," ++ peer);
    try cfg.validate(&.{});
    try std.testing.expectError(error.SubnetOverlap, cfg.validate(&.{try parseCidr("192.168.1.0/25")}));
}

test "validate: MTU out of range is rejected" {
    var cfg = Config.default();
    // provision a peer with a non-zero PSK so the MTU fuse is what fires
    cfg.peer_count = 1;
    cfg.peers[0] = .{ .id = 2, .endpoint = test_endpoint, .psk = @as([32]u8, @splat(0x5a)) };
    cfg.local_tun_mtu = 9000;
    try std.testing.expectError(SanityError.MtuOutOfRange, cfg.validate(&.{}));

    cfg.local_tun_mtu = 1452;
    try cfg.validate(&.{});
}

test "an endpoint may be omitted only for a preconfigured hub peer" {
    const link = "\"peers\":[{\"id\":2,\"allowed_src\":\"10.0.0.2/32\",\"psk\":\"" ++ "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ++ "\"}]";
    const a = std.testing.allocator;
    const hub = try Config.fromJson(a, "{\"role\":\"hub\",\"local_id\":1," ++ link ++ "}");
    try hub.validate(&.{});
    try std.testing.expect(hub.peers[0].endpoint == null);
    try std.testing.expectError(error.InvalidEndpoint, Config.fromJson(a, "{\"role\":\"spoke\",\"local_id\":1," ++ link ++ "}"));
    try std.testing.expectError(error.InvalidEndpoint, Config.fromJson(a, "{\"local_id\":1," ++ link ++ "}"));
    const explicit_empty = "{\"role\":\"hub\",\"local_id\":1,\"peers\":[{\"id\":2,\"endpoint\":\"\",\"allowed_src\":\"10.0.0.2/32\",\"psk\":\"" ++ "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ++ "\"}]}";
    try std.testing.expectError(error.InvalidEndpoint, Config.fromJson(a, explicit_empty));
}

test "default local_tun_mtu is the safe inner MTU for a 1500 underlay (issue #98)" {
    // Derived from the wire constants, never a second literal, so it cannot drift.
    try std.testing.expectEqual(@as(u16, 1436), DEFAULT_TUN_MTU);
    try std.testing.expectEqual(netplan.maxTunMtu(1500), DEFAULT_TUN_MTU);
    try std.testing.expectEqual(DEFAULT_TUN_MTU, Config.default().local_tun_mtu);
}

test "validate: a peer or local id beyond the u16 key_id range is rejected (issue #34)" {
    var cfg = Config.default();
    cfg.peer_count = 1;
    cfg.peers[0] = .{ .id = 0x1_0000, .endpoint = test_endpoint, .psk = @as([32]u8, @splat(0x5a)) };
    try std.testing.expectError(SanityError.PeerIdOutOfRange, cfg.validate(&.{}));

    // The maximum in-range id clears the gate.
    cfg.peers[0].id = 0xFFFF;
    try cfg.validate(&.{});

    // An out-of-range local_id (the egress key_id) is rejected too.
    cfg.local_id = 0x1_0000;
    try std.testing.expectError(SanityError.PeerIdOutOfRange, cfg.validate(&.{}));
}

test "validate: virtual/host subnet overlap is rejected" {
    var cfg = Config.default(); // 10.0.0.0/24
    cfg.peer_count = 1;
    cfg.peers[0] = .{ .id = 2, .endpoint = test_endpoint, .psk = @as([32]u8, @splat(0x5a)) };
    const overlap = Cidr{ .network = 0x0A00_0000, .prefix = 16 }; // 10.0.0.0/16
    try std.testing.expectError(SanityError.SubnetOverlap, cfg.validate(&.{overlap}));

    const disjoint = Cidr{ .network = 0xC0A8_0100, .prefix = 24 }; // 192.168.1.0/24
    try cfg.validate(&.{disjoint});
}

test "validate: a missing/all-zero per-peer PSK is rejected (mandatory PSK, iron law #5)" {
    // The compile-time default ships zero peers and must be non-runnable.
    const def = Config.default();
    try std.testing.expectEqual(@as(usize, 0), def.peer_count);
    try std.testing.expectError(SanityError.InvalidPsk, def.validate(&.{}));

    // A peer with an all-zero PSK is still rejected.
    var zero = Config.default();
    zero.peer_count = 1;
    zero.peers[0] = .{ .id = 2, .endpoint = test_endpoint, .psk = @as([32]u8, @splat(0)) };
    try std.testing.expectError(SanityError.InvalidPsk, zero.validate(&.{}));

    // A provisioned per-peer PSK clears the gate.
    var cfg = Config.default();
    cfg.peer_count = 1;
    cfg.peers[0] = .{ .id = 2, .endpoint = test_endpoint, .psk = @as([32]u8, @splat(0x01)) };
    try cfg.validate(&.{});
}

test "validate: reusing one PSK across peers is rejected (per-peer isolation, issue #13)" {
    var cfg = Config.default();
    cfg.peer_count = 2;
    cfg.peers[0] = .{ .id = 2, .endpoint = test_endpoint, .psk = @as([32]u8, @splat(0x5a)) };
    cfg.peers[1] = .{ .id = 3, .endpoint = test_endpoint, .psk = @as([32]u8, @splat(0x5a)) };
    try std.testing.expectError(SanityError.DuplicatePsk, cfg.validate(&.{}));

    // Distinct per-link PSKs are accepted.
    cfg.peers[1].psk = @as([32]u8, @splat(0x6b));
    try cfg.validate(&.{});
}

test "JSON Parser & Sanity Check" {
    const a = std.testing.allocator;
    const psk_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; // 64 hex chars

    // A document with a peer maps every field and decodes the hex PSK.
    const ok =
        "{ \"negotiation_version\": 1, \"local_tun_mtu\": 1400, \"listen_port\": 4000," ++
        " \"virtual_subnet\": \"10.9.0.0/24\", \"local_id\": 1, \"peers\": [" ++
        "{ \"id\": 2, \"endpoint\": \"10.0.0.2:51820\", \"psk\": \"" ++ psk_hex ++ "\" } ] }";
    const cfg = try Config.fromJson(a, ok);
    try cfg.validate(&.{});
    try std.testing.expectEqual(@as(u16, 1400), cfg.local_tun_mtu);
    // Singular `listen_port` resolves to a one-entry port set.
    try std.testing.expectEqual(@as(usize, 1), cfg.listen_port_count);
    try std.testing.expectEqual(@as(u16, 4000), cfg.primaryPort());
    try std.testing.expectEqual(@as(u32, 0x0A09_0000), cfg.virtual_subnet.network);
    try std.testing.expectEqual(@as(u6, 24), cfg.virtual_subnet.prefix);
    try std.testing.expectEqual(@as(u8, 0x01), cfg.peers[0].psk[0]);
    try std.testing.expectEqual(@as(u8, 0xef), cfg.peers[0].psk[7]);

    // A partial document falls back to per-field defaults (and zero peers): the
    // listen-port set defaults to DEFAULT_LISTEN_PORTS (NOT 51820).
    const partial = "{ \"local_tun_mtu\": 1300 }";
    const cfg2 = try Config.fromJson(a, partial);
    try std.testing.expectEqual(@as(u16, 1300), cfg2.local_tun_mtu);
    try std.testing.expectEqual(@as(usize, DEFAULT_LISTEN_PORTS.len), cfg2.listen_port_count);
    try std.testing.expectEqualSlices(u16, &DEFAULT_LISTEN_PORTS, cfg2.listenPorts());
    try std.testing.expectEqual(@as(usize, 0), cfg2.peer_count);

    // An out-of-range MTU parses but is rejected by the sanity check (fuse).
    const bad_mtu =
        "{ \"local_tun_mtu\": 9000, \"local_id\": 1, \"peers\": [" ++
        "{ \"id\": 2, \"endpoint\": \"10.0.0.2:51820\", \"psk\": \"" ++ psk_hex ++ "\" } ] }";
    const cfg3 = try Config.fromJson(a, bad_mtu);
    try std.testing.expectError(SanityError.MtuOutOfRange, cfg3.validate(&.{}));

    // Malformed JSON aborts parsing (no silent default fallback).
    try std.testing.expect(std.meta.isError(Config.fromJson(a, "{ not valid json")));

    // A malformed virtual subnet is rejected.
    try std.testing.expectError(error.InvalidCidr, Config.fromJson(a, "{ \"virtual_subnet\": \"10.0.0.0\" }"));
}

test "fromJson: explicit listen_ports array wins over the singular field and the default" {
    const a = std.testing.allocator;

    // An explicit array binds exactly those ports, in order.
    const multi = "{ \"listen_ports\": [18020, 18023, 18026], \"listen_port\": 9999 }";
    const cfg = try Config.fromJson(a, multi);
    try std.testing.expectEqualSlices(u16, &[_]u16{ 18020, 18023, 18026 }, cfg.listenPorts());
    try std.testing.expectEqual(@as(u16, 18020), cfg.primaryPort());

    // An empty array is rejected (a node must bind at least one port).
    try std.testing.expectError(error.NoListenPort, Config.fromJson(a, "{ \"listen_ports\": [] }"));

    // A zero port is rejected (would request an ephemeral kernel-chosen port).
    try std.testing.expectError(error.InvalidListenPort, Config.fromJson(a, "{ \"listen_ports\": [0] }"));

    // More than MAX_LISTEN_PORTS is rejected.
    try std.testing.expectError(
        error.TooManyListenPorts,
        Config.fromJson(a, "{ \"listen_ports\": [1,2,3,4,5,6,7,8,9] }"),
    );

    // A duplicated port parses but is caught by the validate fuse. Give the
    // config one valid peer so validate reaches the port check (the peer/PSK
    // gates run first).
    var dup = try Config.fromJson(a, "{ \"listen_ports\": [18020, 18020] }");
    dup.peer_count = 1;
    dup.peers[0] = .{ .id = 2, .endpoint = test_endpoint, .psk = @as([32]u8, @splat(0x01)) };
    try std.testing.expectError(SanityError.DuplicateListenPort, dup.validate(&.{}));

    // The default port set passes the fuse (one peer present).
    var ok = Config.default();
    ok.peer_count = 1;
    ok.peers[0] = .{ .id = 2, .endpoint = test_endpoint, .psk = @as([32]u8, @splat(0x01)) };
    try ok.validate(&.{});
    try std.testing.expectEqualSlices(u16, &DEFAULT_LISTEN_PORTS, ok.listenPorts());
}

test "fromJson: a top-level mesh-wide psk is loudly rejected (issue #13 tripwire)" {
    const a = std.testing.allocator;
    const psk_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    // The mesh-wide top-level PSK was removed in #13; an old config carrying it
    // must fail rather than be silently ignored.
    const old = "{ \"psk\": \"" ++ psk_hex ++ "\" }";
    try std.testing.expectError(error.InvalidPsk, Config.fromJson(a, old));
}

test "fromJson: a missing or malformed per-peer psk is rejected (issue #13)" {
    const a = std.testing.allocator;
    const psk_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // Missing peer psk.
    const missing = "{ \"local_id\": 1, \"peers\": [ { \"id\": 2, \"endpoint\": \"10.0.0.2:51820\" } ] }";
    try std.testing.expectError(error.InvalidPsk, Config.fromJson(a, missing));

    // Wrong-length peer psk.
    const short =
        "{ \"local_id\": 1, \"peers\": [ { \"id\": 2, \"endpoint\": \"10.0.0.2:51820\", \"psk\": \"abcd\" } ] }";
    try std.testing.expectError(error.InvalidPsk, Config.fromJson(a, short));

    // Malformed (non-hex) peer psk of the right length.
    const non_hex = "zz0123456789abcdef0123456789abcdef0123456789abcdefabcdefabcdefabcd"; // 64 chars, leading non-hex
    const bad_hex =
        "{ \"local_id\": 1, \"peers\": [ { \"id\": 2, \"endpoint\": \"10.0.0.2:51820\", \"psk\": \"" ++
        non_hex ++ "\" } ] }";
    try std.testing.expectError(error.InvalidPsk, Config.fromJson(a, bad_hex));
    _ = psk_hex;
}

test "parseCidr" {
    const c = try parseCidr("192.168.1.0/24");
    try std.testing.expectEqual(@as(u32, 0xC0A8_0100), c.network);
    try std.testing.expectEqual(@as(u6, 24), c.prefix);
    try std.testing.expectError(CidrError.MissingSlash, parseCidr("10.0.0.0"));
    try std.testing.expectError(CidrError.InvalidPrefix, parseCidr("10.0.0.0/33"));
}

test "validate: role=hub requires specific, non-overlapping peer allowed_src (issue #21)" {
    var cfg = Config.default();
    cfg.role = .hub;
    cfg.peer_count = 2;
    cfg.peers[0] = .{ .id = 2, .endpoint = test_endpoint, .allowed_src = .{ .network = 0x0A00_0002, .prefix = 32 }, .psk = @as([32]u8, @splat(0x5a)) };
    cfg.peers[1] = .{ .id = 3, .endpoint = test_endpoint, .allowed_src = .{ .network = 0x0A00_0003, .prefix = 32 }, .psk = @as([32]u8, @splat(0x6b)) };
    try cfg.validate(&.{});

    // A permissive 0.0.0.0/0 allowed_src is rejected for a hub peer.
    cfg.peers[1].allowed_src = .{ .network = 0, .prefix = 0 };
    try std.testing.expectError(SanityError.HubPeerNeedsAllowedSrc, cfg.validate(&.{}));

    // Overlapping peer prefixes are rejected (10.0.0.0/24 contains 10.0.0.3/32).
    cfg.peers[1].allowed_src = .{ .network = 0x0A00_0003, .prefix = 32 };
    cfg.peers[0].allowed_src = .{ .network = 0x0A00_0000, .prefix = 24 };
    try std.testing.expectError(SanityError.HubAllowedSrcOverlap, cfg.validate(&.{}));
}

test "validate: role=spoke needs exactly one hub and a local target (issue #21)" {
    var cfg = Config.default();
    cfg.role = .spoke;
    cfg.peers[0] = .{ .id = 1, .endpoint = test_endpoint, .psk = @as([32]u8, @splat(0x5a)) };

    // Zero peers (no hub) is rejected.
    cfg.peer_count = 0;
    try std.testing.expectError(SanityError.InvalidPsk, cfg.validate(&.{})); // caught earlier by the PSK gate

    // Two peers (ambiguous hub) is rejected.
    cfg.peer_count = 2;
    cfg.peers[1] = .{ .id = 2, .endpoint = test_endpoint, .psk = @as([32]u8, @splat(0x6b)) };
    try std.testing.expectError(SanityError.SpokeNeedsOneHub, cfg.validate(&.{}));

    // One hub but no local target (no local_routes, no local_tun_ip) is rejected.
    cfg.peer_count = 1;
    try std.testing.expectError(SanityError.SpokeMissingLocal, cfg.validate(&.{}));

    // local_tun_ip supplies the local target -> ok.
    cfg.local_tun_ip = .{ .network = 0x0A00_0002, .prefix = 24 };
    try cfg.validate(&.{});

    // A 0.0.0.0/0 local route is rejected as too broad.
    cfg.local_tun_ip = null;
    cfg.local_route_count = 1;
    cfg.local_routes[0] = .{ .network = 0, .prefix = 0 };
    try std.testing.expectError(SanityError.SpokeLocalRouteTooBroad, cfg.validate(&.{}));
}

test "fromJson: parses role and route arrays (issue #21)" {
    const a = std.testing.allocator;
    const psk_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    const spoke =
        "{ \"role\": \"spoke\", \"local_id\": 2, \"local_tun_ip\": \"10.0.0.2/24\"," ++
        " \"local_routes\": [\"10.0.0.2/32\"], \"remote_routes\": [\"192.168.31.0/24\"]," ++
        " \"peers\": [ { \"id\": 1, \"endpoint\": \"10.100.1.1:51820\", \"allowed_src\": \"10.0.0.0/24\", \"psk\": \"" ++
        psk_hex ++ "\" } ] }";
    const cfg = try Config.fromJson(a, spoke);
    try cfg.validate(&.{});
    try std.testing.expectEqual(Role.spoke, cfg.role);
    try std.testing.expectEqual(@as(usize, 1), cfg.local_route_count);
    try std.testing.expectEqual(@as(u32, 0x0A00_0002), cfg.local_routes[0].network);
    try std.testing.expectEqual(@as(usize, 1), cfg.remote_route_count);
    try std.testing.expectEqual(@as(u32, 0xC0A8_1F00), cfg.remote_routes[0].network);

    // An unknown role string is rejected.
    try std.testing.expectError(error.InvalidRole, Config.fromJson(a, "{ \"role\": \"mesh\" }"));

    // A malformed route CIDR is rejected.
    try std.testing.expectError(error.InvalidCidr, Config.fromJson(a, "{ \"local_routes\": [\"10.0.0.0\"] }"));
}

test "fromJson: keepalive_secs defaults per role and honors an explicit override (issue #96)" {
    const a = std.testing.allocator;

    // A spoke with no keepalive_secs gets the built-in NAT keepalive default.
    const spoke = try Config.fromJson(a, "{ \"role\": \"spoke\", \"local_id\": 2 }");
    try std.testing.expectEqual(DEFAULT_SPOKE_KEEPALIVE_SECS, spoke.keepalive_secs);

    // Hub and manual roles default to disabled (0).
    const hub = try Config.fromJson(a, "{ \"role\": \"hub\", \"local_id\": 1 }");
    try std.testing.expectEqual(@as(u32, 0), hub.keepalive_secs);
    const manual = try Config.fromJson(a, "{ \"local_id\": 1 }");
    try std.testing.expectEqual(@as(u32, 0), manual.keepalive_secs);

    // An explicit value always wins, including 0 to disable it on a spoke.
    const spoke_override = try Config.fromJson(a, "{ \"role\": \"spoke\", \"local_id\": 2, \"keepalive_secs\": 7 }");
    try std.testing.expectEqual(@as(u32, 7), spoke_override.keepalive_secs);
    const spoke_off = try Config.fromJson(a, "{ \"role\": \"spoke\", \"local_id\": 2, \"keepalive_secs\": 0 }");
    try std.testing.expectEqual(@as(u32, 0), spoke_off.keepalive_secs);
}

test "fromJson: listen-port default is role-aware — a spoke binds one port, a hub the full set" {
    const a = std.testing.allocator;

    // A spoke that omits listen_ports binds exactly ONE port (the primary
    // default): it sits behind NAT and is never the targeted endpoint, so extra
    // listen ports would just sit idle.
    const spoke = try Config.fromJson(a, "{ \"role\": \"spoke\", \"local_id\": 2 }");
    try std.testing.expectEqual(@as(usize, 1), spoke.listen_port_count);
    try std.testing.expectEqualSlices(u16, &[_]u16{DEFAULT_LISTEN_PORTS[0]}, spoke.listenPorts());

    // A hub (and a default/manual node) binds the full multi-port default set
    // so a single blocked port does not take the reachable endpoint offline.
    const hub = try Config.fromJson(a, "{ \"role\": \"hub\", \"local_id\": 1 }");
    try std.testing.expectEqualSlices(u16, &DEFAULT_LISTEN_PORTS, hub.listenPorts());
    const manual = try Config.fromJson(a, "{ \"local_id\": 1 }");
    try std.testing.expectEqualSlices(u16, &DEFAULT_LISTEN_PORTS, manual.listenPorts());

    // An explicit listen_ports always wins, even on a spoke (config format is
    // unchanged: the same array key, here with two entries).
    const spoke_multi = try Config.fromJson(a, "{ \"role\": \"spoke\", \"local_id\": 2, \"listen_ports\": [18020, 18023] }");
    try std.testing.expectEqualSlices(u16, &[_]u16{ 18020, 18023 }, spoke_multi.listenPorts());
}

test "fromJson: obfuscate defaults on (stealth by default) and an explicit false is honored" {
    const a = std.testing.allocator;

    // Omitted -> on: stealth by default.
    const on = try Config.fromJson(a, "{ \"local_id\": 1 }");
    try std.testing.expectEqual(true, on.obfuscate);

    // Explicitly disabled -> off, leaving the wire byte-identical to a v1 node.
    const off = try Config.fromJson(a, "{ \"local_id\": 1, \"obfuscate\": false }");
    try std.testing.expectEqual(false, off.obfuscate);
}

test "parseEndpoint: address and port land in network byte order" {
    const ep = try parseEndpoint("10.0.0.2:51820");
    try std.testing.expectEqual(sys.AF.INET, ep.family);
    // 10.0.0.2 in network byte order: bytes 0a 00 00 02.
    var addr_bytes: [4]u8 = @bitCast(ep.addr);
    try std.testing.expectEqualSlices(u8, &.{ 10, 0, 0, 2 }, &addr_bytes);
    // port 51820 = 0xCA6C; network order swaps to 0x6CCA.
    try std.testing.expectEqual(std.mem.nativeToBig(u16, 51820), ep.port);

    try std.testing.expectError(EndpointError.MissingColon, parseEndpoint("10.0.0.2"));
    try std.testing.expectError(EndpointError.InvalidPort, parseEndpoint("10.0.0.2:0"));
    try std.testing.expectError(EndpointError.InvalidOctet, parseEndpoint("10.0.0:51820"));
}

test "Cidr.contains: /0 is permissive, /32 is exact" {
    const any = Cidr{ .network = 0, .prefix = 0 };
    try std.testing.expect(any.contains(0x0A00_0002));
    try std.testing.expect(any.contains(0xFFFF_FFFF));

    const host = try parseCidr("10.0.0.2/32");
    try std.testing.expect(host.contains(0x0A00_0002));
    try std.testing.expect(!host.contains(0x0A00_0003));

    const net = try parseCidr("10.0.0.0/24");
    try std.testing.expect(net.contains(0x0A00_00FE));
    try std.testing.expect(!net.contains(0x0A00_0100));
}

test "fromJson: peers array is parsed into the registry spec" {
    const a = std.testing.allocator;
    const psk2 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const psk3 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const doc =
        "{ \"local_id\": 1, \"peers\": [" ++
        "{ \"id\": 2, \"endpoint\": \"10.0.0.2:51820\", \"allowed_src\": \"10.0.0.2/32\", \"psk\": \"" ++ psk2 ++ "\" }," ++
        "{ \"id\": 3, \"endpoint\": \"10.0.0.3:51820\", \"psk\": \"" ++ psk3 ++ "\" }" ++
        "] }";
    const cfg = try Config.fromJson(a, doc);
    try cfg.validate(&.{});
    try std.testing.expectEqual(@as(u32, 1), cfg.local_id);
    try std.testing.expectEqual(@as(usize, 2), cfg.peer_count);
    try std.testing.expectEqual(@as(u32, 2), cfg.peers[0].id);
    try std.testing.expectEqual(@as(u6, 32), cfg.peers[0].allowed_src.prefix);
    // An omitted allowed_src defaults to the permissive 0.0.0.0/0.
    try std.testing.expectEqual(@as(u6, 0), cfg.peers[1].allowed_src.prefix);
    // Each peer carries its own distinct private PSK.
    try std.testing.expectEqual(@as(u8, 0x01), cfg.peers[0].psk[0]);
    try std.testing.expectEqual(@as(u8, 0xfe), cfg.peers[1].psk[0]);

    // A malformed endpoint aborts parsing.
    const bad = "{ \"peers\": [ { \"id\": 2, \"endpoint\": \"nope\", \"psk\": \"" ++ psk2 ++ "\" } ] }";
    try std.testing.expectError(error.InvalidEndpoint, Config.fromJson(a, bad));
}

test "fromJson: optional peer name parses, omission stays anonymous, bad values rejected" {
    const a = std.testing.allocator;
    const psk2 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const psk3 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    // Peer 2 has a name; peer 3 omits it and must stay anonymous (name_len == 0).
    const doc =
        "{ \"local_id\": 1, \"peers\": [" ++
        "{ \"id\": 2, \"endpoint\": \"10.0.0.2:51820\", \"psk\": \"" ++ psk2 ++ "\", \"name\": \"bj-office-gw\" }," ++
        "{ \"id\": 3, \"endpoint\": \"10.0.0.3:51820\", \"psk\": \"" ++ psk3 ++ "\" }" ++
        "] }";
    const cfg = try Config.fromJson(a, doc);
    try cfg.validate(&.{});
    try std.testing.expectEqualStrings("bj-office-gw", cfg.peers[0].nameSlice());
    try std.testing.expectEqual(@as(usize, 0), cfg.peers[1].name_len);
    try std.testing.expectEqualStrings("", cfg.peers[1].nameSlice());

    // A name longer than MAX_PEER_NAME_LEN is rejected at parse.
    const long_name = @as([MAX_PEER_NAME_LEN + 1]u8, @splat('x'));
    const too_long =
        "{ \"local_id\": 1, \"peers\": [ { \"id\": 2, \"endpoint\": \"10.0.0.2:51820\", \"psk\": \"" ++
        psk2 ++ "\", \"name\": \"" ++ long_name ++ "\" } ] }";
    try std.testing.expectError(error.InvalidPeerName, Config.fromJson(a, too_long));

    // A name carrying a control char (here a JSON `\t` escape decoding to a tab)
    // is rejected: the value is echoed to a terminal in `subnetra status`.
    const ctrl =
        "{ \"local_id\": 1, \"peers\": [ { \"id\": 2, \"endpoint\": \"10.0.0.2:51820\", \"psk\": \"" ++
        psk2 ++ "\", \"name\": \"bad\\tname\" } ] }";
    try std.testing.expectError(error.InvalidPeerName, Config.fromJson(a, ctrl));
}

test "parsePeerName: bounds length and restricts to printable ASCII" {
    var buf: [MAX_PEER_NAME_LEN]u8 = undefined;

    const n = try parsePeerName(&buf, "colo-hub 7");
    try std.testing.expectEqual(@as(usize, 10), n);
    try std.testing.expectEqualStrings("colo-hub 7", buf[0..n]);

    // The exact maximum length is accepted; one byte over is rejected.
    const max_name = @as([MAX_PEER_NAME_LEN]u8, @splat('y'));
    _ = try parsePeerName(&buf, &max_name);
    const over_name = @as([MAX_PEER_NAME_LEN + 1]u8, @splat('z'));
    try std.testing.expectError(error.PeerNameTooLong, parsePeerName(&buf, &over_name));

    // Control chars (NUL, newline) and high bytes are rejected.
    try std.testing.expectError(error.PeerNameInvalidChar, parsePeerName(&buf, "a\x00b"));
    try std.testing.expectError(error.PeerNameInvalidChar, parsePeerName(&buf, "a\nb"));
    try std.testing.expectError(error.PeerNameInvalidChar, parsePeerName(&buf, "caf\xe9"));
}

test "per-peer PSKs derive different link keys (issue #13 AC)" {
    const a = std.testing.allocator;
    const crypto = @import("crypto.zig");
    const psk2 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const psk3 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const doc =
        "{ \"local_id\": 1, \"peers\": [" ++
        "{ \"id\": 2, \"endpoint\": \"10.0.0.2:51820\", \"psk\": \"" ++ psk2 ++ "\" }," ++
        "{ \"id\": 3, \"endpoint\": \"10.0.0.3:51820\", \"psk\": \"" ++ psk3 ++ "\" }" ++
        "] }";
    const cfg = try Config.fromJson(a, doc);

    // The hub (local_id 1) derives a TX key per link from each peer's private
    // PSK. Different PSKs ⇒ different link keys, so compromising peer 2's PSK
    // cannot forge or read peer 3's link.
    const k2 = crypto.deriveLinkKey(cfg.peers[0].psk, cfg.local_id, cfg.peers[0].id);
    const k3 = crypto.deriveLinkKey(cfg.peers[1].psk, cfg.local_id, cfg.peers[1].id);
    try std.testing.expect(!std.mem.eql(u8, &k2, &k3));
}

fn fuzzConfigParse(_: void, smith: *std.testing.Smith) anyerror!void {
    // Arbitrary JSON (or non-JSON) bytes must either produce a valid Config or
    // fail cleanly without crashing, reading out of bounds, or leaking memory.
    var buf: [4096]u8 = undefined;
    const n = smith.slice(&buf);
    var cfg: Config = undefined;
    Config.parseInto(std.testing.allocator, buf[0..n], &cfg) catch return;
    try std.testing.expect(cfg.peer_count <= MAX_PEERS);
    try std.testing.expect(cfg.listen_port_count >= 1 and cfg.listen_port_count <= MAX_LISTEN_PORTS);
    try std.testing.expect(cfg.local_tun_mtu >= MTU_MIN and cfg.local_tun_mtu <= MTU_MAX);
}

test "fuzz: Config.parseInto tolerates arbitrary input (#182)" {
    try std.testing.fuzz({}, fuzzConfigParse, .{
        .corpus = &.{
            "{}",
            "{\"role\":\"hub\",\"local_id\":1,\"peers\":[]}",
            "{\"role\":\"spoke\",\"local_id\":2,\"listen_ports\":[18020]}",
        },
    });
}

test "pin_spoke_tx is opt-in and requires a multi-port spoke" {
    const a = std.testing.allocator;
    const cfg = try Config.fromJson(a, "{\"role\":\"spoke\",\"local_id\":2,\"local_tun_ip\":\"10.0.0.2/24\",\"listen_ports\":[10101,10102],\"pin_spoke_tx\":true,\"peers\":[{\"id\":1,\"endpoint\":\"192.0.2.1:10101\",\"psk\":\"" ++ "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" ++ "\"}]}");
    try cfg.validate(&.{});
    try std.testing.expect(cfg.pin_spoke_tx);
    var bad = cfg;
    bad.role = .hub;
    try std.testing.expectError(error.InvalidSpokePortPin, bad.validate(&.{}));
    bad = cfg;
    bad.listen_port_count = 1;
    try std.testing.expectError(error.InvalidSpokePortPin, bad.validate(&.{}));
}
