//! Allocation-free Subnetra v1 datagram codec. The caller owns packet buffers
//! and peer sessions. Nothing here opens a socket, routes IP, or learns endpoints.

const std = @import("std");
const crypto = @import("crypto.zig");
const peer = @import("peer.zig");
const sys = @import("sys.zig");

/// Private wire header (packed struct, physically aligned): 1B version + 1B
/// flags + 2B key_id (issue #34, the sender's own mesh id, used by the receiver
/// to SELECT the candidate peer/key before authentication so a NATed/roaming
/// spoke is identified by its key rather than its source endpoint) + 8B boot
/// epoch (issue #14, identifies the sender's current session so the receiver can
/// derive the matching session key statelessly and scope anti-replay per
/// session) + 8B monotonic sequence number (doubles as the nonce and anti-replay
/// basis). 20 bytes total. The header is serialized field-by-field (see
/// `encodeEgress`/`decodeIngress`) rather than by memory layout, so the wire
/// format is endian-stable.
pub const WireHeader = packed struct {
    version: u8 = 1,
    flags: u8 = 0,
    /// Sender mesh id (issue #34). An UNAUTHENTICATED selector: the receiver
    /// uses it only to pick which peer's key to try; a tampered value selects a
    /// wrong key and fails authentication (fail-closed). Little-endian on wire.
    key_id: u16 = 0,
    /// Sender boot epoch (wall-clock ns at startup); never zero.
    epoch: u64,
    seq: u64,
};

pub const HEADER_LEN = @divExact(@bitSizeOf(WireHeader), 8);

/// On-wire protocol version for v1.
pub const WIRE_VERSION: u8 = 1;

/// `WireHeader.flags` bit 0 (issue #96): this datagram is a one-way spoke→hub
/// keepalive, not a tunnelled packet. Its sealed body carries NO inner IP packet
/// (zero-length plaintext). The hub authenticates it like any datagram, uses it
/// only to keep the NAT pinhole open and refresh the learned endpoint, then drops
/// it before any inner-IPv4 parsing or routing. Every other flag bit stays
/// reserved (must be zero); a datagram setting one is dropped by `decodeIngress`.
pub const FLAG_KEEPALIVE: u8 = 0b0000_0001;

/// The v1 codec ceiling, not the MTU of a particular underlay path.
pub const MAX_PLAINTEXT: u16 = 1452;
pub const MAX_WIRE: usize = HEADER_LEN + MAX_PLAINTEXT + crypto.TAG_LEN;

/// Serialize the wire header for the session's next sequence number, seal
/// `ip_pkt` after it, and return the total wire length. Allocation-free: writes
/// straight into `out`. The header carries the session `epoch` so the receiver
/// can derive the matching session key (issue #14); the body is sealed with the
/// epoch-bound session key, and `seq` is drawn from the per-session monotonic
/// counter (never reused with the same key).
pub fn encodeEgress(tx: *crypto.TxSession, key_id: u16, ip_pkt: []const u8, out: []u8) usize {
    return encodeFramed(tx, key_id, 0, ip_pkt, out);
}

/// Seal a one-way keepalive (issue #96): the same header + seal path as a data
/// packet, but with the `KEEPALIVE` flag set and an EMPTY inner payload. Returns
/// the total wire length (`HEADER_LEN + crypto.TAG_LEN`). The sealed empty body
/// still authenticates and rides the monotonic nonce + replay window exactly like
/// a data packet, so it is not a handshake and needs no reply (iron law #8).
pub fn encodeKeepalive(tx: *crypto.TxSession, key_id: u16, out: []u8) usize {
    return encodeFramed(tx, key_id, FLAG_KEEPALIVE, &.{}, out);
}

/// Shared header serialization + seal for `encodeEgress` (flags 0) and
/// `encodeKeepalive` (flags `KEEPALIVE`, empty body). Allocation-free: writes
/// straight into `out`.
fn encodeFramed(tx: *crypto.TxSession, key_id: u16, flags: u8, ip_pkt: []const u8, out: []u8) usize {
    std.debug.assert(out.len >= HEADER_LEN + ip_pkt.len + crypto.TAG_LEN);
    const seq = tx.counter.next();
    out[0] = WIRE_VERSION;
    out[1] = flags;
    std.mem.writeInt(u16, out[2..][0..2], key_id, .little); // key_id (sender mesh id)
    std.mem.writeInt(u64, out[4..][0..8], tx.epoch, .little);
    std.mem.writeInt(u64, out[12..][0..8], seq, .little);
    const sealed = crypto.seal(tx.skey, seq, ip_pkt, out[HEADER_LEN..]);
    return HEADER_LEN + sealed;
}

/// Read the `key_id` selector (the sender's mesh id) from a datagram's header
/// without authenticating it. Returns `null` only if the datagram is too short
/// to hold a header. The value is untrusted until `decodeIngress` authenticates
/// the datagram under the selected peer's key.
pub fn parseKeyId(datagram: []const u8) ?u16 {
    if (datagram.len < HEADER_LEN) return null;
    return std.mem.readInt(u16, datagram[2..][0..2], .little);
}

/// XOR-mask the 20-byte cleartext header of a freshly-encoded datagram in place,
/// hiding the protocol's only fixed / low-entropy bytes (constant `version`,
/// `flags`, the small `key_id`, the repeated `epoch`, and the low monotonic
/// `seq`) behind a per-packet pseudorandom pad (`crypto.headerMask`). The pad is
/// keyed by the directional `link_key` (so the receiver, who shares it, can
/// reverse this) and salted by the datagram's own 16-byte AEAD tag, which rides
/// the wire in the clear after the header. The body (ciphertext + tag) is left
/// untouched — it is already indistinguishable from random — so after masking the
/// WHOLE datagram looks like uniform random bytes to an observer without the PSK.
/// `wire` must be a complete datagram (header ‖ ciphertext ‖ tag), i.e. at least
/// `HEADER_LEN + crypto.TAG_LEN` bytes.
pub fn obfuscateHeaderState(state: crypto.HeaderMaskState, wire: []u8) void {
    std.debug.assert(wire.len >= HEADER_LEN + crypto.TAG_LEN);
    const tag = wire[wire.len - crypto.TAG_LEN ..];
    var mask: [HEADER_LEN]u8 = undefined;
    state.mask(tag, &mask);
    for (wire[0..HEADER_LEN], 0..) |*b, i| b.* ^= mask[i];
}

pub fn obfuscateHeader(link_key: crypto.Key, wire: []u8) void {
    obfuscateHeaderState(crypto.HeaderMaskState.init(link_key), wire);
}

/// Reverse `obfuscateHeader` for a candidate sender holding `link_key`. Computes
/// the de-mask pad from the (cleartext) tag, recovers the would-be header, and
/// only commits — de-masking `wire`'s header IN PLACE — when the recovered header
/// is self-consistent for this peer: `version == WIRE_VERSION` AND the embedded
/// `key_id == expect_id`. A wrong key yields effectively random header bytes that
/// clear both checks with probability < 2^-24, so trialing each configured peer's
/// receive link key reliably resolves the real sender. The subsequent AEAD
/// authentication in `decodeIngress` is the actual security gate: a (vanishingly
/// rare) false pre-filter match simply fails there and the datagram is dropped,
/// exactly like any other unauthenticated packet. Returns true and mutates `wire`
/// on a match; returns false and leaves `wire` untouched otherwise. The caller
/// guarantees `wire.len >= HEADER_LEN + crypto.TAG_LEN`.
pub fn tryDeobfuscateState(state: crypto.HeaderMaskState, expect_id: u32, wire: []u8) bool {
    std.debug.assert(wire.len >= HEADER_LEN + crypto.TAG_LEN);
    const tag = wire[wire.len - crypto.TAG_LEN ..];
    var mask: [HEADER_LEN]u8 = undefined;
    state.mask(tag, &mask);
    if ((wire[0] ^ mask[0]) != WIRE_VERSION) return false;
    const kid = std.mem.readInt(u16, wire[2..][0..2], .little) ^ std.mem.readInt(u16, mask[2..][0..2], .little);
    if (@as(u32, kid) != expect_id) return false;
    for (wire[0..HEADER_LEN], 0..) |*b, i| b.* ^= mask[i];
    return true;
}

pub fn tryDeobfuscate(link_key: crypto.Key, expect_id: u32, wire: []u8) bool {
    return tryDeobfuscateState(crypto.HeaderMaskState.init(link_key), expect_id, wire);
}

/// Parse, authenticate, then anti-replay check an inbound datagram against the
/// receive session. Writes the recovered IP packet into `out` and returns its
/// length, or `null` if the datagram must be dropped (malformed header,
/// stale/zero epoch, auth failure, or replay).
///
/// The header `key_id` (bytes [2..4]) is NOT validated here: it is the caller's
/// peer selector (see `selectIngressPeer`) and carries no meaning to
/// the receive session, which has already been chosen by it. A wrong `key_id`
/// selects a wrong key upstream and surfaces here as an authentication failure.
///
/// Session-epoch handling (issue #14) is forward-only: the highest
/// authenticated epoch wins. A packet from an older epoch than the one in force
/// is dropped before any crypto (cheap, and it rejects cross-session replay of a
/// retired lifetime). A packet from a newer epoch, once authenticated, adopts
/// that epoch and RESETS the replay window — this is what lets a one-sided
/// sender restart re-establish a fresh accepted session instead of being stuck
/// behind a window that ran ahead. Authentication always runs BEFORE any state
/// is mutated, so a forged higher epoch (or sequence number) can never poison
/// the session.
pub fn decodeIngress(rx: *crypto.RxSession, datagram: []const u8, out: []u8) ?usize {
    if (datagram.len < HEADER_LEN) return null;
    if (datagram[0] != WIRE_VERSION) return null;
    const flags = datagram[1];
    if (flags & ~FLAG_KEEPALIVE != 0) return null;
    // v1 keepalives seal an empty body. In the clear-header profile the flag
    // is not AAD; do not let a data packet relabeled as keepalive bypass the
    // reactor's inner-source check or consume a receive sequence.
    if (flags == FLAG_KEEPALIVE and datagram.len != HEADER_LEN + crypto.TAG_LEN) return null;
    const pkt_epoch = std.mem.readInt(u64, datagram[4..][0..8], .little);
    if (pkt_epoch == 0) return null; // zero is the "no session" sentinel, never valid on the wire
    const seq = std.mem.readInt(u64, datagram[12..][0..8], .little);

    // Forward-only: a strictly older epoch than the one in force is a retired
    // session (or a cross-epoch replay). Drop before spending any crypto.
    if (rx.epoch != 0 and pkt_epoch < rx.epoch) return null;

    // Steady state reuses the cached session key; a newer (or first) epoch
    // derives a candidate key that is only committed after authentication.
    const key = if (pkt_epoch == rx.epoch) rx.skey else crypto.deriveSessionKey(rx.link_key, pkt_epoch);

    const ct = datagram[HEADER_LEN..];
    const plen = crypto.open(key, seq, ct, out) catch return null; // silent drop on auth/truncation

    // Authenticated: a newer epoch now supersedes the old session — adopt it and
    // start a fresh replay window so the restarted sender's low sequence numbers
    // are accepted again.
    if (pkt_epoch > rx.epoch) {
        rx.epoch = pkt_epoch;
        rx.skey = key;
        rx.window = .{};
    }
    if (!rx.window.accept(seq)) return null; // replay or too old -> drop
    return plen;
}

/// Read an untrusted, unmasked v1 header without changing receive state. Tools
/// inspecting a capture can use this without claiming the packet authenticated.
pub fn parseHeader(datagram: []const u8) error{TooShort}!WireHeader {
    if (datagram.len < HEADER_LEN) return error.TooShort;
    return .{
        .version = datagram[0],
        .flags = datagram[1],
        .key_id = std.mem.readInt(u16, datagram[2..][0..2], .little),
        .epoch = std.mem.readInt(u64, datagram[4..][0..8], .little),
        .seq = std.mem.readInt(u64, datagram[12..][0..8], .little),
    };
}

const SelectionError = error{ TooShort, UnknownPeer };

/// Clear header: the untrusted wire id is the candidate-key selector.
pub fn selectClearPeer(registry: *peer.PeerRegistry, datagram: []const u8) SelectionError!*peer.Peer {
    const key_id = parseKeyId(datagram) orelse return error.TooShort;
    return registry.findById(key_id) orelse error.UnknownPeer;
}

/// Masked header: trial the candidate from the observed source address first,
/// then spend at most one slot from the caller's full-scan budget (#174). A
/// match unmasks the header in place; it does not authenticate or learn a peer.
/// The source only orders key trials and is optional for an offline caller.
pub fn selectMaskedPeer(registry: *peer.PeerRegistry, datagram: []u8, source: ?sys.sockaddr.in, scans_left: *u32) (SelectionError || error{ScanBudgetExhausted})!*peer.Peer {
    if (datagram.len < HEADER_LEN + crypto.TAG_LEN) return error.TooShort;
    const hint = if (source) |s| registry.findByAddr(s.addr, s.port) else null;
    if (hint) |p| {
        if (tryDeobfuscateState(p.rx.obfs, p.id, datagram)) return p;
    }
    if (scans_left.* == 0) return error.ScanBudgetExhausted;
    scans_left.* -= 1;
    for (registry.peers[0..registry.len]) |*p| {
        if (hint == p) continue;
        if (tryDeobfuscateState(p.rx.obfs, p.id, datagram)) return p;
    }
    return error.UnknownPeer;
}

test "masked selection budgets a pending peer and uses a learned address only as a hint" {
    const epoch = 1_704_067_200_000_000_000;
    const endpoint: sys.sockaddr.in = .{ .family = sys.AF.INET, .addr = 1, .port = 2 };
    var registry = peer.PeerRegistry.init(1);
    const p = try registry.add(@as([crypto.KEY_LEN]u8, @splat(0x12)), 2, null, .{ .network = 0, .prefix = 0 }, epoch);
    var tx = crypto.TxSession.init(p.rx.link_key, epoch);
    var wire: [MAX_WIRE]u8 = undefined;
    const n = encodeKeepalive(&tx, 2, &wire);
    obfuscateHeader(tx.link_key, wire[0..n]);
    var masked: [MAX_WIRE]u8 = undefined;
    @memcpy(masked[0..n], wire[0..n]);
    var budget: u32 = 0;
    try std.testing.expectError(error.ScanBudgetExhausted, selectMaskedPeer(&registry, wire[0..n], endpoint, &budget));
    try std.testing.expectEqualSlices(u8, masked[0..n], wire[0..n]);
    budget = 1; // a subsequent drain allows the receive-first peer to be found
    try std.testing.expectEqual(p, try selectMaskedPeer(&registry, wire[0..n], endpoint, &budget));
    try std.testing.expectEqual(@as(u32, 0), budget);
    try std.testing.expect(p.endpoint == null);
    try std.testing.expectEqual(@as(u64, 0), p.rx.epoch);

    registry.learnEndpoint(p, endpoint); // what the reactor would set after authentication
    try std.testing.expectEqual(p, try selectMaskedPeer(&registry, masked[0..n], endpoint, &budget));
    try std.testing.expectEqualSlices(u8, wire[0..n], masked[0..n]);
}

test "WireHeader is 20 bytes" {
    try std.testing.expectEqual(@as(usize, 20), HEADER_LEN);
}

test "codec: encodeEgress -> decodeIngress roundtrips the IP packet" {
    const key: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x11));
    var tx = crypto.TxSession.init(key, 0x1700_0000_0000_0001);
    var rx = crypto.RxSession.init(key);

    const ip_pkt = [_]u8{ 0x45, 0, 0, 28 } ++ @as([12]u8, @splat(0)) ++ [_]u8{ 10, 0, 0, 2 } ++ @as([8]u8, @splat(0));
    var wire: [MAX_WIRE]u8 = undefined;
    const wlen = encodeEgress(&tx, 2, &ip_pkt, &wire);
    try std.testing.expectEqual(HEADER_LEN + ip_pkt.len + crypto.TAG_LEN, wlen);
    try std.testing.expectEqual(WIRE_VERSION, wire[0]);

    var out: [MAX_PLAINTEXT]u8 = undefined;
    const plen = decodeIngress(&rx, wire[0..wlen], &out) orelse return error.UnexpectedDrop;
    try std.testing.expectEqualSlices(u8, &ip_pkt, out[0..plen]);
    // The receiver adopted the sender's epoch.
    try std.testing.expectEqual(@as(u64, 0x1700_0000_0000_0001), rx.epoch);
}

test "obfuscation: masks the header on the wire and de-masks back to a decodable datagram" {
    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x33));
    const from_id: u16 = 2;
    // Sender tx key for direction (2 -> 1) equals the receiver's rx key for the
    // same ordered pair (see crypto.deriveLinkKey / peer.add), so both ends derive
    // the same obfuscation pad.
    const link = crypto.deriveLinkKey(psk, from_id, 1);
    var tx = crypto.TxSession.init(link, 0x1700_0000_0000_0001);

    const ip_pkt = [_]u8{ 0x45, 0, 0, 28 } ++ @as([12]u8, @splat(0)) ++ [_]u8{ 10, 0, 0, 2 } ++ @as([8]u8, @splat(0));
    var wire: [MAX_WIRE]u8 = undefined;
    const wlen = encodeEgress(&tx, from_id, &ip_pkt, &wire);

    // Snapshot the cleartext header and body, then obfuscate the header in place.
    var clear_header: [HEADER_LEN]u8 = undefined;
    @memcpy(&clear_header, wire[0..HEADER_LEN]);
    var clear_body: [MAX_WIRE]u8 = undefined;
    @memcpy(clear_body[0 .. wlen - HEADER_LEN], wire[HEADER_LEN..wlen]);
    obfuscateHeader(link, wire[0..wlen]);

    // The header no longer carries its fixed fingerprint (the constant version
    // byte, repeated epoch, low seq) — it differs from the cleartext header.
    try std.testing.expect(!std.mem.eql(u8, &clear_header, wire[0..HEADER_LEN]));
    // The body (ciphertext + tag) is untouched: only the 20-byte header is masked,
    // so the trailing tag stays clear for the receiver to derive the de-mask pad.
    try std.testing.expectEqualSlices(u8, clear_body[0 .. wlen - HEADER_LEN], wire[HEADER_LEN..wlen]);

    // The matching peer key recovers the header in place...
    try std.testing.expect(tryDeobfuscate(link, from_id, wire[0..wlen]));
    try std.testing.expectEqualSlices(u8, &clear_header, wire[0..HEADER_LEN]);

    // ...and the recovered datagram decodes to the original inner packet.
    var rx = crypto.RxSession.init(link);
    var out: [MAX_PLAINTEXT]u8 = undefined;
    const plen = decodeIngress(&rx, wire[0..wlen], &out) orelse return error.UnexpectedDrop;
    try std.testing.expectEqualSlices(u8, &ip_pkt, out[0..plen]);
}

test "obfuscation: tryDeobfuscate rejects a wrong key or a mismatched id without mutating" {
    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x44));
    const from_id: u16 = 7;
    const link = crypto.deriveLinkKey(psk, from_id, 3);
    var tx = crypto.TxSession.init(link, 0x1700_0000_0000_0009);

    const ip_pkt = [_]u8{ 0x45, 0, 0, 20 } ++ @as([16]u8, @splat(0));
    var wire: [MAX_WIRE]u8 = undefined;
    const wlen = encodeEgress(&tx, from_id, &ip_pkt, &wire);
    obfuscateHeader(link, wire[0..wlen]);

    var snapshot: [MAX_WIRE]u8 = undefined;
    @memcpy(snapshot[0..wlen], wire[0..wlen]);

    // Wrong link key: the recovered header is garbage, so no commit and no mutation.
    const wrong_link = crypto.deriveLinkKey(psk, 8, 3);
    try std.testing.expect(!tryDeobfuscate(wrong_link, from_id, wire[0..wlen]));
    try std.testing.expectEqualSlices(u8, snapshot[0..wlen], wire[0..wlen]);

    // Right key but the wrong expected id (header key_id won't match): reject, no mutation.
    try std.testing.expect(!tryDeobfuscate(link, 999, wire[0..wlen]));
    try std.testing.expectEqualSlices(u8, snapshot[0..wlen], wire[0..wlen]);

    // Right key and id: accept and de-mask in place.
    try std.testing.expect(tryDeobfuscate(link, from_id, wire[0..wlen]));
}

test "codec: decodeIngress drops tampered, replayed, and malformed datagrams" {
    const key: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x22));
    var tx = crypto.TxSession.init(key, 0x1700_0000_0000_0001);

    const ip_pkt = [_]u8{ 0x45, 0, 0, 20 } ++ @as([16]u8, @splat(0));
    var wire: [MAX_WIRE]u8 = undefined;
    const wlen = encodeEgress(&tx, 2, &ip_pkt, &wire);
    var out: [MAX_PLAINTEXT]u8 = undefined;

    // Tampered ciphertext -> auth fails -> drop, and the replay window must not
    // have advanced (a fresh valid copy still decodes afterwards).
    var rx = crypto.RxSession.init(key);
    var tampered = wire;
    tampered[wlen - 1] ^= 0xFF;
    try std.testing.expect(decodeIngress(&rx, tampered[0..wlen], &out) == null);
    try std.testing.expect(decodeIngress(&rx, wire[0..wlen], &out) != null);

    // Replay of the same seq is dropped the second time.
    try std.testing.expect(decodeIngress(&rx, wire[0..wlen], &out) == null);

    // Wrong version byte -> drop.
    var badver = wire;
    badver[0] = 2;
    try std.testing.expect(decodeIngress(&rx, badver[0..wlen], &out) == null);

    // Set a still-reserved flag bit (bit 1) -> drop. Bit 0 is now KEEPALIVE and
    // is accepted; every other bit remains reserved and must be rejected.
    var badflags = wire;
    badflags[1] = 0b0000_0010;
    try std.testing.expect(decodeIngress(&rx, badflags[0..wlen], &out) == null);

    // Zero epoch (the "no session" sentinel) -> drop.
    var badepoch = wire;
    std.mem.writeInt(u64, badepoch[4..][0..8], 0, .little);
    try std.testing.expect(decodeIngress(&rx, badepoch[0..wlen], &out) == null);

    // Too short for a header -> drop.
    try std.testing.expect(decodeIngress(&rx, wire[0 .. HEADER_LEN - 1], &out) == null);
}

test "codec: session epoch is forward-only (stale dropped, newer resets window)" {
    const key: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x33));
    const ip_pkt = [_]u8{ 0x45, 0, 0, 20 } ++ @as([16]u8, @splat(0));
    var out: [MAX_PLAINTEXT]u8 = undefined;
    var rx = crypto.RxSession.init(key);

    // Session 1 (epoch E1) sends a few packets; the receiver advances its window.
    var tx1 = crypto.TxSession.init(key, 1_700_000_000_000_000_000);
    var w1a: [MAX_WIRE]u8 = undefined;
    var w1b: [MAX_WIRE]u8 = undefined;
    const l1a = encodeEgress(&tx1, 2, &ip_pkt, &w1a); // seq 1
    const l1b = encodeEgress(&tx1, 2, &ip_pkt, &w1b); // seq 2
    try std.testing.expect(decodeIngress(&rx, w1a[0..l1a], &out) != null);
    try std.testing.expect(decodeIngress(&rx, w1b[0..l1b], &out) != null);
    try std.testing.expectEqual(@as(u64, 1_700_000_000_000_000_000), rx.epoch);

    // The sender restarts: session 2 (a later epoch) restarts seq at 1. Without
    // the epoch reset this seq-1 packet would be rejected as a replay; with it,
    // the newer epoch is adopted and the window resets, so it is accepted.
    var tx2 = crypto.TxSession.init(key, 1_700_000_000_000_000_500);
    var w2: [MAX_WIRE]u8 = undefined;
    const l2 = encodeEgress(&tx2, 2, &ip_pkt, &w2); // seq 1 again, new epoch
    try std.testing.expect(decodeIngress(&rx, w2[0..l2], &out) != null);
    try std.testing.expectEqual(@as(u64, 1_700_000_000_000_000_500), rx.epoch);

    // A leftover packet from the retired session 1 (older epoch) is now dropped,
    // defeating cross-epoch replay of the previous lifetime.
    var w1c: [MAX_WIRE]u8 = undefined;
    const l1c = encodeEgress(&tx1, 2, &ip_pkt, &w1c); // session 1, seq 3
    try std.testing.expect(decodeIngress(&rx, w1c[0..l1c], &out) == null);

    // Replay within the live session 2 is still rejected.
    try std.testing.expect(decodeIngress(&rx, w2[0..l2], &out) == null);
}

test "keepalive: encodeKeepalive seals an empty KEEPALIVE-flagged datagram (issue #96)" {
    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0x55));
    const link = crypto.deriveLinkKey(psk, 2, 1);
    var tx = crypto.TxSession.init(link, 1_700_000_000_000_000_000);
    var rx = crypto.RxSession.init(link);

    var wire: [MAX_WIRE]u8 = undefined;
    const wlen = encodeKeepalive(&tx, 2, &wire);
    // A keepalive is exactly a header + a tag over an empty body — no inner packet.
    try std.testing.expectEqual(@as(usize, HEADER_LEN + crypto.TAG_LEN), wlen);
    try std.testing.expectEqual(WIRE_VERSION, wire[0]);
    try std.testing.expect(wire[1] & FLAG_KEEPALIVE != 0);

    // It authenticates and decodes to a zero-length plaintext (carries no packet).
    var out: [MAX_PLAINTEXT]u8 = undefined;
    const plen = decodeIngress(&rx, wire[0..wlen], &out);
    try std.testing.expectEqual(@as(?usize, 0), plen);

    // Tampering the sealed body still fails authentication like any datagram.
    var tampered = wire;
    tampered[HEADER_LEN] ^= 0xFF;
    var rx2 = crypto.RxSession.init(link);
    try std.testing.expect(decodeIngress(&rx2, tampered[0..wlen], &out) == null);
}

fn fuzzIngressDecode(_: void, smith: *std.testing.Smith) anyerror!void {
    // A fixed receive session: the fuzzer drives the datagram bytes, not the key.
    // The decode path must never crash, read out of bounds, or report a length
    // larger than the output buffer for ANY input — well-formed or hostile.
    const psk: crypto.Key = @as([crypto.KEY_LEN]u8, @splat(0xAB));
    var rx = crypto.RxSession.init(crypto.deriveLinkKey(psk, 1, 2));

    var dgram: [MAX_WIRE]u8 = undefined;
    const n = smith.slice(&dgram);
    const input = dgram[0..n];

    // parseKeyId is a pure header read: null iff too short, never otherwise.
    const kid = parseKeyId(input);
    try std.testing.expectEqual(input.len < HEADER_LEN, kid == null);

    var out: [MAX_PLAINTEXT]u8 = undefined;
    if (decodeIngress(&rx, input, &out)) |plen| {
        // A returned length must be a valid slice of the output buffer.
        try std.testing.expect(plen <= out.len);
    }
}

test "fuzz: UDP ingress decode path tolerates arbitrary datagrams (#40)" {
    try std.testing.fuzz({}, fuzzIngressDecode, .{});
}
