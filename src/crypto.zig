//! Task 5: Crypto pipeline.
//!
//! - ChaCha20-Poly1305 full encryption, zero allocation at runtime (the caller
//!   passes fixed-buffer slices)
//! - Nonce derived from a per-endpoint 64-bit monotonic counter, never reused
//! - Receiver-side sliding window (64-bit bitmap) anti-replay

const std = @import("std");
const builtin = @import("builtin");
const Aead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const Poly1305 = std.crypto.onetimeauth.Poly1305;

pub const KEY_LEN = Aead.key_length; // 32
pub const TAG_LEN = Aead.tag_length; // 16
pub const NONCE_LEN = Aead.nonce_length; // 12

pub const Key = [KEY_LEN]u8;

const LINK_LABEL = "subnetra-v1-link";
const SESSION_LABEL = "subnetra-v1-session";
const OBFS_LABEL = "subnetra-v1-obfs";

/// Derive a directional per-link key from the shared PSK and the ordered pair
/// of mesh node ids (`from_id` is the sender, `to_id` is the receiver).
///
/// This is the single most important defence for a shared-PSK mesh: without it,
/// two independent per-peer nonce counters can emit the same `(key, nonce)` pair
/// for different plaintexts, which catastrophically breaks ChaCha20-Poly1305.
/// Giving every directional link its own key makes each link's nonce space
/// disjoint, so a sequence number may safely repeat across links.
///
/// Both endpoints of a link agree on the key because they feed the identical
/// ordered pair: the sender uses `(local_id, peer_id)` for its tx key while the
/// receiver uses `(peer_id, local_id)` for the matching rx key.
pub fn deriveLinkKey(psk: Key, from_id: u32, to_id: u32) Key {
    const Blake2b256 = std.crypto.hash.blake2.Blake2b256;
    var msg: [LINK_LABEL.len + 8]u8 = undefined;
    @memcpy(msg[0..LINK_LABEL.len], LINK_LABEL);
    std.mem.writeInt(u32, msg[LINK_LABEL.len..][0..4], from_id, .big);
    std.mem.writeInt(u32, msg[LINK_LABEL.len + 4 ..][0..4], to_id, .big);
    var out: Key = undefined;
    Blake2b256.hash(&msg, &out, .{ .key = &psk });
    return out;
}

/// Derive a 12-byte nonce from a 64-bit sequence number (low 8 bytes hold the
/// sequence, the high bytes are reserved for continuation).
pub fn nonceFromSeq(seq: u64) [NONCE_LEN]u8 {
    var n = @as([NONCE_LEN]u8, @splat(0));
    std.mem.writeInt(u64, n[0..8], seq, .little);
    return n;
}

/// Derive the per-packet XOR pad that hides a datagram's cleartext header on the
/// wire (header obfuscation). Keyed by the directional `link_key` (so both ends
/// of a link derive the SAME pad) and bound to the datagram's 16-byte AEAD `tag`
/// as a unique per-packet salt, the pad is written to `out`, which MUST be no
/// longer than the 32-byte digest. The label `OBFS_LABEL` domain-separates this
/// keystream from the link/session KDFs, so the obfuscation pad is independent of
/// every key the AEAD uses.
///
/// This is a pure traffic-analysis countermeasure, NOT a security primitive: it
/// provides no authentication (the header is unauthenticated by design — see
/// `reactor`), and the pad is reproducible by any mesh member that knows the
/// link PSK. Its only job is to erase the protocol's fixed-byte fingerprint
/// (constant version, repeated epoch, low monotonic seq) so a datagram is
/// indistinguishable from uniform random bytes to an on-path observer WITHOUT the
/// PSK. The `tag` rides the wire in the clear (the body is already
/// pseudorandom), so a receiver that shares the link key recovers the pad — and
/// thus the header — before authentication.
/// Precomputed Blake2b-256 keyed Block-0 midstate for `headerMask`.
///
/// Keyed Blake2b-256 hashes two 128-byte blocks for every 32-byte input
/// (`"subnetra-v1-obfs" || tag`): Block 0 is `link_key || 0^96` (constant for
/// the daemon's lifetime) and Block 1 is the 32-byte message. Caching the
/// 64-byte state `h` right after compressing Block 0 halves the Blake2b
/// compression count on every egress/ingress packet and every peer trial in
/// the obfuscation fallback sweep while producing bit-identical output.
pub const HeaderMaskState = struct {
    const iv = [8]u64{
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    };
    const sigma = [12][16]u8{
        .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
        .{ 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
        .{ 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
        .{ 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
        .{ 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
        .{ 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
        .{ 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
        .{ 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
        .{ 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
        .{ 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
        .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
        .{ 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    };

    h: [8]u64,

    fn compress(h: *[8]u64, m: *const [16]u64, t: u64, last: bool) void {
        var v: [16]u64 = undefined;
        inline for (0..8) |i| {
            v[i] = h[i];
            v[i + 8] = iv[i];
        }
        v[12] ^= t;
        if (last) v[14] = ~v[14];

        const G = struct {
            inline fn f(st: *[16]u64, comptime a: usize, comptime b: usize, comptime c: usize, comptime d: usize, x: u64, y: u64) void {
                st[a] = st[a] +% st[b] +% x;
                st[d] = std.math.rotr(u64, st[d] ^ st[a], 32);
                st[c] = st[c] +% st[d];
                st[b] = std.math.rotr(u64, st[b] ^ st[c], 24);
                st[a] = st[a] +% st[b] +% y;
                st[d] = std.math.rotr(u64, st[d] ^ st[a], 16);
                st[c] = st[c] +% st[d];
                st[b] = std.math.rotr(u64, st[b] ^ st[c], 63);
            }
        }.f;

        inline for (0..12) |r| {
            const s = sigma[r];
            G(&v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            G(&v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            G(&v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            G(&v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            G(&v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            G(&v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            G(&v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            G(&v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        inline for (0..8) |i| {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }

    pub fn init(link_key: Key) HeaderMaskState {
        var h = iv;
        h[0] ^= 0x01010000 ^ (@as(u64, KEY_LEN) << 8) ^ KEY_LEN;
        var m = @as([16]u64, @splat(0));
        inline for (0..4) |i| {
            m[i] = std.mem.readInt(u64, link_key[8 * i ..][0..8], .little);
        }
        compress(&h, &m, 128, false);
        return .{ .h = h };
    }

    pub fn mask(self: HeaderMaskState, tag: []const u8, out: []u8) void {
        std.debug.assert(tag.len == TAG_LEN);
        std.debug.assert(out.len <= KEY_LEN);
        var h = self.h;
        var m = @as([16]u64, @splat(0));
        m[0] = comptime std.mem.readInt(u64, OBFS_LABEL[0..8], .little);
        m[1] = comptime std.mem.readInt(u64, OBFS_LABEL[8..16], .little);
        m[2] = std.mem.readInt(u64, tag[0..8], .little);
        m[3] = std.mem.readInt(u64, tag[8..16], .little);
        compress(&h, &m, 128 + OBFS_LABEL.len + TAG_LEN, true);
        var digest: Key = undefined;
        inline for (0..4) |i| {
            std.mem.writeInt(u64, digest[8 * i ..][0..8], h[i], .little);
        }
        @memcpy(out, digest[0..out.len]);
    }
};

pub fn headerMask(link_key: Key, tag: []const u8, out: []u8) void {
    HeaderMaskState.init(link_key).mask(tag, out);
}

/// Derive a per-session key from a directional link key and a boot epoch
/// (issue #14). Each daemon lifetime picks a fresh `epoch` (wall-clock
/// nanoseconds at startup), so the session key changes on every restart even
/// though the link key is stable. This lets the transmit sequence number safely
/// restart at 1 after a reboot: a fresh key means a repeated `(seq)` can never
/// reproduce a `(key, nonce)` pair that was used in a previous lifetime, which
/// would be catastrophic for ChaCha20-Poly1305.
///
/// The epoch is also carried on the wire so the receiver derives the matching
/// session key statelessly (no handshake), and uses it to scope its anti-replay
/// window per session (see `protocol_v1.decodeIngress`).
pub fn deriveSessionKey(link_key: Key, epoch: u64) Key {
    const Blake2b256 = std.crypto.hash.blake2.Blake2b256;
    var msg: [SESSION_LABEL.len + 8]u8 = undefined;
    @memcpy(msg[0..SESSION_LABEL.len], SESSION_LABEL);
    std.mem.writeInt(u64, msg[SESSION_LABEL.len..][0..8], epoch, .big);
    var out: Key = undefined;
    Blake2b256.hash(&msg, &out, .{ .key = &link_key });
    return out;
}

/// Per-endpoint monotonic counter. Incremented on every send, never reused
/// within a session. Because the session key is epoch-bound (see
/// `deriveSessionKey`), the counter safely restarts at 1 on each daemon
/// lifetime.
pub const NonceCounter = struct {
    value: u64 = 1,

    pub fn next(self: *NonceCounter) u64 {
        const cur = self.value;
        self.value += 1;
        return cur;
    }
};

/// Transmit session state for one directional link (issue #14). Built once at
/// peer registration from the link key and this daemon's boot epoch. The egress
/// path stamps `epoch` into every header and seals with the epoch-bound `skey`.
pub const TxSession = struct {
    /// Stable directional link key (kept for inspection/tests).
    link_key: Key,
    /// Precomputed Blake2b-256 keyed Block-0 midstate for `headerMask`.
    obfs: HeaderMaskState,
    /// Epoch-bound session key = deriveSessionKey(link_key, epoch).
    skey: Key,
    /// This daemon's boot epoch, carried on the wire.
    epoch: u64,
    /// Monotonic per-session sequence number.
    counter: NonceCounter = .{},

    pub fn init(link_key: Key, epoch: u64) TxSession {
        return .{
            .link_key = link_key,
            .obfs = HeaderMaskState.init(link_key),
            .skey = deriveSessionKey(link_key, epoch),
            .epoch = epoch,
        };
    }
};

/// Receive session state for one directional link (issue #14). Forward-only:
/// the highest authenticated epoch wins. `epoch == 0` is the "no session yet"
/// sentinel (a real boot epoch is wall-clock ns, never zero), in which case
/// `skey` is undefined and must not be read until an epoch has been adopted.
pub const RxSession = struct {
    /// Stable directional link key; session keys are derived from it on demand.
    link_key: Key,
    /// Precomputed Blake2b-256 keyed Block-0 midstate for `headerMask`.
    obfs: HeaderMaskState,
    /// Currently-adopted peer epoch (0 = none seen yet).
    epoch: u64 = 0,
    /// Cached session key for `epoch` (valid only when `epoch != 0`).
    skey: Key = undefined,
    /// Anti-replay window, reset whenever a newer epoch is adopted.
    window: ReplayWindow = .{},

    pub fn init(link_key: Key) RxSession {
        return .{
            .link_key = link_key,
            .obfs = HeaderMaskState.init(link_key),
        };
    }
};

/// Pure-Zig SoA SIMD ChaCha20-Poly1305 fast path for little-endian x86_64 and
/// aarch64 targets (empty AAD, per Subnetra wire v1). Fixes three codegen
/// bottlenecks in `std.crypto.chacha20`:
///   1. Replaces the scalar byte-by-byte copy + XOR loop with direct 16B SIMD XOR.
///   2. Uses column-transposed (SoA) 4-block (NEON/SSE2) or 8-block (AVX2)
///      parallel rounds with zero intra-round shuffles.
///   3. Fuses `ctr=0` (Poly1305 key) into the first 4-block batch on `seal` for
///      packets >= 192 bytes, and uses a single-block core for short tails and
///      `open`'s verify-first Poly1305 key (never wasting 3 SIMD lanes).
///
/// Big-endian and smaller targets (MIPS, ARMv5/v7) delegate to `std.crypto`'s
/// `ChaCha20Poly1305` so binary size stays compact and endianness stays exact.
const use_simd_chacha = builtin.cpu.arch.endian() == .little and
    (builtin.cpu.arch == .aarch64 or builtin.cpu.arch == .x86_64);

const SimdChaCha = struct {
    const V4 = @Vector(4, u32);
    const V8 = @Vector(8, u32);
    const V16u8 = @Vector(16, u8);
    const has_avx2 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .avx2);

    inline fn rotl(comptime V: type, v: V, comptime n: u5) V {
        return (v << @splat(n)) | (v >> @splat(@as(u5, @intCast(32 - @as(u6, n)))));
    }

    inline fn qr(comptime V: type, s: *[16]V, comptime a: usize, comptime b: usize, comptime c: usize, comptime d: usize) void {
        s[a] +%= s[b];
        s[d] = rotl(V, s[d] ^ s[a], 16);
        s[c] +%= s[d];
        s[b] = rotl(V, s[b] ^ s[c], 12);
        s[a] +%= s[b];
        s[d] = rotl(V, s[d] ^ s[a], 8);
        s[c] +%= s[d];
        s[b] = rotl(V, s[b] ^ s[c], 7);
    }

    inline fn transpose4(r0: V4, r1: V4, r2: V4, r3: V4) [4]V4 {
        const t0 = @shuffle(u32, r0, r1, [4]i32{ 0, -1, 1, -2 });
        const t1 = @shuffle(u32, r2, r3, [4]i32{ 0, -1, 1, -2 });
        const t2 = @shuffle(u32, r0, r1, [4]i32{ 2, -3, 3, -4 });
        const t3 = @shuffle(u32, r2, r3, [4]i32{ 2, -3, 3, -4 });
        return .{
            @shuffle(u32, t0, t1, [4]i32{ 0, 1, -1, -2 }),
            @shuffle(u32, t0, t1, [4]i32{ 2, 3, -3, -4 }),
            @shuffle(u32, t2, t3, [4]i32{ 0, 1, -1, -2 }),
            @shuffle(u32, t2, t3, [4]i32{ 2, 3, -3, -4 }),
        };
    }

    inline fn block1(key: Key, nonce: [NONCE_LEN]u8, ctr: u32) [4]V4 {
        const c0 = V4{ 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 };
        const k0: V4 = @bitCast(key[0..16].*);
        const k1: V4 = @bitCast(key[16..32].*);
        const d0 = V4{
            ctr,
            std.mem.readInt(u32, nonce[0..4], .little),
            std.mem.readInt(u32, nonce[4..8], .little),
            std.mem.readInt(u32, nonce[8..12], .little),
        };
        var a = c0;
        var b = k0;
        var c = k1;
        var d = d0;
        var r: usize = 0;
        while (r < 10) : (r += 1) {
            a +%= b;
            d = rotl(V4, d ^ a, 16);
            c +%= d;
            b = rotl(V4, b ^ c, 12);
            a +%= b;
            d = rotl(V4, d ^ a, 8);
            c +%= d;
            b = rotl(V4, b ^ c, 7);

            b = @shuffle(u32, b, undefined, [4]i32{ 1, 2, 3, 0 });
            c = @shuffle(u32, c, undefined, [4]i32{ 2, 3, 0, 1 });
            d = @shuffle(u32, d, undefined, [4]i32{ 3, 0, 1, 2 });

            a +%= b;
            d = rotl(V4, d ^ a, 16);
            c +%= d;
            b = rotl(V4, b ^ c, 12);
            a +%= b;
            d = rotl(V4, d ^ a, 8);
            c +%= d;
            b = rotl(V4, b ^ c, 7);

            b = @shuffle(u32, b, undefined, [4]i32{ 3, 0, 1, 2 });
            c = @shuffle(u32, c, undefined, [4]i32{ 2, 3, 0, 1 });
            d = @shuffle(u32, d, undefined, [4]i32{ 1, 2, 3, 0 });
        }
        return .{ a +% c0, b +% k0, c +% k1, d +% d0 };
    }

    inline fn polyKey(key: Key, nonce: [NONCE_LEN]u8) [32]u8 {
        const blk = block1(key, nonce, 0);
        var out: [32]u8 = undefined;
        out[0..16].* = @bitCast(blk[0]);
        out[16..32].* = @bitCast(blk[1]);
        return out;
    }

    inline fn runSoa4(init_s: *const [16]V4) [16]V4 {
        var s = init_s.*;
        var r: usize = 0;
        while (r < 10) : (r += 1) {
            qr(V4, &s, 0, 4, 8, 12);
            qr(V4, &s, 1, 5, 9, 13);
            qr(V4, &s, 2, 6, 10, 14);
            qr(V4, &s, 3, 7, 11, 15);
            qr(V4, &s, 0, 5, 10, 15);
            qr(V4, &s, 1, 6, 11, 12);
            qr(V4, &s, 2, 7, 8, 13);
            qr(V4, &s, 3, 4, 9, 14);
        }
        inline for (0..16) |i| s[i] +%= init_s[i];
        return s;
    }

    inline fn initSoa4(key: Key, nonce: [NONCE_LEN]u8) [16]V4 {
        var init_s: [16]V4 = undefined;
        init_s[0] = @splat(0x61707865);
        init_s[1] = @splat(0x3320646e);
        init_s[2] = @splat(0x79622d32);
        init_s[3] = @splat(0x6b206574);
        inline for (0..8) |i| init_s[4 + i] = @splat(std.mem.readInt(u32, key[i * 4 ..][0..4], .little));
        init_s[12] = @splat(0);
        init_s[13] = @splat(std.mem.readInt(u32, nonce[0..4], .little));
        init_s[14] = @splat(std.mem.readInt(u32, nonce[4..8], .little));
        init_s[15] = @splat(std.mem.readInt(u32, nonce[8..12], .little));
        return init_s;
    }

    fn xorStream(out: []u8, in: []const u8, key: Key, nonce: [NONCE_LEN]u8, start_ctr: u32, start_off: usize) void {
        var ctr: u32 = start_ctr;
        var off: usize = start_off;

        if (comptime has_avx2) {
            if (off + 512 <= in.len) {
                var init_s8: [16]V8 = undefined;
                init_s8[0] = @splat(0x61707865);
                init_s8[1] = @splat(0x3320646e);
                init_s8[2] = @splat(0x79622d32);
                init_s8[3] = @splat(0x6b206574);
                inline for (0..8) |i| init_s8[4 + i] = @splat(std.mem.readInt(u32, key[i * 4 ..][0..4], .little));
                init_s8[13] = @splat(std.mem.readInt(u32, nonce[0..4], .little));
                init_s8[14] = @splat(std.mem.readInt(u32, nonce[4..8], .little));
                init_s8[15] = @splat(std.mem.readInt(u32, nonce[8..12], .little));
                while (off + 512 <= in.len) : (off += 512) {
                    init_s8[12] = V8{ ctr, ctr +% 1, ctr +% 2, ctr +% 3, ctr +% 4, ctr +% 5, ctr +% 6, ctr +% 7 };
                    var s = init_s8;
                    var r: usize = 0;
                    while (r < 10) : (r += 1) {
                        qr(V8, &s, 0, 4, 8, 12);
                        qr(V8, &s, 1, 5, 9, 13);
                        qr(V8, &s, 2, 6, 10, 14);
                        qr(V8, &s, 3, 7, 11, 15);
                        qr(V8, &s, 0, 5, 10, 15);
                        qr(V8, &s, 1, 6, 11, 12);
                        qr(V8, &s, 2, 7, 8, 13);
                        qr(V8, &s, 3, 4, 9, 14);
                    }
                    inline for (0..16) |i| s[i] +%= init_s8[i];
                    inline for (0..2) |half| {
                        const lo_mask = if (half == 0) [4]i32{ 0, 1, 2, 3 } else [4]i32{ 4, 5, 6, 7 };
                        inline for (0..4) |row| {
                            const r0 = @shuffle(u32, s[row * 4 + 0], undefined, lo_mask);
                            const r1 = @shuffle(u32, s[row * 4 + 1], undefined, lo_mask);
                            const r2 = @shuffle(u32, s[row * 4 + 2], undefined, lo_mask);
                            const r3 = @shuffle(u32, s[row * 4 + 3], undefined, lo_mask);
                            const tr = transpose4(r0, r1, r2, r3);
                            inline for (0..4) |blk| {
                                const pos = off + (half * 4 + blk) * 64 + row * 16;
                                const p: V16u8 = in[pos..][0..16].*;
                                const ks: V16u8 = @bitCast(tr[blk]);
                                out[pos..][0..16].* = p ^ ks;
                            }
                        }
                    }
                    ctr +%= 8;
                }
            }
        }

        if (off + 256 <= in.len) {
            var init_s = initSoa4(key, nonce);
            while (off + 256 <= in.len) : (off += 256) {
                init_s[12] = V4{ ctr, ctr +% 1, ctr +% 2, ctr +% 3 };
                const s = runSoa4(&init_s);
                inline for (0..4) |row| {
                    const tr = transpose4(s[row * 4 + 0], s[row * 4 + 1], s[row * 4 + 2], s[row * 4 + 3]);
                    inline for (0..4) |blk| {
                        const pos = off + blk * 64 + row * 16;
                        const p: V16u8 = in[pos..][0..16].*;
                        const ks: V16u8 = @bitCast(tr[blk]);
                        out[pos..][0..16].* = p ^ ks;
                    }
                }
                ctr +%= 4;
            }
        }

        while (off < in.len) {
            const blk = block1(key, nonce, ctr);
            const s0: V16u8 = @bitCast(blk[0]);
            const s1: V16u8 = @bitCast(blk[1]);
            const s2: V16u8 = @bitCast(blk[2]);
            const s3: V16u8 = @bitCast(blk[3]);
            if (off + 64 <= in.len) {
                out[off + 0 ..][0..16].* = @as(V16u8, in[off + 0 ..][0..16].*) ^ s0;
                out[off + 16 ..][0..16].* = @as(V16u8, in[off + 16 ..][0..16].*) ^ s1;
                out[off + 32 ..][0..16].* = @as(V16u8, in[off + 32 ..][0..16].*) ^ s2;
                out[off + 48 ..][0..16].* = @as(V16u8, in[off + 48 ..][0..16].*) ^ s3;
                off += 64;
            } else {
                var ks: [64]u8 = undefined;
                ks[0..16].* = s0;
                ks[16..32].* = s1;
                ks[32..48].* = s2;
                ks[48..64].* = s3;
                const rem = in.len - off;
                for (0..rem) |j| out[off + j] = in[off + j] ^ ks[j];
                break;
            }
            ctr +%= 1;
        }
    }

    inline fn polyTagEmptyAad(pk: *const [32]u8, ct: []const u8, tag: *[TAG_LEN]u8) void {
        var mac = Poly1305.init(pk);
        mac.update(ct);
        mac.pad();
        var lens: [16]u8 = undefined;
        std.mem.writeInt(u64, lens[0..8], 0, .little);
        std.mem.writeInt(u64, lens[8..16], ct.len, .little);
        mac.update(&lens);
        mac.final(tag);
    }

    fn encrypt(ct: []u8, tag: *[TAG_LEN]u8, pt: []const u8, nonce: [NONCE_LEN]u8, key: Key) void {
        var pk: [32]u8 = undefined;
        if (pt.len >= 192) {
            // Fuse ctr=0 (Poly1305 key) with ctr=1..3 (first 192 bytes) into one
            // 4-block SoA batch, eliminating the standalone polyKey ChaCha20 call.
            var init_s = initSoa4(key, nonce);
            init_s[12] = V4{ 0, 1, 2, 3 };
            const s = runSoa4(&init_s);
            inline for (0..2) |row| {
                const tr = transpose4(s[row * 4 + 0], s[row * 4 + 1], s[row * 4 + 2], s[row * 4 + 3]);
                pk[row * 16 ..][0..16].* = @bitCast(tr[0]);
                inline for (1..4) |blk| {
                    const pos = (blk - 1) * 64 + row * 16;
                    const p: V16u8 = pt[pos..][0..16].*;
                    const ks: V16u8 = @bitCast(tr[blk]);
                    ct[pos..][0..16].* = p ^ ks;
                }
            }
            inline for (2..4) |row| {
                const tr = transpose4(s[row * 4 + 0], s[row * 4 + 1], s[row * 4 + 2], s[row * 4 + 3]);
                inline for (1..4) |blk| {
                    const pos = (blk - 1) * 64 + row * 16;
                    const p: V16u8 = pt[pos..][0..16].*;
                    const ks: V16u8 = @bitCast(tr[blk]);
                    ct[pos..][0..16].* = p ^ ks;
                }
            }
            xorStream(ct, pt, key, nonce, 4, 192);
        } else {
            pk = polyKey(key, nonce);
            xorStream(ct, pt, key, nonce, 1, 0);
        }
        polyTagEmptyAad(&pk, ct, tag);
    }

    fn decrypt(pt: []u8, ct: []const u8, tag: [TAG_LEN]u8, nonce: [NONCE_LEN]u8, key: Key) std.crypto.errors.AuthenticationError!void {
        // Verify-then-decrypt: authenticate the ciphertext before writing plaintext.
        const pk = polyKey(key, nonce);
        var computed_tag: [TAG_LEN]u8 = undefined;
        polyTagEmptyAad(&pk, ct, &computed_tag);
        if (!std.crypto.timing_safe.eql([TAG_LEN]u8, computed_tag, tag)) {
            std.crypto.secureZero(u8, &computed_tag);
            @memset(pt, undefined);
            return error.AuthenticationFailed;
        }
        xorStream(pt, ct, key, nonce, 1, 0);
    }
};

/// Encrypt: ciphertext is written to `out[0..plaintext.len]` with the tag
/// appended after it. Requires `out.len >= plaintext.len + TAG_LEN`. Returns the
/// total number of bytes written.
pub fn seal(key: Key, seq: u64, plaintext: []const u8, out: []u8) usize {
    std.debug.assert(out.len >= plaintext.len + TAG_LEN);
    const ct = out[0..plaintext.len];
    var tag: [TAG_LEN]u8 = undefined;
    if (comptime use_simd_chacha) {
        SimdChaCha.encrypt(ct, &tag, plaintext, nonceFromSeq(seq), key);
    } else {
        Aead.encrypt(ct, &tag, plaintext, &.{}, nonceFromSeq(seq), key);
    }
    @memcpy(out[plaintext.len..][0..TAG_LEN], &tag);
    return plaintext.len + TAG_LEN;
}

/// Decrypt and authenticate: `ciphertext` includes the trailing 16-byte tag;
/// plaintext is written to `out`. Returns an error on authentication failure
/// (the caller must Drop). Returns the plaintext byte count.
pub fn open(key: Key, seq: u64, ciphertext: []const u8, out: []u8) !usize {
    if (ciphertext.len < TAG_LEN) return error.Truncated;
    const ct = ciphertext[0 .. ciphertext.len - TAG_LEN];
    var tag: [TAG_LEN]u8 = undefined;
    @memcpy(&tag, ciphertext[ciphertext.len - TAG_LEN ..][0..TAG_LEN]);
    std.debug.assert(out.len >= ct.len);
    if (comptime use_simd_chacha) {
        try SimdChaCha.decrypt(out[0..ct.len], ct, tag, nonceFromSeq(seq), key);
    } else {
        try Aead.decrypt(out[0..ct.len], ct, tag, &.{}, nonceFromSeq(seq), key);
    }
    return ct.len;
}

/// 64-packet sliding window anti-replay. Bit i set means (highest - i) was seen.
pub const ReplayWindow = struct {
    highest: u64 = 0,
    bitmap: u64 = 0,

    /// Validate and update: returns true if unseen and within the window;
    /// returns false for replays or sequences that are too old.
    pub fn accept(self: *ReplayWindow, seq: u64) bool {
        if (seq > self.highest) {
            const diff = seq - self.highest;
            if (diff >= 64) {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << @intCast(diff)) | 1;
            }
            self.highest = seq;
            return true;
        }
        const diff = self.highest - seq;
        if (diff >= 64) return false; // outside the window, too old
        const mask = @as(u64, 1) << @intCast(diff);
        if (self.bitmap & mask != 0) return false; // already seen, replay
        self.bitmap |= mask;
        return true;
    }
};

test "Crypto Invariance: length +16 and plaintext matches" {
    var prng = std.Random.DefaultPrng.init(0xBEEF);
    const rand = prng.random();
    const key: Key = @as([KEY_LEN]u8, @splat(0x42));

    var i: usize = 0;
    while (i < 1000) : (i += 1) {
        var plain: [64]u8 = undefined;
        const len = rand.intRangeAtMost(usize, 1, plain.len);
        rand.bytes(plain[0..len]);

        var sealed: [64 + TAG_LEN]u8 = undefined;
        const out_len = seal(key, @intCast(i + 1), plain[0..len], &sealed);
        try std.testing.expectEqual(len + TAG_LEN, out_len);

        var opened: [64]u8 = undefined;
        const plen = try open(key, @intCast(i + 1), sealed[0..out_len], &opened);
        try std.testing.expectEqualSlices(u8, plain[0..len], opened[0..plen]);
    }
}

test "Nonce Monotonic: strictly increasing, no repeats" {
    var c = NonceCounter{};
    var prev = c.next();
    var i: usize = 0;
    while (i < 100) : (i += 1) {
        const cur = c.next();
        try std.testing.expect(cur > prev);
        prev = cur;
    }
}

test "Crypto: auth failure is rejected (tampered tag / wrong key / wrong seq)" {
    const key: Key = @as([KEY_LEN]u8, @splat(0x42));
    const plain = "the quick brown fox";

    var sealed: [plain.len + TAG_LEN]u8 = undefined;
    const out_len = seal(key, 7, plain, &sealed);

    var opened: [plain.len]u8 = undefined;

    // Sanity: the untouched ciphertext decrypts fine.
    _ = try open(key, 7, sealed[0..out_len], &opened);

    // Tampered tag (flip the last byte) -> AuthenticationFailed.
    var tampered = sealed;
    tampered[out_len - 1] ^= 0xFF;
    try std.testing.expectError(error.AuthenticationFailed, open(key, 7, tampered[0..out_len], &opened));

    // Tampered ciphertext body (flip the first byte).
    var tampered_body = sealed;
    tampered_body[0] ^= 0x01;
    try std.testing.expectError(error.AuthenticationFailed, open(key, 7, tampered_body[0..out_len], &opened));

    // Wrong key.
    const wrong_key: Key = @as([KEY_LEN]u8, @splat(0x43));
    try std.testing.expectError(error.AuthenticationFailed, open(wrong_key, 7, sealed[0..out_len], &opened));

    // Wrong seq (nonce mismatch) -> authentication fails, defeating replay/reorder forgery.
    try std.testing.expectError(error.AuthenticationFailed, open(key, 8, sealed[0..out_len], &opened));

    // Truncated input (shorter than the tag) is rejected before AEAD.
    try std.testing.expectError(error.Truncated, open(key, 7, sealed[0 .. TAG_LEN - 1], &opened));
}

test "headerMask: deterministic, tag-bound, key-bound, and symmetric" {
    const link_a: Key = @as([KEY_LEN]u8, @splat(0x11));
    const link_b: Key = @as([KEY_LEN]u8, @splat(0x22));
    const tag1: [TAG_LEN]u8 = @as([TAG_LEN]u8, @splat(0xAB));
    var tag2: [TAG_LEN]u8 = @as([TAG_LEN]u8, @splat(0xAB));
    tag2[0] ^= 0x01; // a single-bit different tag

    var m1: [20]u8 = undefined;
    var m1b: [20]u8 = undefined;
    var m_diff_tag: [20]u8 = undefined;
    var m_diff_key: [20]u8 = undefined;
    headerMask(link_a, &tag1, &m1);
    headerMask(link_a, &tag1, &m1b);
    headerMask(link_a, &tag2, &m_diff_tag);
    headerMask(link_b, &tag1, &m_diff_key);

    // Deterministic for the same (key, tag).
    try std.testing.expectEqualSlices(u8, &m1, &m1b);
    // A different tag or a different link key yields a different pad.
    try std.testing.expect(!std.mem.eql(u8, &m1, &m_diff_tag));
    try std.testing.expect(!std.mem.eql(u8, &m1, &m_diff_key));

    // XOR masking is symmetric: masking then masking again with the same pad
    // recovers the original header bytes (this is what the receiver relies on).
    var header = [_]u8{ 1, 0, 2, 0, 7, 7, 7, 7, 7, 7, 7, 7, 9, 9, 9, 9, 9, 9, 9, 9 };
    const original = header;
    for (&header, 0..) |*b, i| b.* ^= m1[i];
    try std.testing.expect(!std.mem.eql(u8, &original, &header)); // actually masked
    for (&header, 0..) |*b, i| b.* ^= m1[i];
    try std.testing.expectEqualSlices(u8, &original, &header); // recovered
}

test "Anti-Replay: out-of-window/replays dropped, in-window reorder accepted" {
    var w = ReplayWindow{};
    try std.testing.expect(w.accept(1));
    try std.testing.expect(w.accept(2));
    try std.testing.expect(w.accept(5));
    try std.testing.expect(w.accept(4)); // reordered but in window
    try std.testing.expect(!w.accept(5)); // replay
    try std.testing.expect(!w.accept(4)); // replay
    try std.testing.expect(w.accept(100)); // big jump, window resets
    try std.testing.expect(!w.accept(1)); // outside the window, too old
}

test "Anti-Replay: window boundary (diff==63 accepted, diff==64 rejected)" {
    // Advance highest to 64, then probe the exact 64-wide window edges.
    var w = ReplayWindow{};
    try std.testing.expect(w.accept(64)); // highest = 64, bit 0 = seq 64
    // seq 1 => diff = 63 (the oldest still-tracked slot) must be accepted once...
    try std.testing.expect(w.accept(1));
    // ...and rejected as a replay the second time.
    try std.testing.expect(!w.accept(1));
    // seq 0 => diff = 64, just outside the window, must be rejected as too old.
    try std.testing.expect(!w.accept(0));
}

test "Anti-Replay: forward shift preserves previously-seen bits" {
    // Seeing an old packet after the window slides forward must still be a replay.
    var w = ReplayWindow{};
    try std.testing.expect(w.accept(1)); // highest = 1
    try std.testing.expect(w.accept(64)); // slide forward by 63; seq 1 now at bit 63
    try std.testing.expect(!w.accept(1)); // still flagged seen -> replay
    // A fresh in-window seq between them is accepted exactly once.
    try std.testing.expect(w.accept(30));
    try std.testing.expect(!w.accept(30));
}

test "Link keys: directional pair agrees, namespace is disjoint" {
    const psk: Key = @as([KEY_LEN]u8, @splat(0x5a));

    // Sender (local=1) tx key for the link to peer 3 must equal the receiver's
    // (local=3) rx key for traffic arriving from peer 1.
    const hub_to_b_tx = deriveLinkKey(psk, 1, 3);
    const b_from_hub_rx = deriveLinkKey(psk, 1, 3);
    try std.testing.expectEqualSlices(u8, &hub_to_b_tx, &b_from_hub_rx);

    // The opposite direction is a different key (no accidental symmetry).
    const b_to_hub_tx = deriveLinkKey(psk, 3, 1);
    try std.testing.expect(!std.mem.eql(u8, &hub_to_b_tx, &b_to_hub_tx));

    // Two distinct destinations from the same sender get distinct keys, so an
    // identical sequence number on each link cannot collide into nonce reuse.
    const hub_to_a = deriveLinkKey(psk, 1, 2);
    const hub_to_b = deriveLinkKey(psk, 1, 3);
    try std.testing.expect(!std.mem.eql(u8, &hub_to_a, &hub_to_b));

    // The same nonce/seq under two different link keys yields different
    // ciphertext (and neither opens under the other key).
    const plain = "shared-psk nonce reuse must not break confidentiality";
    var ct_a: [plain.len + TAG_LEN]u8 = undefined;
    var ct_b: [plain.len + TAG_LEN]u8 = undefined;
    _ = seal(hub_to_a, 7, plain, &ct_a);
    _ = seal(hub_to_b, 7, plain, &ct_b);
    try std.testing.expect(!std.mem.eql(u8, &ct_a, &ct_b));
    var opened: [plain.len]u8 = undefined;
    try std.testing.expectError(error.AuthenticationFailed, open(hub_to_b, 7, &ct_a, &opened));
}

test "Session epoch: distinct epochs derive distinct session keys" {
    const link: Key = @as([KEY_LEN]u8, @splat(0x5a));
    const k1 = deriveSessionKey(link, 1_700_000_000_000_000_000);
    const k2 = deriveSessionKey(link, 1_700_000_000_000_000_001); // 1ns later
    try std.testing.expect(!std.mem.eql(u8, &k1, &k2));

    // Same (link, epoch) is reproducible so both ends agree statelessly.
    const k1b = deriveSessionKey(link, 1_700_000_000_000_000_000);
    try std.testing.expectEqualSlices(u8, &k1, &k1b);

    // A different link key under the same epoch yields a different session key.
    const other: Key = @as([KEY_LEN]u8, @splat(0x5b));
    const ko = deriveSessionKey(other, 1_700_000_000_000_000_000);
    try std.testing.expect(!std.mem.eql(u8, &k1, &ko));
}

test "Session epoch: restart with a fresh epoch avoids (key,nonce) reuse" {
    // The catastrophic case #14 fixes: a restart reuses the link key and the
    // transmit counter restarts at 1. With epoch-bound session keys, seq 1 in
    // two different lifetimes seals under different keys, so the ciphertext (and
    // the implied (key, nonce) pair) never repeats.
    const link: Key = @as([KEY_LEN]u8, @splat(0x42));
    const plain = "identical plaintext, identical seq, different lifetime";

    var s1 = TxSession.init(link, 1_700_000_000_000_000_000);
    var s2 = TxSession.init(link, 1_700_000_000_000_000_777); // a later boot

    const seq1 = s1.counter.next();
    const seq2 = s2.counter.next();
    try std.testing.expectEqual(seq1, seq2); // both restart at 1

    var ct1: [plain.len + TAG_LEN]u8 = undefined;
    var ct2: [plain.len + TAG_LEN]u8 = undefined;
    _ = seal(s1.skey, seq1, plain, &ct1);
    _ = seal(s2.skey, seq2, plain, &ct2);
    try std.testing.expect(!std.mem.eql(u8, &ct1, &ct2));

    // Neither lifetime's packet opens under the other lifetime's session key.
    var opened: [plain.len]u8 = undefined;
    try std.testing.expectError(error.AuthenticationFailed, open(s2.skey, seq1, &ct1, &opened));
}

test "HeaderMaskState matches std.crypto Blake2b256 keyed hash bit-for-bit" {
    const Blake2b256 = std.crypto.hash.blake2.Blake2b256;
    var prng = std.Random.DefaultPrng.init(0x5EED_CAFE);
    const rand = prng.random();
    var i: usize = 0;
    while (i < 64) : (i += 1) {
        var key: Key = undefined;
        var tag: [TAG_LEN]u8 = undefined;
        rand.bytes(&key);
        rand.bytes(&tag);

        var msg: [OBFS_LABEL.len + TAG_LEN]u8 = undefined;
        @memcpy(msg[0..OBFS_LABEL.len], OBFS_LABEL);
        @memcpy(msg[OBFS_LABEL.len..][0..TAG_LEN], &tag);
        var expect: Key = undefined;
        Blake2b256.hash(&msg, &expect, .{ .key = &key });

        var got: [20]u8 = undefined;
        HeaderMaskState.init(key).mask(&tag, &got);
        try std.testing.expectEqualSlices(u8, expect[0..20], &got);
    }
}

test "seal/open match std.crypto ChaCha20Poly1305 bit-for-bit across all boundary lengths" {
    var prng = std.Random.DefaultPrng.init(0xC0DE_1452);
    const rand = prng.random();
    var key: Key = undefined;
    rand.bytes(&key);

    var pt: [1452]u8 = undefined;
    rand.bytes(&pt);

    var std_ct: [1452 + TAG_LEN]u8 = undefined;
    var fast_ct: [1452 + TAG_LEN]u8 = undefined;
    var opened: [1452]u8 = undefined;

    // Exercise every length 0..300 (covers 0, 1, 63, 64, 65, 191, 192, 193, 255, 256, 257)
    // plus larger MTU/AVX2 boundaries.
    const extra = [_]usize{ 511, 512, 513, 704, 1023, 1024, 1025, 1280, 1399, 1400, 1401, 1436, 1451, 1452 };
    var len: usize = 0;
    while (len <= 300) : (len += 1) {
        const seq: u64 = len + 1;
        var std_tag: [TAG_LEN]u8 = undefined;
        Aead.encrypt(std_ct[0..len], &std_tag, pt[0..len], &.{}, nonceFromSeq(seq), key);
        @memcpy(std_ct[len..][0..TAG_LEN], &std_tag);

        const out_len = seal(key, seq, pt[0..len], &fast_ct);
        try std.testing.expectEqual(len + TAG_LEN, out_len);
        try std.testing.expectEqualSlices(u8, std_ct[0..out_len], fast_ct[0..out_len]);

        const plen = try open(key, seq, fast_ct[0..out_len], &opened);
        try std.testing.expectEqual(len, plen);
        try std.testing.expectEqualSlices(u8, pt[0..len], opened[0..plen]);
    }
    for (extra) |sz| {
        const seq: u64 = sz + 1000;
        var std_tag: [TAG_LEN]u8 = undefined;
        Aead.encrypt(std_ct[0..sz], &std_tag, pt[0..sz], &.{}, nonceFromSeq(seq), key);
        @memcpy(std_ct[sz..][0..TAG_LEN], &std_tag);

        const out_len = seal(key, seq, pt[0..sz], &fast_ct);
        try std.testing.expectEqual(sz + TAG_LEN, out_len);
        try std.testing.expectEqualSlices(u8, std_ct[0..out_len], fast_ct[0..out_len]);

        const plen = try open(key, seq, fast_ct[0..out_len], &opened);
        try std.testing.expectEqual(sz, plen);
        try std.testing.expectEqualSlices(u8, pt[0..sz], opened[0..plen]);
    }
}
