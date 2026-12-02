//! Apultra decompressor used by the loaders.
//!
//! Hand-ported from deps/apultra1.4.8/src/expand.c (zlib license, see
//! deps/apultra1.4.8/LICENSE.zlib.md). The upstream bounds checks are
//! omitted: the generator validates the envelope lengths and both loaders
//! pass the exact output size. Everything stays `inline`/self-contained so
//! the code can live inside the carved `go..goEnd` shellcode.

const Reader = struct {
    src: [*]const u8,
    dst: [*]u8,
    tag: u8 = 0,
    bits_left: u8 = 0,
    last_offset: usize = 0,
    last_was_match: bool = false,
};

inline fn nextByte(r: *Reader) u8 {
    const b = r.src[0];
    r.src += 1;
    return b;
}

inline fn putByte(r: *Reader, b: u8) void {
    r.dst[0] = b;
    r.dst += 1;
}

inline fn bit(r: *Reader) usize {
    if (r.bits_left == 0) {
        r.tag = nextByte(r);
        r.bits_left = 8;
    }
    r.bits_left -= 1;
    const b: usize = (r.tag >> 7) & 1;
    r.tag <<= 1;
    return b;
}

/// Elias-gamma style length: data bits followed by a continuation bit.
inline fn gamma(r: *Reader) usize {
    var v: usize = 1;
    while (true) {
        v = (v *% 2) +% bit(r);
        if (bit(r) == 0) return v;
    }
}

inline fn copyMatch(r: *Reader, offset: usize, len: usize) void {
    var n = len;
    while (n != 0) : (n -= 1) {
        putByte(r, (r.dst - offset)[0]);
    }
}

/// Decompress `src` into `dst`. `dst.len` must be the exact decompressed size.
pub inline fn depack(src: []const u8, dst: []u8) void {
    var r = Reader{ .src = src.ptr, .dst = dst.ptr };
    putByte(&r, nextByte(&r));

    while (true) {
        if (bit(&r) == 0) {
            // '0': literal
            putByte(&r, nextByte(&r));
            r.last_was_match = false;
            continue;
        }

        if (bit(&r) == 0) {
            // '10': 8+n bits offset, or a repeat of the previous offset
            const raw = gamma(&r);
            var offset: usize = undefined;
            var len: usize = undefined;
            if (!r.last_was_match and raw == 2) {
                offset = r.last_offset;
                len = gamma(&r);
            } else {
                offset = raw - (if (r.last_was_match) @as(usize, 2) else @as(usize, 3));
                offset = (offset *% 256) +% nextByte(&r);
                len = gamma(&r);
                if (offset >= 32000) len += 1;
                if (offset >= 1280) len += 1;
                if (offset < 128) len += 2;
                r.last_offset = offset;
            }
            copyMatch(&r, offset, len);
            r.last_was_match = true;
            continue;
        }

        if (bit(&r) == 0) {
            // '110': 7 bits offset + 1 bit length; 0 terminates the stream
            const cmd = nextByte(&r);
            if (cmd == 0) return;
            const offset = @as(usize, cmd) >> 1;
            copyMatch(&r, offset, @as(usize, cmd & 1) + 2);
            r.last_offset = offset;
            r.last_was_match = true;
            continue;
        }

        // '111': 4 bit offset, one byte (a zero offset writes a zero byte)
        var offset: usize = 0;
        inline for (0..4) |_| offset = (offset << 1) | bit(&r);
        putByte(&r, if (offset == 0) 0 else (r.dst - offset)[0]);
        r.last_was_match = false;
    }
}
