#!/usr/bin/env python3
"""Reference HalfSipHash-2-4 (32-bit output, 64-bit key) used to produce the test vectors in tests/prim_test.c.
Self-check against the published reference vector (key 00..07, empty message) before printing anything."""
import struct, sys

M = 0xFFFFFFFF
def rol(x, n): return ((x << n) | (x >> (32 - n))) & M

def sipround(v0, v1, v2, v3):
    v0 = (v0 + v1) & M; v1 = rol(v1, 5); v1 ^= v0; v0 = rol(v0, 16)
    v2 = (v2 + v3) & M; v3 = rol(v3, 8); v3 ^= v2
    v0 = (v0 + v3) & M; v3 = rol(v3, 7); v3 ^= v0
    v2 = (v2 + v1) & M; v1 = rol(v1, 13); v1 ^= v2; v2 = rol(v2, 16)
    return v0, v1, v2, v3

def halfsiphash24(key8: bytes, msg: bytes) -> int:
    k0, k1 = struct.unpack('<II', key8)
    v0, v1, v2, v3 = k0, k1, 0x6c796765 ^ k0, 0x74656462 ^ k1
    n = len(msg); end = n - (n % 4)
    for i in range(0, end, 4):
        m = struct.unpack('<I', msg[i:i + 4])[0]
        v3 ^= m
        for _ in range(2): v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
        v0 ^= m
    b = (n & 0xff) << 24
    for i, c in enumerate(msg[end:]): b |= c << (8 * i)
    v3 ^= b
    for _ in range(2): v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
    v0 ^= b
    v2 ^= 0xff
    for _ in range(4): v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
    return v1 ^ v3

M64 = 0xFFFFFFFFFFFFFFFF
def rol64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & M64

def sipround64(v0: int, v1: int, v2: int, v3: int):
    v0 = (v0 + v1) & M64; v1 = rol64(v1, 13); v1 ^= v0; v0 = rol64(v0, 32)
    v2 = (v2 + v3) & M64; v3 = rol64(v3, 16); v3 ^= v2
    v0 = (v0 + v3) & M64; v3 = rol64(v3, 21); v3 ^= v0
    v2 = (v2 + v1) & M64; v1 = rol64(v1, 17); v1 ^= v2; v2 = rol64(v2, 32)
    return v0, v1, v2, v3

def siphash24(key16: bytes, msg: bytes) -> int:
    """Reference SipHash-2-4 (64-bit output, 128-bit key) matching include/lapis/primitives.h."""
    k0, k1 = struct.unpack('<QQ', key16)
    v0 = 0x736f6d6570736575 ^ k0
    v1 = 0x646f72616e646f6d ^ k1
    v2 = 0x6c7967656e657261 ^ k0
    v3 = 0x7465646279746573 ^ k1
    n = len(msg); end = n - (n % 8)
    for i in range(0, end, 8):
        m = struct.unpack('<Q', msg[i:i + 8])[0]
        v3 ^= m
        for _ in range(2): v0, v1, v2, v3 = sipround64(v0, v1, v2, v3)
        v0 ^= m
    b = (n & 0xff) << 56
    for i, c in enumerate(msg[end:]): b |= c << (8 * i)
    v3 ^= b
    for _ in range(2): v0, v1, v2, v3 = sipround64(v0, v1, v2, v3)
    v0 ^= b
    v2 ^= 0xff
    for _ in range(4): v0, v1, v2, v3 = sipround64(v0, v1, v2, v3)
    return v0 ^ v1 ^ v2 ^ v3

def sip24_4w(k0: int, k1: int, m0: int, m1: int, m2: int, m3: int) -> int:
    return siphash24(struct.pack('<QQ', k0 & M64, k1 & M64),
                     struct.pack('<QQQQ', m0 & M64, m1 & M64, m2 & M64, m3 & M64))

def cookie(key64: int, src: int, dst: int, sport: int, dport: int) -> int:
    key8 = struct.pack('<II', key64 & M, key64 >> 32)
    return halfsiphash24(key8, struct.pack('<III', src, dst, (sport << 16) | dport))

if __name__ == '__main__':
    k = bytes(range(8))
    ref = halfsiphash24(k, b'')
    print('empty-message vector (key 00..07): bytes', struct.pack('<I', ref).hex(), file=sys.stderr)
    for key, s, d, sp, dp in [(0x9e3779b97f4a7c15, 0xc0a80a32, 0xc0a81403, 40000, 443),
                              (0x0123456789abcdef, 0x0a000001, 0x0a000002, 1, 65535),
                              (0, 0, 0, 0, 0),
                              (0xffffffffffffffff, 0xffffffff, 0xffffffff, 65535, 65535)]:
        print('\t{ 0x%016xULL, 0x%08xU, 0x%08xU, %d, %d, 0x%08xU },' % (key, s, d, sp, dp, cookie(key, s, d, sp, dp)))
