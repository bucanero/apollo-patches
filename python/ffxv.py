#
# Final Fantasy XV (PS4) save decrypter by Bucanero
# based on https://github.com/Surihix/FFXVSaveCrypt (issue #1: PS4 key & PCBC)
#
# File layout: [ body (n * 16 bytes) ][ footer (53 bytes) ]
# Footer:      IV (16) | tweak (16) | MT19937 seed (u32 LE) | 16 x 0x00 | 0x02
#
# Encryption:  AES-192 PCBC -> 16-byte block shuffle (MT19937) -> add tweak[i & 15]
#
# The footer is kept in the decrypted file, so it can be encrypted back.
#
# Speed notes (a slot save is ~3.4 MB):
# - PCBC is done with the native CBC: P[i] = Y[i] ^ P[i-1], where Y is the CBC
#   decryption, so decrypting is CBC + a running XOR of the blocks, and encrypting
#   is CBC over Y[i] = P[i] ^ P[i-1].
# - The byte-wise tweak runs on 32-bit words (SWAR, no carry between bytes).
# - ustruct.unpack_from() is very slow here: unpack() on a memoryview slice is used.
# - Ints above 2^30 are long ints, which break slicing and int.from_bytes() on
#   big buffers, so neither is used with them.
#

import gc
import ucrypto
from ustruct import pack_into, unpack

ENCRYPT = ucrypto.ENCRYPT
DECRYPT = ucrypto.DECRYPT

FOOTER_SIZE = 53

PS4_KEY = (b"\x4B\x08\xF4\x84\x08\x6C\x32\xDE\x1C\x79\xC1\x17"
           b"\x60\x15\x5D\xFF\x3D\x53\x09\x70\x6A\xBB\xC4\x37")


def _key_stack(seed, count):
    """Swap table: uniform_int_distribution(0, i-1) over MT19937(seed), for i = count-1 .. 2"""

    mt = [0] * 624
    mt[0] = seed
    for i in range(1, 624):
        p = mt[i - 1]
        mt[i] = (1812433253 * (p ^ (p >> 30)) + i) & 0xFFFFFFFF

    ks = [0] * count
    # MT values are long ints here (> 2^30): indexing a range turns "y % i"
    # back into a small int, as long ints don't work as slice indexes
    small = range(count)
    idx = 624
    i = count - 1
    while i > 1:
        lim = 0xFFFFFFFF // i
        pow2 = (0xFFFFFFFF % i) == i - 1
        while True:
            if idx >= 624:
                for k in range(624):
                    y = (mt[k] & 0x80000000) | (mt[(k + 1) % 624] & 0x7FFFFFFF)
                    v = mt[(k + 397) % 624] ^ (y >> 1)
                    if y & 1:
                        v ^= 0x9908B0DF
                    mt[k] = v
                idx = 0

            y = mt[idx]
            idx += 1
            y ^= y >> 11
            y ^= (y << 7) & 0x9D2C5680
            y ^= (y << 15) & 0xEFC60000
            y ^= y >> 18

            if pow2 or (y // i) < lim:
                break

        ks[i] = small[y % i]
        i -= 1

    return ks


def _shuffle(buf, blocks, seed, mode):
    if blocks < 2:
        return

    ks = _key_stack(seed, blocks)
    order = range(1, blocks) if mode == DECRYPT else range(blocks - 1, 0, -1)

    for i in order:
        a = i * 16
        b = ks[i] * 16
        if a != b:
            tmp = buf[a:a + 16]
            buf[a:a + 16] = buf[b:b + 16]
            buf[b:b + 16] = tmp

    del ks
    gc.collect()


def _tweak(body, tweak, mode):
    """body[i] -/+= tweak[i & 15], 4 bytes at a time with no carry between bytes"""

    H = 0x80808080
    L = 0x7F7F7F7F
    t0, t1, t2, t3 = unpack("<4I", tweak)
    l0, l1, l2, l3 = t0 & L, t1 & L, t2 & L, t3 & L

    mv = memoryview(body)

    if mode == DECRYPT:
        h0, h1, h2, h3 = (t0 & H) ^ H, (t1 & H) ^ H, (t2 & H) ^ H, (t3 & H) ^ H
        for off in range(0, len(body), 16):
            a, b, c, d = unpack("<4I", mv[off:off + 16])
            pack_into("<4I", body, off,
                      ((a | H) - l0) ^ ((a & H) ^ h0),
                      ((b | H) - l1) ^ ((b & H) ^ h1),
                      ((c | H) - l2) ^ ((c & H) ^ h2),
                      ((d | H) - l3) ^ ((d & H) ^ h3))
    else:
        h0, h1, h2, h3 = t0 & H, t1 & H, t2 & H, t3 & H
        for off in range(0, len(body), 16):
            a, b, c, d = unpack("<4I", mv[off:off + 16])
            pack_into("<4I", body, off,
                      ((a & L) + l0) ^ ((a & H) ^ h0),
                      ((b & L) + l1) ^ ((b & H) ^ h1),
                      ((c & L) + l2) ^ ((c & H) ^ h2),
                      ((d & L) + l3) ^ ((d & H) ^ h3))


def _block_xor(body, mode):
    """PCBC on top of CBC. DECRYPT: P[i] = Y[i] ^ P[i-1]  /  ENCRYPT: Y[i] = P[i] ^ P[i-1]"""

    mv = memoryview(body)
    p0 = p1 = p2 = p3 = 0

    if mode == DECRYPT:
        for off in range(0, len(body), 16):
            a, b, c, d = unpack("<4I", mv[off:off + 16])
            p0 ^= a
            p1 ^= b
            p2 ^= c
            p3 ^= d
            pack_into("<4I", body, off, p0, p1, p2, p3)
    else:
        for off in range(0, len(body), 16):
            a, b, c, d = unpack("<4I", mv[off:off + 16])
            pack_into("<4I", body, off, a ^ p0, b ^ p1, c ^ p2, d ^ p3)
            p0, p1, p2, p3 = a, b, c, d


def is_decrypted(data):
    """Plain 'ebb' header: u32 | u32 version | u32 zero | u32 data size"""

    ver, zero, size = unpack("<3I", data[4:16])

    return 0 < ver < 64 and zero == 0 and 0 < size <= len(data) - FOOTER_SIZE


def ffxv_crypt(mode, data):
    """Decrypt/encrypt a FFXV PS4 save (gameplay0.save, universal_data.save) in place"""

    if mode != ENCRYPT and mode != DECRYPT:
        raise Exception("Error: Unknown mode '{}', must be 'ENCRYPT' or 'DECRYPT'".format(mode))

    n = len(data) - FOOTER_SIZE
    if n <= 0 or n % 16:
        raise Exception("Error: Invalid data size {}".format(len(data)))

    footer = bytes(data[n:])
    if footer[-1] != 2 or footer[36:52] != b"\x00" * 16:
        raise Exception("Error: Invalid FFXV save footer")

    if is_decrypted(data) == (mode == DECRYPT):
        print("Save is already {}".format("decrypted" if mode == DECRYPT else "encrypted"))
        return

    iv = footer[0:16]
    tweak = footer[16:32]
    seed = unpack("<I", footer[32:36])[0]
    print("Body size: {} bytes, seed: 0x{:08X}".format(n, seed))

    mv = memoryview(data)
    body = bytearray(mv[:n])

    if mode == DECRYPT:
        _tweak(body, tweak, DECRYPT)
        _shuffle(body, n // 16, seed, DECRYPT)
        ucrypto.aes_cbc(DECRYPT, body, PS4_KEY, bytearray(iv))
        _block_xor(body, DECRYPT)
    else:
        _block_xor(body, ENCRYPT)
        ucrypto.aes_cbc(ENCRYPT, body, PS4_KEY, bytearray(iv))
        _shuffle(body, n // 16, seed, ENCRYPT)
        _tweak(body, tweak, ENCRYPT)

    mv[:n] = body
    del body
    gc.collect()

    print("{} complete, {} bytes".format("Encryption" if mode == ENCRYPT else "Decryption", n))
