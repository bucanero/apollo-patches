#
# Batman: Arkham Asylum (PS4, Return to Arkham) save unpacker by Bucanero
#
# Packed save (all values are big-endian):
#   u32 packed size 1 | u32 packed size 2 | block 1 | block 2 | zero padding
#
# Each block is split in 128 KB parts, stored as consecutive Unreal Engine
# compressed streams (block 2 has several of them on advanced saves):
#   u32 magic (9E2A83C1) | u32 chunk size | u32 compressed total | u32 unpacked total
#   n * (u32 compressed size | u32 unpacked size) | n * zlib data
#
# Unpacked save, as left by unpack() for the cheat codes:
#   u32 block 1 size | u32 block 2 size | block 1 | block 2
#
# There is no checksum besides zlib's own Adler-32.
#

import uzlib
from ustruct import pack as st_pack, unpack as st_unpack

MAGIC = b"\x9E\x2A\x83\xC1"
CHUNK_SIZE = 0x20000
SAVE_SIZE = 126976


def _decompress(s):
    """Unpack a block: one or more consecutive streams"""

    out = bytearray()
    pos = 0
    while pos < len(s):
        if len(s) - pos < 16 or bytes(s[pos:pos + 4]) != MAGIC:
            raise Exception("Error: Invalid stream header")

        chunk, ctotal, utotal = st_unpack(">3I", s[pos + 4:pos + 16])
        if not chunk:
            raise Exception("Error: Invalid chunk size")

        count = (utotal + chunk - 1) // chunk
        table = pos + 16
        pos = table + 8 * count
        end = pos + ctotal
        if end > len(s):
            raise Exception("Error: Stream size mismatch")

        start = len(out)
        for i in range(count):
            csize, usize = st_unpack(">2I", s[table + 8 * i:table + 8 * i + 8])
            part = uzlib.decompress(s[pos:pos + csize], 15)
            if len(part) != usize:
                raise Exception("Error: Chunk size mismatch")
            out.extend(part)
            pos += csize

        if pos != end or len(out) - start != utotal:
            raise Exception("Error: Stream size mismatch")

    return out


def _compress(data):
    """Pack a block, as one stream for each 128 KB"""

    out = bytearray()
    for i in range(0, len(data), CHUNK_SIZE):
        part = data[i:i + CHUNK_SIZE]
        z = uzlib.compress(part, 15, 6)
        out.extend(MAGIC)
        out.extend(st_pack(">5I", CHUNK_SIZE, len(z), len(part), len(z), len(part)))
        out.extend(z)

    return out


def is_packed(data):
    return bytes(data[8:12]) == MAGIC


def unpack(data):
    """Returns the unpacked save"""

    if len(data) < 12:
        raise Exception("Error: Invalid data size {}".format(len(data)))

    a, b = st_unpack(">2I", data[0:8])
    if not is_packed(data):
        if 8 + a + b == len(data):
            print("Save is already unpacked")
            return data
        raise Exception("Error: Not a Batman: Arkham Asylum save")

    end = 8 + a + b
    if len(data) != SAVE_SIZE or end > SAVE_SIZE:
        raise Exception("Error: Unexpected save size {}".format(len(data)))
    if bytes(data[end:]) != bytes(SAVE_SIZE - end):
        raise Exception("Error: Unexpected data after the blocks")

    b1 = _decompress(data[8:8 + a])
    b2 = _decompress(data[8 + a:end])
    print("Block 1: offset 0x8, {} bytes".format(len(b1)))
    print("Block 2: offset 0x{:X}, {} bytes".format(8 + len(b1), len(b2)))

    return bytearray(st_pack(">2I", len(b1), len(b2)) + b1 + b2)


def pack(data):
    """Returns the packed save, padded to the original file size"""

    if is_packed(data):
        print("Save is already packed")
        return data

    a, b = st_unpack(">2I", data[0:8])
    if 8 + a + b != len(data):
        raise Exception("Error: Not an unpacked Batman: Arkham Asylum save")

    s1 = _compress(data[8:8 + a])
    s2 = _compress(data[8 + a:])
    size = 8 + len(s1) + len(s2)
    if size > SAVE_SIZE:
        raise Exception("Error: Packed save is too big ({} bytes)".format(size))

    print("Packed size: {} of {} bytes".format(size, SAVE_SIZE))

    return bytearray(st_pack(">2I", len(s1), len(s2)) + s1 + s2 + bytes(SAVE_SIZE - size))
