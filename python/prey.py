#
# Prey (2017) PS4 save unpacker by Bucanero
# container format based on https://github.com/Shere-Khan510/prey-save-editor
#
# save.csf, *.level:
#   "CRY3SDK" | RC4( n * (u32 packed size | u32 unpacked size | zlib data) | footer )
# save.meta:
#   "CRY3SDK" | RC4( XML text )
#
# RC4 uses an all-zero 256-byte key and drops the first 1024 keystream bytes.
# All values are little-endian. The PS4 footer has 48 bytes:
#   "0XBP" | 11 * u32 (table counts and sizes)
# There is no checksum besides zlib's own Adler-32 (PC saves have a 64-byte
# footer with a MD5 hash, and are not supported here).
#
# Unpacked save, as left by prey_unpack(): XMLCPB binary XML data | footer
#
# Portions from prey-save-editor:
#
# MIT License, Copyright (c) 2026 Shere-Khan510
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#

import gc
import rc4
import uzlib
from ustruct import pack, unpack

MAGIC = b"CRY3SDK"
FOOTER_MAGIC = b"0XBP"
FOOTER_SIZE = 48
CHUNK_SIZE = 0x8000


def _rc4(data):
    rc4.rc4_crypt(data, bytes(256), 1024)


def _is_encrypted(data):
    return bytes(data[0:7]) == MAGIC


def _is_unpacked(data):
    """The footer has the size of every table in the XMLCPB data"""

    n = len(data) - FOOTER_SIZE
    if n <= 0 or bytes(data[n:n + 4]) != FOOTER_MAGIC:
        return False

    (tags, tags_sz, names, names_sz, strs, strs_sz,
     sets, sets_sz, nodes_sz) = unpack("<9I", data[n + 4:n + 40])

    return n == (nodes_sz + 4 * (tags + names + strs) + 3 * sets +
                 tags_sz + names_sz + strs_sz + sets_sz)


def prey_unpack(data):
    """Decrypt and decompress save.csf / *.level. Returns the unpacked save"""

    if not _is_encrypted(data):
        if _is_unpacked(data):
            print("Save is already unpacked")
            return data
        raise Exception("Error: Not a Prey save")

    body = bytearray(data[7:])
    _rc4(body)

    end = len(body) - FOOTER_SIZE
    if end <= 0 or bytes(body[end:end + 4]) != FOOTER_MAGIC:
        raise Exception("Error: Invalid PS4 save footer")

    # get the unpacked size first, so the output is allocated only once
    total = 0
    pos = 0
    while pos < end:
        if pos + 8 > end:
            raise Exception("Error: Invalid chunk header")
        csize, usize = unpack("<2I", body[pos:pos + 8])
        pos += 8 + csize
        total += usize
    if pos != end:
        raise Exception("Error: Chunk sizes don't match the data")

    print("Packed size:", end)
    out = bytearray(total + FOOTER_SIZE)
    mv = memoryview(body)
    pos = 0
    off = 0
    while pos < end:
        csize, usize = unpack("<2I", mv[pos:pos + 8])
        pos += 8
        part = uzlib.decompress(mv[pos:pos + csize], 15)
        if len(part) != usize:
            raise Exception("Error: Chunk size mismatch")
        out[off:off + usize] = part
        pos += csize
        off += usize

    out[total:] = mv[end:]
    del mv, body
    gc.collect()

    if not _is_unpacked(out):
        raise Exception("Error: Unpacked data doesn't match the footer")

    print("Unpacked size:", total)

    return out


def prey_pack(data):
    """Compress and encrypt save.csf / *.level. Returns the packed save"""

    if _is_encrypted(data):
        print("Save is already packed")
        return data

    if not _is_unpacked(data):
        raise Exception("Error: Not an unpacked Prey save, or its size was changed")

    end = len(data) - FOOTER_SIZE
    mv = memoryview(data)
    body = bytearray()
    for pos in range(0, end, CHUNK_SIZE):
        part = mv[pos:min(pos + CHUNK_SIZE, end)]
        z = uzlib.compress(part, 15, 3)
        body.extend(pack("<2I", len(z), len(part)))
        body.extend(z)
    body.extend(mv[end:])

    _rc4(body)
    print("Packed size:", len(body) - FOOTER_SIZE)

    return bytearray(MAGIC) + body


def prey_decrypt_meta(data):
    """Returns save.meta as XML text"""

    if not _is_encrypted(data):
        if bytes(data[0:9]) == b"<Metadata":
            print("save.meta is already decrypted")
            return data
        raise Exception("Error: Not a Prey save.meta")

    out = bytearray(data[7:])
    _rc4(out)
    if bytes(out[0:9]) != b"<Metadata":
        raise Exception("Error: Not a Prey save.meta")

    return out


def prey_encrypt_meta(data):
    if _is_encrypted(data):
        print("save.meta is already encrypted")
        return data

    if bytes(data[0:9]) != b"<Metadata":
        raise Exception("Error: Not a decrypted Prey save.meta")

    out = bytearray(data)
    _rc4(out)

    return bytearray(MAGIC) + out
