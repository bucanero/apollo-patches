#
# Dragon Ball Xenoverse 2 (PS4) collabo.DAT save decrypter by brotherguns5624
#
# collabo.DAT is the link save shared with Dragon Ball: The Breakers. It doesn't
# use the same encryption as SDATA000.DAT.
#
# Encrypted:   salt (16) | AES-256-CBC( record as uppercase hex text ), no padding
# Decrypted:   salt (16) | record
#
# Record:      magic (8) | XXH64 of the payload (u64 LE) | version (u32 LE)
#              | payload size (u32 LE) | payload
#
# Key:         buf += SHA256(buf + password + salt), until len(buf) >= 128
#              IV = first 16 bytes, key = last 32 bytes
#
# The salt is kept in the decrypted file, so it can be encrypted back.
#

import ubinascii
import ucrypto
import uhashlib
from ustruct import pack, unpack

ENCRYPT = ucrypto.ENCRYPT
DECRYPT = ucrypto.DECRYPT

SALT_SIZE = 16
HEADER_SIZE = 24
HASH_SEED = 0x87A9D7927F5F12D1

# magic: (password, payload size)
SAVES = {
    b"xv2_clb\x00": (b"Cardrag0n6a11rot", 0x68),    # written by Xenoverse 2
    b"dbf_clb\x00": (b"drag0n6a11", 0x2A0),         # written by The Breakers
}

M64 = 0xFFFFFFFFFFFFFFFF
P1 = 0x9E3779B185EBCA87
P2 = 0xC2B2AE3D27D4EB4F
P3 = 0x165667B19E3779F9
P4 = 0x85EBCA77C2B2AE63


def _rotl(x, r):
    return ((x << r) | (x >> (64 - r))) & M64


def _round(acc, lane):
    return (_rotl((acc + lane * P2) & M64, 31) * P1) & M64


def _xxh64(data):
    """XXH64 with the game's seed. Both payload sizes are >= 32 and a multiple of 8"""

    n = len(data)
    v = [(HASH_SEED + P1 + P2) & M64, (HASH_SEED + P2) & M64, HASH_SEED, (HASH_SEED - P1) & M64]

    pos = 0
    while pos + 32 <= n:
        lanes = unpack("<4Q", data[pos:pos + 32])
        for i in range(4):
            v[i] = _round(v[i], lanes[i])
        pos += 32

    h = (_rotl(v[0], 1) + _rotl(v[1], 7) + _rotl(v[2], 12) + _rotl(v[3], 18)) & M64
    for x in v:
        h = ((h ^ _round(0, x)) * P1 + P4) & M64

    h = (h + n) & M64
    while pos < n:
        h ^= _round(0, unpack("<Q", data[pos:pos + 8])[0])
        h = (_rotl(h, 27) * P1 + P4) & M64
        pos += 8

    h = ((h ^ (h >> 33)) * P2) & M64
    h = ((h ^ (h >> 29)) * P3) & M64

    return h ^ (h >> 32)


def _aes(mode, data, password, salt):
    buf = b""
    while len(buf) < 128:
        buf += bytes(uhashlib.sha256(buf + password + salt))

    ucrypto.aes_cbc(mode, data, buf[-32:], bytearray(buf[:16]))


def is_decrypted(data):
    return bytes(data[SALT_SIZE:SALT_SIZE + 8]) in SAVES


def collabo_decrypt(data):
    """Returns the decrypted save: salt | record"""

    if is_decrypted(data):
        print("Save is already decrypted")
        return data

    salt = bytes(data[:SALT_SIZE])

    for magic in SAVES:
        password, size = SAVES[magic]
        if len(data) != SALT_SIZE + (HEADER_SIZE + size) * 2:
            continue

        text = bytearray(data[SALT_SIZE:])
        _aes(DECRYPT, text, password, salt)
        if bytes(text[:16]) != ubinascii.hexlify(magic).upper():
            break

        record = bytes(ubinascii.unhexlify(bytes(text)))
        if unpack("<Q", record[8:16])[0] != _xxh64(record[HEADER_SIZE:]):
            raise Exception("Error: Invalid collabo.DAT checksum")

        print("Decryption complete, {} bytes".format(SALT_SIZE + len(record)))
        return bytearray(salt + record)

    raise Exception("Error: Not a valid collabo.DAT save")


def collabo_encrypt(data):
    """Updates the checksum and returns the encrypted save"""

    if not is_decrypted(data):
        raise Exception("Error: Save is not decrypted")

    salt = bytes(data[:SALT_SIZE])
    record = bytes(data[SALT_SIZE:])
    password, size = SAVES[record[:8]]
    payload = record[HEADER_SIZE:]
    if len(payload) != size:
        raise Exception("Error: Invalid payload size {}".format(len(payload)))

    record = record[:8] + pack("<Q", _xxh64(payload)) + record[16:20] + pack("<I", size) + payload
    text = bytearray(ubinascii.hexlify(record).upper())
    _aes(ENCRYPT, text, password, salt)

    print("Encryption complete, {} bytes".format(SALT_SIZE + len(text)))
    return bytearray(salt + bytes(text))
