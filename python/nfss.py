#
# Need for Speed "NFSS" save container (PS4, memory.dat) decrypter by Bucanero
# Supports NFS Payback and NFS Heat
#
#   0x00  "NFSS"
#   0x04  u8   mode (1 = plain data, 4 = encrypted)
#   0x05  u8   flags
#   0x06  u16  version (Payback: 5, Heat: 1)
#   0x08  u32  salt
#   0x0C  16   MD5 of the plain data
#   0x1C  u32  data length
#   0x20  ..   data (RC4, first 512 keystream bytes dropped)
#
# RC4 key: SHA512( RaceStorage.TitleId string | salt | 8-byte constant | 64-byte constant )
#
# A decrypted save has its mode set to 1, the game's own value for plain data.
# The bytes after the data are left as they are.
#

import gc
import rc4
import uhashlib
from ustruct import unpack

HEADER_SIZE = 0x20
MODE_PLAIN = 1
MODE_ENCRYPTED = 4
RC4_DROP = 512

# RaceStorage.TitleId of each game
PAYBACK = b"1035208"
HEAT = b"195133"

KEY_CONST = (b"\x1E\x3F\xFF\xA1\x24\x23\x62\xA4"
             b"\x19\x3A\xF3\x0D\xD1\x6B\x76\x8A\xC2\x64\xDB\x0C\x0C\xE9\xBD\x6F"
             b"\x97\x68\x66\x57\x4E\x3A\x86\xC5\x45\x8B\x66\x6E\xC1\x7D\x90\xF1"
             b"\x38\x73\x0B\x04\xE3\x0A\xA2\xE1\x30\x44\x50\x41\x20\xFB\xBA\xE9"
             b"\xA1\x09\x5B\xB9\xF1\x8A\xE3\x1A\x70\x51\x95\xD2\x6E\xBE\x8A\x11")


def _check(data):
    """Returns the end offset of the data"""

    if len(data) < HEADER_SIZE or bytes(data[0:4]) != b"NFSS":
        raise Exception("Error: Not a NFSS save")

    if data[4] != MODE_PLAIN and data[4] != MODE_ENCRYPTED:
        raise Exception("Error: Unknown encryption mode {}".format(data[4]))

    length = unpack("<I", data[0x1C:0x20])[0]
    if length > len(data) - HEADER_SIZE:
        raise Exception("Error: Invalid data length {}".format(length))

    return HEADER_SIZE + length


def _rc4(data, body, title):
    key = uhashlib.sha512(title + bytes(data[8:12]) + KEY_CONST)
    rc4.rc4_crypt(body, key, RC4_DROP)


def nfss_decrypt(data, title):
    """Decrypt memory.dat in place. title is the game: PAYBACK or HEAT"""

    end = _check(data)
    if data[4] == MODE_PLAIN:
        print("Save is already decrypted")
        return

    mv = memoryview(data)
    body = bytearray(mv[HEADER_SIZE:end])
    _rc4(data, body, title)

    if bytes(uhashlib.md5(body)) != bytes(data[0x0C:0x1C]):
        raise Exception("Error: MD5 mismatch, the save can't be decrypted")

    mv[HEADER_SIZE:end] = body
    data[4] = MODE_PLAIN
    del body
    gc.collect()

    print("Decryption complete, {} bytes".format(end - HEADER_SIZE))


def nfss_fix_md5(data):
    """Update the MD5 of a decrypted memory.dat"""

    end = _check(data)
    if data[4] != MODE_PLAIN:
        raise Exception("Error: The MD5 update needs a decrypted save")

    data[0x0C:0x1C] = uhashlib.md5(memoryview(data)[HEADER_SIZE:end])
    print("MD5 updated")


def nfss_encrypt(data, title):
    """Encrypt memory.dat in place. The MD5 must be updated before"""

    end = _check(data)
    if data[4] == MODE_ENCRYPTED:
        print("Save is already encrypted")
        return

    mv = memoryview(data)
    body = bytearray(mv[HEADER_SIZE:end])
    _rc4(data, body, title)

    mv[HEADER_SIZE:end] = body
    data[4] = MODE_ENCRYPTED
    del body
    gc.collect()

    print("Encryption complete, {} bytes".format(end - HEADER_SIZE))
