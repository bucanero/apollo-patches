#
# GeoBook (PS4) tickets decrypter
# based on python script by brotherguns5624
#
# The tickets value in memory.dat is stored as a 44-char text record:
#   base64( IV | AES-256-CBC( PKCS7( int32 LE ) ) )
#
# Decrypting replaces those 44 chars in place, so the save size never changes:
#   int32 LE tickets | 12 bytes PKCS7 padding | 16 bytes IV | "GEOTICKETDEC"
#

import gc
import ucrypto
import ubinascii

ENCRYPT = ucrypto.ENCRYPT
DECRYPT = ucrypto.DECRYPT

# sha256("QubicGames.GeoGame.Tickets.AES256.Key.v1")
AES256_KEY = ubinascii.unhexlify("e457e9e7cce1893d43568764c4c09701b518182f04c92311bf4306187c4cee1a")

# record hash 0xECFC1626 | type 3 (string) | length 44
HEADER = ubinascii.unhexlify("2616fcec030000002c00000000000000")
SLOT_SIZE = 44

# Marks a decrypted record, the cheat codes search for it
MARKER = b"GEOTICKETDEC"
PADDING = b"\x0c" * 12

CHUNK_SIZE = 0x10000


def find_tickets(data):
    """Return the offset of the 44-byte tickets value"""

    # Search in chunks, overlapped so a record across two of them is found
    for off in range(0, len(data), CHUNK_SIZE):
        i = bytes(data[off:off + CHUNK_SIZE + len(HEADER) - 1]).find(HEADER)
        if i >= 0:
            pos = off + i + len(HEADER)
            if pos + SLOT_SIZE > len(data):
                break
            return pos

    raise Exception("Error: ticket record not found")


def geobook_crypt(mode, data: bytearray):
    """Main function to handle decryption/encryption of the tickets value"""

    if mode != ENCRYPT and mode != DECRYPT:
        raise Exception("Error: Unknown mode '{}', must be 'ENCRYPT' or 'DECRYPT'".format(mode))

    pos = find_tickets(data)
    slot = bytes(data[pos:pos + SLOT_SIZE])

    if (slot[32:] == MARKER) == (mode == DECRYPT):
        print("Tickets are already {}".format("decrypted" if mode == DECRYPT else "encrypted"))
        return

    if mode == DECRYPT:
        raw = ubinascii.a2b_base64(slot)
        if len(raw) != 32:
            raise Exception("Error: invalid ticket data")

        iv = raw[:16]
        block = bytearray(raw[16:])
        ucrypto.aes_cbc(DECRYPT, block, AES256_KEY, bytearray(iv))
        if bytes(block[4:]) != PADDING:
            raise Exception("Error: ticket decryption failed")

        data[pos:pos + SLOT_SIZE] = bytes(block) + iv + MARKER
    else:
        iv = slot[16:32]
        block = bytearray(slot[:4] + PADDING)
        ucrypto.aes_cbc(ENCRYPT, block, AES256_KEY, bytearray(iv))

        # b2a_base64 appends a newline
        data[pos:pos + SLOT_SIZE] = ubinascii.b2a_base64(iv + bytes(block))[:SLOT_SIZE]

    print("{} complete, tickets at offset 0x{:X}".format("Encryption" if mode == ENCRYPT else "Decryption", pos))

    # Clean up
    gc.collect()
