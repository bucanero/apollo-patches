#
# Dynasty Warriors 8 (PS3) APP.BIN decrypter by Bucanero
# Supports DW8: Xtreme Legends and DW8: Empires
# based on https://github.com/bucanero/apollo-ps3/issues/227 (dw8save.py by brotherguns)
#
# - every byte but the last is XORed with an ANSI-C LCG keystream:
#     state = state * 0x41C64E6D + 0x3039, key byte = (state >> 16) & 0xFF
#   the initial state is a per-game seed
# - the last byte is not encrypted: it is the 8-bit sum of all the
#   decrypted bytes before it
#
# Only bits 0..23 of the state reach the key byte, so the state is kept to
# 24 bits (it stays a small int).
#

DECRYPT = 0
ENCRYPT = 1

# games: name, LCG seed, magic (first 4 decrypted bytes)
DW8XL = 0
DW8E = 1

GAMES = (
    ("DW8 Xtreme Legends", 0x13100200, b"\xF0\x02\x10\x13"),
    ("DW8 Empires",        0x14082801, b"\xF1\x28\x08\x14"),
)


def _xor_keystream(data, length, seed):
    s = seed & 0xFFFFFF
    for i in range(length):
        s = (s * 0x41C64E6D + 0x3039) & 0xFFFFFF
        data[i] ^= s >> 16


def _checksum(data):
    return sum(data[:-1]) & 0xFF


def _encrypted_magic(game):
    m = bytearray(GAMES[game][2])
    _xor_keystream(m, len(m), GAMES[game][1])
    return bytes(m)


def detect_game(data):
    """Returns (game, is_decrypted) from the file magic, or (None, False)"""

    head = bytes(data[0:4])
    for game in range(len(GAMES)):
        if head == GAMES[game][2]:
            return game, True
        if head == _encrypted_magic(game):
            return game, False

    return None, False


def dw8_fix_checksum(data, game=None):
    """Update the checksum (last byte) of a decrypted APP.BIN"""

    found, decrypted = detect_game(data)
    if found is None or not decrypted or (game is not None and found != game):
        raise Exception("Error: Checksum needs a decrypted APP.BIN (magic {})".format(bytes(data[0:4])))

    old = data[-1]
    data[-1] = _checksum(data)
    print("Checksum: 0x{:02X} -> 0x{:02X}".format(old, data[-1]))


def dw8_crypt(mode, data, game=None, fix_checksum=True):
    """Decrypt/encrypt APP.BIN in place. When encrypting, the checksum is updated
    first unless fix_checksum is False (when a dw8_fix_checksum() step runs before).
    The game is detected from the file magic, unless one is given (DW8XL, DW8E)."""

    if mode != ENCRYPT and mode != DECRYPT:
        raise Exception("Error: Unknown mode '{}', must be 'ENCRYPT' or 'DECRYPT'".format(mode))

    if len(data) < 8:
        raise Exception("Error: Invalid data size {}".format(len(data)))

    found, decrypted = detect_game(data)
    if game is not None and found != game:
        raise Exception("Error: Not a {} APP.BIN (magic {})".format(GAMES[game][0], bytes(data[0:4])))
    if found is None:
        raise Exception("Error: Unknown APP.BIN (magic {})".format(bytes(data[0:4])))

    name, seed, _ = GAMES[found]
    print("Game: {}".format(name))

    if mode == DECRYPT:
        if decrypted:
            print("APP.BIN is already decrypted")
            return

        _xor_keystream(data, len(data) - 1, seed)
        csum = _checksum(data)
        if csum != data[-1]:
            print("Warning: checksum mismatch (stored 0x{:02X}, computed 0x{:02X})".format(data[-1], csum))
        else:
            print("Checksum OK: 0x{:02X}".format(csum))

    else:
        if not decrypted:
            print("APP.BIN is not decrypted, nothing to encrypt")
            return

        if fix_checksum:
            data[-1] = _checksum(data)
            print("Updated checksum: 0x{:02X}".format(data[-1]))
        _xor_keystream(data, len(data) - 1, seed)

    print("{} complete, {} bytes".format("Encryption" if mode == ENCRYPT else "Decryption", len(data)))
