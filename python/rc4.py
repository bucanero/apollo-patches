#
# RC4 stream cipher (in place, the same operation encrypts and decrypts)
#


def rc4_crypt(data, key, drop=0):
    """XOR a bytearray with the RC4 keystream, after skipping `drop` keystream bytes"""

    s = bytearray(range(256))
    klen = len(key)
    j = 0
    for i in range(256):
        a = s[i]
        j = (j + a + key[i % klen]) & 255
        s[i] = s[j]
        s[j] = a

    i = j = 0
    for _ in range(drop):
        i = (i + 1) & 255
        a = s[i]
        j = (j + a) & 255
        s[i] = s[j]
        s[j] = a

    for k in range(len(data)):
        i = (i + 1) & 255
        a = s[i]
        j = (j + a) & 255
        b = s[j]
        s[i] = b
        s[j] = a
        data[k] ^= s[(a + b) & 255]
