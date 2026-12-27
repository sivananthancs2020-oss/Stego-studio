"""Pure-Python NIST FIPS-197 AES-256-CTR + PBKDF2-HMAC-SHA256 + HMAC-SHA256 encryption.

Uses only Python's standard library (`hashlib`, `hmac`, `secrets`) so zero third-party
crypto packages are required. Implements Encrypt-then-MAC for tamper detection.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

PBKDF2_ITERATIONS = 150_000

# fmt: off
_SBOX = (
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
)
# fmt: on

_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40)


def _xtime(val: int) -> int:
    return ((val << 1) ^ 0x1B) & 0xFF if (val & 0x80) else (val << 1) & 0xFF


def _sub_word(word: int) -> int:
    return (
        (_SBOX[(word >> 24) & 0xFF] << 24)
        | (_SBOX[(word >> 16) & 0xFF] << 16)
        | (_SBOX[(word >> 8) & 0xFF] << 8)
        | _SBOX[word & 0xFF]
    )


def _rot_word(word: int) -> int:
    return ((word << 8) | (word >> 24)) & 0xFFFFFFFF


def _expand_key_256(key: bytes) -> list[bytes]:
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key.")
    w = [int.from_bytes(key[i * 4 : (i + 1) * 4], "big") for i in range(8)]
    for i in range(8, 60):
        temp = w[i - 1]
        if i % 8 == 0:
            temp = _sub_word(_rot_word(temp)) ^ (_RCON[i // 8] << 24)
        elif i % 8 == 4:
            temp = _sub_word(temp)
        w.append(w[i - 8] ^ temp)

    return [
        b"".join(w[r * 4 + c].to_bytes(4, "big") for c in range(4))
        for r in range(15)
    ]


def aes256_encrypt_block(block: bytes, round_keys: list[bytes]) -> bytes:
    """Encrypt a single 16-byte block using AES-256 (FIPS-197)."""
    rk0 = round_keys[0]
    s = [block[i] ^ rk0[i] for i in range(16)]

    for rnd in range(1, 14):
        s = [_SBOX[b] for b in s]
        # ShiftRows (column-major state: idx = col*4 + row)
        s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[3], s[7], s[11], s[15] = s[15], s[3], s[7], s[11]
        # MixColumns
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
            t = a0 ^ a1 ^ a2 ^ a3
            s[c] = a0 ^ t ^ _xtime(a0 ^ a1)
            s[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
            s[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
            s[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
        rk = round_keys[rnd]
        for i in range(16):
            s[i] ^= rk[i]

    # Final round (no MixColumns)
    s = [_SBOX[b] for b in s]
    s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
    s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
    s[3], s[7], s[11], s[15] = s[15], s[3], s[7], s[11]
    rk_last = round_keys[14]
    return bytes(s[i] ^ rk_last[i] for i in range(16))


def _aes256_ctr_xor(key: bytes, iv: bytes, data: bytes) -> bytes:
    round_keys = _expand_key_256(key)
    ctr = int.from_bytes(iv, "big")
    out = bytearray(len(data))
    for offset in range(0, len(data), 16):
        counter_block = (ctr & ((1 << 128) - 1)).to_bytes(16, "big")
        keystream = aes256_encrypt_block(counter_block, round_keys)
        chunk = data[offset : offset + 16]
        for j in range(len(chunk)):
            out[offset + j] = chunk[j] ^ keystream[j]
        ctr += 1
    return bytes(out)


def _derive_keys(passphrase: str, salt: bytes) -> tuple[bytes, bytes]:
    dk = hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=64
    )
    return dk[:32], dk[32:]


@dataclass(frozen=True)
class EncryptedBlob:
    salt: bytes  # 16 bytes
    iv: bytes  # 16 bytes
    tag: bytes  # 32 bytes (HMAC-SHA256)
    ciphertext: bytes


def encrypt_bytes(plaintext: bytes, passphrase: str) -> EncryptedBlob:
    """Encrypt bytes with AES-256-CTR and authenticate with HMAC-SHA256."""
    if not passphrase:
        raise ValueError("Passphrase cannot be empty for encryption.")
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(passphrase, salt)
    ciphertext = _aes256_ctr_xor(enc_key, iv, plaintext)
    tag = hmac.new(mac_key, salt + iv + ciphertext, hashlib.sha256).digest()
    return EncryptedBlob(salt=salt, iv=iv, tag=tag, ciphertext=ciphertext)


def decrypt_bytes(
    ciphertext: bytes, passphrase: str, salt: bytes, iv: bytes, tag: bytes
) -> bytes:
    """Verify HMAC-SHA256 tag and decrypt AES-256-CTR ciphertext."""
    if not passphrase:
        raise ValueError("This payload is encrypted. Please enter the passphrase to decrypt it.")
    enc_key, mac_key = _derive_keys(passphrase, salt)
    expected_tag = hmac.new(mac_key, salt + iv + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("Decryption failed: wrong passphrase or tampered payload.")
    return _aes256_ctr_xor(enc_key, iv, ciphertext)
