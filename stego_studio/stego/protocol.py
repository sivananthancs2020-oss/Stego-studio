"""Stego Studio structured binary envelope protocol (STGO v2).

Outer packet layout:
  [0..3]   Magic "STGO" (4 bytes)
  [4]      Version = 2 (1 byte)
  [5]      Flags: bit0 = encrypted (AES-256-CTR + HMAC-SHA256), bit1 = file payload
  If encrypted (flags & 0x01):
    [6..21]  PBKDF2 Salt (16 bytes)
    [22..37] AES-CTR IV (16 bytes)
    [38..69] HMAC-SHA256 Tag (32 bytes)
    [70..73] BodyLen (4 bytes, uint32 BE)
    [74..]   BodyBytes
  Else:
    [6..9]   BodyLen (4 bytes, uint32 BE)
    [10..]   BodyBytes
  Last 4 bytes: IEEE CRC-32 over all preceding packet bytes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from stego_studio.crypto.aes_ctr_hmac import decrypt_bytes, encrypt_bytes
from stego_studio.utils.binary import crc32_u32, sanitize_filename

MAGIC = b"STGO"
VERSION = 2
FLAG_ENCRYPTED = 0x01
FLAG_FILE = 0x02
MAX_PREFIX_BYTES = 74


@dataclass(frozen=True)
class PacketHeader:
    version: int
    flags: int
    encrypted: bool
    is_file: bool
    body_len: int
    body_offset: int
    total_packet_bytes: int
    salt: bytes | None
    iv: bytes | None
    tag: bytes | None


@dataclass(frozen=True)
class UnpackedPayload:
    version: int
    encrypted: bool
    is_file: bool
    kind: str  # "text" | "file"
    text: str
    file_name: str
    mime_type: str
    data_bytes: bytes
    total_packet_bytes: int


def _build_inner(
    is_file: bool,
    text: str = "",
    file_bytes: bytes = b"",
    file_name: str = "hidden.bin",
    mime_type: str = "application/octet-stream",
) -> bytes:
    name_b = file_name.encode("utf-8") if is_file else b""
    mime_b = mime_type.encode("utf-8")[:255] if is_file else b""
    raw = file_bytes if is_file else text.encode("utf-8")
    return (
        struct.pack(">H", len(name_b))
        + name_b
        + bytes([len(mime_b)])
        + mime_b
        + raw
    )


def _parse_inner(inner: bytes, is_file: bool) -> tuple[str, str, str, bytes]:
    if len(inner) < 3:
        raise ValueError("Malformed inner STGO payload.")
    name_len = struct.unpack(">H", inner[:2])[0]
    cursor = 2
    if cursor + name_len + 1 > len(inner):
        raise ValueError("Malformed filename metadata in STGO payload.")
    file_name = inner[cursor : cursor + name_len].decode("utf-8", errors="replace")
    cursor += name_len
    mime_len = inner[cursor]
    cursor += 1
    if cursor + mime_len > len(inner):
        raise ValueError("Malformed MIME metadata in STGO payload.")
    mime_type = inner[cursor : cursor + mime_len].decode("utf-8", errors="replace")
    cursor += mime_len
    data_bytes = inner[cursor:]

    if is_file:
        return (
            sanitize_filename(file_name, fallback="extracted_file.bin"),
            mime_type or "application/octet-stream",
            "",
            data_bytes,
        )
    return ("", "", data_bytes.decode("utf-8", errors="replace"), data_bytes)


def pack_payload(
    *,
    is_file: bool = False,
    text: str = "",
    file_bytes: bytes = b"",
    file_name: str = "hidden.bin",
    mime_type: str = "application/octet-stream",
    passphrase: str = "",
) -> bytes:
    """Wrap text or file payload into a checksummed, optionally encrypted STGO v2 packet."""
    clean_pass = (passphrase or "").strip()
    encrypted = len(clean_pass) > 0
    flags = (FLAG_ENCRYPTED if encrypted else 0) | (FLAG_FILE if is_file else 0)

    inner = _build_inner(
        is_file=is_file,
        text=text,
        file_bytes=file_bytes,
        file_name=file_name,
        mime_type=mime_type,
    )

    if encrypted:
        enc = encrypt_bytes(inner, clean_pass)
        crypto_prefix = enc.salt + enc.iv + enc.tag
        body = enc.ciphertext
    else:
        crypto_prefix = b""
        body = inner

    without_crc = (
        MAGIC
        + bytes([VERSION, flags])
        + crypto_prefix
        + struct.pack(">I", len(body))
        + body
    )
    return without_crc + struct.pack(">I", crc32_u32(without_crc))


def inspect_header_prefix(prefix: bytes, max_capacity_bytes: int | None = None) -> PacketHeader | None:
    """Validate STGO v2 header prefix before allocating full payload extraction."""
    if len(prefix) < 10 or prefix[:4] != MAGIC:
        return None
    version = prefix[4]
    if version != VERSION:
        return None
    flags = prefix[5]
    encrypted = bool(flags & FLAG_ENCRYPTED)
    is_file = bool(flags & FLAG_FILE)
    min_hdr = 74 if encrypted else 10
    if len(prefix) < min_hdr:
        return None

    body_len_offset = 70 if encrypted else 6
    body_len = struct.unpack(">I", prefix[body_len_offset : body_len_offset + 4])[0]
    total_bytes = min_hdr + body_len + 4

    if max_capacity_bytes is not None and total_bytes > max_capacity_bytes:
        return None
    if body_len > 100 * 1024 * 1024:
        return None

    return PacketHeader(
        version=version,
        flags=flags,
        encrypted=encrypted,
        is_file=is_file,
        body_len=body_len,
        body_offset=min_hdr,
        total_packet_bytes=total_bytes,
        salt=prefix[6:22] if encrypted else None,
        iv=prefix[22:38] if encrypted else None,
        tag=prefix[38:70] if encrypted else None,
    )


def verify_packet_crc(packet: bytes) -> bool:
    """Check trailing IEEE CRC-32 checksum on a full STGO packet."""
    if len(packet) < 14:
        return False
    expected = struct.unpack(">I", packet[-4:])[0]
    return expected == crc32_u32(packet[:-4])


def unpack_payload(packet: bytes, passphrase: str = "") -> UnpackedPayload:
    """Validate CRC-32, optionally decrypt, and unpack an STGO v2 packet."""
    header = inspect_header_prefix(packet, len(packet))
    if header is None or len(packet) != header.total_packet_bytes:
        raise ValueError("Invalid Stego Studio packet framing.")
    if not verify_packet_crc(packet):
        raise ValueError("STGO CRC-32 check failed (carrier may be corrupted or recompressed).")

    body = packet[header.body_offset : header.body_offset + header.body_len]
    if header.encrypted:
        assert header.salt is not None and header.iv is not None and header.tag is not None
        inner = decrypt_bytes(
            body, (passphrase or "").strip(), header.salt, header.iv, header.tag
        )
    else:
        inner = body

    file_name, mime_type, text, data_bytes = _parse_inner(inner, header.is_file)
    return UnpackedPayload(
        version=header.version,
        encrypted=header.encrypted,
        is_file=header.is_file,
        kind="file" if header.is_file else "text",
        text=text,
        file_name=file_name,
        mime_type=mime_type,
        data_bytes=data_bytes,
        total_packet_bytes=header.total_packet_bytes,
    )
