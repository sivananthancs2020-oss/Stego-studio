"""Image RGB LSB steganography encoder, STGO decoder, and generic CTF auto-scanner."""

from __future__ import annotations

import math
from dataclasses import dataclass

from stego_studio.stego.protocol import (
    MAX_PREFIX_BYTES,
    PacketHeader,
    inspect_header_prefix,
    verify_packet_crc,
)
from stego_studio.utils.binary import (
    MagicHit,
    PrintableStringHit,
    detect_magic_signatures,
    extract_printable_strings,
    format_bytes,
    to_hex_dump,
)

CHANNEL_PRESETS: dict[str, tuple[int, ...]] = {
    "RGB": (0, 1, 2),
    "BGR": (2, 1, 0),
    "R": (0,),
    "G": (1,),
    "B": (2,),
}


@dataclass(frozen=True)
class ImageEncodeResult:
    rgb: bytearray
    bits_per_channel: int
    bits_used: int
    channels_modified: int
    capacity_bytes: int
    utilization_pct: float
    mse: float
    psnr: float


@dataclass(frozen=True)
class ImageDecodeResult:
    found: bool
    bits_per_channel: int = 1
    header: PacketHeader | None = None
    packet_bytes: bytes = b""


@dataclass(frozen=True)
class RawLsbScanResult:
    label: str
    channel_order: str
    bit_plane: int
    bit_order: str
    score: int
    leading_text: str
    top_strings: list[PrintableStringHit]
    signatures: list[MagicHit]
    hex_preview: str


def get_image_capacity_bytes(width: int, height: int, bits_per_channel: int = 1) -> int:
    bpc = 2 if bits_per_channel == 2 else 1
    return (width * height * 3 * bpc) // 8


def extract_bitstream_bytes(
    rgb: bytes | bytearray,
    *,
    channels: tuple[int, ...] = (0, 1, 2),
    bits_per_channel: int = 1,
    bit_plane: int = 0,
    bit_order: str = "msb",
    max_bytes: int = 65536,
) -> bytes:
    """Extract raw packed bytes from selected RGB channels and bit plane."""
    bpc = 2 if bits_per_channel == 2 else 1
    total_pixels = len(rgb) // 3
    total_bits_avail = total_pixels * len(channels) * bpc
    target_bytes = min(max_bytes, total_bits_avail // 8)
    if target_bytes == 0:
        return b""

    out = bytearray(target_bytes)
    mask = (1 << bpc) - 1
    byte_idx = 0
    current = 0
    collected = 0
    msb_first = bit_order != "lsb"

    for p in range(total_pixels):
        if byte_idx >= target_bytes:
            break
        base = p * 3
        for c in channels:
            if byte_idx >= target_bytes:
                break
            val = (rgb[base + c] >> bit_plane) & mask
            for b in range(bpc - 1, -1, -1):
                bit = (val >> b) & 1
                if msb_first:
                    current = (current << 1) | bit
                else:
                    current = current | (bit << collected)
                collected += 1
                if collected == 8:
                    out[byte_idx] = current & 0xFF
                    byte_idx += 1
                    current = 0
                    collected = 0
                    if byte_idx >= target_bytes:
                        break

    return bytes(out)


def encode_image_lsb(
    rgb_source: bytes | bytearray,
    width: int,
    height: int,
    packet: bytes,
    bits_per_channel: int = 1,
) -> ImageEncodeResult:
    """Embed `packet` into RGB pixel LSBs (1 or 2 bits per channel)."""
    bpc = 2 if bits_per_channel == 2 else 1
    cap = get_image_capacity_bytes(width, height, bpc)
    if len(packet) > cap:
        raise ValueError(
            f"Payload ({format_bytes(len(packet))}) exceeds image capacity ({format_bytes(cap)} at {bpc} LSB/channel)."
        )

    out = bytearray(rgb_source)
    total_bits = len(packet) * 8
    clear_mask = (~((1 << bpc) - 1)) & 0xFF
    bit_cursor = 0
    channels_modified = 0
    total_channels = width * height * 3

    for idx in range(total_channels):
        if bit_cursor >= total_bits:
            break
        chunk = 0
        for _ in range(bpc):
            bit = 0
            if bit_cursor < total_bits:
                bit = (packet[bit_cursor >> 3] >> (7 - (bit_cursor & 7))) & 1
                bit_cursor += 1
            chunk = (chunk << 1) | bit
        out[idx] = (out[idx] & clear_mask) | chunk
        channels_modified += 1

    sq_err = sum((rgb_source[i] - out[i]) ** 2 for i in range(channels_modified))
    mse = sq_err / max(1, total_channels)
    psnr = float("inf") if mse == 0 else 10.0 * math.log10((255.0 * 255.0) / mse)

    return ImageEncodeResult(
        rgb=out,
        bits_per_channel=bpc,
        bits_used=total_bits,
        channels_modified=channels_modified,
        capacity_bytes=cap,
        utilization_pct=(len(packet) / cap) * 100.0 if cap else 0.0,
        mse=mse,
        psnr=psnr,
    )


def decode_image_stego_packet(rgb: bytes | bytearray, width: int, height: int) -> ImageDecodeResult:
    """Probe 1-LSB and 2-LSB RGB modes for a verified STGO v2 packet."""
    for bpc in (1, 2):
        max_cap = get_image_capacity_bytes(width, height, bpc)
        if max_cap < 14:
            continue
        prefix = extract_bitstream_bytes(
            rgb,
            channels=(0, 1, 2),
            bits_per_channel=bpc,
            bit_plane=0,
            bit_order="msb",
            max_bytes=min(MAX_PREFIX_BYTES, max_cap),
        )
        header = inspect_header_prefix(prefix, max_cap)
        if header is None:
            continue
        packet = extract_bitstream_bytes(
            rgb,
            channels=(0, 1, 2),
            bits_per_channel=bpc,
            bit_plane=0,
            bit_order="msb",
            max_bytes=header.total_packet_bytes,
        )
        if verify_packet_crc(packet):
            return ImageDecodeResult(
                found=True, bits_per_channel=bpc, header=header, packet_bytes=packet
            )
    return ImageDecodeResult(found=False)


def _leading_printable(data: bytes, max_len: int = 4096) -> str:
    end = 0
    limit = min(len(data), max_len)
    while end < limit:
        b = data[end]
        if b == 0:
            break
        if (0x20 <= b <= 0x7E) or b in (0x09, 0x0A, 0x0D):
            end += 1
        else:
            break
    if end < 4:
        return ""
    return data[:end].decode("utf-8", errors="replace")


def extract_raw_lsb_stream(
    rgb: bytes | bytearray,
    *,
    channel_order: str = "RGB",
    bit_plane: int = 0,
    bit_order: str = "msb",
    max_bytes: int = 16384,
) -> RawLsbScanResult:
    """Extract raw LSB bitstream for CTF or third-party image breakdown."""
    channels = CHANNEL_PRESETS.get(channel_order.upper(), (0, 1, 2))
    raw = extract_bitstream_bytes(
        rgb,
        channels=channels,
        bits_per_channel=1,
        bit_plane=max(0, min(7, bit_plane)),
        bit_order=bit_order,
        max_bytes=max_bytes,
    )
    return RawLsbScanResult(
        label=f"{channel_order.upper()} · Bit {bit_plane} · {bit_order.upper()}-first",
        channel_order=channel_order.upper(),
        bit_plane=bit_plane,
        bit_order=bit_order,
        score=0,
        leading_text=_leading_printable(raw),
        top_strings=extract_printable_strings(raw, min_len=5, max_results=20),
        signatures=detect_magic_signatures(raw, max_hits=10),
        hex_preview=to_hex_dump(raw, 256),
    )


def auto_scan_image_lsb(rgb: bytes | bytearray) -> list[RawLsbScanResult]:
    """Scan common channel and bit-order presets to uncover hidden non-STGO payloads."""
    presets = [
        ("RGB · Bit 0 (LSB) · MSB-first", "RGB", 0, "msb"),
        ("BGR · Bit 0 (LSB) · MSB-first", "BGR", 0, "msb"),
        ("Red Only · Bit 0 · MSB-first", "R", 0, "msb"),
        ("Green Only · Bit 0 · MSB-first", "G", 0, "msb"),
        ("Blue Only · Bit 0 · MSB-first", "B", 0, "msb"),
        ("RGB · Bit 0 (LSB) · LSB-first", "RGB", 0, "lsb"),
        ("RGB · Bit 1 · MSB-first", "RGB", 1, "msb"),
    ]
    findings: list[RawLsbScanResult] = []
    for label, ch, plane, order in presets:
        res = extract_raw_lsb_stream(
            rgb, channel_order=ch, bit_plane=plane, bit_order=order, max_bytes=16384
        )
        score = 0
        if len(res.leading_text) >= 6:
            score += 50 + min(len(res.leading_text), 200)
        if res.signatures:
            score += 80
        long_strings = [s for s in res.top_strings if s.length >= 8]
        score += min(len(long_strings) * 8, 40)
        if score >= 24:
            findings.append(
                RawLsbScanResult(
                    label=label,
                    channel_order=ch,
                    bit_plane=plane,
                    bit_order=order,
                    score=score,
                    leading_text=res.leading_text,
                    top_strings=long_strings[:6],
                    signatures=res.signatures,
                    hex_preview=res.hex_preview,
                )
            )
    findings.sort(key=lambda f: f.score, reverse=True)
    return findings
