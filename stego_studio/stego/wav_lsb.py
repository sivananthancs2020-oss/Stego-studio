"""16-bit PCM WAV LSB steganography encoder, decoder, and raw scanner."""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass

from stego_studio.media.wav_codec import WavInfo, parse_wav
from stego_studio.stego.protocol import (
    MAX_PREFIX_BYTES,
    PacketHeader,
    inspect_header_prefix,
    verify_packet_crc,
)
from stego_studio.utils.binary import (
    PrintableStringHit,
    extract_printable_strings,
    format_bytes,
)


@dataclass(frozen=True)
class WavEncodeResult:
    wav_bytes: bytes
    wav_info: WavInfo
    bits_per_sample: int
    bits_used: int
    samples_modified: int
    capacity_bytes: int
    utilization_pct: float
    snr_db: float


@dataclass(frozen=True)
class WavDecodeResult:
    found: bool
    wav_info: WavInfo
    bits_per_sample: int = 1
    header: PacketHeader | None = None
    packet_bytes: bytes = b""


def get_wav_capacity_bytes(wav_info: WavInfo, bits_per_sample: int = 1) -> int:
    if not wav_info.is_pcm16:
        return 0
    bps = 2 if bits_per_sample == 2 else 1
    return (wav_info.total_samples * bps) // 8


def _extract_wav_bitstream(
    wav_bytes: bytes, data_offset: int, total_samples: int, bps: int, max_bytes: int
) -> bytes:
    target_bytes = min(max_bytes, (total_samples * bps) // 8)
    if target_bytes == 0:
        return b""
    out = bytearray(target_bytes)
    mask = (1 << bps) - 1
    byte_idx = 0
    current = 0
    collected = 0

    for s in range(total_samples):
        if byte_idx >= target_bytes:
            break
        low_byte = wav_bytes[data_offset + s * 2]
        val = low_byte & mask
        for b in range(bps - 1, -1, -1):
            current = (current << 1) | ((val >> b) & 1)
            collected += 1
            if collected == 8:
                out[byte_idx] = current & 0xFF
                byte_idx += 1
                current = 0
                collected = 0
                if byte_idx >= target_bytes:
                    break
    return bytes(out)


def encode_wav_lsb(
    wav_bytes: bytes, packet: bytes, bits_per_sample: int = 1
) -> WavEncodeResult:
    """Embed `packet` into 16-bit PCM WAV sample LSBs."""
    wav_info = parse_wav(wav_bytes)
    if not wav_info.is_pcm16:
        raise ValueError(
            f"Only uncompressed 16-bit PCM WAV files are supported (got format={wav_info.audio_format}, {wav_info.bits_per_sample}-bit)."
        )

    bps = 2 if bits_per_sample == 2 else 1
    cap = get_wav_capacity_bytes(wav_info, bps)
    if len(packet) > cap:
        raise ValueError(
            f"Payload ({format_bytes(len(packet))}) exceeds WAV capacity ({format_bytes(cap)})."
        )

    out = bytearray(wav_bytes)
    total_bits = len(packet) * 8
    clear_mask = (~((1 << bps) - 1)) & 0xFF
    bit_cursor = 0
    samples_modified = 0
    err_sq = 0
    sig_sq = 0

    for s in range(wav_info.total_samples):
        if bit_cursor >= total_bits:
            break
        off = wav_info.data_offset + s * 2
        orig = struct.unpack_from("<h", wav_bytes, off)[0]
        chunk = 0
        for _ in range(bps):
            bit = 0
            if bit_cursor < total_bits:
                bit = (packet[bit_cursor >> 3] >> (7 - (bit_cursor & 7))) & 1
                bit_cursor += 1
            chunk = (chunk << 1) | bit
        out[off] = (out[off] & clear_mask) | chunk
        mod = struct.unpack_from("<h", out, off)[0]
        diff = orig - mod
        err_sq += diff * diff
        sig_sq += orig * orig
        samples_modified += 1

    snr_db = float("inf") if err_sq == 0 else 10.0 * math.log10((sig_sq + 1.0) / err_sq)
    return WavEncodeResult(
        wav_bytes=bytes(out),
        wav_info=wav_info,
        bits_per_sample=bps,
        bits_used=total_bits,
        samples_modified=samples_modified,
        capacity_bytes=cap,
        utilization_pct=(len(packet) / cap) * 100.0 if cap else 0.0,
        snr_db=snr_db,
    )


def decode_wav_stego_packet(wav_bytes: bytes) -> WavDecodeResult:
    """Probe 1-LSB and 2-LSB modes on a 16-bit PCM WAV for an STGO v2 packet."""
    wav_info = parse_wav(wav_bytes)
    if not wav_info.is_pcm16:
        return WavDecodeResult(found=False, wav_info=wav_info)

    for bps in (1, 2):
        max_cap = get_wav_capacity_bytes(wav_info, bps)
        if max_cap < 14:
            continue
        prefix = _extract_wav_bitstream(
            wav_bytes, wav_info.data_offset, wav_info.total_samples, bps, min(MAX_PREFIX_BYTES, max_cap)
        )
        header = inspect_header_prefix(prefix, max_cap)
        if header is None:
            continue
        packet = _extract_wav_bitstream(
            wav_bytes, wav_info.data_offset, wav_info.total_samples, bps, header.total_packet_bytes
        )
        if verify_packet_crc(packet):
            return WavDecodeResult(
                found=True, wav_info=wav_info, bits_per_sample=bps, header=header, packet_bytes=packet
            )

    return WavDecodeResult(found=False, wav_info=wav_info)


def extract_wav_raw_lsb_strings(wav_bytes: bytes, max_bytes: int = 8192) -> list[PrintableStringHit]:
    wav_info = parse_wav(wav_bytes)
    if not wav_info.is_pcm16:
        return []
    raw = _extract_wav_bitstream(
        wav_bytes, wav_info.data_offset, wav_info.total_samples, 1, max_bytes
    )
    return extract_printable_strings(raw, min_len=5, max_results=30)
