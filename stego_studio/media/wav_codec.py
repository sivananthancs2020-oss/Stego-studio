"""Pure-Python RIFF/WAV parser and procedural 16-bit PCM WAV sample generator."""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass


@dataclass(frozen=True)
class WavChunk:
    chunk_id: str
    offset: int
    size: int
    payload_offset: int


@dataclass(frozen=True)
class WavInfo:
    audio_format: int
    num_channels: int
    sample_rate: int
    bits_per_sample: int
    data_offset: int
    data_size: int
    total_samples: int
    duration_seconds: float
    chunks: list[WavChunk]
    trailing_bytes: bytes

    @property
    def is_pcm16(self) -> bool:
        return self.audio_format == 1 and self.bits_per_sample == 16


def parse_wav(data: bytes) -> WavInfo:
    """Walk RIFF/WAVE chunks cleanly and detect trailing EOF bytes."""
    if len(data) < 44:
        raise ValueError("File is too small to be a valid WAV audio file.")
    if data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        raise ValueError("Invalid WAV header: expected RIFF/WAVE signature.")

    riff_declared_size = struct.unpack("<I", data[4:8])[0]
    riff_end = min(len(data), 8 + riff_declared_size)
    trailing_bytes = data[8 + riff_declared_size :] if len(data) > 8 + riff_declared_size else b""

    cursor = 12
    chunks: list[WavChunk] = []
    fmt: tuple[int, int, int, int] | None = None
    data_chunk: tuple[int, int] | None = None

    while cursor + 8 <= riff_end:
        cid = data[cursor : cursor + 4].decode("ascii", errors="replace")
        size = struct.unpack("<I", data[cursor + 4 : cursor + 8])[0]
        payload_offset = cursor + 8
        if payload_offset + size > len(data):
            chunks.append(WavChunk(cid, cursor, size, payload_offset))
            break
        chunks.append(WavChunk(cid, cursor, size, payload_offset))

        if cid == "fmt " and size >= 16:
            audio_fmt, channels, sample_rate, _byte_rate, _align, bps = struct.unpack(
                "<HHIIHH", data[payload_offset : payload_offset + 16]
            )
            fmt = (audio_fmt, channels, sample_rate, bps)
        elif cid == "data" and data_chunk is None:
            data_chunk = (payload_offset, size)

        cursor = payload_offset + size + (size % 2)

    if fmt is None or data_chunk is None:
        raise ValueError("Malformed WAV file: missing fmt or data chunk.")

    audio_fmt, channels, sample_rate, bps = fmt
    data_offset, data_size = data_chunk
    bytes_per_sample = bps // 8
    total_samples = data_size // bytes_per_sample if bytes_per_sample > 0 else 0
    duration = (
        total_samples / (sample_rate * channels) if sample_rate > 0 and channels > 0 else 0.0
    )

    return WavInfo(
        audio_format=audio_fmt,
        num_channels=channels,
        sample_rate=sample_rate,
        bits_per_sample=bps,
        data_offset=data_offset,
        data_size=data_size,
        total_samples=total_samples,
        duration_seconds=duration,
        chunks=chunks,
        trailing_bytes=trailing_bytes,
    )


def generate_sample_wav(duration_sec: float = 2.0, sample_rate: int = 44100) -> bytes:
    """Generate a clean 16-bit mono PCM WAV tone in pure Python."""
    num_samples = int(sample_rate * duration_sec)
    data_size = num_samples * 2
    header = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF",
        36 + data_size,
        b"WAVE",
        b"fmt ",
        16,
        1,  # PCM
        1,  # Mono
        sample_rate,
        sample_rate * 2,
        2,
        16,
        b"data",
        data_size,
    )

    pcm = bytearray(data_size)
    for i in range(num_samples):
        t = i / sample_rate
        env = math.sin(math.pi * min(1.0, t / 0.12)) * math.exp(-t * 0.5)
        tone = 0.5 * math.sin(2 * math.pi * 440 * t) + 0.3 * math.sin(2 * math.pi * 660 * t)
        sample = max(-32767, min(32767, int(tone * env * 14000)))
        struct.pack_into("<h", pcm, i * 2, sample)

    return header + bytes(pcm)
