"""Pure-Python Digital Forensics & Steganalysis Engine."""

from __future__ import annotations

import math
import struct
import zlib
from dataclasses import dataclass

from stego_studio.media.png_codec import PNG_SIGNATURE, encode_png_rgb
from stego_studio.media.wav_codec import parse_wav
from stego_studio.utils.binary import (
    MagicHit,
    PrintableStringHit,
    calculate_entropy,
    detect_magic_signatures,
    extract_printable_strings,
    format_bytes,
    to_hex_dump,
    try_decode_base64,
)

PNG_COLOR_TYPES = {
    0: "Grayscale",
    2: "RGB Truecolor",
    3: "Indexed Palette",
    4: "Grayscale + Alpha",
    6: "RGBA Truecolor + Alpha",
}

EXIF_TAGS = {
    0x010E: "ImageDescription",
    0x010F: "Make",
    0x0110: "Model",
    0x0112: "Orientation",
    0x011A: "XResolution",
    0x011B: "YResolution",
    0x0131: "Software",
    0x0132: "DateTime",
    0x013B: "Artist",
    0x8298: "Copyright",
    0x8769: "ExifIFDPointer",
    0x8825: "GPSInfoIFDPointer",
    0x9003: "DateTimeOriginal",
    0x9004: "DateTimeDigitized",
}


@dataclass(frozen=True)
class ChunkRecord:
    kind: str
    offset: int
    length: int
    notes: str = ""
    crc_valid: bool = True


@dataclass(frozen=True)
class TextMetadataEntry:
    source: str
    key: str
    value: str


@dataclass(frozen=True)
class ExifTagEntry:
    tag: str
    value: str


@dataclass(frozen=True)
class LsbChannelStats:
    channel: str
    ones: int
    zeros: int
    ones_pct: float
    bit_entropy: float
    chi_square: float
    degrees_of_freedom: int
    p_value: float


@dataclass(frozen=True)
class Base64Finding:
    source: str
    encoded_preview: str
    decoded_text: str


@dataclass
class ForensicsReport:
    file_name: str
    file_size: int
    format_name: str
    width: int
    height: int
    entropy: float
    chunks: list[ChunkRecord]
    text_entries: list[TextMetadataEntry]
    exif_tags: list[ExifTagEntry]
    trailing_bytes: bytes
    trailing_strings: list[PrintableStringHit]
    trailing_signatures: list[MagicHit]
    trailing_hex: str
    base64_findings: list[Base64Finding]
    raw_strings: list[PrintableStringHit]
    magic_signatures: list[MagicHit]
    lsb_stats: list[LsbChannelStats]
    origin_hints: list[str]
    header_hex: str


def detect_file_type(data: bytes) -> str:
    if data.startswith(PNG_SIGNATURE):
        return "PNG"
    if len(data) >= 3 and data[:3] == b"\xff\xd8\xff":
        return "JPEG"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "WAV"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    if data.startswith(b"GIF8"):
        return "GIF"
    if data.startswith(b"BM"):
        return "BMP"
    return "UNKNOWN"


def _parse_exif_tiff(tiff: bytes) -> list[ExifTagEntry]:
    tags: list[ExifTagEntry] = []
    if len(tiff) < 8:
        return tags
    if tiff[:2] == b"II":
        endian = "<"
    elif tiff[:2] == b"MM":
        endian = ">"
    else:
        return tags

    if struct.unpack_from(endian + "H", tiff, 2)[0] != 42:
        return tags

    def read_ifd(offset: int, prefix: str) -> None:
        if offset <= 0 or offset + 2 > len(tiff):
            return
        count = struct.unpack_from(endian + "H", tiff, offset)[0]
        sub_exif: int | None = None
        for i in range(count):
            entry = offset + 2 + i * 12
            if entry + 12 > len(tiff):
                break
            tag_id, dtype, num_vals, val_off = struct.unpack_from(endian + "HHII", tiff, entry)
            name = EXIF_TAGS.get(tag_id, f"Tag_0x{tag_id:04X}")
            if tag_id == 0x8769:
                sub_exif = val_off

            val_str = ""
            if dtype == 2:
                str_off = entry + 8 if num_vals <= 4 else val_off
                if str_off + num_vals <= len(tiff):
                    val_str = (
                        tiff[str_off : str_off + num_vals]
                        .decode("latin-1", errors="replace")
                        .rstrip("\x00")
                        .strip()
                    )
            elif dtype == 3 and num_vals == 1:
                val_str = str(struct.unpack_from(endian + "H", tiff, entry + 8)[0])
            elif dtype == 4 and num_vals == 1:
                val_str = str(val_off)
            elif dtype == 5 and num_vals == 1 and val_off + 8 <= len(tiff):
                num, den = struct.unpack_from(endian + "II", tiff, val_off)
                val_str = f"{num / den:.2f}" if den else str(num)

            if val_str:
                tags.append(ExifTagEntry(tag=(f"{prefix}.{name}" if prefix else name), value=val_str[:180]))

        if sub_exif and not prefix:
            read_ifd(sub_exif, "Exif")

    ifd0 = struct.unpack_from(endian + "I", tiff, 4)[0]
    read_ifd(ifd0, "")
    return tags


def parse_png_structure(data: bytes):
    chunks: list[ChunkRecord] = []
    text_entries: list[TextMetadataEntry] = []
    exif_tags: list[ExifTagEntry] = []
    iend_end = -1
    cursor = 8

    while cursor + 12 <= len(data):
        length = struct.unpack(">I", data[cursor : cursor + 4])[0]
        ctype = data[cursor + 4 : cursor + 8].decode("latin-1", errors="replace")
        d_start = cursor + 8
        crc_off = d_start + length
        if crc_off + 4 > len(data):
            chunks.append(ChunkRecord(ctype, cursor, length, "Truncated chunk", False))
            break

        expected_crc = struct.unpack(">I", data[crc_off : crc_off + 4])[0]
        actual_crc = zlib.crc32(data[cursor + 4 : crc_off]) & 0xFFFFFFFF
        crc_ok = expected_crc == actual_crc
        payload = data[d_start:crc_off]
        notes = ""

        if ctype == "IHDR" and length >= 13:
            w, h, bd, ct, _c, _f, _i = struct.unpack(">IIBBBBB", payload[:13])
            notes = f"{w}x{h} · {bd}-bit {PNG_COLOR_TYPES.get(ct, f'Type {ct}')}"
        elif ctype == "tEXt" and b"\x00" in payload:
            key_b, val_b = payload.split(b"\x00", 1)
            key = key_b.decode("latin-1", errors="replace")
            val = val_b.decode("utf-8", errors="replace")
            text_entries.append(TextMetadataEntry("PNG tEXt", key, val))
            notes = f"{key}: {val[:60]}"
        elif ctype == "iTXt" and b"\x00" in payload:
            key_b, rest = payload.split(b"\x00", 1)
            key = key_b.decode("latin-1", errors="replace")
            parts = [s.text for s in extract_printable_strings(rest, min_len=2, max_results=4)]
            val = " ".join(parts)
            text_entries.append(TextMetadataEntry("PNG iTXt", key, val))
            notes = f"{key}: {val[:60]}"
        elif ctype == "zTXt":
            key = payload.split(b"\x00", 1)[0].decode("latin-1", errors="replace")
            text_entries.append(
                TextMetadataEntry("PNG zTXt", key, f"[Deflate-compressed metadata, {length} B]")
            )
            notes = f"Compressed text key: {key}"
        elif ctype == "eXIf":
            exif_tags.extend(_parse_exif_tiff(payload))
            notes = f"{len(exif_tags)} EXIF tags"
        elif ctype == "IEND":
            iend_end = crc_off + 4
            notes = "End of PNG image stream"

        chunks.append(ChunkRecord(ctype, cursor, length, notes, crc_ok))
        cursor = crc_off + 4
        if ctype == "IEND":
            break

    trailing = data[iend_end:] if (iend_end != -1 and iend_end < len(data)) else b""
    return chunks, text_entries, exif_tags, trailing


def parse_jpeg_structure(data: bytes):
    markers: list[ChunkRecord] = []
    text_entries: list[TextMetadataEntry] = []
    exif_tags: list[ExifTagEntry] = []
    eoi_end = -1
    cursor = 2
    names = {
        0xC0: "SOF0 (Baseline DCT)",
        0xC2: "SOF2 (Progressive DCT)",
        0xC4: "DHT (Huffman Table)",
        0xDB: "DQT (Quantization Table)",
        0xDA: "SOS (Start of Scan)",
        0xE0: "APP0 (JFIF)",
        0xE1: "APP1 (EXIF/XMP)",
        0xE2: "APP2 (ICC Profile)",
        0xFE: "COM (Comment)",
    }

    while cursor + 1 < len(data):
        if data[cursor] != 0xFF:
            cursor += 1
            continue
        while cursor < len(data) and data[cursor] == 0xFF:
            cursor += 1
        if cursor >= len(data):
            break
        marker = data[cursor]
        cursor += 1
        if marker == 0x00 or (0xD0 <= marker <= 0xD7):
            continue
        if marker == 0xD9:
            eoi_end = cursor
            markers.append(ChunkRecord("EOI (FFD9)", cursor - 2, 2, "End of JPEG image"))
            break
        if cursor + 2 > len(data):
            break

        seg_len = struct.unpack(">H", data[cursor : cursor + 2])[0]
        seg_data = data[cursor + 2 : min(len(data), cursor + seg_len)]
        name = names.get(marker, f"Marker 0xFF{marker:02X}")
        notes = ""

        if marker in (0xC0, 0xC2) and len(seg_data) >= 6:
            h, w = struct.unpack(">HH", seg_data[1:5])
            notes = f"{w}x{h} · {seg_data[0]}-bit"
        elif marker == 0xFE:
            comment = seg_data.decode("utf-8", errors="replace")
            text_entries.append(TextMetadataEntry("JPEG COM", "Comment", comment))
            notes = comment[:70]
        elif marker == 0xE1:
            if seg_data.startswith(b"Exif\x00\x00"):
                parsed = _parse_exif_tiff(seg_data[6:])
                exif_tags.extend(parsed)
                notes = f"EXIF ({len(parsed)} tags)"
            elif b"ns.adobe.com/xap" in seg_data[:40]:
                xmp = seg_data.split(b"\x00", 1)[-1].decode("utf-8", errors="replace")
                text_entries.append(TextMetadataEntry("JPEG APP1 XMP", "XMP Packet", xmp[:800]))
                notes = f"Adobe XMP ({len(seg_data)} B)"

        markers.append(ChunkRecord(name, cursor - 2, seg_len, notes))
        if marker == 0xDA:
            cursor += seg_len
            while cursor + 1 < len(data):
                if data[cursor] == 0xFF:
                    nxt = data[cursor + 1]
                    if nxt == 0xD9:
                        eoi_end = cursor + 2
                        markers.append(ChunkRecord("EOI (FFD9)", cursor, 2, "End of JPEG scan"))
                        cursor += 2
                        break
                    if nxt == 0x00 or (0xD0 <= nxt <= 0xD7):
                        cursor += 2
                        continue
                cursor += 1
            break
        else:
            cursor += seg_len

    trailing = data[eoi_end:] if (eoi_end != -1 and eoi_end < len(data)) else b""
    return markers, text_entries, exif_tags, trailing


def _chi_square_p_value(chi2: float, df: int) -> float:
    if df <= 0:
        return 0.0
    if chi2 <= 0:
        return 1.0
    z = ((chi2 / df) ** (1.0 / 3.0) - (1.0 - 2.0 / (9.0 * df))) / math.sqrt(2.0 / (9.0 * df))
    return 0.5 * math.erfc(z / math.sqrt(2.0))


def analyze_pixel_lsb_stats(rgb: bytes | bytearray, width: int, height: int) -> list[LsbChannelStats]:
    """Compute per-channel LSB ratio, bit entropy, and Pair-of-Values Chi-Square."""
    total_pixels = width * height
    names = ("Red", "Green", "Blue")
    out: list[LsbChannelStats] = []

    for c in range(3):
        hist = [0] * 256
        ones = 0
        for p in range(total_pixels):
            val = rgb[p * 3 + c]
            hist[val] += 1
            ones += val & 1

        zeros = total_pixels - ones
        ones_pct = (ones / total_pixels) * 100.0 if total_pixels else 0.0
        p1 = ones / total_pixels if total_pixels else 0.0
        p0 = 1.0 - p1
        ent = 0.0
        if p1 > 0:
            ent -= p1 * math.log2(p1)
        if p0 > 0:
            ent -= p0 * math.log2(p0)

        chi2 = 0.0
        df = 0
        for k in range(128):
            n0 = hist[2 * k]
            n1 = hist[2 * k + 1]
            exp = (n0 + n1) / 2.0
            if exp >= 5.0:
                chi2 += ((n0 - n1) ** 2) / (2.0 * exp)
                df += 1
        df = max(1, df - 1)
        out.append(
            LsbChannelStats(
                channel=names[c],
                ones=ones,
                zeros=zeros,
                ones_pct=ones_pct,
                bit_entropy=ent,
                chi_square=chi2,
                degrees_of_freedom=df,
                p_value=_chi_square_p_value(chi2, df),
            )
        )
    return out


def render_bit_plane_png(
    rgb: bytes | bytearray, width: int, height: int, channel_mode: str = "rgb", bit_index: int = 0
) -> bytes:
    """Render an isolated bit-plane (0..7) visualization as PNG bytes."""
    bit = max(0, min(7, bit_index))
    mode = channel_mode.lower()
    total = width * height
    out = bytearray(total * 3)

    if mode == "rgb":
        for i in range(total * 3):
            out[i] = 255 if ((rgb[i] >> bit) & 1) else 0
    else:
        ch = {"r": 0, "g": 1, "b": 2}.get(mode, 0)
        for p in range(total):
            v = 255 if ((rgb[p * 3 + ch] >> bit) & 1) else 0
            d = p * 3
            out[d] = v
            out[d + 1] = v
            out[d + 2] = v

    return encode_png_rgb(width, height, out)


def render_noise_map_png(rgb: bytes | bytearray, width: int, height: int) -> bytes:
    """Render an amplified pixel-neighbor residual + LSB parity heatmap as PNG bytes."""
    out = bytearray(width * height * 3)
    for y in range(height):
        for x in range(width):
            idx = (y * width + x) * 3
            right = idx + 3 if x + 1 < width else idx
            down = idx + width * 3 if y + 1 < height else idx
            for c in range(3):
                diff = abs(rgb[idx + c] - rgb[right + c]) + abs(rgb[idx + c] - rgb[down + c])
                lsb = (rgb[idx + c] & 1) * 190
                out[idx + c] = min(255, int(diff * 8 * 0.45 + lsb * 0.55))
    return encode_png_rgb(width, height, out)


def analyze_file_forensics(
    data: bytes,
    file_name: str,
    rgb: bytes | bytearray | None = None,
    width: int = 0,
    height: int = 0,
) -> ForensicsReport:
    """Run full container, metadata, EOF trailer, signature, and LSB statistical forensics."""
    fmt = detect_file_type(data)
    chunks: list[ChunkRecord] = []
    text_entries: list[TextMetadataEntry] = []
    exif_tags: list[ExifTagEntry] = []
    trailing = b""

    if fmt == "PNG":
        chunks, text_entries, exif_tags, trailing = parse_png_structure(data)
    elif fmt == "JPEG":
        chunks, text_entries, exif_tags, trailing = parse_jpeg_structure(data)
    elif fmt == "WAV":
        try:
            wav = parse_wav(data)
            chunks = [ChunkRecord(c.chunk_id, c.offset, c.size) for c in wav.chunks]
            trailing = wav.trailing_bytes
        except Exception:
            pass

    trailing_strings = extract_printable_strings(trailing, min_len=4, max_results=40) if trailing else []
    trailing_sigs = detect_magic_signatures(trailing, max_hits=15) if trailing else []

    base64_findings: list[Base64Finding] = []
    candidates = [(f"{e.source} ({e.key})", e.value) for e in text_entries] + [
        ("EOF Trailing", s.text) for s in trailing_strings
    ]
    for src, txt in candidates:
        dec = try_decode_base64(txt)
        if dec:
            base64_findings.append(Base64Finding(src, txt[:60], dec))

    lsb_stats = analyze_pixel_lsb_stats(rgb, width, height) if (rgb and width and height) else []

    origin_hints: list[str] = []
    if exif_tags:
        has_cam = any(t.tag in ("Make", "Model") for t in exif_tags)
        origin_hints.append(
            "Camera EXIF tags present (Make/Model) — typical of camera or mobile photos."
            if has_cam
            else "EXIF metadata present without camera Make/Model (likely edited or exported)."
        )
    elif fmt == "PNG":
        origin_hints.append("No EXIF camera metadata — typical of screenshots, web exports, or re-encoded PNGs.")
    elif fmt == "JPEG":
        origin_hints.append("JPEG without EXIF metadata — often stripped by web exporters or messaging apps.")

    if trailing:
        origin_hints.append(
            f"ALERT: {format_bytes(len(trailing))} of extra data appended after image end marker!"
        )
    if width and height:
        raw_sz = width * height * 3
        origin_hints.append(
            f"File size is {(len(data) / raw_sz) * 100:.1f}% of uncompressed 24-bit RGB ({format_bytes(raw_sz)})."
        )

    return ForensicsReport(
        file_name=file_name,
        file_size=len(data),
        format_name=fmt,
        width=width,
        height=height,
        entropy=calculate_entropy(data),
        chunks=chunks,
        text_entries=text_entries,
        exif_tags=exif_tags,
        trailing_bytes=trailing,
        trailing_strings=trailing_strings,
        trailing_signatures=trailing_sigs,
        trailing_hex=to_hex_dump(trailing, 256) if trailing else "",
        base64_findings=base64_findings,
        raw_strings=extract_printable_strings(data, min_len=6, max_results=60),
        magic_signatures=detect_magic_signatures(data, max_hits=25),
        lsb_stats=lsb_stats,
        origin_hints=origin_hints,
        header_hex=to_hex_dump(data, 128),
    )
