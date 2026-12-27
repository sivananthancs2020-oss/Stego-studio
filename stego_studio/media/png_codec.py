"""Pure-Python lossless PNG encoder/decoder with optional Pillow fallback for JPEG/WebP/BMP."""

from __future__ import annotations

import io
import math
import struct
import zlib
from dataclasses import dataclass

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

try:
    from PIL import Image as _PilImage  # type: ignore

    _HAS_PILLOW = True
except ImportError:
    _PilImage = None
    _HAS_PILLOW = False


@dataclass
class PixelImage:
    width: int
    height: int
    rgb: bytearray  # 3 bytes per pixel (R, G, B)
    source_format: str
    had_alpha: bool = False


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _unfilter_scanlines(raw: bytes, width: int, height: int, bpp: int) -> bytes:
    stride = width * bpp
    expected = (stride + 1) * height
    if len(raw) < expected:
        raise ValueError(f"Truncated PNG IDAT stream: got {len(raw)} bytes, expected {expected}.")

    out = bytearray(width * height * bpp)
    prev_row = bytearray(stride)

    for y in range(height):
        row_start = y * (stride + 1)
        filt = raw[row_start]
        line = raw[row_start + 1 : row_start + 1 + stride]
        recon = bytearray(stride)

        if filt == 0:
            recon[:] = line
        elif filt == 1:
            for i in range(stride):
                left = recon[i - bpp] if i >= bpp else 0
                recon[i] = (line[i] + left) & 0xFF
        elif filt == 2:
            for i in range(stride):
                recon[i] = (line[i] + prev_row[i]) & 0xFF
        elif filt == 3:
            for i in range(stride):
                left = recon[i - bpp] if i >= bpp else 0
                up = prev_row[i]
                recon[i] = (line[i] + ((left + up) >> 1)) & 0xFF
        elif filt == 4:
            for i in range(stride):
                left = recon[i - bpp] if i >= bpp else 0
                up = prev_row[i]
                up_left = prev_row[i - bpp] if i >= bpp else 0
                recon[i] = (line[i] + _paeth(left, up, up_left)) & 0xFF
        else:
            raise ValueError(f"Unsupported PNG scanline filter type: {filt}")

        out[y * stride : (y + 1) * stride] = recon
        prev_row = recon

    return bytes(out)


def _decode_png_pure_python(data: bytes) -> PixelImage:
    if not data.startswith(PNG_SIGNATURE):
        raise ValueError("Not a PNG signature.")

    cursor = 8
    width = height = bit_depth = color_type = interlace = 0
    ihdr_seen = False
    idat_chunks: list[bytes] = []
    palette: bytes = b""

    while cursor + 12 <= len(data):
        length = struct.unpack(">I", data[cursor : cursor + 4])[0]
        ctype = data[cursor + 4 : cursor + 8]
        payload_start = cursor + 8
        payload_end = payload_start + length
        if payload_end + 4 > len(data):
            break
        payload = data[payload_start:payload_end]
        cursor = payload_end + 4

        if ctype == b"IHDR":
            width, height, bit_depth, color_type, _comp, _filt, interlace = struct.unpack(
                ">IIBBBBB", payload[:13]
            )
            ihdr_seen = True
        elif ctype == b"PLTE":
            palette = payload
        elif ctype == b"IDAT":
            idat_chunks.append(payload)
        elif ctype == b"IEND":
            break

    if not ihdr_seen or not idat_chunks:
        raise ValueError("Malformed PNG: missing IHDR or IDAT.")
    if bit_depth != 8 or interlace != 0:
        raise ValueError("Complex PNG (interlaced or non-8-bit) requires Pillow fallback.")

    bpp_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    if color_type not in bpp_map:
        raise ValueError(f"Unsupported PNG color type {color_type}.")

    bpp = bpp_map[color_type]
    decompressed = zlib.decompress(b"".join(idat_chunks))
    pixels = _unfilter_scanlines(decompressed, width, height, bpp)

    total = width * height
    rgb = bytearray(total * 3)
    had_alpha = False

    if color_type == 2:
        rgb[:] = pixels
    elif color_type == 6:
        for p in range(total):
            s = p * 4
            d = p * 3
            rgb[d] = pixels[s]
            rgb[d + 1] = pixels[s + 1]
            rgb[d + 2] = pixels[s + 2]
            if pixels[s + 3] != 255:
                had_alpha = True
    elif color_type == 0:
        for p in range(total):
            v = pixels[p]
            d = p * 3
            rgb[d] = v
            rgb[d + 1] = v
            rgb[d + 2] = v
    elif color_type == 4:
        for p in range(total):
            v = pixels[p * 2]
            if pixels[p * 2 + 1] != 255:
                had_alpha = True
            d = p * 3
            rgb[d] = v
            rgb[d + 1] = v
            rgb[d + 2] = v
    elif color_type == 3:
        if not palette:
            raise ValueError("Indexed PNG missing PLTE palette.")
        for p in range(total):
            idx = pixels[p] * 3
            d = p * 3
            rgb[d : d + 3] = palette[idx : idx + 3]

    return PixelImage(
        width=width, height=height, rgb=rgb, source_format="PNG", had_alpha=had_alpha
    )


def decode_image_bytes(data: bytes) -> PixelImage:
    """Decode PNG natively in pure Python, falling back to Pillow for JPEG/WebP/BMP/GIF."""
    if data.startswith(PNG_SIGNATURE):
        try:
            return _decode_png_pure_python(data)
        except ValueError:
            if not _HAS_PILLOW:
                raise

    if not _HAS_PILLOW:
        raise ValueError(
            "Pure-Python decoder natively supports standard 8-bit PNG. Install Pillow (`pip install pillow`) to convert JPEG/WebP/BMP carriers."
        )

    assert _PilImage is not None
    with _PilImage.open(io.BytesIO(data)) as img:
        fmt = (img.format or "IMAGE").upper()
        had_alpha = img.mode in ("RGBA", "LA", "PA")
        rgb_img = img.convert("RGB")
        w, h = rgb_img.size
        return PixelImage(
            width=w,
            height=h,
            rgb=bytearray(rgb_img.tobytes()),
            source_format=fmt,
            had_alpha=had_alpha,
        )


def _make_chunk(ctype: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", crc)


def encode_png_rgb(width: int, height: int, rgb: bytes | bytearray) -> bytes:
    """Encode 24-bit RGB pixels into a valid lossless PNG file using pure Python stdlib."""
    expected = width * height * 3
    if len(rgb) != expected:
        raise ValueError(f"Expected {expected} RGB bytes, got {len(rgb)}.")

    stride = width * 3
    raw = bytearray((stride + 1) * height)
    mv = memoryview(rgb)
    for y in range(height):
        dst = y * (stride + 1)
        raw[dst] = 0  # Filter type 0 (None)
        raw[dst + 1 : dst + 1 + stride] = mv[y * stride : (y + 1) * stride]

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return (
        PNG_SIGNATURE
        + _make_chunk(b"IHDR", ihdr)
        + _make_chunk(b"IDAT", idat)
        + _make_chunk(b"IEND", b"")
    )


def inject_png_text_chunk(png_bytes: bytes, keyword: str, value: str) -> bytes:
    """Insert a valid PNG tEXt metadata chunk immediately before IEND."""
    iend_pos = png_bytes.rfind(b"IEND") - 4
    if iend_pos < 8:
        raise ValueError("Invalid PNG: IEND chunk not found.")
    payload = keyword.encode("latin-1", errors="replace") + b"\x00" + value.encode("utf-8")
    chunk = _make_chunk(b"tEXt", payload)
    return png_bytes[:iend_pos] + chunk + png_bytes[iend_pos:]


def generate_sample_png(width: int = 520, height: int = 320) -> bytes:
    """Procedurally generate a smooth gradient + geometric circle sample PNG in pure Python."""
    rgb = bytearray(width * height * 3)
    circles = [
        (110, 100, 62, (16, 48, 60)),
        (240, 150, 78, (18, 64, 52)),
        (390, 110, 56, (14, 52, 68)),
        (320, 235, 68, (20, 58, 48)),
        (160, 240, 48, (12, 46, 62)),
    ]

    for y in range(height):
        ty = y / max(1, height - 1)
        row_off = y * width * 3
        for x in range(width):
            tx = x / max(1, width - 1)
            r = int(15 + 12 * tx + 10 * ty)
            g = int(28 + 62 * tx + 55 * ty)
            b = int(48 + 56 * (1 - tx * 0.4) + 32 * ty)

            for cx, cy, rad, boost in circles:
                dist = math.hypot(x - cx, y - cy)
                if dist < rad:
                    fade = 1.0 - (dist / rad) * 0.35
                    r = min(255, int(r + boost[0] * fade))
                    g = min(255, int(g + boost[1] * fade))
                    b = min(255, int(b + boost[2] * fade))

            idx = row_off + x * 3
            rgb[idx] = r
            rgb[idx + 1] = g
            rgb[idx + 2] = b

    return encode_png_rgb(width, height, rgb)
