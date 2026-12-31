"""Binary, checksum, entropy, string extraction, and magic-signature utilities."""

from __future__ import annotations

import base64
import math
import re
import unicodedata
import urllib.parse
import zlib
from collections import Counter
from dataclasses import dataclass

_WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
_UNSAFE_FILENAME_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f]')


def sanitize_filename(name: str, fallback: str = "extracted_file.bin", max_len: int = 200) -> str:
    """Reduce an untrusted filename to a safe single-segment basename (no path traversal)."""
    cleaned = "".join(ch for ch in (name or "") if ord(ch) >= 32 and ord(ch) != 127)
    # Split on both POSIX and Windows separators regardless of host OS.
    parts = [p for p in re.split(r"[\\/]+", cleaned) if p]
    base = parts[-1] if parts else ""
    base = re.sub(r"^[A-Za-z]:", "", base)
    base = _UNSAFE_FILENAME_CHARS_RE.sub("_", base).strip().rstrip(".")

    if base in ("", ".", ".."):
        return fallback

    if "." in base:
        stem, ext = base.rsplit(".", 1)
        dot_ext = "." + ext
    else:
        stem, dot_ext = base, ""

    if not stem:
        stem = "file"

    if stem.upper() in _WINDOWS_RESERVED_NAMES:
        stem = f"_{stem}"

    if len(stem) + len(dot_ext) > max_len:
        keep_stem = max(1, max_len - len(dot_ext))
        stem = stem[:keep_stem]

    result = f"{stem}{dot_ext}".rstrip(".")
    return result or fallback


def build_content_disposition(filename: str, inline: bool = False) -> str:
    """Build an ASCII-safe RFC 6266 / RFC 5987 Content-Disposition header value."""
    safe_name = sanitize_filename(filename, fallback="download.bin")
    disp_type = "inline" if inline else "attachment"

    # ASCII fallback strips/normalizes non-ASCII, quotes, backslashes, and semicolons.
    normalized = unicodedata.normalize("NFKD", safe_name)
    ascii_only = normalized.encode("ascii", "ignore").decode("ascii")
    ascii_only = re.sub(r'["\\;\r\n]+', "_", ascii_only).strip().strip(".")

    if "." in safe_name:
        ext_norm = "." + safe_name.rsplit(".", 1)[1].encode("ascii", "ignore").decode("ascii")
        ext_norm = re.sub(r'[^A-Za-z0-9._-]', "", ext_norm)
    else:
        ext_norm = ""

    ascii_stem = ascii_only.rsplit(".", 1)[0] if "." in ascii_only else ascii_only
    if not ascii_stem.strip("_"):
        ascii_fallback = f"download{ext_norm or '.bin'}"
    else:
        ascii_fallback = ascii_only

    utf8_quoted = urllib.parse.quote(safe_name, safe="")
    return f'{disp_type}; filename="{ascii_fallback}"; filename*=UTF-8\'\'{utf8_quoted}'

MAGIC_SIGNATURES: list[tuple[str, str, bytes]] = [
    ("PNG Image", "png", b"\x89PNG\r\n\x1a\n"),
    ("JPEG Image", "jpg", b"\xff\xd8\xff"),
    ("ZIP / Office / APK Archive", "zip", b"PK\x03\x04"),
    ("PDF Document", "pdf", b"%PDF-"),
    ("GIF Image", "gif", b"GIF8"),
    ("RIFF / WAV / AVI", "riff", b"RIFF"),
    ("GZIP Archive", "gz", b"\x1f\x8b\x08"),
    ("7-Zip Archive", "7z", b"7z\xbc\xaf\x27\x1c"),
    ("RAR Archive", "rar", b"Rar!\x1a\x07"),
    ("Stego Studio Header (STGO)", "stgo", b"STGO"),
]


@dataclass(frozen=True)
class PrintableStringHit:
    offset: int
    length: int
    text: str


@dataclass(frozen=True)
class MagicHit:
    offset: int
    name: str
    ext: str


def crc32_u32(data: bytes) -> int:
    """Return unsigned IEEE CRC-32 checksum."""
    return zlib.crc32(data) & 0xFFFFFFFF


def format_bytes(num_bytes: int) -> str:
    """Format byte size cleanly for UI and CLI output."""
    if num_bytes == 0:
        return "0 B"
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.2f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def to_hex_dump(data: bytes, max_bytes: int = 256, width: int = 16) -> str:
    """Render an offset + hex + ASCII preview dump."""
    limit = min(len(data), max_bytes)
    lines: list[str] = []
    for i in range(0, limit, width):
        chunk = data[i : i + width]
        hex_parts = [f"{b:02x}" for b in chunk]
        while len(hex_parts) < width:
            hex_parts.append("  ")
        left = " ".join(hex_parts[:8])
        right = " ".join(hex_parts[8:])
        ascii_col = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        lines.append(f"{i:06x}  {left}  {right} |{ascii_col}|")
    if len(data) > limit:
        lines.append(f"... ({len(data) - limit} more bytes)")
    return "\n".join(lines)


def _is_printable_ascii(byte: int) -> bool:
    return (0x20 <= byte <= 0x7E) or byte in (0x09, 0x0A, 0x0D)


def extract_printable_strings(
    data: bytes, min_len: int = 5, max_results: int = 120
) -> list[PrintableStringHit]:
    """Extract contiguous printable ASCII strings from arbitrary binary bytes."""
    results: list[PrintableStringHit] = []
    start: int | None = None
    n = len(data)

    for i in range(n + 1):
        ok = i < n and _is_printable_ascii(data[i])
        if ok and start is None:
            start = i
        elif not ok and start is not None:
            length = i - start
            if length >= min_len:
                text = "".join(
                    " " if data[j] in (0x09, 0x0A, 0x0D) else chr(data[j])
                    for j in range(start, i)
                ).strip()
                if len(text) >= min_len:
                    results.append(PrintableStringHit(offset=start, length=length, text=text))
                    if len(results) >= max_results:
                        break
            start = None
    return results


def calculate_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values() if c > 0)


def detect_magic_signatures(data: bytes, max_hits: int = 30) -> list[MagicHit]:
    """Scan binary data for known embedded file headers."""
    hits: list[MagicHit] = []
    for name, ext, sig in MAGIC_SIGNATURES:
        pos = 0
        while len(hits) < max_hits:
            idx = data.find(sig, pos)
            if idx == -1:
                break
            hits.append(MagicHit(offset=idx, name=name, ext=ext))
            pos = idx + 1
    hits.sort(key=lambda h: h.offset)
    return hits[:max_hits]


def try_decode_base64(text: str) -> str | None:
    """Attempt to decode printable UTF-8/ASCII text from a Base64 string."""
    clean = "".join((text or "").split())
    if len(clean) < 8 or len(clean) % 4 != 0:
        return None
    allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
    if not set(clean).issubset(allowed):
        return None
    try:
        raw = base64.b64decode(clean, validate=True)
    except Exception:
        return None
    if not raw:
        return None
    printable = sum(1 for b in raw if _is_printable_ascii(b))
    if printable / len(raw) >= 0.85:
        return raw.decode("utf-8", errors="replace")
    return None
