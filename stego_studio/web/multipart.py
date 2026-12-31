"""Pure-Python multipart/form-data parser (Python 3.14 compatible, zero `cgi` dependency)."""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass

_BOUNDARY_RE = re.compile(r'boundary=(?:"([^"]+)"|([^;\s]+))', re.IGNORECASE)
_NAME_RE = re.compile(r'name="([^"]+)"')
_FILENAME_RE = re.compile(r'filename="([^"]*)"')


@dataclass(frozen=True)
class FormPart:
    name: str
    filename: str | None
    content_type: str
    data: bytes

    @property
    def text(self) -> str:
        return self.data.decode("utf-8", errors="replace")


class MultipartForm:
    def __init__(self, parts: list[FormPart]) -> None:
        self._by_name: dict[str, list[FormPart]] = {}
        for part in parts:
            self._by_name.setdefault(part.name, []).append(part)

    def get_text(self, name: str, default: str = "") -> str:
        items = self._by_name.get(name)
        if not items:
            return default
        return items[0].text

    def get_file(self, name: str) -> FormPart | None:
        items = self._by_name.get(name)
        if not items:
            return None
        for p in items:
            if p.filename is not None and len(p.data) > 0:
                return p
        return None


def parse_multipart(content_type: str, body: bytes) -> MultipartForm:
    """Parse HTTP `multipart/form-data` request body cleanly preserving binary file bytes."""
    m = _BOUNDARY_RE.search(content_type or "")
    if not m:
        raise ValueError("Missing multipart boundary in Content-Type header.")
    boundary = (m.group(1) or m.group(2)).encode("latin-1")
    delimiter = b"--" + boundary

    raw_parts = body.split(delimiter)
    parsed: list[FormPart] = []

    for segment in raw_parts[1:]:
        if segment.startswith(b"--"):
            break
        if segment.startswith(b"\r\n"):
            segment = segment[2:]
        elif segment.startswith(b"\n"):
            segment = segment[1:]

        if segment.endswith(b"\r\n"):
            segment = segment[:-2]
        elif segment.endswith(b"\n"):
            segment = segment[:-1]

        if b"\r\n\r\n" in segment:
            hdr_bytes, data = segment.split(b"\r\n\r\n", 1)
        elif b"\n\n" in segment:
            hdr_bytes, data = segment.split(b"\n\n", 1)
        else:
            continue

        hdr_text = hdr_bytes.decode("utf-8", errors="replace")
        disp_line = ""
        part_ctype = "application/octet-stream"
        for line in hdr_text.splitlines():
            low = line.lower()
            if low.startswith("content-disposition:"):
                disp_line = line
            elif low.startswith("content-type:"):
                part_ctype = line.split(":", 1)[1].strip()

        name_m = _NAME_RE.search(disp_line)
        if not name_m:
            continue
        file_m = _FILENAME_RE.search(disp_line)
        filename = file_m.group(1) if file_m else None
        parsed.append(
            FormPart(
                name=name_m.group(1),
                filename=filename,
                content_type=part_ctype,
                data=data,
            )
        )

    return MultipartForm(parsed)


def parse_urlencoded(body: bytes) -> MultipartForm:
    """Parse HTTP `application/x-www-form-urlencoded` body into a MultipartForm."""
    qs = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
    parts: list[FormPart] = []
    for name, values in qs.items():
        for val in values:
            parts.append(
                FormPart(
                    name=name,
                    filename=None,
                    content_type="text/plain; charset=utf-8",
                    data=val.encode("utf-8"),
                )
            )
    return MultipartForm(parts)
