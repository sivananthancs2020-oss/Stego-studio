"""Pure-Python HTTP web server for Stego Studio."""

from __future__ import annotations

import secrets
import threading
import urllib.parse
import webbrowser
from collections import OrderedDict
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from stego_studio.forensics.analyzer import (
    ForensicsReport,
    analyze_file_forensics,
    detect_file_type,
    render_bit_plane_png,
    render_noise_map_png,
)
from stego_studio.media.png_codec import (
    decode_image_bytes,
    encode_png_rgb,
    generate_sample_png,
    inject_png_text_chunk,
)
from stego_studio.media.wav_codec import generate_sample_wav
from stego_studio.stego.image_lsb import (
    auto_scan_image_lsb,
    decode_image_stego_packet,
    encode_image_lsb,
    extract_raw_lsb_stream,
)
from stego_studio.stego.protocol import pack_payload, unpack_payload
from stego_studio.stego.wav_lsb import (
    decode_wav_stego_packet,
    encode_wav_lsb,
    extract_wav_raw_lsb_strings,
)
from stego_studio.utils.binary import build_content_disposition, sanitize_filename
from stego_studio.web.multipart import parse_multipart, parse_urlencoded
from stego_studio.web.templates import (
    render_extract_tab,
    render_forensics_tab,
    render_guide_tab,
    render_hide_tab,
    render_page,
)


VALID_FORENSICS_MODES = ("rgb", "r", "g", "b", "noise")

_MEDIA_MIMES = {
    "PNG": "image/png",
    "JPEG": "image/jpeg",
    "WEBP": "image/webp",
    "GIF": "image/gif",
    "BMP": "image/bmp",
    "WAV": "audio/wav",
}


def _parse_forensics_params(qs: dict[str, list[str]]) -> tuple[str, int, str | None]:
    raw_mode = (qs.get("mode", ["rgb"])[0] or "rgb").strip().lower()
    raw_bit = (qs.get("bit", ["0"])[0] or "0").strip()
    errors: list[str] = []

    if raw_mode not in VALID_FORENSICS_MODES:
        errors.append(f"Unsupported mode '{raw_mode}'.")
        safe_mode = "rgb"
    else:
        safe_mode = raw_mode

    try:
        bit_val = int(raw_bit)
        if not 0 <= bit_val <= 7:
            raise ValueError("out of range")
        safe_bit = bit_val
    except ValueError:
        errors.append(f"Invalid bit plane '{raw_bit}' (expected integer 0-7).")
        safe_bit = 0

    return safe_mode, safe_bit, (" ".join(errors) if errors else None)


@dataclass
class CachedArtifact:
    filename: str
    mime_type: str
    data: bytes
    rgb: bytearray | None = None
    width: int = 0
    height: int = 0
    report: ForensicsReport | None = None


class ArtifactStore:
    """Thread-safe bounded LRU cache for uploaded/generated files during a session."""

    def __init__(self, max_items: int = 32) -> None:
        self._items: OrderedDict[str, CachedArtifact] = OrderedDict()
        self._lock = threading.Lock()
        self._max = max_items

    def put(self, item: CachedArtifact) -> str:
        token = secrets.token_urlsafe(12)
        with self._lock:
            self._items[token] = item
            while len(self._items) > self._max:
                self._items.popitem(last=False)
        return token

    def get(self, token: str) -> CachedArtifact | None:
        with self._lock:
            item = self._items.get(token)
            if item is not None:
                self._items.move_to_end(token)
            return item


def build_demo_ctf_png() -> bytes:
    """Generate a realistic demo CTF challenge PNG with LSB payload, tEXt Base64, and EOF trailer."""
    base_png = generate_sample_png(520, 320)
    px = decode_image_bytes(base_png)
    pkt = pack_payload(
        is_file=False,
        text="CLUB-FLAG{pure_python_stego_lsb_recovered} — Extracted from RGB Bit Plane 0!",
        passphrase="",
    )
    enc = encode_image_lsb(px.rgb, px.width, px.height, pkt, bits_per_channel=1)
    stego_png = encode_png_rgb(px.width, px.height, enc.rgb)
    with_text = inject_png_text_chunk(stego_png, "StegoHint", "UHVycG9zZWZ1bF9CYXNlNjRfQ2x1ZQ==")
    return with_text + b"\n[EOF_TRAILER] Secret appended past IEND!"


def _make_forensics_artifact(store: ArtifactStore, raw_bytes: bytes, filename: str) -> tuple[str, ForensicsReport]:
    fmt = detect_file_type(raw_bytes)
    rgb = None
    width = height = 0
    if fmt != "WAV":
        try:
            px = decode_image_bytes(raw_bytes)
            rgb, width, height = px.rgb, px.width, px.height
        except Exception:
            pass
    report = analyze_file_forensics(raw_bytes, filename, rgb=rgb, width=width, height=height)
    token = store.put(
        CachedArtifact(
            filename=filename,
            mime_type="audio/wav" if fmt == "WAV" else "image/png",
            data=raw_bytes,
            rgb=rgb,
            width=width,
            height=height,
            report=report,
        )
    )
    return token, report


def _run_extract_pipeline(
    store: ArtifactStore,
    raw_bytes: bytes,
    filename: str,
    passphrase: str,
    *,
    run_manual: bool = False,
    channel_order: str = "RGB",
    bit_plane: int = 0,
    bit_order: str = "msb",
) -> bytes:
    token, report = _make_forensics_artifact(store, raw_bytes, filename)
    cached = store.get(token)
    assert cached is not None

    unpacked = None
    extracted_file_token = ""
    status_msg = ""
    status_kind = "info"
    native_attempted = False

    try:
        if report.format_name == "WAV":
            dec = decode_wav_stego_packet(raw_bytes)
            if dec.found:
                native_attempted = True
                unpacked = unpack_payload(dec.packet_bytes, passphrase)
                status_msg = (
                    f"Recovered verified STGO v2 WAV payload "
                    f"({'AES-256-CTR decrypted' if unpacked.encrypted else 'unencrypted'}, {dec.bits_per_sample} LSB)."
                )
                status_kind = "ok"
        elif cached.rgb is not None:
            dec = decode_image_stego_packet(cached.rgb, cached.width, cached.height)
            if dec.found:
                native_attempted = True
                unpacked = unpack_payload(dec.packet_bytes, passphrase)
                status_msg = (
                    f"Recovered verified STGO v2 PNG payload "
                    f"({'AES-256-CTR decrypted' if unpacked.encrypted else 'unencrypted'}, {dec.bits_per_channel} LSB)."
                )
                status_kind = "ok"
    except Exception as exc:
        native_attempted = True
        status_msg = str(exc)
        status_kind = "err"

    if unpacked and unpacked.kind == "file":
        extracted_file_token = store.put(
            CachedArtifact(
                filename=unpacked.file_name,
                mime_type=unpacked.mime_type,
                data=unpacked.data_bytes,
            )
        )

    auto_scans = auto_scan_image_lsb(cached.rgb) if cached.rgb is not None else []
    wav_strings = extract_wav_raw_lsb_strings(raw_bytes) if report.format_name == "WAV" else []
    manual_scan = (
        extract_raw_lsb_stream(
            cached.rgb,
            channel_order=channel_order,
            bit_plane=bit_plane,
            bit_order=bit_order,
        )
        if (run_manual and cached.rgb is not None)
        else None
    )

    lead_count = (
        (1 if report.trailing_bytes else 0)
        + (1 if report.text_entries else 0)
        + (1 if report.base64_findings else 0)
        + len(auto_scans)
        + (1 if wav_strings else 0)
    )

    if not native_attempted:
        if lead_count > 0:
            status_msg = f"No STGO v2 header found, but forensic breakdown uncovered {lead_count} hidden lead(s)."
            status_kind = "info"
        else:
            status_msg = "No STGO header, EOF trailer, or readable raw LSB strings detected. Try Manual Raw Bitstream Inspector or Forensics Lab."
            status_kind = "info"

    body = render_extract_tab(
        status_msg=status_msg,
        status_kind=status_kind,
        unpacked=unpacked,
        extracted_file_token=extracted_file_token,
        report=report,
        auto_scans=auto_scans,
        manual_scan=manual_scan,
        wav_raw_strings=wav_strings,
        cached_token=token,
        passphrase_value=passphrase,
        channel_order=channel_order,
        bit_plane=bit_plane,
        bit_order=bit_order,
    )
    return render_page("extract", body)


def make_handler(store: ArtifactStore):
    class StegoRequestHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            pass

        def _send(self, code: int, content_type: str, data: bytes, extra_headers: dict[str, str] | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            path = parsed.path

            if path == "/" or path == "/index.html":
                tab = qs.get("tab", ["hide"])[0]
                if tab == "extract":
                    html_bytes = render_page("extract", render_extract_tab())
                elif tab == "forensics":
                    html_bytes = render_page("forensics", render_forensics_tab())
                elif tab == "guide":
                    html_bytes = render_page("guide", render_guide_tab())
                else:
                    html_bytes = render_page("hide", render_hide_tab())
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", html_bytes)
                return

            if path == "/demo-extract":
                demo_png = build_demo_ctf_png()
                html_bytes = _run_extract_pipeline(store, demo_png, "demo_ctf_challenge.png", "")
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", html_bytes)
                return

            if path == "/demo-forensics":
                demo_png = build_demo_ctf_png()
                token, report = _make_forensics_artifact(store, demo_png, "demo_ctf_challenge.png")
                html_bytes = render_page("forensics", render_forensics_tab(report=report, token=token))
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", html_bytes)
                return

            if path.startswith("/download/"):
                token = path[len("/download/") :]
                item = store.get(token)
                if item is None:
                    self._send(HTTPStatus.NOT_FOUND, "text/plain", b"Expired or unknown download token.")
                    return
                inline = qs.get("inline", ["0"])[0] == "1"
                disp = build_content_disposition(item.filename, inline=inline)
                self._send(
                    HTTPStatus.OK,
                    item.mime_type,
                    item.data,
                    {"Content-Disposition": disp},
                )
                return

            if path.startswith("/download-trailer/"):
                token = path[len("/download-trailer/") :]
                item = store.get(token)
                if item is None or item.report is None or not item.report.trailing_bytes:
                    self._send(HTTPStatus.NOT_FOUND, "text/plain", b"Trailing payload not found.")
                    return
                self._send(
                    HTTPStatus.OK,
                    "application/octet-stream",
                    item.report.trailing_bytes,
                    {"Content-Disposition": build_content_disposition("trailing_payload.bin")},
                )
                return

            if path.startswith("/extract-cached/"):
                token = path[len("/extract-cached/") :]
                item = store.get(token)
                if item is None:
                    self._send(HTTPStatus.OK, "text/html; charset=utf-8", render_page("extract", render_extract_tab(error="Cached file expired; upload it directly.")))
                    return
                html_bytes = _run_extract_pipeline(store, item.data, item.filename, "")
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", html_bytes)
                return

            if path.startswith("/forensics-cached/"):
                token = path[len("/forensics-cached/") :]
                item = store.get(token)
                if item is None:
                    self._send(HTTPStatus.OK, "text/html; charset=utf-8", render_page("forensics", render_forensics_tab(error="Cached file expired; upload it directly.")))
                    return
                mode, bit, param_err = _parse_forensics_params(qs)
                if item.report is None:
                    token, report = _make_forensics_artifact(store, item.data, item.filename)
                else:
                    report = item.report
                html_bytes = render_page(
                    "forensics",
                    render_forensics_tab(
                        error=param_err or "", report=report, token=token, mode=mode, bit_index=bit
                    ),
                )
                status = HTTPStatus.BAD_REQUEST if param_err else HTTPStatus.OK
                self._send(status, "text/html; charset=utf-8", html_bytes)
                return

            if path.startswith("/forensics-img/"):
                token = path[len("/forensics-img/") :]
                item = store.get(token)
                if item is None or item.rgb is None:
                    self._send(HTTPStatus.NOT_FOUND, "text/plain", b"Image not found.")
                    return
                mode, bit, param_err = _parse_forensics_params(qs)
                if param_err:
                    self._send(HTTPStatus.BAD_REQUEST, "text/plain; charset=utf-8", param_err.encode("utf-8"))
                    return
                png_bytes = (
                    render_noise_map_png(item.rgb, item.width, item.height)
                    if mode == "noise"
                    else render_bit_plane_png(item.rgb, item.width, item.height, mode, bit)
                )
                self._send(HTTPStatus.OK, "image/png", png_bytes)
                return

            self._send(HTTPStatus.NOT_FOUND, "text/plain", b"Not found")

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            try:
                content_len = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                content_len = 0
            if content_len <= 0 or content_len > 64 * 1024 * 1024:
                self._send(HTTPStatus.BAD_REQUEST, "text/plain", b"Invalid or oversized request body (max 64 MB).")
                return
            body = self.rfile.read(content_len)
            ctype = self.headers.get("Content-Type", "")

            try:
                if ctype.lower().startswith("application/x-www-form-urlencoded"):
                    form = parse_urlencoded(body)
                else:
                    form = parse_multipart(ctype, body)
                if path == "/api/hide":
                    self._handle_hide(form)
                elif path == "/api/extract":
                    self._handle_extract(form)
                elif path == "/api/forensics":
                    self._handle_forensics(form)
                else:
                    self._send(HTTPStatus.NOT_FOUND, "text/plain", b"Unknown endpoint")
            except Exception as exc:
                tab = "extract" if "extract" in path else ("forensics" if "forensics" in path else "hide")
                if tab == "extract":
                    page = render_page("extract", render_extract_tab(error=str(exc)))
                elif tab == "forensics":
                    page = render_page("forensics", render_forensics_tab(error=str(exc)))
                else:
                    page = render_page("hide", render_hide_tab(error=str(exc)))
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", page)

        def _handle_hide(self, form) -> None:
            carrier_part = form.get_file("carrier")
            if carrier_part is not None:
                carrier_bytes = carrier_part.data
                carrier_name = sanitize_filename(carrier_part.filename or "carrier", fallback="carrier")
            else:
                demo_kind = form.get_text("demo_carrier", "png")
                if demo_kind == "wav":
                    carrier_bytes = generate_sample_wav()
                    carrier_name = "sample_carrier.wav"
                else:
                    carrier_bytes = generate_sample_png()
                    carrier_name = "sample_carrier.png"

            secret_file = form.get_file("secret_file")
            secret_text = form.get_text("secret_text", "")
            passphrase = form.get_text("passphrase", "")
            density = 2 if form.get_text("density", "1") == "2" else 1

            if secret_file is None and not secret_text:
                raise ValueError("Please enter a secret text message or upload a secret file to hide.")

            packet = pack_payload(
                is_file=secret_file is not None,
                text=secret_text,
                file_bytes=secret_file.data if secret_file else b"",
                file_name=sanitize_filename(secret_file.filename or "secret.bin") if secret_file else "",
                mime_type=secret_file.content_type if secret_file else "text/plain",
                passphrase=passphrase,
            )

            base_name = carrier_name.rsplit(".", 1)[0]
            fmt = detect_file_type(carrier_bytes)
            orig_mime = _MEDIA_MIMES.get(fmt, "application/octet-stream")
            orig_size = len(carrier_bytes)
            orig_token = store.put(
                CachedArtifact(filename=carrier_name, mime_type=orig_mime, data=carrier_bytes)
            )

            if fmt == "WAV":
                enc = encode_wav_lsb(carrier_bytes, packet, bits_per_sample=density)
                out_name = f"{base_name}_stego.wav"
                stego_size = len(enc.wav_bytes)
                size_delta = stego_size - orig_size
                size_delta_pct = (size_delta / orig_size * 100.0) if orig_size else 0.0
                token = store.put(
                    CachedArtifact(filename=out_name, mime_type="audio/wav", data=enc.wav_bytes)
                )
                result = {
                    "media_type": "wav",
                    "orig_token": orig_token,
                    "orig_format": fmt,
                    "orig_size": orig_size,
                    "stego_format": "WAV",
                    "stego_size": stego_size,
                    "size_delta": size_delta,
                    "size_delta_pct": size_delta_pct,
                    "token": token,
                    "filename": out_name,
                    "packet_bytes": len(packet),
                    "capacity_bytes": enc.capacity_bytes,
                    "utilization_pct": enc.utilization_pct,
                    "quality_label": "Audio SNR",
                    "quality_value": "∞ dB" if enc.snr_db == float("inf") else f"{enc.snr_db:.1f} dB",
                    "pass_hint": passphrase,
                    "message": f"Embedded {len(packet)} bytes into 16-bit PCM WAV ({density} LSB/sample).",
                }
            else:
                px = decode_image_bytes(carrier_bytes)
                enc = encode_image_lsb(px.rgb, px.width, px.height, packet, bits_per_channel=density)
                out_png = encode_png_rgb(px.width, px.height, enc.rgb)
                out_name = f"{base_name}_stego.png"
                stego_size = len(out_png)
                size_delta = stego_size - orig_size
                size_delta_pct = (size_delta / orig_size * 100.0) if orig_size else 0.0
                token = store.put(
                    CachedArtifact(
                        filename=out_name,
                        mime_type="image/png",
                        data=out_png,
                        rgb=enc.rgb,
                        width=px.width,
                        height=px.height,
                    )
                )
                result = {
                    "media_type": "png",
                    "orig_token": orig_token,
                    "orig_format": px.source_format,
                    "orig_size": orig_size,
                    "stego_format": "PNG",
                    "stego_size": stego_size,
                    "size_delta": size_delta,
                    "size_delta_pct": size_delta_pct,
                    "token": token,
                    "filename": out_name,
                    "packet_bytes": len(packet),
                    "capacity_bytes": enc.capacity_bytes,
                    "utilization_pct": enc.utilization_pct,
                    "quality_label": "Quality (PSNR)",
                    "quality_value": "∞ dB" if enc.psnr == float("inf") else f"{enc.psnr:.2f} dB",
                    "pass_hint": passphrase,
                    "message": f"Embedded {len(packet)} bytes into lossless 24-bit PNG ({px.width}×{px.height}, {density} LSB/channel).",
                }

            self._send(HTTPStatus.OK, "text/html; charset=utf-8", render_page("hide", render_hide_tab(result=result)))

        def _handle_extract(self, form) -> None:
            media = form.get_file("media")
            cached_token = form.get_text("cached_token", "")
            passphrase = form.get_text("passphrase", "")
            run_manual = form.get_text("run_manual", "") == "1"
            ch_order = form.get_text("channel_order", "RGB")
            raw_bp = (form.get_text("bit_plane", "0") or "0").strip()
            try:
                bit_plane = int(raw_bp)
            except ValueError as exc:
                raise ValueError(f"Invalid bit plane '{raw_bp}'.") from exc
            if not 0 <= bit_plane <= 7:
                raise ValueError("Bit plane must be between 0 and 7.")
            bit_order = form.get_text("bit_order", "msb")

            if media is not None:
                raw_bytes = media.data
                filename = media.filename or "suspected"
            elif cached_token:
                item = store.get(cached_token)
                if item is None:
                    raise ValueError("Previous file expired from cache; please upload it again.")
                raw_bytes = item.data
                filename = item.filename
            else:
                raise ValueError("Please upload an image or WAV file (or click Load Demo CTF Stego Image).")

            html_bytes = _run_extract_pipeline(
                store,
                raw_bytes,
                filename,
                passphrase,
                run_manual=run_manual,
                channel_order=ch_order,
                bit_plane=bit_plane,
                bit_order=bit_order,
            )
            self._send(HTTPStatus.OK, "text/html; charset=utf-8", html_bytes)

        def _handle_forensics(self, form) -> None:
            media = form.get_file("media")
            if media is None:
                raise ValueError("Please upload an image or WAV file to analyze.")
            token, report = _make_forensics_artifact(
                store, media.data, media.filename or "forensic_target"
            )
            html_bytes = render_page("forensics", render_forensics_tab(report=report, token=token))
            self._send(HTTPStatus.OK, "text/html; charset=utf-8", html_bytes)

    return StegoRequestHandler


def create_server(host: str = "127.0.0.1", port: int = 8000) -> ThreadingHTTPServer:
    store = ArtifactStore()
    return ThreadingHTTPServer((host, port), make_handler(store))


def run_server(host: str = "127.0.0.1", port: int = 8000, open_browser: bool = True) -> None:
    server = create_server(host, port)
    actual_port = server.server_address[1]
    url = f"http://{host}:{actual_port}"
    print(f"Stego Studio (Pure Python) running at {url}")
    print("Press Ctrl+C to stop.")
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Stego Studio server.")
    finally:
        server.server_close()
