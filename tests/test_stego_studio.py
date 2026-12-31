"""Comprehensive unit and HTTP E2E tests for Stego Studio (Pure Python)."""

from __future__ import annotations

import io
import os
import re
import struct
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
import zlib
from contextlib import redirect_stderr, redirect_stdout

from stego_studio.cli import main as cli_main
from stego_studio.crypto.aes_ctr_hmac import (
    _expand_key_256,
    aes256_encrypt_block,
    decrypt_bytes,
    encrypt_bytes,
)
from stego_studio.forensics.analyzer import (
    analyze_file_forensics,
    render_bit_plane_png,
    render_noise_map_png,
)
from stego_studio.media.png_codec import (
    PNG_SIGNATURE,
    _decode_png_pure_python,
    decode_image_bytes,
    encode_png_rgb,
    generate_sample_png,
    inject_png_text_chunk,
)
from stego_studio.media.wav_codec import generate_sample_wav, parse_wav
from stego_studio.stego.image_lsb import (
    auto_scan_image_lsb,
    decode_image_stego_packet,
    encode_image_lsb,
)
from stego_studio.stego.protocol import pack_payload, unpack_payload
from stego_studio.stego.wav_lsb import decode_wav_stego_packet, encode_wav_lsb
from stego_studio.utils.binary import build_content_disposition, sanitize_filename
from stego_studio.web.multipart import parse_multipart
from stego_studio.web.server import build_demo_ctf_png, create_server


def _build_multipart_body(fields: dict[str, str], files: dict[str, tuple[str, str, bytes]]) -> tuple[str, bytes]:
    boundary = "----StegoStudioTestBoundary98765"
    parts: list[bytes] = []
    for k, v in fields.items():
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode("utf-8")
        )
    for k, (fname, ctype, data) in files.items():
        head = (
            f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"; filename="{fname}"\r\n'
            f"Content-Type: {ctype}\r\n\r\n"
        ).encode("utf-8")
        parts.append(head + data + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return f"multipart/form-data; boundary={boundary}", b"".join(parts)


class TestCryptoAndProtocol(unittest.TestCase):
    def test_nist_fips_197_aes256_vector(self) -> None:
        # Official NIST FIPS-197 Appendix C.3 AES-256 test vector
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected_ct = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        rks = _expand_key_256(key)
        self.assertEqual(aes256_encrypt_block(pt, rks), expected_ct)

    def test_aes_ctr_hmac_roundtrip_and_tamper(self) -> None:
        secret = b"Stego Studio pure-Python authenticated encryption test!"
        enc = encrypt_bytes(secret, "club-pass-2026")
        self.assertEqual(decrypt_bytes(enc.ciphertext, "club-pass-2026", enc.salt, enc.iv, enc.tag), secret)

        with self.assertRaises(ValueError):
            decrypt_bytes(enc.ciphertext, "wrong-pass", enc.salt, enc.iv, enc.tag)

        tampered = bytearray(enc.ciphertext)
        tampered[0] ^= 0xFF
        with self.assertRaises(ValueError):
            decrypt_bytes(bytes(tampered), "club-pass-2026", enc.salt, enc.iv, enc.tag)


class TestCodecsAndStego(unittest.TestCase):
    def test_pure_python_png_filters_and_roundtrip(self) -> None:
        w, h = 40, 30
        rgb = bytearray(((x * 7 + y * 13) % 256 for y in range(h) for x in range(w) for _ in range(3)))
        png_bytes = encode_png_rgb(w, h, rgb)
        decoded = _decode_png_pure_python(png_bytes)
        self.assertEqual((decoded.width, decoded.height), (w, h))
        self.assertEqual(decoded.rgb, rgb)

        # Also test PNG Paeth filter (type 4) decoding explicitly
        stride = w * 3
        raw_paeth = bytearray()
        prev = bytearray(stride)
        for y in range(h):
            raw_paeth.append(4)  # Paeth filter
            row = rgb[y * stride : (y + 1) * stride]
            for i in range(stride):
                a = row[i - 3] if i >= 3 else 0
                b = prev[i]
                c = prev[i - 3] if i >= 3 else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pred = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                raw_paeth.append((row[i] - pred) & 0xFF)
            prev = row
        idat = zlib.compress(bytes(raw_paeth))
        ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
        def mk(t: bytes, p: bytes) -> bytes:
            return struct.pack(">I", len(p)) + t + p + struct.pack(">I", zlib.crc32(t + p) & 0xFFFFFFFF)
        paeth_png = PNG_SIGNATURE + mk(b"IHDR", ihdr) + mk(b"IDAT", idat) + mk(b"IEND", b"")
        dec_paeth = _decode_png_pure_python(paeth_png)
        self.assertEqual(dec_paeth.rgb, rgb)

    def test_image_lsb_encrypted_text_and_file_roundtrip(self) -> None:
        png = generate_sample_png(220, 140)
        px = decode_image_bytes(png)
        pkt = pack_payload(is_file=False, text="Hidden Club Message 🔐", passphrase="alpha-key")
        enc = encode_image_lsb(px.rgb, px.width, px.height, pkt, bits_per_channel=1)
        self.assertGreater(enc.psnr, 55.0)
        out_png = encode_png_rgb(px.width, px.height, enc.rgb)

        px2 = decode_image_bytes(out_png)
        dec = decode_image_stego_packet(px2.rgb, px2.width, px2.height)
        self.assertTrue(dec.found)
        unpacked = unpack_payload(dec.packet_bytes, "alpha-key")
        self.assertEqual(unpacked.text, "Hidden Club Message 🔐")

        # 2-LSB file payload
        file_data = b"\x00\x01\x02hello binary payload\xff"
        pkt2 = pack_payload(is_file=True, file_bytes=file_data, file_name="secret.bin", passphrase="k2")
        enc2 = encode_image_lsb(px.rgb, px.width, px.height, pkt2, bits_per_channel=2)
        dec2 = decode_image_stego_packet(enc2.rgb, px.width, px.height)
        self.assertTrue(dec2.found)
        self.assertEqual(dec2.bits_per_channel, 2)
        unpacked2 = unpack_payload(dec2.packet_bytes, "k2")
        self.assertEqual(unpacked2.file_name, "secret.bin")
        self.assertEqual(unpacked2.data_bytes, file_data)

    def test_wav_lsb_roundtrip(self) -> None:
        wav = generate_sample_wav(1.5)
        info = parse_wav(wav)
        self.assertTrue(info.is_pcm16)
        pkt = pack_payload(is_file=False, text="Audio stego secret!", passphrase="wav-pass")
        enc = encode_wav_lsb(wav, pkt, bits_per_sample=1)
        self.assertGreater(enc.snr_db, 60.0)
        dec = decode_wav_stego_packet(enc.wav_bytes)
        self.assertTrue(dec.found)
        unpacked = unpack_payload(dec.packet_bytes, "wav-pass")
        self.assertEqual(unpacked.text, "Audio stego secret!")


class TestForensicsAndServer(unittest.TestCase):
    def test_forensics_chunks_eof_bitplane_and_scan(self) -> None:
        demo_png = build_demo_ctf_png()
        px = decode_image_bytes(demo_png)
        rep = analyze_file_forensics(demo_png, "demo.png", rgb=px.rgb, width=px.width, height=px.height)

        self.assertEqual(rep.format_name, "PNG")
        self.assertTrue(any(c.kind == "tEXt" for c in rep.chunks))
        self.assertIn(b"EOF_TRAILER", rep.trailing_bytes)
        self.assertTrue(any("Purposeful_Base64_Clue" in b.decoded_text for b in rep.base64_findings))
        self.assertEqual(len(rep.lsb_stats), 3)

        bp_png = render_bit_plane_png(px.rgb, px.width, px.height, "rgb", 0)
        noise_png = render_noise_map_png(px.rgb, px.width, px.height)
        self.assertTrue(bp_png.startswith(PNG_SIGNATURE))
        self.assertTrue(noise_png.startswith(PNG_SIGNATURE))

        leads = auto_scan_image_lsb(px.rgb)
        self.assertTrue(any("CLUB-FLAG" in s.text for lead in leads for s in lead.top_strings))

    def test_filename_sanitization_and_cli_traversal(self) -> None:
        self.assertEqual(sanitize_filename("../../etc/passwd"), "passwd")
        self.assertEqual(sanitize_filename(r"..\..\Windows\System32\evil.exe"), "evil.exe")
        self.assertEqual(sanitize_filename(r"C:\secret\note.txt"), "note.txt")
        self.assertEqual(sanitize_filename("CON.txt"), "_CON.txt")
        self.assertEqual(sanitize_filename(".."), "extracted_file.bin")

        # Ensure CLI extract writes embedded traversal filenames only inside current directory
        sample = generate_sample_png(160, 100)
        px = decode_image_bytes(sample)
        pkt = pack_payload(
            is_file=True,
            file_bytes=b"safe-content",
            file_name="../../outside_escape.txt",
            passphrase="",
        )
        enc = encode_image_lsb(px.rgb, px.width, px.height, pkt, bits_per_channel=1)
        stego_png = encode_png_rgb(px.width, px.height, enc.rgb)

        with tempfile.TemporaryDirectory() as outer:
            inner = os.path.join(outer, "work")
            os.makedirs(inner)
            stego_path = os.path.join(inner, "trap.png")
            with open(stego_path, "wb") as f:
                f.write(stego_png)

            old_cwd = os.getcwd()
            try:
                os.chdir(inner)
                with redirect_stdout(io.StringIO()):
                    rc = cli_main(["extract", stego_path])
                self.assertEqual(rc, 0)
            finally:
                os.chdir(old_cwd)

            self.assertFalse(os.path.exists(os.path.join(outer, "outside_escape.txt")))
            self.assertTrue(os.path.exists(os.path.join(inner, "outside_escape.txt")))

    def test_content_disposition_unicode_and_quotes(self) -> None:
        hdr = build_content_disposition('résumé "secret" 秘密.txt')
        hdr.encode("latin-1")  # Must be strictly valid HTTP header encoding
        self.assertIn("filename*=UTF-8''", hdr)
        self.assertIn('attachment; filename="', hdr)
        # Ensure quotes were neutralized inside the quoted fallback filename
        fallback_segment = hdr.split('filename="', 1)[1].split('";', 1)[0]
        self.assertNotIn('"', fallback_segment)

    def test_multipart_and_http_server_e2e(self) -> None:
        sample_png = generate_sample_png(180, 120)
        ctype, body = _build_multipart_body(
            {"secret_text": "HTTP E2E Secret!", "passphrase": "web-pw", "density": "1"},
            {"carrier": ("cover.png", "image/png", sample_png)},
        )
        parsed = parse_multipart(ctype, body)
        self.assertEqual(parsed.get_text("secret_text"), "HTTP E2E Secret!")
        self.assertEqual(parsed.get_file("carrier").data, sample_png)  # type: ignore[union-attr]

        server = create_server("127.0.0.1", 0)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{port}"
            with urllib.request.urlopen(base + "/") as r:
                self.assertEqual(r.status, 200)
                self.assertIn(b"Stego Studio", r.read())

            req = urllib.request.Request(
                base + "/api/hide",
                data=body,
                headers={"Content-Type": ctype},
                method="POST",
            )
            with urllib.request.urlopen(req) as r:
                html_out = r.read().decode("utf-8")
                self.assertIn("Quality (PSNR)", html_out)
                # Side-by-side & file-size comparison checks
                self.assertIn("Original Size", html_out)
                self.assertIn("Stego Size", html_out)
                self.assertIn("Size Delta", html_out)
                self.assertIn("Original Carrier", html_out)
                self.assertIn("Stego Output", html_out)
                # Test in Extract uses POST form, never passphrase in URL
                self.assertIn('<form class="inline-form" action="/api/extract" method="post"', html_out)
                self.assertNotIn("?pass=", html_out)

                m_dl = re.search(r'<a class="btn btn-emerald" href="/download/([A-Za-z0-9_-]+)"', html_out)
                self.assertIsNotNone(m_dl)
                token = m_dl.group(1)  # type: ignore[union-attr]

                m_orig = re.search(r'src="/download/([A-Za-z0-9_-]+)\?inline=1" alt="Original Carrier Preview"', html_out)
                self.assertIsNotNone(m_orig)
                orig_token = m_orig.group(1)  # type: ignore[union-attr]
                self.assertNotEqual(orig_token, token)

            with urllib.request.urlopen(f"{base}/download/{orig_token}?inline=1") as r:
                self.assertTrue(r.read().startswith(PNG_SIGNATURE))

            with urllib.request.urlopen(f"{base}/download/{token}") as r:
                stego_png = r.read()
                self.assertTrue(stego_png.startswith(PNG_SIGNATURE))

            # Verify POST form submission (urlencoded) works for Test in Extract
            form_data = urllib.parse.urlencode({"cached_token": token, "passphrase": "web-pw"}).encode("utf-8")
            post_req = urllib.request.Request(
                base + "/api/extract",
                data=form_data,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                method="POST",
            )
            with urllib.request.urlopen(post_req) as r:
                self.assertIn("HTTP E2E Secret!", r.read().decode("utf-8"))

            # Verify download with non-English Unicode + quoted filename works via HTTP
            u_ctype, u_body = _build_multipart_body(
                {"passphrase": ""},
                {
                    "carrier": ("cover.png", "image/png", sample_png),
                    "secret_file": ('秘密 "note" résumé.txt', "text/plain", b"unicode filename payload"),
                },
            )
            with urllib.request.urlopen(
                urllib.request.Request(base + "/api/hide", data=u_body, headers={"Content-Type": u_ctype}, method="POST")
            ) as r:
                u_hide_html = r.read().decode("utf-8")
                m_u = re.search(r'<a class="btn btn-emerald" href="/download/([A-Za-z0-9_-]+)"', u_hide_html)
                self.assertIsNotNone(m_u)
                u_stego_tok = m_u.group(1)  # type: ignore[union-attr]
            with urllib.request.urlopen(f"{base}/download/{u_stego_tok}") as r:
                u_stego_png = r.read()
            ex_ctype, ex_body = _build_multipart_body(
                {"passphrase": ""},
                {"media": ("u.png", "image/png", u_stego_png)},
            )
            with urllib.request.urlopen(
                urllib.request.Request(base + "/api/extract", data=ex_body, headers={"Content-Type": ex_ctype}, method="POST")
            ) as r:
                ex_html = r.read().decode("utf-8")
                m_f = re.search(r'<a class="btn btn-emerald" href="/download/([A-Za-z0-9_-]+)"', ex_html)
                self.assertIsNotNone(m_f)
                extracted_tok = m_f.group(1)  # type: ignore[union-attr]
            with urllib.request.urlopen(f"{base}/download/{extracted_tok}") as r:
                self.assertEqual(r.read(), b"unicode filename payload")
                cd_hdr = r.headers.get("Content-Disposition", "")
                self.assertIn("filename*=UTF-8''", cd_hdr)

            with urllib.request.urlopen(base + "/demo-forensics") as r:
                foren_html = r.read().decode("utf-8")
                m_img = re.search(r'/forensics-img/([A-Za-z0-9_-]+)\?mode=rgb&amp;bit=0', foren_html)
                self.assertIsNotNone(m_img)
                ftok = m_img.group(1)  # type: ignore[union-attr]

            with urllib.request.urlopen(f"{base}/forensics-img/{ftok}?mode=noise&bit=0") as r:
                self.assertTrue(r.read().startswith(PNG_SIGNATURE))

            # Bad bit / mode URL parameters must return clean 400 without crashing
            for bad_query in ("mode=rgb&bit=abc", "mode=rgb&bit=99", "mode=rgb&bit=-1", "mode=bad&bit=0"):
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"{base}/forensics-img/{ftok}?{bad_query}")
                self.assertEqual(ctx.exception.code, 400)
                ctx.exception.close()

                with self.assertRaises(urllib.error.HTTPError) as ctx_page:
                    urllib.request.urlopen(f"{base}/forensics-cached/{ftok}?{bad_query}")
                self.assertEqual(ctx_page.exception.code, 400)
                err_html = ctx_page.exception.read().decode("utf-8")
                self.assertIn("banner err", err_html)
                ctx_page.exception.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_hide_extract_forensics_and_wrong_passphrase(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            carrier = os.path.join(tmp, "carrier.png")
            stego = os.path.join(tmp, "stego.png")
            bp = os.path.join(tmp, "bp0.png")
            self.assertEqual(cli_main(["demo-sample", "--kind", "png", "-o", carrier]), 0)
            self.assertEqual(
                cli_main(["hide", carrier, "-o", stego, "-m", "CLI-Flag-OK", "-p", "pw123"]),
                0,
            )
            self.assertEqual(cli_main(["extract", stego, "-p", "pw123"]), 0)
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = cli_main(["extract", stego, "-p", "wrong-pw"])
            self.assertEqual(rc, 1)
            err_txt = err_buf.getvalue()
            self.assertIn("Error:", err_txt)
            self.assertNotIn("Traceback", err_txt)

            self.assertEqual(cli_main(["forensics", stego, "--bitplane-out", bp]), 0)
            self.assertTrue(os.path.exists(bp))


if __name__ == "__main__":
    unittest.main()
