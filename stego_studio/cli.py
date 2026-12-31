"""Command-line interface for Stego Studio (Hide, Extract, Forensics & Web Server)."""

from __future__ import annotations

import argparse
import os
import sys

from stego_studio.forensics.analyzer import (
    analyze_file_forensics,
    detect_file_type,
    render_bit_plane_png,
)
from stego_studio.media.png_codec import decode_image_bytes, encode_png_rgb, generate_sample_png
from stego_studio.media.wav_codec import generate_sample_wav
from stego_studio.stego.image_lsb import (
    auto_scan_image_lsb,
    decode_image_stego_packet,
    encode_image_lsb,
)
from stego_studio.stego.protocol import pack_payload, unpack_payload
from stego_studio.stego.wav_lsb import decode_wav_stego_packet, encode_wav_lsb
from stego_studio.utils.binary import format_bytes, sanitize_filename
from stego_studio.web.server import run_server


def _cmd_hide(args: argparse.Namespace) -> int:
    with open(args.carrier, "rb") as f:
        carrier_bytes = f.read()

    if args.secret_file:
        with open(args.secret_file, "rb") as f:
            secret_bytes = f.read()
        packet = pack_payload(
            is_file=True,
            file_bytes=secret_bytes,
            file_name=os.path.basename(args.secret_file),
            passphrase=args.passphrase or "",
        )
    elif args.message is not None:
        packet = pack_payload(
            is_file=False,
            text=args.message,
            passphrase=args.passphrase or "",
        )
    else:
        raise ValueError("Specify --message or --secret-file.")

    fmt = detect_file_type(carrier_bytes)
    if fmt == "WAV":
        enc = encode_wav_lsb(carrier_bytes, packet, bits_per_sample=args.density)
        with open(args.output, "wb") as f:
            f.write(enc.wav_bytes)
        print(f"Embedded {format_bytes(len(packet))} into WAV -> {args.output} (SNR: {enc.snr_db:.1f} dB)")
    else:
        px = decode_image_bytes(carrier_bytes)
        enc = encode_image_lsb(px.rgb, px.width, px.height, packet, bits_per_channel=args.density)
        out_png = encode_png_rgb(px.width, px.height, enc.rgb)
        with open(args.output, "wb") as f:
            f.write(out_png)
        print(f"Embedded {format_bytes(len(packet))} into PNG -> {args.output} (PSNR: {enc.psnr:.2f} dB)")
    return 0


def _cmd_extract(args: argparse.Namespace) -> int:
    with open(args.input, "rb") as f:
        raw = f.read()

    fmt = detect_file_type(raw)
    if fmt == "WAV":
        dec = decode_wav_stego_packet(raw)
        if not dec.found:
            print("No STGO v2 packet found in WAV.")
            return 1
        unpacked = unpack_payload(dec.packet_bytes, args.passphrase or "")
    else:
        px = decode_image_bytes(raw)
        dec = decode_image_stego_packet(px.rgb, px.width, px.height)
        if dec.found:
            unpacked = unpack_payload(dec.packet_bytes, args.passphrase or "")
        else:
            leads = auto_scan_image_lsb(px.rgb)
            if not leads:
                print("No STGO v2 packet or raw LSB leads found.")
                return 1
            print("No native STGO packet; raw LSB leads:")
            for lead in leads:
                print(f"  [{lead.score}] {lead.label}: {lead.leading_text or (lead.top_strings[0].text if lead.top_strings else '')}")
            return 0

    if unpacked.kind == "file":
        if args.output:
            out_path = args.output
        else:
            safe_name = sanitize_filename(unpacked.file_name)
            cwd = os.path.abspath(os.getcwd())
            candidate = os.path.abspath(os.path.join(cwd, safe_name))
            if os.path.dirname(candidate) != cwd:
                raise ValueError("Unsafe embedded filename rejected.")
            out_path = safe_name
        with open(out_path, "wb") as f:
            f.write(unpacked.data_bytes)
        print(f"Extracted file ({format_bytes(len(unpacked.data_bytes))}) -> {out_path}")
    else:
        print(unpacked.text)
    return 0


def _cmd_forensics(args: argparse.Namespace) -> int:
    with open(args.input, "rb") as f:
        raw = f.read()
    fmt = detect_file_type(raw)
    rgb = None
    w = h = 0
    if fmt != "WAV":
        try:
            px = decode_image_bytes(raw)
            rgb, w, h = px.rgb, px.width, px.height
        except Exception:
            pass

    rep = analyze_file_forensics(raw, os.path.basename(args.input), rgb=rgb, width=w, height=h)
    print(f"File: {rep.file_name} | Format: {rep.format_name} | Size: {format_bytes(rep.file_size)} | Entropy: {rep.entropy:.3f}/8")
    if w and h:
        print(f"Dimensions: {w}x{h}")
    if rep.trailing_bytes:
        print(f"ALERT: {format_bytes(len(rep.trailing_bytes))} trailing bytes after EOF!")
    for t in rep.text_entries:
        print(f"Metadata [{t.source}] {t.key}: {t.value}")
    for s in rep.lsb_stats:
        print(f"LSB {s.channel:5s}: 1s={s.ones_pct:.2f}% | entropy={s.bit_entropy:.4f} | Chi2={s.chi_square:.1f} | p={s.p_value:.3f}")
    if args.bitplane_out and rgb:
        bp_png = render_bit_plane_png(rgb, w, h, "rgb", 0)
        with open(args.bitplane_out, "wb") as f:
            f.write(bp_png)
        print(f"Saved Bit-Plane 0 PNG -> {args.bitplane_out}")
    return 0


def _cmd_demo_sample(args: argparse.Namespace) -> int:
    if args.kind == "wav":
        data = generate_sample_wav()
    else:
        data = generate_sample_png()
    with open(args.output, "wb") as f:
        f.write(data)
    print(f"Generated sample {args.kind.upper()} -> {args.output}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="stego-studio",
        description="Stego Studio (Pure Python): Hide, Extract & Digital Forensics",
    )
    sub = parser.add_subparsers(dest="command")

    srv = sub.add_parser("serve", help="Start the pure-Python web UI server")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8000)
    srv.add_argument("--no-browser", action="store_true")

    hide = sub.add_parser("hide", help="Embed a message or file into a PNG/WAV carrier")
    hide.add_argument("carrier", help="Input carrier image or WAV path")
    hide.add_argument("-o", "--output", required=True, help="Output stego file path")
    hide.add_argument("-m", "--message", help="Secret UTF-8 message")
    hide.add_argument("-f", "--secret-file", help="Path to secret file to embed")
    hide.add_argument("-p", "--passphrase", default="", help="Optional AES-256 passphrase")
    hide.add_argument("-d", "--density", type=int, choices=[1, 2], default=1, help="LSBs per channel/sample")

    ext = sub.add_parser("extract", help="Extract & break down hidden data from a PNG/WAV")
    ext.add_argument("input", help="Suspected stego file path")
    ext.add_argument("-p", "--passphrase", default="", help="Decryption passphrase if encrypted")
    ext.add_argument("-o", "--output", help="Output path when extracting an embedded file")

    foren = sub.add_parser("forensics", help="Run digital forensics & steganalysis report")
    foren.add_argument("input", help="Target image or WAV file path")
    foren.add_argument("--bitplane-out", help="Optional path to export Bit-Plane 0 PNG")

    demo = sub.add_parser("demo-sample", help="Generate a procedural sample PNG or WAV carrier")
    demo.add_argument("--kind", choices=["png", "wav"], default="png")
    demo.add_argument("-o", "--output", required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command is None or args.command == "serve":
            host = getattr(args, "host", "127.0.0.1")
            port = getattr(args, "port", 8000)
            no_browser = getattr(args, "no_browser", False)
            run_server(host=host, port=port, open_browser=not no_browser)
            return 0
        if args.command == "hide":
            return _cmd_hide(args)
        if args.command == "extract":
            return _cmd_extract(args)
        if args.command == "forensics":
            return _cmd_forensics(args)
        if args.command == "demo-sample":
            return _cmd_demo_sample(args)
        parser.print_help()
        return 1
    except (ValueError, FileNotFoundError, IsADirectoryError, PermissionError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
