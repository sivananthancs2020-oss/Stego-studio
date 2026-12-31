"""Server-rendered HTML & CSS templates for the pure-Python Stego Studio web UI."""

from __future__ import annotations

import html
from typing import Any

from stego_studio.forensics.analyzer import ForensicsReport
from stego_studio.stego.image_lsb import RawLsbScanResult
from stego_studio.stego.protocol import UnpackedPayload
from stego_studio.utils.binary import format_bytes

_CSS = """
:root {
  --bg: #080c14;
  --elevated: #0f1624;
  --card: #131c2e;
  --input: #0a101b;
  --border: #24324d;
  --text: #e6eefb;
  --muted: #8ea3c2;
  --accent: #38bdf8;
  --emerald: #10b981;
  --amber: #f59e0b;
  --rose: #f43f5e;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: radial-gradient(circle at 15% 10%, rgba(56,189,248,0.08), transparent 40%), var(--bg);
  color: var(--text);
  font-family: var(--sans);
  line-height: 1.5;
  min-height: 100vh;
}
.shell { max-width: 1200px; margin: 0 auto; padding: 20px 20px 56px; }
.topbar {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 14px;
  padding: 16px 20px; background: var(--elevated); border: 1px solid var(--border); border-radius: 14px;
}
.brand { display: flex; align-items: center; gap: 14px; }
.mark {
  width: 42px; height: 42px; border-radius: 11px;
  background: linear-gradient(135deg, #0ea5e9, #10b981);
  display: grid; place-items: center; font-family: var(--mono); font-weight: 800; color: #05111e;
}
.brand h1 { margin: 0; font-size: 1.16rem; }
.sub { margin: 2px 0 0; color: var(--muted); font-size: 0.84rem; }
.pill {
  padding: 6px 12px; border-radius: 999px; font-size: 0.78rem; font-family: var(--mono);
  color: #6ee7b7; background: rgba(16,185,129,0.12); border: 1px solid rgba(16,185,129,0.35);
}
.tabs { display: flex; flex-wrap: wrap; gap: 10px; margin: 18px 0 20px; }
.tab {
  text-decoration: none; border: 1px solid var(--border); background: var(--elevated);
  color: var(--muted); padding: 10px 18px; border-radius: 9px; font-size: 0.92rem; font-weight: 600;
}
.tab:hover { color: var(--text); border-color: rgba(56,189,248,0.5); }
.tab.active {
  background: rgba(56,189,248,0.16); color: #e0f2fe; border-color: var(--accent);
}
.grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 18px; }
@media (max-width: 900px) { .grid-2 { grid-template-columns: 1fr; } }
.card {
  background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 18px 20px;
}
.card h2 { margin: 0 0 6px; font-size: 1rem; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
.desc { margin: 0 0 14px; color: var(--muted); font-size: 0.86rem; }
.field { margin-bottom: 13px; }
.field label { display: block; font-size: 0.83rem; font-weight: 600; color: #cbd5e1; margin-bottom: 6px; }
input[type="text"], input[type="password"], input[type="file"], select, textarea {
  width: 100%; background: var(--input); border: 1px solid var(--border); border-radius: 9px;
  color: var(--text); padding: 9px 12px; font-size: 0.9rem; font-family: inherit;
}
textarea { font-family: var(--mono); min-height: 110px; resize: vertical; }
.row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.row > * { flex: 1 1 160px; }
.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 7px;
  border: 1px solid var(--border); border-radius: 9px; background: var(--elevated); color: var(--text);
  padding: 9px 15px; font-size: 0.88rem; font-weight: 600; cursor: pointer; text-decoration: none;
}
.btn:hover { border-color: var(--accent); }
.btn-primary { background: linear-gradient(135deg, #0ea5e9, #0284c7); border-color: #38bdf8; color: #fff; }
.btn-emerald { background: linear-gradient(135deg, #10b981, #059669); border-color: #34d399; color: #032117; }
.btn-sm { padding: 6px 11px; font-size: 0.8rem; }
.badge {
  display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 0.75rem;
  font-family: var(--mono); border: 1px solid var(--border); background: var(--input); color: var(--muted);
}
.badge.ok { color: #6ee7b7; border-color: rgba(16,185,129,0.45); background: rgba(16,185,129,0.12); }
.badge.warn { color: #fcd34d; border-color: rgba(245,158,11,0.45); background: rgba(245,158,11,0.12); }
.badge.alert { color: #fda4af; border-color: rgba(244,63,94,0.5); background: rgba(244,63,94,0.14); }
.banner {
  padding: 11px 14px; border-radius: 9px; font-size: 0.87rem; margin-bottom: 14px;
  border: 1px solid var(--border); background: var(--input);
}
.banner.ok { border-color: rgba(16,185,129,0.45); background: rgba(16,185,129,0.1); color: #a7f3d0; }
.banner.err { border-color: rgba(244,63,94,0.5); background: rgba(244,63,94,0.12); color: #fecdd3; }
.banner.info { border-color: rgba(56,189,248,0.45); background: rgba(56,189,248,0.1); color: #bae6fd; }
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(135px, 1fr)); gap: 10px; margin: 12px 0; }
.tile { background: var(--input); border: 1px solid var(--border); border-radius: 9px; padding: 10px 12px; }
.tile-k { font-size: 0.74rem; color: var(--muted); text-transform: uppercase; }
.tile-v { font-family: var(--mono); font-size: 0.96rem; font-weight: 700; margin-top: 3px; }
.preview {
  background: #060a11; border: 1px solid var(--border); border-radius: 9px;
  padding: 10px; text-align: center; min-height: 180px; display: grid; place-items: center;
}
.preview img { max-width: 100%; max-height: 300px; border-radius: 6px; image-rendering: pixelated; }
.code {
  background: #060a11; border: 1px solid var(--border); border-radius: 9px; padding: 12px;
  font-family: var(--mono); font-size: 0.8rem; white-space: pre-wrap; word-break: break-word;
  max-height: 250px; overflow: auto; color: #cbd5e1; margin: 0;
}
.scroll { max-height: 250px; overflow: auto; border: 1px solid var(--border); border-radius: 9px; background: #060a11; }
table { width: 100%; border-collapse: collapse; font-size: 0.82rem; font-family: var(--mono); }
th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid #1e2a42; vertical-align: top; }
th { color: var(--muted); }
.finding { border: 1px solid var(--border); background: var(--input); border-radius: 9px; padding: 11px 13px; margin-bottom: 10px; }
.fhead { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px; font-weight: 600; font-size: 0.88rem; }
.inline-form { display: inline-flex; margin: 0; }
.inline-form .btn { width: 100%; }
.compare-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; margin-top: 12px; }
@media (max-width: 700px) { .compare-grid { grid-template-columns: 1fr; } }
.compare-card { background: var(--input); border: 1px solid var(--border); border-radius: 10px; padding: 10px; }
.compare-head { display: flex; justify-content: space-between; align-items: center; gap: 6px; font-size: 0.8rem; font-weight: 600; margin-bottom: 8px; }
.mt { margin-top: 14px; }
"""


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def render_page(active_tab: str, body_html: str) -> bytes:
    tabs = [
        ("hide", "Hide (Encode)", "/?tab=hide"),
        ("extract", "Extract & Break Down", "/?tab=extract"),
        ("forensics", "Forensics Lab", "/?tab=forensics"),
        ("guide", "How It Works", "/?tab=guide"),
    ]
    nav = "".join(
        f'<a class="tab {"active" if active_tab == key else ""}" href="{href}">{label}</a>'
        for key, label, href in tabs
    )
    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Stego Studio (Pure Python) — Hide, Extract &amp; Forensics</title>
  <style>{_CSS}</style>
</head>
<body>
  <div class="shell">
    <header class="topbar">
      <div class="brand">
        <div class="mark">PY</div>
        <div>
          <h1>Stego Studio &middot; Pure Python</h1>
          <p class="sub">Server-Side Steganography &middot; Hide, Extract &amp; Digital Forensics</p>
        </div>
      </div>
      <div class="pill">100% Pure Python Engine &middot; Zero JS Required</div>
    </header>
    <nav class="tabs">{nav}</nav>
    {body_html}
  </div>
</body>
</html>"""
    return doc.encode("utf-8")


def render_hide_tab(
    *,
    error: str = "",
    result: dict[str, Any] | None = None,
) -> str:
    banner = f'<div class="banner err">{_esc(error)}</div>' if error else ""
    result_html = '<div class="preview"><span style="color:var(--muted);">Encoded output, PSNR/SNR metrics, and download links will appear here after submission.</span></div>'

    if result:
        is_wav = result["media_type"] == "wav"
        orig_preview = (
            f'<audio controls style="width:100%;" src="/download/{_esc(result["orig_token"])}?inline=1"></audio>'
            if is_wav
            else f'<img src="/download/{_esc(result["orig_token"])}?inline=1" alt="Original Carrier Preview" />'
        )
        stego_preview = (
            f'<audio controls style="width:100%;" src="/download/{_esc(result["token"])}?inline=1"></audio>'
            if is_wav
            else f'<img src="/download/{_esc(result["token"])}?inline=1" alt="Stego Output Preview" />'
        )
        delta_b = result["size_delta"]
        delta_sign = "+" if delta_b > 0 else ""
        delta_str = f"{delta_sign}{format_bytes(abs(delta_b))}" if delta_b >= 0 else f"-{format_bytes(abs(delta_b))}"
        delta_pct = f"{delta_sign}{result['size_delta_pct']:.2f}%"
        format_note = (
            f'<p class="desc" style="margin:8px 0 0;font-size:0.8rem;">Converted {_esc(result["orig_format"])} input to lossless {_esc(result["stego_format"])} so pixel LSBs remain exact.</p>'
            if result["orig_format"] != result["stego_format"]
            else ""
        )
        result_html = f"""
        <div class="banner ok">{_esc(result["message"])}</div>
        <div class="stats">
          <div class="tile"><div class="tile-k">Original Size</div><div class="tile-v">{_esc(format_bytes(result["orig_size"]))}</div></div>
          <div class="tile"><div class="tile-k">Stego Size</div><div class="tile-v">{_esc(format_bytes(result["stego_size"]))}</div></div>
          <div class="tile"><div class="tile-k">Size Delta</div><div class="tile-v">{_esc(delta_str)} ({_esc(delta_pct)})</div></div>
          <div class="tile"><div class="tile-k">Packet Size</div><div class="tile-v">{_esc(format_bytes(result["packet_bytes"]))}</div></div>
          <div class="tile"><div class="tile-k">{_esc(result["quality_label"])}</div><div class="tile-v">{_esc(result["quality_value"])}</div></div>
          <div class="tile"><div class="tile-k">Capacity Used</div><div class="tile-v">{result["utilization_pct"]:.2f}%</div></div>
        </div>
        {format_note}
        <div class="compare-grid">
          <div class="compare-card">
            <div class="compare-head">
              <span>Original Carrier</span>
              <span class="badge">{_esc(result["orig_format"])} &middot; {_esc(format_bytes(result["orig_size"]))}</span>
            </div>
            <div class="preview">{orig_preview}</div>
          </div>
          <div class="compare-card">
            <div class="compare-head">
              <span>Stego Output</span>
              <span class="badge ok">{_esc(result["stego_format"])} &middot; {_esc(format_bytes(result["stego_size"]))}</span>
            </div>
            <div class="preview">{stego_preview}</div>
          </div>
        </div>
        <div class="row mt">
          <a class="btn btn-emerald" href="/download/{_esc(result["token"])}">Download {_esc(result["filename"])}</a>
          <form class="inline-form" action="/api/extract" method="post" enctype="multipart/form-data">
            <input type="hidden" name="cached_token" value="{_esc(result["token"])}" />
            <input type="hidden" name="passphrase" value="{_esc(result.get("pass_hint", ""))}" />
            <button class="btn" type="submit">Test in Extract</button>
          </form>
          <a class="btn" href="/forensics-cached/{_esc(result["token"])}">Open in Forensics Lab</a>
        </div>
        """

    return f"""
    {banner}
    <div class="grid-2">
      <div class="card">
        <h2><span>1. Configure Carrier &amp; Payload</span><span class="badge">PNG / JPG / WAV</span></h2>
        <p class="desc">Upload a carrier file (or choose a built-in procedural sample) and embed text or a file using Python LSB + optional AES-256-CTR + HMAC-SHA256.</p>
        <form action="/api/hide" method="post" enctype="multipart/form-data">
          <div class="field">
            <label for="carrier">Carrier File (PNG, JPG, WebP, or 16-bit PCM WAV)</label>
            <input id="carrier" name="carrier" type="file" accept="image/*,.wav,audio/wav" />
          </div>
          <div class="field">
            <label for="demo_carrier">Or Use Built-in Sample Carrier (If No File Uploaded)</label>
            <select id="demo_carrier" name="demo_carrier">
              <option value="png">Procedural Sample PNG (520&times;320)</option>
              <option value="wav">Procedural Sample WAV (2.0s 16-bit PCM)</option>
            </select>
          </div>
          <div class="field">
            <label for="secret_text">Secret Text Message (UTF-8)</label>
            <textarea id="secret_text" name="secret_text" placeholder="Enter confidential message to embed..."></textarea>
          </div>
          <div class="field">
            <label for="secret_file">Or Embed a Secret File (Overrides Text if Selected)</label>
            <input id="secret_file" name="secret_file" type="file" />
          </div>
          <div class="row">
            <div class="field">
              <label for="passphrase">AES-256 Passphrase (Optional)</label>
              <input id="passphrase" name="passphrase" type="password" placeholder="Leave blank for unencrypted STGO" />
            </div>
            <div class="field">
              <label for="density">LSB Density</label>
              <select id="density" name="density">
                <option value="1">1 LSB / channel (Best stealth)</option>
                <option value="2">2 LSB / channel (2&times; capacity)</option>
              </select>
            </div>
          </div>
          <button class="btn btn-primary" type="submit">Embed Payload &amp; Generate Stego File</button>
        </form>
      </div>
      <div class="card">
        <h2><span>2. Output &amp; Quality Metrics</span><span class="badge ok">Lossless PNG / PCM WAV</span></h2>
        <p class="desc">All bit-packing, AES-256-CTR + HMAC encryption, and PSNR/SNR checks execute in pure Python.</p>
        {result_html}
      </div>
    </div>
    """


def render_extract_tab(
    *,
    error: str = "",
    status_msg: str = "",
    status_kind: str = "info",
    unpacked: UnpackedPayload | None = None,
    extracted_file_token: str = "",
    report: ForensicsReport | None = None,
    auto_scans: list[RawLsbScanResult] | None = None,
    manual_scan: RawLsbScanResult | None = None,
    wav_raw_strings: list[Any] | None = None,
    cached_token: str = "",
    passphrase_value: str = "",
    channel_order: str = "RGB",
    bit_plane: int = 0,
    bit_order: str = "msb",
) -> str:
    banner_html = ""
    if error:
        banner_html = f'<div class="banner err">{_esc(error)}</div>'
    elif status_msg:
        cls = "ok" if status_kind == "ok" else ("err" if status_kind == "err" else "info")
        banner_html = f'<div class="banner {cls}">{_esc(status_msg)}</div>'

    native_html = ""
    if unpacked is not None:
        enc_label = "AES-256-CTR + HMAC" if unpacked.encrypted else "Plaintext"
        if unpacked.kind == "file":
            preview_txt = unpacked.data_bytes[:1024].decode("utf-8", errors="replace")
            content = (
                f"Recovered File: {unpacked.file_name}\n"
                f"MIME Type: {unpacked.mime_type}\n"
                f"Size: {format_bytes(len(unpacked.data_bytes))}\n\n"
                f"Preview (first 1 KB):\n{preview_txt}"
            )
            dl_btn = (
                f'<div class="mt"><a class="btn btn-emerald" href="/download/{_esc(extracted_file_token)}">'
                f'Download {_esc(unpacked.file_name)}</a></div>'
            )
        else:
            content = unpacked.text
            dl_btn = ""
        native_html = f"""
        <div class="finding">
          <div class="fhead">
            <span>Recovered STGO v2 Payload</span>
            <span class="badge ok">{_esc(enc_label)} &middot; {_esc(format_bytes(unpacked.total_packet_bytes))} &middot; CRC-32 OK</span>
          </div>
          <pre class="code">{_esc(content)}</pre>
          {dl_btn}
        </div>
        """

    findings_blocks: list[str] = []
    if report is not None:
        if report.trailing_bytes:
            strings_txt = (
                "Strings:\n" + "\n".join(s.text for s in report.trailing_strings) + "\n\n"
                if report.trailing_strings
                else ""
            )
            findings_blocks.append(
                f'<div class="finding"><div class="fhead"><span>EOF Trailing Bytes ({_esc(format_bytes(len(report.trailing_bytes)))})</span>'
                f'<span class="badge alert">Appended Data</span></div>'
                f'<pre class="code">{_esc(strings_txt + report.trailing_hex)}</pre></div>'
            )
        if report.text_entries:
            meta_txt = "\n".join(f"[{t.source}] {t.key}: {t.value}" for t in report.text_entries)
            findings_blocks.append(
                f'<div class="finding"><div class="fhead"><span>Embedded Metadata / Comments ({len(report.text_entries)})</span>'
                f'<span class="badge warn">Metadata</span></div>'
                f'<pre class="code">{_esc(meta_txt)}</pre></div>'
            )
        if report.base64_findings:
            b64_txt = "\n".join(f"{b.source} -> {b.decoded_text}" for b in report.base64_findings)
            findings_blocks.append(
                f'<div class="finding"><div class="fhead"><span>Decoded Base64 Blobs ({len(report.base64_findings)})</span>'
                f'<span class="badge ok">Base64</span></div>'
                f'<pre class="code">{_esc(b64_txt)}</pre></div>'
            )

    if auto_scans:
        for hit in auto_scans:
            parts = []
            if hit.leading_text:
                parts.append(f"Leading text:\n{hit.leading_text}")
            if hit.signatures:
                parts.append(
                    "Signatures: " + ", ".join(f"{s.name} @ {s.offset}" for s in hit.signatures)
                )
            if hit.top_strings:
                parts.append(
                    "Top strings:\n" + "\n".join(f"@{s.offset}: {s.text}" for s in hit.top_strings)
                )
            findings_blocks.append(
                f'<div class="finding"><div class="fhead"><span>Raw LSB Scan: {_esc(hit.label)}</span>'
                f'<span class="badge {"ok" if hit.leading_text else "warn"}">Score {hit.score}</span></div>'
                f'<pre class="code">{_esc(chr(10) + chr(10).join(parts) if parts else hit.hex_preview)}</pre></div>'
            )

    if wav_raw_strings:
        wav_txt = "\n".join(f"@{s.offset}: {s.text}" for s in wav_raw_strings[:12])
        findings_blocks.append(
            f'<div class="finding"><div class="fhead"><span>WAV Raw PCM LSB Strings</span>'
            f'<span class="badge warn">{len(wav_raw_strings)} strings</span></div>'
            f'<pre class="code">{_esc(wav_txt)}</pre></div>'
        )

    manual_html = ""
    if manual_scan is not None:
        parts = []
        if manual_scan.leading_text:
            parts.append(f"Leading Printable Text:\n{manual_scan.leading_text}")
        if manual_scan.top_strings:
            parts.append(
                "Strings Found:\n" + "\n".join(f"@{s.offset}: {s.text}" for s in manual_scan.top_strings[:12])
            )
        parts.append("First 256 Extracted Bytes (Hex):\n" + manual_scan.hex_preview)
        manual_html = f'<pre class="code mt">{_esc(chr(10) + chr(10).join(parts))}</pre>'

    manual_form = ""
    if cached_token and report and report.format_name != "WAV":
        ch_opts = "".join(
            f'<option value="{c}" {"selected" if channel_order == c else ""}>{c}</option>'
            for c in ("RGB", "BGR", "R", "G", "B")
        )
        bp_opts = "".join(
            f'<option value="{b}" {"selected" if bit_plane == b else ""}>Bit {b}{" (LSB)" if b == 0 else ""}</option>'
            for b in range(4)
        )
        bo_opts = (
            f'<option value="msb" {"selected" if bit_order == "msb" else ""}>MSB-first</option>'
            f'<option value="lsb" {"selected" if bit_order == "lsb" else ""}>LSB-first</option>'
        )
        manual_form = f"""
        <div class="finding mt">
          <div class="fhead"><span>Manual Raw Bitstream Inspector (CTF Mode)</span></div>
          <form action="/api/extract" method="post" enctype="multipart/form-data">
            <input type="hidden" name="cached_token" value="{_esc(cached_token)}" />
            <input type="hidden" name="passphrase" value="{_esc(passphrase_value)}" />
            <input type="hidden" name="run_manual" value="1" />
            <div class="row">
              <div class="field"><label>Channels</label><select name="channel_order">{ch_opts}</select></div>
              <div class="field"><label>Bit Plane</label><select name="bit_plane">{bp_opts}</select></div>
              <div class="field"><label>Bit Order</label><select name="bit_order">{bo_opts}</select></div>
            </div>
            <button class="btn btn-sm" type="submit">Extract Raw Bitstream</button>
          </form>
          {manual_html}
        </div>
        """

    right_body = (
        native_html
        + "".join(findings_blocks)
        + manual_form
        if (native_html or findings_blocks or manual_form)
        else '<div class="preview"><span style="color:var(--muted);">Upload a file or click <strong>Load Demo CTF Stego Image</strong> to run multi-layer extraction &amp; breakdown.</span></div>'
    )

    return f"""
    <div class="grid-2">
      <div class="card">
        <h2><span>1. Upload Suspected Media</span><span class="badge">Auto-Breakdown</span></h2>
        <p class="desc">Upload any PNG, JPEG, WebP, or WAV file. Python probes native STGO v2 packets plus trailing EOF data, metadata chunks, Base64 blobs, and raw LSB channels.</p>
        <form action="/api/extract" method="post" enctype="multipart/form-data">
          <input type="hidden" name="cached_token" value="{_esc(cached_token)}" />
          <div class="field">
            <label for="media">Suspected Image or WAV File</label>
            <input id="media" name="media" type="file" accept="image/*,.wav,audio/wav" />
          </div>
          <div class="field">
            <label for="ext_pass">Decryption Passphrase (If Encrypted)</label>
            <input id="ext_pass" name="passphrase" type="password" value="{_esc(passphrase_value)}" placeholder="Enter passphrase for encrypted STGO packets" />
          </div>
          <div class="row">
            <button class="btn btn-primary" type="submit">Break Down &amp; Extract</button>
            <a class="btn" href="/demo-extract">Load Demo CTF Stego Image</a>
          </div>
        </form>
      </div>
      <div class="card">
        <h2><span>2. Extraction &amp; Forensic Leads</span><span class="badge ok">Multi-Layer</span></h2>
        {banner_html}
        {right_body}
      </div>
    </div>
    """


def render_forensics_tab(
    *,
    error: str = "",
    report: ForensicsReport | None = None,
    token: str = "",
    mode: str = "rgb",
    bit_index: int = 0,
) -> str:
    err_html = f'<div class="banner err">{_esc(error)}</div>' if error else ""
    upload_card = f"""
    <div class="card">
      <div class="row">
        <div>
          <h2>Digital Forensics &amp; Steganalysis Lab</h2>
          <p class="desc" style="margin-bottom:0;">Inspect server-rendered bit planes (0&ndash;7), residual noise heatmaps, PNG chunks, JPEG/EXIF tags, EOF trailers, and Pair-of-Values Chi-Square tests.</p>
        </div>
        <form action="/api/forensics" method="post" enctype="multipart/form-data" class="row" style="flex:0 1 430px;">
          <input name="media" type="file" accept="image/*,.wav,audio/wav" required />
          <button class="btn btn-primary" type="submit" style="flex:0 0 auto;">Analyze File</button>
          <a class="btn" href="/demo-forensics" style="flex:0 0 auto;">Demo CTF PNG</a>
        </form>
      </div>
    </div>
    """
    if report is None:
        return err_html + upload_card

    dims = f"{report.width} × {report.height}" if (report.width and report.height) else "N/A"
    trailer_badge = format_bytes(len(report.trailing_bytes)) if report.trailing_bytes else "0 B (Clean)"
    summary = f"""
    <div class="stats">
      <div class="tile"><div class="tile-k">Container</div><div class="tile-v">{_esc(report.format_name)}</div></div>
      <div class="tile"><div class="tile-k">File Size</div><div class="tile-v">{_esc(format_bytes(report.file_size))}</div></div>
      <div class="tile"><div class="tile-k">Dimensions</div><div class="tile-v">{_esc(dims)}</div></div>
      <div class="tile"><div class="tile-k">Entropy</div><div class="tile-v">{report.entropy:.3f} / 8</div></div>
      <div class="tile"><div class="tile-k">EOF Trailer</div><div class="tile-v">{_esc(trailer_badge)}</div></div>
    </div>
    """

    # Bit-plane viewer (generated as PNG on the Python backend!)
    if report.width and report.height:
        mode_buttons = "".join(
            f'<a class="btn btn-sm {"btn-primary" if mode == m else ""}" '
            f'href="/forensics-cached/{_esc(token)}?mode={m}&amp;bit={bit_index}">{lbl}</a>'
            for m, lbl in (("rgb", "RGB"), ("r", "R"), ("g", "G"), ("b", "B"), ("noise", "Noise Map"))
        )
        bit_buttons = "".join(
            f'<a class="btn btn-sm {"btn-primary" if (mode != "noise" and bit_index == b) else ""}" '
            f'href="/forensics-cached/{_esc(token)}?mode={"rgb" if mode == "noise" else mode}&amp;bit={b}">B{b}</a>'
            for b in range(8)
        )
        vis_html = f"""
        <div class="row" style="margin-bottom:10px;">{mode_buttons}</div>
        <div class="row" style="margin-bottom:10px;">{bit_buttons}</div>
        <div class="preview">
          <img src="/forensics-img/{_esc(token)}?mode={_esc(mode)}&amp;bit={bit_index}" alt="Bit-plane visualization" />
        </div>
        """
    else:
        vis_html = '<div class="preview"><span style="color:var(--muted);">Bit-plane viewer applies to image files.</span></div>'

    stats_rows = (
        "".join(
            f"<tr><td>{_esc(s.channel)}</td><td>{s.ones_pct:.2f}%</td><td>{s.bit_entropy:.4f}</td>"
            f"<td>{s.chi_square:.1f}</td><td>{s.p_value:.3f}</td></tr>"
            for s in report.lsb_stats
        )
        if report.lsb_stats
        else '<tr><td colspan="5">Pixel LSB statistics apply to image files.</td></tr>'
    )
    hints_html = "".join(f'<div class="finding">{_esc(h)}</div>' for h in report.origin_hints)

    trailer_alert = (
        f'<div class="banner err"><strong>EOF Anomaly:</strong> {_esc(format_bytes(len(report.trailing_bytes)))} appended past image end marker. '
        f'<a class="btn btn-sm" style="margin-left:8px;" href="/download-trailer/{_esc(token)}">Download Trailer</a></div>'
        if report.trailing_bytes
        else ""
    )

    chunk_rows = (
        "".join(
            f"<tr><td>{_esc(c.kind)}</td><td>0x{c.offset:x}</td><td>{c.length} B</td><td>{_esc(c.notes)}</td></tr>"
            for c in report.chunks
        )
        if report.chunks
        else '<tr><td colspan="4">No container chunks parsed.</td></tr>'
    )

    meta_lines = [f"[{t.source}] {t.key} = {t.value}" for t in report.text_entries] + [
        f"[EXIF] {t.tag}: {t.value}" for t in report.exif_tags
    ]
    meta_txt = "\n".join(meta_lines) if meta_lines else "No EXIF tags or embedded text metadata found."
    sigs_txt = (
        "\n".join(f"0x{s.offset:06x}  {s.name}" for s in report.magic_signatures)
        if report.magic_signatures
        else "None detected."
    )
    str_lines = [f"@{s.offset}: {s.text}" for s in report.raw_strings[:40]]
    if report.base64_findings:
        b64_head = "=== DECODED BASE64 ===\n" + "\n".join(
            f"{b.source}: {b.decoded_text}" for b in report.base64_findings
        )
        str_lines.insert(0, b64_head + "\n======================")
    str_txt = "\n".join(str_lines) if str_lines else "No printable ASCII strings found."

    return f"""
    {err_html}
    {upload_card}
    {summary}
    <div class="grid-2 mt">
      <div class="card">
        <h2><span>Bit-Plane &amp; Residual Noise Visualizer</span><span class="badge">{_esc(mode.upper())} &middot; Bit {bit_index}</span></h2>
        {vis_html}
      </div>
      <div class="card">
        <h2>LSB Statistical &amp; Chi-Square Steganalysis</h2>
        <p class="desc">Checks LSB 1-bit percentage, bit entropy, and Pair-of-Values (2k vs 2k+1) equalization.</p>
        <div class="scroll">
          <table>
            <thead><tr><th>Channel</th><th>1-Bit %</th><th>Entropy</th><th>Chi&sup2;</th><th>PoV p-val</th></tr></thead>
            <tbody>{stats_rows}</tbody>
          </table>
        </div>
        <h2 class="mt" style="font-size:0.92rem;">Origin &amp; Anomaly Profile</h2>
        {hints_html}
      </div>
    </div>
    <div class="grid-2 mt">
      <div class="card">
        <h2><span>Container Structure &amp; Metadata</span><span class="badge">{_esc(report.format_name)}</span></h2>
        {trailer_alert}
        <div class="scroll">
          <table>
            <thead><tr><th>Chunk / Marker</th><th>Offset</th><th>Length</th><th>Details</th></tr></thead>
            <tbody>{chunk_rows}</tbody>
          </table>
        </div>
        <h2 class="mt" style="font-size:0.92rem;">EXIF &amp; Embedded Text</h2>
        <pre class="code">{_esc(meta_txt)}</pre>
      </div>
      <div class="card">
        <h2>Magic Signatures, Strings &amp; Hex Dump</h2>
        <pre class="code" style="max-height:110px;">{_esc(sigs_txt)}</pre>
        <h2 class="mt" style="font-size:0.9rem;">Printable Strings &amp; Base64</h2>
        <pre class="code" style="max-height:150px;">{_esc(str_txt)}</pre>
        <h2 class="mt" style="font-size:0.9rem;">Header Hex Dump</h2>
        <pre class="code" style="max-height:140px;">{_esc(report.header_hex)}</pre>
      </div>
    </div>
    """


def render_guide_tab() -> str:
    return """
    <div class="grid-2">
      <div class="card">
        <h2>Pure-Python Steganography Architecture</h2>
        <p class="desc">How Hide &amp; Extract run with zero external dependencies.</p>
        <div class="finding">
          <div class="fhead"><span>1. Pure-Python PNG &amp; WAV Codecs</span></div>
          <p class="desc" style="margin:0;">Decodes and encodes lossless 24-bit RGB PNGs directly using Python's <code>zlib</code> and <code>struct</code> (supporting PNG scanline filters 0&ndash;4), and parses RIFF/WAVE chunks for 16-bit PCM audio LSB embedding.</p>
        </div>
        <div class="finding">
          <div class="fhead"><span>2. STGO v2 Envelope + CRC-32</span></div>
          <p class="desc" style="margin:0;">Every payload starts with <code>STGO</code> magic bytes, version, flags (encrypted / file mode), optional crypto header, byte length, filename metadata, and an IEEE CRC-32 checksum.</p>
        </div>
        <div class="finding">
          <div class="fhead"><span>3. FIPS-197 AES-256-CTR + HMAC-SHA256</span></div>
          <p class="desc" style="margin:0;">When encrypted, <code>hashlib.pbkdf2_hmac</code> (SHA-256, 150,000 iterations) derives encryption and authentication keys for Encrypt-then-MAC confidentiality and tamper detection.</p>
        </div>
      </div>
      <div class="card">
        <h2>Digital Forensics &amp; Breakdown Pipeline</h2>
        <p class="desc">Multi-layer inspection for suspected images and CTF challenges.</p>
        <div class="finding">
          <div class="fhead"><span>1. Container Chunk &amp; EOF Trailer Scanner</span></div>
          <p class="desc" style="margin:0;">Walks PNG chunks (<code>IHDR</code>, <code>tEXt</code>, <code>iTXt</code>, <code>eXIf</code>, <code>IEND</code>) and JPEG markers (<code>APP1 EXIF/XMP</code>, <code>COM</code>, <code>EOI</code>) to uncover hidden comments and payloads appended past End-of-Image.</p>
        </div>
        <div class="finding">
          <div class="fhead"><span>2. Bit-Plane Slicer &amp; Residual Noise Map</span></div>
          <p class="desc" style="margin:0;">Python generates crisp PNG visualizations of Bit Planes 0&ndash;7 across RGB or isolated channels to visually reveal synthetic LSB overwrite bands.</p>
        </div>
        <div class="finding">
          <div class="fhead"><span>3. Pair-of-Values Chi-Square &amp; Raw Scan</span></div>
          <p class="desc" style="margin:0;">Computes per-channel LSB bit balance, entropy, Chi-Square PoV p-values, Base64 decoding, and multi-preset raw LSB extraction.</p>
        </div>
      </div>
    </div>
    """
