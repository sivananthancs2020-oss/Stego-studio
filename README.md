# Stego Studio (Pure Python) — Hide, Extract & Digital Forensics

A **pure Python** steganography and digital forensics suite featuring both a **zero-dependency Python web app** (`http.server` + server-rendered HTML/CSS) and a **CLI**. All pixel encoding, WAV sample manipulation, AES-256 encryption, bit-plane rendering, and steganalysis run 100% in Python using only the Python standard library (with optional `Pillow` support for JPEG/WebP/BMP conversion).

## Features

- **Pure-Python Web Interface (`python run.py`):** Upload an image or WAV file via browser forms; Python processes everything server-side—no JavaScript required.
- **Hide (Encode):**
  - Embed UTF-8 secret text or arbitrary files into **24-bit lossless PNG** (`1` or `2` LSBs per RGB channel) or **16-bit PCM WAV** audio.
  - Pure-Python PNG encoder/decoder (`zlib` + `struct` supporting scanline filters `0–4`) and RIFF/WAV chunk parser.
  - Optional passphrase protection using pure-Python **FIPS-197 AES-256-CTR + PBKDF2-HMAC-SHA256 (`150,000` iterations) + HMAC-SHA256** (Encrypt-then-MAC).
  - Structured **STGO v2** packet framing with IEEE `CRC-32` integrity verification, PSNR/SNR metrics, and capacity checks.
- **Extract & Break Down:**
  - Automatically verifies and decrypts native `STGO v2` payloads.
  - Breaks down unknown/CTF images across multiple layers: trailing bytes past `IEND`/`EOI`, PNG `tEXt`/`iTXt`/`zTXt`/`eXIf` metadata, JPEG `COM`/EXIF/XMP, Base64 decoding, and multi-preset raw LSB auto-scanning (`RGB`, `BGR`, `R`, `G`, `B`, `MSB/LSB-first`).
- **Digital Forensics Lab:**
  - Server-rendered **Bit-Plane Slicer (Bits 0–7)** and **Residual Noise Heatmap** PNGs.
  - Per-channel LSB `1`-bit ratio, bit entropy, and **Pair-of-Values (PoV) Chi-Square** steganalysis.
  - Container chunk/marker walker, embedded magic header carving (`PNG`, `JPEG`, `ZIP`, `PDF`, `STGO`), printable strings, and header hex dump.

## Quick Start

### 1. Run the Web Application
```bash
python run.py
```
This launches the pure-Python web server at `http://127.0.0.1:8000` and opens it in your browser.
(To start without opening a browser tab automatically, run `python run.py serve --no-browser --port 8000`.)

### 2. Optional: Support JPEG / WebP / BMP Carriers
PNG and WAV work with zero external packages. To convert JPEG/WebP/BMP inputs as well:
```bash
pip install -r requirements.txt
```

### 3. Use from the Command Line (CLI)
```bash
# Generate a sample PNG carrier
python -m stego_studio demo-sample --kind png -o carrier.png

# Hide an encrypted message
python -m stego_studio hide carrier.png -o stego.png -m "Top secret club flag" -p "my-passphrase"

# Extract & verify
python -m stego_studio extract stego.png -p "my-passphrase"

# Run digital forensics and export Bit-Plane 0
python -m stego_studio forensics stego.png --bitplane-out bitplane0.png
```

## Run Tests
```bash
python -m unittest discover -s tests -v
```

## Project Structure
```text
stego-studio-python/
├── run.py
├── pyproject.toml
├── requirements.txt
├── stego_studio/
│   ├── cli.py
│   ├── crypto/aes_ctr_hmac.py
│   ├── forensics/analyzer.py
│   ├── media/{png_codec.py,wav_codec.py}
│   ├── stego/{protocol.py,image_lsb.py,wav_lsb.py}
│   ├── utils/binary.py
│   └── web/{multipart.py,templates.py,server.py}
└── tests/test_stego_studio.py
```
