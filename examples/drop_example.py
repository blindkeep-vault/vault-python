#!/usr/bin/env python3
"""Example: upload an anonymous blind drop and download it using the passphrase.

This mirrors the Rust CLI's `vault-cli drop` and `vault-cli download` commands.

Requires a running BlindKeep server (docker compose up -d).

    cd vault-python
    source .venv/bin/activate
    maturin develop
    python examples/drop_example.py [file_to_drop]
"""

import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
from pathlib import Path

import blindkeep
from blindkeep import VaultClient

API_URL = os.environ.get("VAULT_API_URL", "http://localhost:3000")

# ── Drop key derivation (matches Rust CLI exactly) ───────────────────────────


def derive_drop_lookup_key(mnemonic: str) -> str:
    """HKDF-SHA256 with salt='vault-drop', info='lookup' -> 32 bytes hex."""
    import hashlib

    # HKDF extract
    prk = hmac.new(b"vault-drop", mnemonic.encode(), hashlib.sha256).digest()
    # HKDF expand (single block, 32 bytes < hash length)
    okm = hmac.new(prk, b"lookup\x01", hashlib.sha256).digest()
    return okm.hex()


def derive_drop_wrapping_key(mnemonic: str, version: int = 2) -> bytes:
    """PBKDF2-HMAC-SHA512 with salt='vault-drop'. v2 = 600k iterations."""
    iterations = 600_000 if version >= 2 else 2048
    return hashlib.pbkdf2_hmac("sha512", mnemonic.encode(), b"vault-drop", iterations, dklen=32)


def wrap_drop_key(wrapping_key: bytes, drop_key: bytes) -> bytes:
    """Encrypt drop_key with wrapping_key (V1, AAD=b'drop-wrap'). Returns nonce(24) + V1 ciphertext."""
    enc = blindkeep.encrypt_v1(wrapping_key, drop_key, b"drop-wrap")
    return enc["nonce"] + enc["ciphertext"]


def unwrap_drop_key(wrapping_key: bytes, wrapped: bytes) -> bytes:
    """Decrypt wrapped drop key. Input: nonce(24) + V1 ciphertext."""
    nonce = wrapped[:24]
    ciphertext = wrapped[24:]
    return blindkeep.decrypt_auto(wrapping_key, ciphertext, nonce, b"drop-wrap")


# ── Envelope format (matches Rust CLI) ───────────────────────────────────────


def build_envelope(file_name: str, file_data: bytes, mime_type: str = "application/octet-stream") -> bytes:
    """Build envelope: [4-byte header_len][JSON metadata][file bytes]."""
    meta = json.dumps({"name": file_name, "type": mime_type, "size": len(file_data)}).encode()
    return struct.pack(">I", len(meta)) + meta + file_data


def parse_envelope(data: bytes) -> tuple[str, bytes]:
    """Parse envelope -> (filename, file_data)."""
    if len(data) < 4:
        return "unknown", data
    header_len = struct.unpack(">I", data[:4])[0]
    if header_len == 0 or header_len > 10240 or 4 + header_len > len(data):
        return "unknown", data
    try:
        meta = json.loads(data[4 : 4 + header_len])
        name = meta.get("name", "unknown")
        return name, data[4 + header_len :]
    except (json.JSONDecodeError, UnicodeDecodeError):
        return "unknown", data


# ── Padding (matches Rust CLI) ───────────────────────────────────────────────


def padded_size(actual: int) -> int:
    """Calculate padded size to hide file size (power-of-2 boundaries)."""
    total = 4 + actual
    if total <= 1024:
        return 1024
    if total <= 16384:
        s = 1024
        while s < total:
            s *= 2
        return s
    if total <= 1_048_576:
        return -(-total // 65536) * 65536
    if total <= 67_108_864:
        return -(-total // 1_048_576) * 1_048_576
    return -(-total // 8_388_608) * 8_388_608


def pad_plaintext(data: bytes) -> bytes:
    """Pad with length prefix + random fill to obfuscate file size."""
    target = padded_size(len(data))
    result = bytearray(target)
    struct.pack_into(">I", result, 0, len(data))
    result[4 : 4 + len(data)] = data
    # Fill padding with random bytes
    if target > 4 + len(data):
        result[4 + len(data) :] = secrets.token_bytes(target - 4 - len(data))
    return bytes(result)


def unpad(data: bytes) -> bytes:
    """Remove padding: read 4-byte length prefix, extract that many bytes."""
    if len(data) < 4:
        return data
    length = struct.unpack(">I", data[:4])[0]
    if length > len(data) - 4:
        return data
    return data[4 : 4 + length]


# ── Generate BIP39 mnemonic (pure Python, matches bip39 crate output) ────────


def generate_mnemonic() -> str:
    """Generate a 12-word BIP39 mnemonic from 128 bits of entropy."""
    try:
        from mnemonic import Mnemonic

        m = Mnemonic("english")
        return m.generate(strength=128)
    except ImportError:
        # Fallback: generate 12 random words from a minimal word list
        # For production, install the `mnemonic` package
        words = []
        for _ in range(12):
            words.append(secrets.token_hex(3))
        print(
            "WARNING: 'mnemonic' package not installed, using random hex words instead of BIP39.",
            file=sys.stderr,
        )
        return " ".join(words)


# ── Main flow ────────────────────────────────────────────────────────────────


def upload_drop(client: VaultClient, file_path: str) -> tuple[str, str]:
    """Upload an anonymous encrypted drop. Returns (drop_id, mnemonic)."""
    path = Path(file_path)
    file_data = path.read_bytes()
    file_name = path.name

    # Build envelope and pad
    envelope = build_envelope(file_name, file_data)
    padded = pad_plaintext(envelope)

    # Generate random drop key and encrypt (V1, AAD=b"drop-blob")
    drop_key = blindkeep.generate_random_key()
    encrypted = blindkeep.encrypt_v1(drop_key, padded, b"drop-blob")

    # Build blob: nonce(24) + V1 ciphertext
    blob = encrypted["nonce"] + encrypted["ciphertext"]

    # Generate mnemonic and derive keys
    mnemonic = generate_mnemonic()
    lookup_key = derive_drop_lookup_key(mnemonic)
    print("Deriving wrapping key (PBKDF2, 600k iterations)...", file=sys.stderr)
    wrapping_key = derive_drop_wrapping_key(mnemonic, version=2)
    wrapped_drop_key = wrap_drop_key(wrapping_key, drop_key)

    # Upload blob via presigned URL
    print(f"Uploading {file_name} ({len(blob)} bytes)...", file=sys.stderr)
    url_resp = client.get_drop_upload_url(size_bytes=len(blob))
    client.upload_blob(url_resp["upload_url"], blob)

    # Create drop record
    drop = client.create_drop(
        s3_key=url_resp["s3_key"],
        size_bytes=len(blob),
        nonce=list(encrypted["nonce"]),
        wrapped_drop_key=list(wrapped_drop_key),
        lookup_key=lookup_key,
        drop_key_version=2,
    )

    return drop["id"], mnemonic


def download_drop(client: VaultClient, mnemonic: str, output: str | None = None) -> str:
    """Download and decrypt a drop using a BIP39 mnemonic. Returns output path."""
    words = mnemonic.strip().lower().split()
    mnemonic_normalized = " ".join(words)

    # Look up drop by mnemonic
    print("Looking up drop by mnemonic...", file=sys.stderr)
    lookup_key = derive_drop_lookup_key(mnemonic_normalized)
    drops = client.lookup_drop(lookup_key)

    if not drops:
        print("error: drop not found (expired or wrong words)", file=sys.stderr)
        sys.exit(1)

    # Use the first non-claimed drop
    drop = None
    for d in drops:
        if not d.get("claimed", True):
            drop = d
            break
    if drop is None:
        print("error: all matching drops are already claimed", file=sys.stderr)
        sys.exit(1)

    drop_id = drop["id"]

    # Derive wrapping key and unwrap drop key
    wrapped_bytes = bytes(drop["wrapped_drop_key"])
    version = drop.get("drop_key_version", 2)
    print(f"Deriving wrapping key (v{version})...", file=sys.stderr)
    wrapping_key = derive_drop_wrapping_key(mnemonic_normalized, version=version)
    drop_key = unwrap_drop_key(wrapping_key, wrapped_bytes)

    # Download and decrypt blob
    print(f"Downloading drop {drop_id}...", file=sys.stderr)
    blob = client.get_drop_blob(drop_id)

    nonce = blob[:24]
    ciphertext = blob[24:]

    print("Decrypting...", file=sys.stderr)
    padded = blindkeep.decrypt_auto(drop_key, ciphertext, nonce, b"drop-blob")
    plain = unpad(padded)
    file_name, file_data = parse_envelope(plain)

    out_path = output or file_name
    Path(out_path).write_bytes(file_data)
    print(f"Saved to {out_path}", file=sys.stderr)
    return out_path


def main():
    file_path = sys.argv[1] if len(sys.argv) > 1 else None

    with VaultClient(base_url=API_URL) as client:
        # ── Upload a drop ─────────────────────────────────────────────
        if file_path is None:
            # Demo with in-memory data
            demo_file = "/tmp/blindkeep-drop-demo.txt"
            Path(demo_file).write_text("Hello from BlindKeep! This is a secret drop.\n")
            file_path = demo_file

        print(f"=== Uploading drop: {file_path} ===\n", file=sys.stderr)
        drop_id, mnemonic = upload_drop(client, file_path)

        slug = "-".join(mnemonic.split())
        pickup_url = f"{API_URL}/pickup/{slug}"

        print(file=sys.stderr)
        print(f"Drop created: {drop_id}", file=sys.stderr)
        print(f"Pickup URL:   {pickup_url}", file=sys.stderr)
        print(file=sys.stderr)
        print("Passphrase (12 words):", file=sys.stderr)
        words = mnemonic.split()
        for i, word in enumerate(words):
            print(f"  {i+1:>2}. {word:<12}", end="", file=sys.stderr)
            if (i + 1) % 4 == 0:
                print(file=sys.stderr)
        print(file=sys.stderr)

        # ── Download the same drop ───────────────────────────────────
        print(f"\n=== Downloading drop using passphrase ===\n", file=sys.stderr)
        out_path = download_drop(client, mnemonic, output="/tmp/blindkeep-drop-received.txt")

        # Verify
        original = Path(file_path).read_bytes()
        received = Path(out_path).read_bytes()
        assert original == received, "Mismatch!"
        print(f"\nRoundtrip verified: {len(received)} bytes match.", file=sys.stderr)


if __name__ == "__main__":
    main()
