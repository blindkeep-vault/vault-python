#!/usr/bin/env python3
"""Sample CLI demonstrating blindkeep Python bindings.

Usage:
    python cli.py encrypt <file> [-o output] [--aad AAD]
    python cli.py decrypt <file> -k <hex-key> [-o output] [--aad AAD]
    python cli.py hash <file>
    python cli.py verify <certificate.json> [--document file]
    python cli.py keygen [-o keys.json]
    python cli.py wrap-key --key <hex> --pubkey <hex>
    python cli.py unwrap-key --privkey <hex> --ephemeral <hex> --wrapped <hex> --nonce <hex>
    python cli.py policy <policy.json> --view-count N --operation OP
"""

import argparse
import json
import os
import sys
from base64 import b64decode
from pathlib import Path

import blindkeep


def cmd_encrypt(args):
    """Encrypt a file with a random key."""
    data = Path(args.file).read_bytes()
    key = blindkeep.generate_random_key()

    if args.aad:
        result = blindkeep.encrypt_v1(key, data, args.aad.encode())
    else:
        result = blindkeep.encrypt(key, data)

    # Output format: nonce (24 bytes) + ciphertext
    blob = result["nonce"] + result["ciphertext"]
    out = args.output or args.file + ".enc"
    Path(out).write_bytes(blob)

    print(f"Key (hex): {key.hex()}", file=sys.stderr)
    print(f"Encrypted: {out} ({len(blob)} bytes)", file=sys.stderr)
    if args.aad:
        print(f"AAD: {args.aad}", file=sys.stderr)


def cmd_decrypt(args):
    """Decrypt a file with a hex key."""
    blob = Path(args.file).read_bytes()
    key = bytes.fromhex(args.key)

    if len(key) != 32:
        print("error: key must be 32 bytes (64 hex chars)", file=sys.stderr)
        sys.exit(1)
    if len(blob) < 24:
        print("error: file too short to contain nonce", file=sys.stderr)
        sys.exit(1)

    nonce = blob[:24]
    ciphertext = blob[24:]

    if args.aad:
        plaintext = blindkeep.decrypt_auto(key, ciphertext, nonce, args.aad.encode())
    else:
        plaintext = blindkeep.decrypt(key, ciphertext, nonce)

    out = args.output
    if out:
        Path(out).write_bytes(plaintext)
        print(f"Decrypted: {out} ({len(plaintext)} bytes)", file=sys.stderr)
    else:
        sys.stdout.buffer.write(plaintext)


def cmd_hash(args):
    """Hash a file with SHA-256."""
    data = Path(args.file).read_bytes()
    digest = blindkeep.sha256(data)
    print(digest.hex())


def cmd_verify(args):
    """Verify a notarization certificate."""
    cert = json.loads(Path(args.certificate).read_text())

    # Verify document hash if provided
    if args.document:
        data = Path(args.document).read_bytes()
        doc_hash = blindkeep.sha256(data).hex()
        cert_hash = cert.get("content_hash", "")
        if doc_hash == cert_hash:
            print("[PASS] Document hash matches certificate", file=sys.stderr)
        else:
            print("[FAIL] Document hash mismatch", file=sys.stderr)
            print(f"  Document:    {doc_hash}", file=sys.stderr)
            print(f"  Certificate: {cert_hash}", file=sys.stderr)

    # Verify Ed25519 signature
    try:
        pubkey = b64decode(cert["signing_key"])
        content_hash = bytes.fromhex(cert["content_hash"])
        tree_root = bytes.fromhex(cert["tree_root"])
        timestamp_millis = cert["timestamp_millis"]
        signature = b64decode(cert["signature"])
    except (KeyError, ValueError) as e:
        print(f"[FAIL] Invalid certificate: {e}", file=sys.stderr)
        sys.exit(1)

    valid = blindkeep.verify_notarization(
        pubkey, content_hash, timestamp_millis, tree_root, signature
    )

    if valid:
        print("[PASS] Ed25519 signature valid", file=sys.stderr)
    else:
        print("[FAIL] Ed25519 signature invalid", file=sys.stderr)

    # Print metadata
    print(file=sys.stderr)
    print(f"Notarization ID: {cert.get('notarization_id', '?')}", file=sys.stderr)
    print(f"Timestamp:       {cert.get('timestamp', '?')}", file=sys.stderr)
    print(
        f"Tree index:      {cert.get('tree_index', '?')} / size: {cert.get('tree_size', '?')}",
        file=sys.stderr,
    )
    anchors = cert.get("anchors", [])
    if anchors:
        print(f"Anchors:         {len(anchors)} RFC 3161 anchor(s)", file=sys.stderr)


def cmd_keygen(args):
    """Generate an X25519 keypair."""
    kp = blindkeep.generate_keypair()

    result = {
        "private_key": kp["private_key"].hex(),
        "public_key": kp["public_key"].hex(),
    }

    output = json.dumps(result, indent=2)

    if args.output:
        Path(args.output).write_text(output + "\n")
        # Restrict permissions to owner-only
        os.chmod(args.output, 0o600)
        print(f"Keypair saved to {args.output}", file=sys.stderr)
        print(f"Public key: {result['public_key']}", file=sys.stderr)
    else:
        print(output)


def cmd_wrap_key(args):
    """Wrap a key for a recipient's public key."""
    item_key = bytes.fromhex(args.key)
    pubkey = bytes.fromhex(args.pubkey)

    if args.v1:
        wrapped = blindkeep.wrap_key_for_recipient_v1(item_key, pubkey)
    else:
        wrapped = blindkeep.wrap_key_for_recipient(item_key, pubkey)

    result = {
        "wrapped_key": wrapped["wrapped_key"].hex(),
        "ephemeral_pubkey": wrapped["ephemeral_pubkey"].hex(),
        "nonce": wrapped["nonce"].hex(),
        "version": 1 if args.v1 else 0,
    }
    print(json.dumps(result, indent=2))


def cmd_unwrap_key(args):
    """Unwrap a key using the recipient's private key."""
    privkey = bytes.fromhex(args.privkey)
    ephemeral = bytes.fromhex(args.ephemeral)
    wrapped = bytes.fromhex(args.wrapped)
    nonce = bytes.fromhex(args.nonce)

    if args.v1:
        if not args.pubkey:
            print("error: --pubkey required for v1 unwrap", file=sys.stderr)
            sys.exit(1)
        pubkey = bytes.fromhex(args.pubkey)
        key = blindkeep.unwrap_key_v1(privkey, ephemeral, wrapped, nonce, pubkey)
    else:
        key = blindkeep.unwrap_key(privkey, ephemeral, wrapped, nonce)

    print(key.hex())


def cmd_policy(args):
    """Check an access policy."""
    policy_json = Path(args.policy).read_text()
    allowed = blindkeep.check_policy(policy_json, args.view_count, args.operation)
    if allowed:
        print("ALLOWED")
    else:
        print("DENIED")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        prog="blindkeep-cli",
        description="Sample CLI for blindkeep Python bindings",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # encrypt
    p = sub.add_parser("encrypt", help="Encrypt a file with a random key")
    p.add_argument("file", help="File to encrypt")
    p.add_argument("-o", "--output", help="Output file (default: <file>.enc)")
    p.add_argument("--aad", help="Additional authenticated data (enables v1 encryption)")

    # decrypt
    p = sub.add_parser("decrypt", help="Decrypt a file")
    p.add_argument("file", help="Encrypted file")
    p.add_argument("-k", "--key", required=True, help="Decryption key (hex)")
    p.add_argument("-o", "--output", help="Output file (default: stdout)")
    p.add_argument("--aad", help="AAD used during encryption (for v1)")

    # hash
    p = sub.add_parser("hash", help="SHA-256 hash a file")
    p.add_argument("file", help="File to hash")

    # verify
    p = sub.add_parser("verify", help="Verify a notarization certificate")
    p.add_argument("certificate", help="Certificate JSON file")
    p.add_argument("--document", help="Document to verify hash against")

    # keygen
    p = sub.add_parser("keygen", help="Generate an X25519 keypair")
    p.add_argument("-o", "--output", help="Output JSON file (default: stdout)")

    # wrap-key
    p = sub.add_parser("wrap-key", help="Wrap a key for a recipient")
    p.add_argument("--key", required=True, help="Item key to wrap (hex)")
    p.add_argument("--pubkey", required=True, help="Recipient public key (hex)")
    p.add_argument("--v1", action="store_true", help="Use v1 key-bound wrapping")

    # unwrap-key
    p = sub.add_parser("unwrap-key", help="Unwrap a key")
    p.add_argument("--privkey", required=True, help="Recipient private key (hex)")
    p.add_argument("--ephemeral", required=True, help="Ephemeral public key (hex)")
    p.add_argument("--wrapped", required=True, help="Wrapped key (hex)")
    p.add_argument("--nonce", required=True, help="Nonce (hex)")
    p.add_argument("--pubkey", help="Recipient public key (hex, required for v1)")
    p.add_argument("--v1", action="store_true", help="Use v1 unwrapping")

    # policy
    p = sub.add_parser("policy", help="Check an access policy")
    p.add_argument("policy", help="Policy JSON file")
    p.add_argument("--view-count", type=int, default=0, help="Current view count")
    p.add_argument("--operation", default="read", help="Operation to check")

    args = parser.parse_args()

    commands = {
        "encrypt": cmd_encrypt,
        "decrypt": cmd_decrypt,
        "hash": cmd_hash,
        "verify": cmd_verify,
        "keygen": cmd_keygen,
        "wrap-key": cmd_wrap_key,
        "unwrap-key": cmd_unwrap_key,
        "policy": cmd_policy,
    }
    commands[args.command](args)


if __name__ == "__main__":
    main()
