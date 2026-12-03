# blindkeep — Python SDK for BlindKeep

Python SDK for BlindKeep: zero-knowledge crypto primitives (Rust/PyO3) and a full API client for all 60+ server endpoints.

Crypto operations run in Rust at native speed. The API client supports both sync and async via httpx.

## Requirements

- Python 3.10 or later (CI tests against 3.10, 3.12, and 3.13)
- A working Rust toolchain (for building from source)

## Installation

### From source (development)

```bash
cd vault-python
python -m venv .venv && source .venv/bin/activate
pip install maturin
maturin develop
```

### Build a wheel

```bash
maturin build --release
pip install target/wheels/blindkeep-*.whl
```

## Quick start

```python
import blindkeep

# Encrypt and decrypt (V1, AAD binds the ciphertext to a context string)
key = blindkeep.generate_random_key()
encrypted = blindkeep.encrypt_v1(key, b"hello world", b"example-aad")
plaintext = blindkeep.decrypt_auto(key, encrypted["ciphertext"], encrypted["nonce"], b"example-aad")
assert plaintext == b"hello world"

# Key derivation (Argon2id)
master = blindkeep.derive_key("my password", b"sixteen-byte-sa!")
subkey = blindkeep.derive_subkey(master, "encryption")

# X25519 keypair and key wrapping (V1: key-bound HKDF + AAD)
keypair = blindkeep.generate_keypair()
wrapped = blindkeep.wrap_key_for_recipient_v1(key, keypair["public_key"])
unwrapped = blindkeep.unwrap_key_v1(
    keypair["private_key"],
    wrapped["ephemeral_pubkey"],
    wrapped["wrapped_key"],
    wrapped["nonce"],
    keypair["public_key"],
)
assert unwrapped == key
```

## API reference

All byte inputs accept `bytes` or `bytearray`. All byte outputs are `bytes`.

### Key derivation

#### `derive_key(password: str, salt: bytes) -> bytes`

Derive a 32-byte master key from a password using Argon2id (64 MiB, 3 iterations, 1 parallelism). Exceeds OWASP minimum recommendations.

```python
master = blindkeep.derive_key("correct horse battery staple", b"random-16b-salt!")
```

#### `derive_key_legacy(password: str, salt: bytes) -> bytes`

Legacy Argon2 derivation (19 MiB, 2 iterations). Use only to decrypt data created before the parameter upgrade.

#### `derive_subkey(master_key: bytes, info: str) -> bytes`

Derive a 32-byte subkey from a master key using HKDF-SHA256.

```python
auth_key = blindkeep.derive_subkey(master, "auth")
enc_key = blindkeep.derive_subkey(master, "encryption")
```

#### `derive_subkey_salted(master_key: bytes, salt: bytes, info: str) -> bytes`

Derive a 32-byte subkey with an explicit HKDF salt.

### Encryption

All encryption uses XChaCha20-Poly1305 (256-bit key, 192-bit nonce).

#### `encrypt_v1(key: bytes, plaintext: bytes, aad: bytes) -> dict[str, bytes]`

Encrypt plaintext, binding the ciphertext to an AAD context string.
Returns `{"ciphertext": bytes, "nonce": bytes}` where `ciphertext` is V1-framed
(prefixed with `0x01`).

```python
result = blindkeep.encrypt_v1(key, b"secret data", b"example-aad")
# result["ciphertext"], result["nonce"]
```

#### `decrypt_auto(key: bytes, ciphertext: bytes, nonce: bytes, aad: bytes) -> bytes`

Decrypt ciphertext with auto V0/V1 detection (checks first byte). The AAD
must match what was passed to `encrypt_v1`. Raises `ValueError` on
authentication failure.

### Key wrapping (X25519 ECDH)

#### `generate_keypair() -> dict[str, bytes]`

Generate an X25519 keypair. Returns `{"private_key": bytes, "public_key": bytes}`.

#### `generate_random_key() -> bytes`

Generate 32 cryptographically random bytes.

#### `wrap_key_for_recipient_v1(item_key: bytes, recipient_pubkey: bytes) -> dict[str, bytes]`

Wrap a 32-byte item key for a recipient using X25519 ECDH + HKDF + XChaCha20-Poly1305 with a key-bound HKDF salt (`ephemeral_pubkey || recipient_pubkey`) and matching AAD.

Returns `{"wrapped_key": bytes, "ephemeral_pubkey": bytes, "nonce": bytes}`.

The legacy V0 helper (`wrap_key_for_recipient`) was removed in #178.

#### `unwrap_key_v1(privkey: bytes, ephemeral_pub: bytes, wrapped: bytes, nonce: bytes, recipient_pubkey: bytes) -> bytes`

V1 unwrap. Requires the recipient's public key to reconstruct the HKDF salt and AAD.

#### `unwrap_key(privkey: bytes, ephemeral_pub: bytes, wrapped: bytes, nonce: bytes) -> bytes`

V0 unwrap (no AAD). Retained for reading legacy `format_version = 0` rows; new code emits V1.

#### `x25519_pubkey_from_privkey(privkey: bytes) -> bytes`

Derive the X25519 public key from a 32-byte private scalar (`privkey * basepoint`). Useful when only the private half is held — e.g. a scoped api-key consumer reconstructing the recipient pubkey that `unwrap_key_v1` needs.

### Utilities

#### `sha256(data: bytes) -> bytes`

SHA-256 hash.

#### `check_policy(policy_json: str, view_count: int, operation: str) -> bool`

Evaluate an access policy JSON against the current time, view count, and operation.

```python
import json

policy = json.dumps({"allowed_ops": ["read"], "max_views": 10})
blindkeep.check_policy(policy, view_count=0, operation="read")  # True
blindkeep.check_policy(policy, view_count=10, operation="read")  # False
```

#### `verify_certificate_offline(certificate: str, trusted_keys: list[bytes] | None = None) -> dict`

Verify a notarization or event-log certificate without the server. It checks the Ed25519 signature, the Merkle inclusion proof, and that a BlindKeep notary key signed it. The keys come from the list built into the SDK. To verify certificates from a self-hosted server, pass its key as `trusted_keys`.

```python
cert = client.get_certificate(notarization_id)
report = blindkeep.verify_certificate_offline(json.dumps(cert))
report["valid"]       # True only when every check passes
report["verdict"]     # "valid", "invalid", or "unverifiable" (revoked key)
report["key_status"]  # "current", "retired", "revoked", or "unknown"
```

#### `verify_notarization(pubkey: bytes, content_hash: bytes, timestamp_millis: int, tree_root: bytes, signature: bytes) -> bool`

Verify only the Ed25519 signature, under a key you supply. Prefer `verify_certificate_offline`, which also checks the proof and the key. Uses strict verification to reject malleable signatures.

```python
valid = blindkeep.verify_notarization(
    pubkey=server_key,       # 32 bytes
    content_hash=doc_hash,   # 32 bytes
    timestamp_millis=ts,     # int
    tree_root=root,          # 32 bytes
    signature=sig,           # 64 bytes
)
```

## API client

Both `VaultClient` (sync) and `AsyncVaultClient` (async) are provided, covering all BlindKeep server endpoints.

### Sync usage

```python
from blindkeep import VaultClient

with VaultClient(base_url="https://blindkeep.com") as client:
    # Login (token is auto-stored for subsequent requests)
    client.login("user@example.com", auth_key_hex)

    # Store an encrypted item
    upload = client.get_upload_url(size_bytes=len(ciphertext))
    client.upload_blob(upload["upload_url"], ciphertext)
    item = client.create_item(
        wrapped_key=list(wrapped["wrapped_key"]),
        nonce=list(encrypted["nonce"]),
        s3_key=upload["s3_key"],
        size_bytes=len(ciphertext),
    )

    # Download and decrypt (decrypt_auto handles V0/V1 framing)
    blob = client.get_item_blob(item["id"])
    plaintext = blindkeep.decrypt_auto(item_key, blob, nonce, item_aad)

    # Share via grant
    grant = client.create_grant(
        grantee_email="bob@example.com",
        wrapped_key=list(wrapped_for_bob["wrapped_key"]),
        ephemeral_pubkey=list(wrapped_for_bob["ephemeral_pubkey"]),
        policy={"allowed_ops": ["read"], "max_views": 5},
        item_id=item["id"],
    )

    # Notarize a document
    doc_hash = blindkeep.sha256(document_bytes).hex()
    notarization = client.create_notarization(content_hash=doc_hash)
    cert = client.get_certificate(notarization["id"])
```

### Async usage

```python
from blindkeep import AsyncVaultClient

async with AsyncVaultClient(base_url="https://blindkeep.com") as client:
    await client.login("user@example.com", auth_key_hex)
    items = await client.list_items()
    blob = await client.get_item_blob(items[0]["id"])
```

### Endpoint coverage

| Group | Methods | Auth |
|-------|---------|------|
| Auth | `register`, `login`, `lookup`, `client_params`, `verify_email`, `magic_link`, `verify_magic_link`, `refresh`, `me`, `set_password`, `setup_keys`, `migrate_keys`, `rotate_master_key`, `upgrade_params`, `recovery_params`, `recover`, `set_recovery_key`, `close_account` | Mixed |
| Items | `create_item`, `list_items`, `get_item`, `delete_item`, `get_upload_url`, `get_item_blob`, `upload_blob` | JWT |
| Groups | `create_group`, `list_groups`, `get_group`, `update_group`, `delete_group`, `add_item_to_group`, `remove_item_from_group`, `list_group_items`, `list_item_groups` | JWT |
| Grants | `create_grant`, `list_grants`, `get_grant`, `access_grant`, `revoke_grant`, `get_grant_blob`, `rewrap_grant`, `resend_grant`, `send_grant_link`, `claim_grant_token`, `preview_grant`, `get_preview_blob` | Mixed |
| Drops | `get_drop_upload_url`, `create_drop`, `get_drop`, `get_drop_blob`, `lookup_drop`, `claim_drop`, `share_drop` | Public |
| Notarization | `create_notarization`, `list_notarizations`, `get_notarization`, `get_certificate`, `verify_certificate`, `get_notary_key` | Mixed |
| Wills | `create_will`, `get_will`, `update_will`, `delete_will`, `heir_access`, `heir_access_by_words`, `heir_blob`, `heir_blob_by_words` | Mixed |
| Dead Man's Switch | `enable_deadman`, `get_deadman`, `checkin_deadman`, `disable_deadman` | JWT |
| Passkeys | `passkey_register_begin`, `passkey_register_finish`, `passkey_auth_begin`, `passkey_auth_finish`, `passkey_activate_prf_begin`, `passkey_activate_prf_finish`, `list_passkeys`, `delete_passkey` | Mixed |
| Billing | `get_balance`, `get_billing_history`, `create_checkout` | JWT |
| Audit | `get_audit_log`, `report_event` | JWT |
| Dead Drop Inboxes | `create_inbox`, `list_inboxes`, `delete_inbox` | JWT |
| Utility | `get_public_key`, `get_config` | Public |

### Error handling

All API errors raise `VaultAPIError` with `status_code` and `detail`:

```python
from blindkeep import VaultClient, VaultAPIError

try:
    client.get_item("nonexistent-id")
except VaultAPIError as e:
    print(e.status_code)  # 404
    print(e.detail)       # error message from server
```

## Sample CLI

A sample CLI is included at `examples/cli.py`:

```bash
# Encrypt a file
python examples/cli.py encrypt secret.txt -o secret.enc

# Decrypt a file
python examples/cli.py decrypt secret.enc -k <hex-key> -o secret.txt

# Hash a file
python examples/cli.py hash document.pdf

# Verify a notarization certificate
python examples/cli.py verify certificate.json --document document.pdf

# Generate a keypair
python examples/cli.py keygen -o keys.json

# Wrap a key for a recipient
python examples/cli.py wrap-key --key <hex-item-key> --pubkey <hex-pubkey>
```

## Blind drop example

`examples/drop_example.py` demonstrates the full anonymous drop workflow — upload and download using a BIP39 passphrase, matching the Rust CLI's `vault-cli drop` / `vault-cli download` commands:

```bash
# Upload a file as an anonymous drop
python examples/drop_example.py secret-document.pdf

# Or run without args for a built-in demo
python examples/drop_example.py
```

The example covers the complete flow:
1. Build an encrypted envelope (JSON metadata + file data)
2. Pad plaintext to obfuscate file size
3. Encrypt with a random drop key (XChaCha20-Poly1305)
4. Generate BIP39 mnemonic, derive HKDF lookup key + PBKDF2 wrapping key
5. Wrap drop key, upload blob via presigned S3 URL, create drop record
6. Download drop by looking up the mnemonic, unwrap key, decrypt, extract file

```python
from blindkeep import VaultClient

with VaultClient(base_url="http://localhost:3000") as client:
    # Upload
    drop_id, mnemonic = upload_drop(client, "secret.pdf")
    print(f"Share this passphrase: {mnemonic}")

    # Download (can be a different client/machine)
    download_drop(client, mnemonic, output="received.pdf")
```

## Running tests

```bash
pip install "blindkeep[dev]"
maturin develop
pytest tests/ -v
```

## Type stubs

IDE autocomplete for crypto functions is provided via `blindkeep/blindkeep.pyi`. The client module has inline type annotations and TypedDict response types in `blindkeep/types.py`.
