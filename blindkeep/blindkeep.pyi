"""Type stubs for the ``blindkeep.blindkeep`` native (PyO3/Rust) module.

This file is the canonical stub mypy/pyright resolves against the installed
package (next to the compiled ``.so``). Every symbol declared here must exist
on the native module — see ``test_native_stub_matches_native_module`` in
``tests/test_blindkeep.py`` for the drift guard.
"""

from typing import Any

# ── Key derivation ───────────────────────────────────────────────────────

def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 32-byte master key from a password using Argon2id."""
    ...

def derive_key_legacy(password: str, salt: bytes) -> bytes:
    """Derive a 32-byte master key using the legacy Argon2id parameters."""
    ...

def derive_subkey(master_key: bytes, info: str) -> bytes:
    """Derive a 32-byte subkey from a master key via HKDF-SHA256."""
    ...

def derive_subkey_salted(master_key: bytes, salt: bytes, info: str) -> bytes:
    """Derive a 32-byte subkey via HKDF-SHA256 with an explicit salt."""
    ...

# ── Key generation ───────────────────────────────────────────────────────

def generate_keypair() -> dict[str, bytes]:
    """Generate an X25519 keypair. Returns ``{"private_key", "public_key"}``."""
    ...

def generate_random_key() -> bytes:
    """Generate a random 32-byte symmetric key from OS randomness."""
    ...

# ── Symmetric encryption (XChaCha20-Poly1305) ────────────────────────────

def decrypt(key: bytes, ciphertext: bytes, nonce: bytes) -> bytes:
    """Decrypt with XChaCha20-Poly1305 in V0 format (no AAD)."""
    ...

def encrypt_v1(key: bytes, plaintext: bytes, aad: bytes) -> dict[str, bytes]:
    """Encrypt with XChaCha20-Poly1305 + AAD (V1). Returns ``{"ciphertext", "nonce"}``."""
    ...

def decrypt_auto(key: bytes, ciphertext: bytes, nonce: bytes, aad: bytes) -> bytes:
    """Decrypt auto-detecting V0/V1 format; tries V1 (with AAD) first."""
    ...

# ── Asymmetric key wrapping (X25519) ─────────────────────────────────────

def unwrap_key(privkey: bytes, ephemeral_pub: bytes, wrapped: bytes, nonce: bytes) -> bytes:
    """Unwrap a legacy V0-wrapped key. Kept for read-only compatibility with
    pre-V1 ``api_key_grants`` rows; new code must use :func:`unwrap_key_v1`."""
    ...

def wrap_key_for_recipient_v1(item_key: bytes, recipient_pubkey: bytes) -> dict[str, bytes]:
    """Wrap an item key for an X25519 recipient (V1, with AAD).

    Returns ``{"wrapped_key", "ephemeral_pubkey", "nonce"}``."""
    ...

def unwrap_key_v1(privkey: bytes, ephemeral_pub: bytes, wrapped: bytes, nonce: bytes, recipient_pubkey: bytes) -> bytes:
    """Unwrap a key produced by :func:`wrap_key_for_recipient_v1`."""
    ...

def x25519_pubkey_from_privkey(privkey: bytes) -> bytes:
    """Derive the X25519 public key from a 32-byte private scalar.

    Used by scoped api-key consumers to rebuild the V1 HKDF salt and AAD
    locally without an extra round-trip to fetch the recipient pubkey."""
    ...

def wrap_key_for_grant(item_key: bytes, recipient_pubkey: bytes) -> dict[str, bytes]:
    """Wrap an item key for a grant (nonce||ciphertext format).

    Returns ``{"grant_wrapped_key", "ephemeral_pubkey"}``."""
    ...

def unwrap_grant_key(privkey: bytes, ephemeral_pub: bytes, grant_wrapped_key: bytes, recipient_pubkey: bytes) -> bytes:
    """Unwrap a grant-wrapped key (counterpart of :func:`wrap_key_for_grant`)."""
    ...

# ── Private key handling ─────────────────────────────────────────────────

def decrypt_private_key(enc_key: bytes, encrypted_private_key: bytes) -> bytes:
    """Decrypt a user's X25519 private key from its stored ``nonce||ciphertext`` form."""
    ...

# ── Policy ───────────────────────────────────────────────────────────────

def check_policy(policy_json: str, view_count: int, operation: str) -> bool:
    """Evaluate a grant access policy."""
    ...

# ── Hashing ──────────────────────────────────────────────────────────────

def sha256(data: bytes) -> bytes:
    """Compute SHA-256. Returns 32 bytes."""
    ...

# ── Notarization ─────────────────────────────────────────────────────────

def verify_notarization(
    pubkey: bytes,
    content_hash: bytes,
    timestamp_millis: int,
    tree_root: bytes,
    signature: bytes,
    blob_hash: bytes | None = None,
) -> bool:
    """Verify an Ed25519 notarization signature over (content_hash, blob_hash, ts, tree_root)."""
    ...

def verify_certificate_offline(
    certificate: str,
    trusted_keys: list[bytes] | None = None,
) -> dict[str, Any]:
    """Verify a notarization or event-log certificate offline.

    Checks the Ed25519 signature, the Merkle inclusion proof, and that a
    trusted notary key signed it. `certificate` is the certificate as JSON.
    `trusted_keys` are 32-byte Ed25519 public keys to trust as current; when
    omitted, the BlindKeep notary keys built into the SDK are used.

    Returns a dict with `valid`, `verdict` (`valid`, `invalid` or
    `unverifiable`), `kind`, `signature`, `inclusion`, `key_status`
    (`current`, `retired`, `revoked` or `unknown`), `key_id`,
    `key_in_validity`, `revoked_at` and `anchors`. Raises `ValueError` if the
    certificate can't be read.
    """
    ...

# ── Event log / Merkle ───────────────────────────────────────────────────

def canonical_json_bytes(json_str: str) -> bytes:
    """Canonicalize a JSON string to deterministic bytes per the BlindKeep
    canonical-JSON rules. Feed into :func:`sha256` to compute a payload hash."""
    ...

def leaf_hash(
    entry_id: str,
    payload_hash: bytes,
    blob_hash: bytes | None,
    timestamp_millis: int,
) -> bytes:
    """Compute a Merkle leaf hash. ``blob_hash=None`` is hashed identically to
    32 zero bytes — pass ``None`` for event-log entries (no separate blob).

    Argument order matches the WASM and Rust bindings so the same call
    signature works across all three language surfaces."""
    ...

def verify_inclusion(
    leaf: bytes,
    tree_index: int,
    tree_size: int,
    proof: list[bytes],
    expected_root: bytes,
) -> bool:
    """Verify an inclusion proof against a tree root. Pure — no I/O."""
    ...

# ── Padding ──────────────────────────────────────────────────────────────

def pad_plaintext(data: bytes) -> bytes:
    """Pad to the next power-of-2 bucket size to hide plaintext length."""
    ...

def unpad_plaintext(data: bytes) -> bytes:
    """Remove padding added by :func:`pad_plaintext`.

    Raises ``ValueError`` unless *data* is exactly what :func:`pad_plaintext`
    writes. Before #267 it returned unpadded input unchanged."""
    ...

# ── Drops (anonymous file sharing) ───────────────────────────────────────

def generate_bip39_mnemonic() -> str:
    """Generate a random 12-word BIP39 mnemonic."""
    ...

def normalize_mnemonic(mnemonic: str) -> str:
    """Normalize a BIP39 mnemonic (lowercase, single spaces)."""
    ...

def derive_drop_lookup_key(mnemonic: str) -> str:
    """Derive a hex-encoded drop lookup key from a BIP39 mnemonic."""
    ...

def derive_drop_wrapping_key(mnemonic: str, version: int) -> bytes:
    """Derive a 32-byte drop wrapping key from a BIP39 mnemonic."""
    ...

def wrap_drop_key(wrapping_key: bytes, drop_key: bytes) -> bytes:
    """Wrap a drop encryption key in the drop framing every client reads."""
    ...

def unwrap_drop_key(wrapping_key: bytes, wrapped: bytes) -> bytes:
    """Unwrap a drop encryption key. Also reads the pre-#266 framing."""
    ...

def encrypt_drop_blob(drop_key: bytes, payload: bytes) -> bytes:
    """Encrypt a drop payload into the drop blob every client reads. Pads internally."""
    ...

def decrypt_drop_blob(drop_key: bytes, blob: bytes) -> bytes:
    """Decrypt and unpad a drop blob written by any client."""
    ...

def decrypt_drop_item(item_key: bytes, blob: bytes, fallback_id: str) -> dict[str, bytes | str]:
    """Open a claimed drop or inbox item.

    Returns ``{"name": str, "mime_type": str, "data": bytes}``; ``mime_type``
    is empty when the sender gave none.
    """
    ...

# ── Will / Recovery ──────────────────────────────────────────────────────

def derive_will_wrapping_key(mnemonic: str, version: int) -> bytes:
    """Derive a 32-byte will wrapping key from a BIP39 mnemonic."""
    ...

def derive_will_lookup_key(mnemonic: str) -> str:
    """Derive a hex-encoded will lookup key from a BIP39 mnemonic."""
    ...

def derive_recovery_keys(mnemonic: str, version: int) -> dict[str, bytes]:
    """Derive recovery keys from a BIP39 mnemonic. Returns ``{"wrapping_key", "auth_key"}``."""
    ...

def validate_bip39_mnemonic(mnemonic: str) -> bool:
    """Validate a BIP39 mnemonic (wordlist + checksum)."""
    ...

# ── Envelope ─────────────────────────────────────────────────────────────

def build_envelope(filename: str, data: bytes, mime_type: str) -> bytes:
    """Build a file envelope (length-prefixed metadata + raw bytes)."""
    ...

def parse_envelope_native(data: bytes, fallback_id: str) -> dict[str, bytes | str]:
    """Parse a file envelope. Returns ``{"name": str, "data": bytes}``."""
    ...

# ── Unlock / Key management ──────────────────────────────────────────────

def unwrap_master_key_from_encrypted(
    encrypted_master_key: bytes,
    password_key: bytes,
    user_id: str,
) -> bytes:
    """Unwrap the master key from its encrypted-on-server form using the
    password-derived encryption key. Tries V1 framing first, then V0."""
    ...

def decrypt_private_key_from_master(
    master_key: bytes, encrypted_private_key: bytes, user_id: str
) -> bytes:
    """Decrypt the X25519 private key using a 32-byte master key. Accepts
    every layout a client has stored, with AAD ``privkey:<user_id>`` or
    ``privkey``."""
    ...

def prepare_registration(password: str) -> dict[str, bytes | str]:
    """Key material for ``POST /auth/register``, as vault-ui writes it.

    Returns ``{auth_key_hex, public_key, encrypted_private_key, client_salt,
    encrypted_master_key, master_key, private_key}``."""
    ...

def prepare_login(password: str, client_salt: bytes) -> dict[str, bytes | str]:
    """Derive ``{password_key, auth_key_hex}`` for ``POST /auth/login``."""
    ...

def prepare_password_change(
    current_password: str,
    new_password: str,
    current_client_salt: bytes,
    encrypted_private_key: bytes,
    master_key: bytes,
    user_id: str,
) -> dict[str, bytes | str]:
    """Key material for ``POST /auth/set-password``. The master and private
    keys don't change.

    Returns ``{current_auth_key_hex, auth_key_hex, client_salt,
    encrypted_master_key, encrypted_private_key}``."""
    ...

# ── Client operations ────────────────────────────────────────────────────

def decrypt_blob(item_key: bytes, blob_data: bytes, user_id: str) -> bytes:
    """Decrypt a stored blob (handles V0/V1 framing internally)."""
    ...

def decrypt_inline_envelope(
    item_key: bytes,
    encrypted_blob_b64: str,
    user_id: str,
) -> dict[str, bytes | str | int | None] | None:
    """Decrypt an inline envelope and return its SecretBlob fields.

    File items also carry ``file_wrapped_key`` and ``file_nonce``, the
    file blob's key wrapped under the user's enc key; secrets carry
    ``None`` for both.

    Returns ``None`` if the envelope cannot be parsed."""
    ...

def prepare_file_item(
    master_key: bytes,
    user_id: str,
    label: str,
    filename: str,
    mime_type: str,
    file_data: bytes,
) -> dict[str, bytes | str]:
    """Encrypt a file item in the format every client reads.

    Returns ``{envelope_b64, wrapped_key, nonce, encrypted_file}``: upload
    ``encrypted_file`` and send the rest to ``POST /items`` with the
    upload's key as ``file_blob_key``."""
    ...

# ── Claim token encryption (AES-256-GCM) ─────────────────────────────────

def encrypt_claim_secret(claim_key: bytes, link_secret: bytes) -> bytes:
    """Encrypt a link secret under a claim key (AES-256-GCM)."""
    ...

def decrypt_claim_secret(claim_key: bytes, claim_ciphertext: bytes) -> bytes:
    """Decrypt a claim secret produced by :func:`encrypt_claim_secret`."""
    ...

# ── API key helpers ──────────────────────────────────────────────────────

def parse_api_key(raw_key: str) -> dict[str, str | bytes]:
    """Parse a ``vk_``-prefixed API key. Returns ``{"prefix": str, "secret": bytes}``."""
    ...

def derive_api_key_keys(secret: bytes) -> dict[str, bytes]:
    """Derive wrapping and auth keys from an API-key secret.

    Returns ``{"wrapping_key", "auth_key"}``."""
    ...

def wrap_master_key(wrapping_key: bytes, master_key: bytes) -> bytes:
    """Wrap a master key for API-key storage. Returns ``nonce || ciphertext``."""
    ...

# ── Link-secret grants ───────────────────────────────────────────────────

def prepare_link_grant(
    item_key: bytes,
    file_key: bytes | None = None,
) -> dict[str, bytes | str | None]:
    """Prepare a link-secret grant for an item.

    Returns ``{wrapped_key, nonce, link_secret, claim_key, claim_ciphertext,
    claim_token_hash, file_wrapped_key}`` (last is ``None`` if no file key)."""
    ...

def decrypt_link_grant(
    claim_key: bytes,
    claim_ciphertext: bytes,
    wrapped_key: bytes,
    nonce: bytes,
    blob_data: bytes,
    grantor_id: str,
) -> dict[str, bytes | str | int]:
    """Decrypt a link-secret grant and return its SecretBlob fields."""
    ...

def unwrap_link_grant_key(
    claim_key: bytes,
    claim_ciphertext: bytes,
    wrapped_key: bytes,
    nonce: bytes,
) -> bytes:
    """Unwrap the item key from a link-secret grant without decrypting the blob."""
    ...

# ── Will payload ─────────────────────────────────────────────────────────

def prepare_will_payload(
    user_id: str,
    items: list[dict[str, bytes | str]],
    heir_pubkey: bytes,
) -> dict[str, bytes | dict[str, str]]:
    """Prepare a will payload for an heir with an account (X25519-wrapped).

    ``items`` is a list of ``{"item_id": str, "item_key": bytes}`` dicts.
    Returns ``{wrapped_items, encrypted_will_key, ephemeral_pubkey}``."""
    ...

def prepare_will_payload_mnemonic(
    user_id: str,
    items: list[dict[str, bytes | str]],
) -> dict[str, bytes | str | dict[str, str]]:
    """Prepare a will payload for an heir without an account (mnemonic fallback).

    Returns ``{wrapped_items, encrypted_will_key, lookup_key, mnemonic}``."""
    ...

# ── Input parsing ────────────────────────────────────────────────────────

def parse_drop_input(key: str, key2: str | None = None) -> dict[str, bytes | str]:
    """Parse drop input (URL, mnemonic, or UUID+key).

    Returns a dict with ``"type"`` (``"direct"`` or ``"mnemonic"``) and the
    relevant fields for that type."""
    ...

def parse_grant_url(url: str) -> dict[str, str]:
    """Parse a grant-accept URL. Returns ``{"grant_id", "claim_key_b64"}``."""
    ...
