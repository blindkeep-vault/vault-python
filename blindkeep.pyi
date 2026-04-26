"""Type stubs for the ``blindkeep`` native (PyO3/Rust) crypto module."""

# ── Key derivation ───────────────────────────────────────────────────────

def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a master key from a password using Argon2id.

    Args:
        password: User passphrase.
        salt: Random 16-byte salt.

    Returns:
        32-byte master key.

    Raises:
        ValueError: If Argon2id derivation fails.
    """
    ...

def derive_key_legacy(password: str, salt: bytes) -> bytes:
    """Derive a master key using the legacy Argon2id parameters.

    Args:
        password: User passphrase.
        salt: Random salt.

    Returns:
        32-byte master key.

    Raises:
        ValueError: If Argon2id derivation fails.
    """
    ...

def derive_subkey(master_key: bytes, info: str) -> bytes:
    """Derive a subkey from a master key via HKDF-SHA256.

    Args:
        master_key: 32-byte master key.
        info: Context string (e.g. ``"auth"``, ``"vault-enc"``).

    Returns:
        32-byte subkey.

    Raises:
        ValueError: If *master_key* is not 32 bytes.
    """
    ...

def derive_subkey_salted(master_key: bytes, salt: bytes, info: str) -> bytes:
    """Derive a subkey from a master key via HKDF-SHA256 with an explicit salt.

    Args:
        master_key: 32-byte master key.
        salt: HKDF salt.
        info: Context string.

    Returns:
        32-byte subkey.

    Raises:
        ValueError: If *master_key* is not 32 bytes.
    """
    ...

# ── Key generation ───────────────────────────────────────────────────────

def generate_keypair() -> dict[str, bytes]:
    """Generate an X25519 keypair using OS randomness.

    Returns:
        Dict with ``"private_key"`` (32 bytes) and ``"public_key"`` (32 bytes).
    """
    ...

def generate_random_key() -> bytes:
    """Generate a random 32-byte symmetric key using OS randomness.

    Returns:
        32-byte key.
    """
    ...

# ── Symmetric encryption (XChaCha20-Poly1305) ───────────────────────────

def decrypt(key: bytes, ciphertext: bytes, nonce: bytes) -> bytes:
    """Decrypt ciphertext with XChaCha20-Poly1305 (V0, no AAD).

    Args:
        key: 32-byte symmetric key.
        ciphertext: Encrypted data.
        nonce: 24-byte nonce.

    Returns:
        Decrypted plaintext.

    Raises:
        ValueError: If *key* is not 32 bytes or decryption fails.
    """
    ...

def encrypt_v1(key: bytes, plaintext: bytes, aad: bytes) -> dict[str, bytes]:
    """Encrypt plaintext with XChaCha20-Poly1305 and additional authenticated data (V1).

    Args:
        key: 32-byte symmetric key.
        plaintext: Data to encrypt.
        aad: Additional authenticated data (e.g. ``b"item:<user_id>"``).

    Returns:
        Dict with ``"ciphertext"`` and ``"nonce"`` (24 bytes).

    Raises:
        ValueError: If *key* is not 32 bytes.
    """
    ...

def decrypt_auto(key: bytes, ciphertext: bytes, nonce: bytes, aad: bytes) -> bytes:
    """Decrypt ciphertext, auto-detecting V0 or V1 format.

    Tries V1 (with AAD) first, falls back to V0 (no AAD).

    Args:
        key: 32-byte symmetric key.
        ciphertext: Encrypted data.
        nonce: 24-byte nonce.
        aad: Additional authenticated data (used for V1 attempt).

    Returns:
        Decrypted plaintext.

    Raises:
        ValueError: If *key* is not 32 bytes or decryption fails.
    """
    ...

# ── Asymmetric key wrapping (X25519 + XChaCha20-Poly1305) ───────────────

def unwrap_key(privkey: bytes, ephemeral_pub: bytes, wrapped: bytes, nonce: bytes) -> bytes:
    """Unwrap a legacy V0-wrapped key using the recipient's X25519 private key.

    The matching V0 wrap helper was removed in #178; this function stays so
    legacy ``api_key_grants`` rows with ``format_version = 0`` (and any
    other V0-tagged blobs) remain readable. New code must wrap with
    :func:`wrap_key_for_recipient_v1` and unwrap with :func:`unwrap_key_v1`.

    Args:
        privkey: Recipient's 32-byte X25519 private key.
        ephemeral_pub: Sender's 32-byte ephemeral public key.
        wrapped: Wrapped key ciphertext.
        nonce: 24-byte nonce.

    Returns:
        32-byte unwrapped key.

    Raises:
        ValueError: If key sizes are wrong or unwrapping fails.
    """
    ...

def wrap_key_for_recipient_v1(item_key: bytes, recipient_pubkey: bytes) -> dict[str, bytes]:
    """Wrap an item key for a recipient using X25519 key agreement (V1, with AAD).

    Args:
        item_key: 32-byte key to wrap.
        recipient_pubkey: Recipient's 32-byte X25519 public key.

    Returns:
        Dict with ``"wrapped_key"``, ``"ephemeral_pubkey"`` (32 bytes),
        and ``"nonce"`` (24 bytes).

    Raises:
        ValueError: If either key is not 32 bytes.
    """
    ...

def unwrap_key_v1(privkey: bytes, ephemeral_pub: bytes, wrapped: bytes, nonce: bytes, recipient_pubkey: bytes) -> bytes:
    """Unwrap a key wrapped with :func:`wrap_key_for_recipient_v1` (V1, with AAD).

    Args:
        privkey: Recipient's 32-byte X25519 private key.
        ephemeral_pub: Sender's 32-byte ephemeral public key.
        wrapped: Wrapped key ciphertext.
        nonce: 24-byte nonce.
        recipient_pubkey: Recipient's 32-byte public key (used as AAD).

    Returns:
        32-byte unwrapped key.

    Raises:
        ValueError: If key sizes are wrong or unwrapping fails.
    """
    ...

def x25519_pubkey_from_privkey(privkey: bytes) -> bytes:
    """Derive the X25519 public key from a 32-byte private scalar.

    Used by scoped api-key consumers (vault-cli, vault-python) to
    reconstruct the recipient pubkey :func:`unwrap_key_v1` needs to
    rebuild the V1 HKDF salt and AAD, without an extra round-trip to
    fetch it from the server.

    Args:
        privkey: 32-byte X25519 private key.

    Returns:
        32-byte X25519 public key (``privkey * basepoint``).

    Raises:
        ValueError: If *privkey* is not 32 bytes.
    """
    ...

def wrap_key_for_grant(item_key: bytes, recipient_pubkey: bytes) -> dict[str, bytes]:
    """Wrap an item key for a grant (nonce||ciphertext format).

    Args:
        item_key: 32-byte key to wrap.
        recipient_pubkey: Recipient's 32-byte X25519 public key.

    Returns:
        Dict with ``"grant_wrapped_key"`` (nonce + ciphertext) and
        ``"ephemeral_pubkey"`` (32 bytes).

    Raises:
        ValueError: If either key is not 32 bytes.
    """
    ...

def unwrap_grant_key(privkey: bytes, ephemeral_pub: bytes, grant_wrapped_key: bytes, recipient_pubkey: bytes) -> bytes:
    """Unwrap a grant-wrapped key.

    Args:
        privkey: Recipient's 32-byte X25519 private key.
        ephemeral_pub: Sender's 32-byte ephemeral public key.
        grant_wrapped_key: Grant-format wrapped key (nonce + ciphertext).
        recipient_pubkey: Recipient's 32-byte public key.

    Returns:
        32-byte unwrapped item key.

    Raises:
        ValueError: If key sizes are wrong or unwrapping fails.
    """
    ...

# ── Private key handling ─────────────────────────────────────────────────

def decrypt_private_key(enc_key: bytes, encrypted_private_key: bytes) -> bytes:
    """Decrypt a user's X25519 private key from its stored format.

    Args:
        enc_key: 32-byte encryption subkey.
        encrypted_private_key: Encrypted private key (nonce || ciphertext).

    Returns:
        32-byte X25519 private key.

    Raises:
        ValueError: If *enc_key* is not 32 bytes or decryption fails.
    """
    ...

# ── Policy ───────────────────────────────────────────────────────────────

def check_policy(policy_json: str, view_count: int, operation: str) -> bool:
    """Evaluate a grant access policy.

    Args:
        policy_json: JSON-serialised policy object.
        view_count: Current number of views on the grant.
        operation: Operation to check (e.g. ``"view"``, ``"download"``).

    Returns:
        ``True`` if the operation is allowed by the policy.

    Raises:
        ValueError: If *policy_json* is not valid JSON.
    """
    ...

# ── Hashing ──────────────────────────────────────────────────────────────

def sha256(data: bytes) -> bytes:
    """Compute a SHA-256 hash.

    Args:
        data: Input bytes.

    Returns:
        32-byte digest.
    """
    ...

# ── Notarization ─────────────────────────────────────────────────────────

def verify_notarization(pubkey: bytes, content_hash: bytes, timestamp_millis: int, tree_root: bytes, signature: bytes, blob_hash: bytes | None = None) -> bool:
    """Verify a notarization signature.

    Args:
        pubkey: 32-byte Ed25519 notary public key.
        content_hash: 32-byte SHA-256 content hash.
        timestamp_millis: Notarization timestamp in milliseconds since epoch.
        tree_root: 32-byte Merkle tree root.
        signature: 64-byte Ed25519 signature.
        blob_hash: Optional 32-byte blob hash.

    Returns:
        ``True`` if the signature is valid.

    Raises:
        ValueError: If key/hash sizes are incorrect.
    """
    ...

# ── Padding ──────────────────────────────────────────────────────────────

def pad_plaintext(data: bytes) -> bytes:
    """Pad data to the next power-of-2 bucket size.

    This hides the exact size of the plaintext from the server.

    Args:
        data: Input bytes.

    Returns:
        Padded bytes (length is a power of 2, minimum 256).
    """
    ...

def unpad_plaintext(data: bytes) -> bytes:
    """Remove padding added by :func:`pad_plaintext`.

    Args:
        data: Padded bytes.

    Returns:
        Original unpadded data.
    """
    ...

# ── Drops (anonymous file sharing) ──────────────────────────────────────

def generate_bip39_mnemonic() -> str:
    """Generate a random 12-word BIP39 mnemonic.

    Returns:
        Space-separated mnemonic phrase.
    """
    ...

def normalize_mnemonic(mnemonic: str) -> str:
    """Normalize a BIP39 mnemonic (lowercase, single spaces).

    Args:
        mnemonic: Mnemonic phrase to normalize.

    Returns:
        Normalized mnemonic.
    """
    ...

def derive_drop_lookup_key(mnemonic: str) -> str:
    """Derive a drop lookup key from a BIP39 mnemonic.

    The lookup key is used to find drops on the server without
    revealing the mnemonic.

    Args:
        mnemonic: Normalized BIP39 mnemonic.

    Returns:
        Hex-encoded lookup key.
    """
    ...

def derive_drop_wrapping_key(mnemonic: str, version: int) -> bytes:
    """Derive a drop wrapping key from a BIP39 mnemonic.

    Args:
        mnemonic: Normalized BIP39 mnemonic.
        version: Key derivation version (currently ``2``).

    Returns:
        32-byte wrapping key.
    """
    ...

def wrap_drop_key(wrapping_key: bytes, drop_key: bytes) -> bytes:
    """Wrap a drop encryption key.

    Args:
        wrapping_key: 32-byte wrapping key from :func:`derive_drop_wrapping_key`.
        drop_key: 32-byte drop encryption key.

    Returns:
        Wrapped key bytes (nonce + ciphertext).

    Raises:
        ValueError: If either key is not 32 bytes.
    """
    ...

def unwrap_drop_key(wrapping_key: bytes, wrapped: bytes) -> bytes:
    """Unwrap a drop encryption key.

    Args:
        wrapping_key: 32-byte wrapping key from :func:`derive_drop_wrapping_key`.
        wrapped: Wrapped key bytes from :func:`wrap_drop_key`.

    Returns:
        32-byte drop encryption key.

    Raises:
        ValueError: If *wrapping_key* is not 32 bytes or unwrapping fails.
    """
    ...

# ── API key helpers ──────────────────────────────────────────────────────

def parse_api_key(raw_key: str) -> dict[str, str | bytes]:
    """Parse a ``vk_``-prefixed API key string.

    Args:
        raw_key: Full API key (e.g. ``"vk_abc123_encodedSecret"``).

    Returns:
        Dict with ``"prefix"`` (str) and ``"secret"`` (bytes, 32 bytes).

    Raises:
        ValueError: If the key format is invalid.
    """
    ...

def derive_api_key_keys(secret: bytes) -> dict[str, bytes]:
    """Derive wrapping and auth keys from an API key secret.

    Args:
        secret: 32-byte secret from :func:`parse_api_key`.

    Returns:
        Dict with ``"wrapping_key"`` (32 bytes) and ``"auth_key"`` (32 bytes).

    Raises:
        ValueError: If *secret* is not 32 bytes.
    """
    ...

def wrap_master_key(wrapping_key: bytes, master_key: bytes) -> bytes:
    """Wrap a master key with a wrapping key (for API key storage).

    Args:
        wrapping_key: 32-byte wrapping key.
        master_key: 32-byte master key to wrap.

    Returns:
        Wrapped master key bytes (nonce + ciphertext).

    Raises:
        ValueError: If either key is not 32 bytes.
    """
    ...
