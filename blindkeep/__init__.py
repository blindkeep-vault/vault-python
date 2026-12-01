"""BlindKeep — zero-knowledge crypto primitives and API client for Python."""

# Re-export native Rust crypto functions
from blindkeep.blindkeep import (  # type: ignore[import]
    build_envelope,
    canonical_json_bytes,
    check_policy,
    decrypt,
    decrypt_auto,
    decrypt_blob,
    decrypt_drop_blob,
    decrypt_inline_envelope,
    decrypt_link_grant,
    decrypt_private_key,
    decrypt_private_key_from_master,
    derive_api_key_keys,
    derive_drop_lookup_key,
    derive_drop_wrapping_key,
    derive_key,
    derive_key_legacy,
    derive_recovery_keys,
    derive_subkey,
    derive_subkey_salted,
    encrypt_drop_blob,
    encrypt_v1,
    generate_bip39_mnemonic,
    generate_keypair,
    generate_random_key,
    leaf_hash,
    normalize_mnemonic,
    pad_plaintext,
    parse_api_key,
    parse_drop_input,
    parse_envelope_native,
    parse_grant_url,
    prepare_link_grant,
    prepare_login,
    prepare_password_change,
    prepare_registration,
    prepare_will_payload,
    prepare_will_payload_mnemonic,
    sha256,
    unpad_plaintext,
    unwrap_drop_key,
    unwrap_grant_key,
    unwrap_key,
    unwrap_key_v1,
    unwrap_link_grant_key,
    unwrap_master_key_from_encrypted,
    verify_inclusion,
    verify_notarization,
    wrap_drop_key,
    wrap_key_for_grant,
    wrap_key_for_recipient_v1,
    wrap_master_key,
    x25519_pubkey_from_privkey,
)

# Export API client classes
from blindkeep.client import AsyncVaultClient, VaultAPIError, VaultClient

# Export high-level helper
from blindkeep.vault import AsyncVault, Vault, VaultError

__all__ = [
    # Crypto primitives
    "derive_key",
    "derive_key_legacy",
    "derive_subkey",
    "derive_subkey_salted",
    "generate_keypair",
    "generate_random_key",
    "decrypt",
    "encrypt_v1",
    "decrypt_auto",
    "unwrap_key",
    "wrap_key_for_recipient_v1",
    "unwrap_key_v1",
    "x25519_pubkey_from_privkey",
    "wrap_key_for_grant",
    "unwrap_grant_key",
    "decrypt_private_key",
    "check_policy",
    "sha256",
    "verify_notarization",
    # Event log / Merkle
    "canonical_json_bytes",
    "leaf_hash",
    "verify_inclusion",
    # Padding
    "pad_plaintext",
    "unpad_plaintext",
    # Drops
    "generate_bip39_mnemonic",
    "normalize_mnemonic",
    "derive_drop_lookup_key",
    "derive_drop_wrapping_key",
    "wrap_drop_key",
    "unwrap_drop_key",
    "encrypt_drop_blob",
    "decrypt_drop_blob",
    # Account keys
    "prepare_registration",
    "prepare_login",
    "prepare_password_change",
    "unwrap_master_key_from_encrypted",
    "decrypt_private_key_from_master",
    "derive_recovery_keys",
    # Item blobs
    "decrypt_blob",
    "decrypt_inline_envelope",
    # API key helpers
    "parse_api_key",
    "derive_api_key_keys",
    "wrap_master_key",
    # Link-secret grants
    "prepare_link_grant",
    "decrypt_link_grant",
    "unwrap_link_grant_key",
    # Will payload
    "prepare_will_payload",
    "prepare_will_payload_mnemonic",
    # Input parsing
    "parse_drop_input",
    "parse_grant_url",
    # Client
    "VaultClient",
    "AsyncVaultClient",
    "VaultAPIError",
    # High-level helper
    "Vault",
    "AsyncVault",
    "VaultError",
]
