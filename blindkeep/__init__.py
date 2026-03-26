"""BlindKeep — zero-knowledge crypto primitives and API client for Python."""

# Re-export native Rust crypto functions
from blindkeep.blindkeep import (  # type: ignore[import]
    check_policy,
    decrypt,
    decrypt_auto,
    derive_key,
    derive_key_legacy,
    derive_subkey,
    derive_subkey_salted,
    encrypt,
    encrypt_v1,
    generate_keypair,
    generate_random_key,
    sha256,
    unwrap_key,
    unwrap_key_v1,
    verify_notarization,
    wrap_key_for_recipient,
    wrap_key_for_recipient_v1,
)

# Export API client classes
from blindkeep.client import AsyncVaultClient, VaultAPIError, VaultClient

__all__ = [
    # Crypto primitives
    "derive_key",
    "derive_key_legacy",
    "derive_subkey",
    "derive_subkey_salted",
    "generate_keypair",
    "generate_random_key",
    "encrypt",
    "decrypt",
    "encrypt_v1",
    "decrypt_auto",
    "wrap_key_for_recipient",
    "unwrap_key",
    "wrap_key_for_recipient_v1",
    "unwrap_key_v1",
    "check_policy",
    "sha256",
    "verify_notarization",
    # Client
    "VaultClient",
    "AsyncVaultClient",
    "VaultAPIError",
]
