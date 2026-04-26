# Getting Started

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

## Usage

### High-level: Vault

The `Vault` class handles all crypto and API calls for you:

```python
from blindkeep import Vault

# Login with email and passphrase
vault = Vault.login("user@example.com", "my passphrase")

# Store and retrieve secrets
vault.put("prod/db-password", "hunter2")
print(vault.get("prod/db-password"))

# Store and retrieve files
vault.put_file("deploy-key", "/path/to/key.pem")
filename, data = vault.get_file("deploy-key")

# Share with another user
vault.grant("prod/db-password", "colleague@example.com", max_views=5)

# Anonymous file drops
drop_id, mnemonic = vault.drop_file(b"secret data", filename="secret.txt")
filename, data = Vault.download_drop(mnemonic)
```

### Low-level: Crypto primitives

```python
import blindkeep

# Symmetric encryption (V1, with AAD context)
key = blindkeep.generate_random_key()
encrypted = blindkeep.encrypt_v1(key, b"hello world", b"example-aad")
plaintext = blindkeep.decrypt_auto(key, encrypted["ciphertext"], encrypted["nonce"], b"example-aad")

# Key derivation (Argon2id + HKDF)
master = blindkeep.derive_key("my password", b"sixteen-byte-sa!")
auth_key = blindkeep.derive_subkey(master, "auth")
enc_key = blindkeep.derive_subkey(master, "encryption")

# X25519 key wrapping (V1: key-bound HKDF + AAD)
keypair = blindkeep.generate_keypair()
wrapped = blindkeep.wrap_key_for_recipient_v1(key, keypair["public_key"])
unwrapped = blindkeep.unwrap_key_v1(
    keypair["private_key"],
    wrapped["ephemeral_pubkey"],
    wrapped["wrapped_key"],
    wrapped["nonce"],
    keypair["public_key"],
)
```

### API key authentication

```python
from blindkeep import Vault

vault = Vault.from_api_key("vk_abc123_encodedSecret")
print(vault.get("prod/db-password"))
```

### Async usage

```python
from blindkeep import AsyncVault

async def main():
    vault = await AsyncVault.login("user@example.com", "my passphrase")
    await vault.put("key", "value")
    print(await vault.get("key"))
    await vault.close()
```

## Error handling

```python
from blindkeep import Vault, VaultError, VaultAPIError

try:
    vault = Vault.login("user@example.com", "wrong password")
except VaultAPIError as e:
    print(e.status_code)  # 401
    print(e.detail)

try:
    vault.get("nonexistent")
except VaultError as e:
    print(e)  # "Secret 'nonexistent' not found"
```
