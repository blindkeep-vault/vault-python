# BlindKeep Python SDK

Zero-knowledge crypto primitives (Rust/PyO3) and a full API client for Python.

Crypto operations run in Rust at native speed. The API client supports both sync and async via [httpx](https://www.python-httpx.org/).

## Quick example

```python
from blindkeep import Vault

# Login and store a secret
vault = Vault.login("user@example.com", "my passphrase")
vault.put("prod/db-password", "hunter2")

# Retrieve it
print(vault.get("prod/db-password"))

# List and delete
for label in vault.ls():
    print(label)
vault.rm("prod/db-password")
```

## Architecture

The SDK has three layers:

| Layer | Module | Description |
|-------|--------|-------------|
| **Crypto** | `blindkeep.blindkeep` | Native Rust functions exposed via PyO3 |
| **Client** | `blindkeep.client` | Thin HTTP wrappers for all API endpoints |
| **Vault** | `blindkeep.vault` | High-level helpers that combine crypto + client |

Most users should start with the [Vault](reference/vault.md) class. Use the [Client](reference/client.md) directly when you need fine-grained control. The [Crypto](reference/crypto.md) primitives are available for custom integrations.
