#!/usr/bin/env python3
"""Example: high-level Vault helper — register, store, retrieve, share, drop.

Requires a running BlindKeep server (docker compose up -d).

    cd vault-python
    source .venv/bin/activate
    maturin develop
    python examples/vault_example.py
"""

import os
import secrets
from pathlib import Path

from blindkeep import Vault

API_URL = os.environ.get("VAULT_API_URL", "http://localhost:3000")


def main():
    email = f"demo-{secrets.token_hex(4)}@example.com"
    password = "correct horse battery staple"

    # ── Register ──────────────────────────────────────────────────────
    print(f"Registering {email}...")
    with Vault.register(email, password, base_url=API_URL) as vault:
        print(f"Registered as {vault.user_id}")

        # ── Store and retrieve secrets ────────────────────────────────
        vault.put("prod/db-password", "hunter2")
        vault.put("prod/api-key", "sk-abc123")
        vault.put("staging/db-password", "devpass")
        print("Stored 3 secrets")

        value = vault.get("prod/db-password")
        print(f"Retrieved: prod/db-password = {value}")
        assert value == "hunter2"

        # ── List secrets ──────────────────────────────────────────────
        all_labels = vault.ls()
        print(f"All secrets: {all_labels}")

        prod_labels = vault.ls(prefix="prod/")
        print(f"Prod secrets: {prod_labels}")

        # ── Delete a secret ───────────────────────────────────────────
        vault.rm("staging/db-password")
        print("Deleted staging/db-password")
        assert len(vault.ls()) == 2

        # ── Env file management ───────────────────────────────────────
        env_content = "DB_HOST=localhost\nDB_PORT=5432\nDB_PASS=hunter2\n"
        vault.env_push("prod/env", env_content)
        print("Pushed .env file")

        pulled = vault.env_pull("prod/env")
        assert pulled == env_content

        env_vars = vault.env_dict("prod/env")
        print(f"Parsed env: {env_vars}")
        assert env_vars["DB_PASS"] == "hunter2"

        # ── Anonymous file drop ───────────────────────────────────────
        drop_id, mnemonic = Vault.drop_file_anonymous(
            b"Secret document contents here",
            filename="secret.txt",
            base_url=API_URL,
        )
        print(f"\nDrop created: {drop_id}")
        print(f"Passphrase: {mnemonic}")

        filename, data = Vault.download_drop(mnemonic, base_url=API_URL)
        print(f"Downloaded: {filename} ({len(data)} bytes)")
        assert data == b"Secret document contents here"

        print("\nAll operations completed successfully.")


if __name__ == "__main__":
    main()
