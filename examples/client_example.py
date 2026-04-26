#!/usr/bin/env python3
"""Example: register, store an encrypted item, and share it via grant.

Requires a running BlindKeep server (docker compose up -d).

    cd vault-python
    source .venv/bin/activate
    maturin develop
    python examples/client_example.py
"""

import os
import secrets

import blindkeep
from blindkeep import VaultClient

API_URL = os.environ.get("VAULT_API_URL", "http://localhost:3000")


def main():
    with VaultClient(base_url=API_URL) as client:
        # ── Register ──────────────────────────────────────────────────
        email = f"demo-{secrets.token_hex(4)}@example.com"
        password = "correct horse battery staple"
        salt = secrets.token_bytes(16)

        # Derive keys client-side (zero-knowledge: server never sees password)
        master_key = blindkeep.derive_key(password, salt)
        auth_subkey = blindkeep.derive_subkey(master_key, "auth")
        enc_subkey = blindkeep.derive_subkey(master_key, "encryption")

        # Generate X25519 keypair
        keypair = blindkeep.generate_keypair()

        # Encrypt private key with encryption subkey (V1, empty AAD at registration —
        # user_id is unknown until the server assigns it).
        enc_privkey = blindkeep.encrypt_v1(enc_subkey, keypair["private_key"], b"privkey")
        enc_master = blindkeep.encrypt_v1(enc_subkey, master_key, b"")

        auth_resp = client.register(
            email=email,
            auth_key=auth_subkey.hex(),
            public_key=list(keypair["public_key"]),
            encrypted_private_key=list(enc_privkey["ciphertext"] + enc_privkey["nonce"]),
            client_salt=list(salt),
            encrypted_master_key=list(enc_master["ciphertext"] + enc_master["nonce"]),
        )
        print(f"Registered: {email}")
        print(f"User ID:    {auth_resp['user_id']}")

        # ── Store encrypted item ──────────────────────────────────────
        item_key = blindkeep.generate_random_key()
        plaintext = b"my secret password: hunter2"
        item_aad = f"item:{auth_resp['user_id']}".encode()
        encrypted = blindkeep.encrypt_v1(item_key, plaintext, item_aad)

        # Wrap item key with user's public key (V1 key-bound HKDF + AAD)
        wrapped = blindkeep.wrap_key_for_recipient_v1(item_key, keypair["public_key"])

        # Get presigned upload URL and upload blob
        upload = client.get_upload_url(size_bytes=len(encrypted["ciphertext"]))
        client.upload_blob(upload["upload_url"], encrypted["ciphertext"])

        item = client.create_item(
            wrapped_key=list(wrapped["wrapped_key"]),
            nonce=list(encrypted["nonce"]),
            s3_key=upload["s3_key"],
            size_bytes=len(encrypted["ciphertext"]),
        )
        print(f"Item stored: {item['id']}")

        # ── List items ────────────────────────────────────────────────
        items = client.list_items()
        print(f"Items in vault: {len(items)}")

        # ── Download and decrypt ──────────────────────────────────────
        blob = client.get_item_blob(item["id"])
        recovered_key = blindkeep.unwrap_key_v1(
            keypair["private_key"],
            bytes(wrapped["ephemeral_pubkey"]),
            bytes(wrapped["wrapped_key"]),
            bytes(wrapped["nonce"]),
            keypair["public_key"],
        )
        decrypted = blindkeep.decrypt_auto(recovered_key, blob, bytes(encrypted["nonce"]), item_aad)
        print(f"Decrypted:  {decrypted.decode()}")
        assert decrypted == plaintext

        # ── Get server config ─────────────────────────────────────────
        config = client.get_config()
        print(f"Server config: max_drop_size={config.get('max_drop_size_bytes', '?')}")

        print("\nAll operations completed successfully.")


if __name__ == "__main__":
    main()
