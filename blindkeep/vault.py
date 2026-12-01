"""High-level Vault helper — CLI-like convenience methods for Python.

Usage::

    from blindkeep import Vault

    # Login
    vault = Vault.login("user@example.com", "my passphrase")

    # Store and retrieve secrets
    vault.put("prod/db-password", "hunter2")
    print(vault.get("prod/db-password"))

    # List and delete
    for label in vault.ls():
        print(label)
    vault.rm("prod/db-password")

    # Anonymous file drop
    drop_id, mnemonic = vault.drop_file(b"secret data", filename="secret.txt")
    filename, data = Vault.download_drop(mnemonic)

    # Share with another user
    vault.grant("prod/db-password", "colleague@example.com")
"""

import base64
import json
import logging
import os
from pathlib import Path
from typing import Any

import blindkeep as _crypto
from blindkeep.client import VaultClient, VaultAPIError, DEFAULT_API_URL

_logger = logging.getLogger(__name__)


class VaultError(Exception):
    """Raised by high-level Vault operations."""


class Vault:
    """High-level, zero-knowledge vault client.

    Wraps :class:`VaultClient` and the Rust crypto primitives so callers
    never need to derive keys, pad, wrap, or build envelopes manually.
    """

    def __init__(
        self,
        client: VaultClient,
        *,
        user_id: str,
        email: str,
        master_key: bytes,
        enc_key: bytes,
        private_key: bytes | None = None,
        public_key: bytes | None = None,
        _scoped: bool = False,
        _api_privkey: bytes | None = None,
        _api_key_id: str | None = None,
    ) -> None:
        self._client = client
        self.user_id = user_id
        self.email = email
        self._master_key = master_key
        self._enc_key = enc_key
        self._private_key = private_key
        self._public_key = public_key
        self._scoped = _scoped
        self._api_privkey = _api_privkey
        self._api_key_id = _api_key_id

    # ── Construction ─────────────────────────────────────────────────────

    @classmethod
    def login(
        cls,
        email: str,
        password: str,
        base_url: str = DEFAULT_API_URL,
    ) -> "Vault":
        """Log in with *email* and *password*, returning an unlocked Vault.

        Args:
            email: Account email address.
            password: Account passphrase.
            base_url: API base URL.

        Returns:
            An authenticated :class:`Vault` instance with decrypted keys.

        Raises:
            VaultAPIError: If authentication fails.
        """
        client = VaultClient(base_url=base_url)

        # 1. Fetch client salt
        params = client.client_params(email)
        salt = bytes(params["client_salt"])

        # 2. Derive password key and auth key (vault-core, as every client)
        login = _crypto.prepare_login(password, salt)
        password_key = login["password_key"]

        # 3. Authenticate
        auth = client.login(email, login["auth_key_hex"])
        user_id = auth["user_id"]

        # 4. Fetch profile to get encrypted master key and keypair
        profile = client.me()
        encrypted_master_key = bytes(profile["encrypted_master_key"] or [])
        encrypted_private_key = bytes(profile["encrypted_private_key"])
        public_key = bytes(profile["public_key"])

        # 5. Unwrap master key
        master_key = _unwrap_master_key(password_key, encrypted_master_key, user_id)

        # 6. Derive encryption subkey
        enc_key = _crypto.derive_subkey(master_key, "vault-enc")

        # 7. Decrypt private key
        private_key = _decrypt_private_key(master_key, encrypted_private_key, user_id)

        return cls(
            client,
            user_id=user_id,
            email=email,
            master_key=master_key,
            enc_key=enc_key,
            private_key=private_key,
            public_key=public_key,
        )

    @classmethod
    def register(
        cls,
        email: str,
        password: str,
        base_url: str = DEFAULT_API_URL,
    ) -> "Vault":
        """Create a new account and return an unlocked Vault.

        Args:
            email: Email address for the new account.
            password: Passphrase for the new account.
            base_url: API base URL.

        Returns:
            An authenticated :class:`Vault` instance.

        Raises:
            VaultAPIError: If registration fails (e.g., email already taken).
        """
        client = VaultClient(base_url=base_url)

        # vault-core writes the same key material as vault-ui, so the
        # account unlocks in every client.
        reg = _crypto.prepare_registration(password)

        auth = client.register(
            email=email,
            auth_key=reg["auth_key_hex"],
            public_key=list(reg["public_key"]),
            encrypted_private_key=list(reg["encrypted_private_key"]),
            client_salt=list(reg["client_salt"]),
            encrypted_master_key=list(reg["encrypted_master_key"]),
        )

        master_key = reg["master_key"]
        return cls(
            client,
            user_id=auth["user_id"],
            email=email,
            master_key=master_key,
            enc_key=_crypto.derive_subkey(master_key, "vault-enc"),
            private_key=reg["private_key"],
            public_key=reg["public_key"],
        )

    @classmethod
    def from_api_key(
        cls,
        api_key: str,
        base_url: str = DEFAULT_API_URL,
    ) -> "Vault":
        """Authenticate with a ``vk_``-prefixed API key.

        Args:
            api_key: Full API key string (e.g., ``"vk_abc123_...encodedSecret"``).
            base_url: API base URL.

        Returns:
            An authenticated :class:`Vault` instance. Scoped keys yield a
            vault limited to granted items only.

        Raises:
            VaultAPIError: If the key is invalid or revoked.
            ValueError: If the key format is malformed.
        """
        client = VaultClient(base_url=base_url)

        prefix, secret = _parse_api_key(api_key)
        wrapping_key, auth_key = _derive_api_key_keys(secret)

        import httpx

        resp = httpx.post(
            f"{base_url.rstrip('/')}/auth/api-key",
            json={"key_prefix": prefix, "auth_key": auth_key.hex()},
            timeout=60.0,
        )
        if resp.status_code >= 400:
            raise VaultAPIError(resp.status_code, resp.text)
        body = resp.json()
        client.token = body["token"]

        user_id = body.get("user_id", "")
        email = body.get("email", "")

        wrapped_master_key = bytes(body.get("wrapped_master_key") or [])
        has_public_key = body.get("public_key") is not None

        if has_public_key and not wrapped_master_key:
            # Scoped API key: has its own X25519 keypair
            encrypted_private_key = bytes(body.get("encrypted_private_key") or [])
            api_privkey = _unwrap_symmetric(wrapping_key, encrypted_private_key)
            api_key_id = body.get("api_key_id", "")
            return cls(
                client,
                user_id=user_id,
                email=email,
                master_key=b"\x00" * 32,
                enc_key=b"\x00" * 32,
                public_key=bytes(body["public_key"]),
                _scoped=True,
                _api_privkey=api_privkey,
                _api_key_id=api_key_id,
            )

        master_key = _unwrap_symmetric(wrapping_key, wrapped_master_key)
        enc_key = _crypto.derive_subkey(master_key, "vault-enc")

        return cls(
            client,
            user_id=user_id,
            email=email,
            master_key=master_key,
            enc_key=enc_key,
        )

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self._client.close()

    def __enter__(self) -> "Vault":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ── Secrets (text) ───────────────────────────────────────────────────

    def _encrypt_and_wrap(self, item_key: bytes, plaintext: bytes) -> tuple[str, list, list]:
        """Encrypt plaintext with item_key and wrap the item_key with the user's enc_key.

        Returns:
            (blob_b64, wrapped_key_list, nonce_list) ready for create_item().
        """
        blob_aad = f"item:{self.user_id}".encode()
        enc_blob = _crypto.encrypt_v1(item_key, plaintext, blob_aad)
        blob_data = b"\x01" + enc_blob["nonce"] + enc_blob["ciphertext"]
        blob_b64 = base64.b64encode(blob_data).decode()

        wrap_aad = f"wrap:{self.user_id}".encode()
        wrapped = _crypto.encrypt_v1(self._enc_key, item_key, wrap_aad)

        return blob_b64, list(wrapped["ciphertext"]), list(wrapped["nonce"])

    def put(self, label: str, value: str) -> str:
        """Store a text secret. Returns the item ID.

        Args:
            label: Human-readable label (used as lookup key).
            value: The secret text to store.

        Returns:
            The newly created item ID.

        Raises:
            VaultError: If called on a scoped API key session.
        """
        if self._scoped:
            raise VaultError("Scoped API keys cannot create items")
        blob_json = json.dumps({"name": label, "content": value}).encode()
        padded = _pad_plaintext(blob_json)

        item_key = _crypto.generate_random_key()
        blob_b64, wrapped_key, nonce = self._encrypt_and_wrap(item_key, padded)

        item = self._client.create_item(
            wrapped_key=wrapped_key,
            nonce=nonce,
            encrypted_blob=blob_b64,
            item_type="encrypted",
        )
        return item["id"]

    def get(self, label: str) -> str:
        """Retrieve a text secret by label.

        Args:
            label: Label of the secret to retrieve.

        Returns:
            The decrypted secret value.

        Raises:
            VaultError: If no secret with *label* exists.
        """
        item_id, blob = self._find_item(label)
        value = blob.get("content") or blob.get("value") or ""
        return value

    def ls(self, prefix: str | None = None) -> list[str]:
        """List secret labels, optionally filtered by *prefix*.

        Args:
            prefix: If given, only return labels starting with this string.

        Returns:
            List of label strings.
        """
        result = []
        for _item_id, blob in self._decrypt_all_items():
            name = blob.get("name") or blob.get("label") or "Untitled"
            if prefix is None or name.startswith(prefix):
                result.append(name)
        return result

    def rm(self, label: str) -> None:
        """Delete a secret by label.

        Args:
            label: Label of the secret to delete.

        Raises:
            VaultError: If no secret with *label* exists.
        """
        item_id, _ = self._find_item(label)
        self._client.delete_item(item_id)

    # ── Files ────────────────────────────────────────────────────────────

    def put_file(self, label: str, path_or_data: str | Path | bytes, filename: str | None = None) -> str:
        """Store an encrypted file. Returns the item ID.

        Args:
            label: Human-readable label for the file item.
            path_or_data: File path, :class:`~pathlib.Path`, or raw bytes.
            filename: Override filename (defaults to the file's basename or
                ``"file"`` for raw bytes).

        Returns:
            The newly created item ID.

        Raises:
            FileNotFoundError: If *path_or_data* is a path that does not exist.
        """
        if isinstance(path_or_data, (str, Path)):
            p = Path(path_or_data)
            file_data = p.read_bytes()
            filename = filename or p.name
        else:
            file_data = path_or_data
            filename = filename or "file"

        # Generate keys
        item_key = _crypto.generate_random_key()
        file_key = _crypto.generate_random_key()

        # Encrypt file blob with its own key
        envelope = _build_envelope(filename, file_data)
        padded = _pad_plaintext(envelope)
        blob_aad = f"item:{self.user_id}".encode()
        enc_file = _crypto.encrypt_v1(file_key, padded, blob_aad)
        file_blob = b"\x01" + enc_file["nonce"] + enc_file["ciphertext"]

        # Upload file blob
        upload = self._client.get_upload_url(size_bytes=len(file_blob))
        self._client.upload_blob(upload["upload_url"], file_blob)

        # Wrap file key inside the metadata envelope
        file_key_enc = _crypto.encrypt_v1(item_key, file_key, f"filekey:{self.user_id}".encode())

        # Build metadata SecretBlob and wrap the item key
        meta = {
            "name": label,
            "item_type": "document",
            "filename": filename,
            "file_size": len(file_data),
            "file_wrapped_key": list(file_key_enc["ciphertext"]),
            "file_nonce": list(file_key_enc["nonce"]),
        }
        meta_json = json.dumps(meta).encode()
        padded_meta = _pad_plaintext(meta_json)
        blob_b64, wrapped_key, nonce = self._encrypt_and_wrap(item_key, padded_meta)

        item = self._client.create_item(
            wrapped_key=wrapped_key,
            nonce=nonce,
            encrypted_blob=blob_b64,
            item_type="encrypted",
            s3_key=upload["s3_key"],
            size_bytes=len(file_blob),
            file_blob_key=upload["s3_key"],
        )
        return item["id"]

    def get_file(self, label: str, output: str | Path | None = None) -> tuple[str, bytes]:
        """Retrieve an encrypted file. Returns ``(filename, data)``.

        Args:
            label: Label of the file item.
            output: If given, write the decrypted file to this path.

        Returns:
            A ``(filename, data)`` tuple with the original filename and raw
            bytes.

        Raises:
            VaultError: If *label* is not found or is not a file item.
        """
        item_id, blob = self._find_item(label)
        if _DROP_DATA in blob:
            # A claimed drop or inbox item carries the file itself (#331).
            if output:
                Path(output).write_bytes(blob[_DROP_DATA])
            return blob["filename"], blob[_DROP_DATA]
        if not blob.get("filename"):
            raise VaultError(f"'{label}' is not a file item")

        # Unwrap file key from metadata
        file_wrapped_key = bytes(blob["file_wrapped_key"])
        file_nonce = bytes(blob["file_nonce"])
        item_key = self._unwrap_item_key_for(item_id)
        file_key = _crypto.decrypt_auto(
            item_key,
            file_wrapped_key,
            file_nonce,
            f"filekey:{self.user_id}".encode(),
        )

        # Download and decrypt file blob
        raw = self._client.get_item_blob(item_id)
        file_blob = base64.b64decode(raw) if _looks_base64(raw) else raw
        plaintext = _decrypt_blob(file_blob, file_key, self.user_id)
        filename, file_data = _parse_envelope(plaintext)

        if output:
            Path(output).write_bytes(file_data)
        return filename, file_data

    # ── Grants (sharing) ─────────────────────────────────────────────────

    def grant(
        self,
        label: str,
        to_email: str,
        *,
        max_views: int | None = None,
        expires: str | None = None,
        read_only: bool = False,
    ) -> str:
        """Share a secret with another user. Returns the grant ID.

        Args:
            label: Label of the secret to share.
            to_email: Recipient's email address.
            max_views: Optional maximum number of times the grant can be
                accessed.
            expires: Optional expiry duration (e.g., ``"24h"``, ``"7d"``,
                ``"1y"``).
            read_only: If ``True``, restrict the grant to view-only access.

        Returns:
            The grant ID.

        Raises:
            VaultError: If *label* is not found or the recipient has an
                invalid public key.
        """
        item_id, _ = self._find_item(label)
        item_key = self._unwrap_item_key_for(item_id)

        # Look up recipient public key
        pk_resp = self._client.get_public_key(to_email)
        recipient_pubkey = bytes(pk_resp["public_key"])
        if len(recipient_pubkey) != 32:
            raise VaultError(f"Recipient {to_email} has invalid public key")

        # Wrap item key for recipient (grant format: nonce||ciphertext)
        wrapped = _crypto.wrap_key_for_grant(item_key, recipient_pubkey)
        grant_wrapped_key = list(wrapped["grant_wrapped_key"])

        # Build policy
        allowed_ops = ["view"] if read_only else ["view", "download"]
        policy: dict[str, Any] = {
            "allowed_ops": allowed_ops,
            "notify_on_access": False,
        }
        if max_views is not None:
            policy["max_views"] = max_views
        if expires is not None:
            policy["expires_at"] = _parse_expires(expires)

        grant = self._client.create_grant(
            grantee_email=to_email,
            wrapped_key=grant_wrapped_key,
            ephemeral_pubkey=list(wrapped["ephemeral_pubkey"]),
            policy=policy,
            item_id=item_id,
        )
        return grant["id"]

    def grant_link(
        self,
        label: str,
        *,
        to_email: str | None = None,
        max_views: int | None = None,
        expires: str | None = None,
        read_only: bool = False,
    ) -> tuple[str, str]:
        """Share a secret via link (no recipient account required).

        Returns ``(grant_id, share_url)``.

        Args:
            label: Label of the secret to share.
            to_email: Optional recipient email for notification.
            max_views: Optional maximum number of accesses.
            expires: Optional expiry duration (e.g., ``"24h"``, ``"7d"``).
            read_only: If ``True``, restrict to view-only access.

        Returns:
            A ``(grant_id, share_url)`` tuple.
        """
        item_id, _ = self._find_item(label)
        item_key = self._unwrap_item_key_for(item_id)

        # Check for file key
        item = self._client.get_item(item_id)
        file_key = None
        if item.get("file_blob_key"):
            file_wk = bytes(item["file_wrapped_key"])
            file_nonce = bytes(item["file_nonce"])
            wrap_aad = f"wrap:{self.user_id}".encode()
            file_key = _crypto.decrypt_auto(self._enc_key, file_wk, file_nonce, wrap_aad)

        lg = _crypto.prepare_link_grant(item_key, file_key)

        # Build policy
        allowed_ops = ["view"] if read_only else ["view", "download"]
        policy: dict[str, Any] = {
            "allowed_ops": allowed_ops,
            "notify_on_access": False,
        }
        if max_views is not None:
            policy["max_views"] = max_views
        if expires is not None:
            policy["expires_at"] = _parse_expires(expires)

        body: dict[str, Any] = {
            "item_id": item_id,
            "grantee_email": to_email or "link-secret@blindkeep.com",
            "wrapped_key": list(lg["wrapped_key"]),
            "ephemeral_pubkey": [],
            "policy": policy,
            "claim_token_hash": lg["claim_token_hash"],
            "claim_ciphertext": list(lg["claim_ciphertext"]),
        }
        if lg["file_wrapped_key"] is not None:
            body["file_wrapped_key"] = list(lg["file_wrapped_key"])

        grant = self._client.create_grant(**body)
        grant_id = grant["id"]

        # Build share URL
        claim_key_b64 = base64.urlsafe_b64encode(lg["claim_key"]).rstrip(b"=").decode()
        base_url = self._client.base_url.replace("://api.", "://app.").replace(
            "://localhost:3000", "://localhost:8080"
        )
        share_url = f"{base_url}/#/grant-accept/{grant_id}/{claim_key_b64}"

        return grant_id, share_url

    def revoke_grant(self, grant_id: str) -> None:
        """Revoke a grant.

        Args:
            grant_id: ID of the grant to revoke.
        """
        self._client.revoke_grant(grant_id)

    def list_grants(self) -> list[dict[str, Any]]:
        """List all grants (sent and received)."""
        return self._client.list_grants()

    def access_grant(self, grant_id: str) -> tuple[str, str]:
        """Access a received grant. Returns ``(label, value)``.

        Args:
            grant_id: ID of the grant to access.

        Returns:
            A ``(label, value)`` tuple with the shared secret's label and
            decrypted content.

        Raises:
            VaultError: If the private key is not available (e.g., API key
                session).
        """
        if self._private_key is None:
            raise VaultError("Private key not available; cannot access grants")

        resp = self._client.access_grant(grant_id)

        # Unwrap key (grant format: nonce||ciphertext)
        grant_wrapped_key = bytes(resp["wrapped_key"])
        ephemeral_pubkey = bytes(resp["ephemeral_pubkey"])
        item_key = _crypto.unwrap_grant_key(
            self._private_key,
            ephemeral_pubkey,
            grant_wrapped_key,
            self._public_key,
        )

        # Decrypt blob
        encrypted_blob = resp.get("encrypted_blob", "")
        blob_nonce = bytes(resp["nonce"])
        if encrypted_blob:
            blob_data = base64.b64decode(encrypted_blob)
            plaintext = _decrypt_blob(blob_data, item_key, resp.get("grantor_id", ""))
            blob = json.loads(plaintext)
            name = blob.get("name") or blob.get("label") or "Untitled"
            value = blob.get("content") or blob.get("value") or ""
            return name, value

        # Fall back to blob download
        raw = self._client.get_grant_blob(grant_id)
        blob_bytes = base64.b64decode(raw) if _looks_base64(raw) else raw
        plaintext = _decrypt_blob(blob_bytes, item_key, resp.get("grantor_id", ""))
        blob = json.loads(plaintext)
        name = blob.get("name") or blob.get("label") or "Untitled"
        value = blob.get("content") or blob.get("value") or ""
        return name, value

    def access_grant_link(self, url: str, key: str | None = None) -> tuple[str, str]:
        """Access a link-secret grant. Returns ``(label, value)``.

        Args:
            url: Share URL or grant ID.
            key: Base64url-encoded claim key (required if *url* is a bare
                grant ID).

        Returns:
            A ``(label, value)`` tuple.

        Raises:
            VaultError: If the URL cannot be parsed or decryption fails.
        """
        parsed = _crypto.parse_grant_url(url) if "/grant-accept/" in url else None
        if parsed:
            grant_id = parsed["grant_id"]
            claim_key_b64 = parsed["claim_key_b64"]
        elif key:
            grant_id = url
            claim_key_b64 = key
        else:
            raise VaultError("Provide a grant URL or grant ID with key")

        # Decode claim key
        padding = 4 - len(claim_key_b64) % 4
        if padding < 4:
            claim_key_b64 += "=" * padding
        claim_key = base64.urlsafe_b64decode(claim_key_b64)
        if len(claim_key) != 32:
            raise VaultError("Claim key must be 32 bytes")

        # Hash for server lookup
        token_hash = _crypto.sha256(claim_key).hex()

        # Preview grant (unauthenticated)
        resp = self._client.preview_grant(grant_id, token_hash)

        # Decrypt using consolidated link-grant flow
        claim_ct = bytes(resp["claim_ciphertext"])
        wrapped_key = bytes(resp["wrapped_key"])
        nonce = bytes(resp["nonce"])
        encrypted_blob = resp.get("encrypted_blob", "")
        blob_data = base64.b64decode(encrypted_blob) if encrypted_blob else b""
        grantor_id = resp.get("grantor_id", "")

        result = _crypto.decrypt_link_grant(
            claim_key, claim_ct, wrapped_key, nonce, blob_data, grantor_id,
        )
        name = result.get("name", "Untitled")
        value = result.get("value") or ""
        return name, value

    # ── Drops (anonymous file sharing) ───────────────────────────────────

    def drop_file(
        self,
        path_or_data: str | Path | bytes,
        filename: str | None = None,
    ) -> tuple[str, str]:
        """Upload an anonymous encrypted drop. Returns ``(drop_id, mnemonic)``.

        Does not require authentication.

        Args:
            path_or_data: File path, :class:`~pathlib.Path`, or raw bytes.
            filename: Override filename (defaults to the file's basename or
                ``"drop"`` for raw bytes).

        Returns:
            A ``(drop_id, mnemonic)`` tuple. The 12-word BIP39 mnemonic is
            needed to download the drop.
        """
        return Vault.drop_file_anonymous(
            path_or_data, filename=filename, base_url=self._client.base_url,
        )

    @staticmethod
    def drop_file_anonymous(
        path_or_data: str | Path | bytes,
        filename: str | None = None,
        base_url: str = DEFAULT_API_URL,
    ) -> tuple[str, str]:
        """Upload an anonymous drop (no login required). Returns ``(drop_id, mnemonic)``.

        Args:
            path_or_data: File path, :class:`~pathlib.Path`, or raw bytes.
            filename: Override filename (defaults to the file's basename or
                ``"drop"`` for raw bytes).
            base_url: API base URL.

        Returns:
            A ``(drop_id, mnemonic)`` tuple.

        Raises:
            FileNotFoundError: If *path_or_data* is a path that does not exist.
        """
        client = VaultClient(base_url=base_url)

        if isinstance(path_or_data, (str, Path)):
            p = Path(path_or_data)
            file_data = p.read_bytes()
            filename = filename or p.name
        else:
            file_data = path_or_data
            filename = filename or "drop"

        envelope = _build_envelope(filename, file_data)
        drop_key = _crypto.generate_random_key()
        # vault-core pads and frames the blob the way every client reads it (#266).
        blob = _crypto.encrypt_drop_blob(drop_key, envelope)

        mnemonic = _generate_mnemonic()
        lookup_key = _derive_drop_lookup_key(mnemonic)
        wrapping_key = _derive_drop_wrapping_key(mnemonic, version=2)
        wrapped_drop_key = _wrap_drop_key(wrapping_key, drop_key)

        url_resp = client.get_drop_upload_url(size_bytes=len(blob))
        client.upload_blob(url_resp["upload_url"], blob)

        drop = client.create_drop(
            s3_key=url_resp["s3_key"],
            size_bytes=len(blob),
            # The blob carries its own nonce at [1:25]; the server still requires the field (#249).
            nonce=list(blob[1:25]),
            wrapped_drop_key=list(wrapped_drop_key),
            lookup_key=lookup_key,
            drop_key_version=2,
        )
        return drop["id"], mnemonic

    @staticmethod
    def download_drop(
        mnemonic: str,
        base_url: str = DEFAULT_API_URL,
    ) -> tuple[str, bytes]:
        """Download and decrypt a drop using a BIP39 mnemonic.

        Args:
            mnemonic: The 12-word BIP39 mnemonic returned by
                :meth:`drop_file` or :meth:`drop_file_anonymous`.
            base_url: API base URL.

        Returns:
            A ``(filename, data)`` tuple with the original filename and raw
            bytes.

        Raises:
            VaultError: If the drop is not found, expired, or already claimed.
        """
        client = VaultClient(base_url=base_url)

        mnemonic_normalized = _crypto.normalize_mnemonic(mnemonic)
        lookup_key = _derive_drop_lookup_key(mnemonic_normalized)
        drops = client.lookup_drop(lookup_key)

        if not drops:
            raise VaultError("Drop not found (expired or wrong words)")

        drop = None
        for d in drops:
            if not d.get("claimed", True):
                drop = d
                break
        if drop is None:
            raise VaultError("All matching drops are already claimed")

        wrapped_bytes = bytes(drop["wrapped_drop_key"])
        version = drop.get("drop_key_version", 2)
        wrapping_key = _derive_drop_wrapping_key(mnemonic_normalized, version=version)
        drop_key = _unwrap_drop_key(wrapping_key, wrapped_bytes)

        blob = client.get_drop_blob(drop["id"])
        # Reads drops from every client, and older SDK versions (#266).
        plain = _crypto.decrypt_drop_blob(drop_key, blob)
        filename, file_data = _parse_envelope(plain)
        return filename, file_data

    # ── Env files ────────────────────────────────────────────────────────

    def env_push(self, label: str, path_or_content: str | Path) -> str:
        """Store a ``.env`` file in the vault. Returns the item ID.

        Replaces any existing item with the same *label*.

        Args:
            label: Label for the env file item.
            path_or_content: File path to a ``.env`` file, or the raw content
                string.

        Returns:
            The newly created item ID.

        Raises:
            FileNotFoundError: If *path_or_content* is a path that does not
                exist.
        """
        if isinstance(path_or_content, Path) or (
            isinstance(path_or_content, str) and os.path.isfile(path_or_content)
        ):
            content = Path(path_or_content).read_text()
        else:
            content = path_or_content

        blob_json = json.dumps({
            "name": label,
            "content": content,
            "item_type": "envfile",
        }).encode()
        padded = _pad_plaintext(blob_json)

        item_key = _crypto.generate_random_key()
        blob_aad = f"item:{self.user_id}".encode()
        enc_blob = _crypto.encrypt_v1(item_key, padded, blob_aad)
        blob_data = b"\x01" + enc_blob["nonce"] + enc_blob["ciphertext"]
        blob_b64 = base64.b64encode(blob_data).decode()

        wrap_aad = f"wrap:{self.user_id}".encode()
        wrapped = _crypto.encrypt_v1(self._enc_key, item_key, wrap_aad)

        # Delete existing envfile with same label
        try:
            existing_id, _ = self._find_item(label)
            self._client.delete_item(existing_id)
        except VaultError:
            pass

        item = self._client.create_item(
            wrapped_key=list(wrapped["ciphertext"]),
            nonce=list(wrapped["nonce"]),
            encrypted_blob=blob_b64,
            item_type="encrypted",
        )
        return item["id"]

    def env_pull(self, label: str) -> str:
        """Retrieve a ``.env`` file's content.

        Args:
            label: Label of the env file item.

        Returns:
            The raw ``.env`` file content as a string.
        """
        return self.get(label)

    def env_dict(self, label: str) -> dict[str, str]:
        """Retrieve a ``.env`` file parsed into a dict.

        Args:
            label: Label of the env file item.

        Returns:
            Dictionary mapping environment variable names to values.
        """
        content = self.env_pull(label)
        result: dict[str, str] = {}
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, _, val = line.partition("=")
                val = val.strip().strip("'\"")
                result[key.strip()] = val
        return result

    # ── API Keys ──────────────────────────────────────────────────────────

    def create_api_key(
        self,
        name: str,
        *,
        read_only: bool = False,
        scoped: bool = False,
        expires: str | None = None,
    ) -> tuple[str, str]:
        """Create an API key. Returns ``(key_string, key_id)``.

        Args:
            name: Human-readable name for the key.
            read_only: Restrict the key to read-only operations.
            scoped: Create a scoped key that requires per-item grants.
            expires: Optional expiry duration (e.g., ``"24h"``, ``"7d"``,
                ``"1y"``).

        Returns:
            A ``(key_string, key_id)`` tuple. The *key_string* is the full
            ``vk_``-prefixed secret needed to authenticate.
        """
        secret = _crypto.generate_random_key()

        keys = _crypto.derive_api_key_keys(secret)
        auth_key = keys["auth_key"]

        expires_at = _parse_expires(expires) if expires else None

        if scoped:
            keypair = _crypto.generate_keypair()
            enc_privkey = _crypto.encrypt_v1(keys["wrapping_key"], keypair["private_key"], b"apikey-wrap")
            resp = self._client.create_api_key(
                name=name,
                auth_key=auth_key.hex(),
                encrypted_private_key=list(enc_privkey["nonce"] + enc_privkey["ciphertext"]),
                public_key=list(keypair["public_key"]),
                read_only=read_only,
                scoped=True,
                expires_at=expires_at,
            )
        else:
            wrapped_mk = _crypto.wrap_master_key(keys["wrapping_key"], self._master_key)
            resp = self._client.create_api_key(
                name=name,
                auth_key=auth_key.hex(),
                wrapped_master_key=list(wrapped_mk),
                read_only=read_only,
                scoped=False,
                expires_at=expires_at,
            )

        import base64 as b64
        prefix = resp["key_prefix"]
        encoded = b64.urlsafe_b64encode(secret).decode().rstrip("=")
        key_string = f"{prefix}_{encoded}"
        return key_string, resp["id"]

    def list_api_keys(self) -> list[dict[str, Any]]:
        """List all API keys."""
        return self._client.list_api_keys()

    def revoke_api_key(self, key_id: str) -> None:
        """Revoke an API key.

        Args:
            key_id: ID of the API key to revoke.
        """
        self._client.revoke_api_key(key_id)

    def grant_api_key(self, key_id: str, label: str) -> str:
        """Grant a scoped API key access to an item. Returns grant ID.

        Args:
            key_id: ID of the scoped API key.
            label: Label of the secret to grant access to.

        Returns:
            The grant ID.

        Raises:
            VaultError: If the API key is not found, is not scoped, or the
                item *label* does not exist.
        """
        item_id = self._find_item(label)[0]
        item_key = self._unwrap_item_key_for(item_id)

        keys = self._client.list_api_keys()
        api_key = next((k for k in keys if k["id"] == key_id), None)
        if api_key is None:
            raise VaultError(f"API key '{key_id}' not found")
        if not api_key.get("scoped"):
            raise VaultError("Only scoped API keys need item grants")

        recipient_pubkey = bytes(api_key["public_key"])
        # V1 X25519 wrap (key-bound HKDF salt + AAD = same salt). The server
        # still accepts format_version=0 from older builds, but this SDK no
        # longer emits V0.
        wrapped = _crypto.wrap_key_for_recipient_v1(item_key, recipient_pubkey)

        resp = self._client.create_api_key_grant(
            key_id=key_id,
            item_id=item_id,
            wrapped_key=list(wrapped["wrapped_key"]),
            ephemeral_pubkey=list(wrapped["ephemeral_pubkey"]),
            nonce=list(wrapped["nonce"]),
            format_version=1,
        )
        return resp["id"]

    def ungrant_api_key(self, key_id: str, label: str) -> None:
        """Revoke a scoped API key's access to an item.

        Args:
            key_id: ID of the scoped API key.
            label: Label of the item to revoke access from.

        Raises:
            VaultError: If no matching grant is found.
        """
        item_id = self._find_item(label)[0]
        grants = self._client.list_api_key_grants(key_id)
        for g in grants:
            if g["item_id"] == item_id:
                self._client.revoke_api_key_grant(key_id, g["id"])
                return
        raise VaultError(f"No grant found for item '{label}' on API key '{key_id}'")

    # ── Notarization ─────────────────────────────────────────────────────

    def notarize(self, label: str) -> dict[str, Any]:
        """Notarize a secret by label. Returns notarization response.

        Args:
            label: Label of the secret to notarize.

        Returns:
            Notarization response dict from the server.

        Raises:
            VaultError: If *label* is not found.
        """
        item_id, blob = self._find_item(label)
        content = (blob.get("content") or blob.get("value") or "").encode()
        content_hash = _crypto.sha256(content).hex()
        return self._client.create_notarization(content_hash, item_id=item_id)

    def notarize_hash(self, hex_hash: str, item_id: str | None = None) -> dict[str, Any]:
        """Notarize a raw SHA-256 hex hash.

        Args:
            hex_hash: Hex-encoded SHA-256 hash to notarize.
            item_id: Optional item ID to associate with the notarization.

        Returns:
            Notarization response dict from the server.
        """
        return self._client.create_notarization(hex_hash, item_id=item_id)

    def notarize_file(self, path: str | Path) -> dict[str, Any]:
        """Hash a file and notarize it.

        Args:
            path: Path to the file to hash and notarize.

        Returns:
            Notarization response dict from the server.
        """
        data = Path(path).read_bytes()
        content_hash = _crypto.sha256(data).hex()
        return self._client.create_notarization(content_hash)

    def verify(self, certificate: dict[str, Any]) -> dict[str, Any]:
        """Verify a notarization certificate.

        Args:
            certificate: Certificate dict as returned by :meth:`get_certificate`.

        Returns:
            Verification result dict.
        """
        return self._client.verify_certificate(certificate)

    def list_notarizations(self) -> list[dict[str, Any]]:
        """List all notarizations."""
        return self._client.list_notarizations()

    def get_certificate(self, notarization_id: str) -> dict[str, Any]:
        """Fetch a notarization certificate.

        Args:
            notarization_id: ID of the notarization.

        Returns:
            Certificate dict suitable for :meth:`verify`.
        """
        return self._client.get_certificate(notarization_id)

    # ── Groups ───────────────────────────────────────────────────────────

    def create_group(self, name: str) -> str:
        """Create a group (collection). Returns group ID.

        Args:
            name: Name for the new group.

        Returns:
            The group ID.
        """
        blob_json = json.dumps({"name": name}).encode()
        padded = _pad_plaintext(blob_json)

        group_key = _crypto.generate_random_key()
        blob_aad = f"item:{self.user_id}".encode()
        enc_blob = _crypto.encrypt_v1(group_key, padded, blob_aad)
        blob_data = b"\x01" + enc_blob["nonce"] + enc_blob["ciphertext"]
        blob_b64 = base64.b64encode(blob_data).decode()

        wrap_aad = f"wrap:{self.user_id}".encode()
        wrapped = _crypto.encrypt_v1(self._enc_key, group_key, wrap_aad)

        resp = self._client.create_group(
            encrypted_blob=blob_b64,
            wrapped_key=list(wrapped["ciphertext"]),
            nonce=list(wrapped["nonce"]),
        )
        return resp["id"]

    def list_groups(self) -> list[tuple[str, str]]:
        """List groups. Returns list of ``(group_id, name)``."""
        groups = self._client.list_groups()
        wrap_aad = f"wrap:{self.user_id}".encode()
        result = []
        for g in groups:
            wrapped_key = bytes(g["wrapped_key"])
            nonce = bytes(g["nonce"])
            try:
                group_key = _crypto.decrypt_auto(self._enc_key, wrapped_key, nonce, wrap_aad)
            except ValueError:
                continue
            blob_dict = _try_decrypt_inline(g.get("encrypted_blob", ""), group_key, self.user_id)
            name = blob_dict.get("name", "Untitled") if blob_dict else "Untitled"
            result.append((g["id"], name))
        return result

    def delete_group(self, name_or_id: str) -> None:
        """Delete a group by name or ID.

        Args:
            name_or_id: Group name or UUID.

        Raises:
            VaultError: If the group is not found.
        """
        group_id = self._resolve_group(name_or_id)
        self._client.delete_group(group_id)

    def add_to_group(self, group_name: str, label: str) -> None:
        """Add an item to a group.

        Args:
            group_name: Group name or ID.
            label: Label of the item to add.

        Raises:
            VaultError: If the group or item is not found.
        """
        group_id = self._resolve_group(group_name)
        item_id = self._find_item(label)[0]
        self._client.add_item_to_group(group_id, item_id)

    def remove_from_group(self, group_name: str, label: str) -> None:
        """Remove an item from a group.

        Args:
            group_name: Group name or ID.
            label: Label of the item to remove.

        Raises:
            VaultError: If the group or item is not found.
        """
        group_id = self._resolve_group(group_name)
        item_id = self._find_item(label)[0]
        self._client.remove_item_from_group(group_id, item_id)

    def list_group_items(self, group_name: str) -> list[str]:
        """List item labels in a group.

        Args:
            group_name: Group name or ID.

        Returns:
            List of item label strings.
        """
        group_id = self._resolve_group(group_name)
        items = self._client.list_group_items(group_id)
        wrap_aad = f"wrap:{self.user_id}".encode()
        labels = []
        for item in items:
            wrapped_key = bytes(item["wrapped_key"])
            nonce = bytes(item["nonce"])
            try:
                item_key = _crypto.decrypt_auto(self._enc_key, wrapped_key, nonce, wrap_aad)
            except ValueError:
                continue
            has_file_blob = bool(item.get("file_blob_key"))
            encrypted_blob = item.get("encrypted_blob", "")
            if has_file_blob and encrypted_blob:
                blob = _try_decrypt_inline(encrypted_blob, item_key, self.user_id)
            else:
                blob = self._try_decrypt_blob(item["id"], item_key)
            if blob:
                labels.append(blob.get("name") or blob.get("label") or "Untitled")
        return labels

    # ── Dead Drop Inboxes ────────────────────────────────────────────────

    def create_inbox(self, label: str, slug: str | None = None) -> str:
        """Create a dead drop inbox. Returns inbox ID.

        Args:
            label: Human-readable label for the inbox.
            slug: Optional custom URL slug. Auto-generated if omitted.

        Returns:
            The inbox ID.
        """
        resp = self._client.create_inbox(slug=slug, label=label)
        return resp["id"]

    def list_inboxes(self) -> list[dict[str, Any]]:
        """List all dead drop inboxes."""
        return self._client.list_inboxes()

    def delete_inbox(self, inbox_id: str) -> None:
        """Delete a dead drop inbox.

        Args:
            inbox_id: ID of the inbox to delete.
        """
        self._client.delete_inbox(inbox_id)

    # ── Will & Deadman ───────────────────────────────────────────────────

    def create_will(
        self,
        heir_email: str,
        labels: list[str],
        grace_days: int = 30,
    ) -> str:
        """Create a digital will. Returns will ID.

        Args:
            heir_email: Email address of the heir.
            labels: List of secret labels to include in the will.
            grace_days: Days to wait after the dead man's switch triggers
                before releasing secrets.

        Returns:
            The will ID.

        Raises:
            VaultError: If the public key is unavailable, or any *label* is
                not found.
        """
        if self._public_key is None:
            raise VaultError("Public key not available")

        # Collect item keys
        will_item_keys = []
        for label in labels:
            item_id, _ = self._find_item(label)
            item_key = self._unwrap_item_key_for(item_id)
            will_item_keys.append({"item_id": item_id, "item_key": item_key})

        # Check if heir has an account
        try:
            pk_resp = self._client.get_public_key(heir_email)
            heir_pubkey = bytes(pk_resp["public_key"])
        except (VaultAPIError, KeyError):
            heir_pubkey = None

        if heir_pubkey and len(heir_pubkey) == 32:
            # Heir has account — use X25519 wrapping
            payload = _crypto.prepare_will_payload(
                self.user_id, will_item_keys, heir_pubkey,
            )
            resp = self._client.create_will(
                heir_email=heir_email,
                encrypted_will_key=list(payload["encrypted_will_key"]),
                ephemeral_pubkey=list(payload["ephemeral_pubkey"]),
                wrapped_items=payload["wrapped_items"],
                grace_days=grace_days,
            )
        else:
            # Heir not on platform — use mnemonic fallback
            payload = _crypto.prepare_will_payload_mnemonic(
                self.user_id, will_item_keys,
            )
            resp = self._client.create_will(
                heir_email=heir_email,
                encrypted_will_key=list(payload["encrypted_will_key"]),
                ephemeral_pubkey=[],
                wrapped_items=payload["wrapped_items"],
                grace_days=grace_days,
                lookup_key=payload["lookup_key"],
            )
        return resp["id"]

    def get_will(self) -> dict[str, Any]:
        """Get the current will configuration."""
        return self._client.get_will()

    def delete_will(self) -> None:
        """Delete the digital will."""
        self._client.delete_will()

    def enable_deadman(self, interval_days: int) -> dict[str, Any]:
        """Enable the dead man's switch.

        Args:
            interval_days: Number of days between required check-ins.

        Returns:
            Dead man's switch configuration dict.
        """
        return self._client.enable_deadman(interval_days)

    def disable_deadman(self) -> None:
        """Disable the dead man's switch."""
        self._client.disable_deadman()

    def checkin_deadman(self) -> dict[str, Any]:
        """Check in to reset the dead man's switch timer."""
        return self._client.checkin_deadman()

    def get_deadman(self) -> dict[str, Any]:
        """Get dead man's switch status."""
        return self._client.get_deadman()

    # ── Account Management ───────────────────────────────────────────────

    def change_passphrase(self, current_password: str, new_password: str) -> None:
        """Change the account passphrase.

        Args:
            current_password: Current passphrase for verification.
            new_password: New passphrase to set.

        Raises:
            VaultAPIError: If the current password is incorrect.
        """
        profile = self._client.me()

        # vault-core keeps the master and private keys and moves only the
        # master key's wrap to the new passphrase, as vault-ui does.
        change = _crypto.prepare_password_change(
            current_password,
            new_password,
            bytes(profile["client_salt"]),
            bytes(profile["encrypted_private_key"]),
            self._master_key,
            self.user_id,
        )

        self._client.set_password(
            auth_key=change["auth_key_hex"],
            public_key=list(bytes(profile["public_key"])),
            encrypted_private_key=list(change["encrypted_private_key"]),
            client_salt=list(change["client_salt"]),
            current_auth_key=change["current_auth_key_hex"],
            encrypted_master_key=list(change["encrypted_master_key"]),
        )

    def setup_recovery(self) -> str:
        """Set up account recovery. Returns 12-word recovery mnemonic.

        Returns:
            A 12-word BIP39 mnemonic. Store this securely -- it is the only
            way to recover the account if the passphrase is lost.

        Note:
            Recovery keys created with vault-python < 0.2 used a different
            derivation scheme (Argon2id) and are not compatible with the
            canonical PBKDF2+HKDF derivation used by all clients. Calling
            this method replaces the server-side recovery key, so existing
            mnemonics from the old scheme will stop working.
        """
        mnemonic = _generate_mnemonic()
        keys = _crypto.derive_recovery_keys(mnemonic, 3)
        wrapping_key = keys["wrapping_key"]
        auth_key = keys["auth_key"]

        enc_mk = _crypto.encrypt_v1(
            wrapping_key, self._master_key, f"recovery:{self.user_id}".encode()
        )
        recovery_wrapped = b"\x01" + enc_mk["nonce"] + enc_mk["ciphertext"]

        self._client.set_recovery_key(
            recovery_wrapped_master_key=list(recovery_wrapped),
            recovery_auth_key=auth_key.hex(),
        )
        return mnemonic

    # ── Billing / Audit / Config ─────────────────────────────────────────

    def get_balance(self) -> dict[str, Any]:
        """Get storage balance."""
        return self._client.get_balance()

    def get_audit_log(self, limit: int | None = None, resource_type: str | None = None) -> list[dict[str, Any]]:
        """Get audit log entries.

        Args:
            limit: Maximum number of entries to return.
            resource_type: Filter by resource type (e.g., ``"item"``,
                ``"grant"``).

        Returns:
            List of audit log entry dicts.
        """
        return self._client.get_audit_log(limit=limit, resource_type=resource_type)

    def get_config(self) -> dict[str, Any]:
        """Get server configuration."""
        return self._client.get_config()

    # ── Internal helpers ─────────────────────────────────────────────────

    def _resolve_group(self, name_or_id: str) -> str:
        """Resolve a group name to its ID, or pass through an ID."""
        for group_id, name in self.list_groups():
            if name == name_or_id or group_id == name_or_id:
                return group_id
        raise VaultError(f"Group '{name_or_id}' not found")

    def _decrypt_all_items(self) -> list[tuple[str, dict[str, Any]]]:
        """Fetch, unwrap, and decrypt all items. Returns list of (item_id, blob_dict)."""
        if self._scoped:
            return self._decrypt_scoped_items()

        items = self._client.list_items()
        wrap_aad = f"wrap:{self.user_id}".encode()
        result = []

        for item in items:
            wrapped_key = bytes(item["wrapped_key"])
            nonce = bytes(item["nonce"])
            if not wrapped_key or not nonce:
                continue

            try:
                item_key_bytes = _crypto.decrypt_auto(self._enc_key, wrapped_key, nonce, wrap_aad)
            except (ValueError, Exception):
                continue

            if len(item_key_bytes) != 32:
                continue

            if _is_drop_item(item):
                blob_dict = self._open_drop_item(item, item_key_bytes)
                if blob_dict is not None:
                    result.append((item["id"], blob_dict))
                continue

            # Try inline envelope first (for file items), then fetch blob
            has_file_blob = bool(item.get("file_blob_key"))
            encrypted_blob = item.get("encrypted_blob", "")

            if has_file_blob and encrypted_blob:
                blob_dict = _try_decrypt_inline(encrypted_blob, item_key_bytes, self.user_id)
            else:
                blob_dict = self._try_decrypt_blob(item["id"], item_key_bytes)

            if blob_dict is not None:
                result.append((item["id"], blob_dict))

        return result

    def _decrypt_scoped_items(self) -> list[tuple[str, dict[str, Any]]]:
        """Decrypt items accessible via scoped API key grants.

        Dispatch on the per-row ``format_version`` the server returns. New
        emitters write ``1``; legacy rows still exist as ``0``. Default to
        0 if the field is missing — matches the SQL default on
        ``api_key_grants.format_version``.
        """
        grants = self._client.list_api_key_grants(self._api_key_id)
        # V1 unwrap needs the API key's own X25519 public key to
        # reconstruct the key-bound HKDF salt and AAD. Derive once.
        api_pubkey = _crypto.x25519_pubkey_from_privkey(self._api_privkey)
        result = []
        skipped_unwrap = 0
        skipped_unknown_version: dict[int, int] = {}
        for grant in grants:
            item_id = grant["item_id"]
            wrapped_key = bytes(grant["wrapped_key"])
            ephemeral_pubkey = bytes(grant["ephemeral_pubkey"])
            nonce = bytes(grant["nonce"])
            if not wrapped_key or len(ephemeral_pubkey) != 32:
                continue
            format_version = int(grant.get("format_version", 0))
            try:
                if format_version == 1:
                    item_key = _crypto.unwrap_key_v1(
                        self._api_privkey,
                        ephemeral_pubkey,
                        wrapped_key,
                        nonce,
                        api_pubkey,
                    )
                elif format_version == 0:
                    item_key = _crypto.unwrap_key(
                        self._api_privkey, ephemeral_pubkey, wrapped_key, nonce
                    )
                else:
                    skipped_unknown_version[format_version] = (
                        skipped_unknown_version.get(format_version, 0) + 1
                    )
                    continue
            except ValueError:
                skipped_unwrap += 1
                continue
            blob_dict = self._try_decrypt_blob(item_id, item_key)
            if blob_dict is not None:
                result.append((item_id, blob_dict))
        if skipped_unwrap:
            _logger.warning(
                "%d api-key grant(s) could not be unwrapped (key mismatch, tamper, or corruption)",
                skipped_unwrap,
            )
        if skipped_unknown_version:
            _logger.warning(
                "api-key grants skipped due to unknown format_version (SDK may be out of date): %s",
                skipped_unknown_version,
            )
        return result

    def _find_item(self, label: str) -> tuple[str, dict[str, Any]]:
        """Find an item by label. Returns (item_id, blob_dict)."""
        for item_id, blob in self._decrypt_all_items():
            name = blob.get("name") or blob.get("label") or "Untitled"
            if name == label:
                return item_id, blob
        raise VaultError(f"Secret '{label}' not found")

    def _unwrap_item_key_for(self, item_id: str) -> bytes:
        """Unwrap the item key for a specific item."""
        item = self._client.get_item(item_id)
        wrapped_key = bytes(item["wrapped_key"])
        nonce = bytes(item["nonce"])
        wrap_aad = f"wrap:{self.user_id}".encode()
        return _crypto.decrypt_auto(self._enc_key, wrapped_key, nonce, wrap_aad)

    def _open_drop_item(self, item: dict[str, Any], item_key: bytes) -> dict[str, Any] | None:
        """Open a claimed drop or inbox item, or return None (#331)."""
        listed = item.get("encrypted_blob") or ""
        if listed:
            try:
                blob = base64.b64decode(listed)
            except ValueError:
                return None
        else:
            try:
                raw = self._client.get_item_blob(item["id"])
            except VaultAPIError:
                return None
            blob = base64.b64decode(raw) if _looks_base64(raw) else raw
        return _drop_item_blob(item["id"], item_key, blob)

    def _try_decrypt_blob(self, item_id: str, item_key: bytes) -> dict[str, Any] | None:
        """Download and decrypt an item blob, returning parsed JSON or None."""
        try:
            raw = self._client.get_item_blob(item_id)
        except VaultAPIError:
            return None

        blob_data = base64.b64decode(raw) if _looks_base64(raw) else raw
        try:
            plaintext = _decrypt_blob(blob_data, item_key, self.user_id)
        except (ValueError, Exception):
            return None

        try:
            return json.loads(plaintext)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None


# ═══════════════════════════════════════════════════════════════════════════
#  AsyncVault
# ═══════════════════════════════════════════════════════════════════════════


class AsyncVault:
    """Async version of :class:`Vault` for use with ``asyncio`` / FastAPI / etc.

    All public methods mirror :class:`Vault` with ``async``/``await``.
    See :class:`Vault` for full method documentation.
    """

    def __init__(
        self,
        client: "AsyncVaultClient",
        *,
        user_id: str,
        email: str,
        master_key: bytes,
        enc_key: bytes,
        private_key: bytes | None = None,
        public_key: bytes | None = None,
    ) -> None:
        from blindkeep.client import AsyncVaultClient
        self._client: AsyncVaultClient = client
        self.user_id = user_id
        self.email = email
        self._master_key = master_key
        self._enc_key = enc_key
        self._private_key = private_key
        self._public_key = public_key

    @classmethod
    async def login(cls, email: str, password: str, base_url: str = DEFAULT_API_URL) -> "AsyncVault":
        """Log in with *email* and *password*, returning an unlocked AsyncVault.

        Args:
            email: Account email address.
            password: Account passphrase.
            base_url: API base URL.

        Returns:
            An authenticated :class:`AsyncVault` instance.

        Raises:
            VaultAPIError: If authentication fails.
        """
        from blindkeep.client import AsyncVaultClient
        client = AsyncVaultClient(base_url=base_url)

        params = await client.client_params(email)
        salt = bytes(params["client_salt"])
        login = _crypto.prepare_login(password, salt)
        password_key = login["password_key"]

        auth = await client.login(email, login["auth_key_hex"])
        user_id = auth["user_id"]

        profile = await client.me()
        encrypted_master_key = bytes(profile["encrypted_master_key"] or [])
        encrypted_private_key = bytes(profile["encrypted_private_key"])
        public_key = bytes(profile["public_key"])

        master_key = _unwrap_master_key(password_key, encrypted_master_key, user_id)
        enc_key = _crypto.derive_subkey(master_key, "vault-enc")
        private_key = _decrypt_private_key(master_key, encrypted_private_key, user_id)

        return cls(
            client, user_id=user_id, email=email,
            master_key=master_key, enc_key=enc_key,
            private_key=private_key, public_key=public_key,
        )

    @classmethod
    async def register(cls, email: str, password: str, base_url: str = DEFAULT_API_URL) -> "AsyncVault":
        """Create a new account and return an unlocked AsyncVault.

        Args:
            email: Email address for the new account.
            password: Passphrase for the new account.
            base_url: API base URL.

        Returns:
            An authenticated :class:`AsyncVault` instance.

        Raises:
            VaultAPIError: If registration fails.
        """
        from blindkeep.client import AsyncVaultClient
        client = AsyncVaultClient(base_url=base_url)

        reg = _crypto.prepare_registration(password)

        auth = await client.register(
            email=email, auth_key=reg["auth_key_hex"],
            public_key=list(reg["public_key"]),
            encrypted_private_key=list(reg["encrypted_private_key"]),
            client_salt=list(reg["client_salt"]),
            encrypted_master_key=list(reg["encrypted_master_key"]),
        )

        master_key = reg["master_key"]
        return cls(
            client, user_id=auth["user_id"], email=email,
            master_key=master_key, enc_key=_crypto.derive_subkey(master_key, "vault-enc"),
            private_key=reg["private_key"], public_key=reg["public_key"],
        )

    async def close(self) -> None:
        """Close the underlying async HTTP client."""
        await self._client.close()

    async def __aenter__(self) -> "AsyncVault":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    # ── Secrets ──────────────────────────────────────────────────────────

    async def put(self, label: str, value: str) -> str:
        """Store a text secret. Returns the item ID."""
        blob_json = json.dumps({"name": label, "content": value}).encode()
        padded = _pad_plaintext(blob_json)
        item_key = _crypto.generate_random_key()
        enc_blob = _crypto.encrypt_v1(item_key, padded, f"item:{self.user_id}".encode())
        blob_b64 = base64.b64encode(b"\x01" + enc_blob["nonce"] + enc_blob["ciphertext"]).decode()
        wrapped = _crypto.encrypt_v1(self._enc_key, item_key, f"wrap:{self.user_id}".encode())
        item = await self._client.create_item(
            wrapped_key=list(wrapped["ciphertext"]),
            nonce=list(wrapped["nonce"]),
            encrypted_blob=blob_b64, item_type="encrypted",
        )
        return item["id"]

    async def get(self, label: str) -> str:
        """Retrieve a text secret by label."""
        _, blob = await self._find_item(label)
        return blob.get("content") or blob.get("value") or ""

    async def ls(self, prefix: str | None = None) -> list[str]:
        """List secret labels, optionally filtered by *prefix*."""
        result = []
        for _, blob in await self._decrypt_all_items():
            name = blob.get("name") or blob.get("label") or "Untitled"
            if prefix is None or name.startswith(prefix):
                result.append(name)
        return result

    async def rm(self, label: str) -> None:
        """Delete a secret by label."""
        item_id, _ = await self._find_item(label)
        await self._client.delete_item(item_id)

    # ── Grants ───────────────────────────────────────────────────────────

    async def grant(
        self, label: str, to_email: str, *,
        max_views: int | None = None, expires: str | None = None, read_only: bool = False,
    ) -> str:
        """Share a secret with another user. Returns the grant ID."""
        item_id, _ = await self._find_item(label)
        item_key = await self._unwrap_item_key_for(item_id)
        pk_resp = await self._client.get_public_key(to_email)
        recipient_pubkey = bytes(pk_resp["public_key"])
        wrapped = _crypto.wrap_key_for_grant(item_key, recipient_pubkey)
        allowed_ops = ["view"] if read_only else ["view", "download"]
        policy: dict[str, Any] = {"allowed_ops": allowed_ops, "notify_on_access": False}
        if max_views is not None:
            policy["max_views"] = max_views
        if expires is not None:
            policy["expires_at"] = _parse_expires(expires)
        resp = await self._client.create_grant(
            grantee_email=to_email, wrapped_key=list(wrapped["grant_wrapped_key"]),
            ephemeral_pubkey=list(wrapped["ephemeral_pubkey"]), policy=policy, item_id=item_id,
        )
        return resp["id"]

    async def revoke_grant(self, grant_id: str) -> None:
        """Revoke a grant."""
        await self._client.revoke_grant(grant_id)

    async def list_grants(self) -> list[dict[str, Any]]:
        """List all grants (sent and received)."""
        return await self._client.list_grants()

    # ── Notarization ─────────────────────────────────────────────────────

    async def notarize(self, label: str) -> dict[str, Any]:
        """Notarize a secret by label."""
        item_id, blob = await self._find_item(label)
        content = (blob.get("content") or blob.get("value") or "").encode()
        return await self._client.create_notarization(_crypto.sha256(content).hex(), item_id=item_id)

    async def list_notarizations(self) -> list[dict[str, Any]]:
        """List all notarizations."""
        return await self._client.list_notarizations()

    async def get_certificate(self, notarization_id: str) -> dict[str, Any]:
        """Fetch a notarization certificate."""
        return await self._client.get_certificate(notarization_id)

    async def verify(self, certificate: dict[str, Any]) -> dict[str, Any]:
        """Verify a notarization certificate."""
        return await self._client.verify_certificate(certificate)

    # ── Groups ───────────────────────────────────────────────────────────

    async def create_group(self, name: str) -> str:
        """Create a group (collection). Returns group ID."""
        blob_json = json.dumps({"name": name}).encode()
        padded = _pad_plaintext(blob_json)
        group_key = _crypto.generate_random_key()
        enc_blob = _crypto.encrypt_v1(group_key, padded, f"item:{self.user_id}".encode())
        blob_b64 = base64.b64encode(b"\x01" + enc_blob["nonce"] + enc_blob["ciphertext"]).decode()
        wrapped = _crypto.encrypt_v1(self._enc_key, group_key, f"wrap:{self.user_id}".encode())
        resp = await self._client.create_group(
            encrypted_blob=blob_b64, wrapped_key=list(wrapped["ciphertext"]),
            nonce=list(wrapped["nonce"]),
        )
        return resp["id"]

    async def list_groups(self) -> list[tuple[str, str]]:
        """List groups. Returns list of ``(group_id, name)``."""
        groups = await self._client.list_groups()
        wrap_aad = f"wrap:{self.user_id}".encode()
        result = []
        for g in groups:
            try:
                gk = _crypto.decrypt_auto(self._enc_key, bytes(g["wrapped_key"]), bytes(g["nonce"]), wrap_aad)
            except ValueError:
                continue
            bd = _try_decrypt_inline(g.get("encrypted_blob", ""), gk, self.user_id)
            result.append((g["id"], bd.get("name", "Untitled") if bd else "Untitled"))
        return result

    async def delete_group(self, name_or_id: str) -> None:
        """Delete a group by name or ID."""
        await self._client.delete_group(await self._resolve_group(name_or_id))

    # ── Billing / Audit / Config ─────────────────────────────────────────

    async def get_balance(self) -> dict[str, Any]:
        """Get storage balance."""
        return await self._client.get_balance()

    async def get_audit_log(self, limit: int | None = None, resource_type: str | None = None) -> list[dict[str, Any]]:
        """Get audit log entries."""
        return await self._client.get_audit_log(limit=limit, resource_type=resource_type)

    async def get_config(self) -> dict[str, Any]:
        """Get server configuration."""
        return await self._client.get_config()

    # ── Internal helpers ─────────────────────────────────────────────────

    async def _decrypt_all_items(self) -> list[tuple[str, dict[str, Any]]]:
        items = await self._client.list_items()
        wrap_aad = f"wrap:{self.user_id}".encode()
        result = []
        for item in items:
            wrapped_key, nonce = bytes(item["wrapped_key"]), bytes(item["nonce"])
            if not wrapped_key or not nonce:
                continue
            try:
                item_key = _crypto.decrypt_auto(self._enc_key, wrapped_key, nonce, wrap_aad)
            except (ValueError, Exception):
                continue
            if len(item_key) != 32:
                continue
            if _is_drop_item(item):
                blob_dict = await self._open_drop_item(item, item_key)
                if blob_dict is not None:
                    result.append((item["id"], blob_dict))
                continue
            has_file_blob = bool(item.get("file_blob_key"))
            encrypted_blob = item.get("encrypted_blob", "")
            if has_file_blob and encrypted_blob:
                blob_dict = _try_decrypt_inline(encrypted_blob, item_key, self.user_id)
            else:
                blob_dict = await self._try_decrypt_blob(item["id"], item_key)
            if blob_dict is not None:
                result.append((item["id"], blob_dict))
        return result

    async def _find_item(self, label: str) -> tuple[str, dict[str, Any]]:
        for item_id, blob in await self._decrypt_all_items():
            name = blob.get("name") or blob.get("label") or "Untitled"
            if name == label:
                return item_id, blob
        raise VaultError(f"Secret '{label}' not found")

    async def _unwrap_item_key_for(self, item_id: str) -> bytes:
        item = await self._client.get_item(item_id)
        return _crypto.decrypt_auto(
            self._enc_key, bytes(item["wrapped_key"]),
            bytes(item["nonce"]), f"wrap:{self.user_id}".encode(),
        )

    async def _resolve_group(self, name_or_id: str) -> str:
        for group_id, name in await self.list_groups():
            if name == name_or_id or group_id == name_or_id:
                return group_id
        raise VaultError(f"Group '{name_or_id}' not found")

    async def _open_drop_item(self, item: dict[str, Any], item_key: bytes) -> dict[str, Any] | None:
        listed = item.get("encrypted_blob") or ""
        if listed:
            try:
                blob = base64.b64decode(listed)
            except ValueError:
                return None
        else:
            try:
                raw = await self._client.get_item_blob(item["id"])
            except VaultAPIError:
                return None
            blob = base64.b64decode(raw) if _looks_base64(raw) else raw
        return _drop_item_blob(item["id"], item_key, blob)

    async def _try_decrypt_blob(self, item_id: str, item_key: bytes) -> dict[str, Any] | None:
        try:
            raw = await self._client.get_item_blob(item_id)
        except VaultAPIError:
            return None
        blob_data = base64.b64decode(raw) if _looks_base64(raw) else raw
        try:
            plaintext = _decrypt_blob(blob_data, item_key, self.user_id)
        except (ValueError, Exception):
            return None
        try:
            return json.loads(plaintext)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None


# ═══════════════════════════════════════════════════════════════════════════
#  Private helpers
# ═══════════════════════════════════════════════════════════════════════════


def _unwrap_master_key(password_key: bytes, encrypted_master_key: bytes, user_id: str) -> bytes:
    """Unwrap the real master key from its encrypted form via vault-core."""
    return _crypto.unwrap_master_key_from_encrypted(
        bytes(encrypted_master_key), password_key, user_id
    )


def _unwrap_symmetric(wrapping_key: bytes, wrapped: bytes) -> bytes:
    """Unwrap a symmetrically-wrapped key (nonce(24) || ciphertext)."""
    nonce = wrapped[:24]
    ciphertext = wrapped[24:]
    return _crypto.decrypt(wrapping_key, ciphertext, nonce)


def _decrypt_private_key(
    master_key: bytes, encrypted_private_key: bytes, user_id: str
) -> bytes:
    """Decrypt the user's X25519 private key via vault-core."""
    if not encrypted_private_key:
        return b""
    return _crypto.decrypt_private_key_from_master(
        master_key, bytes(encrypted_private_key), user_id
    )


def _decrypt_blob(blob_data: bytes, item_key: bytes, user_id: str) -> bytes:
    """Decrypt a blob (inline or downloaded) via vault-core."""
    return _crypto.decrypt_blob(item_key, blob_data, user_id)


def _try_decrypt_inline(encrypted_blob_b64: str, item_key: bytes, user_id: str) -> dict[str, Any] | None:
    """Decrypt an inline base64-encoded encrypted blob via vault-core."""
    result = _crypto.decrypt_inline_envelope(item_key, encrypted_blob_b64, user_id)
    if result is None:
        return None
    return dict(result)


# Key under which an opened drop item keeps its file bytes.
_DROP_DATA = "_drop_data"


def _is_drop_item(item: dict[str, Any]) -> bool:
    """A claimed drop or inbox submission, still in the drop format (#331)."""
    return item.get("source") in ("drop", "inbox")


def _drop_item_blob(item_id: str, item_key: bytes, blob: bytes) -> dict[str, Any] | None:
    """Open a drop-format item into the dict shape ``ls`` and ``get_file`` read."""
    try:
        opened = _crypto.decrypt_drop_item(item_key, blob, item_id)
    except ValueError:
        return None
    data = bytes(opened["data"])
    return {
        "name": opened["name"],
        "item_type": "document",
        "filename": opened["name"],
        "mime_type": opened["mime_type"] or None,
        "file_size": len(data),
        _DROP_DATA: data,
    }


def _looks_base64(data: bytes) -> bool:
    """Heuristic: does *data* look like a base64 string rather than raw binary?"""
    if not data or len(data) < 4:
        return False
    try:
        text = data[:64].decode("ascii")
        return all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n\r" for c in text)
    except (UnicodeDecodeError, ValueError):
        return False


# ── Padding (native Rust via PyO3) ──────────────────────────────────────

_pad_plaintext = _crypto.pad_plaintext
_unpad = _crypto.unpad_plaintext


# ── Envelope (matches vault-core) ───────────────────────────────────────


def _build_envelope(filename: str, file_data: bytes, mime_type: str = "application/octet-stream") -> bytes:
    return _crypto.build_envelope(filename, file_data, mime_type)


def _parse_envelope(data: bytes) -> tuple[str, bytes]:
    result = _crypto.parse_envelope_native(data, "unknown")
    return result["name"], bytes(result["data"])


# ── Drop helpers (native Rust via PyO3) ─────────────────────────────────

_derive_drop_lookup_key = _crypto.derive_drop_lookup_key
_wrap_drop_key = _crypto.wrap_drop_key
_unwrap_drop_key = _crypto.unwrap_drop_key
_generate_mnemonic = _crypto.generate_bip39_mnemonic


def _derive_drop_wrapping_key(mnemonic: str, version: int = 2) -> bytes:
    return _crypto.derive_drop_wrapping_key(mnemonic, version)


def _parse_api_key(raw_key: str) -> tuple[str, bytes]:
    """Parse a ``vk_prefix_secret`` API key. Returns ``(prefix, secret_bytes)``."""
    result = _crypto.parse_api_key(raw_key)
    return result["prefix"], result["secret"]


def _derive_api_key_keys(secret: bytes) -> tuple[bytes, bytes]:
    """Derive (wrapping_key, auth_key) from API key secret via HKDF-SHA256."""
    result = _crypto.derive_api_key_keys(secret)
    return result["wrapping_key"], result["auth_key"]


def _parse_expires(s: str) -> str:
    """Parse a duration string like '24h', '7d', '1y' into an RFC 3339 timestamp."""
    from datetime import datetime, timedelta, timezone

    s = s.strip()
    if s.endswith("h"):
        delta = timedelta(hours=int(s[:-1]))
    elif s.endswith("d"):
        delta = timedelta(days=int(s[:-1]))
    elif s.endswith("y"):
        delta = timedelta(days=int(s[:-1]) * 365)
    else:
        raise VaultError(f"Invalid expiry format '{s}' (use e.g. '24h', '7d', '1y')")

    return (datetime.now(timezone.utc) + delta).isoformat()
