"""Sync and async API clients for BlindKeep."""

from __future__ import annotations

from typing import Any, Optional

import httpx

from .types import (
    ApiKeyGrantResponse,
    ApiKeyResponse,
    AuditEntry,
    AuthResponse,
    BalanceResponse,
    CertificateResponse,
    CheckoutResponse,
    ClientParamsResponse,
    DeadmanStatus,
    DropCreateResponse,
    DropResponse,
    EventLogAppendResponse,
    EventLogEntryResponse,
    EventLogProofResponse,
    EventLogResponse,
    GrantAccessResponse,
    GrantResponse,
    GroupResponse,
    HeirAccessResponse,
    InboxInfoResponse,
    InboxResponse,
    ItemResponse,
    LookupResponse,
    MagicLinkAuthResponse,
    NotarizationResponse,
    NotaryKeyResponse,
    PasskeyInfo,
    RecoveryParamsResponse,
    SenderUploadResponse,
    ShareResult,
    TopupEntry,
    UploadUrlResponse,
    UserProfile,
    VerifyResult,
    WillResponse,
)


DEFAULT_API_URL = "https://api.blindkeep.com"


class VaultAPIError(Exception):
    """Raised when the BlindKeep API returns a non-success status."""

    def __init__(self, status_code: int, detail: str):
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"HTTP {status_code}: {detail}")


class _VaultClientBase:
    """Shared helpers for sync and async clients."""

    def __init__(self, base_url: str = DEFAULT_API_URL, token: str | None = None):
        self.base_url = base_url.rstrip("/")
        self.token = token

    def _url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def _auth_headers(self) -> dict[str, str]:
        if self.token:
            return {"Authorization": f"Bearer {self.token}"}
        return {}

    def _set_token(self, data: dict[str, Any]) -> None:
        if "token" in data:
            self.token = data["token"]

    @staticmethod
    def _check(resp: httpx.Response) -> None:
        if resp.status_code >= 400:
            try:
                detail = resp.json()
            except Exception:
                detail = resp.text
            raise VaultAPIError(resp.status_code, str(detail))

    @staticmethod
    def _json(resp: httpx.Response) -> Any:
        if resp.status_code == 204:
            return None
        return resp.json()


# ══════════════════════════════════════════════════════════════════════════════
#  Synchronous client
# ══════════════════════════════════════════════════════════════════════════════


class VaultClient(_VaultClientBase):
    """Synchronous BlindKeep API client backed by httpx.Client."""

    def __init__(self, base_url: str = DEFAULT_API_URL, token: str | None = None):
        super().__init__(base_url, token)
        self._http = httpx.Client(timeout=60.0)

    def close(self) -> None:
        """Close the underlying HTTP connection."""
        self._http.close()

    def __enter__(self) -> VaultClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ── internal ──────────────────────────────────────────────────────────

    def _get(self, path: str, *, auth: bool = True, params: dict | None = None) -> httpx.Response:
        headers = self._auth_headers() if auth else {}
        resp = self._http.get(self._url(path), headers=headers, params=params)
        self._check(resp)
        return resp

    def _post(self, path: str, *, auth: bool = True, json: Any = None) -> httpx.Response:
        headers = self._auth_headers() if auth else {}
        resp = self._http.post(self._url(path), headers=headers, json=json)
        self._check(resp)
        return resp

    def _put(self, path: str, *, auth: bool = True, json: Any = None) -> httpx.Response:
        headers = self._auth_headers() if auth else {}
        resp = self._http.put(self._url(path), headers=headers, json=json)
        self._check(resp)
        return resp

    def _delete(self, path: str, *, auth: bool = True) -> httpx.Response:
        headers = self._auth_headers() if auth else {}
        resp = self._http.delete(self._url(path), headers=headers)
        self._check(resp)
        return resp

    # ── Auth ──────────────────────────────────────────────────────────────

    def register(
        self,
        email: str,
        auth_key: str,
        public_key: list[int],
        encrypted_private_key: list[int],
        client_salt: list[int] | None = None,
        encrypted_master_key: list[int] | None = None,
    ) -> AuthResponse:
        """Register a new account.

        On success the client token is set automatically.

        Args:
            email: Account email address.
            auth_key: Derived authentication key (hex).
            public_key: X25519 public key bytes.
            encrypted_private_key: Encrypted private key bytes.
            client_salt: Optional client-side Argon2 salt.
            encrypted_master_key: Optional wrapped master key (V1 key format).

        Returns:
            Authentication response containing the session token.

        Raises:
            VaultAPIError: If registration fails (e.g. duplicate email).
        """
        body: dict[str, Any] = {
            "email": email,
            "auth_key": auth_key,
            "public_key": public_key,
            "encrypted_private_key": encrypted_private_key,
        }
        if client_salt is not None:
            body["client_salt"] = client_salt
        if encrypted_master_key is not None:
            body["encrypted_master_key"] = encrypted_master_key
        data = self._json(self._post("/auth/register", auth=False, json=body))
        self._set_token(data)
        return data

    def login(self, email: str, auth_key: str) -> AuthResponse:
        """Authenticate with email and derived auth key.

        On success the client token is set automatically.

        Args:
            email: Account email address.
            auth_key: Derived authentication key (hex).

        Raises:
            VaultAPIError: If credentials are invalid.
        """
        data = self._json(self._post("/auth/login", auth=False, json={"email": email, "auth_key": auth_key}))
        self._set_token(data)
        return data

    def lookup(self, email: str) -> LookupResponse:
        """Check whether an account exists for the given email."""
        return self._json(self._post("/auth/lookup", auth=False, json={"email": email}))

    def client_params(self, email: str) -> ClientParamsResponse:
        """Fetch key-derivation parameters for the given email."""
        return self._json(self._post("/auth/client-params", auth=False, json={"email": email}))

    def verify_email(self, token: str) -> dict[str, Any]:
        """Verify an email address using the token from the verification email."""
        return self._json(self._post("/auth/verify-email", auth=False, json={"token": token}))

    def magic_link(self, email: str) -> dict[str, Any]:
        """Request a magic-link login email for the given address."""
        return self._json(self._post("/auth/magic-link", auth=False, json={"email": email}))

    def verify_magic_link(self, token: str) -> MagicLinkAuthResponse:
        """Verify a magic-link token and authenticate.

        On success the client token is set automatically.
        """
        data = self._json(self._post("/auth/magic-link/verify", auth=False, json={"token": token}))
        self._set_token(data)
        return data

    def refresh(self) -> AuthResponse:
        """Refresh the current session token.

        On success the client token is updated automatically.
        """
        data = self._json(self._post("/auth/refresh", auth=True))
        self._set_token(data)
        return data

    def me(self) -> UserProfile:
        """Get the authenticated user's profile."""
        return self._json(self._get("/auth/me"))

    def set_password(
        self,
        auth_key: str,
        public_key: list[int],
        encrypted_private_key: list[int],
        client_salt: list[int] | None = None,
        current_auth_key: str | None = None,
        encrypted_master_key: list[int] | None = None,
        recovery_wrapped_master_key: list[int] | None = None,
        recovery_auth_key: str | None = None,
    ) -> AuthResponse:
        """Set or change the account password.

        Re-encrypts key material with new credentials. On success the client
        token is updated automatically.

        Args:
            auth_key: New derived authentication key (hex).
            public_key: New X25519 public key bytes.
            encrypted_private_key: Private key re-encrypted under new password.
            client_salt: Optional new client-side Argon2 salt.
            current_auth_key: Current auth key, required when changing an
                existing password.
            encrypted_master_key: Optional re-wrapped master key (V1 format).
            recovery_wrapped_master_key: Optional recovery-wrapped master key.
            recovery_auth_key: Optional new recovery auth key.

        Raises:
            VaultAPIError: If the current auth key is incorrect.
        """
        body: dict[str, Any] = {
            "auth_key": auth_key,
            "public_key": public_key,
            "encrypted_private_key": encrypted_private_key,
        }
        if client_salt is not None:
            body["client_salt"] = client_salt
        if current_auth_key is not None:
            body["current_auth_key"] = current_auth_key
        if encrypted_master_key is not None:
            body["encrypted_master_key"] = encrypted_master_key
        if recovery_wrapped_master_key is not None:
            body["recovery_wrapped_master_key"] = recovery_wrapped_master_key
        if recovery_auth_key is not None:
            body["recovery_auth_key"] = recovery_auth_key
        data = self._json(self._post("/auth/set-password", json=body))
        self._set_token(data)
        return data

    def setup_keys(
        self,
        public_key: list[int],
        encrypted_private_key: list[int],
        client_salt: list[int],
        encrypted_master_key: list[int] | None = None,
    ) -> AuthResponse:
        """Set up encryption keys after magic-link authentication.

        Called once after the first magic-link login to establish key material.

        Args:
            public_key: X25519 public key bytes.
            encrypted_private_key: Encrypted private key bytes.
            client_salt: Client-side Argon2 salt.
            encrypted_master_key: Optional wrapped master key (V1 format).
        """
        body: dict[str, Any] = {
            "public_key": public_key,
            "encrypted_private_key": encrypted_private_key,
            "client_salt": client_salt,
        }
        if encrypted_master_key is not None:
            body["encrypted_master_key"] = encrypted_master_key
        data = self._json(self._post("/auth/setup-keys", json=body))
        self._set_token(data)
        return data

    def migrate_keys(
        self,
        encrypted_master_key: list[int],
        encrypted_private_key: list[int],
        items: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Migrate account keys to the V1 master-key format.

        Re-wraps all item keys under the new master key in a single atomic
        operation.

        Args:
            encrypted_master_key: New encrypted master key.
            encrypted_private_key: Private key re-encrypted under master key.
            items: List of item dicts with re-wrapped keys.
        """
        return self._json(self._post("/auth/migrate-keys", json={
            "encrypted_master_key": encrypted_master_key,
            "encrypted_private_key": encrypted_private_key,
            "items": items,
        }))

    def rotate_master_key(
        self,
        encrypted_master_key: list[int],
        encrypted_private_key: list[int],
        items: list[dict[str, Any]],
        recovery_wrapped_master_key: list[int] | None = None,
        passkey_rewraps: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Rotate the master key, re-wrapping all item keys.

        Args:
            encrypted_master_key: New encrypted master key.
            encrypted_private_key: Private key re-encrypted under new master key.
            items: List of item dicts with re-wrapped keys.
            recovery_wrapped_master_key: Optional re-wrapped recovery key.
            passkey_rewraps: Optional passkey PRF rewrap payloads.
        """
        body: dict[str, Any] = {
            "encrypted_master_key": encrypted_master_key,
            "encrypted_private_key": encrypted_private_key,
            "items": items,
        }
        if recovery_wrapped_master_key is not None:
            body["recovery_wrapped_master_key"] = recovery_wrapped_master_key
        if passkey_rewraps is not None:
            body["passkey_rewraps"] = passkey_rewraps
        return self._json(self._post("/auth/rotate-master-key", json=body))

    def upgrade_params(
        self,
        auth_key: str,
        encrypted_master_key: list[int],
        encrypted_private_key: list[int],
    ) -> dict[str, Any]:
        """Upgrade key-derivation parameters (e.g. Argon2 cost increase).

        Args:
            auth_key: Re-derived auth key using new parameters.
            encrypted_master_key: Master key re-encrypted with new params.
            encrypted_private_key: Private key re-encrypted with new params.
        """
        return self._json(self._post("/auth/upgrade-params", json={
            "auth_key": auth_key,
            "encrypted_master_key": encrypted_master_key,
            "encrypted_private_key": encrypted_private_key,
        }))

    def recovery_params(self, email: str) -> RecoveryParamsResponse:
        """Fetch recovery parameters for the given email.

        Does not require authentication.
        """
        return self._json(self._post("/auth/recovery-params", auth=False, json={"email": email}))

    def recover(
        self,
        email: str,
        recovery_auth_key: str,
        new_auth_key: str,
        new_client_salt: list[int],
        new_encrypted_master_key: list[int],
        new_encrypted_private_key: list[int],
        new_public_key: list[int],
        new_recovery_wrapped_master_key: list[int],
        new_recovery_auth_key: str,
    ) -> AuthResponse:
        """Recover an account using the recovery key.

        Replaces all key material and sets a new password. On success
        the client token is set automatically.

        Args:
            email: Account email address.
            recovery_auth_key: Auth key derived from the recovery phrase.
            new_auth_key: New password-derived auth key.
            new_client_salt: New client-side Argon2 salt.
            new_encrypted_master_key: New encrypted master key.
            new_encrypted_private_key: New encrypted private key.
            new_public_key: New X25519 public key.
            new_recovery_wrapped_master_key: Master key re-wrapped for recovery.
            new_recovery_auth_key: New recovery auth key.

        Raises:
            VaultAPIError: If the recovery auth key is invalid.
        """
        data = self._json(self._post("/auth/recover", auth=False, json={
            "email": email,
            "recovery_auth_key": recovery_auth_key,
            "new_auth_key": new_auth_key,
            "new_client_salt": new_client_salt,
            "new_encrypted_master_key": new_encrypted_master_key,
            "new_encrypted_private_key": new_encrypted_private_key,
            "new_public_key": new_public_key,
            "new_recovery_wrapped_master_key": new_recovery_wrapped_master_key,
            "new_recovery_auth_key": new_recovery_auth_key,
        }))
        self._set_token(data)
        return data

    def set_recovery_key(
        self,
        recovery_wrapped_master_key: list[int],
        recovery_auth_key: str,
        recovery_version: int = 3,
    ) -> dict[str, Any]:
        """Configure or update the account recovery key.

        Args:
            recovery_wrapped_master_key: Master key wrapped for recovery.
            recovery_auth_key: Auth key derived from the recovery phrase.
            recovery_version: Recovery protocol version (default 3).
        """
        return self._json(self._post("/auth/recovery-key", json={
            "recovery_wrapped_master_key": recovery_wrapped_master_key,
            "recovery_auth_key": recovery_auth_key,
            "recovery_version": recovery_version,
        }))

    def close_account(self, auth_key: str) -> dict[str, Any]:
        """Permanently close the account and delete all data.

        Args:
            auth_key: Current auth key for confirmation.

        Raises:
            VaultAPIError: If the auth key is incorrect.
        """
        return self._json(self._post("/auth/close-account", json={"auth_key": auth_key}))

    # ── Items ─────────────────────────────────────────────────────────────

    def create_item(
        self,
        wrapped_key: list[int],
        nonce: list[int],
        item_type: str = "encrypted",
        encrypted_blob: str | None = None,
        s3_key: str | None = None,
        metadata: Any = None,
        size_bytes: int | None = None,
        file_blob_key: str | None = None,
    ) -> ItemResponse:
        """Create an encrypted vault item.

        Args:
            wrapped_key: Item key wrapped with the user's master/public key.
            nonce: Encryption nonce.
            item_type: Item type identifier (default ``"encrypted"``).
            encrypted_blob: Base64-encoded inline encrypted blob.
            s3_key: S3 object key for file-backed items (from
                [`get_upload_url`][blindkeep.client.VaultClient.get_upload_url]).
            metadata: Optional plaintext metadata dict.
            size_bytes: Blob size in bytes (file-backed items).
            file_blob_key: Optional separate file-blob encryption key.

        Raises:
            VaultAPIError: On server-side validation failure.
        """
        body: dict[str, Any] = {
            "wrapped_key": wrapped_key,
            "nonce": nonce,
            "item_type": item_type,
        }
        if encrypted_blob is not None:
            body["encrypted_blob"] = encrypted_blob
        if s3_key is not None:
            body["s3_key"] = s3_key
        if metadata is not None:
            body["metadata"] = metadata
        if size_bytes is not None:
            body["size_bytes"] = size_bytes
        if file_blob_key is not None:
            body["file_blob_key"] = file_blob_key
        return self._json(self._post("/items", json=body))

    def list_items(self) -> list[ItemResponse]:
        """List all vault items for the authenticated user."""
        return self._json(self._get("/items"))

    def get_item(self, item_id: str) -> ItemResponse:
        """Get a single vault item by ID."""
        return self._json(self._get(f"/items/{item_id}"))

    def delete_item(self, item_id: str) -> None:
        """Delete a vault item by ID."""
        self._delete(f"/items/{item_id}")

    def get_upload_url(self, size_bytes: int) -> UploadUrlResponse:
        """Get a pre-signed S3 upload URL for a file-backed item.

        Args:
            size_bytes: Size of the file to upload.
        """
        return self._json(self._post("/items/upload-url", json={"size_bytes": size_bytes}))

    def get_item_blob(self, item_id: str) -> bytes:
        """Download the encrypted blob for a vault item."""
        return self._get(f"/items/{item_id}/blob").content

    def upload_blob(self, upload_url: str, data: bytes) -> None:
        """Upload encrypted data to a pre-signed URL.

        Args:
            upload_url: Pre-signed URL from
                [`get_upload_url`][blindkeep.client.VaultClient.get_upload_url].
            data: Encrypted blob bytes.

        Raises:
            VaultAPIError: If the upload fails.
        """
        resp = self._http.put(upload_url, content=data)
        if resp.status_code >= 400:
            raise VaultAPIError(resp.status_code, resp.text)

    # ── Groups ────────────────────────────────────────────────────────────

    def create_group(
        self,
        encrypted_blob: str,
        wrapped_key: list[int],
        nonce: list[int],
    ) -> GroupResponse:
        """Create an encrypted group (folder).

        Args:
            encrypted_blob: Base64-encoded encrypted group metadata.
            wrapped_key: Group key wrapped with the user's key.
            nonce: Encryption nonce.
        """
        return self._json(self._post("/groups", json={
            "encrypted_blob": encrypted_blob,
            "wrapped_key": wrapped_key,
            "nonce": nonce,
        }))

    def list_groups(self) -> list[GroupResponse]:
        """List all groups for the authenticated user."""
        return self._json(self._get("/groups"))

    def get_group(self, group_id: str) -> GroupResponse:
        """Get a single group by ID."""
        return self._json(self._get(f"/groups/{group_id}"))

    def update_group(
        self,
        group_id: str,
        encrypted_blob: str,
        wrapped_key: list[int],
        nonce: list[int],
    ) -> GroupResponse:
        """Update an encrypted group's metadata.

        Args:
            group_id: Group to update.
            encrypted_blob: New base64-encoded encrypted group metadata.
            wrapped_key: Group key wrapped with the user's key.
            nonce: Encryption nonce.
        """
        return self._json(self._put(f"/groups/{group_id}", json={
            "encrypted_blob": encrypted_blob,
            "wrapped_key": wrapped_key,
            "nonce": nonce,
        }))

    def delete_group(self, group_id: str) -> None:
        """Delete a group by ID."""
        self._delete(f"/groups/{group_id}")

    def add_item_to_group(self, group_id: str, item_id: str) -> None:
        """Add an item to a group."""
        self._post(f"/groups/{group_id}/items", json={"item_id": item_id})

    def remove_item_from_group(self, group_id: str, item_id: str) -> None:
        """Remove an item from a group."""
        self._delete(f"/groups/{group_id}/items/{item_id}")

    def list_group_items(self, group_id: str) -> list[ItemResponse]:
        """List all items in a group."""
        return self._json(self._get(f"/groups/{group_id}/items"))

    def list_item_groups(self, item_id: str) -> list[GroupResponse]:
        """List all groups that contain the given item."""
        return self._json(self._get(f"/items/{item_id}/groups"))

    # ── Grants ────────────────────────────────────────────────────────────

    def create_grant(
        self,
        grantee_email: str,
        wrapped_key: list[int],
        ephemeral_pubkey: list[int],
        policy: Any,
        item_id: str | None = None,
        group_id: str | None = None,
        file_wrapped_key: list[int] | None = None,
        claim_token_hash: str | None = None,
        claim_ciphertext: list[int] | None = None,
        wrapped_item_keys: Any = None,
    ) -> GrantResponse:
        """Create a grant to share an item or group with another user.

        Args:
            grantee_email: Recipient's email address.
            wrapped_key: Item/group key wrapped to the recipient's public key.
            ephemeral_pubkey: Ephemeral X25519 public key used for wrapping.
            policy: Access policy dict (view count, expiry, etc.).
            item_id: ID of the item to share (mutually exclusive with *group_id*).
            group_id: ID of the group to share.
            file_wrapped_key: Optional separately wrapped file-blob key.
            claim_token_hash: Hash of a claim token for link-based sharing.
            claim_ciphertext: Encrypted claim payload.
            wrapped_item_keys: Per-item wrapped keys (group grants).

        Raises:
            VaultAPIError: If the grantee account does not exist.
        """
        body: dict[str, Any] = {
            "grantee_email": grantee_email,
            "wrapped_key": wrapped_key,
            "ephemeral_pubkey": ephemeral_pubkey,
            "policy": policy,
        }
        if item_id is not None:
            body["item_id"] = item_id
        if group_id is not None:
            body["group_id"] = group_id
        if file_wrapped_key is not None:
            body["file_wrapped_key"] = file_wrapped_key
        if claim_token_hash is not None:
            body["claim_token_hash"] = claim_token_hash
        if claim_ciphertext is not None:
            body["claim_ciphertext"] = claim_ciphertext
        if wrapped_item_keys is not None:
            body["wrapped_item_keys"] = wrapped_item_keys
        return self._json(self._post("/grants", json=body))

    def list_grants(self) -> list[GrantResponse]:
        """List all grants (sent and received) for the authenticated user."""
        return self._json(self._get("/grants"))

    def get_grant(self, grant_id: str) -> GrantResponse:
        """Get a single grant by ID."""
        return self._json(self._get(f"/grants/{grant_id}"))

    def access_grant(self, grant_id: str, operation: str = "view") -> GrantAccessResponse:
        """Access a grant, decrementing its view count if applicable.

        Args:
            grant_id: Grant to access.
            operation: Operation type (default ``"view"``).
        """
        return self._json(self._post(f"/grants/{grant_id}/access", json={"operation": operation}))

    def revoke_grant(self, grant_id: str) -> None:
        """Revoke a grant by ID."""
        self._delete(f"/grants/{grant_id}")

    def get_grant_blob(self, grant_id: str, item_id: str | None = None) -> bytes:
        """Download the encrypted blob for a grant.

        Args:
            grant_id: Grant to download.
            item_id: Specific item within a group grant.
        """
        params = {"item_id": item_id} if item_id else None
        return self._get(f"/grants/{grant_id}/blob", params=params).content

    def rewrap_grant(
        self,
        grant_id: str,
        wrapped_key: list[int],
        ephemeral_pubkey: list[int],
        file_wrapped_key: list[int] | None = None,
        wrapped_item_keys: Any = None,
    ) -> GrantResponse:
        """Re-wrap a grant's key material (e.g. after recipient key rotation).

        Args:
            grant_id: Grant to re-wrap.
            wrapped_key: Newly wrapped key.
            ephemeral_pubkey: New ephemeral public key.
            file_wrapped_key: Optional re-wrapped file-blob key.
            wrapped_item_keys: Optional per-item re-wrapped keys.
        """
        body: dict[str, Any] = {
            "wrapped_key": wrapped_key,
            "ephemeral_pubkey": ephemeral_pubkey,
        }
        if file_wrapped_key is not None:
            body["file_wrapped_key"] = file_wrapped_key
        if wrapped_item_keys is not None:
            body["wrapped_item_keys"] = wrapped_item_keys
        return self._json(self._post(f"/grants/{grant_id}/rewrap", json=body))

    def resend_grant(self, grant_id: str) -> None:
        """Re-send the grant notification email to the recipient."""
        self._post(f"/grants/{grant_id}/resend")

    def send_grant_link(self, grant_id: str, share_url: str) -> None:
        """Send a sharing link for a grant to the recipient.

        Args:
            grant_id: Grant to share.
            share_url: URL the recipient will use to access the grant.
        """
        self._post(f"/grants/{grant_id}/send-link", json={"share_url": share_url})

    def claim_grant_token(self, grant_id: str, token_hash: str) -> dict[str, Any]:
        """Claim a grant using a link-based claim token.

        Args:
            grant_id: Grant to claim.
            token_hash: SHA-256 hash of the claim token.
        """
        return self._json(self._post(f"/grants/{grant_id}/claim-token", json={"token_hash": token_hash}))

    def preview_grant(self, grant_id: str, token_hash: str) -> dict[str, Any]:
        """Preview a grant without authentication (link-based access).

        Args:
            grant_id: Grant to preview.
            token_hash: SHA-256 hash of the claim token.
        """
        return self._json(self._post(f"/grants/{grant_id}/preview", auth=False, json={"token_hash": token_hash}))

    def get_preview_blob(self, grant_id: str, item_id: str | None = None) -> bytes:
        """Download the encrypted blob for a grant preview (no auth required).

        Args:
            grant_id: Grant to download.
            item_id: Specific item within a group grant.
        """
        params = {"item_id": item_id} if item_id else None
        return self._get(f"/grants/{grant_id}/preview-blob", auth=False, params=params).content

    # ── Drops ─────────────────────────────────────────────────────────────

    def get_drop_upload_url(self, size_bytes: int) -> dict[str, Any]:
        """Get a pre-signed upload URL for an anonymous drop.

        Does not require authentication.

        Args:
            size_bytes: Size of the file to upload.
        """
        return self._json(self._post("/drops/upload-url", auth=False, json={"size_bytes": size_bytes}))

    def create_drop(
        self,
        s3_key: str,
        size_bytes: int,
        nonce: list[int],
        wrapped_drop_key: list[int] | None = None,
        lookup_key: str | None = None,
        drop_key_version: int = 2,
        drop_group_id: str | None = None,
    ) -> DropCreateResponse:
        """Create an anonymous encrypted drop.

        Does not require authentication.

        Args:
            s3_key: S3 object key from the upload URL.
            size_bytes: Uploaded blob size in bytes.
            nonce: Encryption nonce.
            wrapped_drop_key: Optional wrapped drop key.
            lookup_key: Optional BIP39-derived lookup key for word-based retrieval.
            drop_key_version: Key derivation version (default 2).
            drop_group_id: Optional group ID to link multiple drops.
        """
        body: dict[str, Any] = {
            "s3_key": s3_key,
            "size_bytes": size_bytes,
            "nonce": nonce,
            "drop_key_version": drop_key_version,
        }
        if wrapped_drop_key is not None:
            body["wrapped_drop_key"] = wrapped_drop_key
        if lookup_key is not None:
            body["lookup_key"] = lookup_key
        if drop_group_id is not None:
            body["drop_group_id"] = drop_group_id
        return self._json(self._post("/drops", auth=False, json=body))

    def get_drop(self, drop_id: str) -> DropResponse:
        """Get drop metadata by ID (no auth required)."""
        return self._json(self._get(f"/drops/{drop_id}", auth=False))

    def get_drop_blob(self, drop_id: str) -> bytes:
        """Download the encrypted blob for a drop (no auth required)."""
        return self._get(f"/drops/{drop_id}/blob", auth=False).content

    def lookup_drop(self, lookup_key: str) -> list[DropResponse]:
        """Look up drops by their BIP39-derived lookup key (no auth required)."""
        return self._json(self._get(f"/drops/by-words/{lookup_key}", auth=False))

    def claim_drop(self, drop_id: str, wrapped_key: list[int], nonce: list[int]) -> ItemResponse:
        """Claim a drop, converting it into a vault item.

        Args:
            drop_id: Drop to claim.
            wrapped_key: Item key wrapped with the user's key.
            nonce: Encryption nonce.
        """
        return self._json(self._post(f"/drops/{drop_id}/claim", json={
            "wrapped_key": wrapped_key,
            "nonce": nonce,
        }))

    def share_drop(self, drop_id: str, emails: list[str], download_url: str) -> list[ShareResult]:
        """Send a drop download link to one or more email addresses.

        Args:
            drop_id: Drop to share.
            emails: Recipient email addresses.
            download_url: URL recipients will use to download the drop.
        """
        data = self._json(self._post(f"/drops/{drop_id}/share", auth=False, json={
            "emails": emails,
            "download_url": download_url,
        }))
        return data.get("results", [])

    # ── Notarization ──────────────────────────────────────────────────────

    def create_notarization(
        self,
        content_hash: str,
        blob_hash: str | None = None,
        item_id: str | None = None,
    ) -> dict[str, Any]:
        """Create a notarization (timestamp proof) for a content hash.

        Args:
            content_hash: SHA-256 hex hash of the content to notarize.
            blob_hash: Optional hash of the encrypted blob.
            item_id: Optional vault item to link the notarization to.
        """
        body: dict[str, Any] = {"content_hash": content_hash}
        if blob_hash is not None:
            body["blob_hash"] = blob_hash
        if item_id is not None:
            body["item_id"] = item_id
        return self._json(self._post("/notarizations", json=body))

    def list_notarizations(self) -> list[NotarizationResponse]:
        """List all notarizations for the authenticated user."""
        return self._json(self._get("/notarizations"))

    def get_notarization(self, notarization_id: str) -> NotarizationResponse:
        """Get a single notarization by ID."""
        return self._json(self._get(f"/notarizations/{notarization_id}"))

    def get_certificate(self, notarization_id: str) -> CertificateResponse:
        """Get the signed certificate for a notarization."""
        return self._json(self._get(f"/notarizations/{notarization_id}/certificate"))

    def verify_certificate(self, cert: dict[str, Any]) -> VerifyResult:
        """Verify a notarization certificate (no auth required).

        Args:
            cert: Certificate dict as returned by
                [`get_certificate`][blindkeep.client.VaultClient.get_certificate].
        """
        return self._json(self._post("/verify", auth=False, json=cert))

    def get_notary_key(self) -> NotaryKeyResponse:
        """Get the server's notary public key (no auth required)."""
        return self._json(self._get("/notary/key", auth=False))

    # ── Event Logs ────────────────────────────────────────────────────────

    def create_event_log(
        self,
        name: str,
        schema_uri: str | None = None,
        signing_pubkey: str | None = None,
        rate_limit_per_min: int | None = None,
    ) -> EventLogResponse:
        """Create a tamper-evident append-only event log.

        Args:
            name: Log name (1-100 chars, unique per user).
            schema_uri: Optional URI describing the event schema.
            signing_pubkey: Optional hex-encoded Ed25519 verifying key. When
                set, every appended entry must include a `client_signature`
                that verifies under this key.
            rate_limit_per_min: Optional per-(api_key, log) rate limit
                (1..=100000, defaults to 1000 server-side).

        Raises:
            VaultAPIError: 409 if a log with this name already exists.
        """
        body: dict[str, Any] = {"name": name}
        if schema_uri is not None:
            body["schema_uri"] = schema_uri
        if signing_pubkey is not None:
            body["signing_pubkey"] = signing_pubkey
        if rate_limit_per_min is not None:
            body["rate_limit_per_min"] = rate_limit_per_min
        return self._json(self._post("/event-logs", json=body))

    def list_event_logs(self) -> list[EventLogResponse]:
        """List the user's event logs.

        Scoped API keys with an `event_log_read` allowlist see only logs
        in their allowlist; owner sessions see everything.
        """
        return self._json(self._get("/event-logs"))

    def get_event_log(self, log_id: str) -> EventLogResponse:
        """Get a single event log by ID."""
        return self._json(self._get(f"/event-logs/{log_id}"))

    def delete_event_log(self, log_id: str) -> None:
        """Delete an event log and its entries.

        Owner-only — scoped API keys cannot delete logs even with read+write
        scope. Existing inclusion-proof certificates remain valid against
        historical roots; the server just stops answering queries for this
        log's entries.
        """
        self._delete(f"/event-logs/{log_id}")

    def append_event_log_entry(
        self,
        log_id: str,
        event: Any,
        client_signature: str | None = None,
    ) -> EventLogAppendResponse:
        """Append an entry to an event log.

        The server canonicalizes `event`, computes its SHA-256 (the
        `payload_hash`), assigns a `seq`, appends a Merkle leaf, and
        returns the inline inclusion proof so callers can store the
        certificate without a follow-up GET.

        Args:
            log_id: The target log's UUID.
            event: JSON-serializable payload (object, array, or scalar).
                Floats are rejected (canonical form is integer-only).
            client_signature: Hex-encoded Ed25519 signature over the
                canonical-JSON payload bytes. Required when the log was
                created with a `signing_pubkey`; rejected by the server
                otherwise.

        Raises:
            VaultAPIError: 400 on invalid payload, 403 on bad signature
                or scope, 429 on per-log rate-limit exceedance.
        """
        body: dict[str, Any] = {"event": event}
        if client_signature is not None:
            body["client_signature"] = client_signature
        return self._json(self._post(f"/event-logs/{log_id}/entries", json=body))

    def list_event_log_entries(
        self,
        log_id: str,
        from_seq: int | None = None,
        limit: int | None = None,
    ) -> list[EventLogEntryResponse]:
        """List entries in an event log, paginated by `seq`.

        Args:
            log_id: The log's UUID.
            from_seq: Lowest seq to return (defaults to 1).
            limit: Page size (1..=1000, defaults to 100).
        """
        params: dict[str, Any] = {}
        if from_seq is not None:
            params["from_seq"] = from_seq
        if limit is not None:
            params["limit"] = limit
        return self._json(self._get(f"/event-logs/{log_id}/entries", params=params or None))

    def get_event_log_entry(self, log_id: str, seq: int) -> EventLogEntryResponse:
        """Fetch a single entry by `seq`."""
        return self._json(self._get(f"/event-logs/{log_id}/entries/{seq}"))

    def get_event_log_entry_proof(self, log_id: str, seq: int) -> EventLogProofResponse:
        """Fetch the inclusion-proof certificate for an entry.

        The cert mirrors the notarization-certificate shape so the same
        offline verifier can consume both. Use `verify_inclusion` and
        `verify_notarization` to check it without server round-trips.
        """
        return self._json(self._get(f"/event-logs/{log_id}/entries/{seq}/proof"))

    # ── Wills ─────────────────────────────────────────────────────────────

    def create_will(
        self,
        heir_email: str,
        encrypted_will_key: list[int],
        ephemeral_pubkey: list[int],
        wrapped_items: Any,
        grace_days: int = 30,
        lookup_key: str | None = None,
        will_key_version: int = 2,
    ) -> WillResponse:
        """Create a digital will for inheritance.

        Args:
            heir_email: Heir's email address.
            encrypted_will_key: Will key encrypted to the heir's public key.
            ephemeral_pubkey: Ephemeral X25519 public key.
            wrapped_items: List of item dicts with wrapped keys for the heir.
            grace_days: Days after dead-man trigger before heir gains access
                (default 30).
            lookup_key: Optional BIP39-derived lookup key for word-based access.
            will_key_version: Key derivation version (default 2).
        """
        body: dict[str, Any] = {
            "heir_email": heir_email,
            "encrypted_will_key": encrypted_will_key,
            "ephemeral_pubkey": ephemeral_pubkey,
            "wrapped_items": wrapped_items,
            "grace_days": grace_days,
            "will_key_version": will_key_version,
        }
        if lookup_key is not None:
            body["lookup_key"] = lookup_key
        return self._json(self._post("/wills", json=body))

    def get_will(self) -> WillResponse:
        """Get the authenticated user's will."""
        return self._json(self._get("/wills"))

    def update_will(
        self,
        heir_email: str,
        encrypted_will_key: list[int],
        ephemeral_pubkey: list[int],
        wrapped_items: Any,
        grace_days: int = 30,
        lookup_key: str | None = None,
        will_key_version: int = 2,
    ) -> WillResponse:
        """Update the existing will.

        Args:
            heir_email: Heir's email address.
            encrypted_will_key: Will key encrypted to the heir's public key.
            ephemeral_pubkey: Ephemeral X25519 public key.
            wrapped_items: List of item dicts with wrapped keys for the heir.
            grace_days: Days after dead-man trigger before heir gains access
                (default 30).
            lookup_key: Optional BIP39-derived lookup key for word-based access.
            will_key_version: Key derivation version (default 2).
        """
        body: dict[str, Any] = {
            "heir_email": heir_email,
            "encrypted_will_key": encrypted_will_key,
            "ephemeral_pubkey": ephemeral_pubkey,
            "wrapped_items": wrapped_items,
            "grace_days": grace_days,
            "will_key_version": will_key_version,
        }
        if lookup_key is not None:
            body["lookup_key"] = lookup_key
        return self._json(self._put("/wills", json=body))

    def delete_will(self) -> None:
        """Delete the authenticated user's will."""
        self._delete("/wills")

    def heir_access(self, token: str) -> HeirAccessResponse:
        """Access a will as the heir using an email token (no auth required)."""
        return self._json(self._get(f"/will/access/{token}", auth=False))

    def heir_access_by_words(self, lookup_key: str) -> HeirAccessResponse:
        """Access a will as the heir using a BIP39 lookup key (no auth required)."""
        return self._json(self._get(f"/will/access-words/{lookup_key}", auth=False))

    def heir_blob(self, token: str, item_id: str) -> bytes:
        """Download an inherited item's blob using an email token (no auth required)."""
        return self._get(f"/will/access/{token}/blob/{item_id}", auth=False).content

    def heir_blob_by_words(self, lookup_key: str, item_id: str) -> bytes:
        """Download an inherited item's blob using a BIP39 lookup key (no auth required)."""
        return self._get(f"/will/access-words/{lookup_key}/blob/{item_id}", auth=False).content

    # ── Dead Man's Switch ─────────────────────────────────────────────────

    def enable_deadman(self, interval_days: int) -> dict[str, Any]:
        """Enable the dead man's switch with the given check-in interval.

        Args:
            interval_days: Number of days between required check-ins.
        """
        return self._json(self._post("/deadman", json={"interval_days": interval_days}))

    def get_deadman(self) -> DeadmanStatus:
        """Get the current dead man's switch status."""
        return self._json(self._get("/deadman"))

    def checkin_deadman(self) -> dict[str, Any]:
        """Check in to reset the dead man's switch timer."""
        return self._json(self._post("/deadman/checkin"))

    def disable_deadman(self) -> None:
        """Disable the dead man's switch."""
        self._delete("/deadman")

    # ── Passkeys ──────────────────────────────────────────────────────────

    def passkey_register_begin(self) -> dict[str, Any]:
        """Begin WebAuthn passkey registration (returns challenge options)."""
        return self._json(self._post("/passkeys/register/begin"))

    def passkey_register_finish(
        self,
        state_id: str,
        credential: Any,
        name: str,
        prf_salt: str,
    ) -> dict[str, Any]:
        """Complete passkey registration.

        Args:
            state_id: State ID from the begin step.
            credential: WebAuthn credential response from the authenticator.
            name: Human-readable name for this passkey.
            prf_salt: PRF salt for master-key wrapping.
        """
        return self._json(self._post("/passkeys/register/finish", json={
            "state_id": state_id,
            "credential": credential,
            "name": name,
            "prf_salt": prf_salt,
        }))

    def passkey_auth_begin(self, email: str) -> dict[str, Any]:
        """Begin passkey authentication (returns challenge options)."""
        return self._json(self._post("/auth/passkey/begin", auth=False, json={"email": email}))

    def passkey_auth_finish(self, state_id: str, credential: Any) -> dict[str, Any]:
        """Complete passkey authentication.

        On success the client token is set automatically.

        Args:
            state_id: State ID from the begin step.
            credential: WebAuthn credential response from the authenticator.
        """
        data = self._json(self._post("/auth/passkey/finish", auth=False, json={
            "state_id": state_id,
            "credential": credential,
        }))
        self._set_token(data)
        return data

    def passkey_activate_prf_begin(self, credential_id: str) -> dict[str, Any]:
        """Begin PRF activation for an existing passkey."""
        return self._json(self._post(f"/passkeys/{credential_id}/prf/begin"))

    def passkey_activate_prf_finish(
        self,
        credential_id: str,
        state_id: str,
        credential: Any,
        prf_wrapped_master_key: list[int],
    ) -> dict[str, Any]:
        """Complete PRF activation, storing a PRF-wrapped master key.

        Args:
            credential_id: Passkey credential to activate PRF for.
            state_id: State ID from the begin step.
            credential: WebAuthn credential response with PRF output.
            prf_wrapped_master_key: Master key wrapped using the PRF output.
        """
        return self._json(self._post(f"/passkeys/{credential_id}/prf/finish", json={
            "state_id": state_id,
            "credential": credential,
            "prf_wrapped_master_key": prf_wrapped_master_key,
        }))

    def list_passkeys(self) -> list[PasskeyInfo]:
        """List all registered passkeys for the authenticated user."""
        return self._json(self._get("/passkeys"))

    def delete_passkey(self, passkey_id: str) -> dict[str, Any]:
        """Delete a passkey by ID."""
        return self._json(self._delete(f"/passkeys/{passkey_id}"))

    # ── Billing ───────────────────────────────────────────────────────────

    def get_balance(self) -> BalanceResponse:
        """Get the current storage balance for the authenticated user."""
        return self._json(self._get("/billing/balance"))

    def get_billing_history(self) -> list[TopupEntry]:
        """Get the billing/top-up history for the authenticated user."""
        return self._json(self._get("/billing/history"))

    def create_checkout(self, gb_years: float, for_owner_id: str | None = None) -> CheckoutResponse:
        """Create a payment checkout session.

        Args:
            gb_years: Amount of storage to purchase in GB-years.
            for_owner_id: Optional user ID to gift storage to.
        """
        body: dict[str, Any] = {"gb_years": gb_years}
        if for_owner_id is not None:
            body["for_owner_id"] = for_owner_id
        return self._json(self._post("/billing/checkout", json=body))

    # ── Audit ─────────────────────────────────────────────────────────────

    def get_audit_log(
        self,
        resource_type: str | None = None,
        resource_id: str | None = None,
        limit: int | None = None,
    ) -> list[AuditEntry]:
        """Fetch the audit log, optionally filtered by resource.

        Args:
            resource_type: Filter by resource type (e.g. ``"item"``, ``"grant"``).
            resource_id: Filter by specific resource ID.
            limit: Maximum number of entries to return.
        """
        params: dict[str, Any] = {}
        if resource_type is not None:
            params["resource_type"] = resource_type
        if resource_id is not None:
            params["resource_id"] = resource_id
        if limit is not None:
            params["limit"] = limit
        return self._json(self._get("/audit-log", params=params or None))

    def report_event(self, action: str, details: Any = None) -> None:
        """Report a client-side audit event.

        Args:
            action: Event action identifier.
            details: Optional event details.
        """
        body: dict[str, Any] = {"action": action}
        if details is not None:
            body["details"] = details
        self._post("/audit-log/event", json=body)

    # ── API Keys ─────────────────────────────────────────────────────────

    def create_api_key(
        self,
        name: str,
        auth_key: str,
        encrypted_private_key: list[int] | None = None,
        public_key: list[int] | None = None,
        wrapped_master_key: list[int] | None = None,
        read_only: bool = False,
        scoped: bool = False,
        expires_at: str | None = None,
    ) -> ApiKeyResponse:
        """Create a new API key.

        Args:
            name: Human-readable key name.
            auth_key: Derived auth key for the API key.
            encrypted_private_key: Optional encrypted private key for the API key.
            public_key: Optional X25519 public key for the API key.
            wrapped_master_key: Optional master key wrapped for the API key.
            read_only: If ``True``, the key can only read data.
            scoped: If ``True``, the key can only access explicitly granted items.
            expires_at: Optional ISO 8601 expiration timestamp.
        """
        body: dict[str, Any] = {
            "name": name,
            "auth_key": auth_key,
            "read_only": read_only,
            "scoped": scoped,
        }
        if encrypted_private_key is not None:
            body["encrypted_private_key"] = encrypted_private_key
        if public_key is not None:
            body["public_key"] = public_key
        if wrapped_master_key is not None:
            body["wrapped_master_key"] = wrapped_master_key
        if expires_at is not None:
            body["expires_at"] = expires_at
        return self._json(self._post("/api-keys", json=body))

    def list_api_keys(self) -> list[ApiKeyResponse]:
        """List all API keys for the authenticated user."""
        return self._json(self._get("/api-keys"))

    def revoke_api_key(self, key_id: str) -> None:
        """Revoke an API key by ID."""
        self._delete(f"/api-keys/{key_id}")

    def create_api_key_grant(
        self,
        key_id: str,
        item_id: str,
        wrapped_key: list[int],
        ephemeral_pubkey: list[int],
        nonce: list[int],
    ) -> ApiKeyGrantResponse:
        """Grant a scoped API key access to a specific item.

        Args:
            key_id: API key to grant access to.
            item_id: Item to grant access to.
            wrapped_key: Item key wrapped to the API key's public key.
            ephemeral_pubkey: Ephemeral X25519 public key.
            nonce: Encryption nonce.
        """
        return self._json(self._post(f"/api-keys/{key_id}/grants", json={
            "item_id": item_id,
            "wrapped_key": wrapped_key,
            "ephemeral_pubkey": ephemeral_pubkey,
            "nonce": nonce,
        }))

    def list_api_key_grants(self, key_id: str) -> list[ApiKeyGrantResponse]:
        """List all item grants for a scoped API key."""
        return self._json(self._get(f"/api-keys/{key_id}/grants"))

    def revoke_api_key_grant(self, key_id: str, grant_id: str) -> None:
        """Revoke an API key's access to a specific item."""
        self._delete(f"/api-keys/{key_id}/grants/{grant_id}")

    # ── Dead Drop Inboxes ─────────────────────────────────────────────────

    def create_inbox(self, slug: str | None = None, label: str | None = None) -> InboxResponse:
        """Create a dead-drop inbox for receiving anonymous submissions.

        Args:
            slug: Optional custom URL slug for the inbox.
            label: Optional human-readable label.
        """
        body: dict[str, Any] = {}
        if slug is not None:
            body["slug"] = slug
        if label is not None:
            body["label"] = label
        return self._json(self._post("/dead-drops", json=body))

    def list_inboxes(self) -> list[InboxResponse]:
        """List all dead-drop inboxes for the authenticated user."""
        return self._json(self._get("/dead-drops"))

    def delete_inbox(self, inbox_id: str) -> None:
        """Delete a dead-drop inbox by ID."""
        self._delete(f"/dead-drops/{inbox_id}")

    def get_inbox_info(self, id_or_slug: str) -> InboxInfoResponse:
        """Get public inbox info by ID or slug (no auth required)."""
        return self._json(self._get(f"/inbox/{id_or_slug}", auth=False))

    def get_inbox_upload_url(self, id_or_slug: str, size_bytes: int) -> SenderUploadResponse:
        """Get a pre-signed upload URL for submitting to an inbox (no auth required).

        Args:
            id_or_slug: Inbox ID or slug.
            size_bytes: Size of the file to upload.
        """
        return self._json(self._post(f"/inbox/{id_or_slug}/upload-url", auth=False, json={"size_bytes": size_bytes}))

    def complete_inbox_upload(
        self,
        id_or_slug: str,
        s3_key: str,
        wrapped_key: list[int],
        nonce: list[int],
        size_bytes: int,
    ) -> dict[str, Any]:
        """Complete an inbox submission after uploading the blob (no auth required).

        Args:
            id_or_slug: Inbox ID or slug.
            s3_key: S3 object key from the upload URL.
            wrapped_key: Submission key wrapped to the inbox owner's public key.
            nonce: Encryption nonce.
            size_bytes: Uploaded blob size in bytes.
        """
        return self._json(self._post(f"/inbox/{id_or_slug}/complete", auth=False, json={
            "s3_key": s3_key,
            "wrapped_key": wrapped_key,
            "nonce": nonce,
            "size_bytes": size_bytes,
        }))

    # ── Utility ───────────────────────────────────────────────────────────

    def get_public_key(self, email: str) -> dict[str, Any]:
        """Get the X25519 public key for a user by email (no auth required)."""
        return self._json(self._get("/users/public-key", auth=False, params={"email": email}))

    def get_config(self) -> dict[str, Any]:
        """Get server configuration (no auth required)."""
        return self._json(self._get("/config", auth=False))


# ══════════════════════════════════════════════════════════════════════════════
#  Async client
# ══════════════════════════════════════════════════════════════════════════════


class AsyncVaultClient(_VaultClientBase):
    """Asynchronous BlindKeep API client backed by httpx.AsyncClient.

    This class mirrors [`VaultClient`][blindkeep.VaultClient] exactly, with
    all methods converted to ``async``/``await``. Refer to
    [`VaultClient`][blindkeep.VaultClient] for detailed method documentation.
    """

    def __init__(self, base_url: str = DEFAULT_API_URL, token: str | None = None):
        super().__init__(base_url, token)
        self._http = httpx.AsyncClient(timeout=60.0)

    async def close(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> AsyncVaultClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    # ── internal ──────────────────────────────────────────────────────────

    async def _get(self, path: str, *, auth: bool = True, params: dict | None = None) -> httpx.Response:
        headers = self._auth_headers() if auth else {}
        resp = await self._http.get(self._url(path), headers=headers, params=params)
        self._check(resp)
        return resp

    async def _post(self, path: str, *, auth: bool = True, json: Any = None) -> httpx.Response:
        headers = self._auth_headers() if auth else {}
        resp = await self._http.post(self._url(path), headers=headers, json=json)
        self._check(resp)
        return resp

    async def _put(self, path: str, *, auth: bool = True, json: Any = None) -> httpx.Response:
        headers = self._auth_headers() if auth else {}
        resp = await self._http.put(self._url(path), headers=headers, json=json)
        self._check(resp)
        return resp

    async def _delete(self, path: str, *, auth: bool = True) -> httpx.Response:
        headers = self._auth_headers() if auth else {}
        resp = await self._http.delete(self._url(path), headers=headers)
        self._check(resp)
        return resp

    # ── Auth ──────────────────────────────────────────────────────────────

    async def register(
        self,
        email: str,
        auth_key: str,
        public_key: list[int],
        encrypted_private_key: list[int],
        client_salt: list[int] | None = None,
        encrypted_master_key: list[int] | None = None,
    ) -> AuthResponse:
        body: dict[str, Any] = {
            "email": email,
            "auth_key": auth_key,
            "public_key": public_key,
            "encrypted_private_key": encrypted_private_key,
        }
        if client_salt is not None:
            body["client_salt"] = client_salt
        if encrypted_master_key is not None:
            body["encrypted_master_key"] = encrypted_master_key
        data = self._json(await self._post("/auth/register", auth=False, json=body))
        self._set_token(data)
        return data

    async def login(self, email: str, auth_key: str) -> AuthResponse:
        data = self._json(await self._post("/auth/login", auth=False, json={"email": email, "auth_key": auth_key}))
        self._set_token(data)
        return data

    async def lookup(self, email: str) -> LookupResponse:
        return self._json(await self._post("/auth/lookup", auth=False, json={"email": email}))

    async def client_params(self, email: str) -> ClientParamsResponse:
        return self._json(await self._post("/auth/client-params", auth=False, json={"email": email}))

    async def verify_email(self, token: str) -> dict[str, Any]:
        return self._json(await self._post("/auth/verify-email", auth=False, json={"token": token}))

    async def magic_link(self, email: str) -> dict[str, Any]:
        return self._json(await self._post("/auth/magic-link", auth=False, json={"email": email}))

    async def verify_magic_link(self, token: str) -> MagicLinkAuthResponse:
        data = self._json(await self._post("/auth/magic-link/verify", auth=False, json={"token": token}))
        self._set_token(data)
        return data

    async def refresh(self) -> AuthResponse:
        data = self._json(await self._post("/auth/refresh", auth=True))
        self._set_token(data)
        return data

    async def me(self) -> UserProfile:
        return self._json(await self._get("/auth/me"))

    async def set_password(
        self,
        auth_key: str,
        public_key: list[int],
        encrypted_private_key: list[int],
        client_salt: list[int] | None = None,
        current_auth_key: str | None = None,
        encrypted_master_key: list[int] | None = None,
        recovery_wrapped_master_key: list[int] | None = None,
        recovery_auth_key: str | None = None,
    ) -> AuthResponse:
        body: dict[str, Any] = {
            "auth_key": auth_key,
            "public_key": public_key,
            "encrypted_private_key": encrypted_private_key,
        }
        if client_salt is not None:
            body["client_salt"] = client_salt
        if current_auth_key is not None:
            body["current_auth_key"] = current_auth_key
        if encrypted_master_key is not None:
            body["encrypted_master_key"] = encrypted_master_key
        if recovery_wrapped_master_key is not None:
            body["recovery_wrapped_master_key"] = recovery_wrapped_master_key
        if recovery_auth_key is not None:
            body["recovery_auth_key"] = recovery_auth_key
        data = self._json(await self._post("/auth/set-password", json=body))
        self._set_token(data)
        return data

    async def setup_keys(
        self,
        public_key: list[int],
        encrypted_private_key: list[int],
        client_salt: list[int],
        encrypted_master_key: list[int] | None = None,
    ) -> AuthResponse:
        body: dict[str, Any] = {
            "public_key": public_key,
            "encrypted_private_key": encrypted_private_key,
            "client_salt": client_salt,
        }
        if encrypted_master_key is not None:
            body["encrypted_master_key"] = encrypted_master_key
        data = self._json(await self._post("/auth/setup-keys", json=body))
        self._set_token(data)
        return data

    async def migrate_keys(
        self,
        encrypted_master_key: list[int],
        encrypted_private_key: list[int],
        items: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return self._json(await self._post("/auth/migrate-keys", json={
            "encrypted_master_key": encrypted_master_key,
            "encrypted_private_key": encrypted_private_key,
            "items": items,
        }))

    async def rotate_master_key(
        self,
        encrypted_master_key: list[int],
        encrypted_private_key: list[int],
        items: list[dict[str, Any]],
        recovery_wrapped_master_key: list[int] | None = None,
        passkey_rewraps: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "encrypted_master_key": encrypted_master_key,
            "encrypted_private_key": encrypted_private_key,
            "items": items,
        }
        if recovery_wrapped_master_key is not None:
            body["recovery_wrapped_master_key"] = recovery_wrapped_master_key
        if passkey_rewraps is not None:
            body["passkey_rewraps"] = passkey_rewraps
        return self._json(await self._post("/auth/rotate-master-key", json=body))

    async def upgrade_params(
        self,
        auth_key: str,
        encrypted_master_key: list[int],
        encrypted_private_key: list[int],
    ) -> dict[str, Any]:
        return self._json(await self._post("/auth/upgrade-params", json={
            "auth_key": auth_key,
            "encrypted_master_key": encrypted_master_key,
            "encrypted_private_key": encrypted_private_key,
        }))

    async def recovery_params(self, email: str) -> RecoveryParamsResponse:
        return self._json(await self._post("/auth/recovery-params", auth=False, json={"email": email}))

    async def recover(
        self,
        email: str,
        recovery_auth_key: str,
        new_auth_key: str,
        new_client_salt: list[int],
        new_encrypted_master_key: list[int],
        new_encrypted_private_key: list[int],
        new_public_key: list[int],
        new_recovery_wrapped_master_key: list[int],
        new_recovery_auth_key: str,
    ) -> AuthResponse:
        data = self._json(await self._post("/auth/recover", auth=False, json={
            "email": email,
            "recovery_auth_key": recovery_auth_key,
            "new_auth_key": new_auth_key,
            "new_client_salt": new_client_salt,
            "new_encrypted_master_key": new_encrypted_master_key,
            "new_encrypted_private_key": new_encrypted_private_key,
            "new_public_key": new_public_key,
            "new_recovery_wrapped_master_key": new_recovery_wrapped_master_key,
            "new_recovery_auth_key": new_recovery_auth_key,
        }))
        self._set_token(data)
        return data

    async def set_recovery_key(
        self,
        recovery_wrapped_master_key: list[int],
        recovery_auth_key: str,
        recovery_version: int = 3,
    ) -> dict[str, Any]:
        return self._json(await self._post("/auth/recovery-key", json={
            "recovery_wrapped_master_key": recovery_wrapped_master_key,
            "recovery_auth_key": recovery_auth_key,
            "recovery_version": recovery_version,
        }))

    async def close_account(self, auth_key: str) -> dict[str, Any]:
        return self._json(await self._post("/auth/close-account", json={"auth_key": auth_key}))

    # ── Items ─────────────────────────────────────────────────────────────

    async def create_item(
        self,
        wrapped_key: list[int],
        nonce: list[int],
        item_type: str = "encrypted",
        encrypted_blob: str | None = None,
        s3_key: str | None = None,
        metadata: Any = None,
        size_bytes: int | None = None,
        file_blob_key: str | None = None,
    ) -> ItemResponse:
        body: dict[str, Any] = {
            "wrapped_key": wrapped_key,
            "nonce": nonce,
            "item_type": item_type,
        }
        if encrypted_blob is not None:
            body["encrypted_blob"] = encrypted_blob
        if s3_key is not None:
            body["s3_key"] = s3_key
        if metadata is not None:
            body["metadata"] = metadata
        if size_bytes is not None:
            body["size_bytes"] = size_bytes
        if file_blob_key is not None:
            body["file_blob_key"] = file_blob_key
        return self._json(await self._post("/items", json=body))

    async def list_items(self) -> list[ItemResponse]:
        return self._json(await self._get("/items"))

    async def get_item(self, item_id: str) -> ItemResponse:
        return self._json(await self._get(f"/items/{item_id}"))

    async def delete_item(self, item_id: str) -> None:
        await self._delete(f"/items/{item_id}")

    async def get_upload_url(self, size_bytes: int) -> UploadUrlResponse:
        return self._json(await self._post("/items/upload-url", json={"size_bytes": size_bytes}))

    async def get_item_blob(self, item_id: str) -> bytes:
        return (await self._get(f"/items/{item_id}/blob")).content

    async def upload_blob(self, upload_url: str, data: bytes) -> None:
        resp = await self._http.put(upload_url, content=data)
        if resp.status_code >= 400:
            raise VaultAPIError(resp.status_code, resp.text)

    # ── Groups ────────────────────────────────────────────────────────────

    async def create_group(self, encrypted_blob: str, wrapped_key: list[int], nonce: list[int]) -> GroupResponse:
        return self._json(await self._post("/groups", json={
            "encrypted_blob": encrypted_blob, "wrapped_key": wrapped_key, "nonce": nonce,
        }))

    async def list_groups(self) -> list[GroupResponse]:
        return self._json(await self._get("/groups"))

    async def get_group(self, group_id: str) -> GroupResponse:
        return self._json(await self._get(f"/groups/{group_id}"))

    async def update_group(self, group_id: str, encrypted_blob: str, wrapped_key: list[int], nonce: list[int]) -> GroupResponse:
        return self._json(await self._put(f"/groups/{group_id}", json={
            "encrypted_blob": encrypted_blob, "wrapped_key": wrapped_key, "nonce": nonce,
        }))

    async def delete_group(self, group_id: str) -> None:
        await self._delete(f"/groups/{group_id}")

    async def add_item_to_group(self, group_id: str, item_id: str) -> None:
        await self._post(f"/groups/{group_id}/items", json={"item_id": item_id})

    async def remove_item_from_group(self, group_id: str, item_id: str) -> None:
        await self._delete(f"/groups/{group_id}/items/{item_id}")

    async def list_group_items(self, group_id: str) -> list[ItemResponse]:
        return self._json(await self._get(f"/groups/{group_id}/items"))

    async def list_item_groups(self, item_id: str) -> list[GroupResponse]:
        return self._json(await self._get(f"/items/{item_id}/groups"))

    # ── Grants ────────────────────────────────────────────────────────────

    async def create_grant(
        self,
        grantee_email: str,
        wrapped_key: list[int],
        ephemeral_pubkey: list[int],
        policy: Any,
        item_id: str | None = None,
        group_id: str | None = None,
        file_wrapped_key: list[int] | None = None,
        claim_token_hash: str | None = None,
        claim_ciphertext: list[int] | None = None,
        wrapped_item_keys: Any = None,
    ) -> GrantResponse:
        body: dict[str, Any] = {
            "grantee_email": grantee_email,
            "wrapped_key": wrapped_key,
            "ephemeral_pubkey": ephemeral_pubkey,
            "policy": policy,
        }
        if item_id is not None:
            body["item_id"] = item_id
        if group_id is not None:
            body["group_id"] = group_id
        if file_wrapped_key is not None:
            body["file_wrapped_key"] = file_wrapped_key
        if claim_token_hash is not None:
            body["claim_token_hash"] = claim_token_hash
        if claim_ciphertext is not None:
            body["claim_ciphertext"] = claim_ciphertext
        if wrapped_item_keys is not None:
            body["wrapped_item_keys"] = wrapped_item_keys
        return self._json(await self._post("/grants", json=body))

    async def list_grants(self) -> list[GrantResponse]:
        return self._json(await self._get("/grants"))

    async def get_grant(self, grant_id: str) -> GrantResponse:
        return self._json(await self._get(f"/grants/{grant_id}"))

    async def access_grant(self, grant_id: str, operation: str = "view") -> GrantAccessResponse:
        return self._json(await self._post(f"/grants/{grant_id}/access", json={"operation": operation}))

    async def revoke_grant(self, grant_id: str) -> None:
        await self._delete(f"/grants/{grant_id}")

    async def get_grant_blob(self, grant_id: str, item_id: str | None = None) -> bytes:
        params = {"item_id": item_id} if item_id else None
        return (await self._get(f"/grants/{grant_id}/blob", params=params)).content

    async def rewrap_grant(
        self,
        grant_id: str,
        wrapped_key: list[int],
        ephemeral_pubkey: list[int],
        file_wrapped_key: list[int] | None = None,
        wrapped_item_keys: Any = None,
    ) -> GrantResponse:
        body: dict[str, Any] = {"wrapped_key": wrapped_key, "ephemeral_pubkey": ephemeral_pubkey}
        if file_wrapped_key is not None:
            body["file_wrapped_key"] = file_wrapped_key
        if wrapped_item_keys is not None:
            body["wrapped_item_keys"] = wrapped_item_keys
        return self._json(await self._post(f"/grants/{grant_id}/rewrap", json=body))

    async def resend_grant(self, grant_id: str) -> None:
        await self._post(f"/grants/{grant_id}/resend")

    async def send_grant_link(self, grant_id: str, share_url: str) -> None:
        await self._post(f"/grants/{grant_id}/send-link", json={"share_url": share_url})

    async def claim_grant_token(self, grant_id: str, token_hash: str) -> dict[str, Any]:
        return self._json(await self._post(f"/grants/{grant_id}/claim-token", json={"token_hash": token_hash}))

    async def preview_grant(self, grant_id: str, token_hash: str) -> dict[str, Any]:
        return self._json(await self._post(f"/grants/{grant_id}/preview", auth=False, json={"token_hash": token_hash}))

    async def get_preview_blob(self, grant_id: str, item_id: str | None = None) -> bytes:
        params = {"item_id": item_id} if item_id else None
        return (await self._get(f"/grants/{grant_id}/preview-blob", auth=False, params=params)).content

    # ── Drops ─────────────────────────────────────────────────────────────

    async def get_drop_upload_url(self, size_bytes: int) -> dict[str, Any]:
        return self._json(await self._post("/drops/upload-url", auth=False, json={"size_bytes": size_bytes}))

    async def create_drop(
        self,
        s3_key: str,
        size_bytes: int,
        nonce: list[int],
        wrapped_drop_key: list[int] | None = None,
        lookup_key: str | None = None,
        drop_key_version: int = 2,
        drop_group_id: str | None = None,
    ) -> DropCreateResponse:
        body: dict[str, Any] = {
            "s3_key": s3_key, "size_bytes": size_bytes, "nonce": nonce, "drop_key_version": drop_key_version,
        }
        if wrapped_drop_key is not None:
            body["wrapped_drop_key"] = wrapped_drop_key
        if lookup_key is not None:
            body["lookup_key"] = lookup_key
        if drop_group_id is not None:
            body["drop_group_id"] = drop_group_id
        return self._json(await self._post("/drops", auth=False, json=body))

    async def get_drop(self, drop_id: str) -> DropResponse:
        return self._json(await self._get(f"/drops/{drop_id}", auth=False))

    async def get_drop_blob(self, drop_id: str) -> bytes:
        return (await self._get(f"/drops/{drop_id}/blob", auth=False)).content

    async def lookup_drop(self, lookup_key: str) -> list[DropResponse]:
        return self._json(await self._get(f"/drops/by-words/{lookup_key}", auth=False))

    async def claim_drop(self, drop_id: str, wrapped_key: list[int], nonce: list[int]) -> ItemResponse:
        return self._json(await self._post(f"/drops/{drop_id}/claim", json={
            "wrapped_key": wrapped_key, "nonce": nonce,
        }))

    async def share_drop(self, drop_id: str, emails: list[str], download_url: str) -> list[ShareResult]:
        data = self._json(await self._post(f"/drops/{drop_id}/share", auth=False, json={
            "emails": emails, "download_url": download_url,
        }))
        return data.get("results", [])

    # ── Notarization ──────────────────────────────────────────────────────

    async def create_notarization(self, content_hash: str, blob_hash: str | None = None, item_id: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"content_hash": content_hash}
        if blob_hash is not None:
            body["blob_hash"] = blob_hash
        if item_id is not None:
            body["item_id"] = item_id
        return self._json(await self._post("/notarizations", json=body))

    async def list_notarizations(self) -> list[NotarizationResponse]:
        return self._json(await self._get("/notarizations"))

    async def get_notarization(self, notarization_id: str) -> NotarizationResponse:
        return self._json(await self._get(f"/notarizations/{notarization_id}"))

    async def get_certificate(self, notarization_id: str) -> CertificateResponse:
        return self._json(await self._get(f"/notarizations/{notarization_id}/certificate"))

    async def verify_certificate(self, cert: dict[str, Any]) -> VerifyResult:
        return self._json(await self._post("/verify", auth=False, json=cert))

    async def get_notary_key(self) -> NotaryKeyResponse:
        return self._json(await self._get("/notary/key", auth=False))

    # ── Event Logs ────────────────────────────────────────────────────────

    async def create_event_log(
        self,
        name: str,
        schema_uri: str | None = None,
        signing_pubkey: str | None = None,
        rate_limit_per_min: int | None = None,
    ) -> EventLogResponse:
        body: dict[str, Any] = {"name": name}
        if schema_uri is not None:
            body["schema_uri"] = schema_uri
        if signing_pubkey is not None:
            body["signing_pubkey"] = signing_pubkey
        if rate_limit_per_min is not None:
            body["rate_limit_per_min"] = rate_limit_per_min
        return self._json(await self._post("/event-logs", json=body))

    async def list_event_logs(self) -> list[EventLogResponse]:
        return self._json(await self._get("/event-logs"))

    async def get_event_log(self, log_id: str) -> EventLogResponse:
        return self._json(await self._get(f"/event-logs/{log_id}"))

    async def delete_event_log(self, log_id: str) -> None:
        await self._delete(f"/event-logs/{log_id}")

    async def append_event_log_entry(
        self,
        log_id: str,
        event: Any,
        client_signature: str | None = None,
    ) -> EventLogAppendResponse:
        body: dict[str, Any] = {"event": event}
        if client_signature is not None:
            body["client_signature"] = client_signature
        return self._json(await self._post(f"/event-logs/{log_id}/entries", json=body))

    async def list_event_log_entries(
        self,
        log_id: str,
        from_seq: int | None = None,
        limit: int | None = None,
    ) -> list[EventLogEntryResponse]:
        params: dict[str, Any] = {}
        if from_seq is not None:
            params["from_seq"] = from_seq
        if limit is not None:
            params["limit"] = limit
        return self._json(await self._get(f"/event-logs/{log_id}/entries", params=params or None))

    async def get_event_log_entry(self, log_id: str, seq: int) -> EventLogEntryResponse:
        return self._json(await self._get(f"/event-logs/{log_id}/entries/{seq}"))

    async def get_event_log_entry_proof(self, log_id: str, seq: int) -> EventLogProofResponse:
        return self._json(await self._get(f"/event-logs/{log_id}/entries/{seq}/proof"))

    # ── Wills ─────────────────────────────────────────────────────────────

    async def create_will(
        self, heir_email: str, encrypted_will_key: list[int], ephemeral_pubkey: list[int],
        wrapped_items: Any, grace_days: int = 30, lookup_key: str | None = None, will_key_version: int = 2,
    ) -> WillResponse:
        body: dict[str, Any] = {
            "heir_email": heir_email, "encrypted_will_key": encrypted_will_key,
            "ephemeral_pubkey": ephemeral_pubkey, "wrapped_items": wrapped_items,
            "grace_days": grace_days, "will_key_version": will_key_version,
        }
        if lookup_key is not None:
            body["lookup_key"] = lookup_key
        return self._json(await self._post("/wills", json=body))

    async def get_will(self) -> WillResponse:
        return self._json(await self._get("/wills"))

    async def update_will(
        self, heir_email: str, encrypted_will_key: list[int], ephemeral_pubkey: list[int],
        wrapped_items: Any, grace_days: int = 30, lookup_key: str | None = None, will_key_version: int = 2,
    ) -> WillResponse:
        body: dict[str, Any] = {
            "heir_email": heir_email, "encrypted_will_key": encrypted_will_key,
            "ephemeral_pubkey": ephemeral_pubkey, "wrapped_items": wrapped_items,
            "grace_days": grace_days, "will_key_version": will_key_version,
        }
        if lookup_key is not None:
            body["lookup_key"] = lookup_key
        return self._json(await self._put("/wills", json=body))

    async def delete_will(self) -> None:
        await self._delete("/wills")

    async def heir_access(self, token: str) -> HeirAccessResponse:
        return self._json(await self._get(f"/will/access/{token}", auth=False))

    async def heir_access_by_words(self, lookup_key: str) -> HeirAccessResponse:
        return self._json(await self._get(f"/will/access-words/{lookup_key}", auth=False))

    async def heir_blob(self, token: str, item_id: str) -> bytes:
        return (await self._get(f"/will/access/{token}/blob/{item_id}", auth=False)).content

    async def heir_blob_by_words(self, lookup_key: str, item_id: str) -> bytes:
        return (await self._get(f"/will/access-words/{lookup_key}/blob/{item_id}", auth=False)).content

    # ── Dead Man's Switch ─────────────────────────────────────────────────

    async def enable_deadman(self, interval_days: int) -> dict[str, Any]:
        return self._json(await self._post("/deadman", json={"interval_days": interval_days}))

    async def get_deadman(self) -> DeadmanStatus:
        return self._json(await self._get("/deadman"))

    async def checkin_deadman(self) -> dict[str, Any]:
        return self._json(await self._post("/deadman/checkin"))

    async def disable_deadman(self) -> None:
        await self._delete("/deadman")

    # ── Passkeys ──────────────────────────────────────────────────────────

    async def passkey_register_begin(self) -> dict[str, Any]:
        return self._json(await self._post("/passkeys/register/begin"))

    async def passkey_register_finish(self, state_id: str, credential: Any, name: str, prf_salt: str) -> dict[str, Any]:
        return self._json(await self._post("/passkeys/register/finish", json={
            "state_id": state_id, "credential": credential, "name": name, "prf_salt": prf_salt,
        }))

    async def passkey_auth_begin(self, email: str) -> dict[str, Any]:
        return self._json(await self._post("/auth/passkey/begin", auth=False, json={"email": email}))

    async def passkey_auth_finish(self, state_id: str, credential: Any) -> dict[str, Any]:
        data = self._json(await self._post("/auth/passkey/finish", auth=False, json={
            "state_id": state_id, "credential": credential,
        }))
        self._set_token(data)
        return data

    async def passkey_activate_prf_begin(self, credential_id: str) -> dict[str, Any]:
        return self._json(await self._post(f"/passkeys/{credential_id}/prf/begin"))

    async def passkey_activate_prf_finish(
        self, credential_id: str, state_id: str, credential: Any, prf_wrapped_master_key: list[int],
    ) -> dict[str, Any]:
        return self._json(await self._post(f"/passkeys/{credential_id}/prf/finish", json={
            "state_id": state_id, "credential": credential, "prf_wrapped_master_key": prf_wrapped_master_key,
        }))

    async def list_passkeys(self) -> list[PasskeyInfo]:
        return self._json(await self._get("/passkeys"))

    async def delete_passkey(self, passkey_id: str) -> dict[str, Any]:
        return self._json(await self._delete(f"/passkeys/{passkey_id}"))

    # ── Billing ───────────────────────────────────────────────────────────

    async def get_balance(self) -> BalanceResponse:
        return self._json(await self._get("/billing/balance"))

    async def get_billing_history(self) -> list[TopupEntry]:
        return self._json(await self._get("/billing/history"))

    async def create_checkout(self, gb_years: float, for_owner_id: str | None = None) -> CheckoutResponse:
        body: dict[str, Any] = {"gb_years": gb_years}
        if for_owner_id is not None:
            body["for_owner_id"] = for_owner_id
        return self._json(await self._post("/billing/checkout", json=body))

    # ── Audit ─────────────────────────────────────────────────────────────

    async def get_audit_log(
        self, resource_type: str | None = None, resource_id: str | None = None, limit: int | None = None,
    ) -> list[AuditEntry]:
        params: dict[str, Any] = {}
        if resource_type is not None:
            params["resource_type"] = resource_type
        if resource_id is not None:
            params["resource_id"] = resource_id
        if limit is not None:
            params["limit"] = limit
        return self._json(await self._get("/audit-log", params=params or None))

    async def report_event(self, action: str, details: Any = None) -> None:
        body: dict[str, Any] = {"action": action}
        if details is not None:
            body["details"] = details
        await self._post("/audit-log/event", json=body)

    # ── API Keys ─────────────────────────────────────────────────────────

    async def create_api_key(
        self,
        name: str,
        auth_key: str,
        encrypted_private_key: list[int] | None = None,
        public_key: list[int] | None = None,
        wrapped_master_key: list[int] | None = None,
        read_only: bool = False,
        scoped: bool = False,
        expires_at: str | None = None,
    ) -> ApiKeyResponse:
        body: dict[str, Any] = {
            "name": name,
            "auth_key": auth_key,
            "read_only": read_only,
            "scoped": scoped,
        }
        if encrypted_private_key is not None:
            body["encrypted_private_key"] = encrypted_private_key
        if public_key is not None:
            body["public_key"] = public_key
        if wrapped_master_key is not None:
            body["wrapped_master_key"] = wrapped_master_key
        if expires_at is not None:
            body["expires_at"] = expires_at
        return self._json(await self._post("/api-keys", json=body))

    async def list_api_keys(self) -> list[ApiKeyResponse]:
        return self._json(await self._get("/api-keys"))

    async def revoke_api_key(self, key_id: str) -> None:
        await self._delete(f"/api-keys/{key_id}")

    async def create_api_key_grant(
        self,
        key_id: str,
        item_id: str,
        wrapped_key: list[int],
        ephemeral_pubkey: list[int],
        nonce: list[int],
    ) -> ApiKeyGrantResponse:
        return self._json(await self._post(f"/api-keys/{key_id}/grants", json={
            "item_id": item_id,
            "wrapped_key": wrapped_key,
            "ephemeral_pubkey": ephemeral_pubkey,
            "nonce": nonce,
        }))

    async def list_api_key_grants(self, key_id: str) -> list[ApiKeyGrantResponse]:
        return self._json(await self._get(f"/api-keys/{key_id}/grants"))

    async def revoke_api_key_grant(self, key_id: str, grant_id: str) -> None:
        await self._delete(f"/api-keys/{key_id}/grants/{grant_id}")

    # ── Dead Drop Inboxes ─────────────────────────────────────────────────

    async def create_inbox(self, slug: str | None = None, label: str | None = None) -> InboxResponse:
        body: dict[str, Any] = {}
        if slug is not None:
            body["slug"] = slug
        if label is not None:
            body["label"] = label
        return self._json(await self._post("/dead-drops", json=body))

    async def list_inboxes(self) -> list[InboxResponse]:
        return self._json(await self._get("/dead-drops"))

    async def delete_inbox(self, inbox_id: str) -> None:
        await self._delete(f"/dead-drops/{inbox_id}")

    async def get_inbox_info(self, id_or_slug: str) -> InboxInfoResponse:
        return self._json(await self._get(f"/inbox/{id_or_slug}", auth=False))

    async def get_inbox_upload_url(self, id_or_slug: str, size_bytes: int) -> SenderUploadResponse:
        return self._json(await self._post(f"/inbox/{id_or_slug}/upload-url", auth=False, json={"size_bytes": size_bytes}))

    async def complete_inbox_upload(
        self, id_or_slug: str, s3_key: str, wrapped_key: list[int], nonce: list[int], size_bytes: int,
    ) -> dict[str, Any]:
        return self._json(await self._post(f"/inbox/{id_or_slug}/complete", auth=False, json={
            "s3_key": s3_key, "wrapped_key": wrapped_key, "nonce": nonce, "size_bytes": size_bytes,
        }))

    # ── Utility ───────────────────────────────────────────────────────────

    async def get_public_key(self, email: str) -> dict[str, Any]:
        return self._json(await self._get("/users/public-key", auth=False, params={"email": email}))

    async def get_config(self) -> dict[str, Any]:
        return self._json(await self._get("/config", auth=False))
