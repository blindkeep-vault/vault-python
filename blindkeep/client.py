"""Sync and async API clients for BlindKeep."""

from __future__ import annotations

from typing import Any, Optional

import httpx

from .types import (
    AuditEntry,
    AuthResponse,
    BalanceResponse,
    CertificateResponse,
    CheckoutResponse,
    ClientParamsResponse,
    DeadmanStatus,
    DropCreateResponse,
    DropResponse,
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


class VaultAPIError(Exception):
    """Raised when the BlindKeep API returns a non-success status."""

    def __init__(self, status_code: int, detail: str):
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"HTTP {status_code}: {detail}")


class _VaultClientBase:
    """Shared helpers for sync and async clients."""

    def __init__(self, base_url: str = "https://blindkeep.com", token: str | None = None):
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

    def __init__(self, base_url: str = "https://blindkeep.com", token: str | None = None):
        super().__init__(base_url, token)
        self._http = httpx.Client(timeout=60.0)

    def close(self) -> None:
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
        data = self._json(self._post("/auth/login", auth=False, json={"email": email, "auth_key": auth_key}))
        self._set_token(data)
        return data

    def lookup(self, email: str) -> LookupResponse:
        return self._json(self._post("/auth/lookup", auth=False, json={"email": email}))

    def client_params(self, email: str) -> ClientParamsResponse:
        return self._json(self._post("/auth/client-params", auth=False, json={"email": email}))

    def verify_email(self, token: str) -> dict[str, Any]:
        return self._json(self._post("/auth/verify-email", auth=False, json={"token": token}))

    def magic_link(self, email: str) -> dict[str, Any]:
        return self._json(self._post("/auth/magic-link", auth=False, json={"email": email}))

    def verify_magic_link(self, token: str) -> MagicLinkAuthResponse:
        data = self._json(self._post("/auth/magic-link/verify", auth=False, json={"token": token}))
        self._set_token(data)
        return data

    def refresh(self) -> AuthResponse:
        data = self._json(self._post("/auth/refresh", auth=True))
        self._set_token(data)
        return data

    def me(self) -> UserProfile:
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
        return self._json(self._post("/auth/upgrade-params", json={
            "auth_key": auth_key,
            "encrypted_master_key": encrypted_master_key,
            "encrypted_private_key": encrypted_private_key,
        }))

    def recovery_params(self, email: str) -> RecoveryParamsResponse:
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
        return self._json(self._post("/auth/recovery-key", json={
            "recovery_wrapped_master_key": recovery_wrapped_master_key,
            "recovery_auth_key": recovery_auth_key,
            "recovery_version": recovery_version,
        }))

    def close_account(self, auth_key: str) -> dict[str, Any]:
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
        return self._json(self._get("/items"))

    def get_item(self, item_id: str) -> ItemResponse:
        return self._json(self._get(f"/items/{item_id}"))

    def delete_item(self, item_id: str) -> None:
        self._delete(f"/items/{item_id}")

    def get_upload_url(self, size_bytes: int) -> UploadUrlResponse:
        return self._json(self._post("/items/upload-url", json={"size_bytes": size_bytes}))

    def get_item_blob(self, item_id: str) -> bytes:
        return self._get(f"/items/{item_id}/blob").content

    def upload_blob(self, upload_url: str, data: bytes) -> None:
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
        return self._json(self._post("/groups", json={
            "encrypted_blob": encrypted_blob,
            "wrapped_key": wrapped_key,
            "nonce": nonce,
        }))

    def list_groups(self) -> list[GroupResponse]:
        return self._json(self._get("/groups"))

    def get_group(self, group_id: str) -> GroupResponse:
        return self._json(self._get(f"/groups/{group_id}"))

    def update_group(
        self,
        group_id: str,
        encrypted_blob: str,
        wrapped_key: list[int],
        nonce: list[int],
    ) -> GroupResponse:
        return self._json(self._put(f"/groups/{group_id}", json={
            "encrypted_blob": encrypted_blob,
            "wrapped_key": wrapped_key,
            "nonce": nonce,
        }))

    def delete_group(self, group_id: str) -> None:
        self._delete(f"/groups/{group_id}")

    def add_item_to_group(self, group_id: str, item_id: str) -> None:
        self._post(f"/groups/{group_id}/items", json={"item_id": item_id})

    def remove_item_from_group(self, group_id: str, item_id: str) -> None:
        self._delete(f"/groups/{group_id}/items/{item_id}")

    def list_group_items(self, group_id: str) -> list[ItemResponse]:
        return self._json(self._get(f"/groups/{group_id}/items"))

    def list_item_groups(self, item_id: str) -> list[GroupResponse]:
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
        return self._json(self._get("/grants"))

    def get_grant(self, grant_id: str) -> GrantResponse:
        return self._json(self._get(f"/grants/{grant_id}"))

    def access_grant(self, grant_id: str, operation: str = "view") -> GrantAccessResponse:
        return self._json(self._post(f"/grants/{grant_id}/access", json={"operation": operation}))

    def revoke_grant(self, grant_id: str) -> None:
        self._delete(f"/grants/{grant_id}")

    def get_grant_blob(self, grant_id: str, item_id: str | None = None) -> bytes:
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
        self._post(f"/grants/{grant_id}/resend")

    def send_grant_link(self, grant_id: str, share_url: str) -> None:
        self._post(f"/grants/{grant_id}/send-link", json={"share_url": share_url})

    def claim_grant_token(self, grant_id: str, token_hash: str) -> dict[str, Any]:
        return self._json(self._post(f"/grants/{grant_id}/claim-token", json={"token_hash": token_hash}))

    def preview_grant(self, grant_id: str, token_hash: str) -> dict[str, Any]:
        return self._json(self._post(f"/grants/{grant_id}/preview", auth=False, json={"token_hash": token_hash}))

    def get_preview_blob(self, grant_id: str, item_id: str | None = None) -> bytes:
        params = {"item_id": item_id} if item_id else None
        return self._get(f"/grants/{grant_id}/preview-blob", auth=False, params=params).content

    # ── Drops ─────────────────────────────────────────────────────────────

    def get_drop_upload_url(self, size_bytes: int) -> dict[str, Any]:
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
        return self._json(self._get(f"/drops/{drop_id}", auth=False))

    def get_drop_blob(self, drop_id: str) -> bytes:
        return self._get(f"/drops/{drop_id}/blob", auth=False).content

    def lookup_drop(self, lookup_key: str) -> list[DropResponse]:
        return self._json(self._get(f"/drops/by-words/{lookup_key}", auth=False))

    def claim_drop(self, drop_id: str, wrapped_key: list[int], nonce: list[int]) -> ItemResponse:
        return self._json(self._post(f"/drops/{drop_id}/claim", json={
            "wrapped_key": wrapped_key,
            "nonce": nonce,
        }))

    def share_drop(self, drop_id: str, emails: list[str], download_url: str) -> list[ShareResult]:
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
        body: dict[str, Any] = {"content_hash": content_hash}
        if blob_hash is not None:
            body["blob_hash"] = blob_hash
        if item_id is not None:
            body["item_id"] = item_id
        return self._json(self._post("/notarizations", json=body))

    def list_notarizations(self) -> list[NotarizationResponse]:
        return self._json(self._get("/notarizations"))

    def get_notarization(self, notarization_id: str) -> NotarizationResponse:
        return self._json(self._get(f"/notarizations/{notarization_id}"))

    def get_certificate(self, notarization_id: str) -> CertificateResponse:
        return self._json(self._get(f"/notarizations/{notarization_id}/certificate"))

    def verify_certificate(self, cert: dict[str, Any]) -> VerifyResult:
        return self._json(self._post("/verify", auth=False, json=cert))

    def get_notary_key(self) -> NotaryKeyResponse:
        return self._json(self._get("/notary/key", auth=False))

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
        self._delete("/wills")

    def heir_access(self, token: str) -> HeirAccessResponse:
        return self._json(self._get(f"/will/access/{token}", auth=False))

    def heir_access_by_words(self, lookup_key: str) -> HeirAccessResponse:
        return self._json(self._get(f"/will/access-words/{lookup_key}", auth=False))

    def heir_blob(self, token: str, item_id: str) -> bytes:
        return self._get(f"/will/access/{token}/blob/{item_id}", auth=False).content

    def heir_blob_by_words(self, lookup_key: str, item_id: str) -> bytes:
        return self._get(f"/will/access-words/{lookup_key}/blob/{item_id}", auth=False).content

    # ── Dead Man's Switch ─────────────────────────────────────────────────

    def enable_deadman(self, interval_days: int) -> dict[str, Any]:
        return self._json(self._post("/deadman", json={"interval_days": interval_days}))

    def get_deadman(self) -> DeadmanStatus:
        return self._json(self._get("/deadman"))

    def checkin_deadman(self) -> dict[str, Any]:
        return self._json(self._post("/deadman/checkin"))

    def disable_deadman(self) -> None:
        self._delete("/deadman")

    # ── Passkeys ──────────────────────────────────────────────────────────

    def passkey_register_begin(self) -> dict[str, Any]:
        return self._json(self._post("/passkeys/register/begin"))

    def passkey_register_finish(
        self,
        state_id: str,
        credential: Any,
        name: str,
        prf_salt: str,
    ) -> dict[str, Any]:
        return self._json(self._post("/passkeys/register/finish", json={
            "state_id": state_id,
            "credential": credential,
            "name": name,
            "prf_salt": prf_salt,
        }))

    def passkey_auth_begin(self, email: str) -> dict[str, Any]:
        return self._json(self._post("/auth/passkey/begin", auth=False, json={"email": email}))

    def passkey_auth_finish(self, state_id: str, credential: Any) -> dict[str, Any]:
        data = self._json(self._post("/auth/passkey/finish", auth=False, json={
            "state_id": state_id,
            "credential": credential,
        }))
        self._set_token(data)
        return data

    def passkey_activate_prf_begin(self, credential_id: str) -> dict[str, Any]:
        return self._json(self._post(f"/passkeys/{credential_id}/prf/begin"))

    def passkey_activate_prf_finish(
        self,
        credential_id: str,
        state_id: str,
        credential: Any,
        prf_wrapped_master_key: list[int],
    ) -> dict[str, Any]:
        return self._json(self._post(f"/passkeys/{credential_id}/prf/finish", json={
            "state_id": state_id,
            "credential": credential,
            "prf_wrapped_master_key": prf_wrapped_master_key,
        }))

    def list_passkeys(self) -> list[PasskeyInfo]:
        return self._json(self._get("/passkeys"))

    def delete_passkey(self, passkey_id: str) -> dict[str, Any]:
        return self._json(self._delete(f"/passkeys/{passkey_id}"))

    # ── Billing ───────────────────────────────────────────────────────────

    def get_balance(self) -> BalanceResponse:
        return self._json(self._get("/billing/balance"))

    def get_billing_history(self) -> list[TopupEntry]:
        return self._json(self._get("/billing/history"))

    def create_checkout(self, gb_years: float, for_owner_id: str | None = None) -> CheckoutResponse:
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
        params: dict[str, Any] = {}
        if resource_type is not None:
            params["resource_type"] = resource_type
        if resource_id is not None:
            params["resource_id"] = resource_id
        if limit is not None:
            params["limit"] = limit
        return self._json(self._get("/audit-log", params=params or None))

    def report_event(self, action: str, details: Any = None) -> None:
        body: dict[str, Any] = {"action": action}
        if details is not None:
            body["details"] = details
        self._post("/audit-log/event", json=body)

    # ── Dead Drop Inboxes ─────────────────────────────────────────────────

    def create_inbox(self, slug: str | None = None, label: str | None = None) -> InboxResponse:
        body: dict[str, Any] = {}
        if slug is not None:
            body["slug"] = slug
        if label is not None:
            body["label"] = label
        return self._json(self._post("/dead-drops", json=body))

    def list_inboxes(self) -> list[InboxResponse]:
        return self._json(self._get("/dead-drops"))

    def delete_inbox(self, inbox_id: str) -> None:
        self._delete(f"/dead-drops/{inbox_id}")

    def get_inbox_info(self, id_or_slug: str) -> InboxInfoResponse:
        return self._json(self._get(f"/inbox/{id_or_slug}", auth=False))

    def get_inbox_upload_url(self, id_or_slug: str, size_bytes: int) -> SenderUploadResponse:
        return self._json(self._post(f"/inbox/{id_or_slug}/upload-url", auth=False, json={"size_bytes": size_bytes}))

    def complete_inbox_upload(
        self,
        id_or_slug: str,
        s3_key: str,
        wrapped_key: list[int],
        nonce: list[int],
        size_bytes: int,
    ) -> dict[str, Any]:
        return self._json(self._post(f"/inbox/{id_or_slug}/complete", auth=False, json={
            "s3_key": s3_key,
            "wrapped_key": wrapped_key,
            "nonce": nonce,
            "size_bytes": size_bytes,
        }))

    # ── Utility ───────────────────────────────────────────────────────────

    def get_public_key(self, email: str) -> dict[str, Any]:
        return self._json(self._get("/users/public-key", auth=False, params={"email": email}))

    def get_config(self) -> dict[str, Any]:
        return self._json(self._get("/config", auth=False))


# ══════════════════════════════════════════════════════════════════════════════
#  Async client
# ══════════════════════════════════════════════════════════════════════════════


class AsyncVaultClient(_VaultClientBase):
    """Asynchronous BlindKeep API client backed by httpx.AsyncClient."""

    def __init__(self, base_url: str = "https://blindkeep.com", token: str | None = None):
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
