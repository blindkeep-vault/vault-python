"""Unit tests for VaultClient and AsyncVaultClient using respx mocks."""

import json

import httpx
import pytest
import respx

from blindkeep.client import AsyncVaultClient, VaultAPIError, VaultClient

BASE = "https://test.blindkeep.com"


# ── Sync client tests ─────────────────────────────────────────────────────────


class TestVaultClient:
    def test_login_sets_token(self):
        with respx.mock:
            respx.post(f"{BASE}/auth/login").mock(
                return_value=httpx.Response(200, json={"token": "jwt-123", "user_id": "u1"})
            )
            c = VaultClient(base_url=BASE)
            result = c.login("user@test.com", "authkey123")
            assert result["token"] == "jwt-123"
            assert c.token == "jwt-123"

    def test_auth_header_sent(self):
        with respx.mock:
            route = respx.get(f"{BASE}/items").mock(
                return_value=httpx.Response(200, json=[])
            )
            c = VaultClient(base_url=BASE, token="my-jwt")
            c.list_items()
            assert route.calls[0].request.headers["authorization"] == "Bearer my-jwt"

    def test_no_auth_header_for_public(self):
        with respx.mock:
            route = respx.get(f"{BASE}/config").mock(
                return_value=httpx.Response(200, json={"max_drop_size_bytes": 100_000_000})
            )
            c = VaultClient(base_url=BASE, token="my-jwt")
            c.get_config()
            assert "authorization" not in route.calls[0].request.headers

    def test_register(self):
        with respx.mock:
            respx.post(f"{BASE}/auth/register").mock(
                return_value=httpx.Response(200, json={"token": "tok", "user_id": "uid"})
            )
            c = VaultClient(base_url=BASE)
            r = c.register("a@b.com", "key" * 11, [1] * 32, [2] * 64)
            assert r["user_id"] == "uid"
            assert c.token == "tok"

    def test_list_items(self):
        item = {
            "id": "i1", "owner_id": "u1", "encrypted_blob": "", "wrapped_key": [],
            "nonce": [], "item_type": "encrypted", "metadata": {},
            "storage_backend": "s3", "size_bytes": 100, "file_blob_key": None,
            "source": "upload", "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        }
        with respx.mock:
            respx.get(f"{BASE}/items").mock(return_value=httpx.Response(200, json=[item]))
            c = VaultClient(base_url=BASE, token="t")
            items = c.list_items()
            assert len(items) == 1
            assert items[0]["id"] == "i1"

    def test_delete_item_204(self):
        with respx.mock:
            respx.delete(f"{BASE}/items/abc").mock(return_value=httpx.Response(204))
            c = VaultClient(base_url=BASE, token="t")
            c.delete_item("abc")

    def test_get_item_blob_returns_bytes(self):
        with respx.mock:
            respx.get(f"{BASE}/items/i1/blob").mock(
                return_value=httpx.Response(200, content=b"\x00\x01\x02")
            )
            c = VaultClient(base_url=BASE, token="t")
            blob = c.get_item_blob("i1")
            assert blob == b"\x00\x01\x02"

    def test_error_raises_vault_api_error(self):
        with respx.mock:
            respx.get(f"{BASE}/items/nope").mock(
                return_value=httpx.Response(404, json={"error": "not found"})
            )
            c = VaultClient(base_url=BASE, token="t")
            with pytest.raises(VaultAPIError) as exc_info:
                c.get_item("nope")
            assert exc_info.value.status_code == 404

    def test_create_grant(self):
        grant = {"id": "g1", "status": "pending", "grantee_email": "bob@test.com"}
        with respx.mock:
            respx.post(f"{BASE}/grants").mock(return_value=httpx.Response(201, json=grant))
            c = VaultClient(base_url=BASE, token="t")
            r = c.create_grant(
                grantee_email="bob@test.com",
                wrapped_key=[1] * 48,
                ephemeral_pubkey=[2] * 32,
                policy={"allowed_ops": ["read"]},
                item_id="item-1",
            )
            assert r["id"] == "g1"

    def test_drop_upload_flow(self):
        with respx.mock:
            respx.post(f"{BASE}/drops/upload-url").mock(
                return_value=httpx.Response(200, json={
                    "upload_url": "https://s3/presigned", "s3_key": "drops/abc",
                })
            )
            respx.put("https://s3/presigned").mock(return_value=httpx.Response(200))
            respx.post(f"{BASE}/drops").mock(
                return_value=httpx.Response(201, json={
                    "id": "drop-1", "expires_at": "2026-01-01T01:00:00Z", "nonce": [0] * 24,
                })
            )
            c = VaultClient(base_url=BASE)
            url_resp = c.get_drop_upload_url(1024)
            c.upload_blob(url_resp["upload_url"], b"\x00" * 1024)
            drop = c.create_drop(
                s3_key=url_resp["s3_key"],
                size_bytes=1024,
                nonce=[0] * 24,
            )
            assert drop["id"] == "drop-1"

    def test_notarization_list(self):
        with respx.mock:
            respx.get(f"{BASE}/notarizations").mock(
                return_value=httpx.Response(200, json=[{"id": "n1", "content_hash": "ab" * 32}])
            )
            c = VaultClient(base_url=BASE, token="t")
            ns = c.list_notarizations()
            assert ns[0]["id"] == "n1"

    def test_get_notary_key(self):
        with respx.mock:
            respx.get(f"{BASE}/notary/key").mock(
                return_value=httpx.Response(200, json={"public_key": "abc", "algorithm": "Ed25519"})
            )
            c = VaultClient(base_url=BASE)
            key = c.get_notary_key()
            assert key["algorithm"] == "Ed25519"

    def test_context_manager(self):
        with VaultClient(base_url=BASE) as c:
            assert c.base_url == BASE

    def test_lookup(self):
        with respx.mock:
            respx.post(f"{BASE}/auth/lookup").mock(
                return_value=httpx.Response(200, json={"exists": True, "has_password": True, "has_passkeys": False})
            )
            c = VaultClient(base_url=BASE)
            r = c.lookup("user@test.com")
            assert r["exists"] is True

    def test_check_policy(self):
        with respx.mock:
            respx.post(f"{BASE}/drops/upload-url").mock(
                return_value=httpx.Response(429, json={"error": "rate limited"})
            )
            c = VaultClient(base_url=BASE)
            with pytest.raises(VaultAPIError) as exc_info:
                c.get_drop_upload_url(100)
            assert exc_info.value.status_code == 429


# ── Async client tests ────────────────────────────────────────────────────────


class TestAsyncVaultClient:
    @pytest.mark.asyncio
    async def test_login_sets_token(self):
        async with respx.mock:
            respx.post(f"{BASE}/auth/login").mock(
                return_value=httpx.Response(200, json={"token": "jwt-456", "user_id": "u2"})
            )
            c = AsyncVaultClient(base_url=BASE)
            result = await c.login("user@test.com", "authkey")
            assert result["token"] == "jwt-456"
            assert c.token == "jwt-456"
            await c.close()

    @pytest.mark.asyncio
    async def test_list_items(self):
        async with respx.mock:
            respx.get(f"{BASE}/items").mock(return_value=httpx.Response(200, json=[]))
            async with AsyncVaultClient(base_url=BASE, token="t") as c:
                items = await c.list_items()
                assert items == []

    @pytest.mark.asyncio
    async def test_get_blob(self):
        async with respx.mock:
            respx.get(f"{BASE}/drops/d1/blob").mock(
                return_value=httpx.Response(200, content=b"encrypted")
            )
            async with AsyncVaultClient(base_url=BASE) as c:
                blob = await c.get_drop_blob("d1")
                assert blob == b"encrypted"

    @pytest.mark.asyncio
    async def test_error_raises(self):
        async with respx.mock:
            respx.get(f"{BASE}/auth/me").mock(
                return_value=httpx.Response(401, json={"error": "unauthorized"})
            )
            async with AsyncVaultClient(base_url=BASE, token="bad") as c:
                with pytest.raises(VaultAPIError):
                    await c.me()
