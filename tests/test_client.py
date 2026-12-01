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

    def test_list_items_personal_vault_scope(self):
        """#284: the scope reaches the wire, so a will is authored from
        the heir set rather than the session set."""
        with respx.mock:
            route = respx.get(f"{BASE}/items").mock(
                return_value=httpx.Response(200, json=[])
            )
            c = VaultClient(base_url=BASE, token="t")
            c.list_items(scope="personal-vault")
            assert route.calls.last.request.url.params["scope"] == "personal-vault"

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
                    "id": "drop-1", "expires_at": "2026-01-01T01:00:00Z",
                })
            )
            c = VaultClient(base_url=BASE)
            url_resp = c.get_drop_upload_url(1024)
            c.upload_blob(url_resp["upload_url"], b"\x00" * 1024)
            drop = c.create_drop(
                s3_key=url_resp["s3_key"],
                size_bytes=1024,
            )
            assert drop["id"] == "drop-1"
            # The blob carries its own nonce; the request sends none (#249).
            sent = json.loads(respx.calls.last.request.content)
            assert "nonce" not in sent
            # Callers that still pass one keep working; it isn't sent.
            c.create_drop(s3_key="drops/abc", size_bytes=1024, nonce=[0] * 24)
            assert "nonce" not in json.loads(respx.calls.last.request.content)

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


# ── Event log client tests ───────────────────────────────────────────────────


class TestEventLogClient:
    def _log_response(self, name: str = "audit-log") -> dict:
        return {
            "id": "00000000-0000-0000-0000-000000000001",
            "name": name,
            "schema_uri": None,
            "signing_pubkey": None,
            "rate_limit_per_min": 1000,
            "created_at": "2026-04-25T00:00:00Z",
        }

    def test_create_event_log_minimal(self):
        with respx.mock:
            route = respx.post(f"{BASE}/event-logs").mock(
                return_value=httpx.Response(201, json=self._log_response())
            )
            c = VaultClient(base_url=BASE, token="t")
            log = c.create_event_log("audit-log")
            assert log["name"] == "audit-log"
            sent = json.loads(route.calls[0].request.content)
            assert sent == {"name": "audit-log"}

    def test_create_event_log_with_options(self):
        with respx.mock:
            route = respx.post(f"{BASE}/event-logs").mock(
                return_value=httpx.Response(201, json=self._log_response())
            )
            c = VaultClient(base_url=BASE, token="t")
            c.create_event_log(
                "audit-log",
                schema_uri="https://example/schema.json",
                signing_pubkey="ab" * 32,
                rate_limit_per_min=500,
            )
            sent = json.loads(route.calls[0].request.content)
            assert sent == {
                "name": "audit-log",
                "schema_uri": "https://example/schema.json",
                "signing_pubkey": "ab" * 32,
                "rate_limit_per_min": 500,
            }

    def test_list_event_logs(self):
        with respx.mock:
            respx.get(f"{BASE}/event-logs").mock(
                return_value=httpx.Response(200, json=[self._log_response("a"), self._log_response("b")])
            )
            c = VaultClient(base_url=BASE, token="t")
            logs = c.list_event_logs()
            assert [r["name"] for r in logs] == ["a", "b"]

    def test_get_event_log(self):
        with respx.mock:
            respx.get(f"{BASE}/event-logs/log-1").mock(
                return_value=httpx.Response(200, json=self._log_response())
            )
            c = VaultClient(base_url=BASE, token="t")
            log = c.get_event_log("log-1")
            assert log["id"].endswith("0001")

    def test_delete_event_log(self):
        with respx.mock:
            respx.delete(f"{BASE}/event-logs/log-1").mock(
                return_value=httpx.Response(204)
            )
            c = VaultClient(base_url=BASE, token="t")
            assert c.delete_event_log("log-1") is None

    def test_append_event_log_entry_unsigned(self):
        append_resp = {
            "id": "11111111-1111-1111-1111-111111111111",
            "seq": 1,
            "payload_hash": "ab" * 32,
            "tree_index": 0,
            "tree_size": 1,
            "tree_root": "cd" * 32,
            "server_signature": "Zg==",
            "signing_key": "Zg==",
            "timestamp": "2026-04-25T00:00:00Z",
            "timestamp_millis": 1745539200000,
            "inclusion_proof": [],
        }
        with respx.mock:
            route = respx.post(f"{BASE}/event-logs/log-1/entries").mock(
                return_value=httpx.Response(201, json=append_resp)
            )
            c = VaultClient(base_url=BASE, token="t")
            r = c.append_event_log_entry("log-1", {"k": "v"})
            assert r["seq"] == 1
            sent = json.loads(route.calls[0].request.content)
            assert sent == {"event": {"k": "v"}}

    def test_append_event_log_entry_signed(self):
        with respx.mock:
            route = respx.post(f"{BASE}/event-logs/log-1/entries").mock(
                return_value=httpx.Response(201, json={
                    "id": "11111111-1111-1111-1111-111111111111", "seq": 1,
                    "payload_hash": "ab" * 32, "tree_index": 0, "tree_size": 1,
                    "tree_root": "cd" * 32, "server_signature": "Zg==",
                    "signing_key": "Zg==", "timestamp": "2026-04-25T00:00:00Z",
                    "timestamp_millis": 1745539200000, "inclusion_proof": [],
                })
            )
            c = VaultClient(base_url=BASE, token="t")
            sig = "ab" * 64
            c.append_event_log_entry("log-1", {"k": "v"}, client_signature=sig)
            sent = json.loads(route.calls[0].request.content)
            assert sent == {"event": {"k": "v"}, "client_signature": sig}

    def test_list_event_log_entries_with_pagination(self):
        with respx.mock:
            route = respx.get(f"{BASE}/event-logs/log-1/entries").mock(
                return_value=httpx.Response(200, json=[])
            )
            c = VaultClient(base_url=BASE, token="t")
            c.list_event_log_entries("log-1", from_seq=42, limit=200)
            params = dict(route.calls[0].request.url.params)
            assert params == {"from_seq": "42", "limit": "200"}

    def test_get_event_log_entry(self):
        with respx.mock:
            respx.get(f"{BASE}/event-logs/log-1/entries/7").mock(
                return_value=httpx.Response(200, json={
                    "id": "11111111-1111-1111-1111-111111111111", "log_id": "log-1",
                    "seq": 7, "payload_hash": "ab" * 32, "payload": {"k": "v"},
                    "client_signature": None, "tree_index": 6, "tree_size": 7,
                    "tree_root": "cd" * 32, "server_signature": "Zg==",
                    "timestamp": "2026-04-25T00:00:00Z", "timestamp_millis": 1745539200000,
                })
            )
            c = VaultClient(base_url=BASE, token="t")
            entry = c.get_event_log_entry("log-1", 7)
            assert entry["seq"] == 7

    def test_get_event_log_entry_proof(self):
        cert = {
            "version": 1, "kind": "event_log_entry",
            "log": {"id": "log-1", "name": "audit-log", "signing_pubkey": None},
            "entry": {
                "id": "11111111-1111-1111-1111-111111111111", "seq": 1,
                "payload_hash": "ab" * 32, "client_signature": None,
                "timestamp": "2026-04-25T00:00:00Z", "timestamp_millis": 1745539200000,
            },
            "tree": {"index": 0, "size": 1, "root": "cd" * 32},
            "inclusion_proof": [], "server_signature": "Zg==", "signing_key": "Zg==",
            "anchors": [],
        }
        with respx.mock:
            respx.get(f"{BASE}/event-logs/log-1/entries/1/proof").mock(
                return_value=httpx.Response(200, json=cert)
            )
            c = VaultClient(base_url=BASE, token="t")
            r = c.get_event_log_entry_proof("log-1", 1)
            assert r["kind"] == "event_log_entry"
            assert r["entry"]["payload_hash"] == "ab" * 32

    def test_offline_inclusion_verify_after_append(self):
        """Mirror of vault-api/tests/event_log.rs::append_and_verify_offline:
        the seq=1 single-leaf tree's root equals the leaf hash, so a Python
        client can reconstruct it and call verify_inclusion offline."""
        import blindkeep as bk
        import hashlib

        # The server would return these values after an append. We reconstruct
        # them locally so the test stays a pure unit test (no live API).
        entry_id = "11111111-1111-1111-1111-111111111111"
        payload = '{"event": {"k": "v"}}'
        canonical = bk.canonical_json_bytes(payload)
        payload_hash = hashlib.sha256(canonical).digest()
        timestamp_ms = 1745539200000

        # In a 1-leaf tree, the leaf hash IS the root.
        leaf = bk.leaf_hash(entry_id, payload_hash, None, timestamp_ms)

        # Server returns this in the append response — we just check our
        # client-side recomputation matches what the server would compute.
        assert bk.verify_inclusion(leaf, 0, 1, [], leaf) is True

        # Tampered root must fail.
        tampered_root = bytes(32)
        assert bk.verify_inclusion(leaf, 0, 1, [], tampered_root) is False


# ── Async event-log client tests ─────────────────────────────────────────────


class TestAsyncEventLogClient:
    @pytest.mark.asyncio
    async def test_append_event_log_entry(self):
        append_resp = {
            "id": "11111111-1111-1111-1111-111111111111",
            "seq": 1,
            "payload_hash": "ab" * 32,
            "tree_index": 0,
            "tree_size": 1,
            "tree_root": "cd" * 32,
            "server_signature": "Zg==",
            "signing_key": "Zg==",
            "timestamp": "2026-04-25T00:00:00Z",
            "timestamp_millis": 1745539200000,
            "inclusion_proof": [],
        }
        async with respx.mock:
            route = respx.post(f"{BASE}/event-logs/log-1/entries").mock(
                return_value=httpx.Response(201, json=append_resp)
            )
            async with AsyncVaultClient(base_url=BASE, token="t") as c:
                r = await c.append_event_log_entry("log-1", {"k": "v"})
                assert r["seq"] == 1
                sent = json.loads(route.calls[0].request.content)
                assert sent == {"event": {"k": "v"}}

    @pytest.mark.asyncio
    async def test_get_event_log_entry_proof(self):
        cert = {
            "version": 1, "kind": "event_log_entry",
            "log": {"id": "log-1", "name": "audit-log", "signing_pubkey": None},
            "entry": {
                "id": "11111111-1111-1111-1111-111111111111", "seq": 1,
                "payload_hash": "ab" * 32, "client_signature": None,
                "timestamp": "2026-04-25T00:00:00Z", "timestamp_millis": 1745539200000,
            },
            "tree": {"index": 0, "size": 1, "root": "cd" * 32},
            "inclusion_proof": [], "server_signature": "Zg==", "signing_key": "Zg==",
            "anchors": [],
        }
        async with respx.mock:
            respx.get(f"{BASE}/event-logs/log-1/entries/1/proof").mock(
                return_value=httpx.Response(200, json=cert)
            )
            async with AsyncVaultClient(base_url=BASE, token="t") as c:
                r = await c.get_event_log_entry_proof("log-1", 1)
                assert r["kind"] == "event_log_entry"
                assert r["entry"]["payload_hash"] == "ab" * 32
