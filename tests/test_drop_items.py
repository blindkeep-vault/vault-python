"""Claimed drops and inbox items through Vault and AsyncVault (#331).

A claimed drop or inbox submission is stored in the drop format: the blob
holds the file itself, encrypted with empty AAD. The SDK used to read every
item as a JSON envelope, so these items never listed and `get_file` could
not find them.
"""

import base64
import json
import os

import httpx
import pytest
import respx

import blindkeep
from blindkeep.client import AsyncVaultClient, VaultClient
from blindkeep.vault import AsyncVault, Vault

BASE = "https://test.blindkeep.com"
USER_ID = "user-331"


def _keys():
    return {
        "user_id": USER_ID,
        "email": "drop@test.com",
        "master_key": os.urandom(32),
        "enc_key": os.urandom(32),
    }


def _wrap(enc_key: bytes, item_key: bytes) -> tuple[list, list]:
    wrapped = blindkeep.encrypt_v1(enc_key, item_key, f"wrap:{USER_ID}".encode())
    return list(wrapped["ciphertext"]), list(wrapped["nonce"])


def _drop_row(enc_key: bytes, item_id: str, name: str, data: bytes, *, inline: bool, source: str):
    """An item row as GET /items returns it, plus its blob."""
    item_key = os.urandom(32)
    envelope = blindkeep.build_envelope(name, data, "application/pdf")
    blob = blindkeep.encrypt_drop_blob(item_key, envelope)
    wrapped_key, nonce = _wrap(enc_key, item_key)
    row = {
        "id": item_id,
        "wrapped_key": wrapped_key,
        "nonce": nonce,
        "encrypted_blob": base64.b64encode(blob).decode() if inline else "",
        "item_type": "encrypted",
        "source": source,
        "file_blob_key": None,
    }
    return row, blob


def _secret_row(vault: Vault, item_id: str, label: str, value: str):
    item_key = os.urandom(32)
    padded = blindkeep.pad_plaintext(json.dumps({"name": label, "content": value}).encode())
    blob_b64, wrapped_key, nonce = vault._encrypt_and_wrap(item_key, padded)
    row = {
        "id": item_id,
        "wrapped_key": wrapped_key,
        "nonce": nonce,
        "encrypted_blob": "",
        "item_type": "encrypted",
        "source": None,
        "file_blob_key": None,
    }
    return row, base64.b64decode(blob_b64)


def test_native_decrypt_drop_item():
    item_key = os.urandom(32)
    envelope = blindkeep.build_envelope("report.pdf", b"%PDF-1.4 payload", "application/pdf")
    blob = blindkeep.encrypt_drop_blob(item_key, envelope)

    opened = blindkeep.decrypt_drop_item(item_key, blob, "item-1")
    assert opened["name"] == "report.pdf"
    assert opened["mime_type"] == "application/pdf"
    assert bytes(opened["data"]) == b"%PDF-1.4 payload"

    with pytest.raises(ValueError):
        blindkeep.decrypt_drop_item(os.urandom(32), blob, "item-1")


def test_claimed_drop_and_inbox_items_list_and_download(tmp_path):
    keys = _keys()
    vault = Vault(VaultClient(base_url=BASE, token="jwt"), **keys)
    drop_data = os.urandom(3000)
    inbox_data = os.urandom(1200)
    drop_row, _ = _drop_row(keys["enc_key"], "d1", "claimed.pdf", drop_data, inline=True, source="drop")
    inbox_row, inbox_blob = _drop_row(
        keys["enc_key"], "d2", "submitted.pdf", inbox_data, inline=False, source="inbox"
    )
    secret_row, secret_blob = _secret_row(vault, "s1", "api-token", "hunter2")

    with respx.mock:
        respx.get(f"{BASE}/items").mock(
            return_value=httpx.Response(200, json=[drop_row, inbox_row, secret_row])
        )
        respx.get(f"{BASE}/items/d2/blob").mock(return_value=httpx.Response(200, content=inbox_blob))
        respx.get(f"{BASE}/items/s1/blob").mock(return_value=httpx.Response(200, content=secret_blob))

        assert sorted(vault.ls()) == ["api-token", "claimed.pdf", "submitted.pdf"]
        assert vault.get("api-token") == "hunter2"

        out = tmp_path / "out.pdf"
        name, data = vault.get_file("claimed.pdf", output=out)
        assert (name, data) == ("claimed.pdf", drop_data)
        assert out.read_bytes() == drop_data

        assert vault.get_file("submitted.pdf") == ("submitted.pdf", inbox_data)


def test_drop_item_under_the_wrong_key_is_skipped():
    keys = _keys()
    vault = Vault(VaultClient(base_url=BASE, token="jwt"), **keys)
    row, _ = _drop_row(keys["enc_key"], "d1", "claimed.pdf", b"x", inline=True, source="drop")
    # Re-wrap a different item key, so the blob no longer opens.
    row["wrapped_key"], row["nonce"] = _wrap(keys["enc_key"], os.urandom(32))

    with respx.mock:
        respx.get(f"{BASE}/items").mock(return_value=httpx.Response(200, json=[row]))
        assert vault.ls() == []


@pytest.mark.asyncio
async def test_async_vault_lists_claimed_drops():
    keys = _keys()
    vault = AsyncVault(AsyncVaultClient(base_url=BASE, token="jwt"), **keys)
    drop_row, _ = _drop_row(keys["enc_key"], "d1", "claimed.pdf", b"one", inline=True, source="drop")
    inbox_row, inbox_blob = _drop_row(
        keys["enc_key"], "d2", "submitted.pdf", b"two", inline=False, source="inbox"
    )

    async with respx.mock:
        respx.get(f"{BASE}/items").mock(return_value=httpx.Response(200, json=[drop_row, inbox_row]))
        respx.get(f"{BASE}/items/d2/blob").mock(return_value=httpx.Response(200, content=inbox_blob))
        assert sorted(await vault.ls()) == ["claimed.pdf", "submitted.pdf"]
