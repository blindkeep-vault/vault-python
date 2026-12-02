"""File items through Vault.put_file, get_file and grant_link (#361).

`put_file` used to send its upload as both `s3_key` and `file_blob_key`.
The server stored the file blob in the envelope's place, so the item never
listed. It also wrote its own format, which vault-ui and vault-cli could not
read, and `get_file` could not read theirs. Both now use vault-core's
`prepare_file_item` format.
"""

import base64
import json
import os

import httpx
import respx

import blindkeep
from blindkeep.client import VaultClient
from blindkeep.vault import Vault

BASE = "https://test.blindkeep.com"
UPLOAD = "https://s3.test/upload"
USER_ID = "user-361"


def _vault() -> Vault:
    master_key = os.urandom(32)
    return Vault(
        VaultClient(base_url=BASE, token="jwt"),
        user_id=USER_ID,
        email="files@test.com",
        master_key=master_key,
        enc_key=blindkeep.derive_subkey(master_key, "vault-enc"),
    )


def _row(item_id: str, body: dict) -> dict:
    """The row GET /items returns for an item created with `body`."""
    return {
        "id": item_id,
        "wrapped_key": body["wrapped_key"],
        "nonce": body["nonce"],
        "encrypted_blob": body["encrypted_blob"],
        "item_type": "encrypted",
        "source": "upload",
        "file_blob_key": body["file_blob_key"],
    }


def test_put_file_round_trips_and_sends_the_envelope_inline():
    vault = _vault()
    data = os.urandom(5000)
    uploaded: dict[str, bytes] = {}
    created: dict[str, dict] = {}

    def on_upload(request):
        uploaded["blob"] = request.content
        return httpx.Response(200)

    def on_create(request):
        created["body"] = json.loads(request.content)
        return httpx.Response(201, json={"id": "f1"})

    with respx.mock:
        respx.post(f"{BASE}/items/upload-url").mock(
            return_value=httpx.Response(200, json={"upload_url": UPLOAD, "s3_key": f"items/{USER_ID}/k"})
        )
        respx.put(UPLOAD).mock(side_effect=on_upload)
        respx.post(f"{BASE}/items").mock(side_effect=on_create)
        assert vault.put_file("report", data, filename="report.pdf") == "f1"

    body = created["body"]
    assert "s3_key" not in body
    assert body["file_blob_key"] == f"items/{USER_ID}/k"
    assert body["encrypted_blob"]

    with respx.mock:
        respx.get(f"{BASE}/items").mock(return_value=httpx.Response(200, json=[_row("f1", body)]))
        respx.get(f"{BASE}/items/f1/blob").mock(return_value=httpx.Response(200, content=uploaded["blob"]))
        assert vault.ls() == ["report"]
        assert vault.get_file("report") == ("report.pdf", data)


def test_get_file_reads_the_vault_cli_format():
    # vault-cli's `file put` and vault-ui's upload write this format.
    vault = _vault()
    data = b"%PDF-1.4 from another client"
    prepared = blindkeep.prepare_file_item(
        vault._master_key, USER_ID, "contract", "contract.pdf", "application/pdf", data
    )
    body = {
        "wrapped_key": list(prepared["wrapped_key"]),
        "nonce": list(prepared["nonce"]),
        "encrypted_blob": prepared["envelope_b64"],
        "file_blob_key": f"items/{USER_ID}/c",
    }

    with respx.mock:
        respx.get(f"{BASE}/items").mock(return_value=httpx.Response(200, json=[_row("c1", body)]))
        respx.get(f"{BASE}/items/c1/blob").mock(
            return_value=httpx.Response(200, content=bytes(prepared["encrypted_file"]))
        )
        assert vault.get_file("contract") == ("contract.pdf", data)


def test_grant_link_on_a_file_item_carries_the_file_key():
    vault = _vault()
    prepared = blindkeep.prepare_file_item(
        vault._master_key, USER_ID, "photo", "photo.jpg", "image/jpeg", b"jpeg bytes"
    )
    body = {
        "wrapped_key": list(prepared["wrapped_key"]),
        "nonce": list(prepared["nonce"]),
        "encrypted_blob": prepared["envelope_b64"],
        "file_blob_key": f"items/{USER_ID}/p",
    }
    sent: dict[str, dict] = {}

    def on_grant(request):
        sent["body"] = json.loads(request.content)
        return httpx.Response(201, json={"id": "g1"})

    with respx.mock:
        respx.get(f"{BASE}/items").mock(return_value=httpx.Response(200, json=[_row("p1", body)]))
        respx.get(f"{BASE}/items/p1").mock(return_value=httpx.Response(200, json=_row("p1", body)))
        respx.post(f"{BASE}/grants").mock(side_effect=on_grant)
        grant_id, url = vault.grant_link("photo")

    assert grant_id == "g1"
    assert sent["body"]["file_wrapped_key"]
    assert base64.urlsafe_b64decode(url.rsplit("/", 1)[1] + "==")


def test_unpad_plaintext_is_strict():
    # #267 phase 5: no reader falls back to unpadded bytes any more.
    padded = blindkeep.pad_plaintext(b"payload")
    assert blindkeep.unpad_plaintext(padded) == b"payload"
    for unpadded in (b'{"name":"old"}', b"\x00\x00\x00\x20ftypisom" + b"\xab" * 3000):
        try:
            blindkeep.unpad_plaintext(unpadded)
        except ValueError:
            continue
        raise AssertionError(f"accepted unpadded input {unpadded[:12]!r}")
