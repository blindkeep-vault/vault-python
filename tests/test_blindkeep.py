import blindkeep
import hashlib
import json
import pytest


def test_derive_key_returns_32_bytes():
    key = blindkeep.derive_key("password", b"sixteen-byte-sa!")
    assert isinstance(key, bytes)
    assert len(key) == 32


def test_derive_key_deterministic():
    k1 = blindkeep.derive_key("password", b"sixteen-byte-sa!")
    k2 = blindkeep.derive_key("password", b"sixteen-byte-sa!")
    assert k1 == k2


def test_derive_key_differs_with_password():
    k1 = blindkeep.derive_key("password1", b"sixteen-byte-sa!")
    k2 = blindkeep.derive_key("password2", b"sixteen-byte-sa!")
    assert k1 != k2


def test_derive_key_legacy_differs_from_current():
    salt = b"sixteen-byte-sa!"
    legacy = blindkeep.derive_key_legacy("password", salt)
    current = blindkeep.derive_key("password", salt)
    assert legacy != current
    assert len(legacy) == 32


def test_derive_subkey():
    master = blindkeep.derive_key("password", b"sixteen-byte-sa!")
    s1 = blindkeep.derive_subkey(master, "auth")
    s2 = blindkeep.derive_subkey(master, "encrypt")
    assert len(s1) == 32
    assert s1 != s2


def test_derive_subkey_invalid_key_length():
    with pytest.raises(ValueError, match="32 bytes"):
        blindkeep.derive_subkey(b"short", "info")


def test_derive_subkey_salted():
    master = blindkeep.derive_key("password", b"sixteen-byte-sa!")
    unsalted = blindkeep.derive_subkey(master, "info")
    salted = blindkeep.derive_subkey_salted(master, b"salt", "info")
    assert unsalted != salted
    assert len(salted) == 32


@pytest.mark.parametrize("plaintext", [b"v1 data", b""])
def test_encrypt_v1_decrypt_auto_roundtrip(plaintext):
    key = blindkeep.generate_random_key()
    aad = b"item:user123"
    result = blindkeep.encrypt_v1(key, plaintext, aad)
    decrypted = blindkeep.decrypt_auto(key, result["ciphertext"], result["nonce"], aad)
    assert decrypted == plaintext


def test_decrypt_auto_wrong_key_fails():
    key1 = blindkeep.generate_random_key()
    key2 = blindkeep.generate_random_key()
    aad = b"item:user123"
    result = blindkeep.encrypt_v1(key1, b"secret", aad)
    with pytest.raises(ValueError):
        blindkeep.decrypt_auto(key2, result["ciphertext"], result["nonce"], aad)


def test_decrypt_auto_wrong_aad_fails():
    key = blindkeep.generate_random_key()
    result = blindkeep.encrypt_v1(key, b"data", b"correct")
    with pytest.raises(ValueError):
        blindkeep.decrypt_auto(key, result["ciphertext"], result["nonce"], b"wrong")


def test_generate_keypair():
    kp = blindkeep.generate_keypair()
    assert len(kp["private_key"]) == 32
    assert len(kp["public_key"]) == 32


def test_generate_random_key():
    k1 = blindkeep.generate_random_key()
    k2 = blindkeep.generate_random_key()
    assert len(k1) == 32
    assert k1 != k2


def test_wrap_unwrap_v1_roundtrip():
    kp = blindkeep.generate_keypair()
    item_key = blindkeep.generate_random_key()

    wrapped = blindkeep.wrap_key_for_recipient_v1(item_key, kp["public_key"])
    unwrapped = blindkeep.unwrap_key_v1(
        kp["private_key"],
        wrapped["ephemeral_pubkey"],
        wrapped["wrapped_key"],
        wrapped["nonce"],
        kp["public_key"],
    )
    assert unwrapped == item_key


def test_sha256_known_vector():
    result = blindkeep.sha256(b"hello")
    expected = hashlib.sha256(b"hello").digest()
    assert result == expected


def test_sha256_empty():
    result = blindkeep.sha256(b"")
    expected = hashlib.sha256(b"").digest()
    assert result == expected


def test_check_policy_valid():
    policy = json.dumps({"allowed_ops": ["read"], "max_views": 10})
    assert blindkeep.check_policy(policy, 0, "read") is True


def test_check_policy_exceeded_views():
    policy = json.dumps({"max_views": 5})
    assert blindkeep.check_policy(policy, 5, "read") is False


def test_check_policy_invalid_json():
    with pytest.raises(ValueError):
        blindkeep.check_policy("not json", 0, "read")


def test_verify_notarization_invalid_signature():
    result = blindkeep.verify_notarization(
        pubkey=bytes(32),
        content_hash=bytes(32),
        timestamp_millis=1000,
        tree_root=bytes(32),
        signature=bytes(64),
    )
    assert result is False


def test_verify_notarization_wrong_length():
    with pytest.raises(ValueError, match="32 bytes"):
        blindkeep.verify_notarization(
            pubkey=b"short",
            content_hash=bytes(32),
            timestamp_millis=1000,
            tree_root=bytes(32),
            signature=bytes(64),
        )


# ── Event log / Merkle primitives ─────────────────────────────────────────────


def test_canonical_json_bytes_sorts_object_keys():
    a = blindkeep.canonical_json_bytes('{"b": 1, "a": 2}')
    b = blindkeep.canonical_json_bytes('{"a": 2, "b": 1}')
    assert a == b
    assert a == b'{"a":2,"b":1}'


def test_canonical_json_bytes_preserves_array_order():
    # Arrays are intrinsically ordered; canonicalization MUST NOT sort them
    # or equal payloads with reordered arrays would be considered equal.
    a = blindkeep.canonical_json_bytes("[1, 2, 3]")
    b = blindkeep.canonical_json_bytes("[3, 2, 1]")
    assert a != b


def test_canonical_json_bytes_recurses():
    canonical = blindkeep.canonical_json_bytes(
        '{"z": [{"y": 1, "x": 2}, {"b": 3, "a": 4}], "a": "hello"}'
    )
    assert canonical == b'{"a":"hello","z":[{"x":2,"y":1},{"a":4,"b":3}]}'


def test_canonical_json_bytes_rejects_floats():
    with pytest.raises(ValueError, match="integer-only"):
        blindkeep.canonical_json_bytes("1.5")


def test_canonical_json_bytes_invalid_json():
    with pytest.raises(ValueError, match="invalid JSON"):
        blindkeep.canonical_json_bytes("not json")


def test_leaf_hash_deterministic():
    entry_id = "550e8400-e29b-41d4-a716-446655440000"
    payload_hash = bytes([0xAB] * 32)
    h1 = blindkeep.leaf_hash(entry_id, payload_hash, None, 1_700_000_000_000)
    h2 = blindkeep.leaf_hash(entry_id, payload_hash, None, 1_700_000_000_000)
    assert h1 == h2
    assert len(h1) == 32


def test_leaf_hash_none_blob_equals_zero_blob():
    entry_id = "550e8400-e29b-41d4-a716-446655440000"
    payload_hash = bytes([0xAB] * 32)
    ts = 1_700_000_000_000
    no_blob = blindkeep.leaf_hash(entry_id, payload_hash, None, ts)
    zero_blob = blindkeep.leaf_hash(entry_id, payload_hash, bytes(32), ts)
    assert no_blob == zero_blob


def test_leaf_hash_invalid_uuid():
    with pytest.raises(ValueError, match="UUID"):
        blindkeep.leaf_hash("not-a-uuid", bytes(32), None, 0)


def test_leaf_hash_wrong_payload_hash_len():
    entry_id = "550e8400-e29b-41d4-a716-446655440000"
    with pytest.raises(ValueError, match="32 bytes"):
        blindkeep.leaf_hash(entry_id, b"short", None, 0)


def test_verify_inclusion_two_leaf_tree():
    import hashlib

    def node_hash(left: bytes, right: bytes) -> bytes:
        return hashlib.sha256(b"\x01" + left + right).digest()

    l0 = bytes([1] * 32)
    l1 = bytes([2] * 32)
    root = node_hash(l0, l1)
    assert blindkeep.verify_inclusion(l0, 0, 2, [l1], root) is True
    assert blindkeep.verify_inclusion(l1, 1, 2, [l0], root) is True


def test_verify_inclusion_rejects_truncated_proof():
    l0 = bytes([1] * 32)
    fake_root = bytes(32)
    assert blindkeep.verify_inclusion(l0, 0, 2, [], fake_root) is False


def test_verify_inclusion_rejects_wrong_root():
    l0 = bytes([1] * 32)
    l1 = bytes([2] * 32)
    wrong_root = bytes(32)
    assert blindkeep.verify_inclusion(l0, 0, 2, [l1], wrong_root) is False


def test_verify_inclusion_wrong_leaf_length():
    with pytest.raises(ValueError, match="leaf must be 32 bytes"):
        blindkeep.verify_inclusion(b"short", 0, 1, [], bytes(32))


# ── Cross-language consistency: canonical-form vectors ──────────────────────
#
# These (input, expected_canonical_bytes) pairs MUST match the assertions in
# `vault-core/src/merkle.rs::tests` (canonical_sorts_object_keys,
# canonical_recurses_into_arrays_and_objects, canonical_scalars). The whole
# point of the Python binding is byte-for-byte agreement with the server's
# canonicalizer; if these diverge, signed-log signatures will silently fail.


CANONICAL_VECTORS = [
    # Object-key sort
    ('{"b": 1, "a": 2}', b'{"a":2,"b":1}'),
    # Recursive sort + array preservation
    (
        '{"z": [{"y": 1, "x": 2}, {"b": 3, "a": 4}], "a": "hello"}',
        b'{"a":"hello","z":[{"x":2,"y":1},{"a":4,"b":3}]}',
    ),
    # Scalars
    ("null", b"null"),
    ("true", b"true"),
    ("42", b"42"),
    ("-7", b"-7"),
    ('"hi"', b'"hi"'),
    # i64::MAX and u64::MAX boundary integers
    ("9223372036854775807", b"9223372036854775807"),
    ("18446744073709551615", b"18446744073709551615"),
]


@pytest.mark.parametrize("input_json,expected", CANONICAL_VECTORS)
def test_canonical_vectors_match_vault_core(input_json, expected):
    assert blindkeep.canonical_json_bytes(input_json) == expected


def test_payload_hash_matches_canonical_form():
    """SHA-256 of canonical_json_bytes is what the server stores as
    payload_hash. Locks in the Python ↔ Rust agreement issue #95 calls out."""
    import hashlib

    payload = '{"action": "login", "user": "alice", "ts": 1700000000000}'
    canonical = blindkeep.canonical_json_bytes(payload)
    py_hash = hashlib.sha256(canonical).digest()
    rust_hash = blindkeep.sha256(canonical)
    assert py_hash == rust_hash, "Python's hashlib and Rust's sha256 must agree"


def test_leaf_hash_canonical_vector():
    """Pinned leaf_hash output for a known (entry_id, payload_hash, None, ts)
    tuple. The exact same vector is asserted in
    `vault-core/src/merkle.rs::tests::leaf_hash_canonical_vector`. If either
    side drifts, bindings consumers will compute leaves the server can't
    verify — drift fails CI on both sides."""
    entry_id = "550e8400-e29b-41d4-a716-446655440000"
    payload_hash = bytes([0xAB] * 32)
    ts = 1_700_000_000_000
    expected = bytes.fromhex(
        "d43b11d71e24e03ec1a3b51716af7852a92888c7eb591ab92833bd07b3524620"
    )
    assert blindkeep.leaf_hash(entry_id, payload_hash, None, ts) == expected


def test_all_exports_are_resolvable():
    """Every name in `blindkeep.__all__` must resolve on the package — catches
    the failure mode where a re-export survives in __all__ after the underlying
    PyO3 symbol is removed (closes #181, prevents recurrence of the
    wrap_key_for_recipient drift caught in PR #179 review)."""
    for name in blindkeep.__all__:
        assert hasattr(blindkeep, name), (
            f"{name!r} listed in __all__ but not exported by blindkeep package"
        )


def test_native_stub_matches_native_module():
    """Every `def name(...)` in `blindkeep/blindkeep.pyi` must be an attribute
    of the native `blindkeep.blindkeep` module. Catches stale stub entries that
    type-check successfully but fail at runtime (the original #181 bug, where
    `def encrypt(...)` survived in the stub after the PyO3 wrapper was
    removed)."""
    import re
    from pathlib import Path

    import blindkeep.blindkeep as native

    stub_path = Path(native.__file__).parent / "blindkeep.pyi"
    assert stub_path.is_file(), f"native stub not found at {stub_path}"

    declared = set(re.findall(r"^def (\w+)\(", stub_path.read_text(), re.MULTILINE))
    assert declared, "stub parser found no `def` declarations — regex/path drift"

    missing = sorted(name for name in declared if not hasattr(native, name))
    assert not missing, (
        f"stub declares functions not exported by native module: {missing}"
    )


def test_native_module_exports_have_stubs():
    """Every public function on the native `blindkeep.blindkeep` module must
    have a matching `def name(...)` in `blindkeep/blindkeep.pyi`. Catches
    *missing* stubs — the failure mode that motivated #182, where the outer
    stub fell behind a growing set of PyO3 exports until consolidation."""
    import re
    from pathlib import Path

    import blindkeep.blindkeep as native

    stub_path = Path(native.__file__).parent / "blindkeep.pyi"
    declared = set(re.findall(r"^def (\w+)\(", stub_path.read_text(), re.MULTILINE))

    exported = {
        name
        for name in dir(native)
        if not name.startswith("_") and callable(getattr(native, name))
    }

    missing = sorted(exported - declared)
    assert not missing, (
        f"native module exports functions with no stub entry: {missing}"
    )


def test_only_one_stub_file():
    """The canonical stub lives at `blindkeep/blindkeep.pyi` (next to the
    compiled .so). The historical sibling at `vault-python/blindkeep.pyi` was
    removed in #182 because it was shadowed by the package directory and
    drifted independently. Re-introducing it would resurrect that drift.

    Only meaningful in a source-tree layout (where pytest typically runs
    after `maturin develop`); skips in installed-wheel layouts where the
    `.so` lives in site-packages and no source tree exists to drift."""
    from pathlib import Path

    import blindkeep.blindkeep as native

    package_root = Path(native.__file__).parent.parent
    if not (package_root / "pyproject.toml").exists():
        pytest.skip(
            f"not a vault-python source tree at {package_root} — "
            f"this guard only applies to dev-time pytest runs"
        )

    stray = package_root / "blindkeep.pyi"
    assert not stray.exists(), (
        f"unexpected sibling stub at {stray} — keep stubs only in "
        f"blindkeep/blindkeep.pyi (see #182)"
    )


# ── Drops (#266) ─────────────────────────────────────────────────────────


def test_drop_blob_roundtrip_in_shared_framing():
    key = blindkeep.generate_random_key()
    blob = blindkeep.encrypt_drop_blob(key, b"envelope bytes")
    # 0x01 || nonce(24) || 0x01 || ciphertext: the framing vault-ui reads.
    assert blob[0] == 0x01 and blob[25] == 0x01
    assert blindkeep.decrypt_drop_blob(key, blob) == b"envelope bytes"


def test_decrypt_drop_blob_reads_pre_266_sdk_blob():
    # What Vault.drop_file_anonymous wrote before #266.
    key = blindkeep.generate_random_key()
    enc = blindkeep.encrypt_v1(key, blindkeep.pad_plaintext(b"old sdk drop"), b"drop-blob")
    blob = bytes(enc["nonce"]) + bytes(enc["ciphertext"])
    assert blindkeep.decrypt_drop_blob(key, blob) == b"old sdk drop"


def test_decrypt_drop_blob_wrong_key_fails():
    blob = blindkeep.encrypt_drop_blob(blindkeep.generate_random_key(), b"secret")
    with pytest.raises(ValueError, match="decryption failed"):
        blindkeep.decrypt_drop_blob(blindkeep.generate_random_key(), blob)


def test_drop_key_wrap_roundtrip_in_shared_framing():
    wrapping_key = blindkeep.generate_random_key()
    drop_key = blindkeep.generate_random_key()
    wrapped = blindkeep.wrap_drop_key(wrapping_key, drop_key)
    assert wrapped[0] == 0x01 and wrapped[25] == 0x01
    assert blindkeep.unwrap_drop_key(wrapping_key, wrapped) == drop_key


# ── vault.py's crypto calls resolve (#335) ──────────────────────────────


def test_every_crypto_call_in_vault_py_resolves():
    """vault.py calls the native module through `blindkeep as _crypto`.

    A name that isn't re-exported raises AttributeError only when that path
    runs, and the client tests mock HTTP before reaching most of them, so
    six calls went missing unnoticed (#335). Check every one statically.
    """
    import pathlib
    import re

    source = (pathlib.Path(blindkeep.__file__).parent / "vault.py").read_text()
    names = sorted(set(re.findall(r"_crypto\.([A-Za-z_][A-Za-z0-9_]*)", source)))
    assert names, "no _crypto calls found; did the import alias change?"
    missing = [n for n in names if not hasattr(blindkeep, n)]
    assert not missing, f"vault.py calls names blindkeep doesn't export: {missing}"


# ── Account keys through vault-core (#335, #339) ────────────────────────


def test_registration_then_login_unlocks_the_same_keys():
    reg = blindkeep.prepare_registration("python-sdk-password-1")
    login = blindkeep.prepare_login("python-sdk-password-1", reg["client_salt"])
    assert login["auth_key_hex"] == reg["auth_key_hex"]

    master = blindkeep.unwrap_master_key_from_encrypted(
        reg["encrypted_master_key"], login["password_key"], "user-1"
    )
    assert master == reg["master_key"]
    private = blindkeep.decrypt_private_key_from_master(
        master, reg["encrypted_private_key"], "user-1"
    )
    assert private == reg["private_key"]
    assert blindkeep.x25519_pubkey_from_privkey(private) == reg["public_key"]


def test_registration_writes_the_v1_concatenated_framing():
    reg = blindkeep.prepare_registration("python-sdk-password-1")
    for field in ("encrypted_master_key", "encrypted_private_key"):
        blob = reg[field]
        assert blob[0] == 0x01 and blob[25] == 0x01, field


def test_password_change_keeps_master_and_private_key():
    reg = blindkeep.prepare_registration("old-python-password")
    change = blindkeep.prepare_password_change(
        "old-python-password",
        "new-python-password",
        reg["client_salt"],
        reg["encrypted_private_key"],
        reg["master_key"],
        "user-1",
    )
    old_login = blindkeep.prepare_login("old-python-password", reg["client_salt"])
    assert change["current_auth_key_hex"] == old_login["auth_key_hex"]

    login = blindkeep.prepare_login("new-python-password", change["client_salt"])
    assert login["auth_key_hex"] == change["auth_key_hex"]
    master = blindkeep.unwrap_master_key_from_encrypted(
        change["encrypted_master_key"], login["password_key"], "user-1"
    )
    assert master == reg["master_key"]
    private = blindkeep.decrypt_private_key_from_master(
        master, change["encrypted_private_key"], "user-1"
    )
    assert private == reg["private_key"]


# ── Offline certificate verification (#110) ──────────────────────────────

# A version 2 notarization certificate with a blob hash, issued by a dev
# server signing with BlindKeep notary key e62203dbd25df400.
_CERT_PATH = __import__("pathlib").Path(__file__).parent / "fixtures" / "notarization_certificate_v2.json"


def _cert() -> dict:
    return json.loads(_CERT_PATH.read_text())


def test_offline_verify_accepts_retired_builtin_key():
    r = blindkeep.verify_certificate_offline(json.dumps(_cert()))
    assert r["valid"] is True
    assert r["verdict"] == "valid"
    assert r["kind"] == "notarization"
    assert r["signature"] and r["inclusion"]
    # e62203dbd25df400 was retired on 2026-12-03, after this certificate was
    # signed, so it's still valid.
    assert r["key_status"] == "retired"
    assert r["key_id"] == "e62203dbd25df400"


def test_offline_verify_rejects_untrusted_key():
    r = blindkeep.verify_certificate_offline(json.dumps(_cert()), [bytes(range(32))])
    assert r["valid"] is False
    assert r["signature"] and r["inclusion"]
    assert r["key_status"] == "unknown"


def test_offline_verify_checks_blob_hash_and_proof():
    cert = _cert()
    cert["blob_hash"] = None
    r = blindkeep.verify_certificate_offline(json.dumps(cert))
    assert not r["signature"] and not r["inclusion"] and r["verdict"] == "invalid"

    cert = _cert()
    cert["inclusion_proof"][0] = "ab" * 32
    r = blindkeep.verify_certificate_offline(json.dumps(cert))
    assert r["signature"] and not r["inclusion"] and r["valid"] is False


def test_offline_verify_unreadable_certificate_raises():
    cert = _cert()
    cert["tree_root"] = "zz"
    with pytest.raises(ValueError, match="tree_root"):
        blindkeep.verify_certificate_offline(json.dumps(cert))
