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


def test_encrypt_decrypt_roundtrip():
    key = blindkeep.generate_random_key()
    plaintext = b"hello world"
    result = blindkeep.encrypt(key, plaintext)
    assert "ciphertext" in result
    assert "nonce" in result
    decrypted = blindkeep.decrypt(key, result["ciphertext"], result["nonce"])
    assert decrypted == plaintext


def test_encrypt_decrypt_empty():
    key = blindkeep.generate_random_key()
    result = blindkeep.encrypt(key, b"")
    decrypted = blindkeep.decrypt(key, result["ciphertext"], result["nonce"])
    assert decrypted == b""


def test_decrypt_wrong_key_fails():
    key1 = blindkeep.generate_random_key()
    key2 = blindkeep.generate_random_key()
    result = blindkeep.encrypt(key1, b"secret")
    with pytest.raises(ValueError):
        blindkeep.decrypt(key2, result["ciphertext"], result["nonce"])


def test_encrypt_v1_decrypt_auto_roundtrip():
    key = blindkeep.generate_random_key()
    plaintext = b"v1 data"
    aad = b"item:user123"
    result = blindkeep.encrypt_v1(key, plaintext, aad)
    decrypted = blindkeep.decrypt_auto(key, result["ciphertext"], result["nonce"], aad)
    assert decrypted == plaintext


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


def test_wrap_unwrap_v0_roundtrip():
    kp = blindkeep.generate_keypair()
    item_key = blindkeep.generate_random_key()

    wrapped = blindkeep.wrap_key_for_recipient(item_key, kp["public_key"])
    unwrapped = blindkeep.unwrap_key(
        kp["private_key"],
        wrapped["ephemeral_pubkey"],
        wrapped["wrapped_key"],
        wrapped["nonce"],
    )
    assert unwrapped == item_key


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
