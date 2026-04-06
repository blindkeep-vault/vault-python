use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

fn to_key32(bytes: &[u8], name: &str) -> PyResult<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| PyValueError::new_err(format!("{name} must be 32 bytes")))
}

fn to_key64(bytes: &[u8], name: &str) -> PyResult<[u8; 64]> {
    bytes
        .try_into()
        .map_err(|_| PyValueError::new_err(format!("{name} must be 64 bytes")))
}

fn crypto_err(e: vault_core::crypto::CryptoError) -> PyErr {
    PyValueError::new_err(e.to_string())
}

#[pyfunction]
fn derive_key<'py>(py: Python<'py>, password: &str, salt: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let master =
        vault_core::crypto::derive_master_key(password.as_bytes(), salt).map_err(crypto_err)?;
    Ok(PyBytes::new_bound(py, master.as_bytes()))
}

#[pyfunction]
fn derive_key_legacy<'py>(
    py: Python<'py>,
    password: &str,
    salt: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let master = vault_core::crypto::derive_master_key_legacy(password.as_bytes(), salt)
        .map_err(crypto_err)?;
    Ok(PyBytes::new_bound(py, master.as_bytes()))
}

#[pyfunction]
fn derive_subkey<'py>(
    py: Python<'py>,
    master_key: &[u8],
    info: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let key_arr = to_key32(master_key, "master_key")?;
    let master = vault_core::crypto::MasterKey::from_bytes(key_arr);
    let subkey =
        vault_core::crypto::derive_subkey(&master, info.as_bytes()).map_err(crypto_err)?;
    Ok(PyBytes::new_bound(py, subkey.as_ref()))
}

#[pyfunction]
fn derive_subkey_salted<'py>(
    py: Python<'py>,
    master_key: &[u8],
    salt: &[u8],
    info: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let key_arr = to_key32(master_key, "master_key")?;
    let master = vault_core::crypto::MasterKey::from_bytes(key_arr);
    let subkey = vault_core::crypto::derive_subkey_salted(&master, salt, info.as_bytes())
        .map_err(crypto_err)?;
    Ok(PyBytes::new_bound(py, subkey.as_ref()))
}

#[pyfunction]
fn generate_keypair(py: Python<'_>) -> PyResult<Py<PyDict>> {
    use x25519_dalek::{PublicKey, StaticSecret};

    let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&secret);

    let dict = PyDict::new_bound(py);
    dict.set_item("private_key", PyBytes::new_bound(py, &secret.to_bytes()))?;
    dict.set_item("public_key", PyBytes::new_bound(py, public.as_bytes()))?;
    Ok(dict.into())
}

#[pyfunction]
fn generate_random_key<'py>(py: Python<'py>) -> Bound<'py, PyBytes> {
    use rand::RngCore;
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    PyBytes::new_bound(py, &key)
}

#[pyfunction]
fn encrypt(py: Python<'_>, key: &[u8], plaintext: &[u8]) -> PyResult<Py<PyDict>> {
    let key_arr = to_key32(key, "key")?;
    let payload = vault_core::crypto::encrypt_item(&key_arr, plaintext).map_err(crypto_err)?;

    let dict = PyDict::new_bound(py);
    dict.set_item("ciphertext", PyBytes::new_bound(py, &payload.ciphertext))?;
    dict.set_item("nonce", PyBytes::new_bound(py, &payload.nonce))?;
    Ok(dict.into())
}

#[pyfunction]
fn decrypt<'py>(
    py: Python<'py>,
    key: &[u8],
    ciphertext: &[u8],
    nonce: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let key_arr = to_key32(key, "key")?;
    let plain = vault_core::crypto::decrypt_item(&key_arr, ciphertext, nonce).map_err(crypto_err)?;
    Ok(PyBytes::new_bound(py, &plain))
}

#[pyfunction]
fn encrypt_v1(
    py: Python<'_>,
    key: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> PyResult<Py<PyDict>> {
    let key_arr = to_key32(key, "key")?;
    let payload =
        vault_core::crypto::encrypt_item_v1(&key_arr, plaintext, aad).map_err(crypto_err)?;

    let dict = PyDict::new_bound(py);
    dict.set_item("ciphertext", PyBytes::new_bound(py, &payload.ciphertext))?;
    dict.set_item("nonce", PyBytes::new_bound(py, &payload.nonce))?;
    Ok(dict.into())
}

#[pyfunction]
fn decrypt_auto<'py>(
    py: Python<'py>,
    key: &[u8],
    ciphertext: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let key_arr = to_key32(key, "key")?;
    let plain = vault_core::crypto::decrypt_item_auto(&key_arr, ciphertext, nonce, aad)
        .map_err(crypto_err)?;
    Ok(PyBytes::new_bound(py, &plain))
}

#[pyfunction]
fn wrap_key_for_recipient(
    py: Python<'_>,
    item_key: &[u8],
    recipient_pubkey: &[u8],
) -> PyResult<Py<PyDict>> {
    let ik = to_key32(item_key, "item_key")?;
    let pk = to_key32(recipient_pubkey, "recipient_pubkey")?;

    let wrapped = vault_core::crypto::wrap_key_for_recipient(&ik, &pk).map_err(crypto_err)?;

    let dict = PyDict::new_bound(py);
    dict.set_item("wrapped_key", PyBytes::new_bound(py, &wrapped.wrapped_key))?;
    dict.set_item(
        "ephemeral_pubkey",
        PyBytes::new_bound(py, &wrapped.ephemeral_pubkey),
    )?;
    dict.set_item("nonce", PyBytes::new_bound(py, &wrapped.nonce))?;
    Ok(dict.into())
}

#[pyfunction]
fn unwrap_key<'py>(
    py: Python<'py>,
    privkey: &[u8],
    ephemeral_pub: &[u8],
    wrapped: &[u8],
    nonce: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sk = to_key32(privkey, "privkey")?;
    let ep = to_key32(ephemeral_pub, "ephemeral_pub")?;

    let key = vault_core::crypto::unwrap_key(&sk, &ep, wrapped, nonce).map_err(crypto_err)?;
    Ok(PyBytes::new_bound(py, key.as_ref()))
}

#[pyfunction]
fn wrap_key_for_recipient_v1(
    py: Python<'_>,
    item_key: &[u8],
    recipient_pubkey: &[u8],
) -> PyResult<Py<PyDict>> {
    let ik = to_key32(item_key, "item_key")?;
    let pk = to_key32(recipient_pubkey, "recipient_pubkey")?;

    let wrapped = vault_core::crypto::wrap_key_for_recipient_v1(&ik, &pk).map_err(crypto_err)?;

    let dict = PyDict::new_bound(py);
    dict.set_item("wrapped_key", PyBytes::new_bound(py, &wrapped.wrapped_key))?;
    dict.set_item(
        "ephemeral_pubkey",
        PyBytes::new_bound(py, &wrapped.ephemeral_pubkey),
    )?;
    dict.set_item("nonce", PyBytes::new_bound(py, &wrapped.nonce))?;
    Ok(dict.into())
}

#[pyfunction]
fn unwrap_key_v1<'py>(
    py: Python<'py>,
    privkey: &[u8],
    ephemeral_pub: &[u8],
    wrapped: &[u8],
    nonce: &[u8],
    recipient_pubkey: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sk = to_key32(privkey, "privkey")?;
    let ep = to_key32(ephemeral_pub, "ephemeral_pub")?;
    let rpk = to_key32(recipient_pubkey, "recipient_pubkey")?;

    let key =
        vault_core::crypto::unwrap_key_v1(&sk, &ep, wrapped, nonce, &rpk).map_err(crypto_err)?;
    Ok(PyBytes::new_bound(py, &key))
}

#[pyfunction]
fn wrap_key_for_grant(py: Python<'_>, item_key: &[u8], recipient_pubkey: &[u8]) -> PyResult<Py<PyDict>> {
    let ik = to_key32(item_key, "item_key")?;
    let pk = to_key32(recipient_pubkey, "recipient_pubkey")?;

    let (grant_wrapped_key, ephemeral_pubkey) =
        vault_core::crypto::wrap_key_for_grant(&ik, &pk).map_err(crypto_err)?;

    let dict = PyDict::new_bound(py);
    dict.set_item("grant_wrapped_key", PyBytes::new_bound(py, &grant_wrapped_key))?;
    dict.set_item("ephemeral_pubkey", PyBytes::new_bound(py, &ephemeral_pubkey))?;
    Ok(dict.into())
}

#[pyfunction]
fn unwrap_grant_key<'py>(
    py: Python<'py>,
    privkey: &[u8],
    ephemeral_pub: &[u8],
    grant_wrapped_key: &[u8],
    recipient_pubkey: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sk = to_key32(privkey, "privkey")?;
    let ep = to_key32(ephemeral_pub, "ephemeral_pub")?;
    let rpk = to_key32(recipient_pubkey, "recipient_pubkey")?;

    let key = vault_core::crypto::unwrap_grant_key(&sk, &ep, grant_wrapped_key, &rpk)
        .map_err(crypto_err)?;
    Ok(PyBytes::new_bound(py, &key))
}

#[pyfunction]
fn decrypt_private_key<'py>(
    py: Python<'py>,
    enc_key: &[u8],
    encrypted_private_key: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let ek = to_key32(enc_key, "enc_key")?;

    let key = vault_core::crypto::decrypt_private_key(&ek, encrypted_private_key)
        .map_err(crypto_err)?;
    Ok(PyBytes::new_bound(py, key.as_ref()))
}

#[pyfunction]
fn check_policy(policy_json: &str, view_count: i32, operation: &str) -> PyResult<bool> {
    let policy: vault_core::Policy =
        serde_json::from_str(policy_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(policy.is_access_allowed(
        chrono::Utc::now(),
        view_count,
        None,
        operation,
        None,
    ))
}

#[pyfunction]
fn sha256<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(data);
    PyBytes::new_bound(py, &hash)
}

#[pyfunction]
#[pyo3(signature = (pubkey, content_hash, timestamp_millis, tree_root, signature, blob_hash=None))]
fn verify_notarization(
    pubkey: &[u8],
    content_hash: &[u8],
    timestamp_millis: i64,
    tree_root: &[u8],
    signature: &[u8],
    blob_hash: Option<&[u8]>,
) -> PyResult<bool> {
    let pk = to_key32(pubkey, "pubkey")?;
    let ch = to_key32(content_hash, "content_hash")?;
    let tr = to_key32(tree_root, "tree_root")?;
    let sig = to_key64(signature, "signature")?;
    let bh = blob_hash
        .map(|b| to_key32(b, "blob_hash"))
        .transpose()?;

    Ok(vault_core::crypto::verify_notarization_signature(
        &pk,
        &ch,
        bh.as_ref(),
        timestamp_millis,
        &tr,
        &sig,
    ))
}

// ── Padding ─────────────────────────────────────────────────────────────

#[pyfunction]
fn pad_plaintext<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    let padded = vault_core::padding::pad_plaintext(data);
    PyBytes::new_bound(py, &padded)
}

#[pyfunction]
fn unpad_plaintext<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    let unpadded = vault_core::padding::unpad(data);
    PyBytes::new_bound(py, unpadded)
}

// ── Drops ───────────────────────────────────────────────────────────────

#[pyfunction]
fn generate_bip39_mnemonic() -> String {
    vault_core::drops::generate_bip39_mnemonic()
}

#[pyfunction]
fn normalize_mnemonic(mnemonic: &str) -> String {
    vault_core::drops::normalize_mnemonic(mnemonic)
}

#[pyfunction]
fn derive_drop_lookup_key(mnemonic: &str) -> String {
    vault_core::drops::derive_drop_lookup_key(mnemonic)
}

#[pyfunction]
fn derive_drop_wrapping_key<'py>(
    py: Python<'py>,
    mnemonic: &str,
    version: i32,
) -> Bound<'py, PyBytes> {
    let key = vault_core::drops::derive_drop_wrapping_key(mnemonic, version);
    PyBytes::new_bound(py, &*key)
}

#[pyfunction]
fn wrap_drop_key<'py>(
    py: Python<'py>,
    wrapping_key: &[u8],
    drop_key: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let wk = to_key32(wrapping_key, "wrapping_key")?;
    let dk = to_key32(drop_key, "drop_key")?;
    let wrapped = vault_core::drops::wrap_drop_key(&wk, &dk).map_err(crypto_err)?;
    Ok(PyBytes::new_bound(py, &wrapped))
}

#[pyfunction]
fn unwrap_drop_key<'py>(
    py: Python<'py>,
    wrapping_key: &[u8],
    wrapped: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let wk = to_key32(wrapping_key, "wrapping_key")?;
    let key = vault_core::drops::unwrap_drop_key(&wk, wrapped).map_err(crypto_err)?;
    Ok(PyBytes::new_bound(py, &*key))
}

// ── API Key Helpers ─────────────────────────────────────────────────────

#[pyfunction]
fn parse_api_key(py: Python<'_>, raw_key: &str) -> PyResult<Py<PyDict>> {
    let (prefix, secret) = vault_core::unlock::parse_api_key(raw_key)
        .map_err(|e| PyValueError::new_err(format!("{}", e)))?;
    let dict = PyDict::new_bound(py);
    dict.set_item("prefix", prefix)?;
    dict.set_item("secret", PyBytes::new_bound(py, &*secret))?;
    Ok(dict.into())
}

#[pyfunction]
fn derive_api_key_keys(py: Python<'_>, secret: &[u8]) -> PyResult<Py<PyDict>> {
    let s = to_key32(secret, "secret")?;
    let (wrapping_key, auth_key) =
        vault_core::crypto::derive_api_key_keys(&s).map_err(crypto_err)?;
    let dict = PyDict::new_bound(py);
    dict.set_item("wrapping_key", PyBytes::new_bound(py, &*wrapping_key))?;
    dict.set_item("auth_key", PyBytes::new_bound(py, &*auth_key))?;
    Ok(dict.into())
}

#[pyfunction]
fn wrap_master_key<'py>(
    py: Python<'py>,
    wrapping_key: &[u8],
    master_key: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let wk = to_key32(wrapping_key, "wrapping_key")?;
    let mk = vault_core::crypto::MasterKey::from_bytes(to_key32(master_key, "master_key")?);
    let wrapped = vault_core::crypto::wrap_master_key(&wk, &mk).map_err(crypto_err)?;
    Ok(PyBytes::new_bound(py, &wrapped))
}

#[pymodule]
fn blindkeep(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(derive_key, m)?)?;
    m.add_function(wrap_pyfunction!(derive_key_legacy, m)?)?;
    m.add_function(wrap_pyfunction!(derive_subkey, m)?)?;
    m.add_function(wrap_pyfunction!(derive_subkey_salted, m)?)?;
    m.add_function(wrap_pyfunction!(generate_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(generate_random_key, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_v1, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_auto, m)?)?;
    m.add_function(wrap_pyfunction!(wrap_key_for_recipient, m)?)?;
    m.add_function(wrap_pyfunction!(unwrap_key, m)?)?;
    m.add_function(wrap_pyfunction!(wrap_key_for_recipient_v1, m)?)?;
    m.add_function(wrap_pyfunction!(unwrap_key_v1, m)?)?;
    m.add_function(wrap_pyfunction!(wrap_key_for_grant, m)?)?;
    m.add_function(wrap_pyfunction!(unwrap_grant_key, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_private_key, m)?)?;
    m.add_function(wrap_pyfunction!(check_policy, m)?)?;
    m.add_function(wrap_pyfunction!(sha256, m)?)?;
    m.add_function(wrap_pyfunction!(verify_notarization, m)?)?;
    // Padding
    m.add_function(wrap_pyfunction!(pad_plaintext, m)?)?;
    m.add_function(wrap_pyfunction!(unpad_plaintext, m)?)?;
    // Drops
    m.add_function(wrap_pyfunction!(generate_bip39_mnemonic, m)?)?;
    m.add_function(wrap_pyfunction!(normalize_mnemonic, m)?)?;
    m.add_function(wrap_pyfunction!(derive_drop_lookup_key, m)?)?;
    m.add_function(wrap_pyfunction!(derive_drop_wrapping_key, m)?)?;
    m.add_function(wrap_pyfunction!(wrap_drop_key, m)?)?;
    m.add_function(wrap_pyfunction!(unwrap_drop_key, m)?)?;
    // API key helpers
    m.add_function(wrap_pyfunction!(parse_api_key, m)?)?;
    m.add_function(wrap_pyfunction!(derive_api_key_keys, m)?)?;
    m.add_function(wrap_pyfunction!(wrap_master_key, m)?)?;
    Ok(())
}
