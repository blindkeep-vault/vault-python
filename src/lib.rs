// `?` on PyO3 fallible APIs (e.g. `dict.set_item(...)?`) is flagged by
// clippy 1.93's `useless_conversion` because the propagated `PyErr` is
// converted via `Into<PyErr>` — a no-op against itself. The conversion
// is implicit in `?` and not removable without restructuring every
// pyfunction. Allow at the crate level.
#![allow(clippy::useless_conversion)]

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use vault_core::{bindings, Zeroizing};

// Returns Zeroizing so the parsed 32-byte key wipes on drop — a bare
// [u8; 32] return would strand a non-zeroizing copy on the caller's stack
// between parse and consumption.
fn to_key32(bytes: &[u8], name: &str) -> PyResult<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    if bytes.len() != 32 {
        return Err(PyValueError::new_err(format!("{name} must be 32 bytes")));
    }
    out.copy_from_slice(bytes);
    Ok(out)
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
    Ok(PyBytes::new(py, master.as_bytes()))
}

#[pyfunction]
fn derive_key_legacy<'py>(
    py: Python<'py>,
    password: &str,
    salt: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let master = vault_core::crypto::derive_master_key_legacy(password.as_bytes(), salt)
        .map_err(crypto_err)?;
    Ok(PyBytes::new(py, master.as_bytes()))
}

#[pyfunction]
fn derive_subkey<'py>(
    py: Python<'py>,
    master_key: &[u8],
    info: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let key_arr = to_key32(master_key, "master_key")?;
    let master = vault_core::crypto::MasterKey::from_bytes(*key_arr);
    let subkey = vault_core::crypto::derive_subkey(&master, info.as_bytes()).map_err(crypto_err)?;
    Ok(PyBytes::new(py, subkey.as_ref()))
}

#[pyfunction]
fn derive_subkey_salted<'py>(
    py: Python<'py>,
    master_key: &[u8],
    salt: &[u8],
    info: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let key_arr = to_key32(master_key, "master_key")?;
    let master = vault_core::crypto::MasterKey::from_bytes(*key_arr);
    let subkey = vault_core::crypto::derive_subkey_salted(&master, salt, info.as_bytes())
        .map_err(crypto_err)?;
    Ok(PyBytes::new(py, subkey.as_ref()))
}

#[pyfunction]
fn generate_keypair(py: Python<'_>) -> PyResult<Py<PyDict>> {
    use x25519_dalek::{PublicKey, StaticSecret};

    let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&secret);

    let dict = PyDict::new(py);
    dict.set_item("private_key", PyBytes::new(py, &secret.to_bytes()))?;
    dict.set_item("public_key", PyBytes::new(py, public.as_bytes()))?;
    Ok(dict.into())
}

#[pyfunction]
fn generate_random_key<'py>(py: Python<'py>) -> Bound<'py, PyBytes> {
    use rand::RngCore;
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    PyBytes::new(py, &key)
}

#[pyfunction]
fn decrypt<'py>(
    py: Python<'py>,
    key: &[u8],
    ciphertext: &[u8],
    nonce: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let key_arr = to_key32(key, "key")?;
    let plain =
        vault_core::crypto::decrypt_item(&key_arr, ciphertext, nonce).map_err(crypto_err)?;
    Ok(PyBytes::new(py, &plain))
}

#[pyfunction]
fn encrypt_v1(py: Python<'_>, key: &[u8], plaintext: &[u8], aad: &[u8]) -> PyResult<Py<PyDict>> {
    let key_arr = to_key32(key, "key")?;
    let payload =
        vault_core::crypto::encrypt_item_v1(&key_arr, plaintext, aad).map_err(crypto_err)?;

    let dict = PyDict::new(py);
    dict.set_item("ciphertext", PyBytes::new(py, &payload.ciphertext))?;
    dict.set_item("nonce", PyBytes::new(py, &payload.nonce))?;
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
    Ok(PyBytes::new(py, &plain))
}

// `wrap_key_for_recipient` (V0) was removed in #178 along with its only
// caller (`Vault.grant_api_key`); the python SDK now emits
// `wrap_key_for_recipient_v1`. V0 `unwrap_key` stays so legacy
// `format_version = 0` `api_key_grants` rows remain readable.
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
    Ok(PyBytes::new(py, key.as_ref()))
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

    let dict = PyDict::new(py);
    dict.set_item("wrapped_key", PyBytes::new(py, &wrapped.wrapped_key))?;
    dict.set_item(
        "ephemeral_pubkey",
        PyBytes::new(py, &wrapped.ephemeral_pubkey),
    )?;
    dict.set_item("nonce", PyBytes::new(py, &wrapped.nonce))?;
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
    Ok(PyBytes::new(py, &*key))
}

#[pyfunction]
fn x25519_pubkey_from_privkey<'py>(
    py: Python<'py>,
    privkey: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sk = to_key32(privkey, "privkey")?;
    let pubkey = vault_core::crypto::x25519_pubkey_from_privkey(&sk);
    Ok(PyBytes::new(py, &pubkey))
}

#[pyfunction]
fn wrap_key_for_grant(
    py: Python<'_>,
    item_key: &[u8],
    recipient_pubkey: &[u8],
) -> PyResult<Py<PyDict>> {
    let ik = to_key32(item_key, "item_key")?;
    let pk = to_key32(recipient_pubkey, "recipient_pubkey")?;

    let (grant_wrapped_key, ephemeral_pubkey) =
        vault_core::crypto::wrap_key_for_grant(&ik, &pk).map_err(crypto_err)?;

    let dict = PyDict::new(py);
    dict.set_item("grant_wrapped_key", PyBytes::new(py, &grant_wrapped_key))?;
    dict.set_item("ephemeral_pubkey", PyBytes::new(py, &ephemeral_pubkey))?;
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
    Ok(PyBytes::new(py, &*key))
}

#[pyfunction]
fn decrypt_private_key<'py>(
    py: Python<'py>,
    enc_key: &[u8],
    encrypted_private_key: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let ek = to_key32(enc_key, "enc_key")?;

    let key =
        vault_core::crypto::decrypt_private_key(&ek, encrypted_private_key).map_err(crypto_err)?;
    Ok(PyBytes::new(py, key.as_ref()))
}

#[pyfunction]
fn check_policy(policy_json: &str, view_count: i32, operation: &str) -> PyResult<bool> {
    let policy: vault_core::Policy =
        serde_json::from_str(policy_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(policy.is_access_allowed(
        time::OffsetDateTime::now_utc(),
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
    PyBytes::new(py, &hash)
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
    let bh = blob_hash.map(|b| to_key32(b, "blob_hash")).transpose()?;

    Ok(vault_core::crypto::verify_notarization_signature(
        &pk,
        &ch,
        bh.as_deref(),
        timestamp_millis,
        &tr,
        &sig,
    ))
}

/// Verify a notarization or event-log certificate offline: its signature,
/// its Merkle inclusion proof, and that a trusted notary key signed it.
///
/// `certificate` is the certificate as a JSON string. `trusted_keys` are
/// 32-byte Ed25519 public keys to trust as current; when omitted, the
/// BlindKeep notary keys built into vault-core are used. Raises `ValueError`
/// if the certificate can't be read.
#[pyfunction]
#[pyo3(signature = (certificate, trusted_keys=None))]
fn verify_certificate_offline(
    py: Python<'_>,
    certificate: &str,
    trusted_keys: Option<Vec<Vec<u8>>>,
) -> PyResult<Py<PyDict>> {
    use vault_core::notary::{self, TrustedKey};

    let cert: serde_json::Value = serde_json::from_str(certificate)
        .map_err(|e| PyValueError::new_err(format!("invalid JSON: {e}")))?;
    let trusted = match trusted_keys {
        None => notary::builtin_keys(),
        Some(keys) => keys
            .iter()
            .map(|k| to_key32(k, "trusted_keys").map(|pk| TrustedKey::current(*pk)))
            .collect::<PyResult<Vec<_>>>()?,
    };
    let report = notary::verify_certificate(&cert, &trusted)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let as_str = |v: serde_json::Value| v.as_str().unwrap_or_default().to_string();

    let dict = PyDict::new(py);
    dict.set_item("kind", report.kind)?;
    dict.set_item("verdict", as_str(serde_json::json!(report.verdict)))?;
    dict.set_item("valid", report.verdict == notary::Verdict::Valid)?;
    dict.set_item("signature", report.signature)?;
    dict.set_item("inclusion", report.inclusion)?;
    dict.set_item("key_status", as_str(serde_json::json!(report.key_status)))?;
    dict.set_item("key_id", report.key_id)?;
    dict.set_item("key_in_validity", report.key_in_validity)?;
    dict.set_item("revoked_at", report.revoked_at)?;
    dict.set_item("anchors", report.anchors)?;
    Ok(dict.into())
}

// ── Event log / Merkle ──────────────────────────────────────────────────

/// Canonicalize a JSON value to deterministic bytes per the BlindKeep
/// canonical-JSON rules (see `doc/SPEC.md`). The input is parsed from a JSON
/// string so callers can pass either `json.dumps(...)` output or a literal.
/// Returns the canonical UTF-8 bytes — feed these into `sha256` to compute
/// the `payload_hash` that signed event logs sign over.
#[pyfunction]
fn canonical_json_bytes<'py>(py: Python<'py>, json_str: &str) -> PyResult<Bound<'py, PyBytes>> {
    let value: serde_json::Value = serde_json::from_str(json_str)
        .map_err(|e| PyValueError::new_err(format!("invalid JSON: {e}")))?;
    let bytes = vault_core::merkle::canonical_json_bytes(&value)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &bytes))
}

/// Compute a Merkle leaf hash:
/// `SHA-256(entry_id || payload_hash || blob_hash || timestamp_millis_be)`.
/// `blob_hash=None` is hashed identically to 32 zero bytes — pass `None`
/// for event-log entries (which have no separate blob).
///
/// Argument order matches `vault_core::merkle::leaf_hash` and the WASM
/// binding so the same call signature works across all three language
/// surfaces.
#[pyfunction(name = "leaf_hash")]
#[pyo3(signature = (entry_id, payload_hash, blob_hash, timestamp_millis))]
fn merkle_leaf_hash<'py>(
    py: Python<'py>,
    entry_id: &str,
    payload_hash: &[u8],
    blob_hash: Option<&[u8]>,
    timestamp_millis: i64,
) -> PyResult<Bound<'py, PyBytes>> {
    let id = uuid::Uuid::parse_str(entry_id)
        .map_err(|e| PyValueError::new_err(format!("entry_id is not a UUID: {e}")))?;
    let ph = to_key32(payload_hash, "payload_hash")?;
    let bh = blob_hash.map(|b| to_key32(b, "blob_hash")).transpose()?;
    let leaf = vault_core::merkle::leaf_hash(id, &ph, bh.as_deref(), timestamp_millis);
    Ok(PyBytes::new(py, &leaf))
}

/// Verify an inclusion proof against a tree root. Pure function — no
/// network I/O. Returns True iff the leaf at `tree_index` in a tree of
/// `tree_size` leaves combines via `proof` (sibling hashes from leaf level
/// upward, each 32 bytes) into `expected_root`.
#[pyfunction]
fn verify_inclusion(
    leaf: &[u8],
    tree_index: i64,
    tree_size: i64,
    proof: Vec<Vec<u8>>,
    expected_root: &[u8],
) -> PyResult<bool> {
    if leaf.len() != 32 {
        return Err(PyValueError::new_err("leaf must be 32 bytes"));
    }
    if expected_root.len() != 32 {
        return Err(PyValueError::new_err("expected_root must be 32 bytes"));
    }
    let leaf_arr: [u8; 32] = leaf.try_into().unwrap();
    let root_arr: [u8; 32] = expected_root.try_into().unwrap();
    Ok(vault_core::merkle::verify_inclusion(
        &leaf_arr, tree_index, tree_size, &proof, &root_arr,
    ))
}

// ── Padding ─────────────────────────────────────────────────────────────

#[pyfunction]
fn pad_plaintext<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    let padded = vault_core::padding::pad_plaintext(data);
    PyBytes::new(py, &padded)
}

/// Strict since #267 phase 5: raises `ValueError` unless `data` is exactly
/// what `pad_plaintext` writes. It used to return unpadded input unchanged.
#[pyfunction]
fn unpad_plaintext<'py>(py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let payload = bindings::unpad_plaintext_strict_impl(data).map_err(PyValueError::new_err)?;
    Ok(PyBytes::new(py, &payload))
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
    PyBytes::new(py, &*key)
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
    Ok(PyBytes::new(py, &wrapped))
}

#[pyfunction]
fn unwrap_drop_key<'py>(
    py: Python<'py>,
    wrapping_key: &[u8],
    wrapped: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let wk = to_key32(wrapping_key, "wrapping_key")?;
    let key = vault_core::drops::unwrap_drop_key(&wk, wrapped).map_err(crypto_err)?;
    Ok(PyBytes::new(py, &*key))
}

/// Encrypt a drop payload into the drop blob every client reads (#266).
/// Pads internally, so pass the plain envelope.
#[pyfunction]
fn encrypt_drop_blob<'py>(
    py: Python<'py>,
    drop_key: &[u8],
    payload: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let dk = to_key32(drop_key, "drop_key")?;
    let blob = vault_core::drops::encrypt_drop_blob(&dk, payload).map_err(crypto_err)?;
    Ok(PyBytes::new(py, &blob))
}

/// Decrypt and unpad a drop blob written by any client (#266).
#[pyfunction]
fn decrypt_drop_blob<'py>(
    py: Python<'py>,
    drop_key: &[u8],
    blob: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let dk = to_key32(drop_key, "drop_key")?;
    let plain = vault_core::drops::decrypt_drop_blob(&dk, blob)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &plain))
}

/// Open a claimed drop or inbox item (#331). Returns
/// `{"name": str, "mime_type": str, "data": bytes}`; `mime_type` is empty
/// when the sender gave none.
#[pyfunction]
fn decrypt_drop_item(
    py: Python<'_>,
    item_key: &[u8],
    blob: &[u8],
    fallback_id: &str,
) -> PyResult<Py<PyDict>> {
    let (name, mime_type, data) =
        vault_core::bindings::decrypt_drop_item_impl(item_key, blob, fallback_id)
            .map_err(PyValueError::new_err)?;
    let dict = PyDict::new(py);
    dict.set_item("name", name)?;
    dict.set_item("mime_type", mime_type)?;
    dict.set_item("data", PyBytes::new(py, &data))?;
    Ok(dict.into())
}

// ── Will / Recovery ─────────────────────────────────────────────────────

#[pyfunction]
fn derive_will_wrapping_key<'py>(
    py: Python<'py>,
    mnemonic: &str,
    version: i32,
) -> Bound<'py, PyBytes> {
    let key = vault_core::drops::derive_will_wrapping_key(mnemonic, version);
    PyBytes::new(py, &*key)
}

#[pyfunction]
fn derive_will_lookup_key(mnemonic: &str) -> String {
    vault_core::drops::derive_will_lookup_key(mnemonic)
}

#[pyfunction]
fn derive_recovery_keys(py: Python<'_>, mnemonic: &str, version: i32) -> PyResult<Py<PyDict>> {
    let (wrapping_key, auth_key) = vault_core::drops::derive_recovery_keys(mnemonic, version);
    let dict = PyDict::new(py);
    dict.set_item("wrapping_key", PyBytes::new(py, &*wrapping_key))?;
    dict.set_item("auth_key", PyBytes::new(py, &*auth_key))?;
    Ok(dict.into())
}

#[pyfunction]
fn validate_bip39_mnemonic(mnemonic: &str) -> bool {
    vault_core::drops::validate_bip39_mnemonic(mnemonic)
}

// ── Envelope ────────────────────────────────────────────────────────────

#[pyfunction]
fn build_envelope<'py>(
    py: Python<'py>,
    filename: &str,
    data: &[u8],
    mime_type: &str,
) -> Bound<'py, PyBytes> {
    let envelope = vault_core::envelope::build_envelope(filename, data, mime_type);
    PyBytes::new(py, &envelope)
}

#[pyfunction]
fn parse_envelope_native(py: Python<'_>, data: &[u8], fallback_id: &str) -> PyResult<Py<PyDict>> {
    let (name, file_data) = vault_core::envelope::parse_envelope(data, fallback_id);
    let dict = PyDict::new(py);
    dict.set_item("name", name)?;
    dict.set_item("data", PyBytes::new(py, file_data))?;
    Ok(dict.into())
}

// ── Client operations ───────────────────────────────────────────────────

fn client_err(e: vault_core::client::ClientError) -> PyErr {
    PyValueError::new_err(e.to_string())
}

#[pyfunction]
fn decrypt_blob<'py>(
    py: Python<'py>,
    item_key: &[u8],
    blob_data: &[u8],
    user_id: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let plaintext =
        bindings::decrypt_blob_impl(item_key, blob_data, user_id).map_err(PyValueError::new_err)?;
    Ok(PyBytes::new(py, &plaintext))
}

#[pyfunction]
fn decrypt_inline_envelope(
    py: Python<'_>,
    item_key: &[u8],
    encrypted_blob_b64: &str,
    user_id: &str,
) -> PyResult<Option<Py<PyDict>>> {
    let ik = to_key32(item_key, "item_key")?;
    match vault_core::envelope::decrypt_inline_envelope(encrypted_blob_b64, &ik, user_id) {
        Some(blob) => {
            let dict = PyDict::new(py);
            dict.set_item("name", blob.display_name())?;
            dict.set_item("content", blob.secret_value().unwrap_or(""))?;
            dict.set_item("item_type", blob.item_type.as_deref().unwrap_or(""))?;
            dict.set_item("label", blob.label.as_deref().unwrap_or(""))?;
            dict.set_item("filename", blob.filename.as_deref().unwrap_or(""))?;
            dict.set_item("mime_type", blob.mime_type.as_deref().unwrap_or(""))?;
            dict.set_item("file_size", blob.file_size.map(|s| s as i64).unwrap_or(-1))?;
            // A file item's key for its file blob (#361). Absent on secrets.
            dict.set_item(
                "file_wrapped_key",
                blob.file_wrapped_key
                    .as_deref()
                    .map(|b| PyBytes::new(py, b)),
            )?;
            dict.set_item(
                "file_nonce",
                blob.file_nonce.as_deref().map(|b| PyBytes::new(py, b)),
            )?;
            Ok(Some(dict.into()))
        }
        None => Ok(None),
    }
}

/// Encrypt a file item in the format every client reads (#361): the file
/// blob for S3, and the metadata envelope with its wrapped key for
/// `POST /items`. The same function vault-cli's `file put` calls.
#[pyfunction]
fn prepare_file_item(
    py: Python<'_>,
    master_key: &[u8],
    user_id: &str,
    label: &str,
    filename: &str,
    mime_type: &str,
    file_data: &[u8],
) -> PyResult<Py<PyDict>> {
    let mk = vault_core::crypto::MasterKey::from_bytes(*to_key32(master_key, "master_key")?);
    let prepared =
        vault_core::client::prepare_file_item(&mk, user_id, label, filename, mime_type, file_data)
            .map_err(client_err)?;
    let dict = PyDict::new(py);
    dict.set_item("envelope_b64", prepared.envelope_b64)?;
    dict.set_item("wrapped_key", PyBytes::new(py, &prepared.wrapped_key))?;
    dict.set_item("nonce", PyBytes::new(py, &prepared.nonce))?;
    dict.set_item("encrypted_file", PyBytes::new(py, &prepared.encrypted_file))?;
    Ok(dict.into())
}

// ── Unlock / Key management ─────────────────────────────────────────────

#[pyfunction]
fn unwrap_master_key_from_encrypted<'py>(
    py: Python<'py>,
    encrypted_master_key: &[u8],
    password_key: &[u8],
    user_id: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let pk = to_key32(password_key, "password_key")?;
    let master = vault_core::crypto::MasterKey::from_bytes(*pk);
    let result = vault_core::unlock::unwrap_master_key_from_encrypted(
        encrypted_master_key,
        &master,
        user_id,
    )
    .map_err(crypto_err)?;
    Ok(PyBytes::new(py, result.as_bytes()))
}

#[pyfunction]
fn decrypt_private_key_from_master<'py>(
    py: Python<'py>,
    master_key: &[u8],
    encrypted_private_key: &[u8],
    user_id: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let mk = to_key32(master_key, "master_key")?;
    let master = vault_core::crypto::MasterKey::from_bytes(*mk);
    let result = vault_core::client::decrypt_private_key_from_master(
        &master,
        encrypted_private_key,
        user_id,
    )
    .map_err(client_err)?;
    Ok(PyBytes::new(py, result.as_ref()))
}

// ── Account keys (registration, login, password change) ─────────────
//
// These go through vault-core so an account the SDK registers works in
// every client, and the SDK can log in to accounts other clients made
// (#335, #339).

/// Key material for `POST /auth/register`, as vault-ui writes it.
/// Returns {auth_key_hex, public_key, encrypted_private_key, client_salt,
/// encrypted_master_key, master_key, private_key}.
#[pyfunction]
fn prepare_registration(py: Python<'_>, password: &str) -> PyResult<Py<PyDict>> {
    let reg = vault_core::client::prepare_registration(password).map_err(client_err)?;
    let private_key = vault_core::client::decrypt_private_key_from_master(
        &reg.master_key,
        &reg.encrypted_private_key,
        "",
    )
    .map_err(client_err)?;
    let dict = PyDict::new(py);
    dict.set_item("auth_key_hex", &reg.auth_key_hex)?;
    dict.set_item("public_key", PyBytes::new(py, &reg.public_key))?;
    dict.set_item(
        "encrypted_private_key",
        PyBytes::new(py, &reg.encrypted_private_key),
    )?;
    dict.set_item("client_salt", PyBytes::new(py, &reg.client_salt))?;
    dict.set_item(
        "encrypted_master_key",
        PyBytes::new(py, &reg.encrypted_master_key),
    )?;
    dict.set_item("master_key", PyBytes::new(py, reg.master_key.as_bytes()))?;
    dict.set_item("private_key", PyBytes::new(py, private_key.as_ref()))?;
    Ok(dict.into())
}

/// Derive the password key and auth key for `POST /auth/login`.
/// Returns {password_key, auth_key_hex}. Unwrap the account master key
/// from the profile with `unwrap_master_key_from_encrypted`.
#[pyfunction]
fn prepare_login(py: Python<'_>, password: &str, client_salt: &[u8]) -> PyResult<Py<PyDict>> {
    let login = vault_core::client::prepare_login(password, client_salt).map_err(client_err)?;
    let dict = PyDict::new(py);
    dict.set_item(
        "password_key",
        PyBytes::new(py, login.master_key.as_bytes()),
    )?;
    dict.set_item("auth_key_hex", &login.auth_key_hex)?;
    Ok(dict.into())
}

/// Key material for `POST /auth/set-password`. The master key and private
/// key don't change. Returns {current_auth_key_hex, auth_key_hex,
/// client_salt, encrypted_master_key, encrypted_private_key}.
#[pyfunction]
fn prepare_password_change(
    py: Python<'_>,
    current_password: &str,
    new_password: &str,
    current_client_salt: &[u8],
    encrypted_private_key: &[u8],
    master_key: &[u8],
    user_id: &str,
) -> PyResult<Py<PyDict>> {
    let mk = to_key32(master_key, "master_key")?;
    let master = vault_core::crypto::MasterKey::from_bytes(*mk);
    let p = vault_core::client::prepare_password_change(
        current_password,
        new_password,
        current_client_salt,
        encrypted_private_key,
        &master,
        user_id,
    )
    .map_err(client_err)?;
    let dict = PyDict::new(py);
    dict.set_item("current_auth_key_hex", &p.current_auth_key_hex)?;
    dict.set_item("auth_key_hex", &p.new_auth_key_hex)?;
    dict.set_item("client_salt", PyBytes::new(py, &p.new_client_salt))?;
    dict.set_item(
        "encrypted_master_key",
        PyBytes::new(py, &p.new_encrypted_master_key),
    )?;
    dict.set_item(
        "encrypted_private_key",
        PyBytes::new(py, &p.new_encrypted_private_key),
    )?;
    Ok(dict.into())
}

// ── Claim Token Encryption (AES-256-GCM) ──────────────────────────────

#[pyfunction]
fn encrypt_claim_secret<'py>(
    py: Python<'py>,
    claim_key: &[u8],
    link_secret: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let ck = to_key32(claim_key, "claim_key")?;
    let ls = to_key32(link_secret, "link_secret")?;
    let result = vault_core::crypto::encrypt_claim_secret(&ck, &ls).map_err(crypto_err)?;
    Ok(PyBytes::new(py, &result))
}

#[pyfunction]
fn decrypt_claim_secret<'py>(
    py: Python<'py>,
    claim_key: &[u8],
    claim_ciphertext: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let ck = to_key32(claim_key, "claim_key")?;
    let result =
        vault_core::crypto::decrypt_claim_secret(&ck, claim_ciphertext).map_err(crypto_err)?;
    Ok(PyBytes::new(py, &*result))
}

// ── API Key Helpers ─────────────────────────────────────────────────────

#[pyfunction]
fn parse_api_key(py: Python<'_>, raw_key: &str) -> PyResult<Py<PyDict>> {
    let (prefix, secret) = vault_core::unlock::parse_api_key(raw_key)
        .map_err(|e| PyValueError::new_err(format!("{}", e)))?;
    let dict = PyDict::new(py);
    dict.set_item("prefix", prefix)?;
    dict.set_item("secret", PyBytes::new(py, &*secret))?;
    Ok(dict.into())
}

#[pyfunction]
fn derive_api_key_keys(py: Python<'_>, secret: &[u8]) -> PyResult<Py<PyDict>> {
    let s = to_key32(secret, "secret")?;
    let (wrapping_key, auth_key) =
        vault_core::crypto::derive_api_key_keys(&s).map_err(crypto_err)?;
    let dict = PyDict::new(py);
    dict.set_item("wrapping_key", PyBytes::new(py, &*wrapping_key))?;
    dict.set_item("auth_key", PyBytes::new(py, &*auth_key))?;
    Ok(dict.into())
}

#[pyfunction]
fn wrap_master_key<'py>(
    py: Python<'py>,
    wrapping_key: &[u8],
    master_key: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let wk = to_key32(wrapping_key, "wrapping_key")?;
    let mk_bytes = to_key32(master_key, "master_key")?;
    let mk = vault_core::crypto::MasterKey::from_bytes(*mk_bytes);
    let wrapped = vault_core::crypto::wrap_master_key(&wk, &mk).map_err(crypto_err)?;
    Ok(PyBytes::new(py, &wrapped))
}

// ── Link-secret grants ──────────────────────────────────────────────────

fn parse_err(e: vault_core::parsing::ParseError) -> PyErr {
    PyValueError::new_err(e.to_string())
}

/// Prepare a link-secret grant for an item.
/// Returns dict with: wrapped_key, nonce, link_secret, claim_key,
/// claim_ciphertext, claim_token_hash, file_wrapped_key (or None).
#[pyfunction]
#[pyo3(signature = (item_key, file_key=None))]
fn prepare_link_grant(
    py: Python<'_>,
    item_key: &[u8],
    file_key: Option<&[u8]>,
) -> PyResult<Py<PyDict>> {
    let ik = to_key32(item_key, "item_key")?;
    let fk = match file_key {
        Some(b) => Some(to_key32(b, "file_key")?),
        None => None,
    };
    let lg = vault_core::client::prepare_link_grant(&ik, fk.as_deref()).map_err(client_err)?;
    let dict = PyDict::new(py);
    dict.set_item("wrapped_key", PyBytes::new(py, &lg.wrapped_key))?;
    dict.set_item("nonce", PyBytes::new(py, &lg.nonce))?;
    dict.set_item("link_secret", PyBytes::new(py, &*lg.link_secret))?;
    dict.set_item("claim_key", PyBytes::new(py, &*lg.claim_key))?;
    dict.set_item("claim_ciphertext", PyBytes::new(py, &lg.claim_ciphertext))?;
    dict.set_item("claim_token_hash", lg.claim_token_hash)?;
    match lg.file_wrapped_key {
        Some(ref fwk) => dict.set_item("file_wrapped_key", PyBytes::new(py, fwk))?,
        None => dict.set_item("file_wrapped_key", py.None())?,
    }
    Ok(dict.into())
}

/// Decrypt an item from a link-secret grant. Returns dict with SecretBlob fields.
#[pyfunction]
fn decrypt_link_grant(
    py: Python<'_>,
    claim_key: &[u8],
    claim_ciphertext: &[u8],
    wrapped_key: &[u8],
    nonce: &[u8],
    blob_data: &[u8],
    grantor_id: &str,
) -> PyResult<Py<PyDict>> {
    let ck = to_key32(claim_key, "claim_key")?;
    let blob = vault_core::client::decrypt_link_grant(
        &ck,
        claim_ciphertext,
        wrapped_key,
        nonce,
        blob_data,
        grantor_id,
    )
    .map_err(client_err)?;
    let dict = PyDict::new(py);
    dict.set_item("name", blob.display_name())?;
    dict.set_item("value", blob.secret_value())?;
    if let Some(ref f) = blob.filename {
        dict.set_item("filename", f)?;
    }
    if let Some(ref m) = blob.mime_type {
        dict.set_item("mime_type", m)?;
    }
    if let Some(s) = blob.file_size {
        dict.set_item("file_size", s)?;
    }
    Ok(dict.into())
}

/// Unwrap a link-secret grant's item key without decrypting the blob.
#[pyfunction]
fn unwrap_link_grant_key<'py>(
    py: Python<'py>,
    claim_key: &[u8],
    claim_ciphertext: &[u8],
    wrapped_key: &[u8],
    nonce: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let ck = to_key32(claim_key, "claim_key")?;
    let key = vault_core::client::unwrap_link_grant_key(&ck, claim_ciphertext, wrapped_key, nonce)
        .map_err(client_err)?;
    Ok(PyBytes::new(py, &*key))
}

// ── Will payload (mnemonic fallback) ────────────────────────────────────

/// Prepare a will payload using a BIP39 mnemonic for an heir without an account.
/// items: list of dicts with "item_id" (str) and "item_key" (bytes).
/// Returns dict with: wrapped_items (dict), encrypted_will_key, lookup_key, mnemonic.
#[pyfunction]
fn prepare_will_payload_mnemonic(
    py: Python<'_>,
    user_id: &str,
    items: Vec<Py<PyDict>>,
) -> PyResult<Py<PyDict>> {
    let will_items: Vec<vault_core::client::WillItemKey> = items
        .iter()
        .map(|d| {
            Python::attach(|py| {
                let dict = d.bind(py);
                let item_id: String = dict
                    .get_item("item_id")?
                    .ok_or_else(|| PyValueError::new_err("missing item_id"))?
                    .extract()?;
                let item_key_bytes: Vec<u8> = dict
                    .get_item("item_key")?
                    .ok_or_else(|| PyValueError::new_err("missing item_key"))?
                    .extract()?;
                let item_key = to_key32(&item_key_bytes, "item_key")?;
                Ok(vault_core::client::WillItemKey { item_id, item_key })
            })
        })
        .collect::<PyResult<Vec<_>>>()?;

    let p = vault_core::client::prepare_will_payload_mnemonic(user_id, &will_items)
        .map_err(client_err)?;

    let dict = PyDict::new(py);
    // Convert wrapped_items to a Python dict of {item_id: base64_str}
    let wrapped = PyDict::new(py);
    for (k, v) in &p.wrapped_items {
        wrapped.set_item(k, v.as_str().unwrap_or(""))?;
    }
    dict.set_item("wrapped_items", wrapped)?;
    dict.set_item(
        "encrypted_will_key",
        PyBytes::new(py, &p.encrypted_will_key),
    )?;
    dict.set_item("lookup_key", &p.lookup_key)?;
    dict.set_item("mnemonic", &p.mnemonic)?;
    Ok(dict.into())
}

/// Prepare a will payload for an heir with an account (X25519 wrapping).
/// items: list of dicts with "item_id" (str) and "item_key" (bytes).
/// Returns dict with: wrapped_items (dict), encrypted_will_key, ephemeral_pubkey.
#[pyfunction]
fn prepare_will_payload(
    py: Python<'_>,
    user_id: &str,
    items: Vec<Py<PyDict>>,
    heir_pubkey: &[u8],
) -> PyResult<Py<PyDict>> {
    let hp = to_key32(heir_pubkey, "heir_pubkey")?;
    let will_items: Vec<vault_core::client::WillItemKey> = items
        .iter()
        .map(|d| {
            Python::attach(|py| {
                let dict = d.bind(py);
                let item_id: String = dict
                    .get_item("item_id")?
                    .ok_or_else(|| PyValueError::new_err("missing item_id"))?
                    .extract()?;
                let item_key_bytes: Vec<u8> = dict
                    .get_item("item_key")?
                    .ok_or_else(|| PyValueError::new_err("missing item_key"))?
                    .extract()?;
                let item_key = to_key32(&item_key_bytes, "item_key")?;
                Ok(vault_core::client::WillItemKey { item_id, item_key })
            })
        })
        .collect::<PyResult<Vec<_>>>()?;

    let p =
        vault_core::client::prepare_will_payload(user_id, &will_items, &hp).map_err(client_err)?;

    let dict = PyDict::new(py);
    let wrapped = PyDict::new(py);
    for (k, v) in &p.wrapped_items {
        wrapped.set_item(k, v.as_str().unwrap_or(""))?;
    }
    dict.set_item("wrapped_items", wrapped)?;
    dict.set_item(
        "encrypted_will_key",
        PyBytes::new(py, &p.encrypted_will_key),
    )?;
    dict.set_item("ephemeral_pubkey", PyBytes::new(py, &p.ephemeral_pubkey))?;
    Ok(dict.into())
}

// ── Input parsing ───────────────────────────────────────────────────────

/// Parse drop input (URL, mnemonic, UUID+key).
/// Returns dict with "type" ("direct" or "mnemonic") and relevant fields.
#[pyfunction]
#[pyo3(signature = (key, key2=None))]
fn parse_drop_input(py: Python<'_>, key: &str, key2: Option<&str>) -> PyResult<Py<PyDict>> {
    let result = vault_core::parsing::parse_drop_input(key, key2).map_err(parse_err)?;
    let dict = PyDict::new(py);
    match result {
        vault_core::parsing::DropInput::Direct { drop_id, key } => {
            dict.set_item("type", "direct")?;
            dict.set_item("drop_id", drop_id)?;
            dict.set_item("key", PyBytes::new(py, &key))?;
        }
        vault_core::parsing::DropInput::Mnemonic { mnemonic, drop_id } => {
            dict.set_item("type", "mnemonic")?;
            dict.set_item("mnemonic", mnemonic)?;
            dict.set_item("drop_id", drop_id)?;
        }
    }
    Ok(dict.into())
}

/// Parse a grant-accept URL. Returns dict with "grant_id" and "claim_key_b64".
#[pyfunction]
fn parse_grant_url(py: Python<'_>, url: &str) -> PyResult<Py<PyDict>> {
    let gl = vault_core::parsing::parse_grant_url(url)
        .ok_or_else(|| PyValueError::new_err("could not parse grant URL"))?;
    let dict = PyDict::new(py);
    dict.set_item("grant_id", gl.grant_id)?;
    dict.set_item("claim_key_b64", gl.claim_key_b64)?;
    Ok(dict.into())
}

#[pymodule]
fn blindkeep(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(derive_key, m)?)?;
    m.add_function(wrap_pyfunction!(derive_key_legacy, m)?)?;
    m.add_function(wrap_pyfunction!(derive_subkey, m)?)?;
    m.add_function(wrap_pyfunction!(derive_subkey_salted, m)?)?;
    m.add_function(wrap_pyfunction!(generate_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(generate_random_key, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_v1, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_auto, m)?)?;
    m.add_function(wrap_pyfunction!(unwrap_key, m)?)?;
    m.add_function(wrap_pyfunction!(wrap_key_for_recipient_v1, m)?)?;
    m.add_function(wrap_pyfunction!(unwrap_key_v1, m)?)?;
    m.add_function(wrap_pyfunction!(x25519_pubkey_from_privkey, m)?)?;
    m.add_function(wrap_pyfunction!(wrap_key_for_grant, m)?)?;
    m.add_function(wrap_pyfunction!(unwrap_grant_key, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_private_key, m)?)?;
    m.add_function(wrap_pyfunction!(check_policy, m)?)?;
    m.add_function(wrap_pyfunction!(sha256, m)?)?;
    m.add_function(wrap_pyfunction!(verify_notarization, m)?)?;
    m.add_function(wrap_pyfunction!(verify_certificate_offline, m)?)?;
    // Event log / Merkle
    m.add_function(wrap_pyfunction!(canonical_json_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(merkle_leaf_hash, m)?)?;
    m.add_function(wrap_pyfunction!(verify_inclusion, m)?)?;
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
    m.add_function(wrap_pyfunction!(encrypt_drop_blob, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_drop_blob, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_drop_item, m)?)?;
    // Will / Recovery
    m.add_function(wrap_pyfunction!(derive_will_wrapping_key, m)?)?;
    m.add_function(wrap_pyfunction!(derive_will_lookup_key, m)?)?;
    m.add_function(wrap_pyfunction!(derive_recovery_keys, m)?)?;
    m.add_function(wrap_pyfunction!(validate_bip39_mnemonic, m)?)?;
    // Envelope
    m.add_function(wrap_pyfunction!(build_envelope, m)?)?;
    m.add_function(wrap_pyfunction!(parse_envelope_native, m)?)?;
    // Unlock / Key management
    m.add_function(wrap_pyfunction!(unwrap_master_key_from_encrypted, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_private_key_from_master, m)?)?;
    m.add_function(wrap_pyfunction!(prepare_registration, m)?)?;
    m.add_function(wrap_pyfunction!(prepare_login, m)?)?;
    m.add_function(wrap_pyfunction!(prepare_password_change, m)?)?;
    // Client
    m.add_function(wrap_pyfunction!(decrypt_blob, m)?)?;
    m.add_function(wrap_pyfunction!(prepare_file_item, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_inline_envelope, m)?)?;
    // Claim token encryption
    m.add_function(wrap_pyfunction!(encrypt_claim_secret, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_claim_secret, m)?)?;
    // API key helpers
    m.add_function(wrap_pyfunction!(parse_api_key, m)?)?;
    m.add_function(wrap_pyfunction!(derive_api_key_keys, m)?)?;
    m.add_function(wrap_pyfunction!(wrap_master_key, m)?)?;
    // Link-secret grants
    m.add_function(wrap_pyfunction!(prepare_link_grant, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_link_grant, m)?)?;
    m.add_function(wrap_pyfunction!(unwrap_link_grant_key, m)?)?;
    // Will payload
    m.add_function(wrap_pyfunction!(prepare_will_payload, m)?)?;
    m.add_function(wrap_pyfunction!(prepare_will_payload_mnemonic, m)?)?;
    // Input parsing
    m.add_function(wrap_pyfunction!(parse_drop_input, m)?)?;
    m.add_function(wrap_pyfunction!(parse_grant_url, m)?)?;
    Ok(())
}
