"""TypedDict response types for the BlindKeep API client."""

from __future__ import annotations

from typing import Any, List, Optional

from typing_extensions import TypedDict


# ── Auth ──────────────────────────────────────────────────────────────────────

class AuthResponse(TypedDict):
    """Response from login or register endpoints."""

    token: str
    user_id: str


class MagicLinkAuthResponse(TypedDict):
    """Response from magic link verification."""

    token: str
    user_id: str
    needs_password_setup: bool


class LookupResponse(TypedDict):
    """Response from account lookup (checks if user exists and auth methods)."""

    exists: bool
    has_password: bool
    has_passkeys: bool


class ClientParamsResponse(TypedDict):
    """Client-side key derivation parameters for an account."""

    client_salt: list[int]
    has_recovery: bool


class UserProfile(TypedDict):
    """Authenticated user's profile with encrypted key material."""

    user_id: str
    email: str
    email_verified: bool
    public_key: list[int]
    encrypted_private_key: list[int]
    client_salt: list[int]
    encrypted_master_key: Optional[list[int]]
    has_recovery: bool
    created_at: str


class RecoveryParamsResponse(TypedDict):
    """Parameters needed to perform account recovery."""

    recovery_wrapped_master_key: Optional[list[int]]
    encrypted_private_key: list[int]
    public_key: list[int]
    client_salt: list[int]
    recovery_version: int


# ── Items ─────────────────────────────────────────────────────────────────────

class ItemResponse(TypedDict):
    """An encrypted vault item (secret or file)."""

    id: str
    owner_id: str
    encrypted_blob: str
    wrapped_key: list[int]
    nonce: list[int]
    item_type: str
    metadata: Any
    storage_backend: str
    size_bytes: int
    file_blob_key: Optional[str]
    source: str
    created_at: str
    updated_at: str


class UploadUrlResponse(TypedDict):
    """Pre-signed upload URL for file storage."""

    upload_url: str
    s3_key: str
    balance_warning: Optional[dict[str, Any]]


# ── Groups ────────────────────────────────────────────────────────────────────

class GroupResponse(TypedDict):
    """An encrypted group (collection of items)."""

    id: str
    owner_id: str
    encrypted_blob: str
    wrapped_key: list[int]
    nonce: list[int]
    created_at: str
    updated_at: str


# ── Grants ────────────────────────────────────────────────────────────────────

class GrantResponse(TypedDict):
    """A sharing grant (item or group shared with another user)."""

    id: str
    item_id: Optional[str]
    group_id: Optional[str]
    grantor_id: str
    grantee_email: str
    grantee_id: Optional[str]
    wrapped_key: list[int]
    ephemeral_pubkey: list[int]
    policy: Any
    status: str
    view_count: int
    created_at: str
    claimed_at: Optional[str]
    revoked_at: Optional[str]
    file_wrapped_key: Optional[list[int]]
    wrapped_item_keys: Optional[Any]


class GrantAccessResponse(TypedDict):
    """Full grant data including the encrypted blob for decryption."""

    id: str
    item_id: Optional[str]
    grantor_id: str
    grantee_email: str
    grantee_id: Optional[str]
    wrapped_key: list[int]
    ephemeral_pubkey: list[int]
    policy: Any
    status: str
    view_count: int
    created_at: str
    claimed_at: Optional[str]
    revoked_at: Optional[str]
    file_wrapped_key: Optional[list[int]]
    wrapped_item_keys: Optional[Any]
    encrypted_blob: str
    nonce: list[int]
    group: Optional[GroupResponse]
    group_items: Optional[List[ItemResponse]]


# ── Drops ─────────────────────────────────────────────────────────────────────

class DropCreateResponse(TypedDict):
    """Response from creating an anonymous drop."""

    id: str
    expires_at: str
    nonce: list[int]


class DropResponse(TypedDict):
    """An anonymous encrypted drop."""

    id: str
    nonce: list[int]
    expires_at: str
    size_bytes: int
    claimed: bool
    drop_key_version: int
    wrapped_drop_key: Optional[list[int]]


class ShareResult(TypedDict):
    """Result of sending a drop share notification email."""

    email: str
    sent: bool


# ── Notarization ──────────────────────────────────────────────────────────────

class NotarizationResponse(TypedDict):
    """A notarization record (timestamped content hash)."""

    id: str
    item_id: Optional[str]
    content_hash: str
    blob_hash: Optional[str]
    tree_index: int
    tree_root: str
    signature: str
    timestamp: str
    created_at: str


class CertificateResponse(TypedDict):
    """A notarization certificate with Merkle proof and signature."""

    version: int
    notarization_id: str
    content_hash: str
    blob_hash: Optional[str]
    timestamp: str
    timestamp_millis: int
    tree_index: int
    tree_size: int
    tree_root: str
    inclusion_proof: list[str]
    signature: str
    signing_key: str
    anchors: list[dict[str, Any]]


class VerifyChecks(TypedDict):
    """Individual verification checks for a notarization certificate."""

    signature: bool
    inclusion: bool
    key_matches: bool


class VerifyResult(TypedDict):
    """Result of verifying a notarization certificate."""

    valid: bool
    checks: VerifyChecks


class NotaryKeyResponse(TypedDict):
    """The notary's public signing key."""

    public_key: str
    algorithm: str


# ── Event Logs ────────────────────────────────────────────────────────────────

class EventLogResponse(TypedDict):
    """Metadata for a tamper-evident append-only event log."""

    id: str
    name: str
    schema_uri: Optional[str]
    signing_pubkey: Optional[str]
    rate_limit_per_min: int
    created_at: str


class EventLogEntryResponse(TypedDict):
    """A single entry in an event log, including its Merkle position."""

    id: str
    log_id: str
    seq: int
    payload_hash: str
    payload: Any
    client_signature: Optional[str]
    tree_index: int
    tree_size: int
    tree_root: str
    server_signature: str
    timestamp: str
    timestamp_millis: int


class EventLogAppendResponse(TypedDict):
    """Response from appending an entry — includes the inline inclusion proof."""

    id: str
    seq: int
    payload_hash: str
    tree_index: int
    tree_size: int
    tree_root: str
    server_signature: str
    signing_key: str
    timestamp: str
    timestamp_millis: int
    inclusion_proof: list[str]


class EventLogProofResponse(TypedDict):
    """Inclusion-proof certificate for an event-log entry."""

    version: int
    kind: str
    log: dict[str, Any]
    entry: dict[str, Any]
    tree: dict[str, Any]
    inclusion_proof: list[str]
    server_signature: str
    signing_key: str
    anchors: list[dict[str, Any]]


# ── Wills ─────────────────────────────────────────────────────────────────────

class WillResponse(TypedDict):
    """A digital will configuration."""

    id: str
    owner_id: str
    heir_email: str
    encrypted_will_key: list[int]
    ephemeral_pubkey: list[int]
    wrapped_items: Any
    grace_days: int
    lookup_key: Optional[str]
    will_key_version: int
    created_at: str
    updated_at: str


class HeirAccessResponse(TypedDict):
    """Data returned when an heir accesses a triggered will."""

    encrypted_will_key: list[int]
    ephemeral_pubkey: list[int]
    wrapped_items: Any
    will_key_version: int
    items: list[dict[str, Any]]


# ── Dead Man's Switch ─────────────────────────────────────────────────────────

class DeadmanStatus(TypedDict):
    """Dead man's switch status and configuration."""

    enabled: bool
    interval_days: int
    last_checkin_at: Optional[str]


# ── Passkeys ──────────────────────────────────────────────────────────────────

class PasskeyInfo(TypedDict):
    """A registered WebAuthn passkey."""

    id: str
    name: str
    has_prf: bool
    created_at: str
    transports: list[str]


# ── Billing ───────────────────────────────────────────────────────────────────

class BalanceResponse(TypedDict):
    """Storage balance and burn rate information."""

    gb_year_balance: float
    reserved_gb_years: float
    available_gb_years: float
    burn_rate_gb: float
    estimated_years_remaining: float
    estimated_hours_remaining: float
    grace_expires_at: Optional[str]
    mbhour_balance: float
    burn_rate_mb: float


class TopupEntry(TypedDict):
    """A billing top-up / credit entry."""

    id: str
    owner_id: str
    credited_by: str
    mbhours_added: float
    stripe_payment_id: Optional[str]
    created_at: str


class CheckoutResponse(TypedDict):
    """Stripe checkout session URL for purchasing storage."""

    checkout_url: str


# ── Audit ─────────────────────────────────────────────────────────────────────

class AuditEntry(TypedDict):
    """An entry in the audit log."""

    id: str
    actor_id: Optional[str]
    action: str
    resource_type: str
    resource_id: str
    details: Optional[Any]
    ip_address: Optional[str]
    created_at: str


# ── API Keys ─────────────────────────────────────────────────────────────────

class ApiKeyResponse(TypedDict):
    """A programmatic API key."""

    id: str
    name: str
    key_prefix: str
    scoped: bool
    read_only: bool
    public_key: Optional[list[int]]
    last_used_at: Optional[str]
    expires_at: Optional[str]
    created_at: str


class ApiKeyGrantResponse(TypedDict):
    """A scoped API key's access grant to a specific item."""

    id: str
    api_key_id: str
    item_id: str
    wrapped_key: list[int]
    ephemeral_pubkey: list[int]
    nonce: list[int]
    created_at: str


# ── Dead Drop Inboxes ────────────────────────────────────────────────────────

class InboxResponse(TypedDict):
    """A dead drop inbox owned by the user."""

    id: str
    slug: Optional[str]
    label: str
    active: bool
    created_at: str


class InboxInfoResponse(TypedDict):
    """Public info for a dead drop inbox (used by senders)."""

    id: str
    label: str
    public_key: list[int]


class SenderUploadResponse(TypedDict):
    """Pre-signed upload URL for sending to a dead drop inbox."""

    upload_url: str
    s3_key: str
    inbox_id: str
