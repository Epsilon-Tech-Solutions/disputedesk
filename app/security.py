"""Security primitives: password hashing, AEAD encryption, RBAC, CSRF, HMAC, TOTP, signed URLs."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from typing import Any

from app.config import DEFAULT_PBKDF2_ITERATIONS

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "owner": frozenset(
        {
            "dispute:read",
            "dispute:link_order",
            "evidence:read",
            "evidence:upload",
            "evidence:tag",
            "policy:manage",
            "packet:generate",
            "packet:read",
            "shopify:update_evidence",
            "shopify:confirm_submission",
            "shop:connect",
            "shop:sync",
            "shop:uninstall",
            "simulator:run",
            "team:manage",
            "settings:manage",
            "audit:read",
            "backup:manage",
        }
    ),
    "ops_finance_lead": frozenset(
        {
            "dispute:read",
            "dispute:link_order",
            "evidence:read",
            "evidence:upload",
            "evidence:tag",
            "policy:manage",
            "packet:generate",
            "packet:read",
            "shopify:update_evidence",
            "shopify:confirm_submission",
            "shop:sync",
            "simulator:run",
            "settings:manage",
            "audit:read",
        }
    ),
    "support_agent": frozenset(
        {
            "dispute:read",
            "evidence:read",
            "evidence:upload",
            "evidence:tag",
            "packet:generate",
            "packet:read",
            "audit:read",
        }
    ),
}


def has_permission(role: str | None, permission: str) -> bool:
    """Check whether a tenant role grants the given permission."""
    if not role:
        return False
    return permission in ROLE_PERMISSIONS.get(role, frozenset())


# ---------------------------------------------------------------------------
# Password hashing (PBKDF2-HMAC-SHA256)
# ---------------------------------------------------------------------------

def hash_password(password: str, iterations: int = DEFAULT_PBKDF2_ITERATIONS) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 and a random 16-byte salt."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long")
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    dk_b64 = base64.urlsafe_b64encode(dk).decode("ascii")
    return f"pbkdf2_sha256${iterations}${salt_b64}${dk_b64}"


def verify_password(password: str, encoded_hash: str) -> bool:
    """Verify a password against a stored PBKDF2-SHA256 hash in constant time."""
    try:
        scheme, iter_str, salt_b64, dk_b64 = encoded_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(dk_b64.encode("ascii"))
    except Exception:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(candidate, expected)


# ---------------------------------------------------------------------------
# Authenticated Encryption at Rest (Stdlib SHA-256 CTR + HMAC-SHA256 EtM)
# ---------------------------------------------------------------------------

def _derive_subkeys(master_key: bytes, context: str = "token_vault") -> tuple[bytes, bytes]:
    if len(master_key) < 32:
        raise ValueError("Master key must be at least 32 bytes")
    enc_key = hmac.new(master_key, f"{context}:enc".encode("utf-8"), hashlib.sha256).digest()
    mac_key = hmac.new(master_key, f"{context}:mac".encode("utf-8"), hashlib.sha256).digest()
    return enc_key, mac_key


def _sha256_ctr_xor(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    counter = 0
    offset = 0
    while offset < len(data):
        block = hashlib.sha256(enc_key + nonce + struct.pack(">I", counter)).digest()
        chunk_len = min(32, len(data) - offset)
        for i in range(chunk_len):
            out[offset + i] = data[offset + i] ^ block[i]
        offset += chunk_len
        counter += 1
    return bytes(out)


def encrypt_secret(master_key: bytes, plaintext: str, aad: str = "") -> str:
    """Encrypt a secret string using Encrypt-then-MAC with AAD binding."""
    enc_key, mac_key = _derive_subkeys(master_key, "token_vault")
    nonce = secrets.token_bytes(16)
    pt_bytes = plaintext.encode("utf-8")
    ct_bytes = _sha256_ctr_xor(enc_key, nonce, pt_bytes)
    aad_bytes = aad.encode("utf-8")
    mac = hmac.new(
        mac_key,
        b"v1" + nonce + struct.pack(">I", len(aad_bytes)) + aad_bytes + ct_bytes,
        hashlib.sha256,
    ).digest()
    blob = base64.urlsafe_b64encode(nonce + mac + ct_bytes).decode("ascii")
    return f"v1:{blob}"


def decrypt_secret(master_key: bytes, token: str, aad: str = "") -> str:
    """Verify MAC and decrypt an encrypted secret string."""
    if not token or not token.startswith("v1:"):
        raise ValueError("Invalid encrypted token format")
    raw = base64.urlsafe_b64decode(token[3:].encode("ascii"))
    if len(raw) < 48:
        raise ValueError("Truncated ciphertext")
    nonce = raw[:16]
    mac = raw[16:48]
    ct_bytes = raw[48:]
    enc_key, mac_key = _derive_subkeys(master_key, "token_vault")
    aad_bytes = aad.encode("utf-8")
    expected_mac = hmac.new(
        mac_key,
        b"v1" + nonce + struct.pack(">I", len(aad_bytes)) + aad_bytes + ct_bytes,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("Ciphertext authentication failed")
    pt_bytes = _sha256_ctr_xor(enc_key, nonce, ct_bytes)
    return pt_bytes.decode("utf-8")


def encrypt_bytes(master_key: bytes, data: bytes, aad: str = "backup") -> bytes:
    """Encrypt arbitrary binary payload with Encrypt-then-MAC."""
    enc_key, mac_key = _derive_subkeys(master_key, "binary_vault")
    nonce = secrets.token_bytes(16)
    ct = _sha256_ctr_xor(enc_key, nonce, data)
    aad_bytes = aad.encode("utf-8")
    mac = hmac.new(
        mac_key,
        b"b1" + nonce + struct.pack(">I", len(aad_bytes)) + aad_bytes + ct,
        hashlib.sha256,
    ).digest()
    return b"DDB1" + nonce + mac + ct


def decrypt_bytes(master_key: bytes, blob: bytes, aad: str = "backup") -> bytes:
    """Verify MAC and decrypt binary payload."""
    if len(blob) < 52 or not blob.startswith(b"DDB1"):
        raise ValueError("Invalid encrypted backup header")
    nonce = blob[4:20]
    mac = blob[20:52]
    ct = blob[52:]
    enc_key, mac_key = _derive_subkeys(master_key, "binary_vault")
    aad_bytes = aad.encode("utf-8")
    expected_mac = hmac.new(
        mac_key,
        b"b1" + nonce + struct.pack(">I", len(aad_bytes)) + aad_bytes + ct,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("Backup integrity verification failed")
    return _sha256_ctr_xor(enc_key, nonce, ct)


# ---------------------------------------------------------------------------
# Tokens, CSRF, Signed Download Links & Webhook HMAC
# ---------------------------------------------------------------------------

def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def verify_csrf(expected_token: str, provided_token: str | None) -> bool:
    if not expected_token or not provided_token:
        return False
    return hmac.compare_digest(expected_token, provided_token)


def compute_shopify_webhook_hmac(secret: str, raw_body: bytes) -> str:
    """Compute base64-encoded HMAC-SHA256 signature matching Shopify webhooks."""
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def verify_shopify_webhook_hmac(secret: str, raw_body: bytes, header_hmac: str | None) -> bool:
    """Verify Shopify webhook HMAC-SHA256 over exact raw body using constant-time compare."""
    if not secret or not header_hmac:
        return False
    expected_b64 = compute_shopify_webhook_hmac(secret, raw_body)
    return hmac.compare_digest(expected_b64, header_hmac.strip())


def create_signed_download_token(
    master_key: bytes,
    *,
    file_id: str,
    tenant_id: str,
    issued_to_user_id: str,
    ttl_seconds: int = 60,
    now_ts: int | None = None,
) -> tuple[str, int]:
    """Create a short-lived HMAC-signed download token bound to file and tenant."""
    issued_at = int(now_ts if now_ts is not None else time.time())
    exp = issued_at + max(1, int(ttl_seconds))
    payload = {
        "fid": file_id,
        "tid": tenant_id,
        "uid": issued_to_user_id,
        "iat": issued_at,
        "exp": exp,
        "n": secrets.token_hex(8),
    }
    payload_b64 = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).decode("ascii")
    _, mac_key = _derive_subkeys(master_key, "signed_download")
    sig = hmac.new(mac_key, payload_b64.encode("ascii"), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii")
    return f"{payload_b64}.{sig_b64}", exp


def verify_signed_download_token(
    master_key: bytes,
    token: str,
    *,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Verify signature and expiration of a signed download token."""
    if not token or "." not in token:
        raise ValueError("Malformed download token")
    payload_b64, sig_b64 = token.split(".", 1)
    _, mac_key = _derive_subkeys(master_key, "signed_download")
    expected_sig = hmac.new(mac_key, payload_b64.encode("ascii"), hashlib.sha256).digest()
    expected_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii")
    if not hmac.compare_digest(expected_b64, sig_b64):
        raise ValueError("Invalid download token signature")
    payload = json.loads(base64.urlsafe_b64decode(payload_b64.encode("ascii")).decode("utf-8"))
    current = int(now_ts if now_ts is not None else time.time())
    if current > int(payload["exp"]):
        raise PermissionError("Download link expired")
    return payload


# ---------------------------------------------------------------------------
# Optional RFC 6238 TOTP MFA (Stdlib-only)
# ---------------------------------------------------------------------------

def generate_totp_secret() -> str:
    """Return a Base32-encoded 20-byte secret for TOTP MFA."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def compute_totp(secret_b32: str, for_time: int | None = None, interval: int = 30) -> str:
    """Compute 6-digit RFC 6238 TOTP code."""
    padded = secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(padded)
    counter = int((for_time if for_time is not None else time.time()) // interval)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code_int:06d}"


def verify_totp(secret_b32: str, code: str, for_time: int | None = None, window: int = 1) -> bool:
    """Verify a 6-digit TOTP code allowing +-window intervals."""
    if not code or not code.strip().isdigit() or len(code.strip()) != 6:
        return False
    now = int(for_time if for_time is not None else time.time())
    cleaned = code.strip()
    for step in range(-window, window + 1):
        expected = compute_totp(secret_b32, for_time=now + step * 30)
        if hmac.compare_digest(expected, cleaned):
            return True
    return False


def mask_token_fingerprint(token: str) -> str:
    """Produce non-reversible display fingerprint for a sensitive token."""
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()[:10]
    return f"sha256:{digest}"
