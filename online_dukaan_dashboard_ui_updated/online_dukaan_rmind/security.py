import hashlib
import hmac
import os
import secrets
import time
import warnings
from typing import Any, Dict, Optional

from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

ENV_MODE = os.environ.get("RMIND_ENV", "development").lower().strip()
IS_PRODUCTION = ENV_MODE == "production"
HTTPS_ONLY = os.environ.get("RMIND_HTTPS", "0") == "1"

_env_secret = os.environ.get("RMIND_SECRET_KEY", "").strip()
if IS_PRODUCTION and (not _env_secret or len(_env_secret) < 32):
    raise RuntimeError(
        "CRITICAL SECURITY ERROR: RMIND_SECRET_KEY (>= 32 chars) must be set in environment when RMIND_ENV=production."
    )

if not _env_secret:
    # Safe ephemeral secret for local development only (never hard-coded static prod key)
    _env_secret = secrets.token_urlsafe(48)
    warnings.warn(
        "RMIND_SECRET_KEY is not set; using ephemeral dev secret key. Sessions will reset on restart.",
        RuntimeWarning,
    )

SECRET_KEY = _env_secret
_gmail_serializer = URLSafeTimedSerializer(SECRET_KEY, salt="owner-gmail-auto-login")
_session_serializer = URLSafeTimedSerializer(SECRET_KEY, salt="api-session")

# Optional Redis rate limiter for multi-worker deployments
REDIS_URL = os.environ.get("REDIS_URL", "").strip()
_redis_client = None
if REDIS_URL:
    try:
        import redis  # type: ignore
        _redis_client = redis.from_url(REDIS_URL, decode_responses=True)
    except Exception:
        _redis_client = None

# Thread-safe fallback in-memory brute-force rate limiter
_login_attempts: Dict[tuple, Dict[str, Any]] = {}
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 15 * 60  # 15 minutes


def hash_password(raw_password: str) -> str:
    """Hash password using PBKDF2-HMAC-SHA256 with a 16-byte cryptographic random salt."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", raw_password.encode("utf-8"), salt, 260_000)
    return f"pbkdf2_sha256$260000${salt.hex()}${dk.hex()}"


def verify_password(raw_password: str, stored_hash: str) -> bool:
    """Constant-time verification of a raw password against a stored PBKDF2 hash."""
    try:
        algo, iter_str, salt_hex, hash_hex = stored_hash.split("$")
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        dk = hashlib.pbkdf2_hmac("sha256", raw_password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def generate_shop_code(owner_name: str) -> str:
    """Generate a deterministic-prefix + random-suffix Shop ID from Owner's Name."""
    clean = "".join(ch for ch in owner_name.upper() if ch.isalnum())[:6] or "SHOP"
    suffix = secrets.randbelow(9000) + 1000
    return f"SHP-{clean}-{suffix}"


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def verify_csrf_token(cookie_token: Optional[str], header_token: Optional[str]) -> bool:
    if not cookie_token or not header_token:
        return False
    return hmac.compare_digest(cookie_token.strip(), header_token.strip())


def create_owner_gmail_token(user_id: str, shop_id: str, owner_email: str) -> str:
    """Create a signed token for Owner Gmail Auto-Login (strictly for OWNER role)."""
    return _gmail_serializer.dumps({
        "uid": user_id,
        "sid": shop_id,
        "email": owner_email.lower().strip(),
        "role": "OWNER",
    })


def verify_owner_gmail_token(token: str, max_age: int = 30 * 24 * 3600) -> Optional[Dict[str, Any]]:
    try:
        data = _gmail_serializer.loads(token, max_age=max_age)
        if data.get("role") != "OWNER":
            return None
        return data
    except (BadSignature, SignatureExpired):
        return None


def create_session_token(user_id: str, shop_id: str, role: str, jti: str) -> str:
    """Create a signed session token bound to a server-side session ID (jti)."""
    return _session_serializer.dumps({"uid": user_id, "sid": shop_id, "role": role, "jti": jti})


def verify_session_token(token: str, max_age: int = 12 * 3600) -> Optional[Dict[str, Any]]:
    try:
        data = _session_serializer.loads(token, max_age=max_age)
        if not data.get("jti"):
            return None
        return data
    except (BadSignature, SignatureExpired):
        return None


def verify_razorpay_payment_signature(
    razorpay_order_id: str,
    razorpay_payment_id: str,
    razorpay_signature: str,
    key_secret: str,
) -> bool:
    """Verify Razorpay Checkout payment signature using HMAC-SHA256."""
    if not (razorpay_order_id and razorpay_payment_id and razorpay_signature and key_secret):
        return False
    payload = f"{razorpay_order_id}|{razorpay_payment_id}".encode("utf-8")
    expected = hmac.new(key_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, razorpay_signature.strip())


def verify_razorpay_webhook_signature(
    raw_body: bytes,
    signature_header: Optional[str],
    webhook_secret: str,
) -> bool:
    """Verify Razorpay Webhook X-Razorpay-Signature using HMAC-SHA256."""
    if not (raw_body and signature_header and webhook_secret):
        return False
    expected = hmac.new(webhook_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


def check_rate_limit(identifier: str, ip: str) -> Optional[int]:
    """Return remaining lockout seconds if blocked, else None."""
    ident = identifier.lower().strip()
    if _redis_client is not None:
        try:
            lock_key = f"rmind:lock:{ident}:{ip}"
            ttl = _redis_client.ttl(lock_key)
            if ttl and ttl > 0:
                return int(ttl)
            return None
        except Exception:
            pass

    key = (ident, ip)
    rec = _login_attempts.get(key)
    if not rec:
        return None
    now = time.time()
    if rec.get("locked_until", 0) > now:
        return int(rec["locked_until"] - now)
    if rec.get("locked_until", 0) <= now and rec.get("count", 0) >= MAX_LOGIN_ATTEMPTS:
        _login_attempts.pop(key, None)
    return None


def record_login_failure(identifier: str, ip: str) -> int:
    """Increment failure count; lock for 15 mins after 5 failed attempts. Returns attempts left."""
    ident = identifier.lower().strip()
    if _redis_client is not None:
        try:
            cnt_key = f"rmind:fail:{ident}:{ip}"
            lock_key = f"rmind:lock:{ident}:{ip}"
            count = int(_redis_client.incr(cnt_key))
            _redis_client.expire(cnt_key, LOCKOUT_SECONDS)
            if count >= MAX_LOGIN_ATTEMPTS:
                _redis_client.setex(lock_key, LOCKOUT_SECONDS, "1")
            return max(0, MAX_LOGIN_ATTEMPTS - count)
        except Exception:
            pass

    key = (ident, ip)
    rec = _login_attempts.get(key, {"count": 0, "locked_until": 0})
    rec["count"] += 1
    if rec["count"] >= MAX_LOGIN_ATTEMPTS:
        rec["locked_until"] = time.time() + LOCKOUT_SECONDS
    _login_attempts[key] = rec
    return max(0, MAX_LOGIN_ATTEMPTS - rec["count"])


def clear_login_failures(identifier: str, ip: str) -> None:
    ident = identifier.lower().strip()
    if _redis_client is not None:
        try:
            _redis_client.delete(f"rmind:fail:{ident}:{ip}", f"rmind:lock:{ident}:{ip}")
            return
        except Exception:
            pass
    _login_attempts.pop((ident, ip), None)
