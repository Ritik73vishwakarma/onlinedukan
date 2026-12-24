import os
from typing import Any, Dict
import httpx


class GatewayNotConfiguredError(Exception):
    """Raised when Razorpay API credentials are not configured in environment."""


def get_gateway_config() -> Dict[str, str]:
    return {
        "key_id": os.environ.get("RAZORPAY_KEY_ID", "").strip(),
        "key_secret": os.environ.get("RAZORPAY_KEY_SECRET", "").strip(),
        "webhook_secret": os.environ.get("RAZORPAY_WEBHOOK_SECRET", "").strip(),
    }


def is_gateway_configured() -> bool:
    cfg = get_gateway_config()
    return bool(cfg["key_id"] and cfg["key_secret"])


def create_razorpay_order(amount_paise: int, receipt: str, notes: Dict[str, str] | None = None) -> Dict[str, Any]:
    """
    Create a real Razorpay Order via server-side API.
    Raises GatewayNotConfiguredError if credentials are absent.
    """
    cfg = get_gateway_config()
    if not cfg["key_id"] or not cfg["key_secret"]:
        raise GatewayNotConfiguredError(
            "UPI Payment Gateway configure nahi hai. .env me RAZORPAY_KEY_ID aur RAZORPAY_KEY_SECRET set karein."
        )
    if amount_paise < 100:
        raise ValueError("Gateway minimum order amount is ₹1.00 (100 paise)")

    payload = {
        "amount": int(amount_paise),
        "currency": "INR",
        "receipt": receipt[:40],
        "notes": notes or {},
    }
    resp = httpx.post(
        "https://api.razorpay.com/v1/orders",
        auth=(cfg["key_id"], cfg["key_secret"]),
        json=payload,
        timeout=10.0,
    )
    if resp.status_code not in (200, 201):
        raise RuntimeError(f"Razorpay order creation failed ({resp.status_code})")
    data = resp.json()
    data["key_id"] = cfg["key_id"]
    return data


def fetch_razorpay_payment(payment_id: str) -> Dict[str, Any]:
    """
    Verify payment details directly from Razorpay server-side API.
    """
    cfg = get_gateway_config()
    if not cfg["key_id"] or not cfg["key_secret"]:
        raise GatewayNotConfiguredError("Payment gateway credentials not configured.")
    resp = httpx.get(
        f"https://api.razorpay.com/v1/payments/{payment_id}",
        auth=(cfg["key_id"], cfg["key_secret"]),
        timeout=10.0,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"Razorpay payment fetch failed ({resp.status_code})")
    return resp.json()
