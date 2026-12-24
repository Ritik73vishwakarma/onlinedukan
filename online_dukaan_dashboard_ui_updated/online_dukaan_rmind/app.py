from contextlib import asynccontextmanager
import io
import json
import math
import os
import urllib.parse
import uuid
from typing import Any, Dict, List, Optional

from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from database import (
    backup_database,
    from_paise,
    get_db,
    init_db,
    next_bill_number,
    to_paise,
    verify_password_unique_in_shop,
)
from payment_gateway import (
    GatewayNotConfiguredError,
    create_razorpay_order,
    fetch_razorpay_payment,
    get_gateway_config,
    is_gateway_configured,
)
from receipt_gen import generate_receipt_png
from security import (
    HTTPS_ONLY,
    IS_PRODUCTION,
    check_rate_limit,
    clear_login_failures,
    create_owner_gmail_token,
    create_session_token,
    generate_csrf_token,
    generate_shop_code,
    hash_password,
    record_login_failure,
    verify_csrf_token,
    verify_owner_gmail_token,
    verify_password,
    verify_razorpay_payment_signature,
    verify_razorpay_webhook_signature,
    verify_session_token,
)

try:
    import qrcode
    import qrcode.image.svg
    HAS_QRCODE = True
except ImportError:
    HAS_QRCODE = False

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="Online Dukaan by Rmind", version="3.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "templates"))


@app.exception_handler(Exception)
async def safe_global_exception_handler(request: Request, exc: Exception):
    # Never leak internal stack traces or DB details to clients
    return JSONResponse(status_code=500, content={"detail": "Internal server error. Please try again."})


# -------------------- Pydantic Schemas --------------------
class RegisterOwnerReq(BaseModel):
    owner_name: str = Field(..., min_length=2, max_length=80)
    owner_email: str = Field(..., min_length=5, max_length=120)
    shop_name: str = Field(..., min_length=2, max_length=120)
    upi_vpa: str = Field(..., min_length=3, max_length=120)
    password: str = Field(..., min_length=6, max_length=100)


class LoginReq(BaseModel):
    identifier: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=1, max_length=100)
    remember_gmail: bool = True


class CreateStaffReq(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=80)
    role: str = Field(..., pattern="^(COUNTER|INVENTORY)$")
    phone: str = Field(default="", max_length=20)
    password: str = Field(..., min_length=6, max_length=100)


class ToggleStaffReq(BaseModel):
    is_active: bool


class ShopSettingsReq(BaseModel):
    upi_vpa: str = Field(..., min_length=3, max_length=120)
    upi_merchant_name: str = Field(..., min_length=2, max_length=120)
    rewards_enabled: bool = True
    points_per_100: float = Field(default=2.0, ge=0, le=50)
    point_value_inr: float = Field(default=1.0, ge=0.1, le=20)


class ProductReq(BaseModel):
    sku_barcode: Optional[str] = Field(default=None, max_length=64)
    name: str = Field(..., min_length=1, max_length=160)
    category: str = Field(default="General", max_length=80)
    cost_price: float = Field(..., ge=0)
    selling_price: float = Field(..., ge=0)
    stock_qty: int = Field(..., ge=0)
    low_stock_threshold: int = Field(default=3, ge=0)


class CartItemReq(BaseModel):
    product_id: str
    quantity: int = Field(..., gt=0)


class CheckoutReq(BaseModel):
    items: List[CartItemReq]
    payment_method: str = Field(..., pattern="^(CASH|UPI|UDHAAR)$")
    customer_phone: Optional[str] = ""
    customer_name: Optional[str] = ""
    redeem_points: float = Field(default=0.0, ge=0)
    idempotency_key: Optional[str] = None


class VerifyUpiReq(BaseModel):
    razorpay_order_id: str = Field(..., min_length=4)
    razorpay_payment_id: str = Field(..., min_length=4)
    razorpay_signature: str = Field(..., min_length=10)


class CancelTxReq(BaseModel):
    reason: str = Field(default="CANCELLED", pattern="^(CANCELLED|FAILED)$")


class RefundReq(BaseModel):
    refund_amount: Optional[float] = Field(default=None, gt=0)
    reason: str = Field(..., min_length=3, max_length=200)
    restock_items: bool = True


class CreditCollectReq(BaseModel):
    amount: float = Field(..., gt=0)
    payment_mode: str = Field(default="CASH", pattern="^(CASH|UPI)$")
    note: Optional[str] = Field(default="", max_length=160)
    idempotency_key: Optional[str] = None


# -------------------- Helpers & Auth Dependencies --------------------
def _cookie_secure(request: Request) -> bool:
    return HTTPS_ONLY or request.url.scheme == "https"


def _log_audit(conn, shop_id: str, actor_id: str, actor_name: str, action: str, details: str) -> None:
    conn.execute(
        "INSERT INTO audit_logs (id, shop_id, actor_id, actor_name, action, details) VALUES (?, ?, ?, ?, ?, ?)",
        (str(uuid.uuid4()), shop_id, actor_id, actor_name, action, details),
    )


def _create_server_session(conn, user_id: str, shop_id: str, role: str) -> str:
    import time
    jti = str(uuid.uuid4())
    expires_at = time.time() + 12 * 3600
    conn.execute(
        "INSERT INTO sessions (jti, user_id, shop_id, expires_at, revoked) VALUES (?, ?, ?, ?, 0)",
        (jti, user_id, shop_id, expires_at),
    )
    return create_session_token(user_id, shop_id, role, jti)


def _set_auth_cookies(response: Response, request: Request, sess_token: str, csrf_token: str, gmail_token: Optional[str] = None) -> None:
    sec = _cookie_secure(request)
    response.set_cookie("rmind_session", sess_token, httponly=True, samesite="lax", secure=sec, max_age=12 * 3600)
    response.set_cookie("rmind_csrf", csrf_token, httponly=False, samesite="lax", secure=sec, max_age=12 * 3600)
    if gmail_token:
        response.set_cookie("rmind_owner_gmail_token", gmail_token, httponly=True, samesite="lax", secure=sec, max_age=30 * 24 * 3600)


def get_current_user(
    rmind_session: Optional[str] = Cookie(default=None),
    rmind_owner_gmail_token: Optional[str] = Cookie(default=None),
) -> dict:
    import time
    user_id = None
    if rmind_session:
        data = verify_session_token(rmind_session)
        if not data:
            raise HTTPException(status_code=401, detail="Session expired or invalid")
        with get_db() as conn:
            sess = conn.execute(
                "SELECT revoked, expires_at FROM sessions WHERE jti = ? AND user_id = ?",
                (data["jti"], data["uid"]),
            ).fetchone()
            if not sess or sess["revoked"] or sess["expires_at"] < time.time():
                raise HTTPException(status_code=401, detail="Session invalidated or expired")
        user_id = data["uid"]
    elif rmind_owner_gmail_token:
        gdata = verify_owner_gmail_token(rmind_owner_gmail_token)
        if gdata:
            user_id = gdata["uid"]

    if not user_id:
        raise HTTPException(status_code=401, detail="Not authenticated")

    with get_db() as conn:
        user = conn.execute(
            """SELECT u.id, u.shop_id, u.username, u.full_name, u.role, u.phone, u.is_active,
                      s.shop_code, s.shop_name, s.owner_email, s.upi_vpa, s.upi_merchant_name,
                      s.rewards_enabled, s.points_per_100, s.point_value_inr
               FROM users u JOIN shops s ON u.shop_id = s.id
               WHERE u.id = ?""",
            (user_id,),
        ).fetchone()
        if not user or not user["is_active"]:
            raise HTTPException(status_code=401, detail="Account inactive or not found")
        return dict(user)


def require_csrf(
    rmind_session: Optional[str] = Cookie(default=None),
    rmind_csrf: Optional[str] = Cookie(default=None),
    x_csrf_token: Optional[str] = Header(default=None),
):
    if rmind_session:
        if not verify_csrf_token(rmind_csrf, x_csrf_token):
            raise HTTPException(status_code=403, detail="CSRF verification failed")


def require_roles(*allowed_roles: str):
    def _guard(user: dict = Depends(get_current_user)):
        if user["role"] not in allowed_roles:
            raise HTTPException(status_code=403, detail="Access denied for your role")
        return user
    return _guard


def _finalize_order_payment_in_tx(conn, order: dict, actor_id: str, actor_name: str, gateway_payment_id: Optional[str] = None, upi_ref: Optional[str] = None) -> None:
    """
    Atomically deduct physical stock (releasing reserved_qty), apply customer reward points,
    and mark order PAID exactly once inside an active DB transaction.
    """
    if order["tx_status"] == "PAID" and order["stock_deducted"] == 1:
        return

    upd = conn.execute(
        """UPDATE sales_orders
           SET payment_status = 'PAID', tx_status = 'PAID', stock_deducted = 1,
               gateway_payment_id = COALESCE(?, gateway_payment_id),
               upi_txn_ref = COALESCE(?, upi_txn_ref)
           WHERE id = ? AND shop_id = ? AND tx_status = 'PENDING' AND stock_deducted = 0""",
        (gateway_payment_id, upi_ref, order["id"], order["shop_id"]),
    )
    if upd.rowcount == 0:
        return

    items = conn.execute("SELECT product_id, product_name, quantity FROM sales_items WHERE order_id = ?", (order["id"],)).fetchall()
    for it in items:
        prod = conn.execute(
            "SELECT stock_qty, reserved_qty, low_stock_threshold, alert_sent FROM products WHERE id = ? AND shop_id = ?",
            (it["product_id"], order["shop_id"]),
        ).fetchone()
        if not prod or prod["stock_qty"] < it["quantity"]:
            raise HTTPException(status_code=409, detail=f"{it['product_name']} ka physical stock kam hai!")

        conn.execute(
            """UPDATE products
               SET stock_qty = stock_qty - ?,
                   reserved_qty = MAX(0, reserved_qty - ?),
                   updated_at = datetime('now', '+5 hours', '+30 minutes')
               WHERE id = ? AND shop_id = ? AND stock_qty >= ?""",
            (it["quantity"], it["quantity"], it["product_id"], order["shop_id"], it["quantity"]),
        )
        conn.execute(
            """INSERT INTO stock_movements (id, shop_id, product_id, movement_type, qty_delta, reference_id, actor_id, note)
               VALUES (?, ?, ?, 'SALE', ?, ?, ?, ?)""",
            (str(uuid.uuid4()), order["shop_id"], it["product_id"], -it["quantity"], order["id"], actor_id, f"Paid Bill {order['bill_number']}"),
        )
        new_qty = prod["stock_qty"] - it["quantity"]
        if new_qty <= prod["low_stock_threshold"] and not prod["alert_sent"]:
            conn.execute("UPDATE products SET alert_sent = 1 WHERE id = ?", (it["product_id"],))
            conn.execute(
                "INSERT INTO stock_alerts (id, shop_id, product_id, product_name, observed_qty, threshold) VALUES (?, ?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), order["shop_id"], it["product_id"], it["product_name"], new_qty, prod["low_stock_threshold"]),
            )

    if order["customer_id"]:
        redeemed = float(order["points_redeemed"] or 0)
        earned = float(order["points_earned"] or 0)
        conn.execute(
            """UPDATE customers
               SET reserved_points = MAX(0, reserved_points - ?),
                   points_balance = MAX(0, points_balance - ? + ?),
                   total_spent = total_spent + ?,
                   total_spent_paise = total_spent_paise + ?,
                   updated_at = datetime('now', '+5 hours', '+30 minutes')
               WHERE id = ?""",
            (redeemed, redeemed, earned, order["total_amount"], order["total_paise"], order["customer_id"]),
        )
        if redeemed > 0:
            conn.execute(
                "INSERT INTO points_ledger (id, shop_id, customer_id, order_id, entry_type, points_delta, note) VALUES (?, ?, ?, ?, 'REDEEM', ?, ?)",
                (str(uuid.uuid4()), order["shop_id"], order["customer_id"], order["id"], -redeemed, f"Redeemed on {order['bill_number']}"),
            )
        if earned > 0:
            conn.execute(
                "INSERT INTO points_ledger (id, shop_id, customer_id, order_id, entry_type, points_delta, note) VALUES (?, ?, ?, ?, 'EARN', ?, ?)",
                (str(uuid.uuid4()), order["shop_id"], order["customer_id"], order["id"], earned, f"Earned on {order['bill_number']}"),
            )

    _log_audit(conn, order["shop_id"], actor_id, actor_name, "UPI_VERIFIED_PAID", f"{order['bill_number']} ₹{order['total_amount']:.2f}")


# -------------------- SEO & Public HTML Routes --------------------
@app.get("/", response_class=HTMLResponse)
def landing_page(request: Request):
    return templates.TemplateResponse(request, "landing.html")


@app.get("/robots.txt", response_class=PlainTextResponse)
def robots_txt(request: Request):
    base = str(request.base_url).rstrip("/")
    return f"User-agent: *\nAllow: /\nDisallow: /owner\nDisallow: /counter\nDisallow: /inventory\nDisallow: /api/\nSitemap: {base}/sitemap.xml\n"


@app.get("/sitemap.xml")
def sitemap_xml(request: Request):
    base = str(request.base_url).rstrip("/")
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>{base}/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>
  <url><loc>{base}/login</loc><changefreq>monthly</changefreq><priority>0.8</priority></url>
</urlset>"""
    return Response(content=xml, media_type="application/xml")


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, rmind_owner_gmail_token: Optional[str] = Cookie(default=None)):
    if rmind_owner_gmail_token:
        gmail_data = verify_owner_gmail_token(rmind_owner_gmail_token)
        if gmail_data:
            with get_db() as conn:
                u = conn.execute(
                    "SELECT id, shop_id, role, is_active FROM users WHERE id = ? AND role = 'OWNER' AND is_active = 1",
                    (gmail_data["uid"],),
                ).fetchone()
                if u:
                    sess_tok = _create_server_session(conn, u["id"], u["shop_id"], "OWNER")
                    csrf_tok = generate_csrf_token()
                    resp = RedirectResponse(url="/owner", status_code=302)
                    _set_auth_cookies(resp, request, sess_tok, csrf_tok)
                    return resp
    return templates.TemplateResponse(request, "login.html", {"is_production": IS_PRODUCTION})


@app.get("/owner", response_class=HTMLResponse)
def owner_page(request: Request, rmind_session: Optional[str] = Cookie(default=None), rmind_owner_gmail_token: Optional[str] = Cookie(default=None)):
    try:
        user = get_current_user(rmind_session, rmind_owner_gmail_token)
        if user["role"] != "OWNER":
            return RedirectResponse(url="/login", status_code=302)
        return templates.TemplateResponse(request, "owner.html", {"user": user})
    except HTTPException:
        return RedirectResponse(url="/login", status_code=302)


@app.get("/counter", response_class=HTMLResponse)
def counter_page(request: Request, rmind_session: Optional[str] = Cookie(default=None), rmind_owner_gmail_token: Optional[str] = Cookie(default=None)):
    try:
        user = get_current_user(rmind_session, rmind_owner_gmail_token)
        if user["role"] not in ("OWNER", "COUNTER"):
            return RedirectResponse(url="/login", status_code=302)
        return templates.TemplateResponse(request, "counter.html", {"user": user, "gateway_configured": is_gateway_configured()})
    except HTTPException:
        return RedirectResponse(url="/login", status_code=302)


@app.get("/inventory", response_class=HTMLResponse)
def inventory_page(request: Request, rmind_session: Optional[str] = Cookie(default=None), rmind_owner_gmail_token: Optional[str] = Cookie(default=None)):
    try:
        user = get_current_user(rmind_session, rmind_owner_gmail_token)
        if user["role"] not in ("OWNER", "INVENTORY"):
            return RedirectResponse(url="/login", status_code=302)
        return templates.TemplateResponse(request, "inventory.html", {"user": user})
    except HTTPException:
        return RedirectResponse(url="/login", status_code=302)


# -------------------- Auth APIs --------------------
@app.get("/api/v1/auth/session-check")
def session_check(rmind_owner_gmail_token: Optional[str] = Cookie(default=None)):
    if not rmind_owner_gmail_token:
        return {"auto_logged_in": False}
    data = verify_owner_gmail_token(rmind_owner_gmail_token)
    if not data:
        return {"auto_logged_in": False}
    with get_db() as conn:
        u = conn.execute(
            "SELECT u.full_name, s.shop_name, s.owner_email FROM users u JOIN shops s ON u.shop_id = s.id WHERE u.id = ? AND u.role = 'OWNER' AND u.is_active = 1",
            (data["uid"],),
        ).fetchone()
        if not u:
            return {"auto_logged_in": False}
        return {"auto_logged_in": True, "role": "OWNER", "owner_email": u["owner_email"], "shop_name": u["shop_name"], "redirect": "/owner"}


@app.post("/api/v1/auth/register-owner")
def register_owner(req: RegisterOwnerReq, request: Request, response: Response):
    email_clean = req.owner_email.lower().strip()
    if "@" not in email_clean:
        raise HTTPException(status_code=400, detail="Valid Gmail/Email address enter karein")

    shop_id = str(uuid.uuid4())
    owner_id = str(uuid.uuid4())
    shop_code = generate_shop_code(req.owner_name)
    username = f"{shop_code}-OWNER"

    with get_db() as conn:
        if conn.execute("SELECT id FROM shops WHERE owner_email = ?", (email_clean,)).fetchone():
            raise HTTPException(status_code=409, detail="Yeh Gmail pehle se registered hai")

        conn.execute(
            """INSERT INTO shops (id, shop_code, shop_name, owner_email, upi_vpa, upi_merchant_name)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (shop_id, shop_code, req.shop_name.strip(), email_clean, req.upi_vpa.strip(), req.shop_name.strip()),
        )
        conn.execute(
            """INSERT INTO users (id, shop_id, username, full_name, role, password_hash, created_by)
               VALUES (?, ?, ?, ?, 'OWNER', ?, ?)""",
            (owner_id, shop_id, username, req.owner_name.strip(), hash_password(req.password), owner_id),
        )
        _log_audit(conn, shop_id, owner_id, req.owner_name.strip(), "SHOP_CREATED", f"Shop {shop_code} created")
        sess_token = _create_server_session(conn, owner_id, shop_id, "OWNER")
        csrf_token = generate_csrf_token()
        gmail_token = create_owner_gmail_token(owner_id, shop_id, email_clean)

    _set_auth_cookies(response, request, sess_token, csrf_token, gmail_token)
    return {"shop_code": shop_code, "username": username, "role": "OWNER", "csrf_token": csrf_token, "redirect": "/owner"}


@app.post("/api/v1/auth/login")
def login(req: LoginReq, request: Request, response: Response):
    ip = request.client.host if request.client else "unknown"
    ident = req.identifier.strip()
    lock_sec = check_rate_limit(ident, ip)
    if lock_sec:
        raise HTTPException(status_code=429, detail=f"Too many failed attempts. Try again in {lock_sec}s")

    with get_db() as conn:
        row = conn.execute(
            """SELECT u.*, s.owner_email, s.shop_code, s.shop_name
               FROM users u JOIN shops s ON u.shop_id = s.id
               WHERE LOWER(u.username) = LOWER(?) OR (LOWER(s.owner_email) = LOWER(?) AND u.role = 'OWNER')""",
            (ident, ident),
        ).fetchone()

        if not row or not verify_password(req.password, row["password_hash"]):
            left = record_login_failure(ident, ip)
            raise HTTPException(status_code=401, detail=f"Invalid username or password ({left} attempts left)")

        if not row["is_active"]:
            raise HTTPException(status_code=403, detail="Account disabled by Owner")

        clear_login_failures(ident, ip)
        sess_token = _create_server_session(conn, row["id"], row["shop_id"], row["role"])
        csrf_token = generate_csrf_token()
        gmail_token = create_owner_gmail_token(row["id"], row["shop_id"], row["owner_email"]) if (row["role"] == "OWNER" and req.remember_gmail) else None

        _set_auth_cookies(response, request, sess_token, csrf_token, gmail_token)
        if row["role"] != "OWNER":
            response.delete_cookie("rmind_owner_gmail_token")

        _log_audit(conn, row["shop_id"], row["id"], row["full_name"], "LOGIN", f"{row['role']} logged in")

    redirect_map = {"OWNER": "/owner", "COUNTER": "/counter", "INVENTORY": "/inventory"}
    return {
        "role": row["role"],
        "username": row["username"],
        "full_name": row["full_name"],
        "shop_name": row["shop_name"],
        "csrf_token": csrf_token,
        "redirect": redirect_map[row["role"]],
    }


@app.post("/api/v1/auth/logout")
def logout(response: Response, rmind_session: Optional[str] = Cookie(default=None)):
    if rmind_session:
        data = verify_session_token(rmind_session)
        if data and data.get("jti"):
            with get_db() as conn:
                conn.execute("UPDATE sessions SET revoked = 1 WHERE jti = ?", (data["jti"],))
    response.delete_cookie("rmind_session")
    response.delete_cookie("rmind_csrf")
    response.delete_cookie("rmind_owner_gmail_token")
    return {"ok": True}


# -------------------- Owner Staff, Settings, Analytics & Backup --------------------
@app.get("/api/v1/owner/staff")
def list_staff(user: dict = Depends(require_roles("OWNER"))):
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, username, full_name, role, phone, is_active, created_at FROM users WHERE shop_id = ? ORDER BY created_at ASC",
            (user["shop_id"],),
        ).fetchall()
        return [dict(r) for r in rows]


@app.post("/api/v1/owner/staff", dependencies=[Depends(require_csrf)])
def create_staff(req: CreateStaffReq, user: dict = Depends(require_roles("OWNER"))):
    prefix = "CTR" if req.role == "COUNTER" else "INV"
    with get_db() as conn:
        if not verify_password_unique_in_shop(conn, user["shop_id"], req.password):
            raise HTTPException(status_code=409, detail="Yeh password pehle se kisi aur user (Owner ya Staff) ke paas hai! Kripya alag unique password rakhein.")

        existing_cnt = conn.execute(
            "SELECT COUNT(*) AS cnt FROM users WHERE shop_id = ? AND role = ?",
            (user["shop_id"], req.role),
        ).fetchone()["cnt"]
        seq = existing_cnt + 1
        username = f"{user['shop_code']}-{prefix}-{seq:02d}"
        while conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone():
            seq += 1
            username = f"{user['shop_code']}-{prefix}-{seq:02d}"

        staff_id = str(uuid.uuid4())
        conn.execute(
            """INSERT INTO users (id, shop_id, username, full_name, role, phone, password_hash, created_by)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (staff_id, user["shop_id"], username, req.full_name.strip(), req.role, req.phone.strip(), hash_password(req.password), user["id"]),
        )
        _log_audit(conn, user["shop_id"], user["id"], user["full_name"], "STAFF_CREATED", f"Created {username} ({req.role})")
    return {"id": staff_id, "username": username, "role": req.role, "full_name": req.full_name}


@app.patch("/api/v1/owner/staff/{staff_id}/status", dependencies=[Depends(require_csrf)])
def toggle_staff(staff_id: str, req: ToggleStaffReq, user: dict = Depends(require_roles("OWNER"))):
    if staff_id == user["id"]:
        raise HTTPException(status_code=400, detail="Owner cannot disable themselves")
    with get_db() as conn:
        res = conn.execute("UPDATE users SET is_active = ? WHERE id = ? AND shop_id = ?", (1 if req.is_active else 0, staff_id, user["shop_id"]))
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Staff not found")
        if not req.is_active:
            conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (staff_id,))
        _log_audit(conn, user["shop_id"], user["id"], user["full_name"], "STAFF_STATUS", f"ID {staff_id} active={req.is_active}")
    return {"ok": True}


@app.patch("/api/v1/owner/settings", dependencies=[Depends(require_csrf)])
def update_settings(req: ShopSettingsReq, user: dict = Depends(require_roles("OWNER"))):
    with get_db() as conn:
        conn.execute(
            """UPDATE shops SET upi_vpa = ?, upi_merchant_name = ?, rewards_enabled = ?, points_per_100 = ?, point_value_inr = ?
               WHERE id = ?""",
            (req.upi_vpa.strip(), req.upi_merchant_name.strip(), 1 if req.rewards_enabled else 0, req.points_per_100, req.point_value_inr, user["shop_id"]),
        )
        _log_audit(conn, user["shop_id"], user["id"], user["full_name"], "SETTINGS_UPDATED", f"UPI={req.upi_vpa}, Rewards={req.rewards_enabled}")
    return {"ok": True}


@app.post("/api/v1/owner/backup", dependencies=[Depends(require_csrf)])
def trigger_backup(user: dict = Depends(require_roles("OWNER"))):
    path = backup_database()
    with get_db() as conn:
        _log_audit(conn, user["shop_id"], user["id"], user["full_name"], "DB_BACKUP", os.path.basename(path))
    return {"ok": True, "backup_file": os.path.basename(path)}


@app.get("/api/v1/owner/analytics")
def owner_analytics(user: dict = Depends(require_roles("OWNER"))):
    with get_db() as conn:
        today = conn.execute(
            """SELECT COALESCE(SUM(total_paise),0) AS rev_p, COALESCE(SUM(profit_paise),0) AS prof_p, COUNT(*) AS bills
               FROM sales_orders WHERE shop_id = ? AND tx_status = 'PAID' AND date(created_at) = date('now', '+5 hours', '+30 minutes')""",
            (user["shop_id"],),
        ).fetchone()
        weekly = conn.execute(
            """SELECT COALESCE(SUM(total_paise),0) AS rev_p, COALESCE(SUM(profit_paise),0) AS prof_p, COUNT(*) AS bills
               FROM sales_orders WHERE shop_id = ? AND tx_status = 'PAID' AND created_at >= datetime('now', '+5 hours', '+30 minutes', '-7 days')""",
            (user["shop_id"],),
        ).fetchone()
        monthly = conn.execute(
            """SELECT COALESCE(SUM(total_paise),0) AS rev_p, COALESCE(SUM(profit_paise),0) AS prof_p, COUNT(*) AS bills
               FROM sales_orders WHERE shop_id = ? AND tx_status = 'PAID' AND created_at >= datetime('now', '+5 hours', '+30 minutes', '-30 days')""",
            (user["shop_id"],),
        ).fetchone()

        # Actual received payments = PAID Cash/UPI + collected Udhaar installments
        direct_paid_p = conn.execute(
            "SELECT COALESCE(SUM(total_paise),0) AS p FROM sales_orders WHERE shop_id = ? AND tx_status = 'PAID' AND payment_method IN ('CASH', 'UPI')",
            (user["shop_id"],),
        ).fetchone()["p"]
        credit_collected_p = conn.execute(
            "SELECT COALESCE(SUM(amount_paise),0) AS p FROM credit_payments WHERE shop_id = ?",
            (user["shop_id"],),
        ).fetchone()["p"]
        outstanding_credit_p = conn.execute(
            "SELECT COALESCE(SUM(remaining_paise),0) AS p FROM customer_credits WHERE shop_id = ? AND status IN ('DUE', 'PARTIAL')",
            (user["shop_id"],),
        ).fetchone()["p"]
        refunded_row = conn.execute(
            "SELECT COUNT(*) AS cnt, COALESCE(SUM(refund_paise),0) AS p FROM order_refunds WHERE shop_id = ?",
            (user["shop_id"],),
        ).fetchone()
        cancelled_cnt = conn.execute(
            "SELECT COUNT(*) AS cnt FROM sales_orders WHERE shop_id = ? AND tx_status IN ('CANCELLED', 'FAILED')",
            (user["shop_id"],),
        ).fetchone()["cnt"]

        inv_val = conn.execute(
            "SELECT COALESCE(SUM(cost_paise * stock_qty), 0) AS val_p, COALESCE(SUM(reserved_qty), 0) AS reserved_units, COUNT(*) AS total_skus FROM products WHERE shop_id = ?",
            (user["shop_id"],),
        ).fetchone()
        daily_series = conn.execute(
            """SELECT date(created_at) AS day, SUM(total_paise) AS rev_p, SUM(profit_paise) AS prof_p
               FROM sales_orders WHERE shop_id = ? AND tx_status = 'PAID'
               GROUP BY date(created_at) ORDER BY day ASC LIMIT 14""",
            (user["shop_id"],),
        ).fetchall()
        top_profit = conn.execute(
            """SELECT name, cost_price, selling_price, (selling_price - cost_price) AS unit_profit, stock_qty, reserved_qty
               FROM products WHERE shop_id = ? ORDER BY unit_profit DESC LIMIT 5""",
            (user["shop_id"],),
        ).fetchall()
        product_sales = conn.execute(
            """SELECT si.product_name, SUM(si.quantity) AS units_sold,
                      ROUND(SUM(si.selling_paise_at_sale * si.quantity) / 100.0, 2) AS revenue,
                      ROUND(SUM(si.line_profit_paise) / 100.0, 2) AS profit
               FROM sales_items si JOIN sales_orders so ON si.order_id = so.id
               WHERE so.shop_id = ? AND so.tx_status = 'PAID'
               GROUP BY si.product_id ORDER BY units_sold DESC LIMIT 10""",
            (user["shop_id"],),
        ).fetchall()
        recent_paid = conn.execute(
            """SELECT id, bill_number, total_amount, payment_method, tx_status, created_at
               FROM sales_orders WHERE shop_id = ? AND tx_status IN ('PAID', 'REFUNDED')
               ORDER BY created_at DESC LIMIT 15""",
            (user["shop_id"],),
        ).fetchall()
        audit_logs = conn.execute(
            "SELECT actor_name, action, details, created_at FROM audit_logs WHERE shop_id = ? ORDER BY created_at DESC LIMIT 20",
            (user["shop_id"],),
        ).fetchall()

        return {
            "today": {"rev": from_paise(today["rev_p"]), "prof": from_paise(today["prof_p"]), "bills": today["bills"]},
            "weekly": {"rev": from_paise(weekly["rev_p"]), "prof": from_paise(weekly["prof_p"]), "bills": weekly["bills"]},
            "monthly": {"rev": from_paise(monthly["rev_p"]), "prof": from_paise(monthly["prof_p"]), "bills": monthly["bills"]},
            "actual_received": from_paise(direct_paid_p + credit_collected_p),
            "outstanding_credit": from_paise(outstanding_credit_p),
            "refunds": {"count": refunded_row["cnt"], "amount": from_paise(refunded_row["p"])},
            "cancelled_count": cancelled_cnt,
            "inventory_value": {"val": from_paise(inv_val["val_p"]), "total_skus": inv_val["total_skus"], "reserved_units": inv_val["reserved_units"]},
            "daily_series": [{"day": r["day"], "rev": from_paise(r["rev_p"]), "prof": from_paise(r["prof_p"])} for r in daily_series],
            "top_profit_products": [dict(r) for r in top_profit],
            "product_sales": [dict(r) for r in product_sales],
            "recent_orders": [dict(r) for r in recent_paid],
            "audit_logs": [dict(r) for r in audit_logs],
        }


# -------------------- Profile & Inventory APIs --------------------
@app.get("/api/v1/me/profile")
def my_profile(user: dict = Depends(get_current_user)):
    with get_db() as conn:
        extra = {}
        if user["role"] in ("INVENTORY", "OWNER"):
            prods = conn.execute(
                "SELECT id, name, category, selling_price, stock_qty, reserved_qty, updated_at FROM products WHERE shop_id = ? AND added_by = ? ORDER BY updated_at DESC LIMIT 20",
                (user["shop_id"], user["id"]),
            ).fetchall()
            extra["added_products"] = [dict(p) for p in prods]
        if user["role"] in ("COUNTER", "OWNER"):
            bills = conn.execute(
                "SELECT COUNT(*) AS cnt, COALESCE(SUM(total_paise),0) AS total_p FROM sales_orders WHERE shop_id = ? AND billed_by = ? AND tx_status = 'PAID' AND date(created_at) = date('now', '+5 hours', '+30 minutes')",
                (user["shop_id"], user["id"]),
            ).fetchone()
            extra["today_bills"] = {"cnt": bills["cnt"], "total": from_paise(bills["total_p"])}
    return {
        "id": user["id"],
        "username": user["username"],
        "full_name": user["full_name"],
        "role": user["role"],
        "shop_name": user["shop_name"],
        "shop_code": user["shop_code"],
        "upi_vpa": user["upi_vpa"] if user["role"] == "OWNER" else None,
        **extra,
    }


@app.get("/api/v1/fmcg/lookup/{barcode}")
def lookup_fmcg(barcode: str, user: dict = Depends(require_roles("OWNER", "INVENTORY"))):
    with get_db() as conn:
        row = conn.execute("SELECT name, category FROM fmcg_master WHERE barcode = ?", (barcode.strip(),)).fetchone()
        if row:
            return {"found": True, "name": row["name"], "category": row["category"]}
        return {"found": False}


@app.get("/api/v1/products")
def list_products_full(user: dict = Depends(require_roles("OWNER", "INVENTORY"))):
    with get_db() as conn:
        rows = conn.execute(
            """SELECT p.*, (p.stock_qty - p.reserved_qty) AS available_qty,
                      (p.selling_price - p.cost_price) AS unit_profit,
                      CASE WHEN p.selling_price > 0 THEN ROUND(((p.selling_price - p.cost_price) / p.selling_price) * 100, 1) ELSE 0 END AS margin_pct,
                      u.full_name AS added_by_name
               FROM products p JOIN users u ON p.added_by = u.id
               WHERE p.shop_id = ? ORDER BY (p.stock_qty - p.reserved_qty) ASC, p.name ASC""",
            (user["shop_id"],),
        ).fetchall()
        return [dict(r) for r in rows]


@app.post("/api/v1/products", dependencies=[Depends(require_csrf)])
def add_product(req: ProductReq, user: dict = Depends(require_roles("OWNER", "INVENTORY"))):
    pid = str(uuid.uuid4())
    alert_sent = 1 if req.stock_qty <= req.low_stock_threshold else 0
    cp_p, sp_p = to_paise(req.cost_price), to_paise(req.selling_price)
    with get_db() as conn:
        conn.execute(
            """INSERT INTO products (id, shop_id, sku_barcode, name, category, cost_price, selling_price, cost_paise, selling_paise, stock_qty, reserved_qty, low_stock_threshold, alert_sent, added_by)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)""",
            (pid, user["shop_id"], req.sku_barcode, req.name.strip(), req.category.strip(), req.cost_price, req.selling_price, cp_p, sp_p, req.stock_qty, req.low_stock_threshold, alert_sent, user["id"]),
        )
        conn.execute(
            "INSERT INTO stock_movements (id, shop_id, product_id, movement_type, qty_delta, reference_id, actor_id, note) VALUES (?, ?, ?, 'PURCHASE', ?, ?, ?, ?)",
            (str(uuid.uuid4()), user["shop_id"], pid, req.stock_qty, pid, user["id"], f"Added {req.name.strip()}"),
        )
        if alert_sent:
            conn.execute(
                "INSERT INTO stock_alerts (id, shop_id, product_id, product_name, observed_qty, threshold) VALUES (?, ?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), user["shop_id"], pid, req.name.strip(), req.stock_qty, req.low_stock_threshold),
            )
        _log_audit(conn, user["shop_id"], user["id"], user["full_name"], "PRODUCT_ADDED", f"{req.name} (Qty: {req.stock_qty})")
    return {"id": pid, "unit_profit": round(req.selling_price - req.cost_price, 2)}


@app.put("/api/v1/products/{product_id}", dependencies=[Depends(require_csrf)])
def update_product(product_id: str, req: ProductReq, user: dict = Depends(require_roles("OWNER", "INVENTORY"))):
    cp_p, sp_p = to_paise(req.cost_price), to_paise(req.selling_price)
    with get_db() as conn:
        old = conn.execute("SELECT stock_qty, reserved_qty FROM products WHERE id = ? AND shop_id = ?", (product_id, user["shop_id"])).fetchone()
        if not old:
            raise HTTPException(status_code=404, detail="Product not found")
        if req.stock_qty < old["reserved_qty"]:
            raise HTTPException(status_code=409, detail=f"Cannot reduce stock below reserved qty ({old['reserved_qty']})")

        alert_sent = 1 if (req.stock_qty - old["reserved_qty"]) <= req.low_stock_threshold else 0
        conn.execute(
            """UPDATE products SET sku_barcode = ?, name = ?, category = ?, cost_price = ?, selling_price = ?, cost_paise = ?, selling_paise = ?, stock_qty = ?, low_stock_threshold = ?, alert_sent = ?, updated_at = datetime('now', '+5 hours', '+30 minutes')
               WHERE id = ? AND shop_id = ?""",
            (req.sku_barcode, req.name.strip(), req.category.strip(), req.cost_price, req.selling_price, cp_p, sp_p, req.stock_qty, req.low_stock_threshold, alert_sent, product_id, user["shop_id"]),
        )
        delta = req.stock_qty - old["stock_qty"]
        if delta != 0:
            conn.execute(
                "INSERT INTO stock_movements (id, shop_id, product_id, movement_type, qty_delta, reference_id, actor_id, note) VALUES (?, ?, ?, 'ADJUSTMENT', ?, ?, ?, ?)",
                (str(uuid.uuid4()), user["shop_id"], product_id, delta, product_id, user["id"], f"Manual update ({old['stock_qty']} -> {req.stock_qty})"),
            )
        if (req.stock_qty - old["reserved_qty"]) > req.low_stock_threshold:
            conn.execute("UPDATE stock_alerts SET is_resolved = 1 WHERE product_id = ? AND shop_id = ?", (product_id, user["shop_id"]))
        elif alert_sent:
            conn.execute(
                "INSERT INTO stock_alerts (id, shop_id, product_id, product_name, observed_qty, threshold) VALUES (?, ?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), user["shop_id"], product_id, req.name.strip(), req.stock_qty - old["reserved_qty"], req.low_stock_threshold),
            )
        _log_audit(conn, user["shop_id"], user["id"], user["full_name"], "PRODUCT_UPDATED", f"{req.name} (Qty: {req.stock_qty})")
    return {"ok": True}


@app.get("/api/v1/products/pos")
def list_products_pos(user: dict = Depends(require_roles("OWNER", "COUNTER"))):
    """Strictly strips cost_price and profit margins for COUNTER role! Exposes available_qty."""
    with get_db() as conn:
        rows = conn.execute(
            """SELECT id, sku_barcode, name, category, selling_price,
                      stock_qty AS physical_qty, reserved_qty,
                      (stock_qty - reserved_qty) AS stock_qty,
                      low_stock_threshold
               FROM products WHERE shop_id = ? ORDER BY name ASC""",
            (user["shop_id"],),
        ).fetchall()
        return [dict(r) for r in rows]


@app.get("/api/v1/alerts/low-stock")
def get_low_stock_alerts(user: dict = Depends(require_roles("OWNER", "INVENTORY"))):
    with get_db() as conn:
        rows = conn.execute(
            """SELECT id, name, category, (stock_qty - reserved_qty) AS stock_qty, reserved_qty, low_stock_threshold
               FROM products WHERE shop_id = ? AND (stock_qty - reserved_qty) <= low_stock_threshold
               ORDER BY (stock_qty - reserved_qty) ASC""",
            (user["shop_id"],),
        ).fetchall()
        return [dict(r) for r in rows]


# -------------------- Customers, Checkout, UPI Gateway, Udhaar & Refunds --------------------
@app.get("/api/v1/customers/lookup")
def lookup_customer(phone: str, user: dict = Depends(require_roles("OWNER", "COUNTER"))):
    clean = "".join(ch for ch in phone if ch.isdigit())[-10:]
    if len(clean) < 10:
        return {"found": False}
    with get_db() as conn:
        cust = conn.execute(
            "SELECT id, phone, name, points_balance, reserved_points, (points_balance - reserved_points) AS available_points, total_spent FROM customers WHERE shop_id = ? AND phone = ?",
            (user["shop_id"], clean),
        ).fetchone()
        if cust:
            return {"found": True, **dict(cust)}
        return {"found": False, "phone": clean}


@app.get("/api/v1/owner/customers/{customer_id}/history")
def customer_history(customer_id: str, user: dict = Depends(require_roles("OWNER"))):
    with get_db() as conn:
        cust = conn.execute("SELECT * FROM customers WHERE id = ? AND shop_id = ?", (customer_id, user["shop_id"])).fetchone()
        if not cust:
            raise HTTPException(status_code=404, detail="Customer not found")
        orders = conn.execute(
            "SELECT id, bill_number, total_amount, payment_method, tx_status, created_at FROM sales_orders WHERE customer_id = ? AND shop_id = ? ORDER BY created_at DESC",
            (customer_id, user["shop_id"]),
        ).fetchall()
        pts = conn.execute(
            "SELECT entry_type, points_delta, note, created_at FROM points_ledger WHERE customer_id = ? AND shop_id = ? ORDER BY created_at DESC",
            (customer_id, user["shop_id"]),
        ).fetchall()
        return {"customer": dict(cust), "orders": [dict(o) for o in orders], "points_ledger": [dict(p) for p in pts]}


@app.post("/api/v1/orders/checkout", dependencies=[Depends(require_csrf)])
def checkout(
    req: CheckoutReq,
    user: dict = Depends(require_roles("OWNER", "COUNTER")),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
):
    if not req.items:
        raise HTTPException(status_code=400, detail="Cart khali hai!")

    idem_key = (idempotency_key or req.idempotency_key or "").strip()
    clean_phone = "".join(ch for ch in (req.customer_phone or "") if ch.isdigit())[-10:]
    if req.payment_method == "UDHAAR" and len(clean_phone) != 10:
        raise HTTPException(status_code=400, detail="Udhaar (Credit) bill ke liye 10-digit Customer Phone zaroori hai!")

    with get_db(immediate=True) as conn:
        if idem_key:
            cached = conn.execute(
                "SELECT response_json FROM idempotency_keys WHERE key_hash = ? AND shop_id = ? AND endpoint = 'checkout'",
                (idem_key, user["shop_id"]),
            ).fetchone()
            if cached:
                return JSONResponse(status_code=200, content=json.loads(cached["response_json"]))

        subtotal_paise = 0
        profit_paise = 0
        prepared_items = []

        for item in req.items:
            prod = conn.execute("SELECT * FROM products WHERE id = ? AND shop_id = ?", (item.product_id, user["shop_id"])).fetchone()
            if not prod:
                raise HTTPException(status_code=404, detail="Product nahi mila")

            available_qty = prod["stock_qty"] - prod["reserved_qty"]
            if available_qty < item.quantity:
                raise HTTPException(status_code=409, detail=f"{prod['name']} ka available stock kam hai (Available: {available_qty}, Reserved: {prod['reserved_qty']})")

            if req.payment_method == "UPI":
                # Reserve stock atomically for PENDING UPI order
                upd = conn.execute(
                    """UPDATE products SET reserved_qty = reserved_qty + ?, updated_at = datetime('now', '+5 hours', '+30 minutes')
                       WHERE id = ? AND shop_id = ? AND (stock_qty - reserved_qty) >= ?""",
                    (item.quantity, item.product_id, user["shop_id"], item.quantity),
                )
                if upd.rowcount == 0:
                    raise HTTPException(status_code=409, detail=f"{prod['name']} ka stock abhi reserve/sell ho chuka hai")
            else:
                # CASH and UDHAAR hand over physical goods immediately
                upd = conn.execute(
                    """UPDATE products SET stock_qty = stock_qty - ?, updated_at = datetime('now', '+5 hours', '+30 minutes')
                       WHERE id = ? AND shop_id = ? AND (stock_qty - reserved_qty) >= ?""",
                    (item.quantity, item.product_id, user["shop_id"], item.quantity),
                )
                if upd.rowcount == 0:
                    raise HTTPException(status_code=409, detail=f"{prod['name']} ka stock kam hai")
                new_avail = (prod["stock_qty"] - item.quantity) - prod["reserved_qty"]
                if new_avail <= prod["low_stock_threshold"] and not prod["alert_sent"]:
                    conn.execute("UPDATE products SET alert_sent = 1 WHERE id = ?", (prod["id"],))
                    conn.execute(
                        "INSERT INTO stock_alerts (id, shop_id, product_id, product_name, observed_qty, threshold) VALUES (?, ?, ?, ?, ?, ?)",
                        (str(uuid.uuid4()), user["shop_id"], prod["id"], prod["name"], new_avail, prod["low_stock_threshold"]),
                    )

            cp_p = prod["cost_paise"] or to_paise(prod["cost_price"])
            sp_p = prod["selling_paise"] or to_paise(prod["selling_price"])
            line_rev_p = sp_p * item.quantity
            line_prof_p = (sp_p - cp_p) * item.quantity
            subtotal_paise += line_rev_p
            profit_paise += line_prof_p
            prepared_items.append({
                "product_id": prod["id"],
                "product_name": prod["name"],
                "quantity": item.quantity,
                "cost_price_at_sale": from_paise(cp_p),
                "selling_price_at_sale": from_paise(sp_p),
                "line_profit": from_paise(line_prof_p),
                "cost_paise_at_sale": cp_p,
                "selling_paise_at_sale": sp_p,
                "line_profit_paise": line_prof_p,
            })

        # Rewards calculation & reservation
        customer_id = None
        reward_discount_paise = 0
        points_earned = 0.0
        points_redeemed = 0.0
        new_balance = 0.0

        if len(clean_phone) == 10:
            cust = conn.execute("SELECT * FROM customers WHERE shop_id = ? AND phone = ?", (user["shop_id"], clean_phone)).fetchone()
            if not cust:
                customer_id = str(uuid.uuid4())
                conn.execute(
                    "INSERT INTO customers (id, shop_id, phone, name, points_balance, reserved_points, total_spent, total_spent_paise) VALUES (?, ?, ?, ?, 0, 0, 0, 0)",
                    (customer_id, user["shop_id"], clean_phone, (req.customer_name or "Customer").strip()),
                )
                cust_bal, cust_res = 0.0, 0.0
            else:
                customer_id = cust["id"]
                cust_bal, cust_res = float(cust["points_balance"]), float(cust["reserved_points"])

            avail_pts = max(0.0, cust_bal - cust_res)
            if user["rewards_enabled"]:
                if req.redeem_points > 0:
                    if req.redeem_points > avail_pts:
                        raise HTTPException(status_code=409, detail=f"Available reward points kam hain (Available: {avail_pts})")
                    max_disc_p = subtotal_paise // 2
                    raw_disc_p = to_paise(req.redeem_points * float(user["point_value_inr"]))
                    reward_discount_paise = min(raw_disc_p, max_disc_p)
                    points_redeemed = round(from_paise(reward_discount_paise) / float(user["point_value_inr"]), 2)

                final_for_pts_p = max(0, subtotal_paise - reward_discount_paise)
                points_earned = round(math.floor(from_paise(final_for_pts_p) / 100.0) * float(user["points_per_100"]), 2)
                new_balance = round(cust_bal - points_redeemed + points_earned, 2)
            else:
                new_balance = cust_bal

        total_paise = max(0, subtotal_paise - reward_discount_paise)
        net_profit_paise = profit_paise - reward_discount_paise
        order_id = str(uuid.uuid4())
        bill_number = next_bill_number(conn, user["shop_id"])
        upi_ref = f"RMIND{uuid.uuid4().hex[:10].upper()}"

        if req.payment_method == "CASH":
            p_status, tx_status, stock_deducted = "PAID", "PAID", 1
        elif req.payment_method == "UDHAAR":
            p_status, tx_status, stock_deducted = "PENDING", "UDHAAR_DUE", 1
        else:
            p_status, tx_status, stock_deducted = "PENDING", "PENDING", 0

        # Gateway Order creation for UPI if configured
        gateway_order_id = None
        gateway_key_id = None
        gateway_configured = is_gateway_configured()
        gateway_message = None
        if req.payment_method == "UPI":
            if gateway_configured and total_paise >= 100:
                try:
                    gw = create_razorpay_order(total_paise, bill_number, {"shop_id": user["shop_id"], "order_id": order_id})
                    gateway_order_id = gw["id"]
                    gateway_key_id = gw["key_id"]
                except Exception as exc:
                    gateway_message = f"Gateway order error: {str(exc)}"
            elif not gateway_configured:
                gateway_message = "Payment verification unavailable: Razorpay credentials (.env) configure nahi hain."

        conn.execute(
            """INSERT INTO sales_orders (id, shop_id, bill_number, billed_by, customer_id, subtotal, reward_discount, total_amount, total_profit,
                                         subtotal_paise, reward_discount_paise, total_paise, profit_paise, points_earned, points_redeemed,
                                         payment_method, payment_status, tx_status, stock_deducted, stock_restored, gateway_order_id, upi_txn_ref)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)""",
            (
                order_id, user["shop_id"], bill_number, user["id"], customer_id,
                from_paise(subtotal_paise), from_paise(reward_discount_paise), from_paise(total_paise), from_paise(net_profit_paise),
                subtotal_paise, reward_discount_paise, total_paise, net_profit_paise, points_earned, points_redeemed,
                req.payment_method, p_status, tx_status, stock_deducted, gateway_order_id, upi_ref,
            ),
        )

        for it in prepared_items:
            conn.execute(
                """INSERT INTO sales_items (id, order_id, product_id, product_name, quantity, cost_price_at_sale, selling_price_at_sale, line_profit, cost_paise_at_sale, selling_paise_at_sale, line_profit_paise)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (str(uuid.uuid4()), order_id, it["product_id"], it["product_name"], it["quantity"], it["cost_price_at_sale"], it["selling_price_at_sale"], it["line_profit"], it["cost_paise_at_sale"], it["selling_paise_at_sale"], it["line_profit_paise"]),
            )
            mov_type = "RESERVE" if req.payment_method == "UPI" else "SALE"
            conn.execute(
                "INSERT INTO stock_movements (id, shop_id, product_id, movement_type, qty_delta, reference_id, actor_id, note) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), user["shop_id"], it["product_id"], mov_type, -it["quantity"], order_id, user["id"], f"{req.payment_method} {bill_number}"),
            )

        if customer_id:
            if req.payment_method == "UPI" and points_redeemed > 0:
                conn.execute("UPDATE customers SET reserved_points = reserved_points + ? WHERE id = ?", (points_redeemed, customer_id))
                conn.execute(
                    "INSERT INTO points_ledger (id, shop_id, customer_id, order_id, entry_type, points_delta, note) VALUES (?, ?, ?, ?, 'RESERVE', ?, ?)",
                    (str(uuid.uuid4()), user["shop_id"], customer_id, order_id, -points_redeemed, f"Reserved for {bill_number}"),
                )
            elif req.payment_method == "CASH":
                conn.execute(
                    "UPDATE customers SET points_balance = MAX(0, points_balance - ? + ?), total_spent = total_spent + ?, total_spent_paise = total_spent_paise + ?, updated_at = datetime('now', '+5 hours', '+30 minutes') WHERE id = ?",
                    (points_redeemed, points_earned, from_paise(total_paise), total_paise, customer_id),
                )
                if points_redeemed > 0:
                    conn.execute(
                        "INSERT INTO points_ledger (id, shop_id, customer_id, order_id, entry_type, points_delta, note) VALUES (?, ?, ?, ?, 'REDEEM', ?, ?)",
                        (str(uuid.uuid4()), user["shop_id"], customer_id, order_id, -points_redeemed, f"Redeemed on {bill_number}"),
                    )
                if points_earned > 0:
                    conn.execute(
                        "INSERT INTO points_ledger (id, shop_id, customer_id, order_id, entry_type, points_delta, note) VALUES (?, ?, ?, ?, 'EARN', ?, ?)",
                        (str(uuid.uuid4()), user["shop_id"], customer_id, order_id, points_earned, f"Earned on {bill_number}"),
                    )

        if req.payment_method == "UDHAAR":
            credit_id = str(uuid.uuid4())
            conn.execute(
                """INSERT INTO customer_credits (id, shop_id, customer_id, order_id, total_due_paise, collected_paise, remaining_paise, status)
                   VALUES (?, ?, ?, ?, ?, 0, ?, 'DUE')""",
                (credit_id, user["shop_id"], customer_id, order_id, total_paise, total_paise),
            )

        _log_audit(conn, user["shop_id"], user["id"], user["full_name"], f"BILL_{req.payment_method}", f"{bill_number} ₹{from_paise(total_paise):.2f} ({tx_status})")

        resp_payload = {
            "order_id": order_id,
            "bill_number": bill_number,
            "subtotal": from_paise(subtotal_paise),
            "reward_discount": from_paise(reward_discount_paise),
            "total_amount": from_paise(total_paise),
            "total_paise": total_paise,
            "points_earned": points_earned,
            "customer_balance": new_balance,
            "payment_method": req.payment_method,
            "payment_status": p_status,
            "tx_status": tx_status,
            "gateway_configured": gateway_configured,
            "gateway_order_id": gateway_order_id,
            "gateway_key_id": gateway_key_id,
            "gateway_message": gateway_message,
            "upi_vpa": user["upi_vpa"],
            "upi_merchant_name": user["upi_merchant_name"],
            "receipt_png_url": f"/api/v1/orders/{order_id}/receipt.png",
            "items": [{"name": x["product_name"], "qty": x["quantity"], "rate": x["selling_price_at_sale"]} for x in prepared_items],
        }
        if idem_key:
            conn.execute(
                "INSERT OR IGNORE INTO idempotency_keys (key_hash, shop_id, endpoint, status_code, response_json) VALUES (?, ?, 'checkout', 200, ?)",
                (idem_key, user["shop_id"], json.dumps(resp_payload)),
            )
    return resp_payload


@app.post("/api/v1/orders/{order_id}/verify-upi", dependencies=[Depends(require_csrf)])
def verify_upi_payment(order_id: str, req: VerifyUpiReq, user: dict = Depends(require_roles("OWNER", "COUNTER"))):
    """Legitimate server-side Razorpay signature + payment status/amount verification."""
    cfg = get_gateway_config()
    if not is_gateway_configured():
        raise HTTPException(status_code=503, detail="Payment verification unavailable: Gateway credentials (.env) configure nahi hain.")

    with get_db(immediate=True) as conn:
        order = conn.execute("SELECT * FROM sales_orders WHERE id = ? AND shop_id = ?", (order_id, user["shop_id"])).fetchone()
        if not order:
            raise HTTPException(status_code=404, detail="Order not found")
        if order["tx_status"] == "PAID" and order["stock_deducted"] == 1:
            return {"ok": True, "payment_status": "PAID", "tx_status": "PAID", "already_verified": True}
        if order["tx_status"] != "PENDING":
            raise HTTPException(status_code=409, detail=f"Order status is {order['tx_status']}; verify nahi ho sakta")
        if order["gateway_order_id"] and order["gateway_order_id"] != req.razorpay_order_id:
            raise HTTPException(status_code=400, detail="Gateway order ID mismatch")

        if not verify_razorpay_payment_signature(req.razorpay_order_id, req.razorpay_payment_id, req.razorpay_signature, cfg["key_secret"]):
            raise HTTPException(status_code=400, detail="Invalid Razorpay payment signature")

        # Server-side fetch from Razorpay API to verify amount, currency, order_id, status
        try:
            gw_pay = fetch_razorpay_payment(req.razorpay_payment_id)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Gateway verification failed: {str(exc)}")

        if gw_pay.get("status") != "captured" or gw_pay.get("currency") != "INR" or int(gw_pay.get("amount", 0)) != int(order["total_paise"]):
            raise HTTPException(status_code=400, detail="Payment amount, currency, or capture status mismatch")
        if order["gateway_order_id"] and gw_pay.get("order_id") != order["gateway_order_id"]:
            raise HTTPException(status_code=400, detail="Gateway payment order_id mismatch")

        _finalize_order_payment_in_tx(conn, dict(order), user["id"], user["full_name"], req.razorpay_payment_id, req.razorpay_payment_id)
    return {"ok": True, "payment_status": "PAID", "tx_status": "PAID"}


@app.post("/api/v1/webhooks/razorpay")
async def razorpay_webhook(
    request: Request,
    x_razorpay_signature: Optional[str] = Header(default=None),
    x_razorpay_event_id: Optional[str] = Header(default=None),
):
    cfg = get_gateway_config()
    if not cfg["webhook_secret"]:
        raise HTTPException(status_code=503, detail="Webhook secret not configured")

    raw_body = await request.body()
    if not verify_razorpay_webhook_signature(raw_body, x_razorpay_signature, cfg["webhook_secret"]):
        raise HTTPException(status_code=400, detail="Invalid webhook signature")

    payload = json.loads(raw_body.decode("utf-8"))
    event_type = payload.get("event", "")
    pay_entity = payload.get("payload", {}).get("payment", {}).get("entity", {})
    gw_order_id = pay_entity.get("order_id")
    gw_payment_id = pay_entity.get("id")
    event_id = x_razorpay_event_id or f"{event_type}:{gw_payment_id}"

    if event_type != "payment.captured" or not gw_order_id:
        return {"ok": True, "ignored": True}

    with get_db(immediate=True) as conn:
        if conn.execute("SELECT event_id FROM payment_webhooks WHERE event_id = ?", (event_id,)).fetchone():
            return {"ok": True, "duplicate": True}

        order = conn.execute("SELECT * FROM sales_orders WHERE gateway_order_id = ?", (gw_order_id,)).fetchone()
        if not order:
            raise HTTPException(status_code=404, detail="Order not found for gateway_order_id")
        if pay_entity.get("currency") != "INR" or int(pay_entity.get("amount", 0)) != int(order["total_paise"]):
            raise HTTPException(status_code=400, detail="Webhook amount or currency mismatch")

        conn.execute(
            "INSERT INTO payment_webhooks (event_id, gateway_order_id, gateway_payment_id, event_type) VALUES (?, ?, ?, ?)",
            (event_id, gw_order_id, gw_payment_id, event_type),
        )
        _finalize_order_payment_in_tx(conn, dict(order), order["billed_by"], "Razorpay Webhook", gw_payment_id, gw_payment_id)
    return {"ok": True, "payment_status": "PAID"}


@app.post("/api/v1/orders/{order_id}/cancel", dependencies=[Depends(require_csrf)])
def cancel_unpaid_order(order_id: str, req: Optional[CancelTxReq] = None, user: dict = Depends(require_roles("OWNER", "COUNTER"))):
    target_tx_status = req.reason if req else "CANCELLED"
    with get_db(immediate=True) as conn:
        order = conn.execute("SELECT * FROM sales_orders WHERE id = ? AND shop_id = ?", (order_id, user["shop_id"])).fetchone()
        if not order:
            raise HTTPException(status_code=404, detail="Order not found")
        if order["tx_status"] == "PAID":
            raise HTTPException(status_code=409, detail="Paid bill cancel nahi ho sakta — Refund option use karein")
        if order["tx_status"] == "UDHAAR_DUE":
            raise HTTPException(status_code=409, detail="Udhaar order direct cancel nahi ho sakta")

        upd = conn.execute(
            """UPDATE sales_orders SET payment_status = 'FAILED', tx_status = ?, stock_restored = 1
               WHERE id = ? AND shop_id = ? AND tx_status = 'PENDING' AND stock_restored = 0""",
            (target_tx_status, order_id, user["shop_id"]),
        )
        if upd.rowcount == 0:
            return {"ok": True, "payment_status": "FAILED", "tx_status": order["tx_status"], "already_cancelled": True}

        items = conn.execute("SELECT product_id, quantity FROM sales_items WHERE order_id = ?", (order_id,)).fetchall()
        for it in items:
            conn.execute(
                "UPDATE products SET reserved_qty = MAX(0, reserved_qty - ?) WHERE id = ? AND shop_id = ?",
                (it["quantity"], it["product_id"], user["shop_id"]),
            )
            conn.execute(
                "INSERT INTO stock_movements (id, shop_id, product_id, movement_type, qty_delta, reference_id, actor_id, note) VALUES (?, ?, ?, 'RELEASE', ?, ?, ?, ?)",
                (str(uuid.uuid4()), user["shop_id"], it["product_id"], it["quantity"], order_id, user["id"], f"Released on {order['bill_number']} ({target_tx_status})"),
            )

        if order["customer_id"] and float(order["points_redeemed"] or 0) > 0:
            pts = float(order["points_redeemed"])
            conn.execute("UPDATE customers SET reserved_points = MAX(0, reserved_points - ?) WHERE id = ?", (pts, order["customer_id"]))
            conn.execute(
                "INSERT INTO points_ledger (id, shop_id, customer_id, order_id, entry_type, points_delta, note) VALUES (?, ?, ?, ?, 'RELEASE', ?, ?)",
                (str(uuid.uuid4()), user["shop_id"], order["customer_id"], order_id, pts, f"Released on {order['bill_number']}"),
            )

        _log_audit(conn, user["shop_id"], user["id"], user["full_name"], "BILL_CANCELLED", f"{order['bill_number']} ({target_tx_status}) reservation released")
    return {"ok": True, "payment_status": "FAILED", "tx_status": target_tx_status, "stock_restored": True}


@app.post("/api/v1/orders/{order_id}/refund", dependencies=[Depends(require_csrf)])
def refund_paid_order(order_id: str, req: RefundReq, user: dict = Depends(require_roles("OWNER"))):
    """Proper refund workflow for PAID orders: records refund, optionally restocks returned goods, reverses rewards, prevents duplicates."""
    with get_db(immediate=True) as conn:
        order = conn.execute("SELECT * FROM sales_orders WHERE id = ? AND shop_id = ?", (order_id, user["shop_id"])).fetchone()
        if not order:
            raise HTTPException(status_code=404, detail="Order not found")
        if order["tx_status"] == "REFUNDED" or conn.execute("SELECT id FROM order_refunds WHERE order_id = ?", (order_id,)).fetchone():
            raise HTTPException(status_code=409, detail="Order pehle hi refund ho chuka hai")
        if order["tx_status"] != "PAID":
            raise HTTPException(status_code=409, detail="Sirf PAID orders refund ho sakte hain")

        refund_p = to_paise(req.refund_amount) if req.refund_amount is not None else int(order["total_paise"])
        if refund_p > int(order["total_paise"]):
            raise HTTPException(status_code=400, detail="Refund amount bill total se zyada nahi ho sakta")

        refund_id = str(uuid.uuid4())
        conn.execute(
            "INSERT INTO order_refunds (id, order_id, shop_id, refund_paise, reason, restock_items, refunded_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (refund_id, order_id, user["shop_id"], refund_p, req.reason.strip(), 1 if req.restock_items else 0, user["id"]),
        )
        conn.execute("UPDATE sales_orders SET tx_status = 'REFUNDED' WHERE id = ?", (order_id,))

        if req.restock_items:
            items = conn.execute("SELECT product_id, quantity FROM sales_items WHERE order_id = ?", (order_id,)).fetchall()
            for it in items:
                conn.execute("UPDATE products SET stock_qty = stock_qty + ? WHERE id = ? AND shop_id = ?", (it["quantity"], it["product_id"], user["shop_id"]))
                conn.execute(
                    "INSERT INTO stock_movements (id, shop_id, product_id, movement_type, qty_delta, reference_id, actor_id, note) VALUES (?, ?, ?, 'RETURN', ?, ?, ?, ?)",
                    (str(uuid.uuid4()), user["shop_id"], it["product_id"], it["quantity"], order_id, user["id"], f"Refund return {order['bill_number']}"),
                )

        if order["customer_id"]:
            earned = float(order["points_earned"] or 0)
            redeemed = float(order["points_redeemed"] or 0)
            net_rev = round(redeemed - earned, 2)
            conn.execute(
                "UPDATE customers SET points_balance = MAX(0, points_balance + ?), total_spent = MAX(0, total_spent - ?), total_spent_paise = MAX(0, total_spent_paise - ?) WHERE id = ?",
                (net_rev, from_paise(refund_p), refund_p, order["customer_id"]),
            )
            if earned > 0 or redeemed > 0:
                conn.execute(
                    "INSERT INTO points_ledger (id, shop_id, customer_id, order_id, entry_type, points_delta, note) VALUES (?, ?, ?, ?, 'REVERSE', ?, ?)",
                    (str(uuid.uuid4()), user["shop_id"], order["customer_id"], order_id, net_rev, f"Reversed on refund {order['bill_number']}"),
                )

        _log_audit(conn, user["shop_id"], user["id"], user["full_name"], "ORDER_REFUNDED", f"{order['bill_number']} ₹{from_paise(refund_p):.2f} (restock={req.restock_items}): {req.reason}")
    return {"ok": True, "refund_id": refund_id, "tx_status": "REFUNDED", "refund_amount": from_paise(refund_p)}


# -------------------- Udhaar (Credit) Collection APIs --------------------
@app.get("/api/v1/credits")
def list_credits(user: dict = Depends(require_roles("OWNER", "COUNTER"))):
    with get_db() as conn:
        rows = conn.execute(
            """SELECT cc.id, cc.order_id, cc.status, cc.created_at,
                      ROUND(cc.total_due_paise / 100.0, 2) AS total_due,
                      ROUND(cc.collected_paise / 100.0, 2) AS collected,
                      ROUND(cc.remaining_paise / 100.0, 2) AS remaining,
                      c.name AS customer_name, c.phone AS customer_phone,
                      so.bill_number
               FROM customer_credits cc
               JOIN customers c ON cc.customer_id = c.id
               JOIN sales_orders so ON cc.order_id = so.id
               WHERE cc.shop_id = ?
               ORDER BY cc.remaining_paise DESC, cc.created_at DESC""",
            (user["shop_id"],),
        ).fetchall()
        return [dict(r) for r in rows]


@app.post("/api/v1/credits/{credit_id}/collect", dependencies=[Depends(require_csrf)])
def collect_credit(
    credit_id: str,
    req: CreditCollectReq,
    user: dict = Depends(require_roles("OWNER", "COUNTER")),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
):
    amt_p = to_paise(req.amount)
    idem_key = (idempotency_key or req.idempotency_key or "").strip()

    with get_db(immediate=True) as conn:
        if idem_key:
            cached = conn.execute(
                "SELECT response_json FROM idempotency_keys WHERE key_hash = ? AND shop_id = ? AND endpoint = 'credit_collect'",
                (idem_key, user["shop_id"]),
            ).fetchone()
            if cached:
                return JSONResponse(status_code=200, content=json.loads(cached["response_json"]))

        cred = conn.execute("SELECT * FROM customer_credits WHERE id = ? AND shop_id = ?", (credit_id, user["shop_id"])).fetchone()
        if not cred:
            raise HTTPException(status_code=404, detail="Credit record not found")
        if cred["remaining_paise"] <= 0 or cred["status"] == "SETTLED":
            raise HTTPException(status_code=409, detail="Yeh Udhaar pehle hi poora jama ho chuka hai")
        if amt_p > cred["remaining_paise"]:
            raise HTTPException(status_code=400, detail=f"Remaining due sirf ₹{from_paise(cred['remaining_paise']):.2f} hai")

        new_collected = cred["collected_paise"] + amt_p
        new_remaining = cred["remaining_paise"] - amt_p
        new_status = "SETTLED" if new_remaining == 0 else "PARTIAL"

        conn.execute(
            "UPDATE customer_credits SET collected_paise = ?, remaining_paise = ?, status = ?, updated_at = datetime('now', '+5 hours', '+30 minutes') WHERE id = ?",
            (new_collected, new_remaining, new_status, credit_id),
        )
        conn.execute(
            "INSERT INTO credit_payments (id, credit_id, shop_id, amount_paise, payment_mode, collected_by, note) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (str(uuid.uuid4()), credit_id, user["shop_id"], amt_p, req.payment_mode, user["id"], req.note.strip()),
        )

        if new_status == "SETTLED":
            conn.execute("UPDATE sales_orders SET payment_status = 'PAID', tx_status = 'PAID' WHERE id = ?", (cred["order_id"],))
            order = conn.execute("SELECT * FROM sales_orders WHERE id = ?", (cred["order_id"],)).fetchone()
            if order and order["customer_id"]:
                earned = float(order["points_earned"] or 0)
                redeemed = float(order["points_redeemed"] or 0)
                conn.execute(
                    "UPDATE customers SET points_balance = MAX(0, points_balance - ? + ?), total_spent = total_spent + ?, total_spent_paise = total_spent_paise + ? WHERE id = ?",
                    (redeemed, earned, order["total_amount"], order["total_paise"], order["customer_id"]),
                )

        _log_audit(conn, user["shop_id"], user["id"], user["full_name"], "CREDIT_COLLECTED", f"Credit {credit_id[:8]} ₹{from_paise(amt_p):.2f} ({new_status})")

        payload = {
            "ok": True,
            "status": new_status,
            "collected": from_paise(new_collected),
            "remaining": from_paise(new_remaining),
        }
        if idem_key:
            conn.execute(
                "INSERT OR IGNORE INTO idempotency_keys (key_hash, shop_id, endpoint, status_code, response_json) VALUES (?, ?, 'credit_collect', 200, ?)",
                (idem_key, user["shop_id"], json.dumps(payload)),
            )
    return payload


@app.get("/api/v1/orders/{order_id}/receipt.png")
def get_receipt_png(order_id: str, user: dict = Depends(require_roles("OWNER", "COUNTER"))):
    with get_db() as conn:
        order = conn.execute("SELECT * FROM sales_orders WHERE id = ? AND shop_id = ?", (order_id, user["shop_id"])).fetchone()
        if not order:
            raise HTTPException(status_code=404, detail="Order not found")
        items = conn.execute("SELECT * FROM sales_items WHERE order_id = ?", (order_id,)).fetchall()
        shop = conn.execute("SELECT * FROM shops WHERE id = ?", (user["shop_id"],)).fetchone()
        customer = None
        if order["customer_id"]:
            c = conn.execute("SELECT * FROM customers WHERE id = ?", (order["customer_id"],)).fetchone()
            if c:
                customer = dict(c)

    png_bytes = generate_receipt_png(dict(order), [dict(i) for i in items], dict(shop), customer)
    return Response(
        content=png_bytes,
        media_type="image/png",
        headers={"Content-Disposition": f'inline; filename="Bill_{order["bill_number"]}.png"'},
    )


@app.get("/api/v1/qr.svg")
def generate_qr_svg(data: str, user: dict = Depends(get_current_user)):
    if HAS_QRCODE:
        factory = qrcode.image.svg.SvgPathImage
        img = qrcode.make(data, image_factory=factory, box_size=8, border=2)
        buf = io.BytesIO()
        img.save(buf)
        return Response(content=buf.getvalue(), media_type="image/svg+xml")
    escaped = data.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 260 120" width="260" height="120">
      <rect width="260" height="120" rx="8" fill="#f8fafc" stroke="#0f3d5e" stroke-width="2"/>
      <text x="130" y="46" text-anchor="middle" font-family="sans-serif" font-size="12" font-weight="bold" fill="#0f3d5e">QR Preview</text>
      <text x="130" y="72" text-anchor="middle" font-family="sans-serif" font-size="10" fill="#0f766e">{escaped[:34]}...</text>
    </svg>"""
    return Response(content=svg, media_type="image/svg+xml")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="192.168.75.214", port=8000, reload=True)
