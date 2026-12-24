# Online Dukaan by Rmind

A production-hardened, Python-powered (**FastAPI + SQLite + Pillow**) Shop Management & POS System built for Indian retail stores (*kirana, medical, hardware, general stores*) with responsive Mobile, Tablet, and Desktop UIs.

---

## Core Capabilities

- **3 Distinct Payment Workflows:**
  - **CASH:** Immediate `PAID` status, atomic single stock deduction, single reward points earn/redeem, and instant PNG receipt.
  - **UPI (Razorpay):** Creates `PENDING` order, atomically reserves stock & reward points, verifies payment server-side via Razorpay Orders/Payments API + HMAC-SHA256 signature (`/api/v1/orders/{id}/verify-upi`), and supports idempotent signed webhooks (`/api/v1/webhooks/razorpay`). If gateway credentials are not configured, verification is explicitly blocked (never simulated).
  - **UDHAAR (Customer Credit):** Records `UDHAAR_DUE` without generating a UPI request, tracks `total_due`, `amount_collected`, and `balance_due` in `customer_credits` + `credit_payments`, supports partial and full due collection, and excludes unpaid credit from actual received cash analytics.
- **Inventory & Stock Reservation Ledger:**
  - `available_qty = stock_qty - reserved_qty`
  - Atomic `BEGIN IMMEDIATE` transactions prevent overselling during concurrent checkouts.
  - Complete `stock_movements` ledger (`PURCHASE`, `SALE`, `RETURN`, `ADJUSTMENT`, `RESERVE`, `RELEASE`).
- **Bill Cancellation & Refund Workflows:**
  - Separate workflows for cancelling unpaid `PENDING` orders (releases reserved stock & reserved points) vs. refunding `PAID` orders (`order_refunds` with reason, authorized staff, optional physical restock, and reward points reversal).
- **Transaction-Based Customer Rewards Ledger:**
  - Prevents double-redemption across concurrent pending orders via `reserved_points` and `points_ledger` (`RESERVE`, `RELEASE`, `REDEEM`, `EARN`, `REVERSE`).
- **Role-Based Access Control (RBAC) & Security:**
  - `OWNER`: Full revenue/actual-received/gross-profit/credit analytics, staff management, UPI & rewards config, Udhaar & refunds management, SQLite online backup.
  - `COUNTER`: Classic 2-column POS, camera barcode scanner, Cash tender calculator, Udhaar & Razorpay UPI checkout, thermal/WhatsApp PNG receipts. Cost prices & shop profits are strictly hidden.
  - `INVENTORY`: Barcode-first scanner header, visual product cards with `-`/`+` steppers & `+10 Quick Restock`, click-to-edit modal with quick search, available vs. reserved stock display.
  - CSRF protection (`rmind_csrf` cookie + `X-CSRF-Token` header), server-side `sessions` table with expiry & logout revocation, optional Redis-backed login rate limiting (`REDIS_URL`), and strict environment-based `RMIND_SECRET_KEY`.

---

## Installation & Quick Start

```bash
# 1. Create & activate virtual environment
python -m venv venv
# Windows: venv\Scripts\activate
# Linux/Mac: source venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure environment variables
cp .env.example .env
# Edit .env and set a strong RMIND_SECRET_KEY (32+ chars)

# 4. Run the server
python app.py
```

Open **http://localhost:8000** in your browser.

---

## Environment Configuration (`.env`)

| Variable | Required | Description |
|---|---|---|
| `RMIND_ENV` | Yes (`production` / `development`) | In `production`, demo user seeding & demo login buttons are disabled and `RMIND_SECRET_KEY` is strictly enforced. |
| `RMIND_SECRET_KEY` | Yes in prod (`>= 32` chars) | Signs session & Owner auto-login tokens. Generate with `python -c "import secrets; print(secrets.token_urlsafe(48))"`. |
| `RMIND_HTTPS_ONLY` | Recommended `true` in prod | Enables `Secure` flag on session & CSRF cookies. |
| `RMIND_DB_PATH` | Optional | SQLite database file path (default: `./online_dukaan.db`). |
| `RMIND_BACKUP_DIR` | Optional | Directory for SQLite online backups (default: `./backups`). |
| `REDIS_URL` | Optional | Redis connection URL (e.g., `redis://localhost:6379/0`) for shared login rate limiting across multiple Uvicorn/Gunicorn workers. |
| `RAZORPAY_KEY_ID` | For live UPI | Razorpay API Key ID (`rzp_live_...` or `rzp_test_...`). |
| `RAZORPAY_KEY_SECRET` | For live UPI | Razorpay API Key Secret (server-side signature & payment verification). |
| `RAZORPAY_WEBHOOK_SECRET` | For live UPI | Razorpay Webhook Secret configured in Razorpay Dashboard (`X-Razorpay-Signature`). |

---

## Razorpay UPI Gateway & Webhook Setup

1. Create a Razorpay account and generate API keys under **Settings -> API Keys**.
2. Set `RAZORPAY_KEY_ID` and `RAZORPAY_KEY_SECRET` in `.env`.
3. In Razorpay Dashboard -> **Webhooks**, add your public HTTPS endpoint:
   `https://<your-domain>/api/v1/webhooks/razorpay`
4. Subscribe to events: `payment.captured` and `order.paid`.
5. Copy the Webhook Secret into `RAZORPAY_WEBHOOK_SECRET` in `.env`.

> **Important:** If Razorpay credentials are not configured, UPI orders remain `PENDING` with stock/points reserved, and the backend explicitly rejects verification rather than faking payment success.

---

## Database Migration, Backup & Restore

### Migration Strategy
- `database.py` runs idempotent `CREATE TABLE IF NOT EXISTS` statements and safe `PRAGMA table_info` + `ALTER TABLE` column additions (`*_paise`, `reserved_qty`, `reserved_points`, `tx_status`, `razorpay_order_id`, `razorpay_payment_id`, etc.) at startup.
- Existing rupee-float rows are backfilled into integer `*_paise` columns (`ROUND(amount * 100)`) automatically.
- **Always take a backup before upgrading an existing production database:**
  ```bash
  python -c "from database import backup_database; print(backup_database())"
  ```

### Online Backup & Restore
- **API (Owner only):** `POST /api/v1/owner/backup` creates a consistent SQLite online backup in `RMIND_BACKUP_DIR`.
- **CLI Restore (stop server first):**
  ```bash
  python -c "from database import restore_database; restore_database('backups/online_dukaan_YYYYMMDD_HHMMSS.db')"
  ```

---

## Running Automated Tests

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

---

## Production Deployment (Linux / Systemd / Nginx)

```bash
export RMIND_ENV=production
export RMIND_HTTPS_ONLY=true
export RMIND_SECRET_KEY="<your-48-char-random-secret>"
uvicorn app:app --host 127.0.0.1 --port 8000 --workers 2
```

Place Nginx or Caddy in front with HTTPS (Let's Encrypt) and proxy headers (`X-Forwarded-Proto: https`). When running `--workers > 1`, configure `REDIS_URL` so login rate-limiting is shared across workers.
