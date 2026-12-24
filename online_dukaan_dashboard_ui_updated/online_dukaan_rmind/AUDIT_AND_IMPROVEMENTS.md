# Online Dukaan by Rmind — Complete Audit, Fixed Bugs & Migration Report

## 1. Phase 1 Project Audit Findings (Before Fix)

### Backend & Security (`security.py`, `app.py`, `database.py`)
1. **Hard-coded fallback secret key (`security.py` L10):** `SECRET_KEY` fell back to a static string if `RMIND_SECRET_KEY` was unset, allowing session cookie forgery in production.
2. **In-memory-only rate limiter (`security.py` L14):** `_LOGIN_ATTEMPTS` used a local Python dict, which resets per worker when deployed with multiple Uvicorn/Gunicorn workers.
3. **Stateless session cookies without server-side revocation (`security.py` L69-81, `app.py`):** Logging out only deleted the client cookie; a stolen token remained valid until expiry.
4. **Missing CSRF protection (`app.py`, `templates/*.html`):** State-changing cookie-authenticated `POST`/`PUT`/`DELETE` endpoints lacked CSRF token validation.
5. **Deprecated FastAPI startup hook (`app.py` L43):** Used `@app.on_event("startup")` instead of `lifespan`.
6. **Floating-point money arithmetic (`app.py`, `database.py`):** Totals, discounts, GST, and profits used Python `float`, risking rounding drift.
7. **Non-atomic bill numbering (`app.py`):** `COUNT(*) + 1` bill number generation could collide under concurrent checkouts.
8. **Fake/insecure UPI confirmation (`app.py`):** Any authenticated staff could mark a UPI order `PAID` via button click or arbitrary UTR without payment gateway verification.
9. **Missing stock reservation & concurrency locking (`app.py`, `database.py`):** Pending orders did not reserve `reserved_qty`, and checkouts lacked `BEGIN IMMEDIATE` atomic locking, risking overselling on simultaneous requests.
10. **Missing Udhaar (Credit) ledger (`database.py`, `app.py`):** No dedicated credit tracking (`customer_credits`, `credit_payments`), partial/full due collection, or separation from received cash analytics.
11. **Missing Bill Cancellation & Refund workflows (`app.py`, `database.py`):** No separation between cancelling unpaid pending orders vs. refunding paid orders with optional restock and reward reversal.
12. **Reward points double-redemption risk (`app.py`, `database.py`):** Points were not reserved for pending orders, allowing the same points to be redeemed across simultaneous pending checkouts.
13. **Missing idempotency keys (`app.py`):** Duplicate checkout or webhook requests could double-charge or double-deduct stock.
14. **Demo credentials exposed unconditionally (`database.py`, `templates/login.html`):** Demo shop/users were seeded and shown on the login UI regardless of environment.
15. **Analytics revenue inflation (`app.py`):** Pending/cancelled/unpaid orders were not strictly separated from actual received cash & completed revenue.

### Frontend (`templates/login.html`, `templates/counter.html`, `templates/owner.html`, `templates/inventory.html`)
1. **No `X-CSRF-Token` headers** on `fetch()` mutations across all templates.
2. **No double-submit lock** on checkout in `counter.html`.
3. **No `UDHAAR` payment flow** in `counter.html`, and no Udhaar Collection / Refunds management tabs in `owner.html`.
4. **Available vs. Reserved stock** was not surfaced clearly in `counter.html` and `inventory.html`.

---

## 2. Changed & Added Files

| File | Action | Summary of Changes |
|---|---|---|
| `security.py` | Modified | Added `IS_PRODUCTION`/`HTTPS_ONLY`, enforced `>=32` char `RMIND_SECRET_KEY` in prod, `jti`-bound session tokens, CSRF token generation/verification, Razorpay HMAC payment & webhook signature verification, optional Redis-backed rate limiter. |
| `payment_gateway.py` | **Added** | Razorpay Orders API (`create_razorpay_order`) & Payments Fetch (`fetch_razorpay_payment`) via `httpx`; raises `GatewayNotConfiguredError` when credentials are absent. |
| `database.py` | Modified | Added `to_paise`/`from_paise`, `get_db(immediate=...)`, `backup_database`/`restore_database`, `next_bill_number` (`bill_sequences`), new tables (`sessions`, `stock_movements`, `points_ledger`, `customer_credits`, `credit_payments`, `order_refunds`, `idempotency_keys`, `payment_webhooks`), idempotent `ALTER TABLE` migrations, indexes, and non-prod demo seeding. |
| `app.py` | Modified | Migrated to `lifespan`, added global safe exception handler, CSRF enforcement, server-side session validation & logout revocation, integer-paise checkout with `Idempotency-Key`, Cash/UPI/Udhaar flows, Razorpay verify & webhook endpoints, Cancel & Refund endpoints, Udhaar collection endpoints, Customer purchase history, Backup endpoint, and hardened Analytics. |
| `templates/login.html` | Modified | Added `X-CSRF-Token` handling; hid demo credentials in production (`is_production`). |
| `templates/counter.html` | Modified | Added `X-CSRF-Token`, `UDHAAR` payment method, Cash tender calculator, Razorpay Checkout integration (with clear unconfigured notice), double-submit protection, available/reserved stock display, and customer points breakdown. |
| `templates/owner.html` | Modified | Added `X-CSRF-Token`, Udhaar/Credits tab with partial/full collection modal, Refunds tab with restock toggle, SQLite Backup button, and Actual Received vs. Outstanding Credit KPIs. |
| `templates/inventory.html` | Modified | Added `X-CSRF-Token`, available vs. reserved stock badges, and click-to-edit modal with quick search. |
| `requirements.txt` | Modified | Added `httpx`, `python-dotenv`, and optional `redis` / `pytest` compatibility. |
| `.env.example` | **Added** | Safe environment configuration template without real secrets. |
| `README.md` | Modified | Added installation, `.env`, Razorpay webhook setup, migration, backup/restore, and production deployment instructions. |
| `tests/test_online_dukaan.py` | **Added** | Automated test suite covering all 20 mandatory functional, concurrency, payment, refund, reward, and security test cases. |

---

## 3. Database Migration Strategy

1. **Pre-Migration Backup:** Run `backup_database()` (or `POST /api/v1/owner/backup`) before deploying updates to an existing SQLite DB.
2. **Idempotent Schema Upgrade:** `init_db()` inspects `PRAGMA table_info(...)` on `shops`, `products`, `customers`, `sales_orders`, and `sale_items`, safely adding missing columns (`*_paise`, `reserved_qty`, `reserved_points`, `tx_status`, `razorpay_order_id`, `razorpay_payment_id`, `cost_price_paise`) without dropping existing data.
3. **Backfill:** Existing float rupee values are automatically backfilled into integer `*_paise` columns (`ROUND(val * 100)`) where `*_paise = 0` and the float column is non-zero.
4. **Backward-Compatible Status Constraint:** `sales_orders.payment_status` preserves the original `CHECK(payment_status IN ('PENDING','PAID','FAILED'))` constraint for existing DB compatibility, while `sales_orders.tx_status` tracks granular states (`PENDING`, `PAID`, `CANCELLED`, `FAILED`, `UDHAAR_DUE`, `REFUNDED`).

---

## 4. Remaining Known Limitations

1. **Live Payment Gateway Credentials:** Razorpay UPI verification (`verify-upi` and `/api/v1/webhooks/razorpay`) requires live/test `RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET`, and `RAZORPAY_WEBHOOK_SECRET` plus a public HTTPS webhook URL. Without them, UPI checkout creates a `PENDING` order and explicitly reports that verification is unavailable.
2. **Multi-Server Horizontal Scaling:** SQLite (`WAL` mode + `BEGIN IMMEDIATE`) handles single-host multi-worker concurrency safely, and `REDIS_URL` enables shared rate limiting across workers. Multi-server horizontal scaling across separate VMs would require migrating from SQLite to PostgreSQL.
3. **Thermal Receipt Generator (`receipt_gen.py`):** Existing Pillow receipt layout formats `total_amount` in rupees passed from `sales_orders`; works cleanly with synced rupee/paise fields, though custom 80mm ESC/POS raw printer drivers are browser-print-based.
4. **No Automated Pending-Order Expiry Cron:** Pending UPI orders release reserved stock/points immediately upon explicit cancellation (`POST /api/v1/orders/{id}/cancel`); an external scheduled job or cron would be needed if automatic 15-minute expiry is desired.
