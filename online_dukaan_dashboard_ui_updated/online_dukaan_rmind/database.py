import os
import shutil
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime
from security import IS_PRODUCTION, hash_password, verify_password

DB_PATH = os.environ.get("RMIND_DB_PATH", os.path.join(os.path.dirname(__file__), "online_dukaan.db"))


def to_paise(rupees: float | int) -> int:
    return int(round(float(rupees) * 100))


def from_paise(paise: int) -> float:
    return round(int(paise) / 100.0, 2)


@contextmanager
def get_db(immediate: bool = False):
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 10000;")
    if immediate:
        conn.execute("BEGIN IMMEDIATE;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def backup_database(backup_dir: str | None = None) -> str:
    """Create a consistent online SQLite backup before migrations or on owner request."""
    target_dir = backup_dir or os.path.join(os.path.dirname(DB_PATH), "backups")
    os.makedirs(target_dir, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    dest_path = os.path.join(target_dir, f"online_dukaan_backup_{ts}.db")
    if os.path.exists(DB_PATH) and os.path.getsize(DB_PATH) > 0:
        src = sqlite3.connect(DB_PATH)
        dst = sqlite3.connect(dest_path)
        with dst:
            src.backup(dst)
        dst.close()
        src.close()
    return dest_path


def restore_database(backup_file_path: str) -> None:
    """Restore SQLite database from a verified backup file."""
    if not os.path.exists(backup_file_path):
        raise FileNotFoundError("Backup file not found")
    pre_restore_bak = backup_database()
    try:
        shutil.copy2(backup_file_path, DB_PATH)
    except Exception:
        if os.path.exists(pre_restore_bak):
            shutil.copy2(pre_restore_bak, DB_PATH)
        raise


def verify_password_unique_in_shop(conn: sqlite3.Connection, shop_id: str, raw_password: str) -> bool:
    """
    Intra-shop password uniqueness guard:
    Ensures no two active users (Owner or Employees) in the same shop share the same password.
    """
    rows = conn.execute(
        "SELECT password_hash FROM users WHERE shop_id = ? AND is_active = 1",
        (shop_id,),
    ).fetchall()
    for row in rows:
        if verify_password(raw_password, row["password_hash"]):
            return False
    return True


def next_bill_number(conn: sqlite3.Connection, shop_id: str) -> str:
    """Concurrency-safe atomic bill number generator per shop."""
    conn.execute(
        "INSERT OR IGNORE INTO bill_sequences (shop_id, last_seq) VALUES (?, 0)",
        (shop_id,),
    )
    conn.execute(
        "UPDATE bill_sequences SET last_seq = last_seq + 1 WHERE shop_id = ?",
        (shop_id,),
    )
    seq = conn.execute("SELECT last_seq FROM bill_sequences WHERE shop_id = ?", (shop_id,)).fetchone()["last_seq"]
    return f"INV-{seq:04d}"


def init_db() -> None:
    if os.path.exists(DB_PATH) and os.path.getsize(DB_PATH) > 0:
        try:
            backup_database()
        except Exception:
            pass

    with get_db() as conn:
        conn.executescript("""
        PRAGMA journal_mode=WAL;

        CREATE TABLE IF NOT EXISTS shops (
            id TEXT PRIMARY KEY,
            shop_code TEXT UNIQUE NOT NULL,
            shop_name TEXT NOT NULL,
            owner_email TEXT UNIQUE NOT NULL,
            upi_vpa TEXT NOT NULL,
            upi_merchant_name TEXT NOT NULL,
            rewards_enabled INTEGER NOT NULL DEFAULT 1,
            points_per_100 REAL NOT NULL DEFAULT 2.0,
            point_value_inr REAL NOT NULL DEFAULT 1.0,
            created_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes'))
        );

        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
            username TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('OWNER', 'COUNTER', 'INVENTORY')),
            phone TEXT,
            password_hash TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_by TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes'))
        );

        CREATE TABLE IF NOT EXISTS sessions (
            jti TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
            expires_at REAL NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes'))
        );

        CREATE TABLE IF NOT EXISTS products (
            id TEXT PRIMARY KEY,
            shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
            sku_barcode TEXT,
            name TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT 'General',
            cost_price REAL NOT NULL CHECK (cost_price >= 0),
            selling_price REAL NOT NULL CHECK (selling_price >= 0),
            cost_paise INTEGER NOT NULL DEFAULT 0 CHECK (cost_paise >= 0),
            selling_paise INTEGER NOT NULL DEFAULT 0 CHECK (selling_paise >= 0),
            stock_qty INTEGER NOT NULL DEFAULT 0 CHECK (stock_qty >= 0),
            reserved_qty INTEGER NOT NULL DEFAULT 0 CHECK (reserved_qty >= 0),
            low_stock_threshold INTEGER NOT NULL DEFAULT 3 CHECK (low_stock_threshold >= 0),
            alert_sent INTEGER NOT NULL DEFAULT 0,
            added_by TEXT NOT NULL REFERENCES users(id),
            updated_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes')),
            UNIQUE(shop_id, sku_barcode)
        );

        CREATE TABLE IF NOT EXISTS stock_movements (
            id TEXT PRIMARY KEY,
            shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
            product_id TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
            movement_type TEXT NOT NULL CHECK (movement_type IN ('PURCHASE', 'SALE', 'RETURN', 'ADJUSTMENT', 'RESERVE', 'RELEASE')),
            qty_delta INTEGER NOT NULL,
            reference_id TEXT,
            actor_id TEXT NOT NULL REFERENCES users(id),
            note TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes'))
        );

        CREATE TABLE IF NOT EXISTS customers (
            id TEXT PRIMARY KEY,
            shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
            phone TEXT NOT NULL,
            name TEXT NOT NULL,
            points_balance REAL NOT NULL DEFAULT 0 CHECK (points_balance >= 0),
            reserved_points REAL NOT NULL DEFAULT 0 CHECK (reserved_points >= 0),
            total_spent REAL NOT NULL DEFAULT 0,
            total_spent_paise INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes')),
            UNIQUE(shop_id, phone)
        );

        CREATE TABLE IF NOT EXISTS points_ledger (
            id TEXT PRIMARY KEY,
            shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
            customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
            order_id TEXT,
            entry_type TEXT NOT NULL CHECK (entry_type IN ('RESERVE', 'RELEASE', 'REDEEM', 'EARN', 'REVERSE')),
            points_delta REAL NOT NULL,
            note TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes'))
        );

        CREATE TABLE IF NOT EXISTS bill_sequences (
            shop_id TEXT PRIMARY KEY REFERENCES shops(id) ON DELETE CASCADE,
            last_seq INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS sales_orders (
            id TEXT PRIMARY KEY,
            shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
            bill_number TEXT NOT NULL,
            billed_by TEXT NOT NULL REFERENCES users(id),
            customer_id TEXT REFERENCES customers(id),
            subtotal REAL NOT NULL,
            reward_discount REAL NOT NULL DEFAULT 0,
            total_amount REAL NOT NULL,
            total_profit REAL NOT NULL,
            subtotal_paise INTEGER NOT NULL DEFAULT 0,
            reward_discount_paise INTEGER NOT NULL DEFAULT 0,
            total_paise INTEGER NOT NULL DEFAULT 0,
            profit_paise INTEGER NOT NULL DEFAULT 0,
            points_earned REAL NOT NULL DEFAULT 0,
            points_redeemed REAL NOT NULL DEFAULT 0,
            payment_method TEXT NOT NULL CHECK (payment_method IN ('CASH', 'UPI', 'UDHAAR')),
            payment_status TEXT NOT NULL DEFAULT 'PAID' CHECK (payment_status IN ('PENDING', 'PAID', 'FAILED')),
            tx_status TEXT NOT NULL DEFAULT 'PAID' CHECK (tx_status IN ('PENDING', 'PAID', 'CANCELLED', 'FAILED', 'UDHAAR_DUE', 'REFUNDED')),
            stock_deducted INTEGER NOT NULL DEFAULT 0,
            stock_restored INTEGER NOT NULL DEFAULT 0,
            gateway_order_id TEXT,
            gateway_payment_id TEXT,
            upi_txn_ref TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes')),
            UNIQUE(shop_id, bill_number)
        );

        CREATE TABLE IF NOT EXISTS sales_items (
            id TEXT PRIMARY KEY,
            order_id TEXT NOT NULL REFERENCES sales_orders(id) ON DELETE CASCADE,
            product_id TEXT NOT NULL REFERENCES products(id),
            product_name TEXT NOT NULL,
            quantity INTEGER NOT NULL CHECK (quantity > 0),
            cost_price_at_sale REAL NOT NULL,
            selling_price_at_sale REAL NOT NULL,
            line_profit REAL NOT NULL,
            cost_paise_at_sale INTEGER NOT NULL DEFAULT 0,
            selling_paise_at_sale INTEGER NOT NULL DEFAULT 0,
            line_profit_paise INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS customer_credits (
            id TEXT PRIMARY KEY,
            shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
            customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
            order_id TEXT UNIQUE NOT NULL REFERENCES sales_orders(id) ON DELETE CASCADE,
            total_due_paise INTEGER NOT NULL CHECK (total_due_paise >= 0),
            collected_paise INTEGER NOT NULL DEFAULT 0 CHECK (collected_paise >= 0),
            remaining_paise INTEGER NOT NULL CHECK (remaining_paise >= 0),
            status TEXT NOT NULL DEFAULT 'DUE' CHECK (status IN ('DUE', 'PARTIAL', 'SETTLED')),
            created_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes'))
        );

        CREATE TABLE IF NOT EXISTS credit_payments (
            id TEXT PRIMARY KEY,
            credit_id TEXT NOT NULL REFERENCES customer_credits(id) ON DELETE CASCADE,
            shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
            amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
            payment_mode TEXT NOT NULL CHECK (payment_mode IN ('CASH', 'UPI')),
            collected_by TEXT NOT NULL REFERENCES users(id),
            note TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes'))
        );

        CREATE TABLE IF NOT EXISTS order_refunds (
            id TEXT PRIMARY KEY,
            order_id TEXT UNIQUE NOT NULL REFERENCES sales_orders(id) ON DELETE CASCADE,
            shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
            refund_paise INTEGER NOT NULL CHECK (refund_paise > 0),
            reason TEXT NOT NULL,
            restock_items INTEGER NOT NULL DEFAULT 1,
            refunded_by TEXT NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes'))
        );

        CREATE TABLE IF NOT EXISTS idempotency_keys (
            key_hash TEXT PRIMARY KEY,
            shop_id TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            status_code INTEGER NOT NULL,
            response_json TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes'))
        );

        CREATE TABLE IF NOT EXISTS payment_webhooks (
            event_id TEXT PRIMARY KEY,
            gateway_order_id TEXT,
            gateway_payment_id TEXT,
            event_type TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes'))
        );

        CREATE TABLE IF NOT EXISTS stock_alerts (
            id TEXT PRIMARY KEY,
            shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
            product_id TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
            product_name TEXT NOT NULL,
            observed_qty INTEGER NOT NULL,
            threshold INTEGER NOT NULL,
            is_resolved INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes'))
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id TEXT PRIMARY KEY,
            shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
            actor_id TEXT NOT NULL REFERENCES users(id),
            actor_name TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes'))
        );

        CREATE TABLE IF NOT EXISTS fmcg_master (
            barcode TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            category TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_products_shop ON products(shop_id);
        CREATE INDEX IF NOT EXISTS idx_orders_shop_date ON sales_orders(shop_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_orders_gateway ON sales_orders(gateway_order_id);
        CREATE INDEX IF NOT EXISTS idx_credits_shop ON customer_credits(shop_id, status);
        CREATE INDEX IF NOT EXISTS idx_movements_prod ON stock_movements(product_id, created_at);
        """)

        # Safe column migrations for existing DBs
        prod_cols = {r[1] for r in conn.execute("PRAGMA table_info(products)").fetchall()}
        for col, ddl in [
            ("reserved_qty", "ALTER TABLE products ADD COLUMN reserved_qty INTEGER NOT NULL DEFAULT 0"),
            ("cost_paise", "ALTER TABLE products ADD COLUMN cost_paise INTEGER NOT NULL DEFAULT 0"),
            ("selling_paise", "ALTER TABLE products ADD COLUMN selling_paise INTEGER NOT NULL DEFAULT 0"),
        ]:
            if col not in prod_cols:
                conn.execute(ddl)
        conn.execute("UPDATE products SET cost_paise = CAST(ROUND(cost_price * 100) AS INTEGER) WHERE cost_paise = 0 AND cost_price > 0")
        conn.execute("UPDATE products SET selling_paise = CAST(ROUND(selling_price * 100) AS INTEGER) WHERE selling_paise = 0 AND selling_price > 0")

        cust_cols = {r[1] for r in conn.execute("PRAGMA table_info(customers)").fetchall()}
        if "reserved_points" not in cust_cols:
            conn.execute("ALTER TABLE customers ADD COLUMN reserved_points REAL NOT NULL DEFAULT 0")
        if "total_spent_paise" not in cust_cols:
            conn.execute("ALTER TABLE customers ADD COLUMN total_spent_paise INTEGER NOT NULL DEFAULT 0")

        ord_cols = {r[1] for r in conn.execute("PRAGMA table_info(sales_orders)").fetchall()}
        for col, ddl in [
            ("tx_status", "ALTER TABLE sales_orders ADD COLUMN tx_status TEXT NOT NULL DEFAULT 'PAID'"),
            ("stock_deducted", "ALTER TABLE sales_orders ADD COLUMN stock_deducted INTEGER NOT NULL DEFAULT 0"),
            ("stock_restored", "ALTER TABLE sales_orders ADD COLUMN stock_restored INTEGER NOT NULL DEFAULT 0"),
            ("subtotal_paise", "ALTER TABLE sales_orders ADD COLUMN subtotal_paise INTEGER NOT NULL DEFAULT 0"),
            ("reward_discount_paise", "ALTER TABLE sales_orders ADD COLUMN reward_discount_paise INTEGER NOT NULL DEFAULT 0"),
            ("total_paise", "ALTER TABLE sales_orders ADD COLUMN total_paise INTEGER NOT NULL DEFAULT 0"),
            ("profit_paise", "ALTER TABLE sales_orders ADD COLUMN profit_paise INTEGER NOT NULL DEFAULT 0"),
            ("gateway_order_id", "ALTER TABLE sales_orders ADD COLUMN gateway_order_id TEXT"),
            ("gateway_payment_id", "ALTER TABLE sales_orders ADD COLUMN gateway_payment_id TEXT"),
        ]:
            if col not in ord_cols:
                conn.execute(ddl)

        # Seed India FMCG Master Catalog
        fmcg_items = [
            ("8901058851234", "Aashirvaad Shudh Chakki Atta 5kg", "Staples & Flour"),
            ("8901342001122", "Fortune Kachi Ghani Mustard Oil 1L", "Edible Oils"),
            ("8904043901015", "Tata Salt Vacuum Evaporated 1kg", "Salt & Sugar"),
            ("8901262150118", "Amul Pasteurised Butter 500g", "Dairy & Bakery"),
            ("8901030865432", "Surf Excel Quick Wash Detergent 1kg", "Home Care"),
            ("8901719110016", "Parle-G Original Gluco Biscuits 800g", "Biscuits & Snacks"),
            ("8901058000119", "Maggi 2-Minute Masala Noodles 560g", "Instant Food"),
            ("8901030701234", "Brooke Bond Red Label Tea 500g", "Beverages"),
            ("8901314010018", "Colgate Strong Teeth Toothpaste 200g", "Personal Care"),
            ("8901030612345", "Lifebuoy Total 10 Soap Bar 4x125g", "Personal Care"),
            ("8901491101837", "Lay's India's Magic Masala Chips 50g", "Biscuits & Snacks"),
            ("8901725123456", "India Gate Basmati Rice Classic 1kg", "Staples & Flour"),
        ]
        conn.executemany(
            "INSERT OR IGNORE INTO fmcg_master (barcode, name, category) VALUES (?, ?, ?)",
            fmcg_items,
        )

        # Seed Demo Shop ONLY in non-production environments
        allow_demo = (not IS_PRODUCTION) and (os.environ.get("RMIND_SEED_DEMO", "1") == "1")
        if allow_demo:
            existing_demo = conn.execute("SELECT id FROM shops WHERE shop_code = 'SHP-RITIK-1001'").fetchone()
            if not existing_demo:
                shop_id = str(uuid.uuid4())
                owner_id = str(uuid.uuid4())
                ctr_id = str(uuid.uuid4())
                inv_id = str(uuid.uuid4())

                conn.execute(
                    """INSERT INTO shops (id, shop_code, shop_name, owner_email, upi_vpa, upi_merchant_name, rewards_enabled, points_per_100, point_value_inr)
                       VALUES (?, 'SHP-RITIK-1001', 'Shri Krishna Kirana', 'ritik.demo@gmail.com', 'ritikstore@okicici', 'Shri Krishna Kirana', 1, 2.0, 1.0)""",
                    (shop_id,),
                )
                conn.execute(
                    """INSERT INTO users (id, shop_id, username, full_name, role, phone, password_hash, created_by)
                       VALUES (?, ?, 'SHP-RITIK-1001-OWNER', 'Ritik (Owner)', 'OWNER', '9876543210', ?, ?)""",
                    (owner_id, shop_id, hash_password("Owner@2026"), owner_id),
                )
                conn.execute(
                    """INSERT INTO users (id, shop_id, username, full_name, role, phone, password_hash, created_by)
                       VALUES (?, ?, 'SHP-RITIK-1001-CTR-01', 'Ramesh Counter', 'COUNTER', '9876500001', ?, ?)""",
                    (ctr_id, shop_id, hash_password("Counter@2026"), owner_id),
                )
                conn.execute(
                    """INSERT INTO users (id, shop_id, username, full_name, role, phone, password_hash, created_by)
                       VALUES (?, ?, 'SHP-RITIK-1001-INV-01', 'Mahesh Stock', 'INVENTORY', '9876500002', ?, ?)""",
                    (inv_id, shop_id, hash_password("Stock@2026"), owner_id),
                )

                demo_products = [
                    ("8901058851234", "Aashirvaad Shudh Chakki Atta 5kg", "Staples & Flour", 220.0, 265.0, 18, 3),
                    ("8901342001122", "Fortune Kachi Ghani Mustard Oil 1L", "Edible Oils", 132.0, 158.0, 2, 3),
                    ("8904043901015", "Tata Salt Vacuum Evaporated 1kg", "Salt & Sugar", 22.0, 28.0, 45, 5),
                    ("8901262150118", "Amul Pasteurised Butter 500g", "Dairy & Bakery", 245.0, 275.0, 3, 3),
                    ("8901030865432", "Surf Excel Quick Wash 1kg", "Home Care", 118.0, 140.0, 14, 3),
                    ("8901719110016", "Parle-G Gold Biscuits 800g", "Biscuits & Snacks", 78.0, 95.0, 25, 4),
                    ("8901058000119", "Maggi Masala Noodles 560g", "Instant Food", 92.0, 112.0, 2, 3),
                    ("8901030701234", "Red Label Tea 500g", "Beverages", 230.0, 280.0, 10, 3),
                    ("8901314010018", "Colgate Strong Teeth 200g", "Personal Care", 95.0, 120.0, 16, 3),
                    ("8901725123456", "India Gate Basmati Rice 1kg", "Staples & Flour", 112.0, 140.0, 22, 4),
                ]
                for bcode, pname, cat, cp, sp, qty, thr in demo_products:
                    pid = str(uuid.uuid4())
                    alert_sent = 1 if qty <= thr else 0
                    conn.execute(
                        """INSERT INTO products (id, shop_id, sku_barcode, name, category, cost_price, selling_price, cost_paise, selling_paise, stock_qty, reserved_qty, low_stock_threshold, alert_sent, added_by)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)""",
                        (pid, shop_id, bcode, pname, cat, cp, sp, to_paise(cp), to_paise(sp), qty, thr, alert_sent, inv_id),
                    )
                    conn.execute(
                        """INSERT INTO stock_movements (id, shop_id, product_id, movement_type, qty_delta, reference_id, actor_id, note)
                           VALUES (?, ?, ?, 'PURCHASE', ?, 'DEMO-SEED', ?, 'Initial demo stock')""",
                        (str(uuid.uuid4()), shop_id, pid, qty, inv_id),
                    )
                    if alert_sent:
                        conn.execute(
                            "INSERT INTO stock_alerts (id, shop_id, product_id, product_name, observed_qty, threshold) VALUES (?, ?, ?, ?, ?, ?)",
                            (str(uuid.uuid4()), shop_id, pid, pname, qty, thr),
                        )

                cust_id = str(uuid.uuid4())
                conn.execute(
                    """INSERT INTO customers (id, shop_id, phone, name, points_balance, reserved_points, total_spent, total_spent_paise)
                       VALUES (?, ?, '9988776655', 'Ankit Tiwari', 24.0, 0.0, 1200.0, 120000)""",
                    (cust_id, shop_id),
                )
                conn.execute(
                    """INSERT INTO points_ledger (id, shop_id, customer_id, order_id, entry_type, points_delta, note)
                       VALUES (?, ?, ?, NULL, 'EARN', 24.0, 'Demo initial reward balance')""",
                    (str(uuid.uuid4()), shop_id, cust_id),
                )

                for i, (days_ago, amt, prof, method) in enumerate([(0, 1240.0, 248.0, "UPI"), (1, 2150.0, 410.0, "CASH"), (3, 1890.0, 355.0, "UPI"), (6, 3120.0, 590.0, "CASH")], start=1):
                    oid = str(uuid.uuid4())
                    bnum = next_bill_number(conn, shop_id)
                    conn.execute(
                        f"""INSERT INTO sales_orders (id, shop_id, bill_number, billed_by, customer_id, subtotal, reward_discount, total_amount, total_profit, subtotal_paise, reward_discount_paise, total_paise, profit_paise, points_earned, payment_method, payment_status, tx_status, stock_deducted, upi_txn_ref, created_at)
                           VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, 0, ?, ?, 12.0, ?, 'PAID', 'PAID', 1, ?, datetime('now', '+5 hours', '+30 minutes', '-{days_ago} days'))""",
                        (oid, shop_id, bnum, ctr_id, cust_id, amt, amt, prof, to_paise(amt), to_paise(amt), to_paise(prof), method, f"DEMO{1000+i}"),
                    )
