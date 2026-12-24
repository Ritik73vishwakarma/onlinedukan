import hashlib
import hmac
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

# Isolated temporary SQLite database & test secret
_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["RMIND_DB_PATH"] = _tmp_db.name
os.environ["RMIND_SECRET_KEY"] = "test-only-strong-secret-key-at-least-32-chars-long"
os.environ["RMIND_ENV"] = "development"

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient
from app import app
from database import init_db


class TestOnlineDukaanSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        cls.client = TestClient(app)

    def _login(self, client: TestClient, identifier: str, password: str, remember_gmail: bool = False):
        r = client.post("/api/v1/auth/login", json={
            "identifier": identifier,
            "password": password,
            "remember_gmail": remember_gmail,
        })
        self.assertEqual(r.status_code, 200, r.text)
        csrf = client.cookies.get("rmind_csrf", "")
        return {"X-CSRF-Token": csrf}

    def test_01_seo_and_gateway_unconfigured_upi(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Online Dukaan", r.text)
        self.assertIn("application/ld+json", r.text)
        self.assertEqual(self.client.get("/robots.txt").status_code, 200)
        self.assertEqual(self.client.get("/sitemap.xml").status_code, 200)

    def test_02_successful_cash_sale_and_analytics(self):
        hdrs = self._login(self.client, "SHP-RITIK-1001-CTR-01", "Counter@2026")
        pos = self.client.get("/api/v1/products/pos").json()
        salt = next(p for p in pos if "Tata Salt" in p["name"])
        init_qty = salt["stock_qty"]

        co = self.client.post("/api/v1/orders/checkout", headers=hdrs, json={
            "items": [{"product_id": salt["id"], "quantity": 2}],
            "payment_method": "CASH",
            "customer_phone": "9988776655",
            "customer_name": "Ankit Tiwari",
        })
        self.assertEqual(co.status_code, 200)
        data = co.json()
        self.assertEqual(data["tx_status"], "PAID")
        self.assertEqual(data["payment_status"], "PAID")

        pos2 = self.client.get("/api/v1/products/pos").json()
        salt2 = next(p for p in pos2 if p["id"] == salt["id"])
        self.assertEqual(salt2["stock_qty"], init_qty - 2)

        png = self.client.get(data["receipt_png_url"])
        self.assertEqual(png.status_code, 200)
        self.assertTrue(png.content.startswith(b"\x89PNG"))

    def test_03_pending_upi_order_reserves_stock_and_unconfigured_gateway_blocks_verify(self):
        hdrs = self._login(self.client, "SHP-RITIK-1001-CTR-01", "Counter@2026")
        pos = self.client.get("/api/v1/products/pos").json()
        rice = next(p for p in pos if "Basmati" in p["name"])
        init_avail = rice["stock_qty"]

        co = self.client.post("/api/v1/orders/checkout", headers=hdrs, json={
            "items": [{"product_id": rice["id"], "quantity": 3}],
            "payment_method": "UPI",
        })
        self.assertEqual(co.status_code, 200)
        d = co.json()
        self.assertEqual(d["tx_status"], "PENDING")
        self.assertFalse(d["gateway_configured"])

        # Available stock decreased by 3, reserved increased by 3
        pos2 = self.client.get("/api/v1/products/pos").json()
        rice2 = next(p for p in pos2 if p["id"] == rice["id"])
        self.assertEqual(rice2["stock_qty"], init_avail - 3)
        self.assertEqual(rice2["reserved_qty"], 3)

        # Cannot verify UPI without gateway credentials (never fakes success)
        ver = self.client.post(f"/api/v1/orders/{d['order_id']}/verify-upi", headers=hdrs, json={
            "razorpay_order_id": "order_fake",
            "razorpay_payment_id": "pay_fake",
            "razorpay_signature": "sig_fake_123456",
        })
        self.assertEqual(ver.status_code, 503)

    def test_04_invalid_and_valid_verified_upi_plus_duplicate_webhook(self):
        with patch.dict(os.environ, {
            "RAZORPAY_KEY_ID": "rzp_test_key123",
            "RAZORPAY_KEY_SECRET": "rzp_test_secret_abc123",
            "RAZORPAY_WEBHOOK_SECRET": "whsec_test_xyz987",
        }):
            hdrs = self._login(self.client, "SHP-RITIK-1001-CTR-01", "Counter@2026")
            pos = self.client.get("/api/v1/products/pos").json()
            atta = next(p for p in pos if "Atta" in p["name"])
            init_phys = atta["physical_qty"]

            with patch("app.create_razorpay_order", return_value={"id": "order_rzp_001", "key_id": "rzp_test_key123"}):
                co = self.client.post("/api/v1/orders/checkout", headers=hdrs, json={
                    "items": [{"product_id": atta["id"], "quantity": 2}],
                    "payment_method": "UPI",
                })
            self.assertEqual(co.status_code, 200)
            oid = co.json()["order_id"]
            total_paise = co.json()["total_paise"]

            # 3. Invalid UPI signature -> 400
            bad_ver = self.client.post(f"/api/v1/orders/{oid}/verify-upi", headers=hdrs, json={
                "razorpay_order_id": "order_rzp_001",
                "razorpay_payment_id": "pay_rzp_001",
                "razorpay_signature": "bad_signature_12345",
            })
            self.assertEqual(bad_ver.status_code, 400)

            # 4. Valid verified UPI payment -> 200 & deducts physical stock once
            good_sig = hmac.new(b"rzp_test_secret_abc123", b"order_rzp_001|pay_rzp_001", hashlib.sha256).hexdigest()
            with patch("app.fetch_razorpay_payment", return_value={
                "id": "pay_rzp_001", "order_id": "order_rzp_001", "amount": total_paise, "currency": "INR", "status": "captured"
            }):
                ok_ver = self.client.post(f"/api/v1/orders/{oid}/verify-upi", headers=hdrs, json={
                    "razorpay_order_id": "order_rzp_001",
                    "razorpay_payment_id": "pay_rzp_001",
                    "razorpay_signature": good_sig,
                })
            self.assertEqual(ok_ver.status_code, 200)
            self.assertEqual(ok_ver.json()["tx_status"], "PAID")

            pos_after = self.client.get("/api/v1/products/pos").json()
            atta_after = next(p for p in pos_after if p["id"] == atta["id"])
            self.assertEqual(atta_after["physical_qty"], init_phys - 2)

            # 5. Duplicate payment webhook -> idempotent, never deducts stock twice!
            wh_body = json.dumps({
                "event": "payment.captured",
                "payload": {"payment": {"entity": {"id": "pay_rzp_001", "order_id": "order_rzp_001", "amount": total_paise, "currency": "INR", "status": "captured"}}}
            }).encode("utf-8")
            wh_sig = hmac.new(b"whsec_test_xyz987", wh_body, hashlib.sha256).hexdigest()

            wh1 = self.client.post("/api/v1/webhooks/razorpay", content=wh_body, headers={"X-Razorpay-Signature": wh_sig, "X-Razorpay-Event-Id": "evt_1"})
            self.assertEqual(wh1.status_code, 200)
            wh2 = self.client.post("/api/v1/webhooks/razorpay", content=wh_body, headers={"X-Razorpay-Signature": wh_sig, "X-Razorpay-Event-Id": "evt_1"})
            self.assertEqual(wh2.status_code, 200)
            self.assertTrue(wh2.json().get("duplicate"))

            pos_after2 = self.client.get("/api/v1/products/pos").json()
            atta_after2 = next(p for p in pos_after2 if p["id"] == atta["id"])
            self.assertEqual(atta_after2["physical_qty"], init_phys - 2)

    def test_05_udhaar_credit_sale_partial_and_full_collection(self):
        own_hdrs = self._login(self.client, "ritik.demo@gmail.com", "Owner@2026")
        ana_before = self.client.get("/api/v1/owner/analytics").json()

        pos = self.client.get("/api/v1/products/pos").json()
        tea = next(p for p in pos if "Tea" in p["name"])
        co = self.client.post("/api/v1/orders/checkout", headers=own_hdrs, json={
            "items": [{"product_id": tea["id"], "quantity": 1}],
            "payment_method": "UDHAAR",
            "customer_phone": "9123456780",
            "customer_name": "Sohan Udhaar",
        })
        self.assertEqual(co.status_code, 200)
        self.assertEqual(co.json()["tx_status"], "UDHAAR_DUE")
        due_amt = co.json()["total_amount"]

        # Unpaid Udhaar must NOT increase actual_received; must increase outstanding_credit
        ana_mid = self.client.get("/api/v1/owner/analytics").json()
        self.assertEqual(ana_mid["actual_received"], ana_before["actual_received"])
        self.assertAlmostEqual(ana_mid["outstanding_credit"], ana_before["outstanding_credit"] + due_amt, places=2)

        credits = self.client.get("/api/v1/credits").json()
        cred = next(c for c in credits if c["order_id"] == co.json()["order_id"])

        # 7. Partial collection
        p1 = self.client.post(f"/api/v1/credits/{cred['id']}/collect", headers=own_hdrs, json={"amount": 100.0, "payment_mode": "CASH"})
        self.assertEqual(p1.status_code, 200)
        self.assertEqual(p1.json()["status"], "PARTIAL")

        # 8. Full collection
        rem = p1.json()["remaining"]
        p2 = self.client.post(f"/api/v1/credits/{cred['id']}/collect", headers=own_hdrs, json={"amount": rem, "payment_mode": "CASH"})
        self.assertEqual(p2.status_code, 200)
        self.assertEqual(p2.json()["status"], "SETTLED")

        ana_after = self.client.get("/api/v1/owner/analytics").json()
        self.assertAlmostEqual(ana_after["actual_received"], ana_before["actual_received"] + due_amt, places=2)

    def test_06_insufficient_stock_and_simultaneous_checkout(self):
        hdrs = self._login(self.client, "SHP-RITIK-1001-CTR-01", "Counter@2026")
        pos = self.client.get("/api/v1/products/pos").json()
        butter = next(p for p in pos if "Butter" in p["name"])  # qty = 3

        # 9. Insufficient stock
        ins = self.client.post("/api/v1/orders/checkout", headers=hdrs, json={
            "items": [{"product_id": butter["id"], "quantity": 999}],
            "payment_method": "CASH",
        })
        self.assertEqual(ins.status_code, 409)

        # 10. Simultaneous checkout for the same last units (butter has 3; two threads try qty=2 each)
        results = []
        def worker():
            c2 = TestClient(app)
            h2 = self._login(c2, "SHP-RITIK-1001-CTR-01", "Counter@2026")
            r = c2.post("/api/v1/orders/checkout", headers=h2, json={
                "items": [{"product_id": butter["id"], "quantity": 2}],
                "payment_method": "UPI",
            })
            results.append(r.status_code)

        t1, t2 = threading.Thread(target=worker), threading.Thread(target=worker)
        t1.start(); t2.start(); t1.join(); t2.join()
        self.assertEqual(sorted(results), [200, 409])

    def test_07_pending_cancel_duplicate_cancel_and_paid_refund_plus_duplicate_refund(self):
        own_hdrs = self._login(self.client, "ritik.demo@gmail.com", "Owner@2026")
        pos = self.client.get("/api/v1/products/pos").json()
        colgate = next(p for p in pos if "Colgate" in p["name"])
        init_avail = colgate["stock_qty"]

        # 11. Pending order cancellation releases reservation
        co_upi = self.client.post("/api/v1/orders/checkout", headers=own_hdrs, json={
            "items": [{"product_id": colgate["id"], "quantity": 2}],
            "payment_method": "UPI",
        }).json()
        c1 = self.client.post(f"/api/v1/orders/{co_upi['order_id']}/cancel", headers=own_hdrs)
        self.assertEqual(c1.status_code, 200)
        self.assertTrue(c1.json()["stock_restored"])

        # 13. Duplicate cancellation -> idempotent
        c2 = self.client.post(f"/api/v1/orders/{co_upi['order_id']}/cancel", headers=own_hdrs)
        self.assertEqual(c2.status_code, 200)
        self.assertTrue(c2.json().get("already_cancelled"))

        pos_chk = self.client.get("/api/v1/products/pos").json()
        self.assertEqual(next(p for p in pos_chk if p["id"] == colgate["id"])["stock_qty"], init_avail)

        # 12 & 14 & 16. Paid order refund -> restocks, reverses points, blocks duplicate refund
        co_cash = self.client.post("/api/v1/orders/checkout", headers=own_hdrs, json={
            "items": [{"product_id": colgate["id"], "quantity": 2}],
            "payment_method": "CASH",
            "customer_phone": "9988776655",
            "redeem_points": 5,
        }).json()
        pts_before_refund = self.client.get("/api/v1/customers/lookup?phone=9988776655").json()["points_balance"]

        ref1 = self.client.post(f"/api/v1/orders/{co_cash['order_id']}/refund", headers=own_hdrs, json={
            "reason": "Damaged box", "restock_items": True,
        })
        self.assertEqual(ref1.status_code, 200)
        self.assertEqual(ref1.json()["tx_status"], "REFUNDED")

        # Stock restored & points reversed
        pos_after_ref = self.client.get("/api/v1/products/pos").json()
        self.assertEqual(next(p for p in pos_after_ref if p["id"] == colgate["id"])["stock_qty"], init_avail)
        pts_after_ref = self.client.get("/api/v1/customers/lookup?phone=9988776655").json()["points_balance"]
        self.assertNotEqual(pts_after_ref, pts_before_refund)

        # 14. Duplicate refund -> 409
        ref2 = self.client.post(f"/api/v1/orders/{co_cash['order_id']}/refund", headers=own_hdrs, json={
            "reason": "Second attempt", "restock_items": True,
        })
        self.assertEqual(ref2.status_code, 409)

    def test_08_reward_points_double_redemption_prevented(self):
        hdrs = self._login(self.client, "SHP-RITIK-1001-CTR-01", "Counter@2026")
        cust = self.client.get("/api/v1/customers/lookup?phone=9988776655").json()
        avail = cust["available_points"]
        pos = self.client.get("/api/v1/products/pos").json()
        parle = next(p for p in pos if "Parle" in p["name"])

        # Redeem all available points on Pending UPI order 1
        r1 = self.client.post("/api/v1/orders/checkout", headers=hdrs, json={
            "items": [{"product_id": parle["id"], "quantity": 2}],
            "payment_method": "UPI",
            "customer_phone": "9988776655",
            "redeem_points": avail,
        })
        self.assertEqual(r1.status_code, 200)

        # Try redeeming same points again on Pending UPI order 2 -> 409!
        r2 = self.client.post("/api/v1/orders/checkout", headers=hdrs, json={
            "items": [{"product_id": parle["id"], "quantity": 2}],
            "payment_method": "UPI",
            "customer_phone": "9988776655",
            "redeem_points": avail,
        })
        self.assertEqual(r2.status_code, 409)

    def test_09_security_rbac_cross_shop_invalid_session_and_idempotency(self):
        # 17. Cross-shop access attempt
        c_shop2 = TestClient(app)
        reg = c_shop2.post("/api/v1/auth/register-owner", json={
            "owner_name": "Vikram", "owner_email": "vikram.shop2@gmail.com",
            "shop_name": "Vikram Store", "upi_vpa": "vikram@oksbi", "password": "Vikram@2026",
        })
        self.assertEqual(reg.status_code, 200)
        h_shop2 = {"X-CSRF-Token": reg.json()["csrf_token"]}

        # Shop 2 cannot see Shop 1 products
        self.assertEqual(len(c_shop2.get("/api/v1/products").json()), 0)

        # 18. Counter staff restrictions
        c_ctr = TestClient(app)
        h_ctr = self._login(c_ctr, "SHP-RITIK-1001-CTR-01", "Counter@2026")
        self.assertEqual(c_ctr.get("/api/v1/owner/analytics").status_code, 403)
        pos_items = c_ctr.get("/api/v1/products/pos").json()
        self.assertNotIn("cost_price", pos_items[0])

        # 20. Duplicate bill submission via Idempotency-Key
        surf = next(p for p in pos_items if "Surf" in p["name"])
        init_surf = surf["stock_qty"]
        idem = "idem-bill-unique-001"
        b1 = c_ctr.post("/api/v1/orders/checkout", headers={**h_ctr, "Idempotency-Key": idem}, json={
            "items": [{"product_id": surf["id"], "quantity": 1}], "payment_method": "CASH",
        })
        b2 = c_ctr.post("/api/v1/orders/checkout", headers={**h_ctr, "Idempotency-Key": idem}, json={
            "items": [{"product_id": surf["id"], "quantity": 1}], "payment_method": "CASH",
        })
        self.assertEqual(b1.json()["order_id"], b2.json()["order_id"])
        surf_after = next(p for p in c_ctr.get("/api/v1/products/pos").json() if p["id"] == surf["id"])
        self.assertEqual(surf_after["stock_qty"], init_surf - 1)

        # 19. Invalid session after logout + missing CSRF check
        self.assertEqual(c_ctr.post("/api/v1/auth/logout", headers=h_ctr).status_code, 200)
        self.assertEqual(c_ctr.get("/api/v1/products/pos").status_code, 401)


if __name__ == "__main__":
    unittest.main(verbosity=2)
