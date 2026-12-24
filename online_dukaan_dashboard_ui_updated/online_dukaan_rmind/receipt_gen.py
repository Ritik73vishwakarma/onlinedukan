import io
from PIL import Image, ImageDraw, ImageFont


def _load_font(size: int, bold: bool = False):
    candidates = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    ]
    for path in candidates:
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    return ImageFont.load_default()


def generate_receipt_png(order: dict, items: list, shop: dict, customer: dict | None = None) -> bytes:
    """
    Generate a crisp, thermal-style PNG receipt ready to print or share directly on WhatsApp.
    """
    width = 540
    row_h = 30
    base_h = 430 + (len(items) * row_h) + (85 if customer else 0)
    img = Image.new("RGB", (width, base_h), "#ffffff")
    draw = ImageDraw.Draw(img)

    f_brand = _load_font(22, bold=True)
    f_sub = _load_font(13, bold=False)
    f_bold = _load_font(15, bold=True)
    f_reg = _load_font(14, bold=False)
    f_sm = _load_font(12, bold=False)

    # Top Brand Banner
    draw.rectangle([0, 0, width, 74], fill="#0f3d5e")
    draw.text((24, 14), shop.get("shop_name", "Online Dukaan"), fill="#ffffff", font=f_brand)
    draw.text((24, 44), "Powered by Rmind • Online Dukaan", fill="#cbd5e1", font=f_sm)

    y = 92
    draw.text((24, y), f"Bill No: {order['bill_number']}", fill="#111827", font=f_bold)
    draw.text((310, y), f"Mode: {order['payment_method']}", fill="#0f766e", font=f_bold)
    y += 24
    draw.text((24, y), f"Date: {order['created_at'][:16]}", fill="#4b5563", font=f_sm)
    if order.get("upi_txn_ref"):
        draw.text((310, y), f"Ref: {order['upi_txn_ref'][-12:]}", fill="#4b5563", font=f_sm)
    y += 24

    draw.line([(24, y), (width - 24, y)], fill="#cbd5e1", width=2)
    y += 12

    # Table Header
    draw.text((24, y), "Item", fill="#0f3d5e", font=f_bold)
    draw.text((295, y), "Qty", fill="#0f3d5e", font=f_bold)
    draw.text((360, y), "Rate", fill="#0f3d5e", font=f_bold)
    draw.text((445, y), "Amt", fill="#0f3d5e", font=f_bold)
    y += 24
    draw.line([(24, y), (width - 24, y)], fill="#e2e8f0", width=1)
    y += 10

    for it in items:
        name = it["product_name"][:26]
        qty = str(it["quantity"])
        rate = f"₹{it['selling_price_at_sale']:.0f}"
        amt = f"₹{it['selling_price_at_sale'] * it['quantity']:.2f}"
        draw.text((24, y), name, fill="#1f2937", font=f_reg)
        draw.text((302, y), qty, fill="#1f2937", font=f_reg)
        draw.text((356, y), rate, fill="#1f2937", font=f_reg)
        draw.text((440, y), amt, fill="#111827", font=f_bold)
        y += row_h

    y += 6
    draw.line([(24, y), (width - 24, y)], fill="#cbd5e1", width=2)
    y += 14

    if order.get("reward_discount", 0) > 0:
        draw.text((24, y), "Subtotal:", fill="#4b5563", font=f_reg)
        draw.text((425, y), f"₹{order['subtotal']:.2f}", fill="#4b5563", font=f_reg)
        y += 22
        draw.text((24, y), "Reward Points Discount:", fill="#0f766e", font=f_reg)
        draw.text((425, y), f"-₹{order['reward_discount']:.2f}", fill="#0f766e", font=f_bold)
        y += 24

    draw.text((24, y), "GRAND TOTAL", fill="#0f3d5e", font=f_brand)
    draw.text((405, y), f"₹{order['total_amount']:.2f}", fill="#0f3d5e", font=f_brand)
    y += 38

    if customer:
        draw.rectangle([24, y, width - 24, y + 66], fill="#f0fdfa", outline="#0f766e", width=1)
        draw.text((36, y + 10), f"Customer: {customer['name']} ({customer['phone']})", fill="#0f3d5e", font=f_bold)
        draw.text(
            (36, y + 36),
            f"Points Earned: +{order.get('points_earned', 0):.1f}  |  Total Balance: {customer['points_balance']:.1f} pts",
            fill="#0f766e",
            font=f_reg,
        )
        y += 80

    y += 10
    draw.text((24, y), "Thank you for shopping with us! Visit again.", fill="#4b5563", font=f_sub)
    draw.text((24, y + 20), f"Shop ID: {shop.get('shop_code', '')}  |  UPI: {shop.get('upi_vpa', '')}", fill="#6b7280", font=f_sm)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
