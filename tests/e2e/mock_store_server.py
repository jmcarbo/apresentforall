"""
Local Boutique Product Store Server for URL Auto-Extraction E2E Tests.

Serves 6 realistic HTML product pages exercising every metadata + price extraction path:
  1. /products/ceramic-pour-over    -> OpenGraph + JSON-LD Product (price 68.00 EUR) + PNG artwork
  2. /products/merino-throw-blanket -> OpenGraph product:price:amount (price 95.00 EUR) + PNG artwork
  3. /products/mechanical-keyboard  -> JSON-LD Product (price 145.00 EUR) + PNG artwork
  4. /products/botanical-print-book -> Standard <title> + <meta name="description">, NO price (monogram & unpriced test)
  5. /products/wooden-train-set     -> JSON-LD Product (price 42.50 EUR) + wooden toy PNG artwork (child Leo)
  6. /products/board-game-bundle    -> OpenGraph product:price:amount (price 55.00 EUR) + tabletop PNG artwork (shared family gift)

Also generates crisp warm-editorial PNG illustrations using Pillow (in memory)
matching A Present For All's Warm Editorial Paper & Craft palette.
"""

from __future__ import annotations

import html
import io
import json
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from PIL import Image, ImageDraw, ImageFont


def _load_font(size: int, serif: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = (
        [
            "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSerif-Bold.ttf",
        ]
        if serif
        else [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        ]
    )
    for path in candidates:
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    return ImageFont.load_default()


def _make_ceramic_pour_over_png() -> bytes:
    """Warm editorial illustration of a matte cream ceramic pour-over coffee carafe & dripper."""
    w, h = 800, 560
    img = Image.new("RGB", (w, h), "#F5EFE6")
    draw = ImageDraw.Draw(img)

    # Soft linen background panels & studio shadow
    draw.rectangle([0, 390, w, h], fill="#EAE0D1")
    draw.ellipse([180, 385, 620, 445], fill="#DDD1BE")

    # Warm terracotta sun accent circle
    draw.ellipse([520, 56, 704, 240], fill="#FCEEE9", outline="#EAC0B0", width=3)

    # Ceramic carafe body
    draw.polygon([(310, 240), (490, 240), (530, 410), (270, 410)], fill="#FFFFFF", outline="#C9BCAA", width=4)
    draw.rounded_rectangle([268, 394, 532, 422], radius=14, fill="#FFFFFF", outline="#C9BCAA", width=4)
    # Coffee inside carafe (rich espresso glow band)
    draw.polygon([(292, 330), (508, 330), (522, 404), (278, 404)], fill="#6F3E28")
    draw.rectangle([294, 326, 506, 338], fill="#8E5438")

    # Carafe wooden handle
    draw.arc([470, 260, 585, 385], start=-85, end=85, fill="#9A5B32", width=18)

    # Ceramic dripper cone on top
    draw.polygon([(275, 130), (525, 130), (450, 246), (350, 246)], fill="#FAF7F2", outline="#B8421B", width=5)
    draw.rounded_rectangle([326, 232, 474, 254], radius=10, fill="#B8421B")

    # Ribbed ceramic lines on dripper
    for x_top, x_bot in [(320, 368), (360, 386), (400, 400), (440, 414), (480, 432)]:
        draw.line([(x_top, 146), (x_bot, 224)], fill="#E0D4C3", width=3)

    # Rising steam wisps
    for sx in (365, 400, 435):
        draw.arc([sx - 12, 62, sx + 12, 118], start=120, end=310, fill="#B8421B", width=4)

    # Small ceramic espresso cup beside carafe
    draw.rounded_rectangle([140, 342, 238, 416], radius=18, fill="#FFFFFF", outline="#B8421B", width=4)
    draw.arc([110, 355, 152, 402], start=90, end=270, fill="#B8421B", width=6)

    # Editorial corner caption badge
    font_sm = _load_font(20, serif=False)
    draw.rounded_rectangle([36, 36, 248, 76], radius=20, fill="#FFFFFF", outline="#E6DFD3", width=2)
    draw.text((56, 45), "HEARTH & KILN", fill="#59524B", font=font_sm)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_merino_throw_png() -> bytes:
    """Warm editorial illustration of a folded sage & cream herringbone merino wool throw blanket."""
    w, h = 800, 560
    img = Image.new("RGB", (w, h), "#F4F1EA")
    draw = ImageDraw.Draw(img)

    # Studio backdrop & soft surface
    draw.rectangle([0, 400, w, h], fill="#E8E2D5")
    draw.ellipse([130, 395, 670, 465], fill="#D8D0C0")

    # Decorative sage botanical circle
    draw.ellipse([70, 60, 230, 220], fill="#EAF4EE", outline="#BFE0CD", width=3)

    # Folded blanket layers (3 lush stacked folds)
    draw.rounded_rectangle([170, 300, 620, 420], radius=34, fill="#246342", outline="#1B4D33", width=4)
    draw.rounded_rectangle([195, 220, 635, 336], radius=34, fill="#357A54", outline="#1B4D33", width=4)
    draw.rounded_rectangle([175, 138, 605, 252], radius=34, fill="#4A8D67", outline="#246342", width=4)

    # Cream woven stripes & herringbone accents on top fold
    for y in (168, 198, 226):
        draw.line([(205, y), (575, y)], fill="#FAF7F2", width=5)
    for x in range(220, 560, 36):
        draw.line([(x, 152), (x + 16, 168)], fill="#D7EBDF", width=3)
        draw.line([(x + 16, 168), (x + 32, 152)], fill="#D7EBDF", width=3)
        draw.line([(x, 206), (x + 16, 222)], fill="#D7EBDF", width=3)
        draw.line([(x + 16, 222), (x + 32, 206)], fill="#D7EBDF", width=3)

    # Woven cream fringe tassels on left
    for fy in range(156, 408, 18):
        draw.line([(125, fy), (176, fy)], fill="#DFD5C3", width=5)
        draw.ellipse([118, fy - 4, 128, fy + 4], fill="#C9BCAA")

    # Leather craft band label
    draw.rounded_rectangle([340, 134, 456, 256], radius=8, fill="#B8421B", outline="#8F3113", width=3)
    font_xs = _load_font(18, serif=True)
    draw.text((358, 182), "100%\nMERINO", fill="#FAF7F2", font=font_xs)

    font_sm = _load_font(20, serif=False)
    draw.rounded_rectangle([520, 36, 760, 76], radius=20, fill="#FFFFFF", outline="#E6DFD3", width=2)
    draw.text((542, 45), "LOOM & MEADOW", fill="#246342", font=font_sm)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_mechanical_keyboard_png() -> bytes:
    """Warm editorial illustration of a 75% walnut-framed tactile mechanical keyboard."""
    w, h = 800, 560
    img = Image.new("RGB", (w, h), "#F6F1E9")
    draw = ImageDraw.Draw(img)

    # Desk surface & subtle shadow
    draw.rectangle([0, 395, w, h], fill="#EAE1D3")
    draw.rounded_rectangle([104, 168, 704, 412], radius=26, fill="#D5C8B5")

    # Walnut wooden outer chassis
    draw.rounded_rectangle([94, 152, 694, 396], radius=24, fill="#6B442A", outline="#4A2D1A", width=5)
    # Recessed dark plate
    draw.rounded_rectangle([118, 174, 670, 374], radius=14, fill="#2A2420")

    rows = [
        [("#B8421B", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#E6DFD3", 1), ("#E6DFD3", 1), ("#E6DFD3", 1), ("#E6DFD3", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#2C436E", 1)],
        [("#E6DFD3", 1.3), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#E6DFD3", 1.7)],
        [("#E6DFD3", 1.6), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#B8421B", 2.4)],
        [("#E6DFD3", 2.1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#FAF7F2", 1), ("#E6DFD3", 1.9), ("#246342", 1)],
        [("#2C436E", 1.4), ("#E6DFD3", 1.2), ("#E6DFD3", 1.2), ("#246342", 5.6), ("#E6DFD3", 1.2), ("#2C436E", 1.2), ("#246342", 1.2), ("#246342", 1)],
    ]

    unit_w = 38
    gap = 4
    y = 186
    for row in rows:
        x = 128
        for color, mult in row:
            kw = int(unit_w * mult + gap * (mult - 1))
            draw.rounded_rectangle([x, y, x + kw - gap, y + 32], radius=6, fill=color, outline="#3B332E", width=1)
            x += kw
        y += 37

    # Coiled braided USB-C cable accent at top
    draw.line([(394, 152), (394, 108)], fill="#2C436E", width=8)
    for cx in range(410, 560, 14):
        draw.ellipse([cx - 6, 94, cx + 6, 122], outline="#2C436E", width=5)

    font_sm = _load_font(20, serif=False)
    draw.rounded_rectangle([36, 36, 266, 76], radius=20, fill="#FFFFFF", outline="#E6DFD3", width=2)
    draw.text((54, 45), "KEYCRAFT ATELIER", fill="#2C436E", font=font_sm)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_wooden_train_set_png() -> bytes:
    """Warm editorial illustration of a Nordic beechwood train set with painted wooden cargo blocks."""
    w, h = 800, 560
    img = Image.new("RGB", (w, h), "#F8F3EA")
    draw = ImageDraw.Draw(img)

    # Soft playroom floor & curved wooden rail backdrop
    draw.rectangle([0, 396, w, h], fill="#ECE2D3")
    draw.ellipse([88, 390, 712, 464], fill="#DFD3C0")

    # Warm sky sun & stylized paper clouds
    draw.ellipse([590, 52, 720, 182], fill="#FDF3E3", outline="#EED0A2", width=3)
    draw.rounded_rectangle([120, 118, 250, 154], radius=18, fill="#FFFFFF", outline="#E6DFD3", width=2)
    draw.rounded_rectangle([156, 98, 224, 134], radius=16, fill="#FFFFFF", outline="#E6DFD3", width=2)

    # Beechwood track bar with dovetail notches
    draw.rounded_rectangle([94, 386, 706, 412], radius=10, fill="#D8B384", outline="#9A7144", width=4)
    for tx in range(132, 680, 48):
        draw.line([(tx, 392), (tx, 406)], fill="#B88E5B", width=3)

    # Coupling magnets between locomotive and cars
    draw.rectangle([344, 344, 382, 358], fill="#59524B")
    draw.rectangle([534, 344, 568, 358], fill="#59524B")

    # Locomotive (left) — beechwood chassis + terracotta cab + indigo boiler
    draw.rounded_rectangle([136, 332, 348, 368], radius=8, fill="#E3C193", outline="#9A7144", width=4)
    # Boiler cylinder
    draw.rounded_rectangle([156, 250, 266, 336], radius=16, fill="#2C436E", outline="#1F3152", width=4)
    # Wooden chimney + steam puff
    draw.rounded_rectangle([176, 200, 210, 254], radius=6, fill="#D8B384", outline="#9A7144", width=4)
    draw.rounded_rectangle([168, 190, 218, 208], radius=6, fill="#B8421B", outline="#8C3112", width=3)
    draw.ellipse([186, 146, 222, 180], fill="#FFFFFF", outline="#D4C9B8", width=2)
    draw.ellipse([214, 126, 258, 166], fill="#FFFFFF", outline="#D4C9B8", width=2)
    # Cab
    draw.rounded_rectangle([258, 212, 340, 336], radius=10, fill="#B8421B", outline="#8C3112", width=4)
    draw.rounded_rectangle([274, 232, 324, 276], radius=6, fill="#FAF7F2", outline="#8C3112", width=3)
    draw.rounded_rectangle([248, 198, 352, 218], radius=8, fill="#E3C193", outline="#9A7144", width=4)

    # Cargo car #1 (center) — beechwood flatbed carrying sage & amber blocks
    draw.rounded_rectangle([380, 332, 536, 368], radius=8, fill="#E3C193", outline="#9A7144", width=4)
    draw.rounded_rectangle([392, 272, 456, 332], radius=8, fill="#246342", outline="#1B4D33", width=4)
    draw.rounded_rectangle([460, 286, 524, 332], radius=8, fill="#D98A2B", outline="#8A4B08", width=4)
    draw.polygon([(402, 272), (426, 228), (450, 272)], fill="#B8421B", outline="#8C3112", width=4)

    # Cargo car #2 (right) — sage caboose with birch logs
    draw.rounded_rectangle([566, 332, 682, 368], radius=8, fill="#E3C193", outline="#9A7144", width=4)
    draw.rounded_rectangle([578, 266, 670, 332], radius=12, fill="#357A54", outline="#1B4D33", width=4)
    draw.ellipse([594, 282, 622, 310], fill="#FAF7F2", outline="#1B4D33", width=3)
    draw.ellipse([628, 282, 656, 310], fill="#FAF7F2", outline="#1B4D33", width=3)

    # Turned wooden wheels with brass hubs
    for wx in (176, 234, 308, 416, 498, 598, 652):
        draw.ellipse([wx - 24, 348, wx + 24, 396], fill="#59412C", outline="#3A281A", width=4)
        draw.ellipse([wx - 11, 361, wx + 11, 383], fill="#E3C193", outline="#9A7144", width=3)

    font_sm = _load_font(20, serif=False)
    draw.rounded_rectangle([36, 36, 278, 76], radius=20, fill="#FFFFFF", outline="#E6DFD3", width=2)
    draw.text((54, 45), "NORDIC PLAYROOM", fill="#B8421B", font=font_sm)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_board_game_bundle_png() -> bytes:
    """Warm editorial illustration of a stacked trio of linen-bound family board games with dice & meeples."""
    w, h = 800, 560
    img = Image.new("RGB", (w, h), "#F5EFE7")
    draw = ImageDraw.Draw(img)

    # Tabletop surface & warm shadow
    draw.rectangle([0, 398, w, h], fill="#E7DDD0")
    draw.ellipse([112, 392, 688, 466], fill="#D8CBB9")

    # Decorative geometric halo
    draw.ellipse([510, 48, 704, 242], fill="#EEF2F8", outline="#CAD6E8", width=3)

    # Bottom game box (Deep Indigo — "STARLIGHT RAILWAYS")
    draw.rounded_rectangle([148, 310, 586, 412], radius=14, fill="#2C436E", outline="#1D2E4D", width=4)
    draw.line([(168, 342), (566, 342)], fill="#4A6494", width=3)

    # Middle game box (Forest Sage — "MEADOW HARVEST")
    draw.rounded_rectangle([160, 218, 600, 314], radius=14, fill="#246342", outline="#18472F", width=4)
    draw.line([(180, 248), (580, 248)], fill="#3E825D", width=3)

    # Top game box (Terracotta — "HEARTHSIDE TALES")
    draw.rounded_rectangle([152, 128, 578, 222], radius=14, fill="#B8421B", outline="#8A2F11", width=4)
    draw.rounded_rectangle([226, 146, 558, 204], radius=8, fill="#C94E24", outline="#F3CDBF", width=2)

    # Cream ribbon tied neatly along the left side (never intersects lettering!)
    draw.rectangle([182, 128, 208, 412], fill="#FAF7F2", outline="#D4C9B8", width=2)
    # Ribbon bow knot at top
    draw.ellipse([176, 114, 214, 134], fill="#FAF7F2", outline="#D4C9B8", width=2)

    # Box titles cleanly positioned to the right of the ribbon
    font_box = _load_font(21, serif=True)
    draw.text((246, 163), "HEARTHSIDE TALES", fill="#FAF7F2", font=font_box)
    draw.text((246, 260), "MEADOW HARVEST", fill="#FAF7F2", font=font_box)
    draw.text((238, 356), "STARLIGHT RAILWAYS", fill="#FAF7F2", font=font_box)

    # Wooden ivory dice on the right
    draw.rounded_rectangle([606, 326, 686, 406], radius=14, fill="#FFFFFF", outline="#C9BCAA", width=4)
    for px, py in [(628, 348), (664, 348), (646, 366), (628, 384), (664, 384)]:
        draw.ellipse([px - 6, py - 6, px + 6, py + 6], fill="#1E1B18")

    # Painted wooden family meeples (Terracotta, Sage, Indigo) standing in front
    for mx, mcol in [(624, "#B8421B"), (674, "#246342"), (718, "#2C436E")]:
        draw.ellipse([mx - 12, 248, mx + 12, 272], fill=mcol, outline="#1E1B18", width=2)
        draw.polygon(
            [(mx - 18, 312), (mx - 11, 274), (mx + 11, 274), (mx + 18, 312)],
            fill=mcol,
            outline="#1E1B18",
            width=2,
        )

    font_sm = _load_font(20, serif=False)
    draw.rounded_rectangle([36, 36, 260, 76], radius=20, fill="#FFFFFF", outline="#E6DFD3", width=2)
    draw.text((54, 45), "FIRESIDE GAMES", fill="#2C436E", font=font_sm)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


PRODUCTS: dict[str, dict[str, Any]] = {
    "ceramic-pour-over": {
        "name": "Handcrafted Ceramic Pour-Over Coffee Set",
        "description": "Wheel-thrown matte stoneware dripper and 600ml server with walnut handle, glazed in warm alabaster cream.",
        "site_name": "Hearth & Kiln",
        "image_path": "/images/ceramic-pour-over.png",
        "mode": "og_and_jsonld",
        "price": "68.00",
        "currency": "EUR",
    },
    "merino-throw-blanket": {
        "name": "Woven Merino Wool Throw Blanket",
        "description": "Soft herringbone-woven 100% Australian merino wool throw in forest sage and oatmeal cream with hand-twisted fringe.",
        "site_name": "Loom & Meadow",
        "image_path": "/images/merino-throw-blanket.png",
        "mode": "og_only",
        "price": "95.00",
        "currency": "EUR",
    },
    "mechanical-keyboard": {
        "name": "Walnut Mechanical Keyboard — Tactile",
        "description": "Compact 75% hot-swappable mechanical keyboard in oiled American walnut with quiet tactile switches and PBT keycaps.",
        "site_name": "Keycraft Atelier",
        "image_path": "/images/mechanical-keyboard.png",
        "mode": "jsonld_only",
        "price": "145.00",
        "currency": "EUR",
    },
    "botanical-print-book": {
        "name": "Field Guide to Pressed Botanicals",
        "description": "Clothbound archival hardcover illustrating 140 seasonal wildflowers, ferns, and traditional pressing techniques.",
        "site_name": "Paperbark Press",
        "image_path": None,
        "mode": "html_standard",
        "price": None,
        "currency": None,
    },
    "wooden-train-set": {
        "name": "Nordic Beechwood Train Set",
        "description": "Heirloom 36-piece solid beechwood railway with magnetic locomotive, painted cargo blocks, and curved wooden tracks.",
        "site_name": "Nordic Playroom",
        "image_path": "/images/wooden-train-set.png",
        "mode": "jsonld_only",
        "price": "42.50",
        "currency": "EUR",
    },
    "board-game-bundle": {
        "name": "Fireside Family Board Game Trio",
        "description": "Three clothbound cooperative tabletop games for ages 6 to 99 with solid wooden meeples and illustrated linen boards.",
        "site_name": "Fireside Games",
        "image_path": "/images/board-game-bundle.png",
        "mode": "og_only",
        "price": "55.00",
        "currency": "EUR",
    },
}


def render_product_html(slug: str, product: dict[str, Any], base_url: str) -> str:
    name = product["name"]
    desc = product["description"]
    site = product["site_name"]
    img_path = product["image_path"]
    abs_img = f"{base_url}{img_path}" if img_path else None
    mode = product["mode"]
    price = product.get("price")
    currency = product.get("currency") or "EUR"

    head_bits: list[str] = [
        '<meta charset="UTF-8">',
        f"<title>{html.escape(name)}</title>",
    ]

    if mode in ("og_and_jsonld", "og_only"):
        head_bits.append(f'<meta property="og:title" content="{html.escape(name)}" />')
        head_bits.append(f'<meta property="og:description" content="{html.escape(desc)}" />')
        head_bits.append(f'<meta property="og:site_name" content="{html.escape(site)}" />')
        if abs_img:
            head_bits.append(f'<meta property="og:image" content="{html.escape(abs_img)}" />')
        if mode == "og_only" and price:
            head_bits.append(f'<meta property="product:price:amount" content="{html.escape(price)}" />')
            head_bits.append(f'<meta property="product:price:currency" content="{html.escape(currency)}" />')

    if mode in ("og_and_jsonld", "jsonld_only"):
        ld_obj: dict[str, Any] = {
            "@context": "https://schema.org",
            "@type": "Product",
            "name": name,
            "description": desc,
        }
        if price:
            ld_obj["offers"] = {
                "@type": "Offer",
                "priceCurrency": currency,
                "price": price,
            }
        if img_path:
            ld_obj["image"] = img_path
        head_bits.append(
            f'<script type="application/ld+json">{json.dumps(ld_obj)}</script>'
        )

    if mode == "html_standard":
        head_bits.append(f'<meta name="description" content="{html.escape(desc)}" />')

    img_tag = (
        f'<img src="{html.escape(abs_img)}" alt="{html.escape(name)}" style="max-width:480px;border-radius:12px;" />'
        if abs_img
        else ""
    )
    price_html = (
        f'<p style="font-weight:700; color:#B8421B;">€{html.escape(price)}</p>'
        if price
        else '<p style="color:#6E665E;">Price varies by edition</p>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  {"".join(head_bits)}
</head>
<body style="font-family: Georgia, serif; background:#FAF7F2; color:#1E1B18; padding:40px; max-width:760px; margin:0 auto;">
  <p style="font-size:12px; letter-spacing:0.08em; text-transform:uppercase; color:#6E665E;">{html.escape(site)}</p>
  <h1>{html.escape(name)}</h1>
  {img_tag}
  <p style="font-size:18px; line-height:1.6;">{html.escape(desc)}</p>
  {price_html}
</body>
</html>
"""


class MockStoreServer:
    """Thread-safe local mock boutique store server for URL scraping E2E tests."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.host = host
        self._requested_port = port
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._images: dict[str, bytes] = {
            "/images/ceramic-pour-over.png": _make_ceramic_pour_over_png(),
            "/images/merino-throw-blanket.png": _make_merino_throw_png(),
            "/images/mechanical-keyboard.png": _make_mechanical_keyboard_png(),
            "/images/wooden-train-set.png": _make_wooden_train_set_png(),
            "/images/board-game-bundle.png": _make_board_game_bundle_png(),
        }

    @property
    def port(self) -> int:
        assert self._httpd is not None, "Server not started"
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def product_url(self, slug: str) -> str:
        return f"{self.base_url}/products/{slug}"

    def start(self) -> "MockStoreServer":
        store_ref = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                path = parsed.path

                if path == "/health":
                    raw = b'{"status":"ok"}'
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                if path in store_ref._images:
                    raw = store_ref._images[path]
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "image/png")
                    self.send_header("Cache-Control", "public, max-age=3600")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                if path.startswith("/products/"):
                    slug = path[len("/products/") :].strip("/")
                    product = PRODUCTS.get(slug)
                    if not product:
                        self.send_error(HTTPStatus.NOT_FOUND, "Product not found")
                        return
                    body = render_product_html(slug, product, store_ref.base_url).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                self.send_error(HTTPStatus.NOT_FOUND, "Not found")

        self._httpd = ThreadingHTTPServer((self.host, self._requested_port), Handler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, name="mock-store-server", daemon=True
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None


if __name__ == "__main__":
    import argparse
    import time

    parser = argparse.ArgumentParser(description="Run local mock product store server")
    parser.add_argument("--port", type=int, default=9102)
    args = parser.parse_args()

    srv = MockStoreServer(port=args.port).start()
    print(f"Mock boutique store server listening on {srv.base_url}", flush=True)
    for slug in PRODUCTS:
        print(f"  - {srv.product_url(slug)}", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        srv.stop()
