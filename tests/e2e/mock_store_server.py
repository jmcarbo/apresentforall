"""
Local Boutique Product Store Server for URL Auto-Extraction E2E Tests.

Serves 4 realistic HTML product pages exercising every metadata extraction path:
  1. /products/ceramic-pour-over   -> OpenGraph + JSON-LD Product + high-res PNG artwork
  2. /products/merino-throw-blanket -> OpenGraph + high-res PNG artwork
  3. /products/mechanical-keyboard  -> JSON-LD Product + high-res PNG artwork
  4. /products/botanical-print-book -> Standard <title> + <meta name="description"> (monogram fallback test)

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
    # Bottom fold
    draw.rounded_rectangle([170, 300, 620, 420], radius=34, fill="#246342", outline="#1B4D33", width=4)
    # Middle fold
    draw.rounded_rectangle([195, 220, 635, 336], radius=34, fill="#357A54", outline="#1B4D33", width=4)
    # Top fold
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

    # Draw 5 rows of tactile keycaps in warm editorial colors (ivory, linen, terracotta Esc/Enter, sage space)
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


PRODUCTS: dict[str, dict[str, Any]] = {
    "ceramic-pour-over": {
        "name": "Handcrafted Ceramic Pour-Over Coffee Set",
        "description": "Wheel-thrown matte stoneware dripper and 600ml server with walnut handle, glazed in warm alabaster cream.",
        "site_name": "Hearth & Kiln",
        "image_path": "/images/ceramic-pour-over.png",
        "mode": "og_and_jsonld",
        "price": "78.00",
    },
    "merino-throw-blanket": {
        "name": "Woven Merino Wool Throw Blanket",
        "description": "Soft herringbone-woven 100% Australian merino wool throw in forest sage and oatmeal cream with hand-twisted fringe.",
        "site_name": "Loom & Meadow",
        "image_path": "/images/merino-throw-blanket.png",
        "mode": "og_only",
        "price": "124.00",
    },
    "mechanical-keyboard": {
        "name": "Walnut Mechanical Keyboard — Tactile",
        "description": "Compact 75% hot-swappable mechanical keyboard in oiled American walnut with quiet tactile switches and PBT keycaps.",
        "site_name": "Keycraft Atelier",
        "image_path": "/images/mechanical-keyboard.png",
        "mode": "jsonld_only",
        "price": "189.00",
    },
    "botanical-print-book": {
        "name": "Field Guide to Pressed Botanicals",
        "description": "Clothbound archival hardcover illustrating 140 seasonal wildflowers, ferns, and traditional pressing techniques.",
        "site_name": "Paperbark Press",
        "image_path": None,
        "mode": "html_standard",
        "price": "42.00",
    },
}


def render_product_html(slug: str, product: dict[str, Any], base_url: str) -> str:
    name = product["name"]
    desc = product["description"]
    site = product["site_name"]
    img_path = product["image_path"]
    abs_img = f"{base_url}{img_path}" if img_path else None
    mode = product["mode"]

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

    if mode in ("og_and_jsonld", "jsonld_only"):
        ld_obj: dict[str, Any] = {
            "@context": "https://schema.org",
            "@type": "Product",
            "name": name,
            "description": desc,
            "offers": {
                "@type": "Offer",
                "priceCurrency": "USD",
                "price": product["price"],
            },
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
  <p style="font-weight:700; color:#B8421B;">${html.escape(product['price'])}</p>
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
