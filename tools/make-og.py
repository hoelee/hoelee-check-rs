#!/usr/bin/env python3
"""tools/make-og.py — deterministic 1200x630 social card for Hoelee Check (v1, six checks).

Rendered with Pillow at 2x and downsampled, so the text is crisp and every byte is reproducible on
a machine with the same fonts. No text-to-image model, no network.

Usage:
    python tools/make-og.py            # writes crates/check-server/assets/og.png + fixtures copy

Fonts: Segoe UI family on Windows, DejaVu Sans fallback on Linux.
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
OUT_PRIMARY = ROOT / "crates" / "check-server" / "assets" / "og.png"
OUT_FIXTURE = ROOT / "fixtures" / "pages" / "assets" / "og.png"

W, H, S = 1200, 630, 2

BG = (10, 15, 28)
PANEL = (18, 26, 43)
LINE = (36, 49, 75)
INK = (232, 238, 252)
DIM = (169, 182, 208)
FAINT = (125, 138, 165)
BRAND = (127, 155, 255)
BRAND_FILL = (63, 92, 224)

FONT_CANDIDATES = {
    "bold": ["C:/Windows/Fonts/segoeuib.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"],
    "semibold": ["C:/Windows/Fonts/seguisb.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"],
    "regular": ["C:/Windows/Fonts/segoeui.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"],
    "mono": ["C:/Windows/Fonts/consola.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"],
}


def font(kind: str, size: int) -> ImageFont.FreeTypeFont:
    for candidate in FONT_CANDIDATES[kind]:
        if Path(candidate).exists():
            return ImageFont.truetype(candidate, size * S)
    raise SystemExit(f"no font found for {kind}")


def s(value: float) -> int:
    return int(round(value * S))


def tracked(draw: ImageDraw.ImageDraw, x: float, y: float, text: str, f, fill, spacing: float) -> float:
    """Draw text with letter-spacing (Pillow has no tracking). Returns the end x."""
    cursor = x
    for ch in text:
        draw.text((s(cursor), s(y)), ch, font=f, fill=fill)
        cursor += draw.textlength(ch, font=f) / S + spacing
    return cursor


def checkmark(draw: ImageDraw.ImageDraw, cx: float, cy: float, r: float) -> None:
    draw.ellipse((s(cx - r), s(cy - r), s(cx + r), s(cy + r)), fill=BRAND_FILL)
    draw.line(
        [
            (s(cx - r * 0.42), s(cy + r * 0.02)),
            (s(cx - r * 0.10), s(cy + r * 0.34)),
            (s(cx + r * 0.44), s(cy - r * 0.30)),
        ],
        fill=INK,
        width=s(3.2),
        joint="curve",
    )


def build() -> Image.Image:
    img = Image.new("RGB", (W * S, H * S), BG)
    draw = ImageDraw.Draw(img)

    # Subtle left-to-right panel wash, like the site's dark navy.
    for x in range(0, W * S, 4):
        t = x / (W * S)
        r = int(10 + (16 - 10) * t)
        g = int(15 + (23 - 15) * t)
        b = int(28 + (42 - 28) * t)
        draw.rectangle((x, 0, x + 4, H * S), fill=(r, g, b))

    # Brand mark + wordmark.
    dot_x, dot_y = 74, 76
    for radius, alpha in ((22, 26), (15, 48), (9, 255)):
        color = tuple(int(BG[i] + (BRAND[i] - BG[i]) * alpha / 255) for i in range(3))
        draw.ellipse(
            (s(dot_x - radius), s(dot_y - radius), s(dot_x + radius), s(dot_y + radius)),
            fill=color,
        )
    tracked(draw, 108, 58, "HOELEE", font("semibold", 23), INK, 4.2)

    # Headline: "Free domain / check in five / seconds".
    f_head = font("bold", 76)
    draw.text((s(70), s(140)), "Free domain", font=f_head, fill=INK)
    x = 70
    for word, color in (("check ", INK), ("in five", BRAND)):
        draw.text((s(x), s(230)), word, font=f_head, fill=color)
        x += draw.textlength(word, font=f_head) / S
    draw.text((s(70), s(320)), "seconds", font=f_head, fill=BRAND)

    # Two-line subheading listing the six checks.
    f_sub = font("regular", 24)
    draw.text(
        (s(72), s(448)),
        "Certificate, email records, mail transport,",
        font=f_sub,
        fill=DIM,
    )
    draw.text(
        (s(72), s(484)),
        "link preview, www and how the page is served.",
        font=f_sub,
        fill=DIM,
    )

    # Divider + footer.
    draw.line((s(72), s(548), s(1128), s(548)), fill=LINE, width=s(1.5))
    draw.text((s(72), s(572)), "www.hoelee.com/check", font=font("semibold", 24), fill=INK)
    footer = "Free · no account · nothing uploaded"
    f_foot = font("regular", 20)
    draw.text(
        (s(1128 - draw.textlength(footer, font=f_foot) / S), s(576)),
        footer,
        font=f_foot,
        fill=FAINT,
    )

    # Right panel: six checks, one pass.
    px0, py0, px1, py1 = 700, 78, 1128, 520
    draw.rounded_rectangle((s(px0), s(py0), s(px1), s(py1)), radius=s(18), fill=PANEL, outline=LINE, width=s(1.5))
    tracked(draw, px0 + 34, py0 + 30, "SIX CHECKS, ONE PASS", font("mono", 15), FAINT, 2.4)

    rows = [
        "Certificate",
        "Email",
        "Transport",
        "Preview",
        "www",
        "Hardening",
    ]
    f_row = font("semibold", 21)
    row_y = py0 + 96
    step = 57
    bar_x0, bar_max = px0 + 160, 190
    for index, label in enumerate(rows):
        y = row_y + index * step
        draw.text((s(px0 + 34), s(y - 13)), label, font=f_row, fill=INK)
        bar_fill = tuple(
            int(BRAND_FILL[i] + (BRAND[i] - BRAND_FILL[i]) * 0.35) for i in range(3)
        )
        draw.rounded_rectangle(
            (s(bar_x0), s(y - 7), s(bar_x0 + bar_max), s(y + 7)),
            radius=s(7),
            fill=(30, 42, 72),
        )
        draw.rounded_rectangle(
            (s(bar_x0), s(y - 7), s(bar_x0 + bar_max), s(y + 7)),
            radius=s(7),
            fill=bar_fill,
        )
        checkmark(draw, px1 - 38, y, 13)

    return img.resize((W, H), Image.LANCZOS)


def main() -> int:
    img = build()
    OUT_PRIMARY.parent.mkdir(parents=True, exist_ok=True)
    OUT_FIXTURE.parent.mkdir(parents=True, exist_ok=True)
    img.save(OUT_PRIMARY, format="PNG", optimize=True)
    shutil.copyfile(OUT_PRIMARY, OUT_FIXTURE)
    print(f"wrote {OUT_PRIMARY} ({OUT_PRIMARY.stat().st_size} B, {img.size[0]}x{img.size[1]})")
    print(f"copied to {OUT_FIXTURE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
