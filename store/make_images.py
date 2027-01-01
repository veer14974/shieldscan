"""Puts captions on real screenshots for the store listing. Usage: make_images.py <folder with the raw screenshots>"""
import sys
from PIL import Image, ImageDraw, ImageFont
raw = sys.argv[1]; W, H = 1080, 2160
SHOTS = [("p5", "1-scan", "Know what your\napps really do"), ("q1", "2-watch", "New apps watched\nfor 24 hours"), ("p6", "3-phishing", "Spot phishing\nbefore you tap"),
         ("q6", "4-before-install", "Check an app file\nbefore installing"), ("q3", "5-reasons", "Clear reasons,\nnot just a score"), ("q4", "6-privacy", "Private: scans stay\non your phone")]
font = ImageFont.truetype("app/src/main/res/font/manrope.ttf", 92); font.set_variation_by_axes([800])
for src, name, text in SHOTS:
    im = Image.new("RGB", (W, H)); d = ImageDraw.Draw(im)
    for y in range(H): d.line([(0, y), (W, y)], fill=tuple(int(a + (b - a) * y / H) for a, b in zip((18, 99, 82), (4, 28, 24))))
    d.multiline_text((W / 2, 215), text, font=font, fill="white", anchor="mm", align="center", spacing=14)
    s = Image.open(f"{raw}/{src}.png").convert("RGB"); s = s.crop((0, 0, s.width, s.height - 132)); w = 830; s = s.resize((w, s.height * w // s.width), Image.LANCZOS)
    mask = Image.new("L", s.size, 0); ImageDraw.Draw(mask).rounded_rectangle((0, 0, w - 1, s.height - 1), 54, fill=255)
    x, y = (W - w) // 2, 400; d.rounded_rectangle((x - 14, y - 14, x + w + 13, y + s.height + 13), 66, fill=(10, 20, 20)); im.paste(s, (x, y), mask)
    im.save(f"store/screenshots/{name}.png", optimize=True)
icon = Image.open("dist/icon-preview.png").convert("RGBA").resize((512, 512), Image.LANCZOS); icon.save("store/icon-512.png", optimize=True)
