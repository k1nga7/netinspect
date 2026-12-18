# -*- coding: utf-8 -*-
"""生成 NetInspect 应用图标（assets/icon.ico / icon.png / icon_128.png / icon_preview.png）。

设计：黑色圆角方块背景 + 网络地球（经纬线拓扑）+ 六个环绕网络节点 + 中心枢纽节点
（寓意：网络设备/服务器巡检、全域互联）。使用 Pillow 以 1024px 超采样绘制后缩放。
关闭页使用的 GitHub 图标 assets/github.png 为 Primer Octicons 的 mark-github 图形（MIT）光栅化结果。
运行：python assets/make_icon.py
"""
from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

ROOT = Path(__file__).resolve().parent
S = 1024  # 超采样画布尺寸


def _lerp(c1: tuple[int, int, int], c2: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    return tuple(int(round(a + (b - a) * t)) for a, b in zip(c1, c2))


def _rounded_mask(size: int, box: tuple[int, int, int, int], radius: int) -> Image.Image:
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle(box, radius=radius, fill=255)
    return mask


def _diag_gradient(size: int, c_top: tuple[int, int, int], c_bottom: tuple[int, int, int]) -> Image.Image:
    grad = Image.new("RGB", (size, size))
    for y in range(size):
        row = Image.new("RGB", (size, 1), _lerp(c_top, c_bottom, y / (size - 1)))
        grad.paste(row, (0, y))
    return grad


def _draw_glow_layer(img: Image.Image, draw_fn, blur: int, alpha: int = 180) -> None:
    layer = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    draw_fn(ImageDraw.Draw(layer, "RGBA"), True)
    glow = layer.filter(ImageFilter.GaussianBlur(blur))
    if alpha < 255:
        glow.putalpha(glow.getchannel("A").point(lambda v: int(v * alpha / 255)))
    img.alpha_composite(glow)


def make_icon_png(size: int = 1024) -> Image.Image:
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    # 1) 黑色圆角方块背景（深黑渐变 + 中心微弱青色光晕）
    box = (40, 40, S - 40, S - 40)
    radius = 230
    base = _diag_gradient(S, (3, 6, 12), (12, 16, 24)).convert("RGBA")
    glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    cx_g, cy_g = int(S * 0.5), int(S * 0.52)
    gd.ellipse((cx_g - 420, cy_g - 420, cx_g + 420, cy_g + 420), fill=(14, 165, 233, 62))
    gd.ellipse((180, 80, 760, 620), fill=(56, 189, 248, 36))
    glow = glow.filter(ImageFilter.GaussianBlur(150))
    base.alpha_composite(glow)
    mask = _rounded_mask(S, box, radius)
    img.paste(base, (0, 0), mask)

    # 内描边 + 细网格纹理
    d = ImageDraw.Draw(img, "RGBA")
    d.rounded_rectangle((box[0] + 12, box[1] + 12, box[2] - 12, box[3] - 12),
                        radius=radius - 12, outline=(255, 255, 255, 36), width=5)
    grid = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gdr = ImageDraw.Draw(grid, "RGBA")
    for k in range(-S, S * 2, 96):
        gdr.line([(k, 0), (k + S, S)], fill=(147, 197, 253, 11), width=2)
        gdr.line([(k, S), (k + S, 0)], fill=(147, 197, 253, 11), width=2)
    img.alpha_composite(Image.composite(grid, Image.new("RGBA", (S, S), (0, 0, 0, 0)), mask))

    # 2) 网络地球（经纬线 + 节点连线）
    cx, cy, R = 512, 512, 318
    pts = [
        (cx, cy - R),
        (cx + R * 0.87, cy - R * 0.5),
        (cx + R * 0.87, cy + R * 0.5),
        (cx, cy + R),
        (cx - R * 0.87, cy + R * 0.5),
        (cx - R * 0.87, cy - R * 0.5),
    ]

    def draw_wire(draw: ImageDraw.ImageDraw, glowing: bool = False) -> None:
        col = (147, 197, 253, 235) if not glowing else (56, 189, 248, 255)
        col2 = (125, 211, 252, 200) if not glowing else (56, 189, 248, 230)
        w_outer = 30 if not glowing else 44
        w_link = 18 if not glowing else 28
        draw.ellipse((cx - R, cy - R, cx + R, cy + R), outline=col, width=w_outer)
        for rx, w_m in ((R * 0.62, 20), (R * 0.28, 16)):
            draw.ellipse((cx - rx, cy - R, cx + rx, cy + R), outline=col2,
                         width=w_m if not glowing else w_m + 14)
        for dy in (-0.62, 0.0, 0.62):
            yy = cy + R * dy
            half = R * math.sqrt(max(0.0, 1 - dy * dy))
            if dy == 0:
                draw.line([(cx - half, yy), (cx + half, yy)], fill=col2,
                          width=22 if not glowing else 34)
            else:
                draw.arc((cx - half * 1.25, yy - R * 0.22, cx + half * 1.25, yy + R * 0.22),
                         0, 180, fill=col2, width=20 if not glowing else 32)
        for a, b in ((0, 2), (2, 4), (4, 0), (1, 3), (3, 5), (5, 1)):
            draw.line([pts[a], pts[b]], fill=col2 if not glowing else (56, 189, 248, 220),
                      width=w_link)

    _draw_glow_layer(img, draw_wire, 26, 150)
    layer = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    draw_wire(ImageDraw.Draw(layer, "RGBA"), False)
    img.alpha_composite(layer)

    # 3) 六个环绕节点 + 中心枢纽
    def draw_node_glow(draw: ImageDraw.ImageDraw, _glowing: bool = False) -> None:
        for x, y in pts:
            draw.ellipse((x - 92, y - 92, x + 92, y + 92), fill=(56, 189, 248, 255))
        draw.ellipse((cx - 145, cy - 145, cx + 145, cy + 145), fill=(56, 189, 248, 255))

    _draw_glow_layer(img, draw_node_glow, 34, 180)

    d = ImageDraw.Draw(img, "RGBA")
    for i, (x, y) in enumerate(pts):
        if i == 1:
            outer, inner = (52, 211, 153, 255), (220, 252, 231, 255)
        else:
            outer, inner = (56, 189, 248, 255), (240, 249, 255, 255)
        r = 68
        d.ellipse((x - r, y - r, x + r, y + r), fill=outer)
        r_in = 42
        d.ellipse((x - r_in, y - r_in, x + r_in, y + r_in), fill=inner)

    # 中心枢纽节点
    for r, color in ((116, (37, 99, 235, 255)), (96, (255, 255, 255, 255)),
                     (54, (14, 165, 233, 255)), (24, (224, 242, 254, 255))):
        d.ellipse((cx - r, cy - r, cx + r, cy + r), fill=color)

    return img.resize((size, size), Image.LANCZOS)


def make_preview(icon: Image.Image) -> Image.Image:
    w, h = 1120, 560
    canvas = Image.new("RGB", (w, h), (244, 246, 250))
    d = ImageDraw.Draw(canvas)
    # 左侧深色预览块
    d.rounded_rectangle((24, 24, 520, h - 24), radius=24, fill=(15, 23, 42))
    big = icon.resize((360, 360), Image.LANCZOS)
    canvas.paste(big, (92, 70), big)
    d.text((60, 470), "NetInspect  ·  app icon preview", fill=(148, 163, 184))
    # 右侧不同尺寸预览（浅色/深色）
    d.rounded_rectangle((548, 24, w - 24, 270), radius=20, fill=(255, 255, 255), outline=(226, 232, 240))
    d.rounded_rectangle((548, 294, w - 24, h - 24), radius=20, fill=(15, 23, 42))
    for row_y in (48, 318):
        x = 576
        for sz in (128, 96, 64, 48, 32, 24, 16):
            im = icon.resize((sz, sz), Image.LANCZOS)
            canvas.paste(im, (x, row_y + (128 - sz) // 2), im)
            x += sz + 18
    return canvas


def main() -> None:
    icon1024 = make_icon_png(1024)
    icon256 = icon1024.resize((256, 256), Image.LANCZOS)
    icon256.save(ROOT / "icon.png")
    icon1024.resize((128, 128), Image.LANCZOS).save(ROOT / "icon_128.png")
    sizes = [(256, 256), (128, 128), (64, 64), (48, 48), (40, 40), (32, 32), (24, 24), (20, 20), (16, 16)]
    icon256.save(ROOT / "icon.ico", format="ICO", sizes=sizes)
    preview = make_preview(icon1024.resize((512, 512), Image.LANCZOS))
    preview.save(ROOT / "icon_preview.png")
    print("generated:", ROOT / "icon.ico", ROOT / "icon.png", ROOT / "icon_128.png", ROOT / "icon_preview.png")


if __name__ == "__main__":
    main()
