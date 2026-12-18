# -*- coding: utf-8 -*-
"""生成 NetInspect 应用图标（assets/icon.ico / icon.png / icon_128.png / icon_preview.png）。

设计：深蓝圆角方块 + 白色盾牌轮廓 + 网络节点拓扑 + 右下角绿色对勾徽标
（寓意：只读巡检、网络安全、检查通过）。使用 Pillow 以 1024px 超采样绘制后缩放。
关闭页使用的 GitHub 图标 assets/github.png 为 Primer Octicons 的 mark-github 图形（MIT）光栅化结果。
运行：python assets/make_icon.py
"""
from __future__ import annotations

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
    px = grad.load()
    for y in range(size):
        row = Image.new("RGB", (size, 1), _lerp(c_top, c_bottom, y / (size - 1)))
        grad.paste(row, (0, y))
    return grad


def make_icon_png(size: int = 1024) -> Image.Image:
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    # 1) 圆角方块背景（深蓝渐变 + 左上高光）
    box = (52, 52, S - 52, S - 52)
    radius = 214
    base = _diag_gradient(S, (17, 42, 107), (37, 99, 235)).convert("RGBA")
    mask = _rounded_mask(S, box, radius)
    # 左上柔和高光
    glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse((-180, -260, 760, 520), fill=(147, 197, 253, 88))
    glow = glow.filter(ImageFilter.GaussianBlur(110))
    base.alpha_composite(glow)
    img.paste(base, (0, 0), mask)

    d = ImageDraw.Draw(img, "RGBA")
    # 内部细描边（玻璃质感）
    d.rounded_rectangle((64, 64, S - 64, S - 64), radius=radius - 12, outline=(255, 255, 255, 56), width=6)

    # 2) 盾牌（半透明填充 + 粗白描边）
    shield = [
        (512, 148), (766, 232), (766, 500), (512, 892), (258, 500), (258, 232),
    ]
    d.polygon(shield, fill=(191, 219, 254, 58))
    d.line(shield + [shield[0]], fill=(255, 255, 255, 246), width=50, joint="curve")
    # 端点圆角处理
    for x, y in shield:
        d.ellipse((x - 25, y - 25, x + 25, y + 25), fill=(255, 255, 255, 246))
    # 重新用背景色遮掉端点外侧多余圆角（保持盾牌轮廓干净）
    # 盾牌内部再做一次裁剪遮罩，避免圆角超出外形
    inner_mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(inner_mask).polygon(shield, fill=255)
    contour = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    cd = ImageDraw.Draw(contour)
    cd.line(shield + [shield[0]], fill=(255, 255, 255, 246), width=50, joint="curve")
    contour.putalpha(Image.composite(contour.getchannel("A"), Image.new("L", (S, S), 0), inner_mask))
    img.alpha_composite(contour)

    # 3) 盾牌内部网络拓扑
    d = ImageDraw.Draw(img, "RGBA")
    center = (512, 520)
    nodes = [(512, 336, 36), (394, 628, 36), (630, 628, 36)]
    for nx, ny, _r in nodes:
        d.line([center, (nx, ny)], fill=(191, 219, 254, 235), width=26)
    # 外圈连线（更细，体现网络拓扑）
    for i in range(3):
        x1, y1, _ = nodes[i]
        x2, y2, _ = nodes[(i + 1) % 3]
        d.line([(x1, y1), (x2, y2)], fill=(147, 197, 253, 120), width=14)
    # 节点
    for nx, ny, r in nodes:
        d.ellipse((nx - r, ny - r, nx + r, ny + r), fill=(255, 255, 255, 250))
        d.ellipse((nx - r // 2, ny - r // 2, nx + r // 2, ny + r // 2), fill=(37, 99, 235, 255))
    r = 50
    d.ellipse((center[0] - r, center[1] - r, center[0] + r, center[1] + r), fill=(255, 255, 255, 255))
    d.ellipse((center[0] - 22, center[1] - 22, center[0] + 22, center[1] + 22), fill=(37, 99, 235, 255))

    # 4) 右下角绿色对勾徽标（检查通过）
    bx, by = 752, 756
    # 阴影
    shadow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(shadow).ellipse((bx - 138, by - 122, bx + 150, by + 166), fill=(3, 15, 48, 90))
    shadow = shadow.filter(ImageFilter.GaussianBlur(18))
    img.alpha_composite(shadow)
    d = ImageDraw.Draw(img, "RGBA")
    d.ellipse((bx - 138, by - 138, bx + 138, by + 138), fill=(15, 42, 107, 255))
    # 徽标渐变填充
    badge_mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(badge_mask).ellipse((bx - 118, by - 118, bx + 118, by + 118), fill=255)
    badge = _diag_gradient(S, (52, 211, 153), (5, 150, 105)).convert("RGBA")
    img.paste(badge, (0, 0), badge_mask)
    d = ImageDraw.Draw(img, "RGBA")
    d.ellipse((bx - 118, by - 118, bx + 118, by + 118), outline=(255, 255, 255, 230), width=10)
    check = [(bx - 56, by + 2), (bx - 14, by + 44), (bx + 62, by - 42)]
    d.line(check, fill=(255, 255, 255, 255), width=36, joint="curve")
    for x, y in check:
        d.ellipse((x - 18, y - 18, x + 18, y + 18), fill=(255, 255, 255, 255))

    # 轻微整体高光
    return img.resize((size, size), Image.LANCZOS)


def make_preview(icon: Image.Image) -> Image.Image:
    w, h = 980, 560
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
    x = 576
    for sz in (128, 96, 64, 48, 32, 24, 16):
        im = icon.resize((sz, sz), Image.LANCZOS)
        canvas.paste(im, (x, 48 + (128 - sz) // 2), im)
        x += sz + 18
    x = 576
    for sz in (128, 96, 64, 48, 32, 24, 16):
        im = icon.resize((sz, sz), Image.LANCZOS)
        canvas.paste(im, (x, 318 + (128 - sz) // 2), im)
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
