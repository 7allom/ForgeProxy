#!/usr/bin/env python3
"""Generate desktop packaging icons from assets/logo.png.

Outputs:
  - packaging/windows/forgeproxy.ico (16, 24, 32, 48, 64, 128, 256 px)
  - --hicolor-dir <dir>: <dir>/<size>x<size>/apps/forgeproxy.png (16..512 px)
  - --iconset-dir <dir>: macOS .iconset PNGs for `iconutil -c icns`
"""

import argparse
from pathlib import Path

from PIL import Image

# The source JPEG (2048x2048) has a dark slate margin around the beveled silver frame.
# Crop symmetrically to the outer edge of the frame so small taskbar/dock icons stay sharp.
FRAME_MARGIN_RATIO = 0.055


def load_source(src: Path) -> Image.Image:
    im = Image.open(src).convert("RGBA")
    w, h = im.size
    mx = int(round(w * FRAME_MARGIN_RATIO))
    my = int(round(h * FRAME_MARGIN_RATIO))
    if w > 2 * mx and h > 2 * my:
        im = im.crop((mx, my, w - mx, h - my))
    return im


def resize_square(im: Image.Image, size: int) -> Image.Image:
    return im.resize((size, size), Image.Resampling.LANCZOS)


def write_ico(im: Image.Image, out: Path) -> None:
    sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    out.parent.mkdir(parents=True, exist_ok=True)
    # Save largest first so Pillow embeds crisp PNG frames for each requested size.
    resize_square(im, 256).save(out, format="ICO", sizes=sizes)


def write_hicolor(im: Image.Image, out_dir: Path) -> None:
    for size in (16, 32, 48, 64, 128, 256, 512):
        target = out_dir / f"{size}x{size}" / "apps" / "forgeproxy.png"
        target.parent.mkdir(parents=True, exist_ok=True)
        resize_square(im, size).save(target, format="PNG", optimize=True)


def write_iconset(im: Image.Image, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    entries = [
        ("icon_16x16.png", 16),
        ("icon_16x16@2x.png", 32),
        ("icon_32x32.png", 32),
        ("icon_32x32@2x.png", 64),
        ("icon_128x128.png", 128),
        ("icon_128x128@2x.png", 256),
        ("icon_256x256.png", 256),
        ("icon_256x256@2x.png", 512),
        ("icon_512x512.png", 512),
        ("icon_512x512@2x.png", 1024),
    ]
    for name, size in entries:
        resize_square(im, size).save(out_dir / name, format="PNG", optimize=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate ForgeProxy packaging icons.")
    parser.add_argument(
        "--source",
        type=Path,
        default=Path("assets/logo.png"),
        help="Path to source square logo image.",
    )
    parser.add_argument("--ico", type=Path, help="Output Windows .ico path.")
    parser.add_argument("--hicolor-dir", type=Path, help="Output Linux hicolor icon root directory.")
    parser.add_argument("--iconset-dir", type=Path, help="Output macOS .iconset directory.")
    args = parser.parse_args()

    im = load_source(args.source)
    if args.ico:
        write_ico(im, args.ico)
    if args.hicolor_dir:
        write_hicolor(im, args.hicolor_dir)
    if args.iconset_dir:
        write_iconset(im, args.iconset_dir)


if __name__ == "__main__":
    main()
