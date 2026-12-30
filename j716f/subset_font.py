#!/usr/bin/env python3
"""Make the UI typeface small enough for the TWRP recovery ramdisk.

The recovery's typeface carries every script the UI speaks. Subsetting it to
the characters the UI's strings use keeps the ramdisk from growing by 20 MB
while every page keeps its text. Characters typed or read at runtime that
are not in the strings still fall back to the missing-glyph box.
"""
import glob
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: subset_font.py OUT.ttf")
    out = Path(sys.argv[1])
    chars = set(range(0x20, 0x7F))
    for path in glob.glob(str(ROOT / "crates/skyward-ui/locales/*.toml")):
        chars |= {ord(c) for c in Path(path).read_text(encoding="utf-8")}
    for path in glob.glob(str(ROOT / "crates/**/*.rs"), recursive=True):
        chars |= {ord(c) for c in Path(path).read_text(encoding="utf-8", errors="ignore")}
    chars = {c for c in chars if c >= 0x20}
    out.parent.mkdir(parents=True, exist_ok=True)
    text = out.with_suffix(".chars")
    text.write_text("".join(sorted(chr(c) for c in chars)), encoding="utf-8")
    subprocess.run(
        [
            sys.executable,
            "-m",
            "fontTools.subset",
            str(ROOT / "resources/fonts/MiSansVF.ttf"),
            f"--text-file={text}",
            f"--output-file={out}",
            "--layout-features=*",
            "--glyph-names",
            "--symbol-cmap",
            "--legacy-cmap",
            "--notdef-glyph",
            "--notdef-outline",
            "--recommended-glyphs",
        ],
        check=True,
    )
    print(f"subset {out} ({out.stat().st_size} bytes, {len(chars)} characters)")


if __name__ == "__main__":
    main()
