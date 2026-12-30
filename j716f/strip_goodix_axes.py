#!/usr/bin/env python3
"""Remove the Goodix axis mapping from the DTBO carried by a recovery image.

The 4.19.325 Goodix driver applies swap_axis and x2x itself. The Android
boot DTBO also names them in the GT738x node, but a recovery image must not
carry a second copy of the mapping. Keep the touch node and its panel
ranges; drop the two axis properties from each overlay in the table.
"""
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

AXES = ("goodix,swap-axis", "goodix,x2x")
NODES = (
    "/fragment@68/__overlay__/goodix-gt738x@5d",
    "/fragment@71/__overlay__/goodix-gt738x@5d",
)


def properties(path, node):
    try:
        out = subprocess.check_output(["fdtget", "-p", str(path), node], stderr=subprocess.DEVNULL, text=True)
    except subprocess.CalledProcessError:
        return []
    return out.split()


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: strip_goodix_axes.py IN_DTBO OUT_DTBO")
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    raw = src.read_bytes()
    magic, total, header_size, entry_size, count, entries_at, page_size, version = struct.unpack_from(">8I", raw, 0)
    if magic != 0xD7B7AB1E or total != len(raw):
        raise SystemExit("not a DTBO table")
    if entry_size < 32 or entries_at < header_size:
        raise SystemExit("unexpected DTBO layout")
    entries = []
    with tempfile.TemporaryDirectory() as td:
        for i in range(count):
            values = struct.unpack_from(">8I", raw, entries_at + i * entry_size)
            size, at = values[0], values[1]
            fdt = Path(td) / f"entry-{i}.dtb"
            fdt.write_bytes(raw[at:at + size])
            removed = []
            for node in NODES:
                have = properties(fdt, node)
                for key in AXES:
                    if key in have:
                        subprocess.run(["fdtput", "-d", str(fdt), node, key], check=True)
                        removed.append(f"{node}:{key}")
            if removed:
                # dtc rebuilds the strings block, so the deleted property
                # names do not linger as unused strings in the table.
                dts = Path(td) / f"entry-{i}.dts"
                subprocess.run(["dtc", "-q", "-I", "dtb", "-O", "dts", "-o", str(dts), str(fdt)], check=True)
                subprocess.run(["dtc", "-q", "-I", "dts", "-O", "dtb", "-o", str(fdt), str(dts)], check=True)
                print(f"entry {i}: removed {len(removed)} properties")
            entries.append((values[2:], fdt.read_bytes()))
    out = bytearray(header_size + count * entry_size)
    data = bytearray()
    for i, (rest, blob) in enumerate(entries):
        offset = len(out) + len(data)
        struct.pack_into(">8I", out, entries_at + i * entry_size, len(blob), offset, *rest)
        data += blob
    out += data
    struct.pack_into(">8I", out, 0, magic, len(out), header_size, entry_size, count, entries_at, page_size, version)
    if b"goodix,swap-axis" in out or b"goodix,x2x" in out:
        raise SystemExit("an axis property is still in the table")
    dst.write_bytes(out)
    print(f"wrote {dst} ({len(out)} bytes, {count} overlays)")


if __name__ == "__main__":
    main()
