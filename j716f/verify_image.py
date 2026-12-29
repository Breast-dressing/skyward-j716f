#!/usr/bin/env python3
"""Check the built J716F recovery image before it is handed out.

The image is the whole 100 MiB recovery partition: a version 2 boot image
whose kernel is the Image built from 4.19.325-5.15bpf, whose ramdisk is the
zui 15 stock one with Skyward's files added, and which ends in an AVB
footer. Everything checked here is what the build says it made.
"""
import gzip
import hashlib
import struct
import sys
from pathlib import Path

PAGE = 4096
PARTITION = 104857600
STOCK_RECOVERY_SHA256 = "596d19f2607890f7d0a864713367c7fdd920a9cf2807e724801a59d5366e4d72"


def align(n):
    return (n + PAGE - 1) & ~PAGE


def pad4(n):
    return (n + 3) & ~3


def fail(message):
    print(f"FAIL: {message}")
    sys.exit(1)


def newc_entries(blob):
    """Walk a newc cpio archive, yielding (name, mode, data)."""
    at = 0
    while at + 110 <= len(blob):
        header = blob[at:at + 110]
        if header[:6] != b"070701":
            fail(f"not a newc archive at {at}")
        fields = [int(header[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        mode, size = fields[1], fields[6]
        name_end = blob.index(b"\0", at + 110)
        name = blob[at + 110:name_end].decode()
        data_at = pad4(name_end + 1)
        data = blob[data_at:data_at + size]
        if name == "TRAILER!!!":
            return
        yield name, mode, data
        at = pad4(data_at + size)


def main():
    image, kernel, stock = (Path(p) for p in sys.argv[1:4])
    raw = image.read_bytes()
    stock_raw = stock.read_bytes()
    kernel_raw = kernel.read_bytes()

    if len(stock_raw) != PARTITION:
        fail(f"the stock recovery is {len(stock_raw)} bytes, not {PARTITION}")
    if hashlib.sha256(stock_raw).hexdigest() != STOCK_RECOVERY_SHA256:
        fail("the stock recovery is not the ZUI 15.0.485 one")
    if len(raw) != PARTITION:
        fail(f"the image is {len(raw)} bytes, not the {PARTITION}-byte partition")

    # The version 2 header: kernel, ramdisk, second, dtbo, dtb.
    if raw[:8] != b"ANDROID!":
        fail("no ANDROID! magic")
    if struct.unpack_from("<I", raw, 40)[0] != 2:
        fail("not a boot header version 2 image")
    sizes = [struct.unpack_from("<I", raw, at)[0] for at in (8, 16, 24, 1632, 1648)]
    ks, rs, ss, ds, dts = sizes
    if struct.unpack_from("<I", raw, 36)[0] != PAGE:
        fail("not a 4096-byte page image")

    parts = []
    at = PAGE
    for size in sizes:
        parts.append(raw[at:at + size])
        at += align(size)
    got_kernel, got_ramdisk, got_second, got_dtbo, got_dtb = parts
    if got_kernel != kernel_raw:
        fail("the kernel is not the one built from 4.19.325-5.15bpf")
    if b"Linux version 4.19.325-perf" not in got_kernel:
        fail("the kernel does not name 4.19.325-perf")

    # The DTB is the stock recovery's own, four kona boards and all.
    stock_sizes = [struct.unpack_from("<I", stock_raw, at)[0] for at in (8, 16, 24, 1632, 1648)]
    stock_dtb_at = PAGE + sum(align(s) for s in stock_sizes[:4])
    if got_dtb != stock_raw[stock_dtb_at:stock_dtb_at + stock_sizes[4]]:
        fail("the DTB is not the stock recovery's")
    if ss or ds:
        fail("the second bootloader and recovery DTBO should be empty")

    # The header ID is SHA-1 over every section and its size.
    ident = hashlib.sha1()
    for part in parts:
        ident.update(part)
        ident.update(struct.pack("<I", len(part)))
    if raw[576:596] != ident.digest():
        fail("the boot header ID is not the one the sections make")
    if any(raw[596:608]):
        fail("the rest of the ID field is not zero")

    # The AVB footer of an unsigned vbmeta image, over the whole partition.
    if raw[-64:-60] != b"AVBf":
        fail("no AVB footer at the end of the partition")
    image_size, vbmeta_offset, vbmeta_size = struct.unpack(">QQQ", raw[-64 + 12:-64 + 36])
    if image_size != at:
        fail(f"the AVB image size {image_size} is not the {at} bytes the sections take")
    if raw[vbmeta_offset:vbmeta_offset + 4] != b"AVB0":
        fail("the AVB footer does not point at a vbmeta image")
    if vbmeta_offset != align(at):
        fail("the vbmeta image is not at the next block after the image")
    if vbmeta_offset + vbmeta_size > len(raw) - 64:
        fail("the vbmeta image runs past the partition")

    if raw[at:vbmeta_offset].strip(b"\0"):
        fail("there is something between the image and its vbmeta image")

    # The ramdisk: gzip, as the stock one, with Skyward's files in it.
    if not got_ramdisk.startswith(b"\x1f\x8b"):
        fail("the ramdisk is not gzip")
    entries = {name: (mode, data) for name, mode, data in newc_entries(gzip.decompress(got_ramdisk))}
    for name in (
        "system/bin/recovery",
        "skyward/device.toml",
        "skyward/system-init",
        "skyward/MiSansVF.ttf",
        "skyward/KirkMono-Regular.ttf",
        "skyward/KirkMono-OFL.txt",
        "prop.default",
        "system/etc/task_profiles.json",
        "system/etc/init/skyward-mtp.rc",
        "lib/firmware/goodix_firmware.bin",
        "lib/firmware/goodix_cfg_group.bin",
        "system/etc/firmware/goodix_firmware.bin",
    ):
        if name not in entries:
            fail(f"{name} is not in the ramdisk")
    if entries["skyward/device.toml"][1] != Path("devices/j716f.toml").read_bytes():
        fail("the ramdisk's device.toml is not the built one")
    props = entries["prop.default"][1]
    if b"ro.secure=0\nro.adb.secure=0\nro.debuggable=1\n" not in props:
        fail("the ramdisk does not carry Skyward's properties")
    for command in ("7za", "avbctl", "resetprop", "unzip", "zstd"):
        mode, data = entries[f"system/bin/{command}"]
        if not (mode & 0o170000 == 0o120000 and data == b"recovery"):
            fail(f"system/bin/{command} is not a link to recovery")

    print(f"OK: {image} ({len(raw)} bytes, kernel {ks}, ramdisk {rs}, dtb {dts})")
    print(f"sha256 {hashlib.sha256(raw).hexdigest()}")
    print(f"kernel sha256 {hashlib.sha256(got_kernel).hexdigest()}")


if __name__ == "__main__":
    main()
