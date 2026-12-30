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
    return (n + PAGE - 1) & ~(PAGE - 1)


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
    debug = sys.argv[4] == "debug" if len(sys.argv) > 4 else False
    raw = image.read_bytes()
    stock_raw = stock.read_bytes()

    if len(stock_raw) != PARTITION:
        fail(f"the stock recovery is {len(stock_raw)} bytes, not {PARTITION}")
    if hashlib.sha256(stock_raw).hexdigest() != STOCK_RECOVERY_SHA256:
        fail("the stock recovery is not the ZUI 15.0.485 one")
    sks = struct.unpack_from("<I", stock_raw, 8)[0]
    if kernel.name == "stock":
        # A debug variant that keeps the stock recovery's kernel: what it
        # should equal is the kernel the stock image carries.
        kernel_raw = stock_raw[PAGE:PAGE + sks]
        kernel_is_stock = True
    else:
        kernel_raw = kernel.read_bytes()
        kernel_is_stock = False
    if len(raw) != PARTITION:
        fail(f"the image is {len(raw)} bytes, not the {PARTITION}-byte partition")

    # The version 2 header points at the recovery DTBO, which lies after the
    # second bootloader and before the DTB.
    if raw[:8] != b"ANDROID!":
        fail("no ANDROID! magic")
    if struct.unpack_from("<I", raw, 40)[0] != 2:
        fail("not a boot header version 2 image")
    if struct.unpack_from("<I", raw, 36)[0] != PAGE:
        fail("not a 4096-byte page image")
    ks, rs, ss = (struct.unpack_from("<I", raw, at)[0] for at in (8, 16, 24))
    rdts, rdoff, dts = struct.unpack_from("<I", raw, 1632)[0], struct.unpack_from("<Q", raw, 1636)[0], struct.unpack_from("<I", raw, 1648)[0]

    kernel_at = PAGE
    ramdisk_at = kernel_at + align(ks)
    second_at = ramdisk_at + align(rs)
    dtbo_at = second_at + align(ss)
    dtb_at = dtbo_at + align(rdts)
    at = dtb_at + align(dts)
    got_kernel = raw[kernel_at:kernel_at + ks]
    got_ramdisk = raw[ramdisk_at:ramdisk_at + rs]
    got_second = raw[second_at:second_at + ss]
    got_dtbo = raw[dtbo_at:dtbo_at + rdts]
    got_dtb = raw[dtb_at:dtb_at + dts]
    if rdoff != dtbo_at:
        fail(f"the header points at the recovery DTBO at {rdoff}, not {dtbo_at}")
    if got_kernel != kernel_raw:
        fail("the kernel is not the expected one")
    if not kernel_is_stock and b"Linux version 4.19.325-perf" not in got_kernel:
        fail("the kernel does not name 4.19.325-perf")

    # The recovery DTBO and the DTB are the stock recovery's own.
    sks, srs, sss = (struct.unpack_from("<I", stock_raw, at)[0] for at in (8, 16, 24))
    srdts, sdts = struct.unpack_from("<I", stock_raw, 1632)[0], struct.unpack_from("<I", stock_raw, 1648)[0]
    sdtbo_at = PAGE + align(sks) + align(srs) + align(sss)
    sdtb_at = sdtbo_at + align(srdts)
    if got_dtbo != stock_raw[sdtbo_at:sdtbo_at + srdts]:
        fail("the recovery DTBO is not the stock recovery's")
    if got_dtb != stock_raw[sdtb_at:sdtb_at + sdts]:
        fail("the DTB is not the stock recovery's")
    if got_second:
        fail("the second bootloader is not empty")

    # The header ID is SHA-1 over every section and its size.
    ident = hashlib.sha1()
    for part in (got_kernel, got_ramdisk, got_second, got_dtbo, got_dtb):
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
    if debug:
        name = "system/etc/init/j716f-debug.rc"
        if name not in entries:
            fail(f"{name} is not in the ramdisk")
        if entries[name][1] != Path("j716f/debug-adb.rc").read_bytes():
            fail(f"{name} is not the debug script")

    print(f"OK: {image} ({len(raw)} bytes, kernel {ks}, ramdisk {rs}, dtbo {rdts}, dtb {dts})")
    print(f"sha256 {hashlib.sha256(raw).hexdigest()}")
    print(f"kernel sha256 {hashlib.sha256(got_kernel).hexdigest()}")


if __name__ == "__main__":
    main()
