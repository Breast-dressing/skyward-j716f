#!/usr/bin/env python3
"""Check a Skyward recovery built on the working J716F TWRP 3.7.0_12 image.

The base keeps its version 2 header and kernel; its recovery DTBO and DTB
are the TWRP base's unless --dtbo/--dtb name the boot image's, which is
how the kernel-layer touch configuration replaces the recovery's. Skyward
replaces TWRP's recovery program and adds its own files. The image ends in
zeros, as TWRP's own image does, and fills the 100 MiB recovery partition.
"""
import hashlib
import lzma
import struct
import sys
from pathlib import Path

PAGE = 4096
PARTITION = 104857600
TWRP_SIZE = 61075456
TWRP_SHA256 = "71e13a215a9b2a7ab42f9bc68598dd08154273bd4589e290f480ef3da53bb4f6"
TWRP_KERNEL = b"Linux version 4.19.157-perf"
CUSTOM_KERNEL = b"Linux version 4.19.325-perf"


def align(n):
    return (n + PAGE - 1) & ~(PAGE - 1)


def pad4(n):
    return (n + 3) & ~3


def fail(message):
    print(f"FAIL: {message}")
    sys.exit(1)


def newc_entries(blob):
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


def sections(raw):
    if raw[:8] != b"ANDROID!":
        fail("no ANDROID! magic")
    if struct.unpack_from("<I", raw, 40)[0] != 2:
        fail("not a version 2 boot header")
    if struct.unpack_from("<I", raw, 36)[0] != PAGE:
        fail("not a 4096-byte page image")
    ks, rs, ss = (struct.unpack_from("<I", raw, at)[0] for at in (8, 16, 24))
    rdts = struct.unpack_from("<I", raw, 1632)[0]
    rdoff = struct.unpack_from("<Q", raw, 1636)[0]
    dts = struct.unpack_from("<I", raw, 1648)[0]
    kernel_at = PAGE
    ramdisk_at = kernel_at + align(ks)
    second_at = ramdisk_at + align(rs)
    dtbo_at = second_at + align(ss)
    dtb_at = dtbo_at + align(rdts)
    end = dtb_at + align(dts)
    if rdoff != dtbo_at:
        fail(f"the recovery DTBO offset is {rdoff}, not {dtbo_at}")
    if end > len(raw):
        fail("the sections run past the image")
    return {
        "kernel": raw[kernel_at:kernel_at + ks],
        "ramdisk": raw[ramdisk_at:ramdisk_at + rs],
        "second": raw[second_at:second_at + ss],
        "dtbo": raw[dtbo_at:dtbo_at + rdts],
        "dtb": raw[dtb_at:dtb_at + dts],
        "end": end,
        "sizes": (ks, rs, ss, rdts, dts),
    }


def main():
    if len(sys.argv) < 5:
        fail("usage: verify_twrp_image.py IMAGE KERNEL TWRP_BASE SKYWARD_BINARY [debug] [clean] [--dtb FILE] [--dtbo FILE] [--cmdline-file FILE]")
    positional = []
    debug = False
    clean = False
    dtb_file = dtbo_file = cmdline_file = None
    at = 1
    while at < len(sys.argv):
        arg = sys.argv[at]
        if arg == "debug":
            debug = True
            at += 1
        elif arg == "clean":
            clean = True
            at += 1
        elif arg in ("--dtb", "--dtbo", "--cmdline-file"):
            if at + 1 >= len(sys.argv):
                fail(f"{arg} needs a file")
            if arg == "--dtb":
                dtb_file = Path(sys.argv[at + 1])
            elif arg == "--dtbo":
                dtbo_file = Path(sys.argv[at + 1])
            else:
                cmdline_file = Path(sys.argv[at + 1])
            at += 2
        elif arg.startswith("--"):
            fail(f"unknown option {arg}")
        else:
            positional.append(arg)
            at += 1
    if len(positional) != 4:
        fail("usage: verify_twrp_image.py IMAGE KERNEL TWRP_BASE SKYWARD_BINARY [debug] [clean] [--dtb FILE] [--dtbo FILE] [--cmdline-file FILE]")
    image, kernel_arg, base, skyward = (Path(p) for p in positional)
    raw = image.read_bytes()
    base_raw = base.read_bytes()
    skyward_raw = skyward.read_bytes()

    if len(base_raw) != TWRP_SIZE:
        fail(f"the TWRP base is {len(base_raw)} bytes, not {TWRP_SIZE}")
    if hashlib.sha256(base_raw).hexdigest() != TWRP_SHA256:
        fail("the TWRP base is not the reference 3.7.0_12 image")
    if len(raw) != PARTITION:
        fail(f"the image is {len(raw)} bytes, not the {PARTITION}-byte partition")

    b = sections(base_raw)
    s = sections(raw)
    if kernel_arg.name == "twrp":
        expected_kernel = b["kernel"]
        custom_kernel = False
    else:
        expected_kernel = kernel_arg.read_bytes()
        custom_kernel = True
    if s["kernel"] != expected_kernel:
        fail("the kernel is not the expected one")
    if custom_kernel and CUSTOM_KERNEL not in s["kernel"]:
        fail("the custom kernel does not name 4.19.325-perf")
    if not custom_kernel and TWRP_KERNEL not in s["kernel"]:
        fail("the TWRP kernel does not name 4.19.157-perf")
    expected_dtbo = dtbo_file.read_bytes() if dtbo_file else b["dtbo"]
    expected_dtb = dtb_file.read_bytes() if dtb_file else b["dtb"]
    if s["dtbo"] != expected_dtbo:
        fail("the recovery DTBO is not the expected one")
    if s["dtb"] != expected_dtb:
        fail("the DTB is not the expected one")
    if s["second"]:
        fail("the second bootloader is not empty")

    base_cmdline = base_raw[64:64 + 512].split(b"\0")[0].decode()
    got_cmdline = raw[64:64 + 512].split(b"\0")[0].decode()
    if cmdline_file:
        expected_cmdline = cmdline_file.read_text(encoding="utf-8").strip()
        if got_cmdline != expected_cmdline:
            fail("the command line is not the expected one")
    elif not got_cmdline.startswith(base_cmdline):
        fail("the command line is not the TWRP base's")
    if "androidboot.selinux=permissive" not in got_cmdline:
        fail("the command line does not make SELinux permissive")

    ident = hashlib.sha1()
    for part in (s["kernel"], s["ramdisk"], s["second"], s["dtbo"], s["dtb"]):
        ident.update(part)
        ident.update(struct.pack("<I", len(part)))
    if raw[576:596] != ident.digest():
        fail("the boot header ID is not the one the sections make")

    if raw[-64:] != b"\0" * 64:
        fail("the TWRP-base image ends in an AVB footer or other data")
    if raw[s["end"]:].strip(b"\0"):
        fail("there is something between the boot image and the end of the partition")

    rd = s["ramdisk"]
    if len(rd) < 13 or rd[0] > 224:
        fail("the ramdisk is not LZMA alone")
    dict_size = struct.unpack_from("<I", rd, 1)[0]
    if dict_size < 4096 or dict_size & (dict_size - 1):
        fail("the LZMA dictionary size is not a power of two")
    try:
        cpio = lzma.decompress(rd)
    except Exception as e:
        fail(f"the LZMA ramdisk does not decompress: {e}")
    if not rd.startswith(b"\x5d"):
        fail("the ramdisk is not LZMA alone")
    entries = {name: (mode, data) for name, mode, data in newc_entries(cpio)}
    base_cpio = lzma.decompress(b["ramdisk"])
    base_entries = {name: (mode, data) for name, mode, data in newc_entries(base_cpio)}

    for name in (
        "skyward/device.toml",
        "skyward/system-init",
        "skyward/MiSansVF.ttf",
        "skyward/KirkMono-Regular.ttf",
        "skyward/KirkMono-OFL.txt",
        "prop.default",
        "system/etc/task_profiles.json",
        "lib/firmware/goodix_firmware.bin",
        "lib/firmware/goodix_cfg_group.bin",
        "system/etc/firmware/goodix_firmware.bin",
        "system/etc/firmware/goodix_cfg_group.bin",
    ):
        if name not in entries:
            fail(f"{name} is not in the ramdisk")
    if entries["skyward/device.toml"][1] != Path("devices/j716f.toml").read_bytes():
        fail("the ramdisk's device.toml is not the built one")
    if entries["system/bin/recovery"][1] != skyward_raw:
        fail("system/bin/recovery is not the Skyward built for the phone")
    for command in ("7za", "avbctl", "resetprop", "unzip", "zstd"):
        mode, data = entries[f"system/bin/{command}"]
        if not (mode & 0o170000 == 0o120000 and data == b"recovery"):
            fail(f"system/bin/{command} is not a link to recovery")
    if "system/etc/init/skyward-mtp.rc" in entries:
        fail("the stock-MTP init script is in the TWRP-base ramdisk")
    if debug:
        name = "system/etc/init/j716f-debug.rc"
        if name not in entries:
            fail(f"{name} is not in the ramdisk")
        if entries[name][1] != Path("j716f/debug-adb.rc").read_bytes():
            fail(f"{name} is not the debug script")
    props = entries["prop.default"][1]
    if b"ro.secure=0\nro.adb.secure=0\nro.debuggable=1\nro.ota.allow_downgrade=true\n" not in props:
        fail("the ramdisk does not carry Skyward's properties")
    if debug and b"skyward.force_adb=1\n" not in props:
        fail("the debug recovery does not force adb on")
    if b"ro.surface_flinger.primary_display_orientation=ORIENTATION_270" not in props:
        fail("the display orientation property was removed")
    if clean:
        if entries.get("init.recovery.service.rc", (0, b""))[1] != Path("j716f/init.recovery.service.rc").read_bytes():
            fail("init.recovery.service.rc is not the one that brings adb up")
        if b"goodix,swap-axis" in s["dtbo"] or b"goodix,x2x" in s["dtbo"]:
            fail("the recovery DTBO still carries a Goodix axis mapping")
        for name in (
            "FFiles",
            "twres",
            "system/bin/twrp",
            "system/etc/twrp.flags",
            "ramdisk-files.txt",
            "ramdisk-files.sha256sum",
            "system/bin/me.twrp.twrpapp.apk",
            "system/bin/privapp-permissions-twrpapp.xml",
            "system/bin/bash_twrp-timestamp",
            "system/bin/nano_twrp-timestamp",
            "system/bin/tzdata_twrp-timestamp",
            "twrp_ramdisk-timestamp",
            "system/lib64/libexfat_twrp.so",
            "system/lib64/libgpt_twrp.so",
            "system/lib64/libminuitwrp.so",
            "system/lib64/libtwrpdigest.so",
            "system/lib64/libtwrpmtp-ffs.so",
        ):
            if name in entries:
                fail(f"{name} was not removed from the recovery")
        if any(name.startswith("twres/") for name in entries):
            fail("the TWRP theme is still in the recovery")
        for name in ("vendor/firmware/goodix_firmware.bin", "vendor/firmware/goodix_cfg_group.bin"):
            if name not in entries:
                fail(f"{name} is not in the ramdisk")
            if entries[name][1] != Path("j716f/firmware", Path(name).name).read_bytes():
                fail(f"{name} is not the device's current Goodix file")
    base_files = ("system/etc/init/hw/init.rc", "init.recovery.usb.rc", "system/etc/init/servicemanager.rc")
    if not clean:
        base_files = ("system/bin/twrp",) + base_files
    for name in base_files:
        if name not in entries or entries[name][1] != base_entries[name][1]:
            fail(f"{name} is not the TWRP base's")
    if not any(name == "FFiles" or name.startswith("twres") for name in base_entries):
        fail("the base does not look like TWRP")

    print(f"OK: {image} ({len(raw)} bytes, kernel {len(s['kernel'])}, ramdisk {len(s['ramdisk'])}, dtbo {len(s['dtbo'])}, dtb {len(s['dtb'])})")
    print(f"sha256 {hashlib.sha256(raw).hexdigest()}")
    print(f"kernel sha256 {hashlib.sha256(s['kernel']).hexdigest()}")


if __name__ == "__main__":
    main()
