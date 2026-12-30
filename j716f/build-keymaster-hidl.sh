#!/usr/bin/env bash
# Build the small HIDL Keymaster 4.1 bridge library used when the phone's
# vendor still speaks Keymaster 4.1 HIDL instead of KeyMint AIDL.
#
# Usage: j716f/build-keymaster-hidl.sh <twrp-image> <skyward-pack> <output-dir>
#
# It downloads the Android 13 hardware/interfaces and libhidl sources, runs
# the prebuilt hidl-gen from LineageOS's build-tools mirror, and compiles the
# bridge against the HIDL client libraries that the TWRP base already ships.
set -euo pipefail

if [ "$#" -ne 3 ]; then
    echo "usage: $0 <twrp-image> <skyward-pack> <output-dir>" >&2
    exit 2
fi

image=$(realpath "$1")
packer=$(realpath "$2")
out=$(realpath -m "$3")
ndk=${ANDROID_NDK_HOME:?ANDROID_NDK_HOME is not set}
cxx="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang++"
if [ ! -x "$cxx" ]; then
    echo "missing NDK compiler $cxx" >&2
    exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
built="$work/built"
mkdir -p "$built" "$out"

# The HIDL client libraries are on the TWRP image.  Pull the few this bridge
# links against; the runtime image already carries them.
libs="$work/libs"
mkdir -p "$libs"
for path in \
    system/lib64/android.hardware.keymaster@4.1.so \
    system/lib64/android.hardware.keymaster@4.0.so \
    system/lib64/android.hardware.keymaster@3.0.so \
    system/lib64/libhidlbase.so \
    system/lib64/libhidltransport.so \
    system/lib64/libhwbinder.so \
    system/lib64/libutils.so \
    system/lib64/libbase.so \
    system/lib64/liblog.so \
    system/lib64/libcutils.so \
    system/lib64/libvndksupport.so \
    system/lib64/libhardware.so \
    system/lib64/libc++.so
do
    "$packer" cat "$image" "$path" > "$libs/$(basename "$path")"
done

# Android 13's hardware/interfaces and libhidl, pinned to the LineageOS 20
# branches the TWRP base's HIDL libraries were built from.
sources="$work/sources"
mkdir -p "$sources"
fetch() {
    local url=$1 outfile=$2
    curl -fsSL --retry 4 --retry-all-errors --max-time 180 "$url" -o "$outfile"
}
fetch "https://github.com/LineageOS/android_hardware_interfaces/archive/refs/heads/lineage-20.0.tar.gz" "$work/hw.tar.gz"
fetch "https://github.com/LineageOS/android_system_libhidl/archive/refs/heads/lineage-20.0.tar.gz" "$work/hidl.tar.gz"
fetch "https://github.com/LineageOS/android_system_core/archive/refs/heads/lineage-20.0.tar.gz" "$work/core.tar.gz"
fetch "https://github.com/LineageOS/android_system_libfmq/archive/refs/heads/lineage-20.0.tar.gz" "$work/fmq.tar.gz"
fetch "https://github.com/LineageOS/android_external_libcxx/archive/refs/heads/lineage-20.0.tar.gz" "$work/libcxx.tar.gz"
tar -xzf "$work/hw.tar.gz" -C "$sources"
tar -xzf "$work/hidl.tar.gz" -C "$sources"
tar -xzf "$work/core.tar.gz" -C "$sources"
tar -xzf "$work/fmq.tar.gz" -C "$sources"
tar -xzf "$work/libcxx.tar.gz" -C "$sources"
hw=$(find "$sources" -maxdepth 1 -type d -name 'android_hardware_interfaces-*' | head -1)
hidl=$(find "$sources" -maxdepth 1 -type d -name 'android_system_libhidl-*' | head -1)
core=$(find "$sources" -maxdepth 1 -type d -name 'android_system_core-*' | head -1)
fmq=$(find "$sources" -maxdepth 1 -type d -name 'android_system_libfmq-*' | head -1)
libcxx=$(find "$sources" -maxdepth 1 -type d -name 'android_external_libcxx-*' | head -1)
if [ -z "$hw" ] || [ -z "$hidl" ] || [ -z "$core" ] || [ -z "$fmq" ] || [ -z "$libcxx" ]; then
    echo "source downloads did not unpack as expected" >&2
    exit 1
fi

# libcxx's include/__cxxabi_config.h is a symlink into the sibling
# libcxxabi tree.  LineageOS no longer carries that tree at 20.0, so give
# the two ABI headers the NDK carries at the path the symlink expects.
ndk_cxx="$ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include/c++/v1"
mkdir -p "$sources/libcxxabi/include"
for header in __cxxabi_config.h cxxabi.h; do
    if [ -f "$ndk_cxx/$header" ]; then
        cp "$ndk_cxx/$header" "$sources/libcxxabi/include/$header"
    fi
done

host_libs="$work/host-libs"
mkdir -p "$host_libs"
fetch "https://github.com/LineageOS/android_prebuilts_build-tools/raw/lineage-20.0/linux-x86/bin/hidl-gen" "$work/hidl-gen"
fetch "https://github.com/LineageOS/android_prebuilts_build-tools/raw/lineage-20.0/linux-x86/lib64/libc++.so" "$host_libs/libc++.so"
chmod +x "$work/hidl-gen"
gen="$work/gen"
mkdir -p "$gen"
LD_LIBRARY_PATH="$host_libs${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "$work/hidl-gen" -o "$gen" -L c++-headers \
    -r android.hardware:"$hw" \
    -r android.hidl:"$hidl/transport" \
    android.hidl.base@1.0 \
    android.hidl.manager@1.0 \
    android.hardware.keymaster@3.0 \
    android.hardware.keymaster@4.0 \
    android.hardware.keymaster@4.1

# The bridge only needs the header-only tag helpers; it deliberately does not
# link the Keymaster support libraries, whose AIDL helpers are not involved.
includes=(
    -I"$gen"
    -I"$hw/keymaster/4.0/support/include"
    -I"$hidl/base/include"
    -I"$hidl/transport/include"
    -I"$core/libcutils/include"
    -I"$core/libutils/include"
    -I"$fmq/base"
    -I"$fmq/include"
)

# The TWRP libraries were built against the platform libc++ (std::__1);
# NDK's libc++ uses std::__ndk1.  Compile with the platform C++ headers and
# link TWRP's libc++, or every C++ symbol crossing into the HIDL libraries
# would be missing.
cxx_flags=(
    -nostdinc++
    -D_LIBCPP_SUPPORT_XLOCALE_POSIX_L_FALLBACK_H
    -I"$libcxx/include"
    -idirafter "$ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include/c++/v1"
)

# Keep the generated headers beside the library for diagnostics and so a
# changed HIDL source can be compared with what was compiled.
mkdir -p "$out/generated"
cp -r "$gen"/. "$out/generated"/

"$cxx" -std=c++17 -O2 -fPIC -shared \
    "${cxx_flags[@]}" \
    -Wl,-soname,libj716f_keymaster_hidl.so \
    -Wl,--allow-shlib-undefined \
    "${includes[@]}" \
    j716f/keymaster-hidl.cpp \
    -L"$libs" \
    -nostdlib++ \
    -Wl,-rpath-link,"$libs" \
    -l:android.hardware.keymaster@4.1.so \
    -l:android.hardware.keymaster@4.0.so \
    -l:android.hardware.keymaster@3.0.so \
    -lhidlbase -lhidltransport -lutils -lbase -llog -lcutils -lhwbinder -lhardware \
    -lc++ -lc -lm -ldl \
    -o "$built/libj716f_keymaster_hidl.so"

cp "$built/libj716f_keymaster_hidl.so" "$out/libj716f_keymaster_hidl.so"
file "$out/libj716f_keymaster_hidl.so"
