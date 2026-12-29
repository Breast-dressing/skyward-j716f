#!/bin/bash
# Build the J716F kernel Image from a checkout of the device's own kernel
# source, with the toolchain the kernel's own CI uses. The checkout is the
# tree at 4.19.325-5.15bpf; the output is the Image and what names it.
set -euo pipefail

kernel=${1:?usage: build-kernel.sh KERNEL_SOURCE OUTPUT_DIR}
out=${2:?usage: build-kernel.sh KERNEL_SOURCE OUTPUT_DIR}
out=$(realpath -m "$out")
cd "$kernel"

sudo apt-get update -qq
sudo apt-get install -y bc flex bison libssl-dev libelf-dev libtinfo5 libncurses5

tc=$RUNNER_TEMP/gcc
rm -rf "$tc"
git init -q "$tc"
git -C "$tc" fetch -q --depth=1 https://github.com/adithya2306/prebuilts_gcc_linux-x86_aarch64_aarch64-linaro-7.git d3a48c60798ff4bcb3c8c13db9b282c25979141f
git -C "$tc" checkout -q FETCH_HEAD
export PATH="$tc/bin:$PATH" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu-
aarch64-linux-gnu-gcc --version | head -1

make O=out vendor/j716f_defconfig
make O=out -j"$(nproc)" -k Image 2>&1 | tee build.log
test -f out/arch/arm64/boot/Image

mkdir -p "$out"
cp out/arch/arm64/boot/Image out/System.map out/Module.symvers "$out"/
cp out/.config "$out"/kernel.config
make -s O=out kernelrelease > "$out/kernelrelease"
git rev-parse HEAD > "$out/revision"

# The kernel the boot images of the phone are built from says so.
grep -aFq 'Linux version 4.19.325-perf' "$out/Image"
grep -q '^4.19.325-perf' "$out/kernelrelease"

(cd "$out" && sha256sum Image kernel.config System.map Module.symvers kernelrelease revision | tee SHA256SUMS)
