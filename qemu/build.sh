#!/usr/bin/env bash
# Build qemu-system-aarch64 with the custom MSM8953 machine (qemu/msm8953.c).
#
# The MSM8953 core is a cortex-a53, which runs both AArch64 (so TZ executes at
# EL3, the real secure monitor) and AArch32 (PBL/SBL1/abl). That needs the
# aarch64-softmmu target (qemu-system-arm has no 64-bit CPU). The QEMU source
# tree lives outside the repo; this copies our machine file in, registers it
# idempotently, and builds the aarch64-softmmu target. Re-run after editing
# qemu/msm8953.c.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
QEMU_SRC="${QEMU_SRC:-$HOME/.local/src/qemu}"
BUILD="$QEMU_SRC/build-msm8953-a64"

[ -d "$QEMU_SRC/hw/arm" ] || { echo "QEMU source not at $QEMU_SRC (set QEMU_SRC)"; exit 2; }

cp "$HERE/msm8953.c" "$QEMU_SRC/hw/arm/msm8953.c"
cp "$HERE/gcc_regs.h" "$QEMU_SRC/hw/arm/gcc_regs.h"
cp "$HERE/sdc.h" "$QEMU_SRC/hw/arm/sdc.h"
cp "$HERE/crypto.h" "$QEMU_SRC/hw/arm/crypto.h"
cp "$HERE/bam.h" "$QEMU_SRC/hw/arm/bam.h"
cp "$HERE/sbl_timer.h" "$QEMU_SRC/hw/arm/sbl_timer.h"
cp "$HERE/uart.h" "$QEMU_SRC/hw/arm/uart.h"
cp "$HERE/spmi.h" "$QEMU_SRC/hw/arm/spmi.h"

# Register the machine (idempotent).
MESON="$QEMU_SRC/hw/arm/meson.build"
grep -q "msm8953.c" "$MESON" || \
  sed -i "/arm_ss.add(when: 'CONFIG_ARM_VIRT', if_true: files('virt.c'))/a arm_ss.add(when: 'CONFIG_MSM8953', if_true: files('msm8953.c'))" "$MESON"

KCONFIG="$QEMU_SRC/hw/arm/Kconfig"
grep -q "^config MSM8953" "$KCONFIG" || cat >> "$KCONFIG" <<'EOF'

config MSM8953
    bool
    default y
    depends on TCG && ARM
EOF

# QEMU's build needs a Python whose venv can bootstrap pip; the repo .venv has
# distlib installed for exactly this (the system python is PEP-668 locked).
PYTHON="${PYTHON:-$HERE/../.venv/bin/python}"

if [ ! -f "$BUILD/build.ninja" ]; then
  mkdir -p "$BUILD"
  ( cd "$BUILD" && ../configure \
      --python="$PYTHON" \
      --target-list=aarch64-softmmu \
      --disable-docs --disable-gtk --disable-sdl --disable-vnc \
      --disable-tools --disable-guest-agent --disable-slirp \
      --audio-drv-list= )
fi

ninja -C "$BUILD" qemu-system-aarch64
echo
echo "built: $BUILD/qemu-system-aarch64"
