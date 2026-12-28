#!/usr/bin/env bash
# Boot tz.mbn at EL3 under qemu-system-aarch64, per the spec in
# docs/el3_emulation_strategy.md ("Running tz.mbn under QEMU system").
#
# qemu-system-aarch64's full-system model is the only backend that implements
# SCR_EL3 / VBAR_EL3 vectoring, eret across ELs, secure state and real page-table
# walks -- all of which tz.mbn's EL3 entry exercises immediately. Unicorn (EL1)
# cannot, which is why this replaces the userspace lift for the EL3 firmware.
#
# Modes:
#   trace  (default)  run free, log every EL change / MMU fault / unimplemented
#                     MMIO under -d; this enumerates the real MMIO dependency
#                     order (option 2 in the note: model only what it hits).
#   gdb               halt at reset with a gdbstub on :1234 for single-stepping.
#
# Usage:
#   harness/qemu_tz.sh [trace|gdb] [seconds]
set -euo pipefail

cd "$(dirname "$0")/.."

IMG=dumps/tz.mbn
MODE=${1:-trace}
SECS=${2:-10}
LOG=qemu-tz.log

QEMU=$(command -v qemu-system-aarch64 || true)
if [ -z "$QEMU" ]; then
  echo "qemu-system-aarch64 not found. Install it with:" >&2
  echo "  sudo apt-get install -y qemu-system-arm" >&2
  exit 127
fi
[ -f "$IMG" ] || { echo "missing $IMG (gitignored firmware; keep it local)" >&2; exit 2; }

common=(
  "$QEMU"
  -machine virt,secure=on,virtualization=off,gic-version=2
  -cpu cortex-a53 -m 4G -nographic
  -net none
  -device loader,file="$IMG",cpu-num=0
  -d int,mmu,unimp,guest_errors -D "$LOG"
)

case "$MODE" in
  gdb)
    echo "halting at reset; gdbstub on :1234 (attach: gdb-multiarch, 'set architecture aarch64', 'target remote :1234')" >&2
    exec "${common[@]}" -S -s
    ;;
  trace)
    echo "tracing for ${SECS}s -> $LOG (EL changes, MMU faults, unimplemented MMIO)" >&2
    timeout "${SECS}" "${common[@]}" || true
    echo "--- first MMIO / fault lines ---" >&2
    grep -nE "unimp|Unimplemented|guest_errors|Taking exception|mmu" "$LOG" | head -40 || true
    ;;
  *)
    echo "unknown mode: $MODE (use trace or gdb)" >&2; exit 64 ;;
esac
