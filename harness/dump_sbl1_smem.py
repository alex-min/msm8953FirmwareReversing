#!/usr/bin/env python3
"""Harvest the real SMEM a genuine SBL1 run builds, as ground truth for QSEE.

A real SBL1 boot (PBL -> SBL1, the plain `-bios dumps/msm8953.bootrom.bin` path)
populates SMEM at 0x86300000 *before* it halts loading keymaster. That SMEM is
real device state -- item 0x89 carries the socinfo string "8953A-JAASANAZA-4000",
item 0x192 the RAM partition table (magics 0x9DA5E0A8/0xAF9EC4E2), plus the heap
header, version and boot items -- all of which qemu/msm8953.c synth_smem() only
guesses. msm8953.c loads dumps/sbl1_smem.bin at SMEM_BASE when present (env
PBL_SMEM to override, PBL_NO_REAL_SMEM to force the synthesis), so the TZ-boot
path (PBL_TZ_BOOT) feeds QSEE cold-init real SMEM instead of guesses.

This reads it out over the QEMU monitor with `xp` (pmemsave mangles the path in
this build) and writes dumps/sbl1_smem.bin. The output is device-derived and
gitignored, like the .mbn images -- regenerate it with this script, never commit.

Usage:
    .venv/bin/python harness/dump_sbl1_smem.py [out.bin] [--base HEX] [--size HEX]

Launch QEMU first, e.g.:
    qemu-system-aarch64 -M msm8953 -bios dumps/msm8953.bootrom.bin -nographic \
        -monitor unix:/tmp/mon,server,nowait
and wait ~18s for SBL1 to populate SMEM and halt, then run this against /tmp/mon.
"""
import argparse
import re
import socket
import struct
import sys
import time

DEFAULT_BASE = 0x86300000
DEFAULT_SIZE = 0x6000   # header + 512-entry TOC + used heap (free_offset ~0x5d18)


def read_words(sock_path, base, size):
    s = socket.socket(socket.AF_UNIX)
    s.connect(sock_path)
    time.sleep(0.5)

    def cmd(c):
        s.sendall((c + "\n").encode())
        time.sleep(0.45)
        out = b""
        while True:
            try:
                s.settimeout(0.3)
                chunk = s.recv(131072)
            except socket.timeout:
                break
            if not chunk:
                break
            out += chunk
        return out.decode(errors="replace")

    cmd("")
    words = {}
    for addr in range(base, base + size, 0x200):
        for line in cmd("xp /128wx 0x%x" % addr).splitlines():
            m = re.match(r"^0*([0-9a-f]{6,}): (.+)$", line)
            if not m:
                continue
            a = int(m.group(1), 16)
            for i, tok in enumerate(m.group(2).split()):
                if tok.startswith("0x"):
                    words[a + i * 4] = int(tok, 16)
    s.close()
    return words


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out", nargs="?", default="dumps/sbl1_smem.bin")
    ap.add_argument("--monitor", default="/tmp/mon")
    ap.add_argument("--base", type=lambda x: int(x, 0), default=DEFAULT_BASE)
    ap.add_argument("--size", type=lambda x: int(x, 0), default=DEFAULT_SIZE)
    args = ap.parse_args()

    words = read_words(args.monitor, args.base, args.size)
    blob = bytearray(args.size)
    for a, v in words.items():
        off = a - args.base
        if 0 <= off <= args.size - 4:
            struct.pack_into("<I", blob, off, v)

    with open(args.out, "wb") as f:
        f.write(blob)

    hi = 0xc0
    init, free_off, remaining, _ = struct.unpack_from("<4I", blob, hi)
    print("wrote %s (%d bytes), %d words read" % (args.out, len(blob), len(words)),
          file=sys.stderr)
    print("heap_info: initialized=%d free_offset=0x%x heap_remaining=0x%x"
          % (init, free_off, remaining), file=sys.stderr)
    if init != 1:
        print("WARNING: heap_info.initialized != 1 -- SBL1 may not have run far "
              "enough; wait longer after launch before dumping.", file=sys.stderr)


if __name__ == "__main__":
    main()
