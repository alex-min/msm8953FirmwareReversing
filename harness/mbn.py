#!/usr/bin/env python3
"""Minimal capstone-based static helper for the MSM8953 .mbn ELF images.

Independent instruction-level cross-check, as AGENTS.md prescribes (REVA/Ghidra
are the primary RE path; capstone is the confirmation). Parses the ELF program
headers of an .mbn, maps LOAD segments by virtual address, and offers VA-based
read / disassemble / literal-search. ARM64 for tz.mbn, ARM for sbl1.mbn.

Usage:
    from harness.mbn import Image
    img = Image("dumps/tz.mbn")
    img.disasm(0x86500000, 24)            # entry prologue
    img.find_word(0x866fd000)             # VAs whose 4/8-byte word == constant
    img.xref_adrp(0x866fd000)             # adrp/adr page references (ARM64)

CLI:
    .venv/bin/python harness/mbn.py dumps/tz.mbn dis 0x86500000 24
    .venv/bin/python harness/mbn.py dumps/sbl1.mbn find 0x86500000
"""
import struct
import sys

import capstone

ELF_LOAD = 1


class Image:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()
        self._parse_elf()
        if self.is64:
            self.cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        else:
            self.cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        self.cs.detail = True

    def _parse_elf(self):
        d = self.data
        if d[:4] != b"\x7fELF":
            raise ValueError(f"{self.path}: not an ELF (maybe a raw dump -- use a raw reader)")
        self.is64 = d[4] == 2
        if self.is64:
            e_phoff = struct.unpack_from("<Q", d, 0x20)[0]
            e_phentsize = struct.unpack_from("<H", d, 0x36)[0]
            e_phnum = struct.unpack_from("<H", d, 0x38)[0]
            self.entry = struct.unpack_from("<Q", d, 0x18)[0]
        else:
            e_phoff = struct.unpack_from("<I", d, 0x1C)[0]
            e_phentsize = struct.unpack_from("<H", d, 0x2A)[0]
            e_phnum = struct.unpack_from("<H", d, 0x2C)[0]
            self.entry = struct.unpack_from("<I", d, 0x18)[0]
        self.segs = []  # (vaddr, filesz, memsz, offset, p_type)
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if self.is64:
                p_type = struct.unpack_from("<I", d, off)[0]
                p_offset = struct.unpack_from("<Q", d, off + 0x08)[0]
                p_vaddr = struct.unpack_from("<Q", d, off + 0x10)[0]
                p_filesz = struct.unpack_from("<Q", d, off + 0x20)[0]
                p_memsz = struct.unpack_from("<Q", d, off + 0x28)[0]
            else:
                p_type = struct.unpack_from("<I", d, off)[0]
                p_offset = struct.unpack_from("<I", d, off + 0x04)[0]
                p_vaddr = struct.unpack_from("<I", d, off + 0x08)[0]
                p_filesz = struct.unpack_from("<I", d, off + 0x10)[0]
                p_memsz = struct.unpack_from("<I", d, off + 0x14)[0]
            self.segs.append((p_vaddr, p_filesz, p_memsz, p_offset, p_type))

    def va_read(self, va, n):
        for vaddr, filesz, memsz, offset, _pt in self.segs:
            if vaddr <= va < vaddr + filesz:
                start = offset + (va - vaddr)
                avail = offset + filesz - start
                return self.data[start:start + min(n, avail)]
        return b""

    def disasm(self, va, count=16, out=sys.stdout):
        blob = self.va_read(va, count * 4 + 16)
        shown = 0
        for ins in self.cs.disasm(blob, va):
            print(f"  0x{ins.address:08x}  {ins.bytes.hex():<8}  {ins.mnemonic}\t{ins.op_str}", file=out)
            shown += 1
            if shown >= count:
                break
        if shown == 0:
            print(f"  (no instructions decoded at {va:#x})", file=out)

    def find_word(self, value):
        """Return VAs where the little-endian 4- or 8-byte word equals value."""
        hits = []
        width = 8 if (self.is64 and value > 0xFFFFFFFF) else 4
        needle = value.to_bytes(width, "little")
        for vaddr, filesz, _memsz, offset, _pt in self.segs:
            seg = self.data[offset:offset + filesz]
            start = 0
            while True:
                i = seg.find(needle, start)
                if i < 0:
                    break
                if i % 4 == 0:  # word-aligned only, to cut straddle noise
                    hits.append(vaddr + i)
                start = i + 1
        return hits

    def xref_adrp(self, target, scan_count=None):
        """ARM64 only: find adrp/adr whose computed page covers target's page."""
        if not self.is64:
            return []
        page = target & ~0xFFF
        hits = []
        for vaddr, filesz, _memsz, offset, pt in self.segs:
            if pt != ELF_LOAD:
                continue
            blob = self.data[offset:offset + filesz]
            for ins in self.cs.disasm(blob, vaddr):
                if ins.mnemonic in ("adrp", "adr"):
                    # op_str like "x0, #0x86700000"
                    try:
                        imm = int(ins.op_str.split("#")[-1], 0)
                    except ValueError:
                        continue
                    if (imm & ~0xFFF) == page:
                        hits.append((ins.address, ins.mnemonic, ins.op_str))
        return hits


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    img = Image(argv[1])
    print(f"# {argv[1]}: {'ELF64/AArch64' if img.is64 else 'ELF32/ARM'} entry={img.entry:#x} "
          f"segs={len(img.segs)}")
    cmd = argv[2]
    if cmd == "dis":
        va = int(argv[3], 0)
        count = int(argv[4], 0) if len(argv) > 4 else 24
        img.disasm(va, count)
    elif cmd == "find":
        val = int(argv[3], 0)
        hits = img.find_word(val)
        print(f"# word {val:#x}: {len(hits)} aligned hit(s)")
        for h in hits:
            print(f"  {h:#010x}")
    elif cmd == "adrp":
        val = int(argv[3], 0)
        for a, m, o in img.xref_adrp(val):
            print(f"  {a:#010x}  {m} {o}")
    elif cmd == "segs":
        for v, fz, mz, off, pt in img.segs:
            print(f"  va={v:#012x} filesz={fz:#x} memsz={mz:#x} off={off:#x} type={pt}")
    else:
        print("unknown command", cmd)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
