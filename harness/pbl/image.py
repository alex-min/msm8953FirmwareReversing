"""Loading the BootROM dump and applying patches before the run."""

import struct
import sys
from pathlib import Path

from .address_map import (
    FCSE_WRITE_OFF,
    FCSE_WRITE_WORD,
    ARM_NOP,
    ROM_BASE,
    ROM_SIZE,
    SCTLR_WRITE_MASK,
    SCTLR_WRITE_OFFS,
)

# Set by load() so the report can say what was changed and why.
NOTES = []


def _note(msg):
    NOTES.append(msg)


def load(path, keep_fcse=False, no_mmu=False, patch_addr=()):
    """Return the zero-padded ROM image with the requested patches applied."""
    NOTES.clear()
    image = Path(path).read_bytes()
    if len(image) > ROM_SIZE:
        sys.exit(f"dump is {len(image):#x} bytes, larger than the {ROM_SIZE:#x} window")
    rom = bytearray(image.ljust(ROM_SIZE, b"\x00"))

    # Emulator workaround (on by default). The MMU-enable function at 0x110478
    # opens with `mcr p15,0,r0,c13,c0,0` = FCSEIDR, carrying the caller's stale
    # r0 (0x00204801). QEMU 2.x (Unicorn 2's core) implements FCSE as
    # `address += FCSEIDR` for every VA < 0x02000000 *without* masking to the
    # PID field (bits 31:25). From then on every fetch of a ROM PC reads
    # 0x204801 + PC = zero-filled RAM while hooks still report the unmodified
    # PC: execution falls through every branch with no register effect. On
    # hardware only bits 31:25 count (ARMv7 FCSEIDR), and they are zero, so the
    # write is an identity -> NOP-ing it is the faithful model.
    if not keep_fcse:
        va = ROM_BASE + FCSE_WRITE_OFF
        word = struct.unpack_from("<I", rom, FCSE_WRITE_OFF)[0]
        if word == FCSE_WRITE_WORD:
            struct.pack_into("<I", rom, FCSE_WRITE_OFF, ARM_NOP)
            _note(f"fcse workaround: NOPed {va:#010x} (FCSEIDR write; QEMU omits the PID-field mask)")
        else:
            _note(f"fcse workaround: word at {va:#010x} is {word:#010x}, not the FCSEIDR write -- left alone")

    # Diagnostic: keep addressing flat by NOP-ing every SCTLR write. With the
    # FCSE workaround in place the PBL's identity page tables make this
    # unnecessary; keep it to compare the MMU-on and MMU-off paths.
    if no_mmu:
        n = 0
        for off in SCTLR_WRITE_OFFS:
            word = struct.unpack_from("<I", rom, off)[0]
            if word & 0xFFFF0FF0 == SCTLR_WRITE_MASK:
                struct.pack_into("<I", rom, off, ARM_NOP)
                n += 1
        _note(f"--no-mmu: patched {n} SCTLR writes to NOP")

    for spec in patch_addr:
        addr_s, word_s = spec.split(":")
        addr, word = int(addr_s, 0), int(word_s, 0)
        off = addr - ROM_BASE
        if not 0 <= off <= ROM_SIZE - 4:
            sys.exit(f"--patch-addr {spec}: outside the ROM window")
        old = struct.unpack_from("<I", rom, off)[0]
        struct.pack_into("<I", rom, off, word)
        _note(f"--patch-addr: {addr:#010x} {old:#010x} -> {word:#010x}")

    return bytes(rom), len(image)
