"""Minimal, incremental PM8953 responder behind the SPMI arbiter.

The arbiter model (`spmi.py`) only makes transactions *complete*; it returns 0 for
PMIC read data. SBL1's `pm_device_init` then enumerates PMIC peripherals and registers
resources, and fails when the registration finds nothing. This model answers the reads
SBL1 actually gates on, with values taken from SBL1's own compare instructions (not
guesses).

Geometry (from the SBL1 arbiter trace, see FINDINGS "SPMI PMIC-arbiter investigation"):
for a read, SBL1 writes the arbiter CMD to an observer channel block `+0x00` and reads
the result from the same block's `RDATA0` at `+0x18`. The v2 CMD format is
`opc<<27 | (addr&0xff)<<4 | bc` (`../linux/drivers/spmi/spmi-pmic-arb.c`), so opc 1 is a
read and `(cmd>>4)&0xff` is the peripheral register.

Currently answered:
- ID-block read (register 0x02, a 4-byte read covering regs 0x02..0x05): return a word
  whose PERPH_TYPE byte (register 0x04) is 0x51. SBL1's resource registration
  (`0x080419c0`) does `cmp r0,#0x51` on that byte at `0x08041a10` and registers the
  resource only when it matches; 0x51 is the firmware's literal.

Other reads return 0 until the matching firmware check is identified: PMIC init is a
cascade of resource registrations, each with its own compare.
"""
import os
import struct

from unicorn import UC_HOOK_MEM_WRITE

from .model import Model

OBSRVR_BASE = 0x02C00000
OBSRVR_SIZE = 0x00800000
BLOCK = 0x1000
R_CMD = 0x000
R_RDATA0 = 0x018

# PERPH_TYPE (register 0x04) the resource registration compares against (0x08041a10).
PERPH_TYPE = int(os.environ.get("PBL_PM8953_TYPE", "0x51"), 0)
TRACE = bool(os.environ.get("PBL_PM8953_TRACE"))


class Pm8953(Model):
    name = "pm8953"

    def install(self, uc):
        self.uc = uc
        self.answers = 0
        uc.hook_add(UC_HOOK_MEM_WRITE, self._on_cmd, None,
                    OBSRVR_BASE, OBSRVR_BASE + OBSRVR_SIZE - 1)

    def _on_cmd(self, uc, access, addr, size, value, user):
        if (addr & 0xFFF) != R_CMD:
            return True
        opc = (value >> 27) & 0x1F
        reg = (value >> 4) & 0xFF
        if opc == 1 and reg == 0x02:
            block = addr & ~0xFFF
            word = (0x01 << 24) | (PERPH_TYPE << 16)  # subtype=1, type, rev=0, reg02=0
            uc.mem_write(block + R_RDATA0, struct.pack("<I", word))
            self.answers += 1
            if TRACE:
                import sys
                print("pm8953: ID-block read on %#010x -> RDATA0 %#010x"
                      % (block, word), file=sys.stderr)
        return True

    def describe(self):
        if self.answers:
            yield OBSRVR_BASE, self.answers, \
                f"{self.name}: {self.answers} ID-block reads answered PERPH_TYPE={PERPH_TYPE:#x}"
