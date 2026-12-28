"""Incremental PM8953 PMIC responder for the SBL1 boot.

The SPMI arbiter model (`spmi.py`) makes transactions *complete* but returns 0 for
read data, so SBL1's `pm_device_init` finds no peripherals and parks in the
`boot_error_handler`. This model answers the PMIC register reads SBL1 gates on, with
values taken from SBL1's own compare instructions (not guesses).

SBL1 reads PMIC registers through two helpers (addresses are SBL1 image VAs), both of
which carry the full `periph:reg` address the arbiter CMD does not (the v2 CMD holds
only the register byte; the peripheral is the channel/APID):
- `0x0803baa8(sid, addr, len, outbuf=r3)` — read `len` bytes of register `addr`.
- `0x0803ba68(sid, addr, outbuf=r2, _)`  — single-register read.

The peripheral/APID map lives in arbiter config SBL1 programs at runtime (not easily
reachable in the harness), so rather than seed the arbiter RDATA the model patches the
*result*: it records the output pointer at each helper's entry and, at the helper's
return epilogue (`0x0803ba82` / `0x0803bac2`), overwrites that buffer with the mapped
value and forces the success return (r0 = 0). No PC redirection (that is unreliable
under this Unicorn build); the helper runs normally and only its result is corrected.

`REGS` is keyed by the 16-bit `addr` and holds `(value, length)`. Each entry is from
SBL1's own check:
- `0x0102` (periph 1, reg 0x02, ID block): a word whose PERPH_TYPE byte (reg 0x04) is
  0x51 — the resource registration does `cmp r0,#0x51` at `0x08041a10`.
- `0x0804` (periph 8, reg 0x04): 1 — SBL1 does `cmp r0,#1` at `0x0803e3c2`.

Unmapped reads return 0, so each new PMIC wall surfaces as the boot advances and is
resolved by finding SBL1's compare and adding one `REGS` entry.
"""
import os
import struct
import sys

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                               UC_ARM_REG_R3)

from .model import Model

READ_LEN = 0x0803BAA8   # (sid, addr, len=r2, outbuf=r3)
READ_LEN_RET = 0x0803BAC2
READ_ONE = 0x0803BA68   # (sid, addr, outbuf=r2, _)
READ_ONE_RET = 0x0803BA82

PERPH_TYPE = int(os.environ.get("PBL_PM8953_TYPE", "0x51"), 0)
TRACE = bool(os.environ.get("PBL_PM8953_TRACE"))

# addr (periph<<8 | reg) -> (value, length in bytes)
REGS = {
    0x0102: ((0x01 << 24) | (PERPH_TYPE << 16), 4),  # periph1 ID block, TYPE=0x51
    0x0804: (0x01, 1),                                # periph8 reg4 must read 1
}


class Pm8953(Model):
    name = "pm8953"

    def install(self, uc):
        self.uc = uc
        self.answers = 0
        self._pend_len = None
        self._pend_one = None
        uc.hook_add(UC_HOOK_CODE, self._enter_len, None, READ_LEN, READ_LEN)
        uc.hook_add(UC_HOOK_CODE, self._enter_one, None, READ_ONE, READ_ONE)
        uc.hook_add(UC_HOOK_CODE, self._ret_len, None, READ_LEN_RET, READ_LEN_RET)
        uc.hook_add(UC_HOOK_CODE, self._ret_one, None, READ_ONE_RET, READ_ONE_RET)

    def _enter_len(self, uc, pc, size, user):
        self._pend_len = (uc.reg_read(UC_ARM_REG_R3), uc.reg_read(UC_ARM_REG_R1),
                          uc.reg_read(UC_ARM_REG_R2))

    def _enter_one(self, uc, pc, size, user):
        self._pend_one = (uc.reg_read(UC_ARM_REG_R2), uc.reg_read(UC_ARM_REG_R1), 1)

    def _ret_len(self, uc, pc, size, user):
        if self._pend_len is not None:
            self._apply(uc, *self._pend_len)
            self._pend_len = None

    def _ret_one(self, uc, pc, size, user):
        if self._pend_one is not None:
            self._apply(uc, *self._pend_one)
            self._pend_one = None

    def _apply(self, uc, outbuf, addr, length):
        value, vlen = REGS.get(addr, (0, length))
        n = min(length, vlen) if addr in REGS else length
        if n > 0:
            uc.mem_write(outbuf, struct.pack("<I", value & 0xFFFFFFFF).ljust(n, b"\0")[:n])
        uc.reg_write(UC_ARM_REG_R0, 0)
        self.answers += 1
        if TRACE:
            print("pm8953: read addr=%#06x (p%#x r%#x) -> %#x[%dB]"
                  % (addr, (addr >> 8) & 0xFF, addr & 0xFF, value, n), file=sys.stderr)

    def describe(self):
        if self.answers:
            yield READ_LEN, self.answers, \
                f"{self.name}: {self.answers} PMIC reads answered from the register map"
