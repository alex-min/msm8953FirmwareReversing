"""Model of the BLSP1_UART1 TX path (0x078af000), enough for SBL1's console.

SBL1 writes boot-console output to UART1 through a chunked-transfer loop
(`0x08041ecc`). The loop sizes each chunk from the TX-FIFO capacity the driver
computes in its device-open routine (`0x08046108`): it reads the FIFO-geometry
register at `+0xDC` and programs `+0x44 = (1 << (reg0xDC & 0xF)) / 2`. The inner
writer (`0x0801703a`) then pushes bytes to the TX data register `+0x100`, bounded
by `free = reg[0x44] - level(reg[0x4C])`.

On real hardware `+0xDC` is a read-only FIFO-geometry register with a nonzero
value, so the capacity is nonzero and the FIFO drains. The harness has no UART
model, so the page auto-maps to zero RAM: the driver reads `+0xDC` as 0, programs
a 0-byte capacity, and the console-write loop at `0x08041f3e` spins forever on a
zero-length chunk. (The hang was previously mis-attributed to eMMC geometry; the
device is `/core/buses/uart/1`, i.e. `serial@78af000` in the MSM8953 DT.)

This model intercepts the UART page so the TX path behaves like a real,
instantly-draining UART: the FIFO-geometry register reports a nonzero size, the
TX level register reads empty, and the TX status reads ready, so every chunk
makes progress and the write completes. TX bytes are discarded (traced with
`PBL_UART_TRACE=1`).

Register offsets (base 0x078af000, 0x200-byte window per the DT):
  +0x44  TX FIFO capacity (bytes) -- driver WRITES this from +0xDC (left as RAM)
  +0x4C  TX FIFO level            -- level = (v & 0x7f) | (v >> 14); 0 = empty
  +0x100 TX FIFO data write       -- one byte per store
  +0xB4  TX status                -- bit0 read in the drain loop
  +0xDC  TX FIFO-geometry code    -- read-only; low nibble N, FIFO = 1 << N

Inference: these offsets are the Qualcomm UARTDM/BAM layout, not the mainline
`msm_serial` map, so the exact `+0xDC` value is not recoverable from the kernel.
``FIFO_CODE`` is set for the documented UARTDM 64-byte TX FIFO (N=7 -> capacity
64). Correctness does not depend on the exact size -- any nonzero capacity drains
-- so this only affects how many loop iterations the console write costs. Override
with ``PBL_UART_FIFO_CODE``.
"""

import os
import struct

from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

from .model import Model

UART1_BASE = 0x078AF000
UART_SIZE = 0x200

R_CAP = 0x44      # driver-programmed capacity, left as RAM
R_LEVEL = 0x4C    # TX FIFO level: read 0 (empty)
R_STATUS = 0xB4   # TX status: bit0 ready
R_TXDATA = 0x100  # TX FIFO data register
R_FIFO = 0xDC     # read-only FIFO-geometry code

FIFO_CODE = int(os.environ.get("PBL_UART_FIFO_CODE", "0x7"), 0)  # low nibble 7 -> 64-byte FIFO
TRACE = bool(os.environ.get("PBL_UART_TRACE"))


class Uart(Model):
    """BLSP1_UART1 TX model: FIFO-geometry + instant drain so SBL1's console
    write makes progress instead of spinning on a zero-length chunk."""

    name = "uart1"

    def __init__(self, base=UART1_BASE):
        self.base = base
        self.tx = bytearray()      # accumulates a line for the trace
        self.bytes_out = 0
        self.pending = True        # seed on the first boundary

    def install(self, uc):
        # The page is pre-mapped via MMIO_PAGES; seed the read-only registers so
        # the driver's first read of +0xDC returns a real geometry (the lazy
        # mapper would otherwise hand it a zero page before this model can act).
        self._seed(uc)
        uc.hook_add(UC_HOOK_MEM_WRITE, self._on_write, begin=self.base, end=self.base + UART_SIZE - 1)
        uc.hook_add(UC_HOOK_MEM_READ, self._on_read, begin=self.base, end=self.base + UART_SIZE - 1)

    def _seed(self, uc):
        uc.mem_write(self.base + R_FIFO, struct.pack("<I", FIFO_CODE))
        uc.mem_write(self.base + R_LEVEL, struct.pack("<I", 0))
        uc.mem_write(self.base + R_STATUS, struct.pack("<I", 1))

    def _on_read(self, uc, access, address, size, value, _user):
        # A read means the UART is live; keep the read-only registers asserted.
        self.pending = True

    def _on_write(self, uc, access, address, size, value, _user):
        off = address - self.base
        if off == R_TXDATA:
            b = value & 0xFF
            self.bytes_out += 1
            if TRACE:
                self.tx.append(b)
                if b == 0x0A:
                    import sys
                    sys.stderr.write("UART1: " + self.tx.decode("latin1", "replace"))
                    self.tx.clear()
        self.pending = True

    def before_instruction(self, uc):
        # Re-assert the read-only registers after any UART activity. The driver
        # never writes +0xDC/+0x4C/+0xB4, so this only runs around real traffic.
        if self.pending:
            self._seed(uc)
            self.pending = False

    def describe(self):
        if self.bytes_out:
            yield self.base, self.bytes_out, f"{self.name}: {self.bytes_out} TX bytes drained (console, discarded)"
