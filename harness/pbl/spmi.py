"""Model of the SPMI PMIC-arbiter transaction status, enough for SBL1's
`pm_device_init`.

SBL1 talks to the PMIC over the SPMI PMIC arbiter (`spmi@200f000` in the MSM8953
DT). It uses a unified arbiter base `0x02000000` and reaches the per-channel
blocks at region offsets `+0x400000` (chnls, writes) and `+0xc00000` (obsrvr,
reads); within a channel block the transaction STATUS register is at `+0x8`.

The transaction path (`0x08017bd8` -> wait `0x0804e55c`) reads STATUS and decodes
bit0 = DONE, bit1 = FAILURE, bit2 = DENIED, bit3 = DROPPED. The pre-issue check
`0x08017c6c` also tests bit0 and *returns an error unless it is set*
(`and r0,#1; cbz r0, <return 1>`), and the wait loop's timeout fallthrough
returns error code 8 -- which SBL1 logs as `SPMI Fatal: SPMI bus busy` and, after
eight retries, turns into `boot_error_handler.c:555`.

With no model the arbiter regions auto-map to zero, so STATUS reads bit0 = 0 and
every transaction reports "bus busy". Both readers want bit0 **set**, so a
faithful idealisation is an arbiter that completes each transaction immediately:
STATUS reports DONE with no error. This model pre-maps the chnls and obsrvr
regions and seeds every channel block's STATUS (`+0x8`) to `0x1` (DONE).

Inference (marked, overridable): transactions never FAILURE/DENIED/DROPPED
(bits 1..3 clear) -- a cooperative arbiter, like the instantly-draining UART and
instant CE models. The DONE = bit0 semantics are the firmware's own decode, not a
guess. The PMIC *read data* registers are left zero-backed: this model clears the
"bus busy" wall but does not yet answer PM8953 register reads (the next frontier).
Trace STATUS reads with ``PBL_SPMI_TRACE=1``.
"""

import os
import struct

from unicorn import UC_HOOK_MEM_READ

from .model import Model

# SBL1's unified arbiter base is 0x02000000; the channel regions sit at these
# offsets (DT spmi@200f000: chnls 0x02400000, obsrvr 0x02c00000).
CHNLS_BASE = 0x02400000
OBSRVR_BASE = 0x02C00000
REGION_SIZE = 0x00800000      # per the DT reg entries
BLOCK = 0x1000                # per-channel block stride
R_STATUS = 0x8                # transaction STATUS within a channel block

STATUS_DONE = int(os.environ.get("PBL_SPMI_STATUS", "0x1"), 0)  # bit0 DONE, no error
TRACE = bool(os.environ.get("PBL_SPMI_TRACE"))


class Spmi(Model):
    """SPMI PMIC-arbiter STATUS model: every channel block reports its last
    transaction DONE, so SBL1's pre-issue check and completion poll both pass
    instead of timing out as "bus busy"."""

    name = "spmi"

    def __init__(self, bases=(CHNLS_BASE, OBSRVR_BASE), size=REGION_SIZE):
        self.bases = bases
        self.size = size
        self.reads = 0

    def install(self, uc):
        # Pre-map the channel regions and seed each block's STATUS to DONE. The
        # pre-issue check (0x08017c6c) reads STATUS once and errors unless bit0 is
        # set, so the value must be present before the first read -- seed it now
        # rather than settle it at a later boundary.
        for base in self.bases:
            self._map(uc, base, self.size)
            done = struct.pack("<I", STATUS_DONE)
            for block in range(base, base + self.size, BLOCK):
                uc.mem_write(block + R_STATUS, done)
        if TRACE:
            for base in self.bases:
                uc.hook_add(UC_HOOK_MEM_READ, self._on_read,
                            begin=base, end=base + self.size - 1)

    @staticmethod
    def _map(uc, base, size):
        for page in range(base, base + size, 0x1000):
            try:
                uc.mem_map(page, 0x1000)
            except Exception:
                pass  # already mapped

    def _on_read(self, uc, access, address, size, value, _user):
        if (address & (BLOCK - 1)) == R_STATUS:
            self.reads += 1

    def describe(self):
        if TRACE and self.reads:
            yield self.bases[0], self.reads, f"{self.name}: {self.reads} STATUS reads (DONE)"
