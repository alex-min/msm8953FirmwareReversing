"""Stub models for device registers the PBL polls.

Three kinds, each named for the handshake it stands in for. All were found
from traces, not from vendor documentation; the comments cite the PBL code
that depends on each one.

Unicorn quirk that shapes this module: UC_HOOK_MEM_WRITE fires before the
store commits and UC_HOOK_MEM_READ fires before the load completes, so a
change made inside a hook is not seen by the access that triggered it -- only
by the next one.
"""

import struct

from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

# Read-side: words that must always carry a status bit.
# address -> OR-mask forced into memory when the word is read.
STUB_OR = {
    0x0B12102C: 0x4,  # timer block 0x0b121000: PBL writes 0x13 to +0x28, sets
    # +0x2c bit0, polls +0x2c bit2 (wait_for_bit at 0x117310, found 0x116518)
    # GCC clock-branch control regs. The PBL writes |1 (enable) and then
    # wait_for_bit(addr, 0x80000000) (<=1000 timer ticks). Bit meaning inferred
    # from the PBL's own wait, not from hw docs.
    0x0182602C: 0x80000000,
    0x0182701C: 0x80000000,
    0x01842018: 0x80000000,
    0x0184201C: 0x80000000,
    0x01843018: 0x80000000,
    0x0184301C: 0x80000000,
}

# Read-side: words that must have certain bits forced CLEAR.
# address -> AND-mask applied to the value in memory when the word is read.
STUB_AND = {
    0x01816004: 0xFFFFFFFE,  # CMD_RCGR of the first clock programmed: 0x11643c
    # sets bit0 (0x1164c8) and polls for it to clear (0x116538)
}

# Write-side: registers whose bits clear themselves after being written.
# The RCGR program at 0x11643c sets CMD_RCGR bit0 and polls until bit0 reads 0
# (hardware "update done"). address -> mask to drop after a write.
STUB_SELFCLR = {
    0x01842008: 0x1,  # SDCC1_APPS CMD_RCGR (CFG_RCGR 0x01842004 from DAT_0011704c)
    0x01843008: 0x1,  # SDCC2_APPS CMD_RCGR (CFG_RCGR 0x01843004 from DAT_00117054)
}

ACCESS_KIND = {  # Unicorn 2 passes the raw uc_mem_type enum to unmapped hooks
    19: "read",
    20: "write",
    21: "fetch",
    1: "read",  # legacy codes
    2: "write",
    3: "fetch",
}


def _word(uc, address):
    raw = bytes(uc.mem_read(address, 4))
    return struct.unpack("<I", raw)[0] if len(raw) == 4 else 0


class DeviceModel:
    """Installs the stub hooks and counts how often each stub was hit."""

    def __init__(self):
        self.hits = {}  # address -> number of hook invocations
        self._selfclr_pending = set()

    def install(self, uc):
        uc.hook_add(UC_HOOK_MEM_READ, self._on_read)
        uc.hook_add(UC_HOOK_MEM_WRITE, self._on_write)

    def before_instruction(self, uc):
        """Apply self-clearing bits. Call at every instruction boundary: the
        write hook only marks the register, the store itself commits later."""
        for a in self._selfclr_pending:
            uc.mem_write(a, struct.pack("<I", _word(uc, a) & ~STUB_SELFCLR[a]))
        self._selfclr_pending.clear()

    def _hit(self, address):
        self.hits[address] = self.hits.get(address, 0) + 1

    def _on_read(self, uc, access, address, size, value, _user):
        mask = STUB_OR.get(address)
        if mask is not None:
            self._hit(address)
            current = _word(uc, address)
            if current & mask != mask:
                uc.mem_write(address, struct.pack("<I", current | mask))
        keep = STUB_AND.get(address)
        if keep is not None:
            self._hit(address)
            current = _word(uc, address)
            if current & keep != current:
                uc.mem_write(address, struct.pack("<I", current & keep))

    def _on_write(self, uc, access, address, size, value, _user):
        if address in STUB_SELFCLR:
            self._hit(address)
            self._selfclr_pending.add(address)

    def describe(self):
        """Yield (address, hits, what) for the report."""
        for addr in sorted(self.hits):
            if addr in STUB_OR:
                what = f"OR {STUB_OR[addr]:#x} on read"
            elif addr in STUB_AND:
                what = f"AND {STUB_AND[addr]:#x} on read"
            else:
                what = f"self-clear {STUB_SELFCLR[addr]:#x} on write"
            yield addr, self.hits[addr], what
