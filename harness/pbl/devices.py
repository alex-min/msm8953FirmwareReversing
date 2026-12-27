"""Hand-kept stub registers, for devices that have no proper model.

Clock registers are deliberately not here: see clocks.py, which builds a
model from the Linux driver's layout and the kernel's generic semantics.

Unicorn fires memory hooks *before* the access completes, so a change made
inside a read hook is not seen by the load that triggered it, only by the next
one. That is enough for a "keep this bit set" (STUB_OR) or "let this bit clear"
(STUB_AND) stub: a poll loop reads the word more than once.
"""

import struct

from unicorn import UC_HOOK_MEM_READ

from .model import Model

# Read-side: words that must always carry a status bit.
# address -> OR-mask forced into memory when the word is read.
STUB_OR = {
    0x0B12102C: 0x4,  # timer block 0x0b121000: PBL writes 0x13 to +0x28, sets
    # +0x2c bit0 and polls +0x2c bit2 until SET (wait_for_bit at 0x117310)
    0x000E1140: 0x2000000,  # SBL1 crypto/PRNG region status: bit25 ready (bit26
    # error stays clear) for the handshake at sbl1 0x080181ea
    0x000E1004: 0x1,  # SBL1 0xe1000 mailbox: bit0 RX-ready (probe) at 0x8018196
}

# Read-side: self-clearing "start/busy" bits. address -> mask cleared on read, so
# a bit the PBL sets to kick off an operation reads back as done. wait_for_bit
# (0x117310) returns success when the polled bit is *clear*.
STUB_AND = {
    0x0B111050: 0x1,  # APCS cluster: real boot-config takes the full CPU/APCS init
    # (not the simplified path the reset-contract seeds pick); the PBL writes bit0
    # here and polls it clear (wait_for_bit lr=0x11697c). Needed with --qfprom.
    0x0B1D1050: 0x1,  # second APCS cluster frame, same self-clearing bit0 poll
    # (wait_for_bit lr=0x116b20). Needed with --qfprom.
    0x01831018: 0x80,  # a GCC clock-config register the full-init path programs
    # (0x100 -> 0x500 -> 0xc500 -> 0xc580): bit7 is a self-clearing apply bit the PBL
    # sets then polls clear (wait_for_bit lr=0x1167e8). Needed with --qfprom.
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


class DeviceModel(Model):
    """Forces the STUB_OR bits set and the STUB_AND bits clear on read, and
    counts how often each stub was read."""

    name = "stub"

    def __init__(self):
        self.hits = {}  # address -> number of reads

    def install(self, uc):
        uc.hook_add(UC_HOOK_MEM_READ, self._on_read)

    def _on_read(self, uc, access, address, size, value, _user):
        or_mask = STUB_OR.get(address)
        and_mask = STUB_AND.get(address)
        if or_mask is None and and_mask is None:
            return
        self.hits[address] = self.hits.get(address, 0) + 1
        current = _word(uc, address)
        new = (current | or_mask if or_mask else current)
        new = (new & ~and_mask if and_mask else new) & 0xFFFFFFFF
        if new != current:
            uc.mem_write(address, struct.pack("<I", new))

    def describe(self):
        for addr in sorted(self.hits):
            if addr in STUB_OR:
                yield addr, self.hits[addr], f"stub {addr:#x}: OR {STUB_OR[addr]:#x} on read"
            else:
                yield addr, self.hits[addr], f"stub {addr:#x}: clear {STUB_AND[addr]:#x} on read"
