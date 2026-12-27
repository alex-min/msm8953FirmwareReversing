"""Hand-kept stub registers, for devices that have no proper model.

Clock registers are deliberately not here: see clocks.py, which builds a
model from the Linux driver's layout and the kernel's generic semantics.

Unicorn fires memory hooks *before* the access completes, so a change made
inside a read hook is not seen by the load that triggered it, only by the next
one. That is enough for a "keep this bit set" stub.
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
    """Forces the bits in STUB_OR and counts how often each stub was read."""

    name = "stub"

    def __init__(self):
        self.hits = {}  # address -> number of reads

    def install(self, uc):
        uc.hook_add(UC_HOOK_MEM_READ, self._on_read)

    def _on_read(self, uc, access, address, size, value, _user):
        mask = STUB_OR.get(address)
        if mask is None:
            return
        self.hits[address] = self.hits.get(address, 0) + 1
        current = _word(uc, address)
        if current & mask != mask:
            uc.mem_write(address, struct.pack("<I", current | mask))

    def describe(self):
        for addr in sorted(self.hits):
            yield addr, self.hits[addr], f"stub {addr:#x}: OR {STUB_OR[addr]:#x} on read"
