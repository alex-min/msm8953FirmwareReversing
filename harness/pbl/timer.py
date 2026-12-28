"""Free-running timer frame used by SBL1's busy-wait delays.

SBL1 spins on a monotonic counter at 0x0b021000 to implement microsecond delays
(e.g. the loop at sbl1 0x0802738e: read the counter, loop until
`now - start >= delay`). The counter is memory-mapped and read directly as the
current tick; nothing in the emulator advances it, so every such delay would spin
forever.

This model derives the tick from the run's instruction counter and publishes it
into the frame's low/high words on read, so delays always elapse and an interval
measured between two reads is proportional to the instructions run between them.
Deriving it on read (rather than incrementing every instruction) keeps the model
off the per-instruction boundary callback entirely. It is a monotonic-time proxy,
not a cycle-accurate clock: the step is chosen so short boot delays clear quickly
without making a genuine timeout fire early.

0x0b021000 is the APCS timer region on MSM8953 (0x0b000000-0x0b200000); the PBL
used a different frame at 0x0b120000 (see devices.py). Only the counter words are
modelled, so nothing else in the region is disturbed.
"""

import struct

from unicorn import UC_HOOK_MEM_READ

from .model import Model

TIMER_BASE = 0x0B021000
TICKS_PER_INSN = 0x20  # counter advance per emulated instruction


class FreeRunningTimer(Model):
    name = "timer"

    def __init__(self):
        self.ticks = 0
        self.reads = 0
        self._state = None

    def bind_run(self, state):
        self._state = state

    def install(self, uc):
        uc.hook_add(UC_HOOK_MEM_READ, self._on_read, begin=TIMER_BASE, end=TIMER_BASE + 7)

    def _on_read(self, uc, access, address, size, value, _user):
        self.reads += 1
        # Tick == instructions executed so far * step: monotonic and proportional
        # to the work between two reads, exactly as a per-instruction increment was.
        n = self._state.n if self._state is not None else 0
        self.ticks = (n * TICKS_PER_INSN) & 0xFFFFFFFFFFFFFFFF
        uc.mem_write(TIMER_BASE, struct.pack("<Q", self.ticks))

    def describe(self):
        if self.reads:
            yield TIMER_BASE, self.reads, f"timer: free-running counter, {self.ticks} ticks"
