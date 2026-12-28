"""Base class for peripheral models.

A model is anything that (a) installs Unicorn hooks and (b) gets a callback at
every instruction boundary. The boundary callback exists because Unicorn fires
memory hooks *before* the access completes: a register whose stored value must
depend on what was just written can only be fixed up after the store lands.
"""


class Model:
    #: short name used in the report
    name = "model"

    #: Whether `before_instruction` has anything to do this boundary. The runner
    #: skips the call while this is false, so a model that stages a fixup in its
    #: write hook must set it true there and clear it once drained. Models that
    #: never override `before_instruction` keep this false and are never called.
    pending = False

    def install(self, uc):
        """Register hooks on `uc`."""

    def bind_run(self, state):
        """Receive the shared RunState (carries the instruction counter) before
        the run starts. Default: ignore it."""

    def before_instruction(self, uc):
        """Called before a guest instruction, only while `pending` is true."""

    def describe(self):
        """Yield human-readable rows for the report."""
        return ()
