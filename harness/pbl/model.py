"""Base class for peripheral models.

A model is anything that (a) installs Unicorn hooks and (b) gets a callback at
every instruction boundary. The boundary callback exists because Unicorn fires
memory hooks *before* the access completes: a register whose stored value must
depend on what was just written can only be fixed up after the store lands.
"""


class Model:
    #: short name used in the report
    name = "model"

    def install(self, uc):
        """Register hooks on `uc`."""

    def before_instruction(self, uc):
        """Called before each guest instruction executes."""

    def describe(self):
        """Yield human-readable rows for the report."""
        return ()
