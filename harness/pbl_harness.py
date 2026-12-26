#!/usr/bin/env python3
"""Unicorn harness for the MSM8953 PBL (BootROM) dump. Scope: EDL/Sahara only.

No device, no flashing, no network. The implementation lives in the `pbl`
package next to this file; run `--help` for the options.
"""

from pbl.cli import main

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        pass
