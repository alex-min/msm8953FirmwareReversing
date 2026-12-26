"""Unicorn harness for the MSM8953 PBL (BootROM) dump. Scope: EDL/Sahara only.

No device, no flashing, no network. The memory map, reset register contract
and milestone addresses come from docs/pbl_emulation_plan.md.

Module layout:
    address_map  static facts: memory map, milestones, key PBL addresses
    image        loading the dump and applying pre-run patches
    machine      building the Unicorn machine (mappings, reset contract)
    devices      stub register models and their hooks
    run          run state and instrumentation hooks
    report       end-of-run report
    cli          argument parsing and orchestration
"""
