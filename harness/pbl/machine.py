"""Building the Unicorn machine: mappings, reset contract, initial registers."""

import struct

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_ALL
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_PC

from .address_map import (
    BIT5_CLEAR_SLOT,
    BOOT_CONFIG_0A2090,
    BOOT_CONFIG_0A601C,
    BOOT_MODE_REG,
    MMIO_PAGES,
    RAM_BASE,
    RAM_SIZE,
    ROM_ALIAS,
    ROM_BASE,
    ROM_SIZE,
    SRAM_BASE,
    SRAM_SIZE,
    STAGE2_ENTRY,
    WARM_COOKIE,
)


def build(rom, args):
    """Create the Uc instance for `rom` (zero-padded ROM image) and apply the
    reset-time state described by docs/pbl_emulation_plan.md."""
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)

    # ROM at both 0x0 (reset vector fetch) and 0x00100000 (VBAR). Writable only
    # so stores into it do not fault -- RomGuard puts the bytes straight back,
    # because the BootROM ignores writes (see pbl/rom.py).
    for base in (ROM_ALIAS, ROM_BASE):
        uc.mem_map(base, ROM_SIZE, UC_PROT_ALL)
        uc.mem_write(base, rom)

    uc.mem_map(SRAM_BASE, SRAM_SIZE, UC_PROT_ALL)
    uc.mem_map(RAM_BASE, RAM_SIZE, UC_PROT_ALL)
    for base, size in MMIO_PAGES.items():
        uc.mem_map(base, size, UC_PROT_ALL)
    for addr in args.map_page:
        uc.mem_map(int(addr, 0) & ~0xFFF, 0x1000, UC_PROT_ALL)

    _reset_contract(uc, args)
    if getattr(args, "qfprom", None):
        _load_qfprom(uc, args.qfprom)
    _reset_registers(uc)
    return uc


def _load_qfprom(uc, path):
    """Overlay a real QFPROM fuse dump at 0x000A0000, replacing the guessed
    boot-config seeds with the device's true fuse values. The dump spans the
    boot-config words the PBL reads (0xa2090, 0xa601c, 0xa602c, 0xa6010, ...);
    with real fuses the PBL takes the full hardware-init path, so DeviceModel's
    STUB_AND covers the extra self-clearing bits that path polls (e.g. 0x0b111050).
    WARM_COOKIE and BIT5_CLEAR_SLOT live outside 0xA0000-0xA7000 and are untouched."""
    data = path.read_bytes()
    uc.mem_write(0x000A0000, data)


def _w32(uc, address, value):
    uc.mem_write(address, struct.pack("<I", value & 0xFFFFFFFF))


def _reset_contract(uc, args):
    """Memory the PBL reads before it writes anything (see the register-contract
    table in docs/pbl_emulation_plan.md)."""
    _w32(uc, WARM_COOKIE, 1 if args.warm else 0)
    _w32(uc, BOOT_CONFIG_0A2090, 0)  # bit0 must be 0
    _w32(uc, 0x000A6010, 0)
    _w32(uc, BOOT_CONFIG_0A601C, 0x8)  # bit3 set -> use 0xa602c
    _w32(uc, 0x000A6060, 0)
    _w32(uc, 0x000A606C, 0)
    mode = (args.bootmode << 1) | (args.index << 6) | (0 if args.bit5_clear else 0x20)
    _w32(uc, BOOT_MODE_REG, mode)

    # The bit5-clear path reads a jump target from RAM; no code in the image
    # ever writes it, so seed it with the ROM's own stage-2 pointer.
    _w32(uc, BIT5_CLEAR_SLOT, STAGE2_ENTRY)


def _reset_registers(uc):
    uc.reg_write(UC_ARM_REG_CPSR, 0xD3)  # SVC, IRQ/FIQ masked (reset state)
    uc.reg_write(UC_ARM_REG_PC, ROM_ALIAS)  # fetch the reset vector at 0x0
