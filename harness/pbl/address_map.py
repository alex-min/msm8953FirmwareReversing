"""Static facts about the MSM8953 address space as the harness models it.

Everything here is either taken from docs/pbl_emulation_plan.md or was
established by a harness run; comments say which.
"""

ROM_BASE = 0x00100000
ROM_ALIAS = 0x00000000  # same image, for the reset vector fetch at 0x0
ROM_SIZE = 0x18000  # dump is 0x17fb2; window is probably exactly 0x18000

SRAM_BASE = 0x00118000
SRAM_SIZE = 0x18000  # covers the 0x100-stride slots up to 0x128100

RAM_BASE = 0x00200000
RAM_SIZE = 0x200000  # stack 0x205400, ctx 0x21863c, jump slot 0x210000

# Seeded MMIO pages (see the register-contract table in docs/pbl_emulation_plan.md).
MMIO_PAGES = {
    0x000A0000: 0x8000,  # boot-config block: 0xa2090 0xa6010 0xa601c 0xa602c 0xa6060 0xa606c
    0x004AB000: 0x1000,  # written by the 0x105910 path
    0x0073A000: 0x1000,  # 8-core register block
    0x01100000: 0x10000,  # 0x0110b000
    0x0193D000: 0x3000,  # 0x0193d000 + 0x100 (stops at 0x01940000)
    0x01940000: 0x1000,  # warm-boot cookie
    # dwc3 device controller the PBL brings up for Sahara: GCTL 0xc110,
    # GSNPSID 0xc120, GEVNTADR/SIZ/COUNT 0xc400, DCFG/DCTL/DSTS 0xc700,
    # DEPCMDPAR*/DEPCMD 0xc800.  Pre-mapped so pbl/dwc3.py can seed DSTS.
    0x0700C000: 0x1000,
    # PBL buffer arena. ctx+0x0c/+0x10 advertise 0x08005000..0x080fffff and the
    # 0x10f068 routine zero-fills all of it byte-by-byte (~0.5 M instructions);
    # small structs also live just below (0x08002ff0, copied from 0x1002a8).
    0x08000000: 0x100000,
    # BLSP1_UART1 (serial@78af000, DT reg 0x078af000 0x200). SBL1 writes its boot
    # console here; pre-mapped so pbl/uart.py can seed the read-only FIFO-geometry
    # register before SBL1's device-open reads it (the lazy mapper would hand back
    # a zero page first). Without it the console-write loop spins forever.
    0x078AF000: 0x1000,
}

# --- key PBL addresses ------------------------------------------------------
# (all VA; subtract ROM_BASE for the file offset)

RESET_ENTRY = 0x00100094
STAGE2_ENTRY = 0x001100A4
WARM_COOKIE = 0x01940000
BOOT_CONFIG_0A2090 = 0x000A2090  # bit0 must be 0
BOOT_CONFIG_0A601C = 0x000A601C  # bit3 set -> boot mode comes from 0xa602c
BOOT_MODE_REG = 0x000A602C  # [3:1] boot mode, [7:6] index, [5] init path
BIT5_CLEAR_SLOT = RAM_BASE + 0x10000  # ldr pc,[0x00210000] path reads from here

RAM_EVENT_LOG_FN = 0x00103E8C  # log(file, line, code, arg) -- the PBL's only "console"
CTX_ADDR = 0x0021863C  # get_ctx() result
CTX_FATAL_OFF = 0x38  # MMU-active guard (not a fatal flag): 1 = MMU on; in the log-fn
                      # crash arm it only adds a RAM scrub before the hang

# `mcr p15,0,r0,c13,c0,0` (FCSEIDR write) at the top of the 0x110478 function.
FCSE_WRITE_OFF = 0x1047C  # file offset within the ROM window
FCSE_WRITE_WORD = 0xEE0D0F10
ARM_NOP = 0xE1A00000

# Every `mcr p15,0,Rt,c1,c0,0` (SCTLR write) in the dump, as file offsets.
SCTLR_WRITE_OFFS = (
    0x10018,
    0x10028,
    0x1006C,
    0x10094,
    0x10464,
    0x10470,
    0x104B8,
    0x104C8,
)
SCTLR_WRITE_MASK = 0xEE010F10  # with Rt masked out -> 0xFFFF0FF0 compare

# Addresses whose reach answers a question in docs/pbl_emulation_plan.md.
MILESTONES = {
    0x00100094: "reset entry",
    0x00105910: "bit5 full-init path",
    0x001059E0: "pbl_ram_init",
    0x001059A4: "post-init hang (b .)",
    0x001100A4: "stage-2 entry",
    0x00110004: "MMU/cache disable",
    0x001035BC: "ctx dispatcher",
    0x00105CBC: "sahara packet validator",
    0x00105FB8: "sahara state machine",
    0x00106068: "ctx+0x34 read in sahara",
    0x00100258: "HANG zero-regs",
    0x00100290: "HANG secondary-core",
    0x00100244: "HANG vector slot",
}

HANG_LOOPS = {0x00100258, 0x00100290, 0x00100244, 0x001059A4, 0x001059B4}

# Past this address the dump holds literal pools / padding, not code.
ROM_TAIL_START = ROM_BASE + 0x1738C
