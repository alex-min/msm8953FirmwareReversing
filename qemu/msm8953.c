/*
 * Minimal MSM8953 (Snapdragon 425/625) machine for booting the PBL BootROM
 * and SBL1 under qemu-system-arm.
 *
 * This mirrors the memory map the Unicorn PBL harness uses
 * (harness/pbl/address_map.py): the BootROM at 0x00100000 (aliased at 0x0 for
 * the reset-vector fetch), the OCIMEM/SRAM/RAM regions the PBL and SBL1 touch,
 * and the SBL1 load arena at 0x08000000. Every other access lands in
 * unmapped space; ignore_memory_transaction_failures makes those read 0 and
 * drop writes, exactly like the harness's lazy "map the page to zero RAM"
 * behaviour, so the PBL runs and each peripheral it actually needs surfaces as
 * a wall to be modelled next (the same bring-up order the harness followed).
 *
 * Firmware (OEM-copyrighted, kept local) is supplied on the command line:
 *   -bios dumps/msm8953.bootrom.bin           (loaded as ROM at 0x100000 + 0x0)
 *   -device loader,file=dumps/qfprom.bin,addr=0xa0000   (fuse / boot-config)
 *
 * This code is licensed under the GPL, version 2 or later.
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "hw/boards.h"
#include "hw/arm/boot.h"
#include "hw/loader.h"
#include "exec/address-spaces.h"
#include "sysemu/sysemu.h"
#include "target/arm/cpu.h"

/* From harness/pbl/address_map.py. */
#define ROM_BASE   0x00100000
#define ROM_ALIAS  0x00000000
#define ROM_SIZE   0x00018000
#define QFPROM_BASE 0x000a0000
#define QFPROM_SIZE 0x00008000
#define SRAM_BASE  0x00118000
#define SRAM_SIZE  0x00018000
#define RAM_BASE   0x00200000
#define RAM_SIZE   0x00200000
#define ARENA_BASE 0x08000000   /* SBL1 load arena; SBL1 entry is 0x08008010 */
#define ARENA_SIZE 0x00100000

#define MMIO_BASE  0x00000000   /* catch-all peripheral IO, below RAM/ROM */
#define MMIO_SIZE  0x10000000

/*
 * Peripheral registers the PBL polls, ported from the Unicorn harness
 * (harness/pbl/devices.py STUB_OR/STUB_AND, harness/pbl/plls.py lock bits).
 * Everything else reads back what was last written (a sparse RAM-like store),
 * mirroring the harness's RAM-backed MMIO; 0 when never written.
 */
typedef struct {
    GHashTable *store;  /* addr -> last value written */
} Msm8953Mmio;

/* OR-mask forced set on read: a status bit the PBL waits to see SET. */
static const struct { hwaddr addr; uint32_t mask; } stub_or[] = {
    { 0x0b12102c, 0x00000004 },  /* timer 0x0b121000: poll +0x2c bit2 set */
    { 0x000e1140, 0x02000000 },  /* crypto/PRNG status: bit25 ready */
    { 0x000e1004, 0x00000001 },  /* 0xe1000 mailbox: bit0 RX-ready */
    { 0x01821000, 0xc0000000 },  /* GPLL0 status: ACTIVE|LOCK (plls.py) */
};

/* AND-mask forced clear on read: a self-clearing "start/busy" bit. */
static const struct { hwaddr addr; uint32_t mask; } stub_and[] = {
    { 0x0b111050, 0x00000001 },  /* APCS cluster apply bit0 (full-init path) */
    { 0x0b1d1050, 0x00000001 },  /* second APCS cluster frame */
    { 0x01831018, 0x00000080 },  /* GCC clock-config apply bit7 */
};

static uint64_t msm8953_mmio_read(void *opaque, hwaddr off, unsigned size)
{
    Msm8953Mmio *s = opaque;
    uint32_t v = GPOINTER_TO_UINT(g_hash_table_lookup(s->store,
                                  GUINT_TO_POINTER((uint32_t)off)));
    for (size_t i = 0; i < ARRAY_SIZE(stub_or); i++) {
        if (stub_or[i].addr == off) {
            v |= stub_or[i].mask;
        }
    }
    for (size_t i = 0; i < ARRAY_SIZE(stub_and); i++) {
        if (stub_and[i].addr == off) {
            v &= ~stub_and[i].mask;
        }
    }
    return v;
}

static void msm8953_mmio_write(void *opaque, hwaddr off, uint64_t val,
                               unsigned size)
{
    Msm8953Mmio *s = opaque;
    g_hash_table_insert(s->store, GUINT_TO_POINTER((uint32_t)off),
                        GUINT_TO_POINTER((uint32_t)val));
}

static const MemoryRegionOps msm8953_mmio_ops = {
    .read = msm8953_mmio_read,
    .write = msm8953_mmio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
};

static void msm8953_ram(const char *name, hwaddr base, uint64_t size)
{
    MemoryRegion *mr = g_new(MemoryRegion, 1);
    memory_region_init_ram(mr, NULL, name, size, &error_fatal);
    memory_region_add_subregion(get_system_memory(), base, mr);
}

static void msm8953_init(MachineState *machine)
{
    MemoryRegion *sysmem = get_system_memory();
    MemoryRegion *rom = g_new(MemoryRegion, 1);
    MemoryRegion *rom_alias = g_new(MemoryRegion, 1);
    MemoryRegion *mmio = g_new(MemoryRegion, 1);
    Msm8953Mmio *mmio_state = g_new0(Msm8953Mmio, 1);
    ARMCPU *cpu;

    cpu = ARM_CPU(object_new(machine->cpu_type));
    qdev_realize(DEVICE(cpu), NULL, &error_fatal);

    /* Catch-all peripheral IO, below the RAM/ROM regions (priority -1): any
     * access not landing in real memory goes through the register model. */
    mmio_state->store = g_hash_table_new(NULL, NULL);
    memory_region_init_io(mmio, NULL, &msm8953_mmio_ops, mmio_state,
                          "msm8953.mmio", MMIO_SIZE);
    memory_region_add_subregion_overlap(sysmem, MMIO_BASE, mmio, -1);

    /* BootROM: read-only (stores into it are dropped, not faulted -- the real
     * block ignores writes, see harness/pbl/rom.py), mapped at 0x100000 and
     * aliased at 0x0 so the reset-vector fetch at 0x0 reads the same image. */
    memory_region_init_rom(rom, NULL, "msm8953.bootrom", ROM_SIZE, &error_fatal);
    memory_region_add_subregion(sysmem, ROM_BASE, rom);
    memory_region_init_alias(rom_alias, NULL, "msm8953.bootrom.alias",
                             rom, 0, ROM_SIZE);
    memory_region_add_subregion(sysmem, ROM_ALIAS, rom_alias);

    if (machine->firmware) {
        if (load_image_mr(machine->firmware, rom) < 0) {
            error_report("could not load BootROM '%s'", machine->firmware);
            exit(1);
        }
    } else {
        error_report("no BootROM: pass -bios dumps/msm8953.bootrom.bin");
        exit(1);
    }

    msm8953_ram("msm8953.qfprom", QFPROM_BASE, QFPROM_SIZE);
    msm8953_ram("msm8953.sram", SRAM_BASE, SRAM_SIZE);
    msm8953_ram("msm8953.ram", RAM_BASE, RAM_SIZE);
    msm8953_ram("msm8953.arena", ARENA_BASE, ARENA_SIZE);

    /* The CPU resets to 0x0 (the ROM alias) and runs the real reset vector. */
}

static void msm8953_machine_init(MachineClass *mc)
{
    mc->desc = "Qualcomm MSM8953 PBL/SBL1 bring-up board";
    mc->init = msm8953_init;
    mc->default_cpu_type = ARM_CPU_TYPE_NAME("cortex-a7");
    mc->ignore_memory_transaction_failures = true;
    mc->min_cpus = 1;
    mc->max_cpus = 1;
    mc->default_ram_size = RAM_SIZE;
}

DEFINE_MACHINE("msm8953", msm8953_machine_init)
