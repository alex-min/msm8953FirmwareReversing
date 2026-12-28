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
    ARMCPU *cpu;

    cpu = ARM_CPU(object_new(machine->cpu_type));
    qdev_realize(DEVICE(cpu), NULL, &error_fatal);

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
