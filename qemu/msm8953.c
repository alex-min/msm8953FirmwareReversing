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
#include "qemu/timer.h"
#include "hw/boards.h"
#include "hw/arm/boot.h"
#include "hw/loader.h"
#include "hw/sysbus.h"
#include "hw/qdev-properties.h"
#include "hw/intc/arm_gic.h"
#include "exec/address-spaces.h"
#include "sysemu/sysemu.h"
#include "sysemu/reset.h"
#include "target/arm/cpu.h"
#include "exec/tb-flush.h"
#include "exec/exec-all.h"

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

#define DDR_BASE   0x80000000   /* main DRAM; TZ at 0x86500000, SBL1 uses ~0x867xxxxx */
#define DDR_SIZE   0x10000000   /* 256 MiB is ample for the SBL1/TZ bring-up window */

#define MONITOR_BASE 0x8e000000 /* secure-monitor vectors for PBL_ABL_BOOT (below abl) */
#define SMEM_BASE     0x86300000 /* abl smem_get_base() fallback; inside DDR */
#define SMEM_PTABLE_OFF 0x2000   /* offset in SMEM of the synthesised RAM ptable */

#define MMIO_BASE  0x00000000   /* catch-all peripheral IO, below RAM/ROM */
#define MMIO_SIZE  0x10000000

/* GICv2 (MSM8953 "qgic2"): distributor + CPU interface, IRQ count (multiple of 32,
 * exceeding the SoC's max SPI+32 ~= 346), and CPU count. MSM8953 has 8 cores; the
 * GIC must be modelled multiprocessor (num-cpu > 1) or QEMU makes GICD_ITARGETSR
 * RAZ, which QSEE cold-init reads to self-identify its CPU. Only core 0 exists in
 * this machine, so only its CPU interface is wired. */
#define GIC_DIST_BASE 0x0b000000
#define GIC_CPU_BASE  0x0b002000
#define GIC_NUM_IRQ   512
#define GIC_NUM_CPU   8

/* FCSEIDR write to NOP out (harness/pbl/address_map.py). */
#define FCSE_WRITE_OFF  0x0001047c
#define FCSE_WRITE_WORD 0xee0d0f10  /* mcr p15,0,r0,c13,c0,0 */
#define ARM_NOP         0xe1a00000  /* mov r0, r0 */

/*
 * Peripheral registers the PBL polls, ported from the Unicorn harness
 * (harness/pbl/devices.py STUB_OR/STUB_AND, harness/pbl/clocks.py,
 * harness/pbl/plls.py). Everything else reads back what was last written (a
 * sparse RAM-like store), mirroring the harness's RAM-backed MMIO; 0 when
 * never written. The GCC clock controller is a real model, not stubs: see
 * gcc_regs.h (generated from the kernel driver) and the settle rules below.
 */
typedef struct {
    GHashTable *store;  /* addr -> last value written */
} Msm8953Mmio;

/* GCC branch/RCG/PLL register tables, generated from the kernel driver. */
#include "gcc_regs.h"

/* SDC/eMMC controller + card + synthesised GPT disk (ported from sdc.py). */
#include "sdc.h"

/* Crypto engine (SHA-256) that authenticates SBL1 (ported from crypto.py). */
#include "crypto.h"

/* Free-running timer frame for SBL1's busy-wait delays (ported from timer.py). */
#include "sbl_timer.h"

/* BLSP1_UART1 TX path for SBL1's boot console (ported from uart.py). */
#include "uart.h"

/* SPMI PMIC-arbiter transaction status for pm_device_init (ported from spmi.py). */
#include "spmi.h"

#define CLK_OFF       0x80000000u  /* CBCR bit31: branch halted */
#define CMD_UPDATE    0x00000001u  /* CMD_RCGR bit0: config not yet taken */
#define CMD_ROOT_EN   0x00000002u  /* CMD_RCGR bit1: root enable */
#define CMD_ROOT_OFF  0x80000000u  /* CMD_RCGR bit31: root halted */
#define PLL_LOCK_BITS 0xc0000000u  /* alpha-PLL ACTIVE|LOCK (bits 30|31) */

/* OR-mask forced set on read: a status bit the PBL waits to see SET. */
static const struct { hwaddr addr; uint32_t mask; } stub_or[] = {
    { 0x0b12102c, 0x00000004 },  /* timer 0x0b121000: poll +0x2c bit2 set */
    { 0x000e1140, 0x02000000 },  /* crypto/PRNG status: bit25 ready */
    { 0x000e1004, 0x00000001 },  /* 0xe1000 mailbox: bit0 RX-ready */
    { 0x00079038, 0x00000020 },  /* QUSB2 PHY PLL_STATUS: PLL_LOCKED (bit5) */
    /* CE-BAM (qcom,bam-v1.7.0 @0x00704000), read-only ID registers. SBL1's
     * crypto hash path reads these during BAM init (bam.h layout: REVISION at
     * +0x1000, NUM_PIPES at +0x1008; decode per kernel bam_dma.c). */
    { 0x00705000, 0x00000413 },  /* BAM_REVISION: revision 0x13, num_ees 4 */
    { 0x00705008, 0x00000010 },  /* BAM_NUM_PIPES: 16 pipes */
};

/* AND-mask forced clear on read: a self-clearing "start/busy" bit. */
static const struct { hwaddr addr; uint32_t mask; } stub_and[] = {
    { 0x0b111050, 0x00000001 },  /* APCS cluster apply bit0 (full-init path) */
    { 0x0b1d1050, 0x00000001 },  /* second APCS cluster frame */
    { 0x01831018, 0x00000180 },  /* GCC clock-config apply bits 7,8 (SBL1 clock_init polls bit8) */
};

static uint32_t mmio_raw(Msm8953Mmio *s, uint32_t addr)
{
    return GPOINTER_TO_UINT(g_hash_table_lookup(s->store,
                            GUINT_TO_POINTER(addr)));
}

#include "bam.h"

static uint32_t msm8953_read32(Msm8953Mmio *s, uint32_t a)
{
    uint32_t v = mmio_raw(s, a);

    if (getenv("PBL_USB_TRACE") &&
        ((a >= 0x07000000 && a < 0x07200000) ||
         (a >= 0x00079000 && a < 0x0007a000))) {
        fprintf(stderr, "[USB] rd 0x%08x -> 0x%08x\n", a, v);
    }
    if (getenv("PBL_BAM_TRACE") && a >= 0x00700000 && a < 0x00740000) {
        fprintf(stderr, "[BAM] rd 0x%08x -> 0x%08x  @pc=0x%08x lr=0x%08x\n", a, v,
                ARM_CPU(first_cpu)->env.regs[15],
                ARM_CPU(first_cpu)->env.regs[14]);
    }

    for (size_t i = 0; i < ARRAY_SIZE(stub_or); i++) {
        if (stub_or[i].addr == a) {
            v |= stub_or[i].mask;
        }
    }
    for (size_t i = 0; i < ARRAY_SIZE(stub_and); i++) {
        if (stub_and[i].addr == a) {
            v &= ~stub_and[i].mask;
        }
    }

    /* QSEE (S-EL1) cold-init programs a hardware block at 0x004aa000 (adjacent
     * to the TSENS thermal controller at 0x4a9000) with a multi-step
     * config-then-poll sequence, waiting for bit31 (done/ready) to set after
     * each write to +0x00/+0x08/+0x0c. Nothing models this block, so report
     * bit31 set across the page so each step completes. */
    if ((a & 0xfffff000u) == 0x004aa000u) {
        v |= 0x80000000u;
    }

    /* GCC clock model: derive status bits from what the guest has written,
     * exactly as clocks.py/plls.py settle() do. The PBL sets CMD_RCGR UPDATE
     * (or a branch enable, or a PLL enable) and polls the status bit to settle;
     * on real silicon that happens within a few cycles, so it is already
     * settled by the time the PBL reads it back. */
    for (size_t i = 0; i < ARRAY_SIZE(gcc_rcg); i++) {
        if (gcc_rcg[i] == a) {
            v &= ~CMD_UPDATE;  /* config has been taken */
            v = (v & ~CMD_ROOT_OFF) | ((v & CMD_ROOT_EN) ? 0 : CMD_ROOT_OFF);
            return v;
        }
    }
    for (size_t i = 0; i < ARRAY_SIZE(gcc_branch); i++) {
        if (gcc_branch[i].halt == a) {
            uint32_t src = mmio_raw(s, gcc_branch[i].en);
            bool on = (src & gcc_branch[i].mask) != 0;
            v = (v & ~CLK_OFF) | (on ? 0 : CLK_OFF);
            return v;
        }
    }
    for (size_t i = 0; i < ARRAY_SIZE(gcc_pll); i++) {
        if (gcc_pll[i] == a) {
            return v | PLL_LOCK_BITS;  /* locked once brought up */
        }
    }
    return v;
}

/* Read dispatcher: TZ (AArch64) issues 64-bit MMIO loads, so compose two
 * 32-bit register reads for size 8; the register model is 32-bit throughout. */
static uint64_t msm8953_mmio_read(void *opaque, hwaddr off, unsigned size)
{
    Msm8953Mmio *s = opaque;
    uint32_t a = (uint32_t)off;

    if (size == 8) {
        return (uint64_t)msm8953_read32(s, a) |
               ((uint64_t)msm8953_read32(s, a + 4) << 32);
    }
    return msm8953_read32(s, a);
}

static void msm8953_write32(Msm8953Mmio *s, uint32_t wa, uint32_t val)
{
    if (getenv("PBL_UARTDM_TRACE") && (wa & 0xfff) == 0xa8) {
        fprintf(stderr, "[UARTDM-CR] base=0x%08x <- 0x%08x\n",
                wa & ~0xfffu, val);
    }
    if (getenv("PBL_USB_TRACE") &&
        ((wa >= 0x07000000 && wa < 0x07200000) ||
         (wa >= 0x00079000 && wa < 0x0007a000))) {
        fprintf(stderr, "[USB] wr 0x%08x <- 0x%08x\n", wa, val);
    }
    if (getenv("PBL_BAM_TRACE") && wa >= 0x00700000 && wa < 0x00740000) {
        fprintf(stderr, "[BAM] wr 0x%08x <- 0x%08x  @pc=0x%08x\n", wa, val,
                ARM_CPU(first_cpu)->env.regs[15]);
    }
    g_hash_table_insert(s->store, GUINT_TO_POINTER(wa), GUINT_TO_POINTER(val));

    if (bam_is_pipe_doorbell(wa)) {
        bam_pipe_doorbell(s, wa & ~0xfffu, val);
    } else if (bam_is_pipe_reset(wa) && val) {
        bam_pipe_reset(s, wa & ~0xfffu);
    }

    /* APCS command/acknowledge handshake (TZ cold-init FSM at 0x865017ec,
     * reproduced from harness/tz_lift.py _on_apcs_cmd). The FSM writes a command
     * code to the command register 0x0b1c0850 and then polls, in two ack-status
     * words 0x0b1c0858 and 0x0b1c08b0, the bit log2(cmd); one step waits for a
     * bit to clear, so a new command must drop the previous ack. The faithful
     * model is a latch: a write to the command register sets both status words
     * to the written value. Without it TZ spins at 0x86501854. */
    if (wa == 0x0b1c0850) {
        g_hash_table_insert(s->store, GUINT_TO_POINTER(0x0b1c0858u),
                            GUINT_TO_POINTER(val));
        g_hash_table_insert(s->store, GUINT_TO_POINTER(0x0b1c08b0u),
                            GUINT_TO_POINTER(val));
    }
}

static void msm8953_mmio_write(void *opaque, hwaddr off, uint64_t val,
                               unsigned size)
{
    Msm8953Mmio *s = opaque;
    uint32_t wa = (uint32_t)off;

    if (size == 8) {
        msm8953_write32(s, wa, (uint32_t)val);
        msm8953_write32(s, wa + 4, (uint32_t)(val >> 32));
        return;
    }
    msm8953_write32(s, wa, (uint32_t)val);
}

static const MemoryRegionOps msm8953_mmio_ops = {
    .read = msm8953_mmio_read,
    .write = msm8953_mmio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 8,
};

static void msm8953_ram(const char *name, hwaddr base, uint64_t size)
{
    MemoryRegion *mr = g_new(MemoryRegion, 1);
    memory_region_init_ram(mr, NULL, name, size, &error_fatal);
    memory_region_add_subregion(get_system_memory(), base, mr);
}

/* Like msm8953_ram, but preload the region from a file (truncated to size).
 * Used for QFPROM: the PBL reads real fuse bits (e.g. the boot-path selector at
 * 0xa602c bit5) and zero fuses send it down a wrong branch into unmapped RAM. */
static void msm8953_ram_file(const char *name, hwaddr base, uint64_t size,
                             const char *path)
{
    MemoryRegion *mr = g_new(MemoryRegion, 1);
    gchar *data = NULL;
    gsize len = 0;

    memory_region_init_ram(mr, NULL, name, size, &error_fatal);
    memory_region_add_subregion(get_system_memory(), base, mr);
    if (path && g_file_get_contents(path, &data, &len, NULL)) {
        if (len > size) {
            len = size;
        }
        memcpy(memory_region_get_ram_ptr(mr), data, len);
        g_free(data);
    } else if (path) {
        warn_report("could not load '%s' into %s", path, name);
    }
}

/*
 * SBL1 arena stubs, applied once the PBL has authenticated and loaded SBL1 into
 * the arena. Patching the eMMC image would fail the PBL's SHA-256 check;
 * patching the arena after the hash does not. All are applied the moment the PC
 * first enters the arena, long before any stubbed function runs.
 *
 * DDR bring-up (on unless PBL_NO_DDR_STUB): SBL1's DDR path needs a DAL resource
 * the empty CDT never registers (sbl1_mc.c:1346) and then drives DDR PHY
 * training this machine does not model -- both moot, since DRAM is mapped
 * directly (DDR_BASE). Each patch makes a function return:
 *   sbl1_ddr_set_params phase (0x080467a0) -> movs r0,#0; bx lr   (skip params)
 *   "skip DDR training?" predicate (0x08021f58) -> movs r0,#1; bx lr (always skip)
 *
 * Charger-boot (on unless PBL_NO_USB_STUB): with the PMIC charger modelled, SBL1's
 * boot-mode decision at 0x08022db6 reads "charger connected?" (0x08027350) and, if
 * set, branches into the charger/dload path, which brings up USB and blocks forever
 * enumerating to a USB host this machine has none of. On a plain power-on (battery,
 * no cable) that check returns 0 and SBL1 boots straight to HLOS, which is the path
 * to TZ/appsboot. Force the no-cable answer:
 *   is_charger_connected (0x08027350) -> movs r0,#0; bx lr
 *
 * Clock-init self-check (on unless PBL_NO_CLKVERIFY_STUB): clock_init programs a
 * tree of clocks then verifies each is locked/running (0x0800d8c0, result checked
 * at 0x08046c8c); on failure it logs Error 1000052 at sbl1_hw.c:861 and halts.
 * The verify reads PLL-lock and RCG UPDATE-self-clear bits across many clocks,
 * several SBL1-specific ones mainline does not list; the gcc model fakes what it
 * lists (see gcc_regs.h, PLL_LOCK_BITS) but completing the whole tree by hand is a
 * long tail with no bearing on booting the next stage -- the clocks are idealised
 * here, so they are "locked" by construction. The clock *setup* still runs; only
 * the self-check is made non-fatal:
 *   clock_init verify branch (0x08046c8e) beq 0x08046ca0 -> b 0x08046ca0
 */
typedef struct { hwaddr va; uint8_t orig[4]; uint8_t patch[4]; const char *off_env; } ArenaStub;
static const ArenaStub arena_stubs[] = {
    { 0x080467a0, {0x30,0xb5,0xa1,0xb0}, {0x00,0x20,0x70,0x47}, NULL },
    { 0x08021f58, {0x04,0x48,0x00,0x68}, {0x01,0x20,0x70,0x47}, NULL },
    /* A later sbl1_mc DDR/DAL step (0x080470b0) allocates a DAL buffer whose heap
     * the empty CDT never provisions; the alloc returns NULL and it panics with
     * Error 0x01000015 at sbl1_mc.c:1462. Same class as the 0x080467a0 skip
     * (DRAM is mapped directly, so the config is moot) -> return success. */
    { 0x080470b0, {0x2d,0xe9,0xf0,0x43}, {0x00,0x20,0x70,0x47}, "PBL_NO_MC_STUB" },
    /* cpr_init (0x08045fe4): CPR is on-die voltage scaling (Core Power Reduction).
     * Its rail-config table is unpopulated here, so the rail init panics at
     * cpr_smem.c:555 (Error 0x3060). Voltage management is moot in emulation (same
     * rationale as the clock-verify stub) -> return success. */
    { 0x08045fe4, {0x10,0xb5,0x40,0xf2}, {0x00,0x20,0x70,0x47}, "PBL_NO_CPR_STUB" },
    /* Force the HLOS (OS) boot path, not the charger/dload USB path. SBL1's
     * charger predicate 0x08027350 (boot reason in {2,4,5,8}) gates two sites
     * with OPPOSITE needs: the image loader (0x08021ba2, for images with
     * desc[+0xc]==1 such as QSEE/tz) errors at sbl1_sahara.c:811 unless it is
     * nonzero, while the final boot-mode branch (0x08022db6) hangs in the
     * charger path unless it is zero. A single return value cannot satisfy
     * both, so each decision is overridden in place instead of faking the
     * predicate: the image-load check is made to always proceed and the
     * boot-mode branch to always take HLOS. (Charger-no-battery boot; we have
     * no battery UI and want to reach aboot.) */
    { 0x08021ba6, {0x00,0x28,0x51,0xd0}, {0x00,0x28,0x00,0xbf}, "PBL_NO_HLOS_STUB" },  /* beq err -> nop */
    { 0x08022dba, {0x18,0xb1,0x13,0x48}, {0x03,0xe0,0x13,0x48}, "PBL_NO_HLOS_STUB" },  /* cbz -> b HLOS */
    { 0x08046c8c, {0x01,0x28,0x07,0xd0}, {0x01,0x28,0x07,0xe0}, "PBL_NO_CLKVERIFY_STUB" },
    /* Diagnostic only (opt-in via PBL_SPIN_ERR): spin at the entry of the
     * error-record/boot-decision function so the monitor can read R14 (the
     * caller = the panicking site) with the frame intact. `fe e7` = Thumb b .  */
    { 0x08022ce8, {0x82,0xb0,0x04,0x46}, {0xfe,0xe7,0x04,0x46}, "!PBL_SPIN_ERR" },
    /* Diagnostic only (PBL_SPIN_CTX): spin at the entry of the sbl1_mc.c:355
     * null-context guard fn (0x08047788) so the monitor can read r0 (=arg0) and
     * [r0+0x30] and see which guard would fire.  `fe e7` = Thumb b .  */
    { 0x08047788, {0x70,0xb5,0x9e,0xb0}, {0xfe,0xe7,0x9e,0xb0}, "!PBL_SPIN_CTX" },
    /* Diagnostic (PBL_SPIN_QSEE): spin at SBL1's QSEE-launch transfer sites so a
     * debugger can read R0 (the config/boot-param pointer handed to TZ as x0)
     * with the frame intact. 0x080421fc = blx r1 (2-byte); 0x08042232 =
     * blx 0x0800831c (4-byte, the AArch32->AArch64 EL3 switch). `fe e7` = Thumb b . */
    { 0x080421fc, {0x88,0x47,0x09,0xb0}, {0xfe,0xe7,0x09,0xb0}, "!PBL_SPIN_QSEE" },
    { 0x08042232, {0xc6,0xf7,0x74,0xe8}, {0xfe,0xe7,0x74,0xe8}, "!PBL_SPIN_QSEE" },
};
static QEMUTimer *arena_patch_timer;

/*
 * PBL_SBL1_TZ_ABL integration: after the authentic PBL->SBL1 boot provisions
 * real DDR/SMEM/DevCfg, SBL1 tears down its MMU and parks (b . at 0x002244dc),
 * because in this path it runs at secure EL1 with no live EL3 monitor to do the
 * secure->non-secure world switch into abl. Watch for that park and hand control
 * to the real TZ monitor at EL3 (sbl1_to_tz, defined after the tz_* block), so
 * QSEE cold-inits with SBL1's genuine state and boots abl non-secure.
 */
#define SBL1_PARK_VA 0x002244dc
static bool sbl1_tz_done;
static void sbl1_to_tz(CPUState *cs, run_on_cpu_data data);

static void arena_patch_tick(void *opaque)
{
    CPUARMState *env = &ARM_CPU(first_cpu)->env;
    uint32_t pc = env->regs[15];
    uint8_t buf[4];

    /* Patch only once SBL1 is executing (PC in the arena). The PBL ELF-loads
     * SBL1 into the arena and then hashes that copy before jumping to it, so
     * patching earlier would change the bytes it hashes and fail the SHA-256
     * check. SBL1's DDR phase (0x080467a0) runs long after entry, so applying
     * the patch anywhere in early SBL1 is well ahead of it. */
    if (pc >= ARENA_BASE && pc < ARENA_BASE + ARENA_SIZE) {
        cpu_physical_memory_read(arena_stubs[0].va, buf, sizeof(buf));
        if (memcmp(buf, arena_stubs[0].orig, sizeof(buf)) == 0) {
            for (size_t i = 0; i < ARRAY_SIZE(arena_stubs); i++) {
                const char *off_env = arena_stubs[i].off_env;
                if (off_env && off_env[0] == '!') {
                    /* opt-in: apply only when the named env var is set */
                    if (!getenv(off_env + 1)) {
                        continue;
                    }
                } else if (off_env && getenv(off_env)) {
                    continue;
                }
                cpu_physical_memory_write(arena_stubs[i].va,
                                          arena_stubs[i].patch,
                                          sizeof(arena_stubs[i].patch));
            }
            if (!getenv("PBL_SBL1_TZ_ABL")) {
                return;  /* stubs applied; nothing else to watch */
            }
            /* else keep ticking to catch the SBL1 park below */
        }
    }

    /* SBL1 reached its final MMU-teardown park: reset into the real TZ at EL3. */
    if (getenv("PBL_SBL1_TZ_ABL") && !sbl1_tz_done &&
        !is_a64(env) && pc == SBL1_PARK_VA) {
        sbl1_tz_done = true;
        async_safe_run_on_cpu(first_cpu, sbl1_to_tz, RUN_ON_CPU_NULL);
        return;  /* tz_handoff_timer takes over from here */
    }

    timer_mod(arena_patch_timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 1);
}

/*
 * abl (aboot / lk) direct-boot mode (PBL_ABL_BOOT=1, image via PBL_ABL,
 * default dumps/emmc_appsboot.mbn).
 *
 * The real chain is PBL -> SBL1 -> TZ (QSEE) -> abl, but TZ is an AArch64 EL3
 * image (loads at 0x86500000) and this machine's CPU is a 32-bit cortex-a7:
 * it cannot execute TZ at all, so the SBL1->TZ handoff is a dead end here and
 * reaching abl requires bypassing TZ. abl itself is a 32-bit ARM image
 * (entry 0x8f600000) that runs fine on cortex-a7, so instead of booting through
 * SBL1's image loader (which needs the unmodelled CE-BAM crypto) we load abl's
 * ELF PT_LOAD segments straight into DDR and reset the CPU to its entry. lk's
 * _start is self-contained (disables MMU, sets up per-mode stacks, clears BSS,
 * calls main) and needs no TZ at entry; SMC calls to TZ come later and are
 * handled as they surface. The cortex-a7 reset already leaves the CPU in ARM
 * state, SVC mode, MMU off -- all lk expects -- so only the PC is overridden.
 */
static char abl_image_path[1024];

/*
 * Synthesise just enough SMEM for abl's smem_ram_ptable_init_v1(). On real HW
 * SBL1/RPM populate it; with no SBL1 the init asserts and halts. abl's
 * smem_get_base() falls back to SMEM_BASE (0x86300000, inside DDR). The
 * heap-entry table is at base + (id + 0xd) * 0x10 with 16-byte entries
 * {allocated, offset, size, aux}; item id 0x192 must point at a ram-ptable
 * whose first two words are the magics 0x9DA5E0A8 / 0xAF9EC4E2.
 */
static void synth_smem(void)
{
    /* Prefer ground-truth SMEM harvested from a real SBL1 run (it populates
     * SMEM at 0x86300000 before it halts loading keymaster): item 0x89 carries
     * the real socinfo string "8953A-JAASANAZA-4000", item 0x192 the real RAM
     * partition table, etc. -- all of which the synthesis below only guesses.
     * Dump it with  harness/dump_sbl1_smem.py (xp over the monitor), path
     * overridable via PBL_SMEM, PBL_NO_REAL_SMEM to force the synthesis below.
     * Device-derived, so gitignored like the .mbn. */
    {
        const char *smem_path = getenv("PBL_SMEM");
        char *blob = NULL; gsize blob_len = 0;
        if (!smem_path) {
            smem_path = "dumps/sbl1_smem.bin";
        }
        if (!getenv("PBL_NO_REAL_SMEM") &&
            g_file_get_contents(smem_path, &blob, &blob_len, NULL)) {
            cpu_physical_memory_write(SMEM_BASE, blob, blob_len);
            g_free(blob);
            return;
        }
    }

    uint32_t smem_heap_ent[4] = { 1, SMEM_PTABLE_OFF, 0x918, 0 };
    uint32_t ptable[6] = {
        0x9DA5E0A8, 0xAF9EC4E2, 1, 0, 0, 0,
    };
    /* SMEM global header (struct smem_header): proc_comm[4] (0x40) +
     * version[32] (0x80) put smem_heap_info at 0x0c0:
     * { initialized, free_offset, heap_remaining, reserved }. The secure-world
     * allocator (QSEE cold init, tz 0x865c9800) reads initialized and panics
     * "Can't initialize heap info" unless it is 1; on real HW SBL1/RPM set it.
     * free_offset points past the TOC+our ptable; heap_remaining is the rest. */
    uint32_t smem_hdr[4] = { 1, 0x3000, 0x100000 - 0x3000, 0 };
    /* SMEM item 0x89: QSEE cold init (tz 0x865b3184) requires it present with
     * byte[+1]==0 and reads a config word at [+4]. TOC entry + a small data blob. */
    uint32_t smem_item89_ent[4] = { 1, 0x2920, 0x10, 0 };
    uint32_t smem_item89[4] = { 0, 0, 0, 0 };
    cpu_physical_memory_write(SMEM_BASE + 0xc0, smem_hdr, sizeof(smem_hdr));
    cpu_physical_memory_write(SMEM_BASE + 0xd0 + 0x192 * 0x10,
                              smem_heap_ent, sizeof(smem_heap_ent));
    cpu_physical_memory_write(SMEM_BASE + 0xd0 + 0x89 * 0x10,
                              smem_item89_ent, sizeof(smem_item89_ent));
    cpu_physical_memory_write(SMEM_BASE + 0x2920, smem_item89,
                              sizeof(smem_item89));
    cpu_physical_memory_write(SMEM_BASE + SMEM_PTABLE_OFF, ptable,
                              sizeof(ptable));
}

/* Load the PT_LOAD segments of a 32-bit ELF into guest memory at their paddr;
 * returns the entry point. Exits on a malformed image. */
static uint32_t load_elf32_segments(const char *path)
{
    gchar *data = NULL;
    gsize len = 0;
    uint32_t entry, phoff;
    uint16_t phentsize, phnum, i;

    if (!g_file_get_contents(path, &data, &len, NULL)) {
        error_report("cannot read ELF '%s'", path);
        exit(1);
    }
    if (len < 0x34 || memcmp(data, "\x7f" "ELF", 4) != 0 || data[4] != 1) {
        error_report("'%s' is not a 32-bit ELF", path);
        exit(1);
    }
    entry     = ldl_le_p(data + 0x18);
    phoff     = ldl_le_p(data + 0x1c);
    phentsize = lduw_le_p(data + 0x2a);
    phnum     = lduw_le_p(data + 0x2c);
    for (i = 0; i < phnum; i++) {
        const char *ph = data + phoff + (size_t)i * phentsize;
        uint32_t p_type   = ldl_le_p(ph + 0x00);
        uint32_t p_offset = ldl_le_p(ph + 0x04);
        uint32_t p_paddr  = ldl_le_p(ph + 0x0c);
        uint32_t p_filesz = ldl_le_p(ph + 0x10);
        if (p_type != 1 || p_filesz == 0) {
            continue;
        }
        if ((size_t)p_offset + p_filesz > len) {
            error_report("ELF '%s': segment %u out of bounds", path, i);
            exit(1);
        }
        cpu_physical_memory_write(p_paddr, data + p_offset, p_filesz);
    }
    g_free(data);
    return entry;
}

/* Same for a 64-bit ELF (tz.mbn); returns the entry point via *entry. */
static void load_elf64_segments(const char *path, uint64_t *entry)
{
    gchar *data = NULL;
    gsize len = 0;
    uint64_t phoff;
    uint16_t phentsize, phnum, i;

    if (!g_file_get_contents(path, &data, &len, NULL)) {
        error_report("cannot read ELF '%s'", path);
        exit(1);
    }
    if (len < 0x40 || memcmp(data, "\x7f" "ELF", 4) != 0 || data[4] != 2) {
        error_report("'%s' is not a 64-bit ELF", path);
        exit(1);
    }
    *entry    = ldq_le_p(data + 0x18);
    phoff     = ldq_le_p(data + 0x20);
    phentsize = lduw_le_p(data + 0x36);
    phnum     = lduw_le_p(data + 0x38);
    for (i = 0; i < phnum; i++) {
        const char *ph = data + phoff + (size_t)i * phentsize;
        uint32_t p_type   = ldl_le_p(ph + 0x00);
        uint64_t p_offset = ldq_le_p(ph + 0x08);
        uint64_t p_paddr  = ldq_le_p(ph + 0x18);
        uint64_t p_filesz = ldq_le_p(ph + 0x20);
        if (p_type != 1 || p_filesz == 0) {
            continue;
        }
        if (p_offset + p_filesz > len) {
            error_report("ELF '%s': segment %u out of bounds", path, i);
            exit(1);
        }
        cpu_physical_memory_write(p_paddr, data + p_offset, p_filesz);
    }
    g_free(data);
}

/*
 * Drop the cortex-a53 from its AArch64-EL3 reset state into AArch32 EL1 SVC at
 * pc. The MSM8953's AArch32 stages (PBL/SBL1/abl) expect ARM state, a
 * privileged mode, MMU off; secure selects the SCR.NS bit (secure EL1 when
 * clear).
 */
static void enter_aarch32_el1(ARMCPU *cpu, uint32_t pc, bool secure)
{
    CPUARMState *env = &cpu->env;

    env->aarch64 = 0;
    if (secure) {
        env->cp15.scr_el3 &= ~SCR_NS;
    } else {
        env->cp15.scr_el3 |= SCR_NS;
    }
    /* Reset the EL1 translation/control context to its cold state, as the EL3
     * monitor does before booting the non-secure world (the msr ..._el1, xzr
     * block at tz 0x865002dc). These EL1 system registers are not
     * security-banked in AArch64, so a running secure QSEE leaves its MMU
     * enable, TTBRs and TCR here; without this reset abl's own MMU-enable runs
     * under QSEE's stale translation control and the next fetch faults. */
    if (!secure) {
        env->cp15.sctlr_el[1] = 0;
        env->cp15.ttbr0_el[1] = 0;
        env->cp15.ttbr1_el[1] = 0;
        env->cp15.tcr_el[1] = 0;
        env->cp15.mair_el[1] = 0;
        env->cp15.vbar_el[1] = 0;
        env->cp15.contextidr_el[1] = 0;
    } else {
        env->cp15.sctlr_el[1] &= ~(SCTLR_M | SCTLR_C | SCTLR_I);
    }
    cpsr_write(env, ARM_CPU_MODE_SVC | CPSR_I | CPSR_F | CPSR_A,
               CPSR_M | CPSR_I | CPSR_F | CPSR_A | CPSR_T, CPSRWriteRaw);
    env->regs[15] = pc;
    arm_rebuild_hflags(env);
}

static void abl_reset(void *opaque)
{
    ARMCPU *cpu = opaque;
    uint32_t entry = load_elf32_segments(abl_image_path);

    /*
     * Legacy no-TZ bypass. abl makes SMC (scm_call) requests that TZ would
     * service; with no TZ, install a minimal secure-monitor handler that
     * returns success (r0=0) and returns to the caller (movs pc, lr). The
     * TZ-resident path (tz_reset) does not need this. MVBAR points the monitor
     * vector table at MONITOR_BASE; the SMC entry is at +0x08.
     */
    static const uint32_t mon_stub[] = {
        0xe3a00000, 0xe3a01000, 0xe3a02000, 0xe3a03000, 0xe1b0f00e,
    };
    cpu_physical_memory_write(MONITOR_BASE + 0x08, mon_stub, sizeof(mon_stub));
    cpu->env.cp15.mvbar = MONITOR_BASE;

    synth_smem();
    enter_aarch32_el1(cpu, entry, true);
}

/*
 * EL3-resident "full TZ" boot (PBL_TZ_BOOT). Load tz.mbn and reset the CPU to
 * its EL3 entry (0x86500000); the cortex-a53 resets into AArch64 EL3, so TZ
 * runs as the real secure monitor and cold-inits (VBAR_EL3, SCR_EL3, MMU, the
 * SMC dispatcher), then eret's to Secure EL1 (QSEE).
 *
 * With PBL_TZ_ABL, also load abl and let TZ eret to QSEE normally so QSEE runs
 * its full cold-init (bringing up the secure peripherals and the SMC-handling
 * state abl's scm_calls need). QSEE cold-init ends at a terminal park (b . at
 * 0x86544b94 with the current peripheral models). A handoff timer watches for
 * that PC and then drops the CPU into NON-secure AArch32 EL1 at abl's entry
 * (enter_aarch32_el1): the EL3 monitor and QSEE are both resident, so abl runs
 * non-secure with the real TZ servicing its SMCs. The QSEE park VA is
 * overridable via PBL_TZ_QSEE_PARK.
 *
 * To reach QSEE's terminal park the registry abort at 0x86577844 must be
 * skipped (a lookup parks when the entry count at 0x866140fc is 0, an earlier
 * registration our environment does not satisfy); the abl path does this
 * unconditionally (as does PBL_TZ_SKIPPARK on its own, for study).
 */
static QEMUTimer *tz_handoff_timer;
static uint64_t tz_qsee_park = 0x86544b94;
static uint32_t tz_abl_entry;

static bool tz_handoff_armed;

/* EL3 vector base TZ installs (VBAR_EL3 = 0x86504000); +0x400 is the
 * lower-EL-AArch64 synchronous vector, where QSEE's smc from S-EL1 lands. */
#define TZ_SMC_VEC_A64  0x86504400

/*
 * AArch64 EL3 trampoline, installed at the SMC vector for the handoff smc: it
 * resets the EL1 translation/control context (the msr ..._el1, xzr block the
 * monitor runs at tz 0x865002dc before booting non-secure) and eret's to
 * NON-secure AArch32 EL1 at abl's entry (SCR_EL3 = NS, RW=0 -> AArch32 lower
 * EL, SMC enabled; ELR_EL3 = 0x8f600000; SPSR_EL3 = 0x1d3, AArch32 SVC, A/I/F
 * masked). Using the CPU's real eret (vs a direct env write) gives abl the same
 * clean non-secure entry that boots it past its own MMU enable.
 */
static const uint32_t tz_abl_trampoline[] = {
    0xd518101f, 0xd518201f, 0xd518203f, 0xd518205f, 0xd518a21f,
    0xd518c01f, 0xd518d03f, 0xd2800020, 0xd51e1100, 0xd2800000,
    0xf2b1ec00, 0xd51e4020, 0xd2803a60, 0xd51e4000, 0xd69f03e0,
};
static uint32_t tz_saved_vec[ARRAY_SIZE(tz_abl_trampoline)];

static void tz_skip_registry_park(void)
{
    uint32_t nop = 0xd503201f;  /* NOP the b.eq 0x86577844 at 0x86577814 */
    cpu_physical_memory_write(0x86577814, &nop, sizeof(nop));
}

/*
 * Run on the vCPU thread with it halted at a safe point (async_safe_run_on_cpu,
 * so the code writes land and the stale self-looping park TB is re-translated):
 * save the EL3 SMC vector, overwrite it with the abl trampoline, and rewrite
 * QSEE's terminal park (b .) to smc #0. QSEE's next fetch traps to EL3 and the
 * trampoline eret's to non-secure abl. The EL3 monitor and QSEE stay resident,
 * so abl's scm_calls reach real TZ.
 */
static void tz_do_handoff(CPUState *cs, run_on_cpu_data data)
{
    uint32_t smc = 0xd4000003;  /* smc #0 */

    cpu_physical_memory_read(TZ_SMC_VEC_A64, tz_saved_vec, sizeof(tz_saved_vec));
    cpu_physical_memory_write(TZ_SMC_VEC_A64, tz_abl_trampoline,
                              sizeof(tz_abl_trampoline));
    cpu_physical_memory_write(tz_qsee_park, &smc, sizeof(smc));
    tb_flush(cs);
}

/* Watch for QSEE's cold-init terminal park; arm the handoff; once abl is
 * running non-secure, restore the EL3 SMC vector for its own scm_calls. */
static void tz_handoff_tick(void *opaque)
{
    ARMCPU *cpu = ARM_CPU(first_cpu);
    CPUARMState *env = &cpu->env;

    if (getenv("PBL_TZ_TRACE")) {
        static unsigned long n;
        if (tz_handoff_armed || (n++ & 0x3f) == 0) {
            fprintf(stderr, "[TZ-HANDOFF] a64=%d pc=0x%llx r15=0x%x armed=%d\n",
                    is_a64(env), (unsigned long long)env->pc,
                    (unsigned)env->regs[15], tz_handoff_armed);
        }
    }
    if (!tz_handoff_armed && is_a64(env) && env->pc == tz_qsee_park) {
        tz_handoff_armed = true;
        async_safe_run_on_cpu(CPU(cpu), tz_do_handoff, RUN_ON_CPU_NULL);
    } else if (tz_handoff_armed && !is_a64(env) &&
               env->regs[15] >= tz_abl_entry &&
               env->regs[15] < tz_abl_entry + 0x200000) {
        cpu_physical_memory_write(TZ_SMC_VEC_A64, tz_saved_vec,
                                  sizeof(tz_saved_vec));
        return;  /* abl running non-secure; vector restored, stop polling */
    }
    timer_mod(tz_handoff_timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 5);
}

static void tz_reset(void *opaque)
{
    ARMCPU *cpu = opaque;
    const char *tz_path = getenv("PBL_TZ");
    uint64_t entry = 0;

    if (!tz_path) {
        tz_path = "dumps/tz.mbn";
    }
    load_elf64_segments(tz_path, &entry);

    /* QSEE's cold-init allocator validates the SMEM heap header, so provision
     * it for every TZ boot (not only the abl handoff). */
    synth_smem();

    /* QSEE reads device config nodes (e.g. /dev/icbcfg/boot) from the DevCfg
     * blob SBL1 normally loads; place it at its own load VAs (0x866e6000). */
    {
        const char *dcfg = getenv("PBL_DEVCFG");
        uint64_t dcfg_entry = 0;
        if (!dcfg) {
            dcfg = "dumps/devcfg.mbn";
        }
        if (!getenv("PBL_NO_DEVCFG")) {
            load_elf64_segments(dcfg, &dcfg_entry);
        }
    }

    /*
     * QSEE selects its DevCfg variant by comparing the descriptor version
     * (0x200b, baked into tz.mbn and the blob magic at 0x866e6000) against a
     * config-id word it reads from phys 0x0194d000 (devcfg_init -> 0x8655b23c
     * memcpy(0x866129a0, 0x0194d000, 4); the high halfword lands at the compared
     * [0x866129a2]). SBL1 normally stashes that id there; in the TZ-boot path
     * nothing does, so it reads 0 and the DevCfg blob never registers -- QSEE
     * then dies in its first memory-region init when /dev/icbcfg/boot is absent.
     * Seed the high halfword with the firmware's own version so registration
     * succeeds. (PBL_NO_DEVCFG_ID leaves it 0 for the A/B that proved this.)
     */
    if (!getenv("PBL_NO_DEVCFG") && !getenv("PBL_NO_DEVCFG_ID")) {
        uint32_t cfg_id = 0x200b0000;  /* [0x866129a2] = 0x200b */
        cpu_physical_memory_write(0x0194d000, &cfg_id, sizeof(cfg_id));
    }

    /*
     * Provision the apps-side clock votes SBL1 leaves before TZ. QSEE cold-init
     * polls gcc_prng_ahb_clk (CBCR 0x01813004) to be ON (0x86547114), but that
     * is a BRANCH_HALT_VOTED clock whose vote lives in APCS_CLOCK_BRANCH_ENA_VOTE
     * (0x01845004 bit8) -- normally set by SBL1, which the TZ-boot path does not
     * run. Seed the vote so the existing gcc_branch model reports CLK_OFF clear.
     * (PBL_NO_CLKVOTE leaves it unset.)
     */
    if (!getenv("PBL_NO_CLKVOTE")) {
        uint32_t vote = 0x00000100;  /* bit8: gcc_prng_ahb_clk */
        cpu_physical_memory_write(0x01845004, &vote, sizeof(vote));
    }

    if (getenv("PBL_TZ_SKIPPARK")) {
        tz_skip_registry_park();
    }

    if (getenv("PBL_TZ_ABL")) {
        const char *abl = getenv("PBL_ABL");
        const char *park = getenv("PBL_TZ_QSEE_PARK");
        if (!abl) {
            abl = "dumps/emmc_appsboot.mbn";
        }
        if (park) {
            tz_qsee_park = strtoull(park, NULL, 0);
        }
        tz_abl_entry = load_elf32_segments(abl);
        tz_skip_registry_park();
        tz_handoff_timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, tz_handoff_tick,
                                        NULL);
        timer_mod(tz_handoff_timer,
                  qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 1);
    }

    cpu_set_pc(CPU(cpu), entry);  /* AArch64 EL3 (cortex-a53 reset state) */
}

/*
 * Hand control from the parked SBL1 (secure EL1 AArch32) to the real TZ monitor
 * at EL3. SBL1 has already loaded tz/qsee (0x86500000), DevCfg and abl
 * (0x8f600000) into DDR and provisioned SMEM/config for real. cpu_reset drops
 * the a53 back to its AArch64-EL3 cold state without touching RAM or device
 * state, so all of that survives; we then point the reset PC at the TZ entry and
 * arm the same QSEE->abl handoff as PBL_TZ_ABL. Unlike tz_reset we do NOT
 * synth_smem / reload DevCfg -- SBL1's genuine state is the whole point. The
 * config-id / clock-vote seeds tz_reset needs are provided by SBL1; force them
 * only if asked (PBL_TZ_SEED), for an A/B against SBL1's real state.
 */
static void sbl1_to_tz(CPUState *cs, run_on_cpu_data data)
{
    const char *ent = getenv("PBL_TZ_ENTRY");
    uint64_t entry = ent ? strtoull(ent, NULL, 0) : 0x86500000;
    const char *park = getenv("PBL_TZ_QSEE_PARK");

    cpu_reset(cs);  /* a53 -> AArch64 EL3 cold state; DDR/SMEM/devices persist */

    /*
     * Provision two SoC config registers our model does not back. 0x0194d000 is
     * the DevCfg config-id register: QSEE's DeviceConfig source-1 init
     * (0x8655b264->0x8655b130) only registers its built-in config (storing the
     * handle at 0x86612988) when the descriptor id (0x200b at 0x865fdd38) equals
     * the halfword read from 0x0194d000 (via 0x8655b23c's 4-byte load). Unbacked,
     * that reads 0, no source registers, and every DeviceConfig lookup fails --
     * e.g. /dev/icbcfg/boot in QSEE's secure-memory init, which then panics. The
     * real SoC reports 0x200b0000 there; 0x01845004 is an apps clock vote. This
     * is hardware-state provisioning, not a bypass; opt out with PBL_TZ_NOSEED.
     */
    if (!getenv("PBL_TZ_NOSEED")) {
        uint32_t cfg_id = 0x200b0000;
        uint32_t vote = 0x00000100;
        cpu_physical_memory_write(0x0194d000, &cfg_id, sizeof(cfg_id));
        cpu_physical_memory_write(0x01845004, &vote, sizeof(vote));
    }

    /*
     * QSEE's service registry (header at 0x866140f0, count at +0xc, entries at
     * +0x18 stride 0x78). The cold-init registration that sets a sane count
     * (1..0xb) does not run in this env. In a clean-DDR TZ boot the count reads
     * 0 and QSEE's lookup (0x86577820) harmlessly reads one entry and returns;
     * but SBL1 leaves DDR garbage here, so the count is huge and the lookup
     * walks off into unmapped memory -> data abort loop. Restore the clean
     * empty-registry state SBL1 overwrote (opt-in A/B via PBL_TZ_REGZERO).
     */
    if (getenv("PBL_TZ_REGZERO")) {
        uint8_t zeros[0x20] = {0};
        cpu_physical_memory_write(0x866140f0, zeros, sizeof(zeros));
    }

    /*
     * QSEE's boot arg is x0 at the TZ entry (stashed by the monitor prologue at
     * 0x86500004 and used as the source for its 0x558-byte boot-param/registry
     * copy). SBL1's QSEE launch sets the AArch64 x0 = SBL1's r1 = 0x08069c48
     * (captured with PBL_SPIN_QSEE at the launch site 0x08042232 + the switch
     * routine 0x002244f0 doing r0<-r1). That blob is the real image registry:
     * magic 0xce473d94/0x3cb237ba, count 6 at +0xc, entries at +0x18 stride 0x78
     * {id,type,load_base,...} -- id 7=TZ@0x86500000, 5=DevCfg@0x866e6000,
     * 0xa=RPM, 9=abl@0x8f600000. It persists in DDR across cpu_reset, so point
     * x0 at it (overridable via PBL_TZ_X0). PBL_TZ_X0CFG is an A/B that instead
     * points x0 at a zeroed scratch blob (empty registry, count 0).
     */
    if (getenv("PBL_TZ_X0CFG")) {
        const char *as = getenv("PBL_TZ_X0CFG_ADDR");
        uint64_t scratch = as ? strtoull(as, NULL, 0) : 0x87000000;
        uint8_t zeros[0x558] = {0};
        cpu_physical_memory_write(scratch, zeros, sizeof(zeros));
        /* Probe (PBL_TZ_X0KEY5): a minimal registry of one entry id=5, to see
         * what the key-5 lookup's caller does once the entry is found. Not the
         * real registry -- a diagnostic to map the next blocker. */
        if (getenv("PBL_TZ_X0KEY5")) {
            uint32_t one = 1, id = 5;
            cpu_physical_memory_write(scratch + 0xc, &one, sizeof(one));
            cpu_physical_memory_write(scratch + 0x18, &id, sizeof(id));
        }
        ARM_CPU(cs)->env.xregs[0] = scratch;
    } else {
        const char *x0env = getenv("PBL_TZ_X0");
        ARM_CPU(cs)->env.xregs[0] = x0env ? strtoull(x0env, NULL, 0)
                                          : 0x08069c48;
    }

    tz_abl_entry = 0x8f600000;  /* abl entry SBL1 loaded */
    if (park) {
        tz_qsee_park = strtoull(park, NULL, 0);
    }
    tz_skip_registry_park();
    tz_handoff_timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, tz_handoff_tick, NULL);
    timer_mod(tz_handoff_timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 1);

    cpu_set_pc(cs, entry);  /* TZ EL3 cold-init entry */
    tb_flush(cs);
}

/*
 * SBL1 boot (PBL_SBL1_BOOT): run the real SBL1 so it sets up DDR/SMEM/config the
 * way TZ expects, instead of hand-synthesising that state. The BootROM (PBL) is
 * not available, so load sbl1.mbn's segments straight into the arena and enter
 * its entry in AArch32. On the real a53 SBL1 runs at EL3-AArch32, but a53's EL3
 * is AArch64-only, so we run it at secure EL1-AArch32 (MMU off) -- the lowest-
 * friction state for its hw-init code; EL3-only accesses are handled as they
 * surface. The arena stubs (DDR/clock/HLOS) are applied as in the PBL flow.
 */
#define SBL1_TRAMPOLINE 0x08004000  /* free arena below SBL1's 0x08005000 seg */

/* Install an AArch64 EL3 trampoline that erets to AArch32 secure EL1 (SPSR
 * 0x1d3) at `entry`, and point the reset PC at it. SCR_EL3=0 => NS=0 (secure),
 * RW=0 (lower EL AArch32). A real eret is needed because env-poking EL3->EL1
 * from reset lands in an illegal mode; on the a53 EL3 is AArch64-only, so the
 * AArch32 PBL/SBL1 cannot run at EL3 and run at secure EL1 instead. */
static void install_a32_secure_trampoline(ARMCPU *cpu, uint32_t entry)
{
    uint32_t tramp[8] = {
        0xd2800000,  /* movz x0, #0            */
        0xd51e1100,  /* msr  scr_el3, x0       */
        0xd2900000,  /* movz x0, #<entry_lo>   (patched) */
        0xf2a00000,  /* movk x0, #<entry_hi>,lsl#16 (patched) */
        0xd51e4020,  /* msr  elr_el3, x0       */
        0xd2803a60,  /* movz x0, #0x1d3        */
        0xd51e4000,  /* msr  spsr_el3, x0      */
        0xd69f03e0,  /* eret                   */
    };
    tramp[2] = 0xd2800000 | ((entry & 0xffff) << 5);          /* movz x0,#lo */
    tramp[3] = 0xf2a00000 | (((entry >> 16) & 0xffff) << 5);  /* movk x0,#hi,lsl16 */
    cpu_physical_memory_write(SBL1_TRAMPOLINE, tramp, sizeof(tramp));
    cpu_set_pc(CPU(cpu), SBL1_TRAMPOLINE);  /* run trampoline at EL3, then eret */
}

/* Authentic PBL boot: run the real BootROM in AArch32 from its reset vector
 * (0x0, the ROM alias) so it does the genuine SBL1 load + entry-state setup. */
static void pbl_reset(void *opaque)
{
    install_a32_secure_trampoline(ARM_CPU(opaque), ROM_ALIAS);
}

static void sbl1_reset(void *opaque)
{
    ARMCPU *cpu = opaque;
    const char *sbl1 = getenv("PBL_SBL1");

    if (!sbl1) {
        sbl1 = "dumps/sbl1.mbn";
    }
    install_a32_secure_trampoline(cpu, load_elf32_segments(sbl1));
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

    /* GICv2. QSEE cold-init reads GICD_ITARGETSR (distributor +0x800) to learn
     * which CPU it runs on; a real GIC returns the reading CPU's mask (1<<cpu),
     * but the catch-all returns 0, so a CPU-id bit-scan in QSEE spins forever.
     * A real interrupt controller is also needed for peripheral (USB) IRQs.
     * Mapped at its real addresses, it overlaps the catch-all at default
     * (higher) priority; it powers up disabled, so no spurious interrupts. */
    {
        DeviceState *gic = qdev_new(TYPE_ARM_GIC);
        SysBusDevice *gicsbd;
        qdev_prop_set_uint32(gic, "revision", 2);
        qdev_prop_set_uint32(gic, "num-cpu", GIC_NUM_CPU);
        qdev_prop_set_uint32(gic, "num-irq", GIC_NUM_IRQ);
        sysbus_realize_and_unref(SYS_BUS_DEVICE(gic), &error_fatal);
        gicsbd = SYS_BUS_DEVICE(gic);
        sysbus_mmio_map(gicsbd, 0, GIC_DIST_BASE);
        sysbus_mmio_map(gicsbd, 1, GIC_CPU_BASE);
        /* IRQ outputs: [0..num_cpu-1] per-CPU IRQ, [num_cpu..] per-CPU FIQ.
         * Only core 0 is present, so wire outputs 0 and num_cpu. */
        sysbus_connect_irq(gicsbd, 0,
                           qdev_get_gpio_in(DEVICE(cpu), ARM_CPU_IRQ));
        sysbus_connect_irq(gicsbd, GIC_NUM_CPU,
                           qdev_get_gpio_in(DEVICE(cpu), ARM_CPU_FIQ));
    }

    /* BootROM: read-only (stores into it are dropped, not faulted -- the real
     * block ignores writes, see harness/pbl/rom.py), mapped at 0x100000 and
     * aliased at 0x0 so the reset-vector fetch at 0x0 reads the same image. */
    memory_region_init_rom(rom, NULL, "msm8953.bootrom", ROM_SIZE, &error_fatal);
    memory_region_add_subregion(sysmem, ROM_BASE, rom);
    memory_region_init_alias(rom_alias, NULL, "msm8953.bootrom.alias",
                             rom, 0, ROM_SIZE);
    memory_region_add_subregion(sysmem, ROM_ALIAS, rom_alias);

    /* The BootROM is only needed to run the PBL from reset. TZ-at-EL3
     * (PBL_TZ_BOOT) and abl direct-boot (PBL_ABL_BOOT) load their own image and
     * set the reset PC, so a missing -bios is not fatal for them. */
    if (!machine->firmware) {
        if (!getenv("PBL_TZ_BOOT") && !getenv("PBL_ABL_BOOT") &&
            !getenv("PBL_SBL1_BOOT")) {
            error_report("no BootROM: pass -bios dumps/msm8953.bootrom.bin");
            exit(1);
        }
        warn_report("no BootROM (-bios); PBL reset vector will read 0");
    }
    /* Load the BootROM ourselves (rather than load_image_mr, which copies the
     * blob in at reset -- after this init -- so an init-time patch would be
     * overwritten). Reading the file here lets us patch it before the region
     * is filled; a ROM region keeps its contents across reset. */
    if (machine->firmware) {
        gchar *data = NULL;
        gsize len = 0;
        GError *err = NULL;
        if (!g_file_get_contents(machine->firmware, &data, &len, &err)) {
            error_report("could not load BootROM '%s': %s", machine->firmware,
                         err ? err->message : "?");
            exit(1);
        }
        if (len > ROM_SIZE) {
            error_report("BootROM is 0x%zx bytes, larger than the 0x%x window",
                         (size_t)len, ROM_SIZE);
            exit(1);
        }

        /* FCSE workaround (harness/pbl/image.py): the MMU-enable function at
         * 0x110478 opens with `mcr p15,0,r0,c13,c0,0` (FCSEIDR) at file offset
         * 0x1047c, carrying a stale r0=0x00204801. QEMU implements FCSE as
         * `addr += FCSEIDR` for every VA < 0x02000000 without masking to the
         * PID field (bits 31:25), so from then on every ROM fetch reads garbage
         * and execution sleds through zero memory. On real ARMv7/v8 only bits
         * 31:25 count and they are zero, so the write is an identity -- NOP it. */
        if (len >= FCSE_WRITE_OFF + 4) {
            uint32_t w = ldl_le_p(data + FCSE_WRITE_OFF);
            if (w == FCSE_WRITE_WORD) {
                stl_le_p(data + FCSE_WRITE_OFF, ARM_NOP);
            } else {
                warn_report("FCSE: word at 0x%08x is 0x%08x, not the FCSEIDR "
                            "write 0x%08x -- left alone",
                            ROM_BASE + FCSE_WRITE_OFF, w, FCSE_WRITE_WORD);
            }
        }

        memcpy(memory_region_get_ram_ptr(rom), data, len);
        g_free(data);
    }

    {
        const char *qf = getenv("PBL_QFPROM");
        if (!qf) {
            qf = "dumps/qfprom.bin";
        }
        msm8953_ram_file("msm8953.qfprom", QFPROM_BASE, QFPROM_SIZE, qf);
    }
    msm8953_ram("msm8953.sram", SRAM_BASE, SRAM_SIZE);
    msm8953_ram("msm8953.ram", RAM_BASE, RAM_SIZE);
    msm8953_ram("msm8953.arena", ARENA_BASE, ARENA_SIZE);
    msm8953_ram("msm8953.ddr", DDR_BASE, DDR_SIZE);

    /* eMMC on SDCC1. Preferred: a complete raw GPT disk built from the stock
     * firmware by qemu/build_emmc.py (dumps/emmc.img), so SBL1 finds not just
     * xbl but the images it loads next (tz/rpm/...) by their partition type
     * GUID. Path overridable via PBL_EMMC. If the image is absent, fall back to
     * the synthesised single-partition (xbl=SBL1) GPT from dumps/sbl1.mbn. The
     * PBL reads the device size from EXT_CSD SEC_COUNT [215:212] (0x104c3c). */
    {
        const char *emmc_path = getenv("PBL_EMMC");
        gchar *disk = NULL;
        gsize disk_len = 0;
        if (!emmc_path) {
            emmc_path = "dumps/emmc.img";
        }
        if (g_file_get_contents(emmc_path, &disk, &disk_len, NULL)) {
            stl_le_p(sdc_ext_csd + 212, (uint32_t)(disk_len / SDC_BLOCK));
            sdc_create(sysmem, 0x07824000, "msm8953.sdc1", false, NULL, 0,
                       (uint8_t *)disk, disk_len);
        } else {
            const char *sbl1_path = getenv("PBL_SBL1");
            uint8_t *sbl1 = NULL;
            size_t sbl1_len = 0;
            gchar *data = NULL;
            gsize len = 0;
            if (!sbl1_path) {
                sbl1_path = "dumps/sbl1.mbn";
            }
            if (g_file_get_contents(sbl1_path, &data, &len, NULL)) {
                sbl1 = (uint8_t *)data;
                sbl1_len = len;
            } else {
                warn_report("eMMC '%s' and SBL1 '%s' not found -- PBL will "
                            "drop to Sahara", emmc_path, sbl1_path);
            }
            stl_le_p(sdc_ext_csd + 212, GPT_SECTORS);
            sdc_create(sysmem, 0x07824000, "msm8953.sdc1", true, sbl1, sbl1_len,
                       NULL, 0);
        }
        sdc_create(sysmem, 0x07864000, "msm8953.sdc2", false, NULL, 0, NULL, 0);
    }

    crypto_create(sysmem);
    sbl_timer_create(sysmem);
    uart_create(sysmem);
    spmi_create(sysmem);

    if (getenv("PBL_TZ_BOOT")) {
        /* Full-TZ boot: load tz.mbn, reset to its EL3 entry (AArch64). With
         * PBL_TZ_ABL, also load abl and patch the EL3 cold-init eret to hand
         * off to non-secure AArch32 abl with the TZ monitor resident. */
        qemu_register_reset(tz_reset, cpu);
    } else if (getenv("PBL_SBL1_BOOT")) {
        /* Run real SBL1 in AArch32 to set up DDR/SMEM/config for TZ. */
        qemu_register_reset(sbl1_reset, cpu);
        arena_patch_timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, arena_patch_tick,
                                         NULL);
        timer_mod(arena_patch_timer,
                  qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 1);
    } else if (getenv("PBL_ABL_BOOT")) {
        /* Legacy bypass of PBL/SBL1/TZ: load abl into DDR and reset to it. */
        const char *p = getenv("PBL_ABL");
        if (!p) {
            p = "dumps/emmc_appsboot.mbn";
        }
        g_strlcpy(abl_image_path, p, sizeof(abl_image_path));
        qemu_register_reset(abl_reset, cpu);
    } else {
        /* Authentic PBL path: run the real BootROM in AArch32 (a53 resets to
         * AArch64 EL3; pbl_reset erets down to secure EL1 AArch32 at the reset
         * vector). The PBL loads SBL1 and hands it the genuine entry state. */
        if (machine->firmware) {
            qemu_register_reset(pbl_reset, cpu);
        }
        if (!getenv("PBL_NO_DDR_STUB")) {
            arena_patch_timer = timer_new_ms(QEMU_CLOCK_VIRTUAL,
                                             arena_patch_tick, NULL);
            timer_mod(arena_patch_timer,
                      qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 1);
        }
    }
}

static void msm8953_machine_init(MachineClass *mc)
{
    mc->desc = "Qualcomm MSM8953 PBL/SBL1 bring-up board";
    mc->init = msm8953_init;
    /* cortex-a53: the real MSM8953 core. It runs both AArch64 (so TZ executes
     * at EL3, the real secure monitor) and AArch32 (PBL/SBL1/abl). EL3 is on by
     * default, so the CPU resets into EL3 -- AArch64 for TZ, or dropped to
     * AArch32 by the boot-mode reset handlers below. */
    mc->default_cpu_type = ARM_CPU_TYPE_NAME("cortex-a53");
    mc->ignore_memory_transaction_failures = true;
    mc->min_cpus = 1;
    mc->max_cpus = 1;
    mc->default_ram_size = RAM_SIZE;
}

DEFINE_MACHINE("msm8953", msm8953_machine_init)
