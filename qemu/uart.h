/*
 * BLSP1_UART1 TX path (0x078af000), enough for SBL1's boot console.
 * Ported from harness/pbl/uart.py.
 *
 * SBL1 writes console output through a chunked-transfer loop (0x08041ecc) that
 * sizes each chunk from the TX-FIFO capacity its device-open routine (0x08046108)
 * computes: it reads the FIFO-geometry register at +0xDC and programs
 * +0x44 = (1 << (reg0xDC & 0xF)) / 2. The inner writer pushes bytes to +0x100
 * bounded by reg[0x44] - level(reg[0x4C]), and the drain loop reads TX status at
 * +0xB4. With a zero-backed page +0xDC reads 0, capacity is 0, and the write
 * spins forever on a zero-length chunk. This model makes the TX path behave like
 * a real, instantly-draining UART: geometry nonzero, level empty, status ready.
 * TX bytes are discarded (PBL_UART_TRACE=1 to log).
 *
 * This header is #included by qemu/msm8953.c.
 */

#include "target/arm/cpu.h"

/* Diagnostic: when PBL_UART_FAULT is set, dump CPU regs + scan the stack for
 * arena return addresses the first time SBL1 logs "Error code". The scan hits
 * include boot_error_handler's caller -- the pm_device_init site that failed. */
static void uart_dump_fault(void)
{
    CPUState *cs = current_cpu;
    ARMCPU *cpu;
    CPUARMState *env;
    uint32_t sp;
    int i;
    if (!cs) {
        return;
    }
    cpu = ARM_CPU(cs);
    env = &cpu->env;
    fprintf(stderr, "\n[FAULT] r0=%08x r1=%08x r2=%08x r3=%08x\n",
            env->regs[0], env->regs[1], env->regs[2], env->regs[3]);
    fprintf(stderr, "[FAULT] r4=%08x r5=%08x r6=%08x sp=%08x lr=%08x pc=%08x\n",
            env->regs[4], env->regs[5], env->regs[6], env->regs[13],
            env->regs[14], env->regs[15]);
    sp = env->regs[13];
    fprintf(stderr, "[FAULT] stack arena-return scan from sp=%08x:\n", sp);
    for (i = 0; i < 256; i++) {
        uint8_t b[4];
        uint32_t a = sp + i * 4;
        uint32_t w;
        if (cpu_memory_rw_debug(cs, a, b, 4, 0) != 0) {
            break;
        }
        w = b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24);
        if (w >= 0x08008000u && w <= 0x08070000u) {
            fprintf(stderr, "   [sp+%03x] %08x\n", i * 4, w);
        }
    }
}

#define UART1_BASE   0x078af000u
#define UART_WINDOW  0x200
#define UART_R_CAP    0x44   /* driver-programmed capacity (plain RAM) */
#define UART_R_LEVEL  0x4c   /* TX FIFO level: 0 = empty */
#define UART_R_STATUS 0xb4   /* TX status: bit0 ready */
#define UART_R_TXDATA 0x100  /* TX FIFO data write (one byte per store) */
#define UART_R_FIFO   0xdc   /* read-only FIFO-geometry code: FIFO = 1 << (v & 0xf) */
#define UART_FIFO_CODE 0x7   /* UARTDM 64-byte TX FIFO (N=7) */

typedef struct {
    uint32_t regs[UART_WINDOW / 4];
    uint64_t bytes_out;
} Uart;

static uint64_t uart_read(void *opaque, hwaddr off, unsigned size)
{
    Uart *u = opaque;
    switch (off) {
    case UART_R_FIFO:   return UART_FIFO_CODE;  /* read-only geometry */
    case UART_R_LEVEL:  return 0;               /* always empty */
    case UART_R_STATUS: return 1;               /* always ready */
    default:
        return off < UART_WINDOW ? u->regs[off / 4] : 0;
    }
}

static void uart_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    Uart *u = opaque;
    if (off >= UART_WINDOW) {
        return;
    }
    if (off == UART_R_TXDATA) {
        u->bytes_out++;
        if (getenv("PBL_UART_TRACE")) {
            fputc((int)(val & 0xff), stderr);
        }
        if (getenv("PBL_UART_FAULT")) {
            static const char needle[] = "Error code";
            static int np;            /* match position */
            static int fired;
            int k;
            for (k = 0; k < 1 && !fired; k++) {
                char c = (char)(val & 0xff);
                np = (c == needle[np]) ? np + 1 : (c == needle[0] ? 1 : 0);
                if (needle[np] == '\0') {
                    fired = 1;
                    uart_dump_fault();
                }
            }
        }
        return;  /* byte consumed, FIFO drains instantly */
    }
    u->regs[off / 4] = (uint32_t)val;
}

static const MemoryRegionOps uart_ops = {
    .read = uart_read,
    .write = uart_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
};

static void uart_create(MemoryRegion *sysmem)
{
    Uart *u = g_new0(Uart, 1);
    MemoryRegion *mr = g_new(MemoryRegion, 1);
    memory_region_init_io(mr, NULL, &uart_ops, u, "msm8953.uart1", UART_WINDOW);
    memory_region_add_subregion(sysmem, UART1_BASE, mr);  /* over the catch-all */
}
