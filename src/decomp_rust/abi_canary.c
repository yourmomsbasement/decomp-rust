/* Fault-isolated x86-64 SysV ABI Callee-Saved Register, RSP, DF, and MXCSR Canary Harness.
 *
 * Compiles to `libabi_canary.so` (`gcc -O2 -shared -fPIC src/decomp_rust/abi_canary.c -o src/decomp_rust/libabi_canary.so`).
 * Calls a candidate function pointer with sentinel magic values loaded into `rbx`, `r12`, `r13`,
 * `r14`, `r15`, verifies exact restoration on return along with `rsp` balance, `DF == 0`, and
 * `MXCSR` control bits (`0xFFC0`), and isolates SIGSEGV/SIGILL/SIGFPE/SIGBUS via sigsetjmp.
 *
 * Violation bitmask returned via `*out_mask`:
 *   bit 0 (0x01): rbx clobbered
 *   bit 1 (0x02): r12 clobbered
 *   bit 2 (0x04): r13 clobbered
 *   bit 3 (0x08): r14 clobbered
 *   bit 4 (0x10): r15 clobbered
 *   bit 5 (0x20): rsp unbalanced
 *   bit 6 (0x40): DF (direction flag) left set
 *   bit 7 (0x80): MXCSR control/rounding bits modified
 *   bit 8 (0x100): fault signal caught (SIGSEGV/SIGILL/SIGFPE/SIGBUS)
 */
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>

static __thread sigjmp_buf g_canary_jmp;
static __thread volatile int g_canary_active = 0;

static void canary_sig_handler(int sig) {
    if (g_canary_active) {
        g_canary_active = 0;
        siglongjmp(g_canary_jmp, sig ? sig : 1);
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

/* Raw assembly trampoline:
 *   rdi = fn_ptr
 *   rsi = args[6] (a0..a5)
 *   rdx = out_mask (uint32_t*)
 * Returns rax from target function.
 */
__attribute__((noinline))
static uint64_t canary_trampoline(void *fn, const uint64_t *args, uint32_t *out_mask) {
    uint64_t ret = 0;
    uint32_t mask = 0;
    uint32_t mxcsr_before = 0;
    uint32_t mxcsr_after = 0;

    __asm__ __volatile__("stmxcsr %0" : "=m"(mxcsr_before));

    __asm__ __volatile__(
        "pushq %%rbx\n\t"
        "pushq %%r12\n\t"
        "pushq %%r13\n\t"
        "pushq %%r14\n\t"
        "pushq %%r15\n\t"
        /* Keep target fn & args pointer on stack (16-byte aligned before call) */
        "subq $24, %%rsp\n\t"
        "movq %[fn], 0(%%rsp)\n\t"
        "movq %%rsp, 8(%%rsp)\n\t"
        "movq %[args], %%r11\n\t"
        /* Load callee-saved magic sentinels */
        "movabsq $0xC0FFEE01B1B2B3B4, %%rbx\n\t"
        "movabsq $0xC0FFEE0212121212, %%r12\n\t"
        "movabsq $0xC0FFEE0313131313, %%r13\n\t"
        "movabsq $0xC0FFEE0414141414, %%r14\n\t"
        "movabsq $0xC0FFEE0515151515, %%r15\n\t"
        /* Load SysV integer arguments a0..a5 */
        "movq 0(%%r11), %%rdi\n\t"
        "movq 8(%%r11), %%rsi\n\t"
        "movq 16(%%r11), %%rdx\n\t"
        "movq 24(%%r11), %%rcx\n\t"
        "movq 32(%%r11), %%r8\n\t"
        "movq 40(%%r11), %%r9\n\t"
        "cld\n\t"
        "call *0(%%rsp)\n\t"
        /* Capture EFLAGS (for DF) into r10 and save rax into r11 */
        "movq %%rax, %%r11\n\t"
        "pushfq\n\t"
        "popq %%r10\n\t"
        "cld\n\t"
        "xorl %%ecx, %%ecx\n\t"
        /* Verify rbx..r15 sentinels */
        "movabsq $0xC0FFEE01B1B2B3B4, %%rax\n\t"
        "cmpq %%rax, %%rbx\n\t"
        "je 1f\n\t"
        "orl $0x01, %%ecx\n\t"
        "1:\n\t"
        "movabsq $0xC0FFEE0212121212, %%rax\n\t"
        "cmpq %%rax, %%r12\n\t"
        "je 2f\n\t"
        "orl $0x02, %%ecx\n\t"
        "2:\n\t"
        "movabsq $0xC0FFEE0313131313, %%rax\n\t"
        "cmpq %%rax, %%r13\n\t"
        "je 3f\n\t"
        "orl $0x04, %%ecx\n\t"
        "3:\n\t"
        "movabsq $0xC0FFEE0414141414, %%rax\n\t"
        "cmpq %%rax, %%r14\n\t"
        "je 4f\n\t"
        "orl $0x08, %%ecx\n\t"
        "4:\n\t"
        "movabsq $0xC0FFEE0515151515, %%rax\n\t"
        "cmpq %%rax, %%r15\n\t"
        "je 5f\n\t"
        "orl $0x10, %%ecx\n\t"
        "5:\n\t"
        /* Check RSP balance */
        "cmpq 8(%%rsp), %%rsp\n\t"
        "je 6f\n\t"
        "orl $0x20, %%ecx\n\t"
        "movq 8(%%rsp), %%rsp\n\t"
        "6:\n\t"
        /* Check Direction Flag (DF = bit 10 = 0x400) */
        "testq $0x400, %%r10\n\t"
        "jz 7f\n\t"
        "orl $0x40, %%ecx\n\t"
        "7:\n\t"
        "addq $24, %%rsp\n\t"
        "popq %%r15\n\t"
        "popq %%r14\n\t"
        "popq %%r13\n\t"
        "popq %%r12\n\t"
        "popq %%rbx\n\t"
        "movq %%r11, %[ret]\n\t"
        "movl %%ecx, %[mask]\n\t"
        : [ret] "=m"(ret), [mask] "=m"(mask)
        : [fn] "r"(fn), [args] "r"(args)
        : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "cc", "memory"
    );

    __asm__ __volatile__("stmxcsr %0" : "=m"(mxcsr_after));
    if ((mxcsr_before & 0xFFC0u) != (mxcsr_after & 0xFFC0u)) {
        mask |= 0x80u;
        __asm__ __volatile__("ldmxcsr %0" : : "m"(mxcsr_before));
    }
    *out_mask = mask;
    return ret;
}

uint64_t abi_canary_call(
    void *fn,
    uint64_t a0,
    uint64_t a1,
    uint64_t a2,
    uint64_t a3,
    uint64_t a4,
    uint64_t a5,
    uint32_t *out_mask
) {
    uint64_t args[6] = {a0, a1, a2, a3, a4, a5};
    uint32_t mask = 0;
    struct sigaction sa, old_segv, old_bus, old_ill, old_fpe;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = canary_sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_NODEFER;

    sigaction(SIGSEGV, &sa, &old_segv);
    sigaction(SIGBUS, &sa, &old_bus);
    sigaction(SIGILL, &sa, &old_ill);
    sigaction(SIGFPE, &sa, &old_fpe);

    uint64_t ret = 0;
    if (sigsetjmp(g_canary_jmp, 1) == 0) {
        g_canary_active = 1;
        ret = canary_trampoline(fn, args, &mask);
        g_canary_active = 0;
    } else {
        g_canary_active = 0;
        mask = 0x100u;
    }

    sigaction(SIGSEGV, &old_segv, NULL);
    sigaction(SIGBUS, &old_bus, NULL);
    sigaction(SIGILL, &old_ill, NULL);
    sigaction(SIGFPE, &old_fpe, NULL);

    if (out_mask) {
        *out_mask = mask;
    }
    return ret;
}
