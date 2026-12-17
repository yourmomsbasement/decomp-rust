/*
 * Native x86-64 Linux mmap + SIGSEGV/SIGALRM hardware differential runner.
 * Executes retail x86-64 machine code and compiled Rust .so exports directly on
 * host x86-64 silicon (full hardware SSE/AVX/AVX2/FMA3/BMI2/IEEE-754) with
 * sigaltstack + sigsetjmp fault isolation and microsecond timeout enforcement.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <unistd.h>

typedef struct __attribute__((aligned(16))) {
    uint64_t gp_in[6];      /* rdi, rsi, rdx, rcx, r8, r9 */
    uint8_t  xmm_in[8][16]; /* xmm0..xmm7 */
    uint64_t rax_out;
    uint64_t rdx_out;
    uint8_t  xmm0_out[16];
    uint8_t  xmm1_out[16];
    int32_t  signal_caught; /* 0 = clean return, >0 = signal number */
    uint32_t _pad;
    uint64_t fault_addr;
} NativeCallState;

static __thread sigjmp_buf g_jmp;
static __thread volatile sig_atomic_t g_in_call = 0;
static __thread volatile int g_caught_sig = 0;
static __thread volatile uint64_t g_fault_addr = 0;
static __thread uint8_t g_altstack[65536];
static __thread int g_altstack_installed = 0;

static void _fault_handler(int sig, siginfo_t *info, void *uctx) {
    (void)uctx;
    if (!g_in_call) {
        signal(sig, SIG_DFL);
        raise(sig);
        return;
    }
    g_caught_sig = sig;
    g_fault_addr = info ? (uint64_t)(uintptr_t)info->si_addr : 0;
    g_in_call = 0;
    siglongjmp(g_jmp, sig ? sig : 1);
}

static void _ensure_altstack(void) {
    if (!g_altstack_installed) {
        stack_t ss;
        ss.ss_sp = g_altstack;
        ss.ss_size = sizeof(g_altstack);
        ss.ss_flags = 0;
        if (sigaltstack(&ss, NULL) == 0) {
            g_altstack_installed = 1;
        }
    }
}

void *native_alloc_rx(const uint8_t *code, size_t len) {
    size_t sz = (len + 4095) & ~(size_t)4095;
    if (sz == 0) sz = 4096;
    void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return NULL;
    memset(p, 0xCC, sz);
    memcpy(p, code, len);
    if (mprotect(p, sz, PROT_READ | PROT_EXEC) != 0) {
        munmap(p, sz);
        return NULL;
    }
    return p;
}

void native_free_mem(void *p, size_t len) {
    if (!p) return;
    size_t sz = (len + 4095) & ~(size_t)4095;
    if (sz == 0) sz = 4096;
    munmap(p, sz);
}

void *native_alloc_rw(size_t len) {
    size_t sz = (len + 4095) & ~(size_t)4095;
    if (sz == 0) sz = 4096;
    void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return (p == MAP_FAILED) ? NULL : p;
}

extern void _invoke_trampoline(void *fn_ptr, NativeCallState *st);

__asm__(
    ".text\n"
    ".globl _invoke_trampoline\n"
    ".type _invoke_trampoline, @function\n"
    "_invoke_trampoline:\n"
    /* On entry: rdi = fn_ptr, rsi = st, rsp % 16 == 8 */
    "pushq %rbx\n"
    "pushq %rbp\n"
    "pushq %r12\n"
    "pushq %r13\n"
    "pushq %r14\n"
    "pushq %r15\n"
    /* 6 pushes -> rsp % 16 == 8; sub $8 -> rsp % 16 == 0 before `call`! */
    "subq $8, %rsp\n"
    "movq %rdi, %r13\n"
    "movq %rsi, %r12\n"
    "movdqu  48(%r12), %xmm0\n"
    "movdqu  64(%r12), %xmm1\n"
    "movdqu  80(%r12), %xmm2\n"
    "movdqu  96(%r12), %xmm3\n"
    "movdqu 112(%r12), %xmm4\n"
    "movdqu 128(%r12), %xmm5\n"
    "movdqu 144(%r12), %xmm6\n"
    "movdqu 160(%r12), %xmm7\n"
    "movq   0(%r12), %rdi\n"
    "movq   8(%r12), %rsi\n"
    "movq  16(%r12), %rdx\n"
    "movq  24(%r12), %rcx\n"
    "movq  32(%r12), %r8\n"
    "movq  40(%r12), %r9\n"
    "call *%r13\n"
    "movq %rax, 176(%r12)\n"
    "movq %rdx, 184(%r12)\n"
    "movdqu %xmm0, 192(%r12)\n"
    "movdqu %xmm1, 208(%r12)\n"
    "addq $8, %rsp\n"
    "popq %r15\n"
    "popq %r14\n"
    "popq %r13\n"
    "popq %r12\n"
    "popq %rbp\n"
    "popq %rbx\n"
    "ret\n"
    ".size _invoke_trampoline, .-_invoke_trampoline\n"
);

int native_call(void *fn_ptr, NativeCallState *st, int timeout_us) {
    static const int sigs[6] = {SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGALRM, SIGTRAP};
    struct sigaction old_sa[6], sa;
    struct itimerval it, zero_it;

    _ensure_altstack();
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = _fault_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&sa.sa_mask);

    for (int i = 0; i < 6; i++) {
        sigaction(sigs[i], &sa, &old_sa[i]);
    }

    st->signal_caught = 0;
    st->fault_addr = 0;
    g_caught_sig = 0;
    g_fault_addr = 0;

    memset(&zero_it, 0, sizeof(zero_it));
    if (timeout_us > 0) {
        memset(&it, 0, sizeof(it));
        it.it_value.tv_sec = timeout_us / 1000000;
        it.it_value.tv_usec = timeout_us % 1000000;
        setitimer(ITIMER_REAL, &it, NULL);
    }

    int jumped = sigsetjmp(g_jmp, 1);
    if (jumped == 0) {
        g_in_call = 1;
        _invoke_trampoline(fn_ptr, st);
        g_in_call = 0;
    } else {
        g_in_call = 0;
        st->signal_caught = g_caught_sig ? g_caught_sig : jumped;
        st->fault_addr = g_fault_addr;
    }

    if (timeout_us > 0) {
        setitimer(ITIMER_REAL, &zero_it, NULL);
    }
    for (int i = 0; i < 6; i++) {
        sigaction(sigs[i], &old_sa[i], NULL);
    }
    return st->signal_caught;
}
