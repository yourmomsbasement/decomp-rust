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
#include <sys/syscall.h>
#include <sys/time.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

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

/* ============================================================================
 * native_diff_v2 Extended Hardware Engine:
 *   - Up to 16 stack args (22 GP + 8 XMM args) via _invoke_trampoline_ex
 *   - memfd-backed MAP_PRIVATE ELF segment mapping at fixed base + CoW reset
 *   - Direct call/PLT jump patching (14-byte `ff 25 00 00 00 00 <u64>`)
 *   - Async-signal-safe SIGSEGV demand-paged arena (zero userfaultfd privs)
 * ============================================================================ */

typedef struct __attribute__((aligned(16))) {
    uint64_t gp_in[6];          /* 0:   rdi, rsi, rdx, rcx, r8, r9 */
    uint8_t  xmm_in[8][16];     /* 48:  xmm0..xmm7 */
    uint64_t rax_out;           /* 176 */
    uint64_t rdx_out;           /* 184 */
    uint8_t  xmm0_out[16];      /* 192 */
    uint8_t  xmm1_out[16];      /* 208 */
    int32_t  signal_caught;     /* 224 */
    uint32_t stack_argc;        /* 228: 0..16 */
    uint64_t fault_addr;        /* 232 */
    uint64_t stack_in[16];      /* 240: extra stack args [rsp+8..rsp+128] */
    uint64_t fault_rip;         /* 368 */
    uint64_t arena_base;        /* 376 */
    uint64_t arena_size;        /* 384 */
    uint64_t arena_fill_seed;   /* 392: 0=zero, 0xFFFFFFFFFFFFFFFF=ptr-rich, else splitmix64 */
    uint32_t demand_pages_hit;  /* 400 */
    uint32_t _pad2;             /* 404 */
    uint64_t vtable_ptr;        /* 408: optional mock vtable ptr for ptr-rich arena slot 0 */
    uint64_t tls_base;          /* 416: optional isolated FS base for fs:[...] TLS functions */
} NativeCallStateEx;

static __thread volatile uint64_t g_ex_arena_base = 0;
static __thread volatile uint64_t g_ex_arena_size = 0;
static __thread volatile uint64_t g_ex_arena_seed = 0;
static __thread volatile uint64_t g_ex_vtable_ptr = 0;
static __thread volatile uint32_t g_ex_demand_hits = 0;
static __thread volatile uint64_t g_ex_fault_rip = 0;
/* Process-global (RIP-relative, NOT __thread!) so _fault_handler_ex can restore host FS
 * BEFORE touching any __thread variable when executing a custom-FS TLS function. */
static volatile uint64_t g_ex_saved_fs_base = 0;
static volatile uint64_t g_ex_active_tls_base = 0;

#ifndef ARCH_SET_FS
#define ARCH_SET_FS 0x1002
#endif
#ifndef ARCH_GET_FS
#define ARCH_GET_FS 0x1003
#endif

static inline uint64_t _splitmix64(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void _fault_handler_ex(int sig, siginfo_t *info, void *uctx) {
    uint64_t saved_fs = g_ex_saved_fs_base;
    uint64_t active_tls = g_ex_active_tls_base;
    if (saved_fs) {
        syscall(SYS_arch_prctl, ARCH_SET_FS, saved_fs);
    }
    if (!g_in_call) {
        signal(sig, SIG_DFL);
        raise(sig);
        return;
    }
    uint64_t faddr = info ? (uint64_t)(uintptr_t)info->si_addr : 0;
    if (sig == SIGSEGV && g_ex_arena_base != 0 &&
        faddr >= g_ex_arena_base && faddr < g_ex_arena_base + g_ex_arena_size &&
        g_ex_demand_hits < 256) {
        uint64_t page = faddr & ~4095ULL;
        if (mprotect((void *)(uintptr_t)page, 4096, PROT_READ | PROT_WRITE) == 0) {
            uint64_t *dst = (uint64_t *)(uintptr_t)page;
            uint64_t seed = g_ex_arena_seed;
            if (seed == 0) {
                for (int i = 0; i < 512; i++) dst[i] = 0;
            } else if (seed == 0xFFFFFFFFFFFFFFFFULL) {
                /* Pointer-rich self-referential arena fill: supports arbitrary N-level pointer
                 * chasing (a->b->c->d) and nested vtable dispatch (slot 0 -> vtable_ptr). */
                uint64_t page_idx = (page - g_ex_arena_base) >> 12;
                uint64_t span = g_ex_arena_size > 0x20000ULL ? (g_ex_arena_size - 0x20000ULL) : 4096ULL;
                uint64_t base_off = ((page_idx + 1ULL) * 0x20000ULL) % span;
                for (int i = 0; i < 512; i++) {
                    if (i == 0 && g_ex_vtable_ptr) {
                        dst[i] = g_ex_vtable_ptr;
                    } else {
                        uint64_t off = (base_off + (uint64_t)i * 0x10000ULL) % span;
                        dst[i] = g_ex_arena_base + off;
                    }
                }
            } else {
                uint64_t s = seed ^ (page >> 12) ^ 0xA5A5A5A5A5A5A5A5ULL;
                for (int i = 0; i < 512; i++) dst[i] = _splitmix64(&s);
            }
            g_ex_demand_hits++;
            if (active_tls) {
                syscall(SYS_arch_prctl, ARCH_SET_FS, active_tls);
            }
            return; /* Resume faulting instruction transparently */
        }
    }
    g_caught_sig = sig;
    g_fault_addr = faddr;
    if (uctx) {
        ucontext_t *uc = (ucontext_t *)uctx;
        g_ex_fault_rip = (uint64_t)uc->uc_mcontext.gregs[REG_RIP];
    } else {
        g_ex_fault_rip = 0;
    }
    g_in_call = 0;
    g_ex_saved_fs_base = 0;
    g_ex_active_tls_base = 0;
    siglongjmp(g_jmp, sig ? sig : 1);
}

extern void _invoke_trampoline_ex(void *fn_ptr, NativeCallStateEx *st);

__asm__(
    ".text\n"
    ".globl _invoke_trampoline_ex\n"
    ".type _invoke_trampoline_ex, @function\n"
    "_invoke_trampoline_ex:\n"
    "pushq %rbx\n"
    "pushq %rbp\n"
    "pushq %r12\n"
    "pushq %r13\n"
    "pushq %r14\n"
    "pushq %r15\n"
    /* 6 pushes -> rsp % 16 == 8; sub $136 -> rsp % 16 == 0 before `call`! */
    "subq $136, %rsp\n"
    "movq %rdi, %r13\n"
    "movq %rsi, %r12\n"
    /* Copy up to 16 stack args from st->stack_in (offset 240) to 0(%rsp)..120(%rsp) */
    "xorl %eax, %eax\n"
    "1:\n"
    "cmpq $16, %rax\n"
    "jae 2f\n"
    "movq 240(%r12,%rax,8), %rcx\n"
    "movq %rcx, (%rsp,%rax,8)\n"
    "incq %rax\n"
    "jmp 1b\n"
    "2:\n"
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
    "addq $136, %rsp\n"
    "popq %r15\n"
    "popq %r14\n"
    "popq %r13\n"
    "popq %r12\n"
    "popq %rbp\n"
    "popq %rbx\n"
    "ret\n"
    ".size _invoke_trampoline_ex, .-_invoke_trampoline_ex\n"
);

int native_call_ex(void *fn_ptr, NativeCallStateEx *st, int timeout_us) {
    static const int sigs[6] = {SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGALRM, SIGTRAP};
    struct sigaction old_sa[6], sa;
    struct itimerval it, zero_it;

    _ensure_altstack();
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = _fault_handler_ex;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&sa.sa_mask);

    for (int i = 0; i < 6; i++) {
        sigaction(sigs[i], &sa, &old_sa[i]);
    }

    st->signal_caught = 0;
    st->fault_addr = 0;
    st->fault_rip = 0;
    st->demand_pages_hit = 0;
    g_caught_sig = 0;
    g_fault_addr = 0;
    g_ex_fault_rip = 0;
    g_ex_arena_base = st->arena_base;
    g_ex_arena_size = st->arena_size;
    g_ex_arena_seed = st->arena_fill_seed;
    g_ex_vtable_ptr = st->vtable_ptr;
    g_ex_demand_hits = 0;

    uint64_t saved_fs = 0;
    if (st->tls_base != 0) {
        if (syscall(SYS_arch_prctl, ARCH_GET_FS, &saved_fs) != 0) {
            saved_fs = 0;
        }
    }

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
        if (saved_fs != 0 && st->tls_base != 0) {
            g_ex_saved_fs_base = saved_fs;
            g_ex_active_tls_base = st->tls_base;
            syscall(SYS_arch_prctl, ARCH_SET_FS, st->tls_base);
        }
        _invoke_trampoline_ex(fn_ptr, st);
        if (saved_fs != 0 && st->tls_base != 0) {
            syscall(SYS_arch_prctl, ARCH_SET_FS, saved_fs);
            g_ex_saved_fs_base = 0;
            g_ex_active_tls_base = 0;
        }
        g_in_call = 0;
    } else {
        if (saved_fs != 0) {
            syscall(SYS_arch_prctl, ARCH_SET_FS, saved_fs);
        }
        g_ex_saved_fs_base = 0;
        g_ex_active_tls_base = 0;
        g_in_call = 0;
        st->signal_caught = g_caught_sig ? g_caught_sig : jumped;
        st->fault_addr = g_fault_addr;
        st->fault_rip = g_ex_fault_rip;
    }
    st->demand_pages_hit = g_ex_demand_hits;
    g_ex_arena_base = 0;
    g_ex_arena_size = 0;
    g_ex_vtable_ptr = 0;

    if (timeout_us > 0) {
        setitimer(ITIMER_REAL, &zero_it, NULL);
    }
    for (int i = 0; i < 6; i++) {
        sigaction(sigs[i], &old_sa[i], NULL);
    }
    return st->signal_caught;
}

int native_memfd_create_buf(const uint8_t *buf, size_t len) {
    int fd = (int)syscall(SYS_memfd_create, "decomp_retail_img", MFD_CLOEXEC);
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)len) != 0) {
        close(fd);
        return -1;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t n = pwrite(fd, buf + off, len - off, (off_t)off);
        if (n <= 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    return fd;
}

void native_close_fd(int fd) {
    if (fd >= 0) close(fd);
}

void *native_mmap_fixed_memfd(uint64_t target_addr, size_t len, int prot, int fd, size_t file_off) {
    size_t sz = (len + 4095) & ~(size_t)4095;
    if (sz == 0) sz = 4096;
    void *p = mmap((void *)(uintptr_t)target_addr, sz, prot, MAP_PRIVATE | MAP_FIXED_NOREPLACE, fd, (off_t)file_off);
    if (p == MAP_FAILED) return NULL;
    return p;
}

int native_reset_cow(void *addr, size_t len) {
    if (!addr || len == 0) return 0;
    size_t sz = (len + 4095) & ~(size_t)4095;
    return madvise(addr, sz, MADV_DONTNEED);
}

int native_patch_abs_jmp(void *site, void *target) {
    if (!site || !target) return -1;
    uint64_t a = (uint64_t)(uintptr_t)site;
    uint64_t p0 = a & ~4095ULL;
    uint64_t p1 = (a + 14 + 4095) & ~4095ULL;
    size_t span = (size_t)(p1 - p0);
    if (mprotect((void *)(uintptr_t)p0, span, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        return -1;
    }
    uint8_t *p = (uint8_t *)site;
    /* jmp qword ptr [rip + 0]; dq target (14 bytes, zero clobbered registers!) */
    p[0] = 0xFF;
    p[1] = 0x25;
    p[2] = 0x00;
    p[3] = 0x00;
    p[4] = 0x00;
    p[5] = 0x00;
    uint64_t t = (uint64_t)(uintptr_t)target;
    memcpy(p + 6, &t, 8);
    __builtin___clear_cache((char *)p, (char *)(p + 14));
    mprotect((void *)(uintptr_t)p0, span, PROT_READ | PROT_EXEC);
    return 0;
}

void *native_reserve_arena(uint64_t hint_addr, size_t len) {
    size_t sz = (len + 4095) & ~(size_t)4095;
    if (sz == 0) sz = 4096;
    void *p = mmap((void *)(uintptr_t)hint_addr, sz, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return (p == MAP_FAILED) ? NULL : p;
}

int native_reset_arena(void *base, size_t len) {
    if (!base || len == 0) return 0;
    size_t sz = (len + 4095) & ~(size_t)4095;
    mprotect(base, sz, PROT_NONE);
    return madvise(base, sz, MADV_DONTNEED);
}
