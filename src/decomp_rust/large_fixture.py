"""Differential replay for the pinned Second Son SIMD decoder with a bounded Linux x86-64 ABI adapter."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


NAME = "func_0088FD70"
ADDRESS = 0x88FD70
SIZE = 8472
IMAGE_SHA1 = "614c3949a11a2bb3504207159cabbef492af1b9d"
BODY_HASH = "3b10f1e2bc60c1500dbd0a464b285966df2219d507569a4b7c41c3afb4b075bc"
ABI = ("void(u32 count, u16* indices, u32* control, u8* stream_a, u8* stream_b, "
       "u8* stream_c, u8* bitstream, u32 start_bit, u128* mask_a, u128* mask_b, "
       "u32 stride_bits, u32 limit_bits, u8* output, f32 factor)")
COUNTS = (0, 1, 3, 4, 5, 8, 12, 7, 4, 4, 4, 4)
OUTPUT_SIZE = 4096


def make_spec(image, function):
    data = image if isinstance(image, bytes) else Path(image).read_bytes()
    body = data[0x4000 + ADDRESS:0x4000 + ADDRESS + SIZE]
    if (function != NAME or hashlib.sha1(data).hexdigest() != IMAGE_SHA1
            or hashlib.sha256(body).hexdigest() != BODY_HASH):
        raise ValueError("Large SIMD contract requires the pinned Second Son function and image")
    return dict(kind="large_simd", function=NAME, size=SIZE, abi=ABI, expected="LARGE_SIMD_OK",
                counts=list(COUNTS), body_sha256=BODY_HASH)


LAUNCHER = r"""
#define _GNU_SOURCE
#include <sys/mman.h>
#include <stdint.h>
#include <signal.h>
#include <ucontext.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <unistd.h>
#include <fcntl.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef void (*decoder)(u32,const uint16_t*,const u32*,const u8*,const u8*,const u8*,
                        const u8*,u32,const u32*,const u32*,u32,u32,u8*,float);

static void fail(const char *msg) { perror(msg); exit(2); }
static u8 *region(size_t size) {
    u8 *raw = mmap(NULL,size+8192,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if (raw == MAP_FAILED || mprotect(raw+4096,size,PROT_READ|PROT_WRITE)) fail("arena");
    return raw+4096;
}
static void load(int fd, u8 *p, size_t n, unsigned address) {
    if (pread(fd,p,n,0x4000 + address) != (ssize_t)n) fail("read image");
}
/* An Intel host raises SIGILL on AMD SSE4a. Handle only the 48 register-form
   EXTRQ sites in the hashed leaf. Other illegal instructions remain failures. */
static const u8 *body_base;
struct extract { unsigned short offset; u8 length,dst,src; };
static const struct extract extracts[] = {
{3335,4,1,7},{3348,4,5,4},{3375,4,1,4},{3383,4,5,3},
{3870,5,5,15},{3884,4,7,0},{3915,4,5,0},{3933,4,7,0},
{3955,4,7,0},{3968,4,0,3},{4016,5,3,10},{4030,4,0,4},
{4233,5,0,15},{4261,4,1,3},{4283,5,1,10},{4301,4,3,4},
{4931,4,0,3},{4939,4,3,7},{4966,4,0,7},{4974,4,4,5},
{5645,4,0,1},{5658,4,1,3},{5690,4,0,3},{5703,5,3,10},
{5726,4,0,3},{5743,4,3,4},{5765,4,0,4},{5788,4,4,6},
{5991,4,0,1},{6018,4,1,3},{6049,4,1,3},{6063,5,3,10},
{6778,4,0,3},{6787,5,2,9},{6807,5,0,15},{6817,5,2,14},
{6839,4,0,3},{6852,5,2,9},{6870,5,2,15},{6884,5,3,14},
{7144,4,6,0},{7152,4,4,0},{7162,5,10,0},{7176,4,7,0},
{7214,4,1,6},{7227,4,5,3},{7328,4,7,6},{7341,4,6,3}
};
static void on_ill(int sig, siginfo_t *info, void *ctx) {
    (void)sig; (void)info;
    ucontext_t *uc=ctx;
    uintptr_t rip=uc->uc_mcontext.gregs[REG_RIP];
    for(size_t i=0;i<sizeof(extracts)/sizeof(extracts[0]);i++) {
        struct extract op=extracts[i];
        if(rip!=(uintptr_t)body_base+op.offset) continue;
        struct _libc_xmmreg *regs=uc->uc_mcontext.fpregs->_xmm;
        uint64_t dst,control;
        memcpy(&dst,&regs[op.dst],8);
        memcpy(&control,&regs[op.src],8);
        unsigned width=control&63, start=(control>>8)&63;
        dst >>= start;
        if(width) dst &= (UINT64_C(1)<<width)-1;
        memcpy(&regs[op.dst],&dst,8);
        uc->uc_mcontext.gregs[REG_RIP]+=op.length;
        return;
    }
    _exit(128+SIGILL);
}
static decoder original(const char *path) {
    unsigned base=0x88f000, end=0xb28000;
    u8 *arena=mmap(NULL,end-base,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    int fd=open(path,O_RDONLY);
    if(fd<0 || arena==MAP_FAILED || mprotect(arena,0x3000,PROT_READ|PROT_WRITE)) fail("code map");
    memset(arena,0xcc,0x3000);
    load(fd,arena+0xd70,8472,base+0xd70);
    u8 *constants=arena+(0xb27000-base);
    if(mprotect(constants,4096,PROT_READ|PROT_WRITE)) fail("constant map");
    load(fd,constants,4096,0xb27000);
    close(fd);
    if(mprotect(constants,4096,PROT_READ)||mprotect(arena,0x3000,PROT_READ|PROT_EXEC)) fail("seal oracle");
    body_base=arena+0xd70;
    struct sigaction sa={.sa_sigaction=on_ill,.sa_flags=SA_SIGINFO};
    if(sigaction(SIGILL,&sa,NULL)) fail("install EXTRQ adapter");
    return (decoder)body_base;
}
static u32 random32(u32 *state) {
    *state ^= *state<<13; *state ^= *state>>17; *state ^= *state<<5;
    return *state;
}
static void run(decoder fn, int sample, unsigned count) {
    enum { stream_size=65536, header=4096, input_size=header+4*stream_size };
    u8 *input=region(input_size), *output=region(4096);
    uint16_t *indices=(uint16_t*)input;
    u32 *control=(u32*)(input+64), *mask_a=(u32*)(input+256), *mask_b=(u32*)(input+272);
    u8 *a=input+header, *b=a+stream_size, *c=b+stream_size, *bits=c+stream_size;
    int seed=sample>=8 ? 8 : sample;
    u32 state=0x8342681u+(u32)seed*853;
    for (unsigned i=header;i<input_size;i++) input[i]=(u8)random32(&state);
    for(unsigned i=0;i<16;i++) {
        indices[i]=(i*7+seed*3)%32;
        control[i]=random32(&state);
    }
    if(sample==7) indices[3]=indices[0];
    for(unsigned i=0;i<4;i++) {
        mask_a[i]=seed==1 ? 0 : seed==2 ? ~0u : random32(&state);
        mask_b[i]=seed==2 ? 0 : seed==1 ? ~0u : random32(&state);
    }
    if(sample==10) memset(mask_b,0,16);
    if(sample==11) memset(bits,0,stream_size);
    memset(output,0xa5,4096);
    if(mprotect(input,input_size,PROT_READ)) fail("read-only inputs");
    fn(count,indices,control,a,b,c,bits,seed+1,mask_a,mask_b,seed*3+3,128,
       output, sample==9 ? 0.875f : 0.125f*(seed%7));
    if(fwrite(output,1,4096,stdout)!=4096) fail("output");
    munmap(input-4096,input_size+8192);
    munmap(output-4096,4096+8192);
}
int main(int argc,char **argv) {
    if(argc<3) return 2;
    decoder fn;
    if(!strcmp(argv[1],"ref")) fn=original(argv[2]);
    else {
        void *lib=dlopen(argv[2],RTLD_NOW|RTLD_LOCAL);
        if(!lib || !(fn=(decoder)dlsym(lib,"func_0088FD70"))) {
            fprintf(stderr,"candidate load: %s\n",dlerror()); return 2;
        }
    }
    for(int i=3;i<argc;i++) run(fn,i-3,(unsigned)atoi(argv[i]));
    return 0;
}
"""


def execute(tool, mode, path):
    result = subprocess.run([str(tool), mode, str(Path(path).resolve()),
                             *map(str, COUNTS)], capture_output=True, timeout=25)
    if result.returncode or len(result.stdout) != len(COUNTS)*OUTPUT_SIZE:
        raise ValueError(f"{mode} failed around case {len(result.stdout)//OUTPUT_SIZE}, "
                         f"exit {result.returncode}: {result.stderr.decode(errors='replace')[:300]}")
    return result.stdout


def replay(spec_path, image, candidate=None):
    spec = json.loads(Path(spec_path).read_text())
    required = make_spec(image, NAME)
    if any(spec.get(k) != v for k, v in required.items()):
        raise ValueError("Fixture differs from pinned contract")
    with tempfile.TemporaryDirectory() as tmp:
        tool = Path(tmp) / "abi_runner"
        source = tool.with_suffix(".c")
        source.write_text(LAUNCHER)
        subprocess.run(["cc", "-std=c11", "-O2", str(source), "-ldl", "-o", str(tool)],
                       check=True, capture_output=True, timeout=20)
        oracle = execute(tool, "ref", image)
        changed = 0
        for i, count in enumerate(COUNTS):
            buf = oracle[i*OUTPUT_SIZE:(i+1)*OUTPUT_SIZE]
            seed = min(i, 8)
            slots = {(j*7+seed*3)%32 for j in range((count+3)//4*4)}
            if i == 7:
                slots.remove((3*7+seed*3)%32)
            touched = {n//48 for n,b in enumerate(buf) if b != 0xa5}
            if touched != slots or any(b!=0xa5 and n%48>=16 for n,b in enumerate(buf)):
                raise ValueError(f"Unexpected original write footprint for case {i}")
            changed += len(touched)
        baseline = oracle[8*OUTPUT_SIZE:9*OUTPUT_SIZE]
        for i, argument in ((9, "factor"), (10, "mask_b"), (11, "bitstream")):
            if oracle[i*OUTPUT_SIZE:(i+1)*OUTPUT_SIZE] == baseline:
                raise ValueError(f"Original case {i} did not respond to {argument}")
        if candidate:
            actual = execute(tool, "rust", candidate)
            if actual != oracle:
                pos = next(i for i,(a,b) in enumerate(zip(actual,oracle)) if a!=b)
                case, offset = divmod(pos,OUTPUT_SIZE)
                raise ValueError(f"Mismatch case {case}, count {COUNTS[case]}, output byte {offset}: "
                                 f"Rust 0x{actual[pos]:02x}, original 0x{oracle[pos]:02x}")
    print(f"{required['expected']} {len(COUNTS)} cases, {changed} written records, "
          f"{len(oracle)} output bytes checked, sha256 {hashlib.sha256(oracle).hexdigest()}")


if __name__ == "__main__":
    replay(*sys.argv[1:])
