/* SPDX-License-Identifier: MIT
 * Deterministic regression tests for ARM64/ARM64EC unwind code decoding
 * (dlls/ntdll/unwind.c) and collided-unwind ControlPc adjustment
 * (dlls/ntdll/signal_arm64ec.c, dlls/ntdll/signal_arm64.c).
 */

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t BYTE;
typedef uint16_t WORD;
typedef uint32_t DWORD;
typedef uint32_t ULONG;
typedef uint64_t DWORD64;
typedef uint64_t ULONG64;
typedef uintptr_t ULONG_PTR;
typedef int BOOL;
typedef uint8_t BOOLEAN;
typedef void *PVOID;

#define TRUE 1
#define FALSE 0
#define CONTEXT_UNWOUND_TO_CALL 0x20000000u

#define max(a, b) ((a) > (b) ? (a) : (b))
#define TRACE(...) do { } while (0)
#define WARN(...)  do { } while (0)

typedef union _ARM64_NT_NEON128 {
    struct {
        uint64_t Low;
        int64_t High;
    };
    double D[2];
} ARM64_NT_NEON128;

typedef struct _ARM64_NT_CONTEXT {
    DWORD ContextFlags;
    DWORD Cpsr;
    union {
        struct {
            DWORD64 X0, X1, X2, X3, X4, X5, X6, X7;
            DWORD64 X8, X9, X10, X11, X12, X13, X14, X15;
            DWORD64 X16, X17, X18, X19, X20, X21, X22, X23;
            DWORD64 X24, X25, X26, X27, X28;
            DWORD64 Fp;
            DWORD64 Lr;
        };
        DWORD64 X[31];
    };
    DWORD64 Sp;
    DWORD64 Pc;
    ARM64_NT_NEON128 V[32];
} ARM64_NT_CONTEXT;

typedef struct _ARM64EC_NT_CONTEXT {
    DWORD ContextFlags;
    ARM64_NT_NEON128 V[32];
} ARM64EC_NT_CONTEXT;

typedef struct _KNONVOLATILE_CONTEXT_POINTERS_ARM64 {
    DWORD64 *X19, *X20, *X21, *X22, *X23, *X24, *X25, *X26, *X27, *X28;
    DWORD64 *Fp, *Lr;
    DWORD64 *D8, *D9, *D10, *D11, *D12, *D13, *D14, *D15;
} KNONVOLATILE_CONTEXT_POINTERS_ARM64;

typedef union _ARM64_RUNTIME_FUNCTION {
    struct {
        DWORD BeginAddress;
        union {
            DWORD UnwindData;
            struct {
                DWORD Flag : 2;
                DWORD FunctionLength : 11;
                DWORD RegF : 3;
                DWORD RegI : 4;
                DWORD H : 1;
                DWORD CR : 2;
                DWORD FrameSize : 9;
            };
        };
    };
} ARM64_RUNTIME_FUNCTION;

typedef union _IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY_XDATA {
    DWORD HeaderData;
    struct {
        DWORD FunctionLength : 18;
        DWORD Version : 2;
        DWORD ExceptionDataPresent : 1;
        DWORD EpilogInHeader : 1;
        DWORD EpilogCount : 5;
        DWORD CodeWords : 5;
    };
} IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY_XDATA;

typedef struct _DISPATCHER_CONTEXT_ARM64EC {
    ULONG_PTR ControlPc;
    BOOLEAN ControlPcIsUnwound;
} DISPATCHER_CONTEXT_ARM64EC;

typedef struct _DISPATCHER_CONTEXT_ARM64 {
    ULONG_PTR ControlPc;
    BOOLEAN ControlPcIsUnwound;
} DISPATCHER_CONTEXT_ARM64;

static BOOL mock_is_ec_code_result = TRUE;
static __attribute__((unused)) BOOL RtlIsEcCode( ULONG_PTR pc )
{
    (void)pc;
    return mock_is_ec_code_result;
}

static void context_x64_to_arm( ARM64_NT_CONTEXT *arm, const ARM64EC_NT_CONTEXT *ec )
{
    memset( arm, 0, sizeof(*arm) );
    arm->ContextFlags = ec->ContextFlags;
}

static void do_pac_auth( ARM64_NT_CONTEXT *context )
{
    (void)context;
}

#include "arm64-unwind.inc"
#include "collided-defs.h"
#include "collided-ec.inc"
#include "collided-arm64.inc"

static unsigned int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

static uint64_t double_to_bits( double d )
{
    uint64_t bits;
    memcpy( &bits, &d, sizeof(bits) );
    return bits;
}

static double bits_to_double( uint64_t bits )
{
    double d;
    memcpy( &d, &bits, sizeof(d) );
    return d;
}

/* Test 1: Exhaustive save_freg_x (opcode 0xde: 11011110 xxxzzzzz)
 * Per Microsoft ARM64 Exception Handling spec:
 *   x = bits [7:5] (reg = d(8 + x), x in 0..7)
 *   z = bits [4:0] (offset = -(z + 1) * 8, z in 0..31)
 * Bug on unpatched Wine: mask was (val & 0x3f), leaking bit 5 (x & 1) into z
 * and adding +256 bytes (32 * 8) to SP for odd FP registers d9, d11, d13, d15.
 */
static void test_save_freg_x_exhaustive( void )
{
    uint64_t stack_buf[128];
    unsigned int reg_idx, z;

    for (reg_idx = 0; reg_idx < 8; reg_idx++)
    {
        for (z = 0; z < 32; z++)
        {
            ARM64_NT_CONTEXT ctx;
            KNONVOLATILE_CONTEXT_POINTERS_ARM64 ptrs;
            BOOLEAN final_pc_from_lr = TRUE;
            BYTE codes[4];
            uint64_t expected_bits = 0x3ff0000000000000ULL | ((uint64_t)reg_idx << 40) | (uint64_t)z;
            ULONG_PTR initial_sp = (ULONG_PTR)&stack_buf[8];
            ULONG_PTR expected_sp = initial_sp + 8ULL * (z + 1);
            unsigned int r;

            memset( stack_buf, 0xaa, sizeof(stack_buf) );
            stack_buf[8] = expected_bits;

            memset( &ctx, 0, sizeof(ctx) );
            memset( &ptrs, 0, sizeof(ptrs) );
            ctx.Sp = initial_sp;
            for (r = 8; r < 16; r++)
                ctx.V[r].D[0] = bits_to_double( 0x4000000000000000ULL + r );

            codes[0] = 0xde;
            codes[1] = (BYTE)((reg_idx << 5) | z);
            codes[2] = 0xe4; /* end */
            codes[3] = 0xe3; /* nop */

            process_unwind_codes( codes, codes + sizeof(codes), &ctx, &ptrs, 0, &final_pc_from_lr );

            CHECK( ctx.Sp == expected_sp,
                   "save_freg_x d%u z=%u: Sp=0x%" PRIx64 " expected 0x%" PRIx64 " (delta=%+" PRId64 ")",
                   8 + reg_idx, z, (uint64_t)ctx.Sp, (uint64_t)expected_sp,
                   (int64_t)(ctx.Sp - expected_sp) );
            CHECK( double_to_bits( ctx.V[8 + reg_idx].D[0] ) == expected_bits,
                   "save_freg_x d%u z=%u: restored value mismatch", 8 + reg_idx, z );
            CHECK( (&ptrs.D8)[reg_idx] == &stack_buf[8],
                   "save_freg_x d%u z=%u: context pointer mismatch", 8 + reg_idx, z );

            for (r = 8; r < 16; r++)
            {
                if (r == 8 + reg_idx) continue;
                CHECK( double_to_bits( ctx.V[r].D[0] ) == (0x4000000000000000ULL + r),
                       "save_freg_x d%u z=%u clobbered d%u", 8 + reg_idx, z, r );
            }
        }
    }
}

/* Test 2: Realistic multi-opcode prologue with odd FP register save_freg_x
 * Prologue (execution order):
 *   stp x29, x30, [sp, #-16]!   (save_fplr_x: 0x81)
 *   str d9, [sp, #-16]!         (save_freg_x d9, z=1: 0xde 0x21)
 *   sub sp, sp, #32             (alloc_s 2: 0x02)
 * Unwind order (reverse): alloc_s(2), save_freg_x(d9, z=1), save_fplr_x(z=1), end
 */
static void test_save_freg_x_full_frame_unwind( void )
{
    uint64_t stack_buf[64];
    ARM64_NT_CONTEXT ctx;
    KNONVOLATILE_CONTEXT_POINTERS_ARM64 ptrs;
    BOOLEAN final_pc_from_lr = TRUE;
    BYTE codes[5] = {
        0x02,       /* alloc_s #32 -> sp += 32 */
        0xde, 0x21, /* save_freg_x d9, z=1 -> d9 = [sp], sp += 16 */
        0x81,       /* save_fplr_x z=1 -> fp = [sp], lr = [sp+8], sp += 16 */
        0xe4        /* end */
    };
    const uint64_t saved_d9 = 0x400921fb54442d18ULL;
    const uint64_t saved_fp = 0x0000000012340000ULL;
    const uint64_t saved_lr = 0x0000000140005678ULL;
    ULONG_PTR initial_sp = (ULONG_PTR)&stack_buf[0];

    memset( stack_buf, 0x55, sizeof(stack_buf) );
    /* After alloc_s(+32) => index 4 */
    stack_buf[4] = saved_d9;
    /* After save_freg_x(+16) => index 6 */
    stack_buf[6] = saved_fp;
    stack_buf[7] = saved_lr;

    memset( &ctx, 0, sizeof(ctx) );
    memset( &ptrs, 0, sizeof(ptrs) );
    ctx.Sp = initial_sp;

    process_unwind_codes( codes, codes + sizeof(codes), &ctx, &ptrs, 0, &final_pc_from_lr );

    CHECK( ctx.Sp == initial_sp + 64,
           "full frame unwind Sp=0x%" PRIx64 " expected 0x%" PRIx64,
           (uint64_t)ctx.Sp, (uint64_t)(initial_sp + 64) );
    CHECK( double_to_bits( ctx.V[9].D[0] ) == saved_d9, "d9 mismatch" );
    CHECK( ctx.Fp == saved_fp, "Fp=0x%" PRIx64 " expected 0x%" PRIx64,
           (uint64_t)ctx.Fp, saved_fp );
    CHECK( ctx.Lr == saved_lr, "Lr=0x%" PRIx64 " expected 0x%" PRIx64,
           (uint64_t)ctx.Lr, saved_lr );
    CHECK( ptrs.D9 == &stack_buf[4], "ptrs.D9 mismatch" );
    CHECK( ptrs.Fp == &stack_buf[6], "ptrs.Fp mismatch" );
    CHECK( ptrs.Lr == &stack_buf[7], "ptrs.Lr mismatch" );
}

/* Test 3: Non-regression check for sibling opcodes: save_reg_x, save_freg, save_fregp, save_fregp_x */
static void test_sibling_opcodes( void )
{
    uint64_t stack_buf[96];
    ARM64_NT_CONTEXT ctx;
    KNONVOLATILE_CONTEXT_POINTERS_ARM64 ptrs;
    BOOLEAN final_pc_from_lr = TRUE;

    /* save_reg_x: odd reg x20 (x=1), z=3 -> 0xd4, 0x23 -> sp += 32 */
    {
        BYTE codes[3] = { 0xd4, (1 << 5) | 3, 0xe4 };
        memset( stack_buf, 0, sizeof(stack_buf) );
        stack_buf[4] = 0xfeedfacecafebeefULL;
        memset( &ctx, 0, sizeof(ctx) );
        memset( &ptrs, 0, sizeof(ptrs) );
        ctx.Sp = (ULONG_PTR)&stack_buf[4];
        process_unwind_codes( codes, codes + 3, &ctx, &ptrs, 0, &final_pc_from_lr );
        CHECK( ctx.Sp == (ULONG_PTR)&stack_buf[4] + 32, "save_reg_x x20 Sp mismatch" );
        CHECK( ctx.X[20] == 0xfeedfacecafebeefULL, "save_reg_x x20 value mismatch" );
    }

    /* save_freg: d13 (x=5), z=7 -> 0xdc00 | (5 << 6) | 7 -> sp unchanged, [sp+56] */
    {
        WORD enc = (WORD)(0xdc00u | (5u << 6) | 7u);
        BYTE codes[3] = { (BYTE)(enc >> 8), (BYTE)(enc & 0xff), 0xe4 };
        memset( stack_buf, 0, sizeof(stack_buf) );
        stack_buf[4 + 7] = 0x4024000000000000ULL;
        memset( &ctx, 0, sizeof(ctx) );
        memset( &ptrs, 0, sizeof(ptrs) );
        ctx.Sp = (ULONG_PTR)&stack_buf[4];
        process_unwind_codes( codes, codes + 3, &ctx, &ptrs, 0, &final_pc_from_lr );
        CHECK( ctx.Sp == (ULONG_PTR)&stack_buf[4], "save_freg d13 Sp changed" );
        CHECK( double_to_bits( ctx.V[13].D[0] ) == 0x4024000000000000ULL, "save_freg d13 mismatch" );
    }

    /* save_fregp_x: d10,d11 (x=2), z=3 -> 0xda00 | (2 << 6) | 3 -> sp += 32 */
    {
        WORD enc = (WORD)(0xda00u | (2u << 6) | 3u);
        BYTE codes[3] = { (BYTE)(enc >> 8), (BYTE)(enc & 0xff), 0xe4 };
        memset( stack_buf, 0, sizeof(stack_buf) );
        stack_buf[4] = 0x3ff0000000000001ULL;
        stack_buf[5] = 0x3ff0000000000002ULL;
        memset( &ctx, 0, sizeof(ctx) );
        memset( &ptrs, 0, sizeof(ptrs) );
        ctx.Sp = (ULONG_PTR)&stack_buf[4];
        process_unwind_codes( codes, codes + 3, &ctx, &ptrs, 0, &final_pc_from_lr );
        CHECK( ctx.Sp == (ULONG_PTR)&stack_buf[4] + 32, "save_fregp_x d10/d11 Sp mismatch" );
        CHECK( double_to_bits( ctx.V[10].D[0] ) == 0x3ff0000000000001ULL, "save_fregp_x d10 mismatch" );
        CHECK( double_to_bits( ctx.V[11].D[0] ) == 0x3ff0000000000002ULL, "save_fregp_x d11 mismatch" );
    }
}

/* Test 4: Collided-unwind ControlPc adjustment when call immediately precedes epilogue.
 * Suppose a 6-instruction function has ExceptionDataPresent = 1, EpilogInHeader = 1,
 * EpilogCount = 0 (2-insn epilogue + ret = 3 insns at offsets 3..5), and `bl callee`
 * at offset 2 (immediately before the epilogue).
 * When unwound to that call, ControlPc == BeginAddress + 3 * 4 (offset 3) with
 * ControlPcIsUnwound == TRUE.
 * Unwinding with raw unadjusted ControlPc enters unwind_full_data()'s epilogue branch,
 * returns NULL early without setting *handler_data (clobbering dispatch.HandlerData
 * to NULL inside RtlVirtualUnwind2() right before goto unwind_done invokes the handler!).
 * Adjusting pc by -4 when ControlPcIsUnwound lands at offset 2 (inside the body),
 * executes the full prologue, and preserves HandlerData and the handler pointer.
 */
static void test_collided_unwind_pc_adjustment( void )
{
    struct {
        IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY_XDATA hdr;
        BYTE codes[4];
        DWORD handler_rva;
        DWORD scope_table_sentinel;
    } xdata;
    ARM64_RUNTIME_FUNCTION func;
    uint64_t stack_buf[16];
    ARM64_NT_CONTEXT ctx;
    PVOID handler_data;
    void *handler;
    BOOLEAN final_pc_from_lr = TRUE;
    const ULONG_PTR base = (ULONG_PTR)&xdata;
    const DWORD begin_rva = 0x1000;
    const DWORD func_insns = 6;
    const DWORD epilog_start_insn = 3; /* offsets 3, 4, 5 are epilogue (set_fp, save_fplr_x, ret) */
    const ULONG_PTR return_pc = base + begin_rva + epilog_start_insn * 4;

    memset( &xdata, 0, sizeof(xdata) );
    xdata.hdr.FunctionLength = func_insns;
    xdata.hdr.Version = 0;
    xdata.hdr.ExceptionDataPresent = 1;
    xdata.hdr.EpilogInHeader = 1;
    xdata.hdr.EpilogCount = 0; /* epilog starts at code byte 0 */
    xdata.hdr.CodeWords = 1;
    xdata.codes[0] = 0xe1; /* set_fp */
    xdata.codes[1] = 0x81; /* save_fplr_x #16 */
    xdata.codes[2] = 0xe4; /* end */
    xdata.codes[3] = 0xe3; /* nop */
    xdata.handler_rva = 0x2000;
    xdata.scope_table_sentinel = 0x12345678u;

    memset( &func, 0, sizeof(func) );
    func.BeginAddress = begin_rva;
    func.UnwindData = 0; /* &xdata - base == 0 */

    memset( stack_buf, 0, sizeof(stack_buf) );
    stack_buf[0] = 0xdeadbeef00001000ULL; /* saved Fp */
    stack_buf[1] = 0x0000000140009990ULL; /* saved Lr */

    /* Demonstrate the hazard with raw unadjusted return_pc:
     * unwind_full_data() takes the epilogue early return, returning NULL and leaving
     * handler_data NULL (which RtlVirtualUnwind2 writes into dispatch.HandlerData). */
    memset( &ctx, 0, sizeof(ctx) );
    ctx.Sp = (ULONG_PTR)&stack_buf[0];
    ctx.Fp = (ULONG_PTR)&stack_buf[0];
    handler_data = NULL;
    handler = unwind_full_data( base, return_pc, &func, &ctx, &handler_data, NULL, &final_pc_from_lr );
    CHECK( handler == NULL && handler_data == NULL,
           "expected raw return_pc at epilogue start to drop handler and handler_data" );

    /* Also exercise unwind_packed_data() with Flag = 1: raw return_pc at FunctionLength
     * skips all epilogue codes while adjusted pc before epilogue unwinds the frame. */
    {
        ARM64_RUNTIME_FUNCTION pfunc;
        memset( &pfunc, 0, sizeof(pfunc) );
        pfunc.BeginAddress = begin_rva;
        pfunc.Flag = 1;
        pfunc.FunctionLength = func_insns;
        pfunc.CR = 3; /* chained frame: set_fp + save_fplr_x */
        pfunc.FrameSize = 1; /* 16 bytes */

        memset( &ctx, 0, sizeof(ctx) );
        ctx.Sp = (ULONG_PTR)&stack_buf[0];
        ctx.Fp = (ULONG_PTR)&stack_buf[0];
        unwind_packed_data( base, base + begin_rva + func_insns * 4, &pfunc, &ctx, NULL );
        CHECK( ctx.Sp == (ULONG_PTR)&stack_buf[0] && ctx.Lr == 0,
               "expected raw pc at FunctionLength to skip unwind in unwind_packed_data" );

        memset( &ctx, 0, sizeof(ctx) );
        ctx.Sp = (ULONG_PTR)&stack_buf[0];
        ctx.Fp = (ULONG_PTR)&stack_buf[0];
        unwind_packed_data( base, return_pc - 4, &pfunc, &ctx, NULL );
        CHECK( ctx.Sp == (ULONG_PTR)&stack_buf[0] + 16 && ctx.Lr == 0x0000000140009990ULL,
               "expected adjusted pc (return_pc - 4) to unwind packed function cleanly" );
    }

#ifdef HAVE_COLLIDED_UNWIND_PC_EC
    {
        DISPATCHER_CONTEXT_ARM64EC d_ec = { .ControlPc = return_pc, .ControlPcIsUnwound = TRUE };
        ULONG_PTR adj_pc;

        /* ARM64EC unwound EC PC must subtract 4 */
        mock_is_ec_code_result = TRUE;
        adj_pc = collided_unwind_pc_ec( &d_ec );
        CHECK( adj_pc == return_pc - 4, "EC unwound pc not decremented by 4" );

        memset( &ctx, 0, sizeof(ctx) );
        ctx.Sp = (ULONG_PTR)&stack_buf[0];
        ctx.Fp = (ULONG_PTR)&stack_buf[0];
        handler_data = NULL;
        handler = unwind_full_data( base, adj_pc, &func, &ctx, &handler_data, NULL, &final_pc_from_lr );
        CHECK( handler == (void *)(base + xdata.handler_rva), "EC collided unwind lost LanguageHandler" );
        CHECK( handler_data == &xdata.scope_table_sentinel, "EC collided unwind clobbered HandlerData to NULL" );
        CHECK( ctx.Sp == (ULONG_PTR)&stack_buf[0] + 16, "EC collided unwind Sp mismatch" );
        CHECK( ctx.Fp == 0xdeadbeef00001000ULL, "EC collided unwind Fp mismatch" );
        CHECK( ctx.Lr == 0x0000000140009990ULL, "EC collided unwind Lr mismatch" );

        /* x64 code on ARM64EC must NOT subtract 4 */
        mock_is_ec_code_result = FALSE;
        CHECK( collided_unwind_pc_ec( &d_ec ) == return_pc,
               "x64 unwound pc on ARM64EC must not subtract 4" );

        /* Non-unwound EC PC (exact faulting instruction) must NOT subtract 4 */
        mock_is_ec_code_result = TRUE;
        d_ec.ControlPcIsUnwound = FALSE;
        CHECK( collided_unwind_pc_ec( &d_ec ) == return_pc,
               "non-unwound EC pc must not subtract 4" );
    }
#else
    CHECK( 0, "signal_arm64ec.c missing collided_unwind_pc() adjustment on ExceptionCollidedUnwind" );
#endif

#ifdef HAVE_COLLIDED_UNWIND_PC_ARM64
    {
        DISPATCHER_CONTEXT_ARM64 d_arm64 = { .ControlPc = return_pc, .ControlPcIsUnwound = TRUE };
        ULONG_PTR adj_pc = collided_unwind_pc_arm64( &d_arm64 );
        CHECK( adj_pc == return_pc - 4, "ARM64 unwound pc not decremented by 4" );

        memset( &ctx, 0, sizeof(ctx) );
        ctx.Sp = (ULONG_PTR)&stack_buf[0];
        ctx.Fp = (ULONG_PTR)&stack_buf[0];
        handler_data = NULL;
        handler = unwind_full_data( base, adj_pc, &func, &ctx, &handler_data, NULL, &final_pc_from_lr );
        CHECK( handler == (void *)(base + xdata.handler_rva), "ARM64 collided unwind lost LanguageHandler" );
        CHECK( handler_data == &xdata.scope_table_sentinel, "ARM64 collided unwind clobbered HandlerData to NULL" );
        CHECK( ctx.Sp == (ULONG_PTR)&stack_buf[0] + 16, "ARM64 collided unwind Sp mismatch" );
        CHECK( ctx.Fp == 0xdeadbeef00001000ULL, "ARM64 collided unwind Fp mismatch" );
        CHECK( ctx.Lr == 0x0000000140009990ULL, "ARM64 collided unwind Lr mismatch" );

        d_arm64.ControlPcIsUnwound = FALSE;
        CHECK( collided_unwind_pc_arm64( &d_arm64 ) == return_pc,
               "non-unwound ARM64 pc must not subtract 4" );
    }
#else
    CHECK( 0, "signal_arm64.c missing collided_unwind_pc() adjustment on ExceptionCollidedUnwind" );
#endif
}

int main( void )
{
    test_save_freg_x_exhaustive();
    test_save_freg_x_full_frame_unwind();
    test_sibling_opcodes();
    test_collided_unwind_pc_adjustment();

    if (failures)
    {
        fprintf( stderr, "FAILED: %u check(s) failed\n", failures );
        return 1;
    }

    printf( "PASS: all ARM64/ARM64EC unwind code and collided-unwind checks passed\n" );
    return 0;
}
