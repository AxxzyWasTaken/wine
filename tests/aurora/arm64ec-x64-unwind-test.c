/* SPDX-License-Identifier: MIT
 * Deterministic regression tests for ARM64EC x64-to-EC unwinding:
 *  - x64 RtlVirtualUnwind2() setting/clearing CONTEXT_UNWOUND_TO_CALL on ARM64EC
 *    (and leaving ContextFlags untouched on pure x86_64) plus *mach_frame_unwound
 *  - End-to-end hybrid x64 -> ucrtbase!$iexit_thunk$cdecl$v$v -> ucrtbase!_initterm
 *    and ARM64EC SEH frame unwinding using real .xdata bytes
 *  - RtlVirtualUnwind2() ARM64EC dispatch wrapper forwarding caller flags and
 *    mach_frame_unwound and preserving context on error
 *  - Page-boundary unwound PC classification via is_arm64ec_pc()
 */

#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef TEST_ARM64EC
#ifndef __arm64ec__
#define __arm64ec__ 1
#endif
#endif

typedef uint8_t BYTE;
typedef uint16_t WORD;
typedef uint16_t USHORT;
typedef uint32_t DWORD;
typedef uint32_t ULONG;
typedef int32_t LONG;
typedef int32_t NTSTATUS;
typedef uint64_t DWORD64;
typedef uint64_t ULONG64;
typedef uintptr_t ULONG_PTR;
typedef int BOOL;
typedef uint8_t BOOLEAN;
typedef void *PVOID;

#define WINAPI
#define TRUE 1
#define FALSE 0

#define STATUS_SUCCESS            ((NTSTATUS)0x00000000)
#define STATUS_BAD_FUNCTION_TABLE ((NTSTATUS)0xC00000FF)
#define STATUS_ACCESS_VIOLATION   ((NTSTATUS)0xC0000005)

#define CONTEXT_AMD64             0x00100000u
#define CONTEXT_AMD64_CONTROL     (CONTEXT_AMD64 | 0x00000001u)
#define CONTEXT_AMD64_INTEGER     (CONTEXT_AMD64 | 0x00000002u)
#define CONTEXT_AMD64_FLOATING    (CONTEXT_AMD64 | 0x00000008u)
#define CONTEXT_AMD64_FULL        (CONTEXT_AMD64_CONTROL | CONTEXT_AMD64_INTEGER | CONTEXT_AMD64_FLOATING)
#define CONTEXT_ARM64             0x00400000u
#define CONTEXT_ARM64_FULL        (CONTEXT_ARM64 | 0x00000007u)
#define CONTEXT_UNWOUND_TO_CALL   0x20000000u

#define UNW_FLAG_NHANDLER         0x0u
#define UNW_FLAG_EHANDLER         0x1u
#define UNW_FLAG_UHANDLER         0x2u
#define UNW_FLAG_CHAININFO        0x4u

#define max(a, b) ((a) > (b) ? (a) : (b))
#define TRACE(...)      do { } while (0)
#define WARN(...)       do { } while (0)
#define FIXME(...)      do { } while (0)
#define TRACE_ON(ch)    0

typedef struct _M128A {
    uint64_t Low;
    int64_t High;
} M128A;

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

/* Matches Wine's x86_64 CONTEXT register layout for Rax..R15, Rip, Xmm0..Xmm15,
 * and ARM64EC's aliased register mapping so context_x64_to_arm / context_arm_to_x64
 * can round-trip exact ARM64EC registers. */
typedef struct _CONTEXT {
    DWORD ContextFlags;
    DWORD pad0;
    ULONG64 Rax;
    ULONG64 Rcx;
    ULONG64 Rdx;
    ULONG64 Rbx;
    ULONG64 Rsp;
    ULONG64 Rbp;
    ULONG64 Rsi;
    ULONG64 Rdi;
    ULONG64 R8;
    ULONG64 R9;
    ULONG64 R10;
    ULONG64 R11;
    ULONG64 R12;
    ULONG64 R13;
    ULONG64 R14;
    ULONG64 R15;
    ULONG64 Rip;
    ULONG64 Lr;
    union {
        struct {
            M128A Xmm0;
            M128A Xmm1;
            M128A Xmm2;
            M128A Xmm3;
            M128A Xmm4;
            M128A Xmm5;
            M128A Xmm6;
            M128A Xmm7;
            M128A Xmm8;
            M128A Xmm9;
            M128A Xmm10;
            M128A Xmm11;
            M128A Xmm12;
            M128A Xmm13;
            M128A Xmm14;
            M128A Xmm15;
        };
        ARM64_NT_NEON128 V[16];
    };
} CONTEXT;

typedef CONTEXT ARM64EC_NT_CONTEXT;

typedef struct _KNONVOLATILE_CONTEXT_POINTERS_ARM64 {
    DWORD64 *X19, *X20, *X21, *X22, *X23, *X24, *X25, *X26, *X27, *X28;
    DWORD64 *Fp, *Lr;
    DWORD64 *D8, *D9, *D10, *D11, *D12, *D13, *D14, *D15;
} KNONVOLATILE_CONTEXT_POINTERS_ARM64;

typedef struct _KNONVOLATILE_CONTEXT_POINTERS {
    M128A *FloatingContext[16];
    ULONG64 *IntegerContext[16];
} KNONVOLATILE_CONTEXT_POINTERS;

typedef struct _RUNTIME_FUNCTION {
    DWORD BeginAddress;
    DWORD EndAddress;
    DWORD UnwindData;
} RUNTIME_FUNCTION;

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

typedef void *PEXCEPTION_ROUTINE;

/* Mock page-granular EC bitmap: supports both explicit range mode and
 * explicit page-table mode for boundary tests. */
static ULONG_PTR mock_ec_range_start = 0;
static ULONG_PTR mock_ec_range_end = 0;
static BOOL mock_use_page_map = FALSE;
static uint8_t mock_ec_pages[64];

static __attribute__((unused)) BOOLEAN RtlIsEcCode( ULONG_PTR pc )
{
    if (mock_use_page_map)
    {
        ULONG_PTR page = pc >> 12;
        return (page < sizeof(mock_ec_pages)) ? mock_ec_pages[page] : FALSE;
    }
    return pc >= mock_ec_range_start && pc < mock_ec_range_end;
}

static RUNTIME_FUNCTION *RtlLookupFunctionEntry( ULONG_PTR pc, ULONG_PTR *base, void *table )
{
    (void)pc;
    (void)base;
    (void)table;
    return NULL;
}

static NTSTATUS context_x64_to_arm( ARM64_NT_CONTEXT *arm, const ARM64EC_NT_CONTEXT *ec )
{
    memset( arm, 0, sizeof(*arm) );
    arm->ContextFlags = CONTEXT_ARM64_FULL | (ec->ContextFlags & CONTEXT_UNWOUND_TO_CALL);
    arm->X8  = ec->Rax;
    arm->X0  = ec->Rcx;
    arm->X1  = ec->Rdx;
    arm->X27 = ec->Rbx;
    arm->Sp  = ec->Rsp;
    arm->Fp  = ec->Rbp;
    arm->X25 = ec->Rsi;
    arm->X26 = ec->Rdi;
    arm->X2  = ec->R8;
    arm->X3  = ec->R9;
    arm->X4  = ec->R10;
    arm->X5  = ec->R11;
    arm->X19 = ec->R12;
    arm->X20 = ec->R13;
    arm->X21 = ec->R14;
    arm->X22 = ec->R15;
    arm->Pc  = ec->Rip;
    arm->Lr  = ec->Lr;
    return STATUS_SUCCESS;
}

static __attribute__((unused)) void context_arm_to_x64( ARM64EC_NT_CONTEXT *ec,
                                                        const ARM64_NT_CONTEXT *arm,
                                                        ULONG flags )
{
    memset( ec, 0, sizeof(*ec) );
    ec->ContextFlags = flags;
    ec->Rax = arm->X8;
    ec->Rcx = arm->X0;
    ec->Rdx = arm->X1;
    ec->Rbx = arm->X27;
    ec->Rsp = arm->Sp;
    ec->Rbp = arm->Fp;
    ec->Rsi = arm->X25;
    ec->Rdi = arm->X26;
    ec->R8  = arm->X2;
    ec->R9  = arm->X3;
    ec->R10 = arm->X4;
    ec->R11 = arm->X5;
    ec->R12 = arm->X19;
    ec->R13 = arm->X20;
    ec->R14 = arm->X21;
    ec->R15 = arm->X22;
    ec->Rip = arm->Pc;
    ec->Lr  = arm->Lr;
}

static void do_pac_auth( ARM64_NT_CONTEXT *context )
{
    (void)context;
}

#include "arm64-unwind.inc"
#include "ec-defs.h"
#ifdef __arm64ec__
#include "is-arm64ec-pc.inc"
#endif

/* Interceptable ARM64EC -> RtlVirtualUnwind2_arm64 dispatcher:
 * either runs the real extracted unwind_full_data() / unwind_packed_data()
 * or returns a scripted mock status while recording forwarded parameters. */
static BOOL mock_arm64_intercept = FALSE;
static NTSTATUS mock_arm64_status = STATUS_SUCCESS;
static ULONG mock_arm64_seen_flags = 0;
static BOOLEAN *mock_arm64_seen_mach_ptr = NULL;
static BOOLEAN mock_arm64_set_mach = FALSE;
static BOOL mock_arm64_clear_unwound = FALSE;

static __attribute__((unused)) NTSTATUS WINAPI RtlVirtualUnwind2_arm64(
    ULONG type, ULONG_PTR base, ULONG_PTR pc, ARM64_RUNTIME_FUNCTION *func,
    ARM64_NT_CONTEXT *context, BOOLEAN *mach_frame_unwound, void **handler_data,
    ULONG_PTR *frame_ret, KNONVOLATILE_CONTEXT_POINTERS_ARM64 *ctx_ptr,
    ULONG_PTR *limit_low, ULONG_PTR *limit_high, PEXCEPTION_ROUTINE *handler_ret, ULONG flags )
{
    BOOLEAN final_pc_from_lr = TRUE;
    PEXCEPTION_ROUTINE handler;
    void *data = NULL;

    (void)type;
    (void)limit_low;
    (void)limit_high;

    mock_arm64_seen_flags = flags;
    mock_arm64_seen_mach_ptr = mach_frame_unwound;

    if (mock_arm64_intercept)
    {
        /* Simulate partial state mutation before an error or scripted unwind */
        context->Sp = 0xdeadbeef00000000ULL;
        context->Pc = 0xbadc0ffee0ddf00dULL;
        if (mock_arm64_clear_unwound)
            context->ContextFlags &= ~CONTEXT_UNWOUND_TO_CALL;
        else
            context->ContextFlags |= CONTEXT_UNWOUND_TO_CALL;
        if (mach_frame_unwound)
            *mach_frame_unwound = mock_arm64_set_mach;
        if (handler_ret)
            *handler_ret = NULL;
        if (handler_data)
            *handler_data = NULL;
        *frame_ret = context->Sp;
        return mock_arm64_status;
    }

    if (!func && pc == context->Lr) return STATUS_BAD_FUNCTION_TABLE;

    context->ContextFlags |= CONTEXT_UNWOUND_TO_CALL;

    if (!func)
    {
        context->Pc = context->Lr;
        *frame_ret = context->Sp;
        if (handler_ret) *handler_ret = NULL;
        if (handler_data) *handler_data = NULL;
        return STATUS_SUCCESS;
    }

    if (func->Flag)
        handler = unwind_packed_data( base, pc, func, context, ctx_ptr );
    else
        handler = unwind_full_data( base, pc, func, context, &data, ctx_ptr, &final_pc_from_lr );

    if (final_pc_from_lr) context->Pc = context->Lr;
    *frame_ret = context->Sp;
    if (handler_ret) *handler_ret = handler;
    if (handler_data) *handler_data = data;
    return STATUS_SUCCESS;
}

static void dump_unwind_info( ULONG64 base, RUNTIME_FUNCTION *function )
{
    (void)base;
    (void)function;
}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include "x64-unwind.inc"
#pragma GCC diagnostic pop

static unsigned int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

/* Test 1: x64 RtlVirtualUnwind2() across leaf, epilog, prolog, and PUSH_MACHFRAME.
 * On ARM64EC: leaf/epilog/normal must set CONTEXT_UNWOUND_TO_CALL and
 * UWOP_PUSH_MACHFRAME must clear CONTEXT_UNWOUND_TO_CALL.
 * On pure x86_64: ContextFlags must remain unchanged on all paths.
 * On both: *mach_frame_unwound must be FALSE for leaf/epilog/normal and TRUE for machframe.
 */
static void test_x64_unwind_paths( void )
{
    uint8_t img[0x2000];
    uint64_t stack[64];
    ULONG_PTR base = (ULONG_PTR)img;
    CONTEXT ctx;
    BOOLEAN mach_frame;
    void *data;
    ULONG_PTR frame;
    PEXCEPTION_ROUTINE handler;
    NTSTATUS status;

    memset( img, 0, sizeof(img) );
    memset( stack, 0, sizeof(stack) );
    mock_use_page_map = FALSE;
    mock_ec_range_start = 0;
    mock_ec_range_end = 0;
    mock_arm64_intercept = FALSE;

    /* 1a. Leaf function (function == NULL) */
    stack[10] = 0x00007ff700011234ULL;
    memset( &ctx, 0, sizeof(ctx) );
    ctx.ContextFlags = CONTEXT_AMD64_FULL;
    ctx.Rip = base + 0x100;
    ctx.Rsp = (ULONG_PTR)&stack[10];
    mach_frame = 0x5a;
    data = (void *)0xdeadbeef;
    handler = (void *)0xdeadbeef;

    status = RtlVirtualUnwind2( UNW_FLAG_EHANDLER, base, ctx.Rip, NULL, &ctx,
                                &mach_frame, &data, &frame, NULL, NULL, NULL, &handler, 0 );
    CHECK( status == STATUS_SUCCESS, "leaf status=%#x", (unsigned)status );
    CHECK( ctx.Rip == 0x00007ff700011234ULL, "leaf Rip=%#" PRIx64, ctx.Rip );
    CHECK( ctx.Rsp == (ULONG_PTR)&stack[11], "leaf Rsp=%#" PRIx64, ctx.Rsp );
    CHECK( mach_frame == FALSE, "leaf mach_frame=%u", (unsigned)mach_frame );
    CHECK( handler == NULL && data == NULL, "leaf handler/data not cleared" );
#ifdef __arm64ec__
    CHECK( (ctx.ContextFlags & CONTEXT_UNWOUND_TO_CALL) != 0,
           "ARM64EC leaf unwind did not set CONTEXT_UNWOUND_TO_CALL (flags=%#x)", ctx.ContextFlags );
#else
    CHECK( ctx.ContextFlags == CONTEXT_AMD64_FULL,
           "x86_64 leaf unwind unexpectedly modified ContextFlags=%#x", ctx.ContextFlags );
#endif

    /* 1b. Epilog unwind (is_inside_epilog == TRUE) */
    {
        /* Code at 0x200: sub rsp,0x28; push rbx; ...; add rsp,0x28; pop rbx; ret */
        static const uint8_t epilog_code[] = { 0x48, 0x83, 0xc4, 0x28, 0x5b, 0xc3 };
        RUNTIME_FUNCTION rf = { .BeginAddress = 0x200, .EndAddress = 0x220, .UnwindData = 0x400 };
        struct {
            BYTE ver_flags;
            BYTE prolog;
            BYTE count;
            BYTE frame;
            struct opcode ops[2];
            DWORD handler_rva;
            DWORD handler_data;
        } *uinfo = (void *)(img + 0x400);

        memcpy( img + 0x210, epilog_code, sizeof(epilog_code) );
        uinfo->ver_flags = 1 | (UNW_FLAG_EHANDLER << 3);
        uinfo->prolog = 6;
        uinfo->count = 2;
        uinfo->frame = 0;
        uinfo->ops[0] = (struct opcode){ .offset = 6, .code = UWOP_ALLOC_SMALL, .info = 4 }; /* 0x28 */
        uinfo->ops[1] = (struct opcode){ .offset = 2, .code = UWOP_PUSH_NONVOL, .info = 3 }; /* rbx */
        uinfo->handler_rva = 0x1000;
        uinfo->handler_data = 0x11223344;

        stack[15] = 0x5555666677778888ULL; /* saved rbx at rsp + 0x28 */
        stack[16] = 0x00007ff700022220ULL; /* return address at rsp + 0x30 */

        memset( &ctx, 0, sizeof(ctx) );
        ctx.ContextFlags = CONTEXT_AMD64_FULL;
        ctx.Rip = base + 0x210; /* start of epilog */
        ctx.Rsp = (ULONG_PTR)&stack[10];
        mach_frame = 0x5a;
        handler = (void *)0xdeadbeef;

        status = RtlVirtualUnwind2( UNW_FLAG_EHANDLER, base, ctx.Rip, &rf, &ctx,
                                    &mach_frame, &data, &frame, NULL, NULL, NULL, &handler, 0 );
        CHECK( status == STATUS_SUCCESS, "epilog status=%#x", (unsigned)status );
        CHECK( ctx.Rbx == 0x5555666677778888ULL, "epilog Rbx=%#" PRIx64, ctx.Rbx );
        CHECK( ctx.Rip == 0x00007ff700022220ULL, "epilog Rip=%#" PRIx64, ctx.Rip );
        CHECK( ctx.Rsp == (ULONG_PTR)&stack[17], "epilog Rsp=%#" PRIx64, ctx.Rsp );
        CHECK( mach_frame == FALSE, "epilog mach_frame=%u", (unsigned)mach_frame );
        CHECK( handler == NULL, "epilog handler should be NULL" );
#ifdef __arm64ec__
        CHECK( (ctx.ContextFlags & CONTEXT_UNWOUND_TO_CALL) != 0,
               "ARM64EC epilog unwind did not set CONTEXT_UNWOUND_TO_CALL (flags=%#x)", ctx.ContextFlags );
#else
        CHECK( ctx.ContextFlags == CONTEXT_AMD64_FULL,
               "x86_64 epilog unwind unexpectedly modified ContextFlags=%#x", ctx.ContextFlags );
#endif

        /* 1c. Normal body unwind (same function, pc = 0x208 before epilog) */
        img[0x208] = 0x90; /* nop */
        memset( &ctx, 0, sizeof(ctx) );
        ctx.ContextFlags = CONTEXT_AMD64_FULL;
        ctx.Rip = base + 0x208;
        ctx.Rsp = (ULONG_PTR)&stack[10];
        mach_frame = 0x5a;
        handler = NULL;
        data = NULL;

        status = RtlVirtualUnwind2( UNW_FLAG_EHANDLER, base, ctx.Rip, &rf, &ctx,
                                    &mach_frame, &data, &frame, NULL, NULL, NULL, &handler, 0 );
        CHECK( status == STATUS_SUCCESS, "normal status=%#x", (unsigned)status );
        CHECK( ctx.Rbx == 0x5555666677778888ULL, "normal Rbx=%#" PRIx64, ctx.Rbx );
        CHECK( ctx.Rip == 0x00007ff700022220ULL, "normal Rip=%#" PRIx64, ctx.Rip );
        CHECK( ctx.Rsp == (ULONG_PTR)&stack[17], "normal Rsp=%#" PRIx64, ctx.Rsp );
        CHECK( mach_frame == FALSE, "normal mach_frame=%u", (unsigned)mach_frame );
        CHECK( handler == (void *)(base + 0x1000), "normal handler mismatch" );
        CHECK( data != NULL && *(DWORD *)data == 0x11223344, "normal handler data mismatch" );
#ifdef __arm64ec__
        CHECK( (ctx.ContextFlags & CONTEXT_UNWOUND_TO_CALL) != 0,
               "ARM64EC normal unwind did not set CONTEXT_UNWOUND_TO_CALL (flags=%#x)", ctx.ContextFlags );
#else
        CHECK( ctx.ContextFlags == CONTEXT_AMD64_FULL,
               "x86_64 normal unwind unexpectedly modified ContextFlags=%#x", ctx.ContextFlags );
#endif
    }

    /* 1d. UWOP_PUSH_MACHFRAME (info=0 without error code, and info=1 with error code) */
    for (unsigned int has_err = 0; has_err <= 1; has_err++)
    {
        RUNTIME_FUNCTION rf = { .BeginAddress = 0x300, .EndAddress = 0x320, .UnwindData = 0x500 };
        struct {
            BYTE ver_flags;
            BYTE prolog;
            BYTE count;
            BYTE frame;
            struct opcode ops[2];
        } *uinfo = (void *)(img + 0x500);

        img[0x308] = 0x90;
        uinfo->ver_flags = 1;
        uinfo->prolog = 4;
        uinfo->count = 1;
        uinfo->frame = 0;
        uinfo->ops[0] = (struct opcode){ .offset = 4, .code = UWOP_PUSH_MACHFRAME, .info = (BYTE)has_err };
        uinfo->ops[1] = (struct opcode){ 0, 0, 0 };

        /* Machine frame layout: [err?], Rip, CS, EFlags, OldRsp, SS */
        stack[20] = 0x00000000dead0001ULL; /* error code if has_err == 1 */
        stack[20 + has_err + 0] = 0x00007ff700033330ULL; /* Rip */
        stack[20 + has_err + 1] = 0x33;                  /* CS */
        stack[20 + has_err + 2] = 0x202;                 /* EFlags */
        stack[20 + has_err + 3] = (ULONG_PTR)&stack[40]; /* OldRsp */
        stack[20 + has_err + 4] = 0x2b;                  /* SS */

        memset( &ctx, 0, sizeof(ctx) );
        ctx.ContextFlags = CONTEXT_AMD64_FULL | CONTEXT_UNWOUND_TO_CALL;
        ctx.Rip = base + 0x308;
        ctx.Rsp = (ULONG_PTR)&stack[20];
        mach_frame = FALSE;

        status = RtlVirtualUnwind2( UNW_FLAG_EHANDLER, base, ctx.Rip, &rf, &ctx,
                                    &mach_frame, &data, &frame, NULL, NULL, NULL, &handler, 0 );
        CHECK( status == STATUS_SUCCESS, "machframe(%u) status=%#x", has_err, (unsigned)status );
        CHECK( ctx.Rip == 0x00007ff700033330ULL, "machframe(%u) Rip=%#" PRIx64, has_err, ctx.Rip );
        CHECK( ctx.Rsp == (ULONG_PTR)&stack[40], "machframe(%u) Rsp=%#" PRIx64, has_err, ctx.Rsp );
        CHECK( mach_frame == TRUE, "machframe(%u) mach_frame=%u", has_err, (unsigned)mach_frame );
#ifdef __arm64ec__
        CHECK( (ctx.ContextFlags & CONTEXT_UNWOUND_TO_CALL) == 0,
               "ARM64EC UWOP_PUSH_MACHFRAME(%u) did not clear CONTEXT_UNWOUND_TO_CALL (flags=%#x)",
               has_err, ctx.ContextFlags );
#else
        CHECK( ctx.ContextFlags == (CONTEXT_AMD64_FULL | CONTEXT_UNWOUND_TO_CALL),
               "x86_64 UWOP_PUSH_MACHFRAME(%u) unexpectedly modified ContextFlags=%#x",
               has_err, ctx.ContextFlags );
#endif
    }
}

#ifdef __arm64ec__

/* Replicates signal_arm64ec.c virtual_unwind() PC adjustment rule on unwound frames. */
static ULONG_PTR adjust_pc_for_unwind( ULONG_PTR pc, DWORD ctx_flags )
{
#ifdef HAVE_IS_ARM64EC_PC
    if ((ctx_flags & CONTEXT_UNWOUND_TO_CALL) && is_arm64ec_pc( pc, TRUE ))
        return pc - 4;
#else
    if ((ctx_flags & CONTEXT_UNWOUND_TO_CALL) && RtlIsEcCode( pc ))
        return pc - 4;
#endif
    return pc;
}

/* Test 2: End-to-end hybrid x64 -> ucrtbase!$iexit_thunk$cdecl$v$v -> ucrtbase!_initterm
 * unwind using the exact .xdata bytes from GE-Proton11-9 / Aurora-Proton11-9-19-PR4 ucrtbase.dll,
 * plus an ARM64EC SEH-handler caller whose blr to x64 sits immediately before its epilogue.
 */
static void test_hybrid_x64_to_iexit_thunk_to_initterm( void )
{
    uint8_t img[0x4000];
    uint64_t stack[128];
    ULONG_PTR base = (ULONG_PTR)img;
    CONTEXT ctx;
    void *data = NULL;
    ULONG_PTR frame = 0;
    PEXCEPTION_ROUTINE handler = NULL;
    NTSTATUS status;

    memset( img, 0, sizeof(img) );
    memset( stack, 0, sizeof(stack) );

    /* Lay out two regions inside img:
     *  - [base + 0x0000, base + 0x1000): x64 emulated callee (non-EC)
     *  - [base + 0x1000, base + 0x4000): ARM64EC ucrtbase code (EC)
     */
    mock_use_page_map = FALSE;
    mock_ec_range_start = base + 0x1000;
    mock_ec_range_end = base + 0x4000;
    mock_arm64_intercept = FALSE;

    /* 2a. Exact .xdata for ucrtbase!$iexit_thunk$cdecl$v$v (RVA 0x137d0c in ucrtbase.dll):
     *   hdr = 0x10a00009 (FunctionLength=9, Ver=0, X=0, E=1, EpilogCount=2, CodeWords=2)
     *   codes = e2 04 44 03 e4 e3 e3 e3
     *   ExitToX64 pushes return PC = offset 6 (first instruction of epilogue: ldp x29, x30, [sp, #0x20]).
     */
    const DWORD iexit_rva = 0x1100;
    const DWORD iexit_xdata_rva = 0x2000;
    struct {
        IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY_XDATA hdr;
        BYTE codes[8];
    } *iexit_xdata = (void *)(img + iexit_xdata_rva);
    iexit_xdata->hdr.HeaderData = 0x10a00009u;
    static const BYTE iexit_codes[8] = { 0xe2, 0x04, 0x44, 0x03, 0xe4, 0xe3, 0xe3, 0xe3 };
    memcpy( iexit_xdata->codes, iexit_codes, sizeof(iexit_codes) );
    ARM64_RUNTIME_FUNCTION iexit_rf = { .BeginAddress = iexit_rva, .UnwindData = iexit_xdata_rva };

    /* 2b. Exact .xdata for ucrtbase!_initterm (RVA 0xb8aa0 in ucrtbase.dll):
     *   hdr = 0x18a00043 (FunctionLength=67, Ver=0, X=0, E=1, EpilogCount=2, CodeWords=3)
     *   codes = e2 09 49 d2 08 c9 86 e6 c8 02 06 e4
     *   Call to $iexit_thunk is blr x11 at insn 49 (offset 0xc4), return PC is insn 50 (offset 0xc8).
     */
    const DWORD initterm_rva = 0x1200;
    const DWORD initterm_xdata_rva = 0x2100;
    struct {
        IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY_XDATA hdr;
        BYTE codes[12];
    } *initterm_xdata = (void *)(img + initterm_xdata_rva);
    initterm_xdata->hdr.HeaderData = 0x18a00043u;
    static const BYTE initterm_codes[12] = {
        0xe2, 0x09, 0x49, 0xd2, 0x08, 0xc9, 0x86, 0xe6, 0xc8, 0x02, 0x06, 0xe4
    };
    memcpy( initterm_xdata->codes, initterm_codes, sizeof(initterm_codes) );
    ARM64_RUNTIME_FUNCTION initterm_rf = { .BeginAddress = initterm_rva, .UnwindData = initterm_xdata_rva };

    /* Build live stack frames (growing down toward index 0):
     *   stack[40..45] (0x30 bytes): $iexit_thunk frame
     *     Fp_iexit = &stack[44] (sp_iexit + 0x20)
     *     stack[44] = saved Fp (_initterm's Fp = &stack[55])
     *     stack[45] = saved Lr (_initterm return PC = base + initterm_rva + 0xc8)
     *   stack[46..57] (0x60 bytes): _initterm frame
     *     Fp_initterm = &stack[55] (sp_initterm + 0x48)
     *     stack[46 + 2] = saved x19 (e6 c8 02 = save_regp x19..x22 at +0x10..+0x28)
     *     stack[46 + 3] = saved x20
     *     stack[46 + 4] = saved x21
     *     stack[46 + 5] = saved x22
     *     stack[46 + 6] = saved x25 (c9 86 = save_regp x25, x26 at +0x30)
     *     stack[46 + 7] = saved x26
     *     stack[46 + 8] = saved x27 (d2 08 = save_reg x27 at +0x40)
     *     stack[46 + 9] = saved Fp  (49 = save_fplr at +0x48)
     *     stack[46 + 10] = saved Lr
     *   stack[24]: x64 frame return address pushed by ExitToX64 = base + iexit_rva + 6*4 (epilogue start!)
     *   Note: stack[25..39] models extra dynamic/alloca stack space below $iexit_thunk's SP so
     *   unwind of $iexit_thunk MUST execute `e2 04` (Sp = Fp - 0x20) to re-anchor SP!
     *   Poison stack[25..39] with ASCII "Call init functi" to prove skipping `e2 04` reads poison!
     */
    for (unsigned int k = 25; k < 40; k += 2)
    {
        stack[k]     = 0x696e69206c6c6143ULL; /* "Call ini" */
        stack[k + 1] = 0x6974636e75662074ULL; /* "t functi" */
    }
    stack[24] = base + iexit_rva + 6 * 4; /* $iexit_thunk epilogue start! */

    stack[44] = (ULONG_PTR)&stack[55];                 /* _initterm Fp */
    stack[45] = base + initterm_rva + 0xc8;            /* _initterm return PC */
    stack[48] = 0x1919191919191919ULL;                 /* x19 (R12) */
    stack[49] = 0x2020202020202020ULL;                 /* x20 (R13) */
    stack[50] = 0x2121212121212121ULL;                 /* x21 (R14) */
    stack[51] = 0x2222222222222222ULL;                 /* x22 (R15) */
    stack[52] = 0x2525252525252525ULL;                 /* x25 (Rsi) */
    stack[53] = 0x2626262626262626ULL;                 /* x26 (Rdi) */
    stack[54] = 0x2727272727272727ULL;                 /* x27 (Rbx) */
    stack[55] = 0x000000000011ff00ULL;                 /* caller Fp */
    stack[56] = 0x00007ff700099990ULL;                 /* caller Lr */

    /* Step 1: Hardware access violation in x64 leaf callee (CONTEXT_UNWOUND_TO_CALL == 0) */
    memset( &ctx, 0, sizeof(ctx) );
    ctx.ContextFlags = CONTEXT_AMD64_FULL;
    ctx.Rip = base + 0x200; /* non-EC x64 faulting PC */
    ctx.Rsp = (ULONG_PTR)&stack[24];
    ctx.Rbp = (ULONG_PTR)&stack[44]; /* $iexit_thunk's Fp preserved across x64 call */

    status = RtlVirtualUnwind2( UNW_FLAG_EHANDLER, base, ctx.Rip, NULL, &ctx,
                                NULL, &data, &frame, NULL, NULL, NULL, &handler, 0 );
    CHECK( status == STATUS_SUCCESS, "x64 callee unwind failed: %#x", (unsigned)status );
    CHECK( ctx.Rip == base + iexit_rva + 6 * 4, "x64 callee did not return to $iexit_thunk epilogue start" );
    CHECK( (ctx.ContextFlags & CONTEXT_UNWOUND_TO_CALL) != 0,
           "x64 callee failed to set CONTEXT_UNWOUND_TO_CALL before ARM64EC $iexit_thunk" );

    /* Step 2: Unwind $iexit_thunk$cdecl$v$v using virtual_unwind()'s PC adjustment */
    {
        ULONG_PTR pc = adjust_pc_for_unwind( ctx.Rip, ctx.ContextFlags );
        CHECK( pc == base + iexit_rva + 5 * 4,
               "$iexit_thunk pc not decremented before epilogue: got %#" PRIxPTR, pc );

        status = RtlVirtualUnwind2( UNW_FLAG_EHANDLER, base, pc, (RUNTIME_FUNCTION *)&iexit_rf, &ctx,
                                    NULL, &data, &frame, NULL, NULL, NULL, &handler, 0 );
        CHECK( status == STATUS_SUCCESS, "$iexit_thunk unwind failed: %#x", (unsigned)status );
        CHECK( ctx.Rbp == (ULONG_PTR)&stack[55],
               "$iexit_thunk Fp=%#" PRIx64 " expected %#" PRIxPTR " (skipped add_fp e2 04?)",
               ctx.Rbp, (ULONG_PTR)&stack[55] );
        CHECK( ctx.Rip == base + initterm_rva + 0xc8,
               "$iexit_thunk output Rip=%#" PRIx64 " expected _initterm return PC", ctx.Rip );
        CHECK( ctx.Rsp == (ULONG_PTR)&stack[46],
               "$iexit_thunk output Sp=%#" PRIx64 " expected %#" PRIxPTR,
               ctx.Rsp, (ULONG_PTR)&stack[46] );
    }

    /* Step 3: Unwind _initterm */
    {
        ULONG_PTR pc = adjust_pc_for_unwind( ctx.Rip, ctx.ContextFlags );
        CHECK( pc == base + initterm_rva + 0xc4, "_initterm pc not decremented" );

        status = RtlVirtualUnwind2( UNW_FLAG_EHANDLER, base, pc, (RUNTIME_FUNCTION *)&initterm_rf, &ctx,
                                    NULL, &data, &frame, NULL, NULL, NULL, &handler, 0 );
        CHECK( status == STATUS_SUCCESS, "_initterm unwind failed: %#x", (unsigned)status );
        CHECK( ctx.Rip == 0x00007ff700099990ULL, "_initterm caller Rip=%#" PRIx64, ctx.Rip );
        CHECK( ctx.Rbp == 0x000000000011ff00ULL, "_initterm caller Fp=%#" PRIx64, ctx.Rbp );
        CHECK( ctx.Rsp == (ULONG_PTR)&stack[58], "_initterm caller Sp=%#" PRIx64, ctx.Rsp );
        CHECK( ctx.R12 == 0x1919191919191919ULL, "_initterm x19=%#" PRIx64, ctx.R12 );
        CHECK( ctx.R13 == 0x2020202020202020ULL, "_initterm x20=%#" PRIx64, ctx.R13 );
        CHECK( ctx.R14 == 0x2121212121212121ULL, "_initterm x21=%#" PRIx64, ctx.R14 );
        CHECK( ctx.R15 == 0x2222222222222222ULL, "_initterm x22=%#" PRIx64, ctx.R15 );
        CHECK( ctx.Rsi == 0x2525252525252525ULL, "_initterm x25=%#" PRIx64, ctx.Rsi );
        CHECK( ctx.Rdi == 0x2626262626262626ULL, "_initterm x26=%#" PRIx64, ctx.Rdi );
        CHECK( ctx.Rbx == 0x2727272727272727ULL, "_initterm x27=%#" PRIx64, ctx.Rbx );
    }

    /* Step 4: ARM64EC function WITH SEH handler (X=1) calling x64 right before epilogue */
    {
        const DWORD seh_rva = 0x1500;
        const DWORD seh_xdata_rva = 0x2200;
        struct {
            IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY_XDATA hdr;
            BYTE codes[4];
            DWORD handler_rva;
            DWORD scope_sentinel;
        } *seh_xdata = (void *)(img + seh_xdata_rva);
        ARM64_RUNTIME_FUNCTION seh_rf = { .BeginAddress = seh_rva, .UnwindData = seh_xdata_rva };

        memset( seh_xdata, 0, sizeof(*seh_xdata) );
        seh_xdata->hdr.FunctionLength = 10; /* insns 0..9; epilogue at 8..9 (ldp+ret) */
        seh_xdata->hdr.ExceptionDataPresent = 1;
        seh_xdata->hdr.EpilogInHeader = 1;
        seh_xdata->hdr.EpilogCount = 0; /* epilogue starts at code[0] */
        seh_xdata->hdr.CodeWords = 1;
        seh_xdata->codes[0] = 0x81; /* save_fplr_x #16 */
        seh_xdata->codes[1] = 0xe4; /* end */
        seh_xdata->handler_rva = 0x1800;
        seh_xdata->scope_sentinel = 0xcafebabeu;

        stack[60] = base + seh_rva + 8 * 4; /* return PC = first insn of epilogue! */
        stack[61] = 0x1111222233334444ULL;  /* saved Fp */
        stack[62] = 0x00007ff7000aaaa0ULL;  /* saved Lr */

        memset( &ctx, 0, sizeof(ctx) );
        ctx.ContextFlags = CONTEXT_AMD64_FULL;
        ctx.Rip = base + 0x200; /* x64 faulting PC */
        ctx.Rsp = (ULONG_PTR)&stack[60];

        status = RtlVirtualUnwind2( UNW_FLAG_EHANDLER, base, ctx.Rip, NULL, &ctx,
                                    NULL, &data, &frame, NULL, NULL, NULL, &handler, 0 );
        CHECK( status == STATUS_SUCCESS, "x64->SEH unwind failed" );

        ULONG_PTR pc = adjust_pc_for_unwind( ctx.Rip, ctx.ContextFlags );
        handler = NULL;
        data = NULL;
        status = RtlVirtualUnwind2( UNW_FLAG_EHANDLER, base, pc, (RUNTIME_FUNCTION *)&seh_rf, &ctx,
                                    NULL, &data, &frame, NULL, NULL, NULL, &handler, 0 );
        CHECK( status == STATUS_SUCCESS, "ARM64EC SEH frame unwind failed" );
        CHECK( handler == (void *)(base + 0x1800),
               "ARM64EC SEH LanguageHandler dropped (got %p, expected %p)",
               handler, (void *)(base + 0x1800) );
        CHECK( data != NULL && *(DWORD *)data == 0xcafebabeu,
               "ARM64EC SEH HandlerData dropped" );
        CHECK( ctx.Rip == 0x00007ff7000aaaa0ULL, "ARM64EC SEH caller Rip mismatch" );
    }
}

/* Test 3: RtlVirtualUnwind2() ARM64EC dispatch wrapper:
 *  - forwards caller `flags` (not shadowed by local ContextFlags)
 *  - forwards `mach_frame_unwound` pointer (not NULL)
 *  - preserves `context` unmodified when RtlVirtualUnwind2_arm64() returns an error
 */
static void test_arm64ec_wrapper_dispatch( void )
{
    CONTEXT ctx, saved_ctx;
    BOOLEAN mach_frame = FALSE;
    void *data = NULL;
    ULONG_PTR frame = 0;
    PEXCEPTION_ROUTINE handler = NULL;
    NTSTATUS status;
    const ULONG_PTR ec_pc = 0x100000;

    mock_use_page_map = FALSE;
    mock_ec_range_start = ec_pc;
    mock_ec_range_end = ec_pc + 0x1000;
    mock_arm64_intercept = TRUE;

    /* 3a. Success path: verify flags and mach_frame_unwound forwarding + flag merge */
    memset( &ctx, 0, sizeof(ctx) );
    ctx.ContextFlags = CONTEXT_AMD64_FULL | CONTEXT_UNWOUND_TO_CALL;
    ctx.Rax = 0x123456789abcdef0ULL;
    ctx.Rsp = 0x0000000000110000ULL;
    ctx.Rip = ec_pc;

    mock_arm64_status = STATUS_SUCCESS;
    mock_arm64_seen_flags = 0;
    mock_arm64_seen_mach_ptr = NULL;
    mock_arm64_set_mach = TRUE;
    mock_arm64_clear_unwound = TRUE;

    status = RtlVirtualUnwind2( UNW_FLAG_EHANDLER, ec_pc, ec_pc, NULL, &ctx,
                                &mach_frame, &data, &frame, NULL, NULL, NULL, &handler, 0x1235u );
    CHECK( status == STATUS_SUCCESS, "wrapper success status=%#x", (unsigned)status );
    CHECK( mock_arm64_seen_flags == 0x1235u,
           "wrapper passed wrong flags %#x (expected 0x1235; shadowed by ContextFlags?)",
           mock_arm64_seen_flags );
    CHECK( mock_arm64_seen_mach_ptr == &mach_frame,
           "wrapper did not forward mach_frame_unwound pointer (got %p)",
           (void *)mock_arm64_seen_mach_ptr );
    CHECK( mach_frame == TRUE, "wrapper did not propagate *mach_frame_unwound" );
    CHECK( ctx.ContextFlags == CONTEXT_AMD64_FULL,
           "wrapper did not clear CONTEXT_UNWOUND_TO_CALL on mach frame (flags=%#x)",
           ctx.ContextFlags );

    /* 3b. Error path: context MUST remain byte-for-byte untouched on failure */
    memset( &ctx, 0, sizeof(ctx) );
    ctx.ContextFlags = CONTEXT_AMD64_FULL | CONTEXT_UNWOUND_TO_CALL;
    ctx.Rax = 0x1111222233334444ULL;
    ctx.Rbx = 0x5555666677778888ULL;
    ctx.Rsp = 0x000000000011f590ULL;
    ctx.Rbp = 0x000000000011f600ULL;
    ctx.Rip = ec_pc;
    saved_ctx = ctx;

    mock_arm64_status = STATUS_ACCESS_VIOLATION;
    status = RtlVirtualUnwind2( UNW_FLAG_EHANDLER, ec_pc, ec_pc, NULL, &ctx,
                                &mach_frame, &data, &frame, NULL, NULL, NULL, &handler, 0 );
    CHECK( status == STATUS_ACCESS_VIOLATION, "wrapper error status=%#x", (unsigned)status );
    CHECK( memcmp( &ctx, &saved_ctx, sizeof(ctx) ) == 0,
           "wrapper clobbered caller context on STATUS_ACCESS_VIOLATION (Rsp=%#" PRIx64 ", Rip=%#" PRIx64 ")",
           ctx.Rsp, ctx.Rip );

    mock_arm64_status = STATUS_BAD_FUNCTION_TABLE;
    status = RtlVirtualUnwind2( UNW_FLAG_EHANDLER, ec_pc, ec_pc, NULL, &ctx,
                                &mach_frame, &data, &frame, NULL, NULL, NULL, &handler, 0 );
    CHECK( status == STATUS_BAD_FUNCTION_TABLE, "wrapper bad-table status=%#x", (unsigned)status );
    CHECK( memcmp( &ctx, &saved_ctx, sizeof(ctx) ) == 0,
           "wrapper clobbered caller context on STATUS_BAD_FUNCTION_TABLE" );

    mock_arm64_intercept = FALSE;
}

/* Test 4: Page-boundary unwound PC classification via is_arm64ec_pc() */
static void test_is_arm64ec_pc_page_boundaries( void )
{
#ifdef HAVE_IS_ARM64EC_PC
    memset( mock_ec_pages, 0, sizeof(mock_ec_pages) );
    mock_ec_pages[0x10] = 1; /* 0x10000..0x10fff: EC */
    mock_ec_pages[0x11] = 0; /* 0x11000..0x11fff: non-EC (x64) */
    mock_ec_pages[0x12] = 1; /* 0x12000..0x12fff: EC */
    mock_ec_pages[0x13] = 0; /* 0x13000..0x13fff: non-EC (x64) */
    mock_use_page_map = TRUE;

    /* ARM64EC bl/blr at 0x10ffc (EC page) returning to 0x11000 (non-EC page) */
    CHECK( is_arm64ec_pc( 0x11000, TRUE ) == TRUE,
           "EC bl at 0x10ffc returning to non-EC page 0x11000 misclassified as x64" );

    /* x64 call ending at 0x12000 (start of EC page), previous bytes on non-EC page 0x11fff */
    CHECK( is_arm64ec_pc( 0x12000, TRUE ) == FALSE,
           "x64 call returning to EC page boundary 0x12000 misclassified as ARM64EC" );

    /* Earliest 4-byte-aligned x64 return PC inside non-EC page 0x11004 */
    CHECK( is_arm64ec_pc( 0x11004, TRUE ) == FALSE,
           "x64 return at 0x11004 misclassified as ARM64EC" );

    /* Interior ARM64EC return PC and unaligned x64 return PC */
    CHECK( is_arm64ec_pc( 0x10008, TRUE ) == TRUE, "EC interior return PC failed" );
    CHECK( is_arm64ec_pc( 0x10005, TRUE ) == FALSE, "unaligned PC misclassified as ARM64EC" );
    CHECK( is_arm64ec_pc( 0x12004, TRUE ) == TRUE, "EC return at 0x12004 failed" );

    /* Low/zero PCs must not underflow */
    CHECK( is_arm64ec_pc( 0, TRUE ) == FALSE, "pc=0 misclassified" );
    CHECK( is_arm64ec_pc( 1, TRUE ) == FALSE, "pc=1 misclassified" );
    CHECK( is_arm64ec_pc( 2, TRUE ) == FALSE, "pc=2 misclassified" );
    CHECK( is_arm64ec_pc( 3, TRUE ) == FALSE, "pc=3 misclassified" );

    /* Non-unwound PCs check the instruction address itself */
    CHECK( is_arm64ec_pc( 0x10000, FALSE ) == TRUE, "non-unwound EC PC failed" );
    CHECK( is_arm64ec_pc( 0x11000, FALSE ) == FALSE, "non-unwound non-EC PC failed" );
    CHECK( is_arm64ec_pc( 0x12000, FALSE ) == TRUE, "non-unwound EC boundary PC failed" );

    mock_use_page_map = FALSE;
#else
    CHECK( 0, "dlls/ntdll/unwind.h missing is_arm64ec_pc() helper" );
#endif

#ifndef HAVE_IS_ARM64EC_PC_CALL_SITES
    CHECK( 0, "signal_arm64ec.c / unwind.c unwound-PC call sites not all updated to is_arm64ec_pc()" );
#endif
}

#endif /* __arm64ec__ */

int main( void )
{
    test_x64_unwind_paths();
#ifdef __arm64ec__
    test_hybrid_x64_to_iexit_thunk_to_initterm();
    test_arm64ec_wrapper_dispatch();
    test_is_arm64ec_pc_page_boundaries();
#endif

    if (failures)
    {
        fprintf( stderr, "FAILED: %u check(s) failed\n", failures );
        return 1;
    }

#ifdef __arm64ec__
    printf( "PASS [arm64ec]: all ARM64EC x64-to-EC unwind checks passed\n" );
#else
    printf( "PASS [x86_64]: all pure x86_64 unwind checks passed\n" );
#endif
    return 0;
}
