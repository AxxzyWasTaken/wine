#!/bin/bash
# SPDX-License-Identifier: MIT
# Extract and test ARM64EC x64-to-EC unwinding (CONTEXT_UNWOUND_TO_CALL,
# RtlVirtualUnwind2 wrapper flags/error handling, and page-boundary
# is_arm64ec_pc classification) directly from dlls/ntdll/unwind.h,
# dlls/ntdll/unwind.c, and dlls/ntdll/signal_arm64ec.c.
set -euo pipefail

here=$(dirname -- "$(readlink -f -- "$0")")
tree=${1:?usage: test-arm64ec-x64-unwind.sh WINE_TREE [--asan]}
shift

unwind_h="$tree/dlls/ntdll/unwind.h"
unwind_c="$tree/dlls/ntdll/unwind.c"
ec_c="$tree/dlls/ntdll/signal_arm64ec.c"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Extract ARM64 unwind structures and decoder from dlls/ntdll/unwind.c,
# replacing ARM64-only do_pac_auth() inline asm with a portable stub.
awk '
    /^struct unwind_info_ext$/ { copy = 1 }
    /^static ARM64_RUNTIME_FUNCTION \*find_function_info_arm64\(/ { exit }
    /^static void do_pac_auth\(/ { skip_pac = 1; next }
    skip_pac && /^}$/ { skip_pac = 0; next }
    skip_pac { next }
    copy { print }
' "$unwind_c" > "$tmp/arm64-unwind.inc"
test -s "$tmp/arm64-unwind.inc"

# Extract x86-64 unwind helpers and RtlVirtualUnwind2() from dlls/ntdll/unwind.c,
# skipping debug-only dump_unwind_info() and table lookup helper find_function_info().
awk '
    /^union handler_data$/ { copy = 1 }
    /^static void dump_unwind_info\(/ { skip_fn = 1; next }
    /^static RUNTIME_FUNCTION \*find_function_info\(/ { skip_fn = 1; next }
    skip_fn && /^}$/ { skip_fn = 0; next }
    skip_fn { next }
    copy { print }
    copy && /^NTSTATUS WINAPI RtlVirtualUnwind2\(/ { in_fn = 1 }
    in_fn && /^}$/ { exit }
' "$unwind_c" > "$tmp/x64-unwind.inc"
test -s "$tmp/x64-unwind.inc"

# Extract is_arm64ec_pc() helper from dlls/ntdll/unwind.h if present.
if grep -q "static inline BOOL is_arm64ec_pc" "$unwind_h"; then
    awk '
        /^static inline BOOL is_arm64ec_pc\(/ { copy = 1 }
        copy { print }
        copy && /^}$/ { exit }
    ' "$unwind_h" > "$tmp/is-arm64ec-pc.inc"
    echo "#define HAVE_IS_ARM64EC_PC 1" > "$tmp/ec-defs.h"
else
    : > "$tmp/is-arm64ec-pc.inc"
    : > "$tmp/ec-defs.h"
fi

# Verify all unwound-return-PC call sites use is_arm64ec_pc() instead of raw RtlIsEcCode().
check_call_sites() {
    local bad=0
    grep -q 'if (dispatch->ControlPcIsUnwound && is_arm64ec_pc( pc, TRUE ))' "$ec_c" || bad=1
    grep -q 'if (!is_arm64ec_pc( unwind_context\.Rip, TRUE ))' "$ec_c" || bad=1
    grep -q 'if (!is_arm64ec_pc( context\.Rip, TRUE ))' "$ec_c" || bad=1
    grep -q 'if (!is_arm64ec_pc( dispatch\.ControlPc, dispatch\.ControlPcIsUnwound ))' "$ec_c" || bad=1
    grep -q 'if ((context\.ContextFlags & CONTEXT_UNWOUND_TO_CALL) && is_arm64ec_pc( pc, TRUE ))' "$ec_c" || bad=1
    grep -q 'if (is_arm64ec_pc( pc, ((const DISPATCHER_CONTEXT_ARM64EC \*)dispatch)->ControlPcIsUnwound ))' "$unwind_c" || bad=1
    return "$bad"
}

if check_call_sites; then
    echo "#define HAVE_IS_ARM64EC_PC_CALL_SITES 1" >> "$tmp/ec-defs.h"
fi

cflags=(-std=gnu11 -O2 -Wall -Wextra -Werror)
if [ "${1:-}" = "--asan" ]; then
    cflags+=(-fsanitize=address,undefined -fno-omit-frame-pointer)
    shift
fi

# Build and run in ARM64EC mode (__arm64ec__ + __x86_64__).
"${CC:-cc}" "${cflags[@]}" -DTEST_ARM64EC=1 -I"$tmp" "$here/arm64ec-x64-unwind-test.c" -o "$tmp/test-arm64ec"
"$tmp/test-arm64ec" "$@"

# Build and run in pure x86_64 mode (without __arm64ec__) to verify no x86_64 flag regression.
"${CC:-cc}" "${cflags[@]}" -U__arm64ec__ -I"$tmp" "$here/arm64ec-x64-unwind-test.c" -o "$tmp/test-x86_64"
"$tmp/test-x86_64" "$@"
