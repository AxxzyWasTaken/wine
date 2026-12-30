#!/bin/bash
# SPDX-License-Identifier: MIT
# Extract and test ARM64/ARM64EC unwind code decoding and collided-unwind PC
# adjustment directly from dlls/ntdll/unwind.c, signal_arm64ec.c, and signal_arm64.c.
set -euo pipefail

here=$(dirname -- "$(readlink -f -- "$0")")
tree=${1:?usage: test-arm64-unwind-codes.sh WINE_TREE [--asan]}
shift

unwind_src="$tree/dlls/ntdll/unwind.c"
ec_src="$tree/dlls/ntdll/signal_arm64ec.c"
arm64_src="$tree/dlls/ntdll/signal_arm64.c"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Extract ARM64 unwind structures and functions from dlls/ntdll/unwind.c,
# replacing ARM64-only do_pac_auth() inline asm with a portable stub.
awk '
    /^struct unwind_info_ext$/ { copy = 1 }
    /^static ARM64_RUNTIME_FUNCTION \*find_function_info_arm64\(/ { exit }
    /^static void do_pac_auth\(/ { skip_pac = 1; next }
    skip_pac && /^}$/ { skip_pac = 0; next }
    skip_pac { next }
    copy { print }
' "$unwind_src" > "$tmp/arm64-unwind.inc"
test -s "$tmp/arm64-unwind.inc"

# Check if collided_unwind_pc() helper is present in signal_arm64ec.c / signal_arm64.c
# and extract them if so; otherwise test compiles against fallback stubs and checks
# source directly for the bug.
if grep -q "static inline ULONG_PTR collided_unwind_pc" "$ec_src"; then
    awk '
        /^static inline ULONG_PTR collided_unwind_pc\(/ { copy = 1 }
        copy {
            sub(/collided_unwind_pc/, "collided_unwind_pc_ec")
            print
        }
        copy && /^}$/ { exit }
    ' "$ec_src" > "$tmp/collided-ec.inc"
    echo "#define HAVE_COLLIDED_UNWIND_PC_EC 1" > "$tmp/collided-defs.h"
else
    : > "$tmp/collided-ec.inc"
    : > "$tmp/collided-defs.h"
fi

if grep -q "static inline ULONG_PTR collided_unwind_pc" "$arm64_src"; then
    awk '
        /^static inline ULONG_PTR collided_unwind_pc\(/ { copy = 1 }
        copy {
            sub(/collided_unwind_pc/, "collided_unwind_pc_arm64")
            print
        }
        copy && /^}$/ { exit }
    ' "$arm64_src" > "$tmp/collided-arm64.inc"
    echo "#define HAVE_COLLIDED_UNWIND_PC_ARM64 1" >> "$tmp/collided-defs.h"
else
    : > "$tmp/collided-arm64.inc"
fi

cflags=(-std=gnu11 -O2 -Wall -Wextra -Werror)
if [ "${1:-}" = "--asan" ]; then
    cflags+=(-fsanitize=address,undefined -fno-omit-frame-pointer)
    shift
fi

"${CC:-cc}" "${cflags[@]}" -I"$tmp" "$here/arm64-unwind-codes-test.c" -o "$tmp/test"
"$tmp/test" "$@"
