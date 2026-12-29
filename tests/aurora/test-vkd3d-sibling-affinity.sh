#!/bin/bash
# SPDX-License-Identifier: MIT
# Extract and test the sibling-affinity placement code from dlls/ntdll/unix/thread.c.
set -euo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
src=${1:?usage: test-vkd3d-sibling-affinity.sh PATCHED_WINE_TREE [--asan]}/dlls/ntdll/unix/thread.c
shift
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
awk '/^\/\* Placement properties of the online CPUs/ { copy = 1 }
     copy && /^#endif \/\* __linux__ \*\// { exit }
     copy { print }' "$src" > "$tmp/sibling-affinity.inc"
test -s "$tmp/sibling-affinity.inc"
cflags=(-std=gnu11 -O2 -Wall -Wextra -Werror -pthread)
if [ "${1:-}" = "--asan" ]; then
    cflags+=(-fsanitize=address,undefined -fno-omit-frame-pointer)
    shift
fi
"${CC:-cc}" "${cflags[@]}" -I"$tmp" "$here/vkd3d-sibling-affinity-test.c" -o "$tmp/test"
mkdir -p "$tmp/sysfs"
"$tmp/test" "$tmp/sysfs"
