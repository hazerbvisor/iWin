#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"/../fixtures/heap
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
printf 'LIBRARY kernel32.dll\nEXPORTS\nExitProcess\nGetStdHandle\nWriteFile\nGetLastError\nSetLastError\nCreateThread\nWaitForSingleObject\nGetExitCodeThread\nCloseHandle\nGetProcessHeap\nHeapAlloc\nHeapReAlloc\nHeapFree\nHeapSize\n' > "$out/kernel32.def"
llvm-dlltool -m arm64 -d "$out/kernel32.def" -l "$out/kernel32.lib"
common=(/machine:arm64 /subsystem:console /nodefaultlib /timestamp:0 /noimplib)
cc=(clang --target=aarch64-pc-windows-msvc -Wall -Werror -ffreestanding -fno-stack-protector -O1)
for mode in root retained stale zero-read overwrite fetch bad-flags; do
    args=()
    case "$mode" in
        retained) args=(-DRETAINED);;
        stale) args=(-DSTALE);;
        zero-read) args=(-DZERO_READ);;
        overwrite) args=(-DOVERWRITE);;
        fetch) args=(-DFETCH);;
        bad-flags) args=(-DBAD_FLAGS);;
    esac
    "${cc[@]}" "${args[@]}" -c heap.c -o "$out/$mode.obj"
    lld-link "${common[@]}" /entry:start "/out:heap-$mode.exe" "$out/$mode.obj" "$out/kernel32.lib"
done
chmod 644 heap-*.exe
