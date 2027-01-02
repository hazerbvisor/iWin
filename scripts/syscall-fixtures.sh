#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"/../fixtures/syscall
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
printf 'LIBRARY kernel32.dll\nEXPORTS\nExitProcess\nGetStdHandle\nWriteFile\n' > "$out/kernel32.def"
llvm-dlltool -m arm64 -d "$out/kernel32.def" -l "$out/kernel32.lib"
printf 'LIBRARY ntdll.dll\nEXPORTS\nNtQuerySystemTime\nNtAllocateVirtualMemory\nNtFreeVirtualMemory\n' > "$out/ntdll.def"
llvm-dlltool -m arm64 -d "$out/ntdll.def" -l "$out/ntdll.lib"
clang --target=aarch64-pc-windows-msvc -Wall -Werror -ffreestanding -fno-stack-protector -O1 \
    -c syscall.c -o "$out/syscall.obj"
lld-link /machine:arm64 /subsystem:console /entry:start /nodefaultlib /timestamp:0 /noimplib \
    /out:syscall-root.exe "$out/syscall.obj" "$out/kernel32.lib" "$out/ntdll.lib"
chmod 644 syscall-root.exe
