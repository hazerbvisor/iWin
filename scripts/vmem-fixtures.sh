#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"/../fixtures/vmem
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
printf 'LIBRARY kernel32.dll\nEXPORTS\nExitProcess\nGetCurrentProcess\nSetLastError\nGetStdHandle\nWriteFile\nGetLastError\nCreateThread\nWaitForSingleObject\nGetExitCodeThread\nCloseHandle\nVirtualAlloc\nVirtualFree\nVirtualProtect\nVirtualQuery\n' > "$out/kernel32.def"
llvm-dlltool -m arm64 -d "$out/kernel32.def" -l "$out/kernel32.lib"
printf 'LIBRARY ntdll.dll\nEXPORTS\nNtAllocateVirtualMemory\nNtFreeVirtualMemory\n' > "$out/ntdll.def"
llvm-dlltool -m arm64 -d "$out/ntdll.def" -l "$out/ntdll.lib"
common=(/machine:arm64 /subsystem:console /nodefaultlib /timestamp:0 /noimplib)
cc=(clang --target=aarch64-pc-windows-msvc -Wall -Werror -ffreestanding -fno-stack-protector -O1)
for mode in root nt-root shared read-reserved read-decommitted read-freed write-ro read-noaccess request-exec request-guard; do
    args=()
    libs=()
    case "$mode" in
        nt-root) args=(-DNT_ROOT); libs=("$out/ntdll.lib");;
        shared) args=(-DSHARED);;
        read-reserved) args=(-DREAD_RESERVED);;
        read-decommitted) args=(-DREAD_DECOMMITTED);;
        read-freed) args=(-DREAD_FREED);;
        write-ro) args=(-DWRITE_RO);;
        read-noaccess) args=(-DREAD_NOACCESS);;
        request-exec) args=(-DREQUEST_EXEC);;
        request-guard) args=(-DREQUEST_GUARD);;
    esac
    "${cc[@]}" "${args[@]}" -c vmem.c -o "$out/$mode.obj"
    lld-link "${common[@]}" /entry:start "/out:vmem-$mode.exe" "$out/$mode.obj" "$out/kernel32.lib" "${libs[@]}"
done
chmod 644 vmem-*.exe
