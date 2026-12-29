#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"/..
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
imports() {
    local lib=$1
    shift
    printf 'LIBRARY %s.dll\nEXPORTS\n' "$lib" > "$out/$lib.def"
    printf '%s\n' "$@" >> "$out/$lib.def"
    llvm-dlltool -m arm64 -d "$out/$lib.def" -l "$out/$lib.lib"
}
imports kernel32 ExitProcess GetStdHandle WriteFile ReadFile CreateFileW CloseHandle GetLastError SetLastError CreateThread WaitForSingleObject GetExitCodeThread GetModuleHandleW CreatePipe
imports advapi32 RegSetValueExW RegQueryValueExW
imports ntdll NtQuerySystemTime
imports ole32 CoInitializeEx CoUninitialize
imports user32 GetDC ReleaseDC RegisterClassW CreateWindowExW DestroyWindow PostMessageW GetMessageW DispatchMessageW DefWindowProcW PostQuitMessage
imports gdi32 SetPixelV
for name in hello draw services; do
    clang --target=aarch64-pc-windows-msvc -Wall -Werror -ffreestanding -fno-stack-protector -O1 -c "fixtures/$name.c" -o "$out/$name.obj"
    lld-link /machine:arm64 /entry:start /subsystem:console /nodefaultlib /timestamp:0 "/out:fixtures/$name.exe" "$out/$name.obj" "$out"/*.lib
    chmod 644 "fixtures/$name.exe"
done
