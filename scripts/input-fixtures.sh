#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"/../fixtures/input
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
imports() {
    local lib=$1
    shift
    printf 'LIBRARY %s.dll\nEXPORTS\n' "$lib" > "$out/$lib.def"
    printf '%s\n' "$@" >> "$out/$lib.def"
    llvm-dlltool -m arm64 -d "$out/$lib.def" -l "$out/$lib.lib"
}
imports kernel32 ExitProcess GetStdHandle WriteFile GetModuleHandleW CreateThread WaitForSingleObject GetCurrentThreadId GetExitCodeThread CloseHandle
imports user32 RegisterClassW CreateWindowExW GetFocus GetClientRect GetDC ReleaseDC InvalidateRect ValidateRect BeginPaint EndPaint DestroyWindow PostQuitMessage GetMessageW DispatchMessageW DefWindowProcW
imports gdi32 SetPixelV
common=(/machine:arm64 /subsystem:console /nodefaultlib /timestamp:0 /noimplib)
cc=(clang --target=aarch64-pc-windows-msvc -Wall -Werror -ffreestanding -fno-stack-protector -O1)
for mode in root invalid-end foreign-dc; do
    args=()
    case "$mode" in
        invalid-end) args=(-DINVALID_END);;
        foreign-dc) args=(-DFOREIGN_DC);;
    esac
    "${cc[@]}" "${args[@]}" -c interactive.c -o "$out/$mode.obj"
    lld-link "${common[@]}" /entry:start "/out:input-$mode.exe" "$out/$mode.obj" \
        "$out/kernel32.lib" "$out/user32.lib" "$out/gdi32.lib"
done
chmod 644 input-*.exe
