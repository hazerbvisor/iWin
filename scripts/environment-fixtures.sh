#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"/../fixtures/environment
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
printf 'LIBRARY kernel32.dll\nEXPORTS\nExitProcess\nGetStdHandle\nWriteFile\nGetLastError\nSetLastError\nCreateThread\nWaitForSingleObject\nGetExitCodeThread\nCloseHandle\nGetCommandLineW\nGetModuleHandleW\nGetModuleFileNameW\nGetCurrentProcessId\nGetCurrentThreadId\nGetEnvironmentVariableW\nSetEnvironmentVariableW\nGetEnvironmentStringsW\nFreeEnvironmentStringsW\nGetCurrentDirectoryW\nGetWindowsDirectoryW\nGetSystemDirectoryW\n' > "$out/kernel32.def"
llvm-dlltool -m arm64 -d "$out/kernel32.def" -l "$out/kernel32.lib"
printf 'LIBRARY wp-core.dll\nEXPORTS\nCompute\n' > "$out/core.def"
llvm-dlltool -m arm64 -d "$out/core.def" -l "$out/core.lib"
common=(/machine:arm64 /subsystem:console /nodefaultlib /timestamp:0 /noimplib)
cc=(clang --target=aarch64-pc-windows-msvc -Wall -Werror -ffreestanding -fno-stack-protector -O1)
for mode in root linked write-command fetch-command read-freed write-snapshot; do
    args=()
    libs=()
    case "$mode" in
        linked) args=(-DLINKED); libs=("$out/core.lib");;
        write-command) args=(-DWRITE_COMMAND);;
        fetch-command) args=(-DFETCH_COMMAND);;
        read-freed) args=(-DREAD_FREED);;
        write-snapshot) args=(-DWRITE_SNAPSHOT);;
    esac
    "${cc[@]}" "${args[@]}" -c environment.c -o "$out/$mode.obj"
    lld-link "${common[@]}" /entry:start "/out:environment-$mode.exe" "$out/$mode.obj" "$out/kernel32.lib" "${libs[@]}"
done
chmod 644 environment-*.exe
