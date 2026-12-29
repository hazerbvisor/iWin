#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"/../fixtures/sync
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
printf 'LIBRARY kernel32.dll\nEXPORTS\nExitProcess\nGetStdHandle\nWriteFile\nCloseHandle\nCreateThread\nWaitForSingleObject\nGetExitCodeThread\nGetCurrentThreadId\nExitThread\nGetLastError\nCreateEventW\nSetEvent\nResetEvent\nCreateMutexW\nReleaseMutex\n' > "$out/kernel32.def"
llvm-dlltool -m arm64 -d "$out/kernel32.def" -l "$out/kernel32.lib"
common=(/machine:arm64 /subsystem:console /nodefaultlib /timestamp:0 /noimplib)
cc=(clang --target=aarch64-pc-windows-msvc -Wall -Werror -ffreestanding -fno-stack-protector -O1)
for mode in root deadlock pending-close named attrs long-wait handoff; do
    args=()
    case "$mode" in
        deadlock) args=(-DDEADLOCK);;
        long-wait) args=(-DLONG_WAIT);;
        pending-close) args=(-DPENDING_CLOSE);;
        named) args=(-DNAMED);;
        attrs) args=(-DATTRS);;
        handoff) args=(-DHANDOFF);;
    esac
    "${cc[@]}" "${args[@]}" -c sync.c -o "$out/$mode.obj"
    lld-link "${common[@]}" /entry:start "/out:sync-$mode.exe" "$out/$mode.obj" "$out/kernel32.lib"
done
chmod 644 sync-*.exe
