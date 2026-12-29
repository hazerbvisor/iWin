#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"/../fixtures/tls-lifecycle
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
imports() {
    local lib=$1
    shift
    printf 'LIBRARY %s.dll\nEXPORTS\n' "$lib" > "$out/$lib.def"
    printf '%s\n' "$@" >> "$out/$lib.def"
    llvm-dlltool -m arm64 -d "$out/$lib.def" -l "$out/$lib.lib"
}
imports kernel32 ExitProcess GetStdHandle WriteFile CloseHandle CreateThread WaitForSingleObject GetExitCodeThread GetCurrentThreadId ExitThread
imports wp-tls-lifecycle LifecycleMain LifecycleWorker LifecycleDone
common=(/machine:arm64 /subsystem:console /nodefaultlib /timestamp:0 /noimplib /include:_tls_used)
cc=(clang --target=aarch64-pc-windows-msvc -Wall -Werror -ffreestanding -fno-stack-protector -O1)
"${cc[@]}" -DBUILD_DLL -c lifecycle.c -o "$out/dll.obj"
lld-link "${common[@]}" /dll /entry:DllMain /out:wp-tls-lifecycle.dll "$out/dll.obj" "$out/kernel32.lib"
for mode in root linked forbidden main-exit; do
    args=()
    libs=()
    case "$mode" in
        linked) args=(-DLINK_DLL); libs=("$out/wp-tls-lifecycle.lib");;
        forbidden) args=(-DBAD_NOTIFY);;
        main-exit) args=(-DMAIN_EXIT);;
    esac
    "${cc[@]}" "${args[@]}" -c lifecycle.c -o "$out/$mode.obj"
    lld-link "${common[@]}" /entry:start "/out:tls-$mode.exe" "$out/$mode.obj" "$out/kernel32.lib" "${libs[@]}"
done
chmod 644 wp-tls-lifecycle.dll tls-*.exe
