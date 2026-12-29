#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"/../fixtures/tls
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
printf 'LIBRARY kernel32.dll\nEXPORTS\nExitProcess\nGetStdHandle\nWriteFile\nCreateThread\n' > "$out/kernel32.def"
llvm-dlltool -m arm64 -d "$out/kernel32.def" -l "$out/kernel32.lib"
common=(/machine:arm64 /subsystem:console /nodefaultlib /timestamp:0 /noimplib /include:_tls_used)
cc=(clang --target=aarch64-pc-windows-msvc -Wall -Werror -ffreestanding -fno-stack-protector -O1)
"${cc[@]}" -DBUILD_DLL -c tls.c -o "$out/dll.obj"
lld-link "${common[@]}" /dll /entry:DllMain /out:wp-tls.dll "$out/dll.obj"
printf 'LIBRARY wp-tls.dll\nEXPORTS\nTlsReady\n' > "$out/dll.def"
llvm-dlltool -m arm64 -d "$out/dll.def" -l "$out/dll.lib"
for mode in root linked thread; do
    args=()
    libs=()
    case "$mode" in
        linked) args=(-DLINK_DLL); libs=("$out/dll.lib");;
        thread) args=(-DTRY_THREAD);;
    esac
    "${cc[@]}" "${args[@]}" -c tls.c -o "$out/$mode.obj"
    lld-link "${common[@]}" /entry:start "/out:tls-$mode.exe" "$out/$mode.obj" "$out/kernel32.lib" "${libs[@]}"
done
chmod 644 wp-tls.dll tls-*.exe
