#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"/../fixtures/delay
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
imports() {
    local lib=$1
    shift
    printf 'LIBRARY %s.dll\nEXPORTS\n' "$lib" > "$out/$lib.def"
    printf '%s\n' "$@" >> "$out/$lib.def"
    llvm-dlltool -m arm64 -d "$out/$lib.def" -l "$out/$lib.lib"
}
imports kernel32 ExitProcess GetStdHandle WriteFile LoadLibraryA GetProcAddress
imports wp-delay Answer
common=(/machine:arm64 /subsystem:console /nodefaultlib /timestamp:0 /noimplib)
cc=(clang --target=aarch64-pc-windows-msvc -Wall -Werror -ffreestanding -fno-stack-protector -O1)
"${cc[@]}" -c module.c -o "$out/module.obj"
"${cc[@]}" -c missing.c -o "$out/missing.obj"
lld-link "${common[@]}" /dll /noentry /out:wp-delay.dll "$out/module.obj"
lld-link "${common[@]}" /dll /noentry /out:wp-delay-missing.dll "$out/missing.obj"
"${cc[@]}" -c client.c -o "$out/client.obj"
"${cc[@]}" -DOPTIONAL -c client.c -o "$out/optional.obj"
for name in client optional; do
    lld-link "${common[@]}" /entry:start /delayload:wp-delay.dll "/out:delay-$name.exe" \
        "$out/$name.obj" "$out/kernel32.lib" "$out/wp-delay.lib"
done
chmod 644 wp-delay.dll wp-delay-missing.dll delay-{client,optional}.exe
