#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"/../fixtures/attach
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
imports() {
    local lib=$1
    shift
    printf 'LIBRARY %s.dll\nEXPORTS\n' "$lib" > "$out/$lib.def"
    printf '%s\n' "$@" >> "$out/$lib.def"
    llvm-dlltool -m arm64 -d "$out/$lib.def" -l "$out/$lib.lib"
}
imports kernel32 ExitProcess GetStdHandle WriteFile
imports wp-attach-dep DependencyReady
imports wp-attach-root RootReady
imports wp-attach-fail RootReady
common=(/machine:arm64 /subsystem:console /nodefaultlib /timestamp:0 /noimplib)
cc=(clang --target=aarch64-pc-windows-msvc -Wall -Werror -ffreestanding -fno-stack-protector -O1)
"${cc[@]}" -c dependency.c -o "$out/dep.obj"
"${cc[@]}" -c root.c -o "$out/root.obj"
"${cc[@]}" -DFAIL_ATTACH -c root.c -o "$out/fail.obj"
"${cc[@]}" -c client.c -o "$out/client.obj"
lld-link "${common[@]}" /dll /entry:DllMain /out:wp-attach-dep.dll "$out/dep.obj"
for mode in root fail; do
    lld-link "${common[@]}" /dll /entry:DllMain "/out:wp-attach-$mode.dll" "$out/$mode.obj" "$out/wp-attach-dep.lib"
    lld-link "${common[@]}" /entry:start "/out:attach-$mode.exe" "$out/client.obj" \
        "$out/kernel32.lib" "$out/wp-attach-$mode.lib" "$out/wp-attach-dep.lib"
done
chmod 644 wp-attach-{dep,root,fail}.dll attach-{root,fail}.exe
