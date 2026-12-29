#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"/../fixtures/modules
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
printf 'LIBRARY kernel32.dll\nEXPORTS\nGetCurrentThreadId\nExitProcess\nGetStdHandle\nWriteFile\n' > "$out/kernel.def"
printf 'LIBRARY api-winpad-test-l1-1-0.dll\nEXPORTS\nAnswer\n' > "$out/api.def"
for name in api kernel; do
    llvm-dlltool -m arm64 -d "$out/$name.def" -l "$out/$name.lib"
done
for name in core client; do
    clang --target=aarch64-pc-windows-msvc -Wall -Werror -ffreestanding -fno-stack-protector -O1 -c "$name.c" -o "$out/$name.obj"
done
common=(/machine:arm64 /subsystem:console /nodefaultlib /timestamp:0 /noimplib)
lld-link "${common[@]}" /dll /noentry /out:wp-core.dll "$out/core.obj" "$out/kernel.lib"
printf 'const unsigned char marker = 1;\n' > "$out/forward.c"
clang --target=aarch64-pc-windows-msvc -c "$out/forward.c" -o "$out/forward.obj"
lld-link "${common[@]}" /dll /noentry /def:forward.def /out:wp-forward.dll "$out/forward.obj"
lld-link "${common[@]}" /entry:start /out:client.exe "$out/client.obj" "$out/kernel.lib" "$out/api.lib"
chmod 644 client.exe wp-core.dll wp-forward.dll
