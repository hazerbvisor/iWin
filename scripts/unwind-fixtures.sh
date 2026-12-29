#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"/../fixtures/unwind
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
printf 'LIBRARY ntdll.dll\nEXPORTS\nRtlCaptureStackBackTrace\n' > "$out/ntdll.def"
llvm-dlltool -m arm64 -d "$out/ntdll.def" -l "$out/ntdll.lib"
common=(/machine:arm64 /subsystem:console /nodefaultlib /timestamp:0 /noimplib)
for mode in root full-root bad-hash bad-alias; do
    args=()
    case "$mode" in
        full-root) args=(-DFULL_XDATA);;
        bad-hash) args=(-DBAD_HASH);;
        bad-alias) args=(-DBAD_ALIAS);;
    esac
    clang --target=aarch64-pc-windows-msvc -x assembler-with-cpp "${args[@]}" -c unwind.s -o "$out/$mode.obj"
    lld-link "${common[@]}" /entry:start "/out:unwind-$mode.exe" "$out/$mode.obj" "$out/ntdll.lib"
done
chmod 644 unwind-*.exe
