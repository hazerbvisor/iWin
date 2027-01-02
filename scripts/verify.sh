#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"/..
cargo test --locked --offline
if [[ "${1:-}" == "--llvm-jit" ]]; then
  cargo test --locked --offline --features llvm-jit
  for p in hello services draw; do
    cargo run --locked --offline --features llvm-jit -- jit "fixtures/$p.exe"
  done
fi
cargo run --locked --offline -- link fixtures/modules/client.exe fixtures/sample.apiset
cargo run --locked --offline -- link-aot fixtures/modules/client.exe fixtures/sample.apiset
cargo run --locked --offline -- run fixtures/tls-lifecycle/tls-root.exe
cargo run --locked --offline -- link fixtures/tls-lifecycle/tls-linked.exe
cargo run --locked --offline -- aot fixtures/tls-lifecycle/tls-root.exe
cargo run --locked --offline -- link-aot fixtures/tls-lifecycle/tls-linked.exe
cargo run --locked --offline -- run fixtures/sync/sync-root.exe
cargo run --locked --offline -- run fixtures/sync/sync-handoff.exe
cargo run --locked --offline -- aot fixtures/sync/sync-root.exe
cargo run --locked --offline -- aot fixtures/sync/sync-handoff.exe
cargo run --locked --offline -- run fixtures/vmem/vmem-root.exe
cargo run --locked --offline -- run fixtures/vmem/vmem-nt-root.exe
cargo run --locked --offline -- run fixtures/vmem/vmem-shared.exe
cargo run --locked --offline -- aot fixtures/vmem/vmem-root.exe
cargo run --locked --offline -- aot fixtures/vmem/vmem-nt-root.exe
cargo run --locked --offline -- aot fixtures/vmem/vmem-shared.exe
cargo run --locked --offline -- run fixtures/heap/heap-root.exe
cargo run --locked --offline -- aot fixtures/heap/heap-root.exe
cargo run --locked --offline -- run fixtures/heap/heap-retained.exe
cargo run --locked --offline -- aot fixtures/heap/heap-retained.exe
cargo run --locked --offline -- run fixtures/environment/environment-root.exe
cargo run --locked --offline -- aot fixtures/environment/environment-root.exe
mkdir -p target/environment-linked
cp fixtures/environment/environment-linked.exe fixtures/modules/wp-core.dll target/environment-linked/
cargo run --locked --offline -- link target/environment-linked/environment-linked.exe
cargo run --locked --offline -- link-aot target/environment-linked/environment-linked.exe
cargo run --locked --offline -- input-demo A 140 90
cargo run --locked --offline -- input-demo-aot B 240 130
cargo run --locked --offline -- inspect fixtures/unwind/unwind-root.exe
cargo run --locked --offline -- run fixtures/unwind/unwind-root.exe
cargo run --locked --offline -- aot fixtures/unwind/unwind-root.exe
cargo run --locked --offline -- inspect fixtures/unwind/unwind-full-root.exe
cargo run --locked --offline -- run fixtures/unwind/unwind-full-root.exe
cargo run --locked --offline -- aot fixtures/unwind/unwind-full-root.exe
cargo run --locked --offline -- run fixtures/syscall/syscall-root.exe
cargo run --locked --offline -- aot fixtures/syscall/syscall-root.exe
if [[ "${1:-}" == "--llvm-jit" ]]; then
  cargo run --locked --offline --features llvm-jit -- link-jit fixtures/modules/client.exe fixtures/sample.apiset
  cargo run --locked --offline --features llvm-jit -- jit fixtures/tls-lifecycle/tls-root.exe
  cargo run --locked --offline --features llvm-jit -- link-jit fixtures/tls-lifecycle/tls-linked.exe
  cargo run --locked --offline --features llvm-jit -- jit fixtures/sync/sync-root.exe
  cargo run --locked --offline --features llvm-jit -- jit fixtures/sync/sync-handoff.exe
  cargo run --locked --offline --features llvm-jit -- jit fixtures/vmem/vmem-root.exe
  cargo run --locked --offline --features llvm-jit -- jit fixtures/vmem/vmem-nt-root.exe
  cargo run --locked --offline --features llvm-jit -- jit fixtures/vmem/vmem-shared.exe
  cargo run --locked --offline --features llvm-jit -- jit fixtures/heap/heap-root.exe
  cargo run --locked --offline --features llvm-jit -- jit fixtures/heap/heap-retained.exe
  cargo run --locked --offline --features llvm-jit -- jit fixtures/environment/environment-root.exe
  cargo run --locked --offline --features llvm-jit -- link-jit target/environment-linked/environment-linked.exe
  cargo run --locked --offline --features llvm-jit -- input-demo-jit A 140 90
  cargo run --locked --offline --features llvm-jit -- jit fixtures/unwind/unwind-root.exe
  cargo run --locked --offline --features llvm-jit -- jit fixtures/unwind/unwind-full-root.exe
  cargo run --locked --offline --features llvm-jit -- jit fixtures/syscall/syscall-root.exe
fi
if command -v wimlib-imagex >/dev/null; then
  WINPAD_BIN="$PWD/target/debug/winpad" python3 tests/container_test.py
  WINPAD_BIN="$PWD/target/debug/winpad" python3 tests/audit_media_test.py
else
  echo "Skipping WIM/ESD/ISO integration: install wimlib-imagex."
fi
scripts/ios-host-test.sh
swiftc -swift-version 5 -D MEDIA_TESTS -D MEDIA_BRIDGE_TESTS -import-objc-header ios/WinPad.h \
   ios/MediaSetup.swift tests/media.swift -L target/release -lwinpad -o target/media-tests
target/media-tests
swiftc -frontend -parse -target arm64-apple-ios17.0 ios/*.swift ios/Tests/WinPadUITests.swift
