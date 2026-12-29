#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo build --release --lib --locked
swiftc -swift-version 5 -import-objc-header ios/WinPad.h \
    ios/Interpreter.swift ios/Tests/HostSmoke.swift \
    -L target/release -lwinpad -o target/ios-host-test
target/ios-host-test
