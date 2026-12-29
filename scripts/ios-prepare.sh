#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
case "${1:-device}" in
    device) triple=aarch64-apple-ios ;;
    simulator)
        case "$(uname -m)" in
            arm64) triple=aarch64-apple-ios-sim ;;
            x86_64) triple=x86_64-apple-ios ;;
            *) echo "Unsupported simulator host" >&2; exit 2 ;;
        esac ;;
    *) echo "Usage: $0 [device|simulator]" >&2; exit 2 ;;
esac
rustup target add "$triple"
IPHONEOS_DEPLOYMENT_TARGET=17.0 cargo build --locked --release --lib --target "$triple" --target-dir target
test -s "target/$triple/release/libwinpad.a"
echo "Prepared $triple. Open ios/WinPad.xcodeproj with Xcode."
