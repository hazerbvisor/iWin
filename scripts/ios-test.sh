#!/bin/sh
# Build, launch and exercise the app on a local iPad simulator.
set -eu
cd "$(dirname "$0")/.."
udid=${1:-}
if [ -z "$udid" ]; then
    udid=$(xcrun simctl list devices available -j | python3 -c '
import json, sys
choices = []
for runtime, devices in json.load(sys.stdin)["devices"].items():
    if ".iOS-" not in runtime:
        continue
    version = tuple(map(int, runtime.split(".iOS-")[-1].split("-")))
    for device in devices:
        if version >= (17,) and "iPad" in device.get("deviceTypeIdentifier", ""):
            choices.append((device["state"] == "Booted", version, device["udid"]))
if not choices:
    sys.exit("Install an iPadOS 17 or newer simulator or supply its UDID.")
print(max(choices)[2])')
fi
scripts/ios-prepare.sh simulator
xcodebuild -project ios/WinPad.xcodeproj -scheme WinPad -configuration Debug \
    -destination "platform=iOS Simulator,id=$udid" \
    -derivedDataPath target/DerivedData test
