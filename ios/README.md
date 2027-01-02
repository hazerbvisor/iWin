
# WinPad on iPad

The **Runtime** tab reads an ARM64 Windows EXE as data, runs it through the Rust interpreter off the main actor, and shows its report. By default all programs are interpreted. **Runtime mode** selects Interpreter, AOT, Block interpreter or Hybrid. Open EXE uses Hybrid only when selected, otherwise Interpreter. On iPadOS 17.4–18.x, re-sign the Codemagic IPA with a development profile allowing `get-task-allow`, enable JIT externally with StikDebug and run a trusted ARM64 EXE in Hybrid. Compare with an interpreter run. Exact samples prefer AOT; test native arithmetic with a non-manifest program. Only nonzero JIT calls confirm execution. Denied mappings and unsupported operations fall back to checked interpretation. **Run delay import (Interpreter)** and **Run bound reservation (Interpreter)** always invoke the interpreter, even when the AOT toggle is on. **Run drawing** presents the final 320 × 200 BGRA buffer through MetalKit. The app has no JIT entitlement, guest code signing, Windows desktop or continuous compositor. **Windows media** stages an ISO separately. An ISO is unnecessary for any original sample. **Run linked DLLs** runs the bundled client EXE through the guest DLL linker, using embedded original DLLs and API-set schema. It cannot load host libraries or arbitrary DLLs. **Run DLL startup** tests static guest DLL process-attach in dependency order before the executable entry. **Run TLS startup** tests the original linked guest executable and DLL with static thread-local storage and process-attach callbacks. It does not establish complete Windows TLS or loader support. The delay sample tests a first-call guest DLL import and a cached second call using an embedded original DLL, not a host library. The bound reservation sample tests a reserved guest DLL placement, cached import, and guest header reads.

## ARM64 compiler research

The source includes a limited compile-only ARM64 arithmetic compiler for the three original bundled demos. It emits fixed-register scalar instructions as ordinary data and does not execute them. On the host, `cargo run --locked --offline -- arm64-compile-report` reports the number of lowered instruction sites. The separate iOS runtime reuses this lowering for Hybrid misses. The interpreter, bundled AOT and portable block dispatcher use supported runtime execution. Extended Virtual Addressing and Increased Memory Limit are requested by the Xcode project; effective capabilities depend on legitimate signing and device support.

The Runtime tab also carries a one-shot **Measure JIT memory** button (before JIT is enabled): it reports how much executable memory the StikDebug path grants on this device and whether it stays writable after the debugger detaches. See [docs/jit-probe.md](../docs/jit-probe.md) for the steps and the result table.

## Build and test locally

Run commands from the repository root. The Rust static library is built separately so Xcode needs no shell phases, extra sandbox permissions or downloaded build products. Re-run the preparation step after Rust changes.

- On macOS with full Xcode, a local iPad simulator (17 or later), Python 3 and Rust via rustup, run `scripts/ios-test.sh`. It selects an available iPad, preferring a booted simulator. Optionally pass a simulator UDID. The script builds the matching Rust library and runs the shared WinPad scheme. The UI tests exercise the sample controls across runtime modes (the delay and bound samples remain interpreted) and checks results, including the accessibility marker set after the Metal command completes. A separate UI test selects A and B with different pointer coordinates, checks the execution mode and waits for the actual guest frame. It does not verify physical display colors.
- For a physical iPad, run `scripts/ios-prepare.sh device` on the Mac. Open `ios/WinPad.xcodeproj`, select your team and a unique bundle identifier in Signing & Capabilities, then select the iPad and run WinPad. The placeholder organization is `org.example`. Use a matching unique identifier for the UI test target if running device tests. This checkout contains no signing credentials or profile.
- On Linux or macOS with Swift 5.9+ and Cargo, run `scripts/ios-host-test.sh` to compile the app’s file reader and C bridge against the native Rust library. It compares both modes for six programs and checks interpreter-only delay and bound import, checks all 64,000 BGRA pixels to the drawing formula, compares two replayed input frames between interpreter and AOT, and checks the error paths for malformed, empty and oversized input. This test excludes SwiftUI, Metal, Files permissions, networking, and Apple signing.

## Manual device checks

1. Run **Run hello** and look for `Hello from Windows ARM64!` and exit code 0.
2. Run **Run services** and look for the file, registry, thread and NT success line.
3. Run **Run drawing** and check for a centered amber disk inside a dark band and blue ring. Rotate the device and resize the window. The frame should retain its aspect ratio.
4. Select **AOT** or **Block interpreter**, then use **Open EXE** to choose a copy of `fixtures/hello.exe` from Files. Verify the mode still says **Interpreter**. Try a plain text file as well. The second run should display an error and remove any prior frame.
5. Run **Run linked DLLs** in each execution mode and verify `Guest DLL returned 42.` and exit code 0.
6. Run **Run DLL startup** in each execution mode and verify `DLL process attach: 17 -> 42.` and exit code 0.
7. Run **Run TLS startup** in each execution mode and verify `Static TLS callbacks: 29 + 13 = 42.` and exit code 0.
8. Run **Run delay import (Interpreter)** in all four runtime modes. Verify mode **Interpreter**, `Delay import cached: 42, 43.`, one LoadLibraryA and GetProcAddress call each, and exit code 0.
9. Run **Run bound reservation (Interpreter)** in all four runtime modes. Verify mode **Interpreter**, `Bound reservation cached: 42, 43; guest headers OK.`, one LoadLibraryA and GetProcAddress call each, and exit code 0.
10. In **Windows media**, use the Microsoft SHA-256 matching the selected edition and language. Test import, interruption and resume separately. A stored image does not become a mounted Windows filesystem.

**Input demo** lets you choose A or B and a precise pointer position in a 320 × 200 guest coordinate space. Tap **Run input demo** to start a fresh original guest, replay a limited focus/key/pointer/close sequence, and view the resulting guest-generated frame. It honors the selected runtime mode. The displayed frame is a completed-run result, not an interactive desktop or a persistent guest session.

The current project is intended for development. It does not establish device compatibility, distribution approval, or permission to redistribute third-party software.
