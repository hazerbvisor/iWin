# Original guest window input and paint

This is a bounded extension of WinPad's actual original ARM64 guest
window procedure/message loop. The host may submit a finite typed event
sequence, which the guest sees through GetMessageW and DispatchMessageW.
Actual guest A64 code handles focus, key and pointer messages, paints
using BeginPaint/SetPixelV/EndPaint, handles close, and posts WM_QUIT.
The output is the real guest software framebuffer, not a host drawing
of a Windows screenshot. No native OS window or input handles are
ever exposed, and no host input is synthesized.

Primary semantics: Microsoft [GetMessageW](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getmessagew),
[DispatchMessageW](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-dispatchmessagew),
[WM_PAINT](https://learn.microsoft.com/windows/win32/gdi/wm-paint),
[InvalidateRect](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-invalidaterect),
[ValidateRect](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-validaterect),
[BeginPaint](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-beginpaint),
[EndPaint](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-endpaint),
[PAINTSTRUCT](https://learn.microsoft.com/windows/win32/api/winuser/ns-winuser-paintstruct),
[WM_KEYDOWN](https://learn.microsoft.com/windows/win32/inputdev/wm-keydown),
[WM_KEYUP](https://learn.microsoft.com/windows/win32/inputdev/wm-keyup),
[WM_LBUTTONDOWN](https://learn.microsoft.com/windows/win32/inputdev/wm-lbuttondown),
[WM_LBUTTONUP](https://learn.microsoft.com/windows/win32/inputdev/wm-lbuttonup),
and [GetFocus](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getfocus).

## Supported bounded profile

- One logical visible 320 × 200 popup and one registered class on
  the primary guest thread. One popup lifetime; its handle is never reissued after destruction. No native HWND is created. The existing
  custom posted-message drawing sample retains its original behavior.
  The visible popup starts with logical focus. No automatic
  WM_CREATE/WM_DESTROY/initial WM_PAINT notifications are manufactured.
  The original program explicitly invalidates, handles WM_CLOSE,
  destroys the window, and posts WM_QUIT.
- GetClientRect reports client coordinates. InvalidateRect adds to
  the bounded update region, ValidateRect removes from it; NULL
  rectangle means the full client, and rectangles are clipped to the
  client. Paint is scheduled when posted messages are drained and the
  guest requires the next message. The input list represents successive
  arrivals at otherwise-idle queue boundaries, not an OS message
  scheduling guarantee. The guest uses the actual dispatched WM_PAINT.
- BeginPaint writes the ARM64 72-byte PAINTSTRUCT and acquires a
  paint DC for the active region; EndPaint matches the transaction.
  The paint DC is clipped to the update region. Erase intent is tracked
  but no native GDI brush, WM_ERASEBKGND or automatic visual paint is
  fabricated. Ordinary GetDC/ReleaseDC retains its bounded software
  surface behavior. DC access and SetPixelV verify owner and bounds.
- Host input is a finite list of typed GuestInput values, capped at
  64. Focus transitions, allowed virtual keys and bounded client
  pointer coordinates are checked before guest execution. Key/button
  press/release order is checked and WM_KEYDOWN/UP and
  WM_LBUTTONDOWN/UP parameters follow the bounded event profile.
  The script is delivered only into the guest window queue, never
  to another app or the native OS. WM_PAINT and input dispatch are
  matched to the exact most recently delivered guest MSG buffer and dispatched once. Legacy custom messages retain their existing behavior. Empty exhausted queue cannot
  block a native host thread indefinitely; it explicitly errors.
- The host does not open a persistent Windows GUI session. The
  iPad source uses the existing MetalKit final-frame presentation and
  a user-triggered A/B key choice and 0…319/0…199 coordinate controls.
  Each request runs a fresh original guest with focus loss/gain,
  key down/up, pointer down/up and close, displaying its completed
  framebuffer. A bounded replay, not continuous live keyboard/mouse,
  window manager, Windows desktop or Explorer.

## Run and verify

```sh
cargo run --locked --offline -- input-demo A 140 90
cargo run --locked --offline -- input-demo-aot B 240 130
cargo run --locked --offline --features llvm-jit -- input-demo-jit A 140 90
# Optional new output file for original guest pixels (BGRA, 320x200):
cargo run --locked --offline -- input-demo B 240 130 target/input-b.bgra
```

The original freestanding ARM64 program in `fixtures/input` is
reproducibly compiled by `scripts/input-fixtures.sh`. It verifies
client rect/focus, cancelled/coalesced invalidation, paint transaction,
actual LRESULT return, focus transitions, key press/release, pointer
press/release and validated close. It paints a different color panel
for A versus B, a green marker at the supplied released-coordinate
position, and exits only when the expected events and paint complete.
The test compares every guest framebuffer byte across interpreter,
exact AOT and Linux hybrid JIT, and known test-pixel values that must
differ by input. Invalid coordinates, keys and sequences fail before
execution; additional original fixtures exercise unmatched EndPaint
and foreign-thread drawing. The C ABI tests invalid selectors/buffers
and verifies the returned pixels exactly match the guest frame.

Both measured A(140,90) and B(240,130) replays exit 0 in 172,497
guest steps, 4 matched BeginPaint/EndPaint calls, 11 dispatched
messages, 12 GetMessage calls and 17,103 SetPixelV requests (16,854 native LLVM arithmetic calls in each Linux host hybrid JIT replay). The
actual final 256,000-byte BGRA framebuffer SHA-256 values are:

- A(140,90): 8f9229d7d83f8a519105ef716358ba872a63f50b73260a376508cad6149999d1
- B(240,130): 4cc0ff02432e2f4667fc99a148eefeefb9d1022c870f77fb800876575e1e28cd

The pixel tests check the complete expected buffer and vary key and
pointer independently, not just program stdout.

No Microsoft executable or real Windows desktop is executed. Native
Xcode compilation, signed IPA, actual Metal/iPad presentation and
device interaction are unverified in the current Linux workspace.
