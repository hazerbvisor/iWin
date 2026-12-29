#include "../api.h"

// Original self-contained popup fixture. Host events enter only through the
// guest message queue; no native windows, host handles or input APIs.
typedef struct { int left, top, right, bottom; } RECT;
typedef struct {
    HANDLE dc;
    int erase;
    RECT paint;
    int restore, inc_update;
    unsigned char reserved[32];
} PAINTSTRUCT;
_Static_assert(sizeof(RECT) == 16, "RECT layout");
_Static_assert(sizeof(PAINTSTRUCT) == 72, "ARM64 PAINTSTRUCT layout");
_Static_assert(__builtin_offsetof(PAINTSTRUCT, paint) == 12, "PAINTSTRUCT rcPaint offset");

API int GetClientRect(HANDLE, RECT *);
API HANDLE GetFocus(void);
API int InvalidateRect(HANDLE, const RECT *, int);
API int ValidateRect(HANDLE, const RECT *);
API HANDLE BeginPaint(HANDLE, PAINTSTRUCT *);
API int EndPaint(HANDLE, const PAINTSTRUCT *);
API DWORD GetCurrentThreadId(void);

#define WM_SETFOCUS 0x0007
#define WM_KILLFOCUS 0x0008
#define WM_PAINT 0x000f
#define WM_CLOSE 0x0010
#define WM_KEYDOWN 0x0100
#define WM_KEYUP 0x0101
#define WM_LBUTTONDOWN 0x0201
#define WM_LBUTTONUP 0x0202
#define CHECK(expr, code) do { if (!(expr)) ExitProcess(code); } while (0)

// COLORREF is 0x00BBGGRR. Interior panel and pointer colors are intentionally
// deterministic and different for key A versus B and pressed versus released.
#define SLATE 0x00504030u
#define AMBER 0x0024C8FFu
#define TEAL 0x00D8C040u
#define BORDER 0x00E0E0E0u
#define PRESSED 0x000000FFu
#define RELEASED 0x0000FF00u

#if defined(INVALID_END) || defined(FOREIGN_DC)
static LRESULT procedure(HANDLE window, DWORD message, WORDPTR w, LRESULT l) {
    return DefWindowProcW(window, message, w, l);
}
#else
static DWORD key;
static int key_down, key_up;
static int pointer_x, pointer_y, pointer_seen, pointer_down, pointer_up;
static int focus_lost, focus_gained;
static int painted_count, painted_key, painted_x, painted_y, painted_up;

static void mark(HANDLE dc, int x, int y, DWORD color) {
    int left = x < 2 ? 0 : x - 2;
    int right = x > 317 ? 320 : x + 3;
    int top = y < 2 ? 0 : y - 2;
    int bottom = y > 197 ? 200 : y + 3;
    for (int yy = top; yy < bottom; ++yy)
        for (int xx = left; xx < right; ++xx)
            CHECK(SetPixelV(dc, xx, yy, color), 30);
}

static void paint(HANDLE window) {
    PAINTSTRUCT ps;
    HANDLE dc = BeginPaint(window, &ps);
    CHECK(dc && ps.dc == dc && ps.paint.left == 0 && ps.paint.top == 0 &&
          ps.paint.right == 320 && ps.paint.bottom == 200, 31);
    // The new service still rejects out-of-client coordinates.
    CHECK(!SetPixelV(dc, 320, 200, BORDER), 32);

    // Clear the old marker before restoring the panel in case it overlapped.
    if (painted_count && painted_x >= 0)
        mark(dc, painted_x, painted_y, 0);
    DWORD color = SLATE;
    if (key == 'A') color = AMBER;
    if (key == 'B') color = TEAL;
    for (int y = 8; y < 58; ++y) {
        for (int x = 8; x < 88; ++x) {
            CHECK(SetPixelV(dc, x, y, color), 33);
        }
    }
    // Separate border loops avoid unsupported conditional-compare opcodes.
    for (int x = 8; x < 88; ++x) {
        CHECK(SetPixelV(dc, x, 8, BORDER), 33);
        CHECK(SetPixelV(dc, x, 57, BORDER), 33);
    }
    for (int y = 9; y < 57; ++y) {
        CHECK(SetPixelV(dc, 8, y, BORDER), 33);
        CHECK(SetPixelV(dc, 87, y, BORDER), 33);
    }
    if (pointer_seen)
        mark(dc, pointer_x, pointer_y, pointer_up ? RELEASED : PRESSED);
    painted_key = (int)key;
    painted_x = pointer_seen ? pointer_x : -1;
    painted_y = pointer_y;
    painted_up = pointer_up;
    ++painted_count;
    CHECK(EndPaint(window, &ps), 34);
}

static LRESULT procedure(HANDLE window, DWORD message, WORDPTR w, LRESULT l) {
    switch (message) {
    case WM_KILLFOCUS:
        CHECK(!GetFocus(), 35);
        focus_lost = 1;
        return 0;
    case WM_SETFOCUS:
        CHECK(GetFocus() == window, 36);
        focus_gained = 1;
        return 0;
    case WM_KEYDOWN:
        CHECK((w == 'A' || w == 'B') && focus_lost && focus_gained, 37);
        key = (DWORD)w;
        key_down = 1;
        key_up = 0;
        CHECK(InvalidateRect(window, 0, 0), 38);
        return 0;
    case WM_KEYUP:
        CHECK(key_down && w == key, 39);
        key_up = 1;
        return 0;
    case WM_LBUTTONDOWN:
    case WM_LBUTTONUP: {
        int x = (int)((WORDPTR)l & 0xffff);
        int y = (int)(((WORDPTR)l >> 16) & 0xffff);
        CHECK(x >= 0 && x < 320 && y >= 0 && y < 200, 40);
        if (message == WM_LBUTTONDOWN) {
            CHECK(key_up, 41);
            pointer_seen = pointer_down = 1;
            pointer_up = 0;
            pointer_x = x;
            pointer_y = y;
        } else {
            CHECK(pointer_down && pointer_x == x && pointer_y == y, 42);
            pointer_up = 1;
        }
        CHECK(InvalidateRect(window, 0, 0), 43);
        return 0;
    }
    case WM_PAINT:
        paint(window);
        return 42; // DispatchMessageW returns the WNDPROC's actual result.
    case WM_CLOSE:
        CHECK(focus_lost && focus_gained && key_down && key_up && pointer_down && pointer_up, 44);
        CHECK(painted_count >= 2 && painted_key == (int)key && painted_x == pointer_x &&
              painted_y == pointer_y && painted_up, 45);
        CHECK(DestroyWindow(window), 46);
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(window, message, w, l);
    }
}
#endif

static WNDCLASSW cls = {.proc = procedure, .name = L"WinPad.Interactive"};

static HANDLE open_window(void) {
    cls.instance = GetModuleHandleW(0);
    CHECK(cls.instance && RegisterClassW(&cls), 10);
    HANDLE window = CreateWindowExW(0, cls.name, L"WinPad interactive", 0x90000000,
                                    0, 0, 320, 200, 0, 0, cls.instance, 0);
    CHECK(window && GetFocus() == window, 11);
    RECT rect;
    CHECK(GetClientRect(window, &rect) && rect.left == 0 && rect.top == 0 &&
          rect.right == 320 && rect.bottom == 200, 12);
    return window;
}

#if defined(INVALID_END)
void start(void) {
    HANDLE window = open_window();
    PAINTSTRUCT ps;
    // No BeginPaint transaction exists; the DC token is not owned.
    ps.dc = 0;
    EndPaint(window, &ps);
    ExitProcess(91);
}
#elif defined(FOREIGN_DC)
static DWORD foreign(void *arg) {
    // The DC belongs to the window's creator thread, never transferable.
    return SetPixelV((HANDLE)arg, 10, 10, AMBER) ? 51 : 0;
}
void start(void) {
    HANDLE window = open_window();
    HANDLE dc = GetDC(window);
    CHECK(dc, 92);
    HANDLE thread = CreateThread(0, 0, foreign, dc, 0, 0);
    CHECK(thread && WaitForSingleObject(thread, (DWORD)-1) == 0, 93);
    DWORD code = 0;
    CHECK(GetExitCodeThread(thread, &code) && code == 0 && CloseHandle(thread), 94);
    // Foreign write at (10,10) must not appear. Root-owned DC can still draw a
    // legitimate reference pixel at (11,11), then release and destroy.
    CHECK(SetPixelV(dc, 11, 11, TEAL) && ReleaseDC(window, dc) &&
          DestroyWindow(window), 95);
    ExitProcess(0);
}
#else
void start(void) {
    HANDLE window = open_window();
    // No synthetic automatic startup paint: explicitly invalidate. Duplicate
    // invalidation coalesces and ValidateRect cancels the first dirty region.
    CHECK(InvalidateRect(window, 0, 0) && InvalidateRect(window, 0, 0) &&
          ValidateRect(window, 0) &&
          InvalidateRect(window, 0, 0) && InvalidateRect(window, 0, 0), 13);

    MSG msg;
    int result;
    while ((result = GetMessageW(&msg, 0, 0, 0)) > 0) {
        LRESULT dispatched = DispatchMessageW(&msg);
        if (msg.message == WM_PAINT)
            CHECK(dispatched == 42, 14);
    }
    CHECK(result == 0 && msg.message == 0x12 && msg.wParam == 0, 15);

    static const char message[] = "Interactive popup: paint, focus, key, pointer and close.\r\n";
    DWORD written;
    CHECK(WriteFile(GetStdHandle(-11), message, sizeof(message)-1, &written, 0), 16);
    ExitProcess(0);
}
#endif
