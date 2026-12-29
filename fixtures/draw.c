#include "api.h"
// Paint from a guest window procedure. COLORREF is 0x00BBGGRR.
#define PAINT_RING 0x8001
static LRESULT procedure(HANDLE window, DWORD message, WORDPTR w, LRESULT l) {
    if (message != PAINT_RING) return DefWindowProcW(window,message,w,l);
    if (w != 160 || l != 100) ExitProcess(8);
    HANDLE dc = GetDC(window);
    if (!dc) ExitProcess(1);
    for (int y=0; y<200; ++y) {
        for (int x=0; x<320; ++x) {
            int dx = x-160, dy = y-100;
            unsigned d = dx*dx + dy*dy;
            DWORD color = 0x38200b + (y << 16);
            if (d < 4900) color = 0xffd05a;
            if (d < 3600) color = 0x48200b;
            if (d < 1600) color = 0x52baff;
            if (!SetPixelV(dc, x, y, color)) ExitProcess(2);
        }
    }
    if (!ReleaseDC(window,dc)) ExitProcess(3);
    PostQuitMessage(0);
    return 42;
}
static WNDCLASSW cls = { .proc = procedure, .name = L"WinPad.Guest" };
void start(void) {
    MSG msg;
    cls.instance = GetModuleHandleW(0);
    if (!RegisterClassW(&cls)) ExitProcess(4);
    HANDLE window = CreateWindowExW(0,cls.name,L"Orbit",0x90000000,0,0,320,200,
        0,0,cls.instance,0);
    if (!window || !PostMessageW(window,PAINT_RING,160,100)) ExitProcess(5);
    int rc;
    while ((rc = GetMessageW(&msg,0,0,0)) > 0) {
        LRESULT result = DispatchMessageW(&msg);
        if (msg.message == PAINT_RING && result != 42) ExitProcess(6);
    }
    if (rc < 0 || !DestroyWindow(window)) ExitProcess(7);
    ExitProcess((DWORD)msg.wParam);
}
