#include "../api.h"

// Original freestanding Windows ARM64 test; intentionally no SDK runtime.
typedef unsigned long long U64;
API DWORD GetCurrentThreadId(void);
API __declspec(noreturn) void ExitThread(DWORD);

extern const char __ImageBase;
static const DWORD seed = 17;
volatile DWORD _tls_index;
typedef void (*Callback)(void *, DWORD, void *);

static volatile DWORD done2, done3;
#ifdef MAIN_EXIT
static volatile DWORD main_left, initial_tls_detach;
#endif
static volatile DWORD *done(DWORD id) {
    return id == 2 ? &done2 : &done3;
}

static volatile DWORD *slot(void) {
    U64 teb;
    __asm__("mov %0, x18" : "=r"(teb));
    U64 *vector = *(U64 **)(teb + 0x58);
    U64 addr;
    U64 index = _tls_index;
    __asm__("add %0, %1, %2, lsl #3\nldr %0, [%0]" : "=&r"(addr) : "r"(vector), "r"(index));
    return (volatile DWORD *)addr;
}

#ifdef BUILD_DLL
#define WORK_FIRST 1000
#define WORK_SECOND 2000
#else
#define WORK_FIRST 100
#define WORK_SECOND 200
#endif

static void first(void *instance, DWORD reason, void *reserved) {
    volatile DWORD *p = slot();
    DWORD id = GetCurrentThreadId();
    if (instance != &__ImageBase || reserved)
        return;
#ifdef MAIN_EXIT
    if (reason == 3 && id == 1)
        initial_tls_detach = 1;
#endif
    if ((reason == 1 && id == 1) || (reason == 2 && (id == 2 || id == 3))) {
        if (p[0] == 17 && p[1] == 0)
            p[0] = 29;
    } else if (reason == 3 && (id == 2 || id == 3)) {
        if (p[0] == WORK_FIRST + id && p[1] == WORK_SECOND + id && *done(id) == 0)
            p[0] = 70;
    }
}

static void second(void *instance, DWORD reason, void *reserved) {
    volatile DWORD *p = slot();
    DWORD id = GetCurrentThreadId();
    if (instance != &__ImageBase || reserved)
        return;
#ifdef BAD_NOTIFY
    if (reason == 2) {
        // This nested API is outside the notification service allowlist.
        DWORD written;
        WriteFile((HANDLE)0, "", 0, &written, 0);
    }
#endif
    if ((reason == 1 && id == 1) || (reason == 2 && (id == 2 || id == 3))) {
        if (p[0] == 29 && p[1] == 0)
            p[1] = 13;
    } else if (reason == 3 && (id == 2 || id == 3)) {
        if (p[0] == 70 && p[1] == WORK_SECOND + id && *done(id) == 0) {
            p[1] = 71;
            *done(id) = 1;
        }
    }
    // void callback result cannot turn a notification into a process failure.
    __asm__ volatile("mov w0, #0" ::: "x0");
}

static Callback const callbacks[] = {first, second, 0};
struct TlsDirectory {
    const void *start, *end;
    volatile DWORD *index;
    Callback const *callbacks;
    DWORD zero_fill, characteristics;
};
const struct TlsDirectory _tls_used = {&seed, &seed + 1, &_tls_index, callbacks, 4, 0};

#ifdef BUILD_DLL
int DllMain(void *instance, DWORD reason, void *reserved) {
    volatile DWORD *p = slot();
    DWORD id = GetCurrentThreadId();
    if (instance != &__ImageBase)
        return 0;
    if (reason == 1 && reserved && id == 1 && p[0] == 29 && p[1] == 13) {
        p[0] = 42;
        return 1;
    }
    if (!reserved && (id == 2 || id == 3)) {
        if (reason == 2 && p[0] == 29 && p[1] == 13 && *done(id) == 0)
            p[0] = 42;
        else if (reason == 3 && p[0] == 70 && p[1] == 71 && *done(id) == 1)
            *done(id) = 2;
    }
    // Windows ignores DllMain's BOOL for thread notifications.
    return 0;
}
__declspec(dllexport) DWORD LifecycleMain(void) {
    volatile DWORD *p = slot();
    return p[0] == 42 && p[1] == 13;
}
__declspec(dllexport) DWORD LifecycleWorker(DWORD id) {
    volatile DWORD *p = slot();
    if (id != GetCurrentThreadId() || p[0] != 42 || p[1] != 13)
        return 0;
    p[0] = WORK_FIRST + id;
    p[1] = WORK_SECOND + id;
    return 42 + id;
}
__declspec(dllexport) DWORD LifecycleDone(DWORD id) {
    return *done(id);
}
#else
#ifdef LINK_DLL
API DWORD LifecycleMain(void);
API DWORD LifecycleWorker(DWORD);
API DWORD LifecycleDone(DWORD);
#endif

static DWORD worker(void *arg) {
    volatile DWORD *p = slot();
    DWORD id = GetCurrentThreadId();
    if ((id != 2 && id != 3) || (U64)arg != 0xa0 + id || p[0] != 29 || p[1] != 13)
        ExitThread(70);
#ifdef LINK_DLL
    if (LifecycleWorker(id) != 42 + id || p[0] != 29 || p[1] != 13)
        ExitThread(71);
#endif
    p[0] = WORK_FIRST + id;
    p[1] = WORK_SECOND + id;
#ifdef MAIN_EXIT
    if (!main_left || initial_tls_detach || id != 2)
        ExitThread(84);
    static const char alive[] = "Initial ExitThread preserved its worker.\r\n";
    DWORD written;
    if (!WriteFile(GetStdHandle(-11), alive, sizeof(alive)-1, &written, 0))
        ExitThread(85);
#endif
    if (id == 3)
        ExitThread(103);
    return 102;
}

void start(void) {
    volatile DWORD *p = slot();
    if (GetCurrentThreadId() != 1 || p[0] != 29 || p[1] != 13)
        ExitProcess(72);
#ifdef LINK_DLL
    if (!LifecycleMain() || p[0] != 29 || p[1] != 13)
        ExitProcess(73);
#endif
#ifdef MAIN_EXIT
    DWORD id2 = 0;
    HANDLE a = CreateThread(0, 0, worker, (void *)0xa2, 0, &id2);
    if (!a || id2 != 2)
        ExitProcess(74);
    main_left = 1;
    ExitThread(91);
#else
    DWORD id2 = 0, id3 = 0;
    HANDLE a = CreateThread(0, 0, worker, (void *)0xa2, 0, &id2);
    HANDLE b = CreateThread(0, 0, worker, (void *)0xa3, 0, &id3);
    if (!a || !b || id2 != 2 || id3 != 3)
        ExitProcess(74);
    if (WaitForSingleObject(a, (DWORD)-1) != 0 || done2 != 1)
        ExitProcess(75);
    DWORD code = 0;
    if (!GetExitCodeThread(a, &code) || code != 102)
        ExitProcess(76);
#ifdef LINK_DLL
    if (LifecycleDone(2) != 2)
        ExitProcess(77);
#endif
    if (WaitForSingleObject(b, (DWORD)-1) != 0 || done3 != 1)
        ExitProcess(78);
    if (!GetExitCodeThread(b, &code) || code != 103)
        ExitProcess(79);
#ifdef LINK_DLL
    if (LifecycleDone(3) != 2 || !LifecycleMain())
        ExitProcess(80);
#endif
    if (p[0] != 29 || p[1] != 13 || GetCurrentThreadId() != 1)
        ExitProcess(81);
    if (!CloseHandle(a) || !CloseHandle(b))
        ExitProcess(82);
    static const char message[] = "TLS workers: isolated attach, detach, return and ExitThread.\r\n";
    DWORD written;
    if (!WriteFile(GetStdHandle(-11), message, sizeof(message)-1, &written, 0))
        ExitProcess(83);
    ExitProcess(0);
#endif
}
#endif
