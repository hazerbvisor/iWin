#include "../api.h"
// Original freestanding guest test. No SDK runtime or Windows binary inputs.
typedef unsigned long long U64;
extern const char __ImageBase;
static const DWORD seed = 17;
volatile DWORD _tls_index;
typedef void (*Callback)(void *, DWORD, void *);

static volatile DWORD *slot(void) {
    U64 teb;
    __asm__("mov %0, x18" : "=r"(teb));
    U64 *vector = *(U64 **)(teb + 0x58);
    U64 addr;
    U64 index = _tls_index;
    __asm__("add %0, %1, %2, lsl #3\nldr %0, [%0]" : "=&r"(addr) : "r"(vector), "r"(index));
    return (volatile DWORD *)addr;
}
static void first(void *instance, DWORD reason, void *reserved) {
    volatile DWORD *p = slot();
    if (instance == &__ImageBase && reason == 1 && !reserved && p[0] == 17 && p[1] == 0)
        p[0] = 29;
}
static void second(void *instance, DWORD reason, void *reserved) {
    volatile DWORD *p = slot();
    if (instance == &__ImageBase && reason == 1 && !reserved && p[0] == 29 && p[1] == 0)
        p[1] = 13;
    // A TLS callback returns void. Explicit zero in w0 tests that it is
    // not incorrectly interpreted as a failed DllMain BOOL.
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

#if defined(BUILD_DLL)
int DllMain(void *instance, DWORD reason, void *reserved) {
    volatile DWORD *p = slot();
    if (instance != &__ImageBase || reason != 1 || !reserved || p[0] != 29 || p[1] != 13)
        return 0;
    p[0] += p[1];
    return 1;
}
__declspec(dllexport) DWORD TlsReady(void) { return slot()[0]; }
#else
#ifdef LINK_DLL
API DWORD TlsReady(void);
#endif
#ifdef TRY_THREAD
static DWORD worker(void *arg) { return arg != 0; }
#endif
void start(void) {
    volatile DWORD *p = slot();
    if (p[0] != 29 || p[1] != 13) ExitProcess(14);
#ifdef LINK_DLL
    if (TlsReady() != 42 || p[0] != 29) ExitProcess(15);
#endif
#ifdef TRY_THREAD
    CreateThread(0, 0, worker, 0, 0, 0);
#endif
    static const char message[] = "Static TLS callbacks: 29 + 13 = 42.\r\n";
    DWORD n;
    if (!WriteFile(GetStdHandle(-11), message, sizeof(message)-1, &n, 0))
        ExitProcess(16);
    ExitProcess(0);
}
#endif
