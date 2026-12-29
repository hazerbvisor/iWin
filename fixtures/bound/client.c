#include "../api.h"

API HANDLE LoadLibraryA(const char *);
typedef DWORD (*answer_fn)(DWORD);
API answer_fn GetProcAddress(HANDLE, const char *);
API DWORD Answer(DWORD);

extern const char __ImageBase;
typedef struct {
    DWORD attrs, name, module_handle, iat, lookup, bound, unload, stamp;
} DelayDescriptor;
static volatile DWORD helper_calls;

// This read-only object has a unique marker around the two reserved zero
// slots. The build tool sets the genuine LLD delay descriptor's bound RVA to
// these slots, not to a resolved function address.
static const struct {
    unsigned long long start;
    unsigned long long slots[2];
    unsigned long long end;
} reservation __attribute__((used, aligned(8))) = {
    0x4556424f554e4431ULL, {0, 0}, 0x4556424f554e4432ULL
};

__declspec(noinline) static DWORD read_dword(unsigned long long address) {
    return *(const volatile DWORD *)address;
}

__declspec(noinline) static int check_module_headers(HANDLE module) {
    const unsigned long long base = (unsigned long long)module;
    if (*(const volatile unsigned short *)base != 0x5a4d)
        return 0;
    volatile unsigned long long pe = read_dword(base + 0x3c);
    return pe >= 64 && pe < 4093 && read_dword(base + pe) == 0x4550;
}

// This helper operates only on the compiler/linker's own original delay
// descriptor and single named import. No native loader or host APIs are used.
answer_fn __delayLoadHelper2(const DelayDescriptor *desc, answer_fn *entry) {
    const unsigned long long base = (unsigned long long)&__ImageBase;
    if (desc->attrs != 1 || (unsigned long long)entry != base + desc->iat)
        ExitProcess(63);
    const unsigned long long *volatile bound =
        (const unsigned long long *)(base + desc->bound);
    if (!desc->bound || desc->stamp != 0 || desc->unload != 0 ||
        bound != reservation.slots || bound[0] != 0 || bound[1] != 0)
        ExitProcess(66);
    ++helper_calls;
    HANDLE volatile *volatile module = (HANDLE *)(base + desc->module_handle);
    if (!*module) {
        *module = LoadLibraryA((const char *)(base + desc->name));
        if (!*module)
            ExitProcess(61);
    }
    if (!check_module_headers(*module))
        ExitProcess(67);
    const unsigned long long *volatile names = (const unsigned long long *)(base + desc->lookup);
    const char *name = (const char *)(base + names[0] + 2); // named IMAGE_IMPORT_BY_NAME, skipping hint
    answer_fn proc = GetProcAddress(*module, name);
    if (!proc)
        ExitProcess(62);
    *entry = proc;
    return proc;
}

__declspec(noinline) static DWORD invoke(DWORD value) {
    return Answer(value);
}

#ifdef OPTIONAL
static volatile DWORD use_delayed;
#endif

void start(void) {
#ifdef OPTIONAL
    // The linker retains the delayed import, but this process never calls it.
    if (use_delayed)
        ExitProcess(invoke(0));
    if (helper_calls != 0)
        ExitProcess(64);
    static const char text[] = "Bound reservation unused.\r\n";
#else
    if (invoke(41) != 42 || invoke(42) != 43 || helper_calls != 1)
        ExitProcess(64);
    static const char text[] = "Bound reservation cached: 42, 43; guest headers OK.\r\n";
#endif
    DWORD written;
    if (!WriteFile(GetStdHandle(-11), text, sizeof(text)-1, &written, 0))
        ExitProcess(65);
    ExitProcess(0);
}
