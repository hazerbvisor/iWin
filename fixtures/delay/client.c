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

// This helper operates only on the compiler/linker's own original delay
// descriptor and single named import. No native loader or host APIs are used.
answer_fn __delayLoadHelper2(const DelayDescriptor *desc, answer_fn *entry) {
    const unsigned long long base = (unsigned long long)&__ImageBase;
    if (desc->attrs != 1 || (unsigned long long)entry != base + desc->iat)
        ExitProcess(63);
    ++helper_calls;
    HANDLE volatile *volatile module = (HANDLE *)(base + desc->module_handle);
    if (!*module) {
        *module = LoadLibraryA((const char *)(base + desc->name));
        if (!*module)
            ExitProcess(61);
    }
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
    static const char text[] = "Delay import unused.\r\n";
#else
    if (invoke(41) != 42 || invoke(42) != 43 || helper_calls != 1)
        ExitProcess(64);
    static const char text[] = "Delay import cached: 42, 43.\r\n";
#endif
    DWORD written;
    if (!WriteFile(GetStdHandle(-11), text, sizeof(text)-1, &written, 0))
        ExitProcess(65);
    ExitProcess(0);
}
