#include "../api.h"

extern const char __ImageBase;
static const char *volatile expected_instance = &__ImageBase;
static volatile DWORD state;
API DWORD DependencyReady(void);

// Static process startup uses a non-null opaque reserved pointer; never dereference it.
int DllMain(void *instance, DWORD reason, void *reserved) {
    if (instance != expected_instance || reason != 1 || reserved == 0 || state != 0)
        return 0;
    // The dependency's DllMain must have run exactly once before ours.
    if (DependencyReady() != 17)
        return 0;
    state = 42;
#ifdef FAIL_ATTACH
    // A false result is a fatal bootstrap failure even if the module has
    // mutated state. The executable's entry point must never run afterward.
    return 0;
#else
    return 1;
#endif
}

__declspec(dllexport) DWORD RootReady(void) {
    return state;
}
