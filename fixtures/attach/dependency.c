#include "../api.h"

// The linker defines __ImageBase at RVA 0 for this DLL. Relocation is also
// tested by this volatile pointer: the guest must see its own mapped base.
extern const char __ImageBase;
static const char *volatile expected_instance = &__ImageBase;
static volatile DWORD state;

// Static process startup uses a non-null opaque reserved pointer; never dereference it.
int DllMain(void *instance, DWORD reason, void *reserved) {
    if (instance != expected_instance || reason != 1 || reserved == 0 || state != 0)
        return 0;
    state = 17;
    return 1;
}

__declspec(dllexport) DWORD DependencyReady(void) {
    return state;
}
