#include "../api.h"

// Original substitute test DLL with no Answer export.
__declspec(dllexport) DWORD Other(DWORD value) {
    return value + 2;
}
