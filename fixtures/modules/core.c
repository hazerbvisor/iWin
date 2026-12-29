#include "../api.h"
API DWORD GetCurrentThreadId(void);
static DWORD offset = 0;
static DWORD *volatile pointer = &offset; // Force DIR64 even when rebased.
__declspec(dllexport) DWORD Compute(DWORD value) {
    return value + GetCurrentThreadId() + *pointer;
}
