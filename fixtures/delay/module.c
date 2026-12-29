#include "../api.h"

__declspec(dllexport) DWORD Answer(DWORD value) {
    return value + 1;
}
