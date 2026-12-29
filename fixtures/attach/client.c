#include "../api.h"

API DWORD RootReady(void);
API DWORD DependencyReady(void);

void start(void) {
    // Direct and transitive references to the dependency must not initialize
    // it twice. The DLL entry functions retain the markers in guest memory.
    if (RootReady() != 42 || DependencyReady() != 17)
        ExitProcess(31);
    static const char message[] = "DLL process attach: 17 -> 42.\r\n";
    DWORD written;
    if (!WriteFile(GetStdHandle(-11), message, sizeof(message)-1, &written, 0))
        ExitProcess(32);
    ExitProcess(0);
}
