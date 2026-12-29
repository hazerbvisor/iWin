#include "api.h"
static const char message[] = "Hello from Windows ARM64!\r\n";
static const char *volatile greeting = message; // force an image base relocation
void start(void) {
    DWORD n;
    HANDLE out = GetStdHandle(-11);
    if (!WriteFile(out, greeting, sizeof(message)-1, &n, 0)) ExitProcess(1);
    ExitProcess(n == sizeof(message)-1 ? 0 : 2);
}
