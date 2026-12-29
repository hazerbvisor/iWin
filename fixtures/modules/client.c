#include "../api.h"
API DWORD Answer(DWORD value);
void start(void) {
    // The API contract forwards to wp-core, which calls back into Kernel32.
    DWORD value = Answer(41);
    if (value != 42) ExitProcess(19);
    static const char message[] = "Guest DLL returned 42.\r\n";
    DWORD written;
    if (!WriteFile(GetStdHandle(-11),message,sizeof(message)-1,&written,0)) ExitProcess(21);
    ExitProcess(0);
}
