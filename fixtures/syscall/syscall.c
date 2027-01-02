#include "../api.h"

// Original freestanding ARM64 NTDLL syscall-stub fixture. Every Nt* call is
// bound to an immutable `svc #slot; ret` guest stub and answered by the shim.
typedef unsigned long long SIZE_T;
typedef unsigned long long U64;

API long NtAllocateVirtualMemory(HANDLE, void **, U64, SIZE_T *, DWORD, DWORD);
API long NtFreeVirtualMemory(HANDLE, void **, SIZE_T *, DWORD);

#define MEM_COMMIT 0x1000u
#define MEM_RESERVE 0x2000u
#define MEM_RELEASE 0x8000u
#define PAGE_READWRITE 4u
#define PAGE 4096ULL
#define CHECK(expr, code) do { if (!(expr)) ExitProcess(code); } while (0)

void start(void) {
    long long now = 0;
    CHECK(NtQuerySystemTime(&now) == 0 && now > 0, 1);
    HANDLE current = (HANDLE)-1;
    void *base = 0;
    SIZE_T size = 2 * PAGE;
    CHECK(NtAllocateVirtualMemory(current, &base, 0, &size, MEM_RESERVE | MEM_COMMIT,
                                  PAGE_READWRITE) == 0 && base && size == 2 * PAGE, 2);
    volatile DWORD *data = base;
    *data = 41;
    *data += 1;
    CHECK(*data == 42, 3);
    void *release = base;
    SIZE_T zero = 0;
    CHECK(NtFreeVirtualMemory(current, &release, &zero, MEM_RELEASE) == 0 &&
          release == base, 4);
    static const char message[] = "NT syscall stubs: 42.\r\n";
    DWORD written = 0;
    CHECK(WriteFile(GetStdHandle(-11), message, sizeof(message) - 1, &written, 0) &&
          written == sizeof(message) - 1, 5);
    ExitProcess(0);
}
