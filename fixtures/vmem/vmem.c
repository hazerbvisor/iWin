#include "../api.h"

// Original freestanding ARM64 virtual-memory API fixture; no executable pages.
typedef unsigned long long SIZE_T;
typedef unsigned long long U64;
typedef struct {
    void *BaseAddress;
    void *AllocationBase;
    DWORD AllocationProtect;
    unsigned short PartitionId;
    unsigned short Padding;
    SIZE_T RegionSize;
    DWORD State;
    DWORD Protect;
    DWORD Type;
    DWORD Padding2;
} MBI;
_Static_assert(sizeof(MBI) == 48, "ARM64 MBI size");
_Static_assert(__builtin_offsetof(MBI, RegionSize) == 24, "ARM64 MBI RegionSize");

API void *VirtualAlloc(void *, SIZE_T, DWORD, DWORD);
API int VirtualFree(void *, SIZE_T, DWORD);
API int VirtualProtect(void *, SIZE_T, DWORD, DWORD *);
API SIZE_T VirtualQuery(const void *, MBI *, SIZE_T);

#define MEM_COMMIT 0x1000u
#define MEM_RESERVE 0x2000u
#define MEM_DECOMMIT 0x4000u
#define MEM_RELEASE 0x8000u
#define MEM_FREE 0x10000u
#define MEM_PRIVATE 0x20000u
#define PAGE_NOACCESS 1u
#define PAGE_READONLY 2u
#define PAGE_READWRITE 4u
#define PAGE_EXECUTE_READWRITE 0x40u
#define PAGE_GUARD 0x100u
#define PAGE 4096ULL
#define GRANULARITY 65536ULL
#define ARENA 0x700000000000ULL
#define RESERVE_CAP (64ULL << 20)
#define COMMIT_CAP (16ULL << 20)
#define CHECK(expr, code) do { if (!(expr)) ExitProcess(code); } while (0)

#if defined(NT_ROOT)
API HANDLE GetCurrentProcess(void);
API long NtAllocateVirtualMemory(HANDLE, void **, U64, SIZE_T *, DWORD, DWORD);
API long NtFreeVirtualMemory(HANDLE, void **, SIZE_T *, DWORD);

void start(void) {
    HANDLE current = GetCurrentProcess();
    CHECK(current == (HANDLE)-1, 110);
    SetLastError(77);
    void *base = 0;
    SIZE_T size = 2 * PAGE + 3;
    CHECK(NtAllocateVirtualMemory(current, &base, 0, &size, MEM_RESERVE, PAGE_READWRITE) == 0 &&
          base && size == 3 * PAGE && ((U64)base & (GRANULARITY - 1)) == 0, 111);
    CHECK(GetLastError() == 77, 112);
    void *commit = (unsigned char *)base + PAGE + 9;
    SIZE_T cs = 1;
    CHECK(NtAllocateVirtualMemory(current, &commit, 0, &cs, MEM_COMMIT, PAGE_READWRITE) == 0 &&
          commit == (unsigned char *)base + PAGE && cs == PAGE, 113);
    volatile DWORD *data = commit;
    CHECK(*data == 0, 114);
    *data = 23;
    void *release = commit;
    SIZE_T rs = PAGE;
    CHECK(NtFreeVirtualMemory(current, &release, &rs, MEM_DECOMMIT) == 0 &&
          release == commit && rs == PAGE, 115);
    CHECK(NtAllocateVirtualMemory(current, &commit, 0, &cs, MEM_COMMIT, PAGE_READWRITE) == 0 &&
          *data == 0, 116);
    void *wrong = (void *)0x10000;
    SIZE_T ws = PAGE;
    CHECK((DWORD)NtAllocateVirtualMemory(current, &wrong, 0, &ws, MEM_RESERVE, PAGE_READWRITE) == 0xc0000018 &&
          wrong == (void *)0x10000 && ws == PAGE, 117);
    void *empty = 0;
    SIZE_T es = 0;
    CHECK((DWORD)NtAllocateVirtualMemory(current, &empty, 0, &es, MEM_RESERVE, PAGE_READWRITE) == 0xc000000d &&
          !empty && !es, 118);
    release = commit;
    rs = 0;
    CHECK((DWORD)NtFreeVirtualMemory(current, &release, &rs, MEM_RELEASE) == 0xc00000a0 &&
          release == commit && rs == 0, 119);
    release = base;
    rs = 0;
    CHECK(NtFreeVirtualMemory(current, &release, &rs, MEM_RELEASE) == 0 &&
          release == base && rs == 3 * PAGE, 120);
    CHECK(GetLastError() == 77, 121);
    static const char message[] = "NT virtual memory: current process, rounded spans, NTSTATUS.\r\n";
    DWORD written;
    CHECK(WriteFile(GetStdHandle(-11), message, sizeof(message)-1, &written, 0), 122);
    ExitProcess(0);
}
#elif defined(SHARED)
static DWORD worker(void *arg) {
    volatile DWORD *p = (volatile DWORD *)arg;
    if (*p != 100)
        return 84;
    *p = 177;
    return 42;
}
void start(void) {
    void *base = VirtualAlloc(0, 2 * PAGE, MEM_RESERVE, PAGE_READWRITE);
    CHECK(base, 81);
    volatile DWORD *data = VirtualAlloc(base, PAGE, MEM_COMMIT, PAGE_READWRITE);
    CHECK(data == base && *data == 0, 82);
    *data = 100;
    HANDLE thread = CreateThread(0, 0, worker, (void *)data, 0, 0);
    CHECK(thread && WaitForSingleObject(thread, (DWORD)-1) == 0, 83);
    DWORD code = 0;
    CHECK(GetExitCodeThread(thread, &code) && code == 42 && *data == 177, 85);
    CHECK(CloseHandle(thread), 86);
    // Deliberately retain this allocation until process exit. The outcome
    // reports the exact unreleased guest reservation and commitment; the
    // next independent run must still receive zero-initialized pages.
    static const char message[] = "Virtual memory: shared worker data and exit accounting.\r\n";
    DWORD written;
    CHECK(WriteFile(GetStdHandle(-11), message, sizeof(message)-1, &written, 0), 87);
    ExitProcess(0);
}
#elif defined(READ_RESERVED)
void start(void) {
    volatile DWORD *p = VirtualAlloc(0, PAGE, MEM_RESERVE, PAGE_READWRITE);
    CHECK(p, 91);
    ExitProcess(*p);
}
#elif defined(READ_DECOMMITTED)
void start(void) {
    volatile DWORD *p = VirtualAlloc(0, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p, 92);
    *p = 7;
    CHECK(VirtualFree((void *)p, PAGE, MEM_DECOMMIT), 93);
    ExitProcess(*p);
}
#elif defined(READ_FREED)
void start(void) {
    volatile DWORD *p = VirtualAlloc(0, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p, 94);
    *p = 7;
    CHECK(VirtualFree((void *)p, 0, MEM_RELEASE), 95);
    ExitProcess(*p);
}
#elif defined(WRITE_RO)
void start(void) {
    volatile DWORD *p = VirtualAlloc(0, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    CHECK(p && VirtualProtect((void *)p, PAGE, PAGE_READONLY, &old), 96);
    *p = 7;
    ExitProcess(97);
}
#elif defined(READ_NOACCESS)
void start(void) {
    volatile DWORD *p = VirtualAlloc(0, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    CHECK(p && VirtualProtect((void *)p, PAGE, PAGE_NOACCESS, &old), 98);
    ExitProcess(*p);
}
#elif defined(REQUEST_EXEC)
void start(void) {
    VirtualAlloc(0, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    ExitProcess(99);
}
#elif defined(REQUEST_GUARD)
void start(void) {
    VirtualAlloc(0, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);
    ExitProcess(100);
}
#else
__declspec(noinline) static void query(const void *addr, const void *base,
                                     const void *allocation, SIZE_T length,
                                     DWORD state, DWORD protection) {
    MBI m;
    CHECK(VirtualQuery(addr, &m, sizeof(m)) == sizeof(m), 10);
    CHECK(m.BaseAddress == base && m.AllocationBase == allocation && m.RegionSize == length, 11);
    CHECK(m.State == state && m.Protect == protection, 12);
    if (state == MEM_FREE)
        CHECK(m.Type == 0 && m.AllocationProtect == 0, 13);
    else
        CHECK(m.Type == MEM_PRIVATE && m.AllocationProtect == PAGE_READWRITE, 14);
}

void start(void) {
    unsigned char *base = VirtualAlloc(0, 3 * PAGE, MEM_RESERVE, PAGE_READWRITE);
    CHECK(base && ((U64)base & (GRANULARITY - 1)) == 0 &&
          (U64)base >= ARENA && (U64)base < ARENA + RESERVE_CAP, 15);
    query(base, base, base, 3 * PAGE, MEM_RESERVE, 0);
    // Non-null commit rounds down the start and rounds the end up.
    unsigned char *second = VirtualAlloc(base + PAGE + 7, PAGE, MEM_COMMIT, PAGE_READWRITE);
    CHECK(second == base + PAGE, 16);
    volatile DWORD *words = (volatile DWORD *)second;
    volatile DWORD *third = (volatile DWORD *)(base + 2 * PAGE);
    CHECK(*words == 0 && *third == 0, 17);
    query(base, base, base, PAGE, MEM_RESERVE, 0);
    query(second, second, base, 2 * PAGE, MEM_COMMIT, PAGE_READWRITE);
    *words = 0x12345678;
    *third = 0x87654321;
    CHECK(VirtualAlloc(second, 2 * PAGE, MEM_COMMIT, PAGE_READWRITE) == second, 18);
    CHECK(*words == 0x12345678 && *third == 0x87654321, 19);

    DWORD old = 0;
    CHECK(VirtualProtect(second + 3, 1, PAGE_READONLY, &old) && old == PAGE_READWRITE, 20);
    query(second, second, base, PAGE, MEM_COMMIT, PAGE_READONLY);
    query((void *)third, (void *)third, base, PAGE, MEM_COMMIT, PAGE_READWRITE);
    CHECK(*words == 0x12345678, 21);
    CHECK(VirtualProtect(second, PAGE, PAGE_READWRITE, &old) && old == PAGE_READONLY, 22);
    *words = 0xabcdef01;
    CHECK(*words == 0xabcdef01, 23);

    CHECK(VirtualFree(second, PAGE, MEM_DECOMMIT), 24);
    query(base, base, base, 2 * PAGE, MEM_RESERVE, 0);
    query((void *)third, (void *)third, base, PAGE, MEM_COMMIT, PAGE_READWRITE);
    CHECK(VirtualAlloc(second, PAGE, MEM_COMMIT, PAGE_READWRITE) == second, 25);
    CHECK(*words == 0 && *third == 0x87654321, 26);
    // Distinct live allocations and allocation-granularity alignment.
    unsigned char *other = VirtualAlloc(0, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(other && other != base && other != second && other != (unsigned char *)third &&
          ((U64)other & (GRANULARITY - 1)) == 0, 27);
    *(volatile DWORD *)other = 77;
    CHECK(*words == 0 && *third == 0x87654321, 28);

    CHECK(!VirtualFree(base, PAGE, MEM_RELEASE) && GetLastError() == 87, 29);
    CHECK(!VirtualFree(second, 0, MEM_RELEASE) && GetLastError() == 487, 30);
    CHECK(!VirtualFree(second, 0, MEM_DECOMMIT) && GetLastError() == 487, 31);
    CHECK(VirtualFree(base, 0, MEM_DECOMMIT), 32);
    query(base, base, base, 3 * PAGE, MEM_RESERVE, 0);
    CHECK(VirtualAlloc(base, 3 * PAGE, MEM_COMMIT, PAGE_READWRITE) == base, 33);
    CHECK(*(volatile DWORD *)base == 0 && *words == 0 && *third == 0 &&
          *(volatile DWORD *)other == 77, 34);
    CHECK(VirtualFree(base, 0, MEM_RELEASE), 35);
    MBI free;
    CHECK(VirtualQuery(base, &free, sizeof(free)) == sizeof(free) &&
          free.State == MEM_FREE && free.Type == 0 && free.Protect == 0 &&
          free.AllocationBase == 0 && free.AllocationProtect == 0 && free.RegionSize >= 3 * PAGE, 36);
    CHECK(VirtualFree(other, 0, MEM_RELEASE), 37);

    // Explicit unsupported values return documented parameter/address errors.
    CHECK(!VirtualAlloc(0, 0, MEM_RESERVE, PAGE_READWRITE) && GetLastError() == 87, 38);
    CHECK(!VirtualAlloc(0, PAGE, 0, PAGE_READWRITE) && GetLastError() == 87, 39);
    CHECK(!VirtualAlloc((void *)0x10000, PAGE, MEM_RESERVE, PAGE_READWRITE) && GetLastError() == 487, 40);

    // Exhaust commit accounting without executing any memory. Release must
    // restore it, and newly allocated pages must start at zero.
    volatile DWORD *large = VirtualAlloc(0, COMMIT_CAP, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(large && *large == 0, 41);
    *large = 1;
    CHECK(!VirtualAlloc(0, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) && GetLastError() == 8, 42);
    CHECK(VirtualFree((void *)large, 0, MEM_RELEASE), 43);
    large = VirtualAlloc(0, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(large && *large == 0 && VirtualFree((void *)large, 0, MEM_RELEASE), 44);

    void *reservation = VirtualAlloc(0, RESERVE_CAP, MEM_RESERVE, PAGE_READWRITE);
    CHECK(reservation, 45);
    CHECK(!VirtualAlloc(0, PAGE, MEM_RESERVE, PAGE_READWRITE) && GetLastError() == 8, 46);
    CHECK(VirtualFree(reservation, 0, MEM_RELEASE), 47);
    reservation = VirtualAlloc(0, PAGE, MEM_RESERVE, PAGE_READWRITE);
    CHECK(reservation && VirtualFree(reservation, 0, MEM_RELEASE), 48);

    static const char message[] = "Virtual memory: reserve, commit, protection, query, zero and release.\r\n";
    DWORD written;
    CHECK(WriteFile(GetStdHandle(-11), message, sizeof(message)-1, &written, 0), 49);
    ExitProcess(0);
}
#endif
