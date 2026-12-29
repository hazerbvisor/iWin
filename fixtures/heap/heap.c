#include "../api.h"

// Original freestanding Windows ARM64 process-heap test. Heap memory is data,
// never a source of native code or host pointers.
typedef unsigned long long SIZE_T;
typedef unsigned long long U64;

API HANDLE GetProcessHeap(void);
API void *HeapAlloc(HANDLE, DWORD, SIZE_T);
API void *HeapReAlloc(HANDLE, DWORD, void *, SIZE_T);
API int HeapFree(HANDLE, DWORD, void *);
API SIZE_T HeapSize(HANDLE, DWORD, const void *);

#define HEAP_ZERO_MEMORY 8u
#define HEAP_REALLOC_IN_PLACE_ONLY 16u
#define SIZE_FAILED ((SIZE_T)-1)
#define CHECK(expr, code) do { if (!(expr)) ExitProcess(code); } while (0)

#if defined(RETAINED)
void start(void) {
    HANDLE heap = GetProcessHeap();
    volatile U64 *data = HeapAlloc(heap, HEAP_ZERO_MEMORY, 33);
    void *zero = HeapAlloc(heap, HEAP_ZERO_MEMORY, 0);
    CHECK(data && zero && data != zero, 84);
    volatile unsigned char *tail = (volatile unsigned char *)data + 32;
    CHECK(!(data[0] | data[1] | data[2] | data[3] | *tail), 85);
    // Every logical byte becomes nonzero before this run leaves its one
    // retained block. A fresh guest run must still observe a zeroed block.
    data[0] = data[1] = data[2] = data[3] = (U64)-1;
    *tail = 0xff;
    CHECK(HeapFree(heap, 0, zero), 86);
    static const char text[] = "Heap: retained 33 data bytes.\r\n";
    DWORD written;
    CHECK(WriteFile(GetStdHandle(-11), text, sizeof(text)-1, &written, 0), 87);
    ExitProcess(0);
}
#elif defined(STALE)
void start(void) {
    HANDLE heap = GetProcessHeap();
    volatile DWORD *data = HeapAlloc(heap, HEAP_ZERO_MEMORY, 4);
    CHECK(data, 91);
    *data = 7;
    CHECK(HeapFree(heap, 0, (void *)data), 92);
    ExitProcess(*data);
}
#elif defined(ZERO_READ)
void start(void) {
    HANDLE heap = GetProcessHeap();
    volatile unsigned char *data = HeapAlloc(heap, HEAP_ZERO_MEMORY, 0);
    CHECK(data && HeapSize(heap, 0, (void *)data) == 0, 93);
    ExitProcess(*data);
}
#elif defined(OVERWRITE)
void start(void) {
    HANDLE heap = GetProcessHeap();
    volatile unsigned char *data = HeapAlloc(heap, HEAP_ZERO_MEMORY, 5);
    CHECK(data, 94);
    data[5] = 1; // outside logical allocation, even if internal alignment rounds up
    ExitProcess(95);
}
#elif defined(FETCH)
void start(void) {
    HANDLE heap = GetProcessHeap();
    void *data = HeapAlloc(heap, HEAP_ZERO_MEMORY, 16);
    CHECK(data, 96);
    // No code is placed in the zero-filled data allocation. The guest fetch
    // itself must be rejected before decoding any bytes.
    ((void (*)(void))data)();
    ExitProcess(97);
}
#elif defined(BAD_FLAGS)
void start(void) {
    HANDLE heap = GetProcessHeap();
    HeapAlloc(heap, 4, 16); // flag outside the implemented data-heap profile
    ExitProcess(98);
}
#else
struct Shared {
    HANDLE heap;
    volatile DWORD *data;
    void *to_free;
};
static struct Shared shared;

static DWORD worker(void *arg) {
    struct Shared *s = arg;
    if (GetProcessHeap() != s->heap || HeapSize(s->heap, 0, (void *)s->data) != 4 || *s->data != 71)
        return 81;
    SetLastError(88);
    *s->data = 72;
    if (!HeapFree(s->heap, 0, s->to_free) || GetLastError() != 88)
        return 82;
    return 83;
}

void start(void) {
    HANDLE heap = GetProcessHeap();
    CHECK(heap && heap == GetProcessHeap(), 10);
    SetLastError(77);
    unsigned char *zero = HeapAlloc(heap, HEAP_ZERO_MEMORY, 0);
    volatile DWORD *data = HeapAlloc(heap, HEAP_ZERO_MEMORY, 12);
    void *blocker = HeapAlloc(heap, 0, 64);
    CHECK(zero && data && blocker && zero != (unsigned char *)data && blocker != (void *)data &&
          ((U64)zero & 15) == 0 && ((U64)data & 15) == 0 && ((U64)blocker & 15) == 0, 11);
    CHECK(HeapSize(heap, 0, zero) == 0 && HeapSize(heap, 0, (void *)data) == 12 &&
          HeapSize(heap, 0, blocker) == 64, 12);
    CHECK(data[0] == 0 && data[1] == 0 && data[2] == 0, 13);
    data[0] = 0x12345678;
    data[1] = 0x87654321;
    data[2] = 0xabcdef01;

    // A larger growth request cannot fit in the current rounded block.
    CHECK(!HeapReAlloc(heap, HEAP_REALLOC_IN_PLACE_ONLY, (void *)data, 4096), 14);
    CHECK(HeapSize(heap, 0, (void *)data) == 12 && data[0] == 0x12345678 &&
          data[1] == 0x87654321 && data[2] == 0xabcdef01, 15);
    volatile DWORD *moved = HeapReAlloc(heap, HEAP_ZERO_MEMORY, (void *)data, 4096);
    CHECK(moved && moved != data && ((U64)moved & 15) == 0 &&
          HeapSize(heap, 0, (void *)moved) == 4096 && HeapSize(heap, 0, (void *)data) == SIZE_FAILED, 16);
    CHECK(moved[0] == 0x12345678 && moved[1] == 0x87654321 && moved[2] == 0xabcdef01 &&
          moved[3] == 0 && moved[1023] == 0, 17);
    CHECK(HeapSize(heap, 0, blocker) == 64, 18);
    CHECK(!HeapReAlloc(heap, 0, (void *)moved, (16ULL << 20) + 1) &&
          HeapSize(heap, 0, (void *)moved) == 4096 && moved[0] == 0x12345678 &&
          moved[1] == 0x87654321 && GetLastError() == 77, 34);

    // Shrink in place then grow within the rounded capacity. Requested
    // zeroing affects the new suffix rather than overwriting the prefix.
    CHECK(HeapReAlloc(heap, HEAP_REALLOC_IN_PLACE_ONLY, (void *)moved, 8) == (void *)moved, 19);
    CHECK(HeapSize(heap, 0, (void *)moved) == 8 && moved[0] == 0x12345678 &&
          moved[1] == 0x87654321, 20);
    CHECK(HeapReAlloc(heap, HEAP_REALLOC_IN_PLACE_ONLY | HEAP_ZERO_MEMORY,
                      (void *)moved, 12) == (void *)moved, 21);
    CHECK(HeapSize(heap, 0, (void *)moved) == 12 && moved[0] == 0x12345678 &&
          moved[1] == 0x87654321 && moved[2] == 0, 22);

    // Interior, stale and forged handles are invalid inputs, not separate
    // allocations. Alloc/ReAlloc/Size report results directly; Free's local
    // failure policy returns invalid handle/address diagnostics via LastError.
    void *interior = (unsigned char *)moved + 1;
    CHECK(HeapSize(heap, 0, interior) == SIZE_FAILED && GetLastError() == 77 &&
          !HeapFree(heap, 0, interior) && GetLastError() == 87 &&
          !HeapReAlloc(heap, 0, interior, 16) && GetLastError() == 87, 23);
    SetLastError(77);
    CHECK(!HeapAlloc((HANDLE)1, 0, 8) && GetLastError() == 77 &&
          HeapSize((HANDLE)1, 0, (void *)moved) == SIZE_FAILED && GetLastError() == 77 &&
          !HeapFree((HANDLE)1, 0, (void *)moved) && GetLastError() == 6 &&
          !HeapReAlloc((HANDLE)1, 0, (void *)moved, 16) && GetLastError() == 6, 24);
    CHECK(!HeapFree(heap, 0, (void *)data) && GetLastError() == 87 &&
          !HeapReAlloc(heap, 0, (void *)data, 16) && GetLastError() == 87, 25);
    SetLastError(77);
    CHECK(HeapFree(heap, 0, 0) && HeapFree(heap, 0, zero) && HeapFree(heap, 0, blocker) &&
          HeapFree(heap, 0, (void *)moved) && GetLastError() == 77, 26);
    CHECK(HeapSize(heap, 0, zero) == SIZE_FAILED && GetLastError() == 77 &&
          !HeapFree(heap, 0, zero) && GetLastError() == 87, 27);
    SetLastError(77);

    // All guest threads share the same opaque process heap. Only allocation
    // identity matters, not the worker that originally allocated the block.
    shared.heap = heap;
    shared.data = HeapAlloc(heap, HEAP_ZERO_MEMORY, 4);
    shared.to_free = HeapAlloc(heap, 0, 16);
    CHECK(shared.data && shared.to_free, 28);
    *shared.data = 71;
    HANDLE thread = CreateThread(0, 0, worker, &shared, 0, 0);
    DWORD code = 0;
    CHECK(thread && WaitForSingleObject(thread, (DWORD)-1) == 0, 29);
    CHECK(GetExitCodeThread(thread, &code) && code == 83 && CloseHandle(thread), 30);
    CHECK(*shared.data == 72 && HeapSize(heap, 0, shared.to_free) == SIZE_FAILED &&
          GetLastError() == 77, 31);
    CHECK(HeapFree(heap, 0, (void *)shared.data), 32);

    static const char message[] = "Process heap: zero, resize, failure, shared ownership and free.\r\n";
    DWORD written;
    CHECK(WriteFile(GetStdHandle(-11), message, sizeof(message)-1, &written, 0), 33);
    ExitProcess(0);
}
#endif
