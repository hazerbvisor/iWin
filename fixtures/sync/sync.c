#include "../api.h"

// Original freestanding Windows ARM64 synchronization fixture.
API HANDLE CreateEventW(void *, int, int, const WCHAR *);
API int SetEvent(HANDLE);
API int ResetEvent(HANDLE);
API HANDLE CreateMutexW(void *, int, const WCHAR *);
API int ReleaseMutex(HANDLE);
API DWORD GetCurrentThreadId(void);
API __declspec(noreturn) void ExitThread(DWORD);

#define INFINITE ((DWORD)-1)
#define WAIT_FAILED ((DWORD)-1)
#define WAIT_TIMEOUT 258
#define WAIT_ABANDONED 128
#define CHECK(expr, code) do { if (!(expr)) ExitProcess(code); } while (0)

#if defined(DEADLOCK)
void start(void) {
    HANDLE event = CreateEventW(0, 0, 0, 0);
    CHECK(event, 91);
    WaitForSingleObject(event, INFINITE);
    ExitProcess(92);
}
#elif defined(LONG_WAIT)
void start(void) {
    HANDLE event = CreateEventW(0, 0, 0, 0);
    CHECK(event, 98);
    WaitForSingleObject(event, 1001);
    ExitProcess(99);
}
#elif defined(PENDING_CLOSE)
static DWORD pending(void *arg) {
    return WaitForSingleObject((HANDLE)arg, INFINITE);
}
void start(void) {
    HANDLE event = CreateEventW(0, 0, 0, 0);
    CHECK(event, 93);
    // The cooperative dispatcher schedules this worker at its infinite wait
    // before the parent resumes after CreateThread.
    HANDLE th = CreateThread(0, 0, pending, event, 0, 0);
    CHECK(th, 94);
    CloseHandle(event);
    ExitProcess(95);
}
#elif defined(HANDOFF)
static volatile DWORD acquired;
static DWORD contender(void *arg) {
    HANDLE mutex = (HANDLE)arg;
    if (WaitForSingleObject(mutex, INFINITE) != 0)
        return 61;
    acquired = 1;
    // Yield to the parent while still owning the mutex, so its next wait
    // queues before this worker returns and abandons that ownership.
    if (GetCurrentThreadId() != 2)
        return 62;
    return 81;
}
static DWORD gated(void *arg) {
    return WaitForSingleObject((HANDLE)arg, INFINITE) == 0 ? 82 : 63;
}
void start(void) {
    HANDLE mutex = CreateMutexW(0, 1, 0);
    CHECK(mutex && WaitForSingleObject(mutex, 0) == 0, 64);
    HANDLE worker = CreateThread(0, 0, contender, mutex, 0, 0);
    CHECK(worker && ReleaseMutex(mutex), 65);
    // One recursive ownership count remains: no worker grant yet.
    CHECK(!acquired && WaitForSingleObject(worker, 0) == WAIT_TIMEOUT, 66);
    CHECK(ReleaseMutex(mutex), 67);
    CHECK(WaitForSingleObject(mutex, INFINITE) == WAIT_ABANDONED && acquired, 68);
    DWORD code = 0;
    CHECK(GetExitCodeThread(worker, &code) && code == 81, 69);
    CHECK(ReleaseMutex(mutex) && CloseHandle(worker) && CloseHandle(mutex), 70);

    // A finite wait on an unsignaled thread object times out while both
    // threads are blocked; it can later be waited on normally.
    HANDLE event = CreateEventW(0, 1, 0, 0);
    HANDLE other = CreateThread(0, 0, gated, event, 0, 0);
    CHECK(event && other, 71);
    CHECK(WaitForSingleObject(other, 5) == WAIT_TIMEOUT, 72);
    CHECK(SetEvent(event) && WaitForSingleObject(other, INFINITE) == 0, 73);
    CHECK(GetExitCodeThread(other, &code) && code == 82, 74);
    CHECK(CloseHandle(other) && CloseHandle(event), 75);
    static const char message[] = "Sync: queued ownership and thread timeout.\r\n";
    DWORD written;
    CHECK(WriteFile(GetStdHandle(-11), message, sizeof(message)-1, &written, 0), 76);
    ExitProcess(0);
}
#elif defined(NAMED)
void start(void) {
    static const WCHAR name[] = {'w','p',0};
    CreateEventW(0, 0, 0, name);
    ExitProcess(96);
}
#elif defined(ATTRS)
void start(void) {
    static const DWORD attr = 0;
    CreateMutexW((void *)&attr, 0, 0);
    ExitProcess(97);
}
#else
struct Worker {
    HANDLE event, ready, forbidden_mutex;
    DWORD result;
};
static struct Worker first, second, third, fourth;

static DWORD event_worker(void *arg) {
    const struct Worker *w = (const struct Worker *)arg;
    if (w->forbidden_mutex &&
        (ReleaseMutex(w->forbidden_mutex) || GetLastError() != 288))
        return 90;
    if (!SetEvent(w->ready))
        return 91;
    if (WaitForSingleObject(w->event, INFINITE) != 0)
        return 92;
    // A service trap gives the cooperative dispatcher a chance to run the
    // parent's ResetEvent; however this already-satisfied wait must complete.
    if (!GetCurrentThreadId())
        return 93;
    return w->result;
}

static DWORD abandon_return(void *arg) {
    if (WaitForSingleObject((HANDLE)arg, INFINITE) != 0)
        return 93;
    return 201;
}
static DWORD abandon_exit(void *arg) {
    if (WaitForSingleObject((HANDLE)arg, INFINITE) != 0)
        return 94;
    ExitThread(202);
}

__declspec(noinline) static HANDLE begin(struct Worker *w, HANDLE event, HANDLE mutex, DWORD result) {
    w->event = event;
    w->ready = CreateEventW(0, 1, 0, 0);
    w->forbidden_mutex = mutex;
    w->result = result;
    CHECK(w->ready, 12);
    HANDLE th = CreateThread(0, 0, event_worker, w, 0, 0);
    CHECK(th, 13);
    return th;
}

__declspec(noinline) static void joined(HANDLE th, DWORD expected) {
    DWORD code = 0;
    CHECK(WaitForSingleObject(th, INFINITE) == 0, 14);
    CHECK(GetExitCodeThread(th, &code) && code == expected, 15);
    CHECK(CloseHandle(th), 16);
}

__declspec(noinline) static void abandoned(DWORD (*entry)(void *), DWORD expected) {
    HANDLE m = CreateMutexW(0, 0, 0);
    CHECK(m, 17);
    HANDLE th = CreateThread(0, 0, entry, m, 0, 0);
    CHECK(th, 18);
    joined(th, expected);
    CHECK(WaitForSingleObject(m, 0) == WAIT_ABANDONED, 19);
    // WAIT_ABANDONED grants ownership; recursive wait and both releases
    // must succeed and clear abandonment.
    CHECK(WaitForSingleObject(m, 0) == 0, 20);
    CHECK(ReleaseMutex(m) && ReleaseMutex(m), 21);
    CHECK(WaitForSingleObject(m, 0) == 0 && ReleaseMutex(m), 22);
    CHECK(CloseHandle(m), 23);
}

void start(void) {
    // Basic manual/auto initial state and transitions.
    HANDLE manual = CreateEventW(0, 1, 1, 0);
    HANDLE automatic = CreateEventW(0, 0, 1, 0);
    CHECK(manual && automatic, 24);
    CHECK(WaitForSingleObject(manual, 0) == 0 && WaitForSingleObject(manual, 0) == 0, 25);
    CHECK(ResetEvent(manual) && WaitForSingleObject(manual, 0) == WAIT_TIMEOUT, 26);
    // Finite timeouts are measured by the host clock, but no exact wall time
    // or specific host scheduler timing is asserted.
    CHECK(WaitForSingleObject(manual, 5) == WAIT_TIMEOUT, 27);
    CHECK(WaitForSingleObject(automatic, 0) == 0 && WaitForSingleObject(automatic, 0) == WAIT_TIMEOUT, 28);
    CHECK(SetEvent(automatic) && ResetEvent(automatic) &&
          WaitForSingleObject(automatic, 0) == WAIT_TIMEOUT, 29);

    HANDLE owned = CreateMutexW(0, 1, 0);
    CHECK(owned && WaitForSingleObject(owned, 0) == 0, 30);
    CHECK(ReleaseMutex(owned), 31); // still owned at recursion depth 1
    HANDLE a = begin(&first, automatic, owned, 101);
    HANDLE b = begin(&second, automatic, owned, 102);
    CHECK(WaitForSingleObject(first.ready, INFINITE) == 0, 32);
    CHECK(WaitForSingleObject(second.ready, INFINITE) == 0, 33);
    CHECK(SetEvent(automatic), 34);
    // FIFO registration is a WinPad deterministic scheduling behavior; Windows
    // itself does not guarantee a general FIFO waiter ordering.
    joined(a, 101);
    CHECK(WaitForSingleObject(b, 0) == WAIT_TIMEOUT, 35);
    CHECK(SetEvent(automatic), 36);
    joined(b, 102);
    CHECK(WaitForSingleObject(automatic, 0) == WAIT_TIMEOUT, 37);
    CHECK(ReleaseMutex(owned), 38);
    CHECK(!ReleaseMutex(owned) && GetLastError() == 288, 39);
    CHECK(WaitForSingleObject(owned, 0) == 0 && ReleaseMutex(owned), 40);
    CHECK(CloseHandle(owned), 41);
    CHECK(CloseHandle(first.ready) && CloseHandle(second.ready), 42);

    HANDLE c = begin(&third, manual, 0, 103);
    HANDLE d = begin(&fourth, manual, 0, 104);
    CHECK(WaitForSingleObject(third.ready, INFINITE) == 0, 43);
    CHECK(WaitForSingleObject(fourth.ready, INFINITE) == 0, 44);
    CHECK(SetEvent(manual) && ResetEvent(manual), 45);
    joined(c, 103);
    joined(d, 104);
    CHECK(WaitForSingleObject(manual, 0) == WAIT_TIMEOUT, 46);
    CHECK(CloseHandle(third.ready) && CloseHandle(fourth.ready), 47);

    abandoned(abandon_return, 201);
    abandoned(abandon_exit, 202);

    CHECK(CloseHandle(manual) && CloseHandle(automatic), 48);
    CHECK(WaitForSingleObject(manual, 0) == WAIT_FAILED && GetLastError() == 6, 49);
    CHECK(!SetEvent(automatic) && GetLastError() == 6, 50);
    CHECK(!CloseHandle(manual) && GetLastError() == 6, 51);
    static const char message[] = "Sync: events, recursive and abandoned mutexes, waits.\r\n";
    DWORD written;
    CHECK(WriteFile(GetStdHandle(-11), message, sizeof(message)-1, &written, 0), 52);
    ExitProcess(0);
}
#endif
