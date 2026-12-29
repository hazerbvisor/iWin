#include "../api.h"

// Original freestanding ARM64 guest process-environment tests. All paths and
// values are synthetic guest state, unrelated to any host environment.
API WCHAR *GetCommandLineW(void);
API DWORD GetModuleFileNameW(HANDLE, WCHAR *, DWORD);
API DWORD GetCurrentProcessId(void);
API DWORD GetCurrentThreadId(void);
API DWORD GetEnvironmentVariableW(const WCHAR *, WCHAR *, DWORD);
API int SetEnvironmentVariableW(const WCHAR *, const WCHAR *);
API WCHAR *GetEnvironmentStringsW(void);
API int FreeEnvironmentStringsW(WCHAR *);
API DWORD GetCurrentDirectoryW(DWORD, WCHAR *);
API DWORD GetWindowsDirectoryW(WCHAR *, DWORD);
API DWORD GetSystemDirectoryW(WCHAR *, DWORD);

#define CHECK(expr, code) do { if (!(expr)) ExitProcess(code); } while (0)

#if defined(LINKED)
API DWORD Compute(DWORD);
static const WCHAR linked_main[] = L"C:\\WinPad\\environment-linked.exe";
static const WCHAR linked_dll[] = L"C:\\WinPad\\wp-core.dll";

__declspec(noinline) static int linked_eq(const WCHAR *a, const WCHAR *b) {
    while (*a == *b) {
        if (!*a)
            return 1;
        ++a;
        ++b;
    }
    return 0;
}

void start(void) {
    WCHAR buf[64];
    HANDLE root = GetModuleHandleW(0);
    HANDLE dll = GetModuleHandleW(L"WP-CORE.DLL");
    CHECK(root && dll && root != dll, 101);
    WCHAR *line = GetCommandLineW();
    CHECK(line && linked_eq(line, linked_main), 102);
    CHECK(GetModuleFileNameW(0, buf, 64) == sizeof(linked_main)/sizeof(WCHAR)-1 &&
          linked_eq(buf, linked_main), 103);
    CHECK(GetModuleFileNameW(root, buf, 64) == sizeof(linked_main)/sizeof(WCHAR)-1 &&
          linked_eq(buf, linked_main), 104);
    CHECK(GetModuleFileNameW(dll, buf, 64) == sizeof(linked_dll)/sizeof(WCHAR)-1 &&
          linked_eq(buf, linked_dll), 105);
    CHECK(!GetModuleFileNameW((HANDLE)((unsigned long long)dll + 1), buf, 64) &&
          GetLastError() == 6, 106);
    CHECK(Compute(41) == 42, 107);
    static const char message[] = "Linked environment: main and DLL paths; Compute returned 42.\r\n";
    DWORD written;
    CHECK(WriteFile(GetStdHandle(-11), message, sizeof(message)-1, &written, 0), 108);
    ExitProcess(0);
}
#elif defined(WRITE_COMMAND)
void start(void) {
    volatile WCHAR *line = GetCommandLineW();
    CHECK(line, 91);
    line[0] = 'X';
    ExitProcess(92);
}
#elif defined(FETCH_COMMAND)
void start(void) {
    WCHAR *line = GetCommandLineW();
    CHECK(line, 93);
    // No executable payload. This read-only string must never be fetched as
    // guest instructions.
    ((void (*)(void))line)();
    ExitProcess(94);
}
#elif defined(READ_FREED)
void start(void) {
    volatile WCHAR *env = GetEnvironmentStringsW();
    CHECK(env && FreeEnvironmentStringsW((WCHAR *)env), 95);
    ExitProcess(*env);
}
#elif defined(WRITE_SNAPSHOT)
void start(void) {
    volatile WCHAR *env = GetEnvironmentStringsW();
    CHECK(env, 96);
    env[0] = 'X';
    ExitProcess(97);
}
#else
static const WCHAR unicode_value[] = {0x03a9, 0xd83d, 0xde80, 0};
static const WCHAR marker = 0x55aa;
static const WCHAR main_path[] = L"C:\\WinPad\\main.exe";
static const WCHAR k32_path[] = L"C:\\Windows\\System32\\kernel32.dll";

__declspec(noinline) static int wide_eq(const WCHAR *a, const WCHAR *b) {
    while (*a == *b) {
        if (!*a)
            return 1;
        ++a;
        ++b;
    }
    return 0;
}

static DWORD length(const WCHAR *s) {
    const WCHAR *p = s;
    while (*p)
        ++p;
    return (DWORD)(p - s);
}

static WCHAR fold(WCHAR c) {
    if (c >= 'A' && c <= 'Z')
        return c + ('a' - 'A');
    return c;
}

// Compare only the case-insensitive names, regardless of values. The
// returned records are expected to have names followed by '='.
__declspec(noinline) static int key_order(const WCHAR *a, const WCHAR *b) {
    for (;;) {
        WCHAR ca = *a, cb = *b;
        ca = ca == '=' ? 0 : fold(ca);
        cb = cb == '=' ? 0 : fold(cb);
        if (ca != cb)
            return ca < cb ? -1 : 1;
        if (!ca)
            return 0;
        ++a;
        ++b;
    }
}

__declspec(noinline) static const WCHAR *find(const WCHAR *snapshot, const WCHAR *key) {
    while (*snapshot) {
        if (key_order(snapshot, key) == 0) {
            while (*snapshot && *snapshot != '=')
                ++snapshot;
            return *snapshot == '=' ? snapshot + 1 : 0;
        }
        while (*snapshot)
            ++snapshot;
        ++snapshot;
    }
    return 0;
}

__declspec(noinline) static int sorted(const WCHAR *snapshot) {
    const WCHAR *prev = 0;
    while (*snapshot) {
        if (prev && key_order(prev, snapshot) >= 0)
            return 0;
        prev = snapshot;
        while (*snapshot)
            ++snapshot;
        ++snapshot;
    }
    // A nonempty list has a record terminator and final list terminator.
    return prev && snapshot[-1] == 0;
}

__declspec(noinline) static void check_directory(DWORD (*api)(WCHAR *, DWORD),
                                                const WCHAR *expect, DWORD code) {
    WCHAR buf[64];
    DWORD n = length(expect);
    buf[0] = marker;
    CHECK(api(0, 0) == n + 1, code);
    CHECK(api(buf, 1) == n + 1 && buf[0] == marker, code);
    CHECK(api(buf, n + 1) == n && wide_eq(buf, expect), code);
}

static DWORD current_directory(WCHAR *buf, DWORD size) {
    return GetCurrentDirectoryW(size, buf);
}

static DWORD worker(void *arg) {
    WCHAR text[8];
    if (arg != (void *)17 || GetCurrentProcessId() != 1 || GetCurrentThreadId() != 2)
        return 81;
    if (GetEnvironmentVariableW(L"AWIN", text, 8) != 3 ||
        !wide_eq(text, unicode_value))
        return 82;
    if (!SetEnvironmentVariableW(L"Worker", L"shared"))
        return 83;
    return 84;
}

void start(void) {
    WCHAR buf[64];
    CHECK(GetCurrentProcessId() == 1 && GetCurrentThreadId() == 1, 10);
    WCHAR *line = GetCommandLineW();
    CHECK(line && line == GetCommandLineW() && wide_eq(line, main_path), 11);
    DWORD n = length(main_path);
    CHECK(GetModuleFileNameW(0, buf, 64) == n && wide_eq(buf, main_path), 12);
    HANDLE main = GetModuleHandleW(0);
    CHECK(main && GetModuleFileNameW(main, buf, n + 1) == n && wide_eq(buf, main_path), 13);
    SetLastError(77);
    buf[4] = marker;
    CHECK(GetModuleFileNameW(main, buf, 4) == 4 && GetLastError() == 122 &&
          wide_eq(buf, L"C:\\") && buf[4] == marker, 14);
    HANDLE k32 = GetModuleHandleW(L"KeRnEl32.DlL");
    CHECK(k32 && k32 != main &&
          GetModuleFileNameW(k32, buf, 64) == length(k32_path) && wide_eq(buf, k32_path), 15);
    CHECK(GetModuleFileNameW((HANDLE)1, buf, 64) == 0 && GetLastError() == 6, 16);

    check_directory(current_directory, L"C:\\WinPad", 17);
    check_directory(GetWindowsDirectoryW, L"C:\\Windows", 18);
    check_directory(GetSystemDirectoryW, L"C:\\Windows\\System32", 19);
    CHECK(GetEnvironmentVariableW(L"SYSTEMROOT", buf, 64) == length(L"C:\\Windows") &&
          wide_eq(buf, L"C:\\Windows"), 20);
    CHECK(GetEnvironmentVariableW(L"temp", buf, 64) == length(L"C:\\Temp") &&
          wide_eq(buf, L"C:\\Temp"), 21);

    CHECK(SetEnvironmentVariableW(L"aWin", unicode_value) &&
          SetEnvironmentVariableW(L"ZWIN", L"last") &&
          SetEnvironmentVariableW(L"Empty", L""), 22);
    CHECK(GetEnvironmentVariableW(L"AwIn", 0, 0) == 4, 23);
    buf[0] = marker;
    buf[1] = marker;
    CHECK(GetEnvironmentVariableW(L"awin", buf, 2) == 4 &&
          buf[0] == marker && buf[1] == marker, 24);
    CHECK(GetEnvironmentVariableW(L"AWIN", buf, 4) == 3 && wide_eq(buf, unicode_value), 25);
    SetLastError(77);
    buf[0] = marker;
    CHECK(GetEnvironmentVariableW(L"empty", buf, 1) == 0 && buf[0] == 0 && GetLastError() == 0, 26);
    CHECK(GetEnvironmentVariableW(L"does_not_exist", buf, 64) == 0 && GetLastError() == 203, 27);
    CHECK(!SetEnvironmentVariableW(L"bad=name", L"no") && GetLastError() == 87, 28);

    WCHAR *first = GetEnvironmentStringsW();
    CHECK(first && sorted(first), 29);
    const WCHAR *old = find(first, L"AWIN");
    const WCHAR *last = find(first, L"zwin");
    const WCHAR *empty = find(first, L"empty");
    CHECK(old && last && empty && wide_eq(old, unicode_value) && wide_eq(last, L"last") &&
          !*empty && old < last, 30);

    // Updating one variable and deleting another must not mutate an earlier
    // read-only environment snapshot.
    CHECK(SetEnvironmentVariableW(L"Zwin", 0), 31);
    CHECK(!SetEnvironmentVariableW(L"zwin", 0) && GetLastError() == 203, 32);
    CHECK(SetEnvironmentVariableW(L"Empty", L"updated"), 33);
    WCHAR *next = GetEnvironmentStringsW();
    CHECK(next && next != first && sorted(next), 34);
    const WCHAR *updated = find(next, L"empty");
    CHECK(updated && wide_eq(updated, L"updated") && !find(next, L"ZWIN") &&
          wide_eq(last, L"last") && !*empty, 35);
    CHECK(!FreeEnvironmentStringsW(first + 1) && GetLastError() == 487, 36);
    CHECK(FreeEnvironmentStringsW(first) && !FreeEnvironmentStringsW(first) && GetLastError() == 487, 37);
    CHECK(FreeEnvironmentStringsW(next), 38);

    HANDLE thread = CreateThread(0, 0, worker, (void *)17, 0, 0);
    DWORD status = 0;
    CHECK(thread && WaitForSingleObject(thread, (DWORD)-1) == 0 &&
          GetExitCodeThread(thread, &status) && status == 84 && CloseHandle(thread), 39);
    CHECK(GetEnvironmentVariableW(L"WORKER", buf, 64) == 6 && wide_eq(buf, L"shared") &&
          GetCurrentProcessId() == 1 && GetCurrentThreadId() == 1, 40);
    CHECK(SetEnvironmentVariableW(L"AWIN", 0) && SetEnvironmentVariableW(L"empty", 0) &&
          SetEnvironmentVariableW(L"worker", 0), 41);
    CHECK(GetCommandLineW() == line && wide_eq(line, main_path), 42);

    static const char message[] = "Process environment: paths, Unicode, snapshots and threads.\r\n";
    DWORD written;
    CHECK(WriteFile(GetStdHandle(-11), message, sizeof(message)-1, &written, 0), 43);
    ExitProcess(0);
}
#endif
