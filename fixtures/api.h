// Minimal declarations for our freestanding Windows ARM64 programs.
typedef unsigned int DWORD;
typedef unsigned short WCHAR;
typedef void *HANDLE;
#define API __declspec(dllimport)
#define BAD ((HANDLE)-1)
API __declspec(noreturn) void ExitProcess(DWORD);
API HANDLE GetStdHandle(DWORD);
API int WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
API int ReadFile(HANDLE, void *, DWORD, DWORD *, void *);
API HANDLE CreateFileW(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
API int CloseHandle(HANDLE);
API DWORD GetLastError(void);
API void SetLastError(DWORD);
API HANDLE GetDC(HANDLE);
API int ReleaseDC(HANDLE, HANDLE);
API int SetPixelV(HANDLE, int, int, DWORD);
API long RegSetValueExW(HANDLE, const WCHAR *, DWORD, DWORD, const void *, DWORD);
API long RegQueryValueExW(HANDLE, const WCHAR *, DWORD *, DWORD *, void *, DWORD *);
API HANDLE CreateThread(void *, unsigned long long, DWORD (*)(void *), void *, DWORD, DWORD *);
API DWORD WaitForSingleObject(HANDLE, DWORD);
API int GetExitCodeThread(HANDLE, DWORD *);
API long NtQuerySystemTime(long long *);
typedef long long LRESULT;
typedef unsigned long long WORDPTR;
typedef LRESULT (*WNDPROC)(HANDLE, DWORD, WORDPTR, LRESULT);
typedef struct {
    DWORD style;
    WNDPROC proc;
    int classBytes, windowBytes;
    HANDLE instance, icon, cursor, background;
    const WCHAR *menu, *name;
} WNDCLASSW;
typedef struct {
    HANDLE window;
    DWORD message;
    WORDPTR wParam;
    LRESULT lParam;
    DWORD time;
    int x,y;
    DWORD reserved;
} MSG;
API HANDLE GetModuleHandleW(const WCHAR *);
API unsigned short RegisterClassW(const WNDCLASSW *);
API HANDLE CreateWindowExW(DWORD, const WCHAR *, const WCHAR *, DWORD, int,int,int,int,
    HANDLE,HANDLE,HANDLE,void *);
API int DestroyWindow(HANDLE);
API int PostMessageW(HANDLE,DWORD,WORDPTR,LRESULT);
API int GetMessageW(MSG *, HANDLE, DWORD, DWORD);
API LRESULT DispatchMessageW(const MSG *);
API LRESULT DefWindowProcW(HANDLE, DWORD, WORDPTR, LRESULT);
API void PostQuitMessage(int);
API long CoInitializeEx(void *, DWORD);
API void CoUninitialize(void);
API int CreatePipe(HANDLE *, HANDLE *, void *, DWORD);
