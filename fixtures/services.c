#include "api.h"
static const char msg[] = "File, registry, thread and NT checks passed.\r\n";
#define HKCU ((HANDLE)(long long)(int)0x80000001)
static DWORD worker(void *p) {
    DWORD data = 42, written;
    if (CoInitializeEx(0,0) != 0) return 1;
    if (!WriteFile(p,&data,sizeof(data),&written,0) || written != 4) return 2;
    if (!CloseHandle(p)) return 3;
    CoUninitialize();
    SetLastError(88);
    return GetLastError();
}
void start(void) {
    DWORD n = 0, data = 0, value = 0, type = 0;
    long long now = 0;
    char text[sizeof(msg)];
    if (NtQuerySystemTime(&now) != 0 || now <= 0) ExitProcess(1);
    HANDLE reader, writer;
    if (CoInitializeEx(0,2) != 0 || CoInitializeEx(0,2) != 1 ||
        (DWORD)CoInitializeEx(0,0) != 0x80010106) ExitProcess(8);
    if (!CreatePipe(&reader,&writer,0,0)) ExitProcess(9);
    SetLastError(77);
    HANDLE t = CreateThread(0,0,worker,writer,0,0);
    if (!t || WaitForSingleObject(t,-1) != 0 || !GetExitCodeThread(t,&n) ||
        n != 88 || GetLastError() != 77 || !CloseHandle(t)) ExitProcess(2);
    if (!ReadFile(reader,&data,4,&n,0) || n != 4 || data != 42 ||
        !CloseHandle(reader)) ExitProcess(10);
    CoUninitialize();
    CoUninitialize();
    if (RegSetValueExW(HKCU,L"WinPad.Test",0,4,&data,4)) ExitProcess(3);
    n = 4;
    if (RegQueryValueExW(HKCU,L"winpad.test",0,&type,&value,&n) ||
        value != 42 || n != 4 || type != 4) ExitProcess(4);
    HANDLE f = CreateFileW(L"C:\\result.txt",0x40000000,0,0,2,0,0);
    if (f == BAD || !WriteFile(f,msg,sizeof(msg)-1,&n,0) || !CloseHandle(f)) ExitProcess(5);
    f = CreateFileW(L"c:\\RESULT.txt",0x80000000,0,0,3,0,0);
    if (f == BAD || !ReadFile(f,text,sizeof(text),&n,0) || n != sizeof(msg)-1 ||
        !CloseHandle(f)) ExitProcess(6);
    if (!WriteFile(GetStdHandle(-11),text,n,&n,0)) ExitProcess(7);
    ExitProcess(0);
}
