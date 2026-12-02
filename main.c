#include "global.h"
#include "credman.h"

HANDLE hHeap = NULL;
HANDLE StdHandle = NULL;

extern HeapCreate_ pHeapCreate;
extern HeapDestroy_ pHeapDestroy;
extern ExitProcess_ pExitProcess;

static void PrintUsage(LPCWSTR lpAppName)
{
    WCHAR ws_Message[1024];
    DWORD dwCharsWritten = 0;
    DWORD mode = 0;

    ws_Message[0] = L'\0';
    wcscat(ws_Message, L"CredBackup v0.2\n");
    wcscat(ws_Message, L"Backup Windows Credential Manager credentials.\n\n");
    wcscat(ws_Message, L"Usage:\n  ");
    wcscat(ws_Message, lpAppName);
    wcscat(ws_Message, L" [stdout|<file>]\n  ");
    wcscat(ws_Message, lpAppName);
    wcscat(ws_Message, L" -o <file>\n  ");
    wcscat(ws_Message, lpAppName);
    wcscat(ws_Message, L" -h | --help\n\n");
    wcscat(ws_Message, L"Examples:\n  ");
    wcscat(ws_Message, lpAppName);
    wcscat(ws_Message, L" stdout\n  ");
    wcscat(ws_Message, lpAppName);
    wcscat(ws_Message, L" creds.txt\n  ");
    wcscat(ws_Message, lpAppName);
    wcscat(ws_Message, L" -o creds.txt\n");

    if (StdHandle && StdHandle != INVALID_HANDLE_VALUE) {
        if (GetConsoleMode(StdHandle, &mode)) {
            WriteConsoleW(StdHandle, ws_Message, (DWORD)wcslen(ws_Message), &dwCharsWritten, NULL);
        } else {
            int cb = WideCharToMultiByte(CP_UTF8, 0, ws_Message, -1, NULL, 0, NULL, NULL);
            if (cb > 1) {
                char* buf = (char*)LocalAlloc(LMEM_FIXED, (SIZE_T)cb);
                if (buf) {
                    WideCharToMultiByte(CP_UTF8, 0, ws_Message, -1, buf, cb, NULL, NULL);
                    WriteFile(StdHandle, buf, (DWORD)(cb - 1), &dwCharsWritten, NULL);
                    LocalFree(buf);
                }
            }
        }
    }
}

int __cdecl main(void)
{
    LPWSTR* szArglist = NULL;
    LPWSTR lpAppName = L"cred_backup";
    LPWSTR lpSaveTo = NULL;
    int nArgs = 0;
    int i;
    int exitCode = 1;
    BOOL bShowHelp = FALSE;
    BOOL bBadArg = FALSE;

    do {

        szArglist = CommandLineToArgvW(GetCommandLineW(), &nArgs);
        if (!szArglist || nArgs < 1)
            break;

        StdHandle = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!StdHandle || StdHandle == INVALID_HANDLE_VALUE)
            break;

        SetConsoleOutputCP(CP_UTF8);

        lpAppName = szArglist[0];

        for (i = 1; i < nArgs; i++) {
            if (wcscmp(szArglist[i], L"-h") == 0 || wcscmp(szArglist[i], L"--help") == 0 || wcscmp(szArglist[i], L"/?") == 0) {
                bShowHelp = TRUE;
                continue;
            }

            if (wcscmp(szArglist[i], L"-o") == 0 || wcscmp(szArglist[i], L"--output") == 0) {
                if (i + 1 >= nArgs) {
                    bBadArg = TRUE;
                    break;
                }
                lpSaveTo = szArglist[++i];
                continue;
            }

            if (wcscmp(szArglist[i], L"stdout") == 0) {
                lpSaveTo = NULL;
                continue;
            }

            if (szArglist[i][0] == L'-') {
                bBadArg = TRUE;
                break;
            }

            if (lpSaveTo == NULL)
                lpSaveTo = szArglist[i];
            else {
                bBadArg = TRUE;
                break;
            }
        }

        if (bShowHelp || bBadArg || nArgs == 1) {
            PrintUsage(lpAppName);
            exitCode = bBadArg ? 1 : 0;
            break;
        }

        if (lpSaveTo && wcsncmp(lpSaveTo, L"stdout", 6) == 0 && lpSaveTo[6] == L'\0')
            lpSaveTo = NULL;

        if (!bResolveFunctions()) {
            DWORD dwCharsWritten = 0;
            LPCWSTR msg = L"[-] Failed to resolve required functions.\n";
            WriteConsoleW(StdHandle, msg, (DWORD)wcslen(msg), &dwCharsWritten, NULL);
            break;
        }

        hHeap = pHeapCreate(0, 0x10000, 0);
        if (!hHeap) {
            DWORD dwCharsWritten = 0;
            LPCWSTR msg = L"[-] Failed to create heap.\n";
            WriteConsoleW(StdHandle, msg, (DWORD)wcslen(msg), &dwCharsWritten, NULL);
            break;
        }

        exitCode = doBackup(lpSaveTo) == ERROR_SUCCESS ? 0 : 2;

    } while (FALSE);

    if (szArglist)
        LocalFree(szArglist);

    if (hHeap) {
        pHeapDestroy(hHeap);
        hHeap = NULL;
    }

    if (pExitProcess)
        pExitProcess((UINT)exitCode);

    return exitCode;
}
