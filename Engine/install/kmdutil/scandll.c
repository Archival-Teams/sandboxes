/*
 * Copyright 2004-2020 Sandboxie Holdings, LLC 
 *
 * This program is free software: you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation, either version 3 of the License, or
 *   (at your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */


#include "stdafx.h"

#include "common/win32_ntddk.h"
#include "common/defines.h"
#include "common/my_version.h"
#include "core/dll/asbxdll.h"


//---------------------------------------------------------------------------
// Structures and Types
//---------------------------------------------------------------------------


typedef struct _PGM {

    ULONG process_id;
    ULONG session_id;
    WCHAR image[128];
    BOOLEAN skip;

} PGM;


//---------------------------------------------------------------------------
// Functions
//---------------------------------------------------------------------------


static void EnableDebugPriv(void);
static void Kmd_ScanDll_2(ULONG *pids, PGM *pgms);
static ULONG Kmd_HandlePrograms(WCHAR *text, PGM *pgms, BOOLEAN silent);
extern void Kmd_Stop_Host_Injected_Svcs();
extern void Kmd_WriteStdErr(const WCHAR *Text);

//---------------------------------------------------------------------------
// Kmd_ScanDll
//---------------------------------------------------------------------------


_FX void Kmd_ScanDll(BOOLEAN silent)
{
    ULONG *pids;
    PGM *pgms;
    ULONG len;
    ULONG exitcode = -1;

    EnableDebugPriv();

    pids = HeapAlloc(GetProcessHeap(), HEAP_GENERATE_EXCEPTIONS, 262144);
    pgms = HeapAlloc(GetProcessHeap(), HEAP_GENERATE_EXCEPTIONS, 1048576);

    while (exitcode == -1) {

        memzero(pids, 262144);
        memzero(pgms, 1048576);

        if (EnumProcesses(pids, 16384, &len))
            len /= sizeof(ULONG);
        else
            len = 0;

        pids[len] = -1;
        Kmd_ScanDll_2(pids, pgms);

        if (pgms[0].process_id)
            exitcode = Kmd_HandlePrograms((WCHAR *)pids, pgms, silent);
        else
            exitcode = 0;
    }

    HeapFree(GetProcessHeap(), 0, pgms);
    HeapFree(GetProcessHeap(), 0, pids);
    ExitProcess(exitcode);
}


//---------------------------------------------------------------------------
// Kmd_ScanDll_2
//---------------------------------------------------------------------------


_FX void Kmd_ScanDll_2(ULONG *pids, PGM *pgms)
{
    ULONG i, j, z;
    HANDLE hProcess;
    ULONG CurrentProcessId;
    HMODULE *mods;
    ULONG len;
    WCHAR name[64];

    z = 0;
    CurrentProcessId = GetCurrentProcessId();
    mods = HeapAlloc(GetProcessHeap(), HEAP_GENERATE_EXCEPTIONS, 262144);

    for (i = 0; pids[i] != -1; ++i) {

        if (pids[i] == CurrentProcessId || pids[i] <= 8)
            continue;

        hProcess = OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pids[i]);
        if (! hProcess)
            continue;

        j = 0;
#ifdef _WIN64
        if (! j) {
            typedef BOOL (*P_EnumProcessModulesEx)(
                HANDLE hProcess, HMODULE *lphModule, DWORD cb,
                LPDWORD lpcbNeeded, DWORD dwFilterFlag);
            static P_EnumProcessModulesEx pEnumProcessModulesEx = NULL;
            if (! pEnumProcessModulesEx)
                pEnumProcessModulesEx = (P_EnumProcessModulesEx)
                    GetProcAddress(GetModuleHandle(L"psapi.dll"),
                                   "EnumProcessModulesEx");
            if (pEnumProcessModulesEx) {
                j = pEnumProcessModulesEx(
                        hProcess, mods, 262144, &len, LIST_MODULES_ALL);
            }
        }
#endif _WIN64
        if (! j)
            j = EnumProcessModules(hProcess, mods, 262144, &len);

        if (j) {

            len /= sizeof(HMODULE);
            for (j = 0; j < len; ++j) {

                if (GetModuleBaseName(hProcess, mods[j], name, 60)) {

                    if (_wcsicmp(name, SBIEDLL L".dll") == 0) {

                        pgms[z].process_id = pids[i];

                        if (! ProcessIdToSessionId(
                                pgms[z].process_id, &pgms[z].session_id))
                            pgms[z].session_id = 0;

                        if (! GetModuleBaseName(
                                hProcess, mods[0], pgms[z].image, 124)) {
                            pgms[z].image[0] = L'?';
                            pgms[z].image[1] = L'\0';
                        }

                        ++z;
                    }
                }
            }
        }

        CloseHandle(hProcess);
    }

    HeapFree(GetProcessHeap(), 0, mods);
    pgms[z].process_id = 0;
}


//---------------------------------------------------------------------------
// EnableDebugPriv
//---------------------------------------------------------------------------


_FX void EnableDebugPriv(void)
{
    WCHAR priv_space[64];
    TOKEN_PRIVILEGES *privs = (TOKEN_PRIVILEGES *)priv_space;
    HANDLE hToken;

    BOOL b = LookupPrivilegeValue(
                L"", SE_DEBUG_NAME, &privs->Privileges[0].Luid);
    if (b) {

        privs->Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        privs->PrivilegeCount = 1;

        b = OpenProcessToken(
                GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &hToken);
        if (b) {

            b = AdjustTokenPrivileges(hToken, FALSE, privs, 0, NULL, NULL);
            CloseHandle(hToken);
        }
    }
}


//---------------------------------------------------------------------------
// Kmd_HandlePrograms
//---------------------------------------------------------------------------


_FX ULONG Kmd_HandlePrograms(WCHAR *text, PGM *pgms, BOOLEAN silent)
{
    ULONG i;
    BOOL b;

    //
    // collect the programs that have the engine DLL loaded,
    // other than the service itself
    //

    b = FALSE;

    for (i = 0; pgms[i].process_id; ++i) {

        pgms[i].skip = TRUE;

        if (_wcsicmp(pgms[i].image, SBIESVC_EXE) == 0)
            continue;

        pgms[i].skip = FALSE;

        b = TRUE;
    }

    if (! b)
        return 0;

    //
    // there is no user interface to ask for confirmation.  without
    // the silent option, list the programs on standard error and fail,
    // so the caller can close them or rerun with scandll_silent
    //

    if (! silent) {

        for (i = 0; pgms[i].process_id; ++i) {
            if (! pgms[i].skip) {
                swprintf(text, L"%-48.48s  PID %5d  Session %d",
                         pgms[i].image, pgms[i].process_id, pgms[i].session_id);
                Kmd_WriteStdErr(text);
            }
        }

        return 1;
    }

    // We don't want to call TerminateProcess on any host services that have been injected. It will create an event log entry and immediate restart.
    Kmd_Stop_Host_Injected_Svcs();

    for (i = 0; pgms[i].process_id; ++i) {
        if (! pgms[i].skip) {
            HANDLE hProcess = OpenProcess(
                PROCESS_TERMINATE, FALSE, pgms[i].process_id);
            if (hProcess) {
                TerminateProcess(hProcess, 1);
                CloseHandle(hProcess);
            }
        }
    }

    Sleep(1000);
    return -1;
}
