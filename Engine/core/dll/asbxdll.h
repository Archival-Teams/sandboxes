/*
 * Copyright 2004-2020 Sandboxie Holdings, LLC 
 * Copyright 2020-2024 David Xanatos, xanasoft.com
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

//---------------------------------------------------------------------------
// Archival Sandboxes DLL
//---------------------------------------------------------------------------


#ifndef _MY_ASBXDLL_H
#define _MY_ASBXDLL_H


#include "asbxapi.h"


#ifdef __cplusplus
extern "C" {
#endif


#ifndef ASBXDLL_EXPORT
#define ASBXDLL_EXPORT  __declspec(dllexport)
#endif


//---------------------------------------------------------------------------
// Defines
//---------------------------------------------------------------------------

#define USE_MATCH_PATH_EX

#define TokenElevationTypeNone 99

#define ENV_VAR_PFX            L"00000000_" ASBX L"_"
#define DATA_SLOTS 5
#define SESSION_PROCESS L"AsbxSession"
#define ASBX_DLL_HANDLE_PATH_BUFFER_BYTES 8192

typedef struct _PROCESS_DATA {
    ULONG tid;
    ULONG initFlag;
    HANDLE hStartLingerEvent;
    DWORD state;
    DWORD errorCode;
    DWORD checkpoint;
    WCHAR * name;
    WCHAR * EventName;
} PROCESS_DATA;

PROCESS_DATA *my_findProcessData(WCHAR *name,int createNew);

//---------------------------------------------------------------------------
// Functions (DllMain)
//---------------------------------------------------------------------------

ASBXDLL_EXPORT  void AsbxDll_HookInit();

ASBXDLL_EXPORT  void *AsbxDll_Hook(
    const char *SourceFuncName, void *SourceFunc, void *DetourFunc, HMODULE module);

#define ASBXDLL_HOOK(pfx,proc)                  \
    *(ULONG_PTR *)&__sys_##proc = (ULONG_PTR)   \
        AsbxDll_Hook(#proc, proc, pfx##proc, module);   \
    if (! __sys_##proc) return FALSE;

ASBXDLL_EXPORT  void AsbxDll_TraceModule(HMODULE module);

ASBXDLL_EXPORT  void AsbxDll_UnHookModule(HMODULE module);

ASBXDLL_EXPORT  void AsbxDll_DeviceChange(WPARAM wParam, LPARAM lParam);

ASBXDLL_EXPORT  BOOL AsbxDll_QueryFileAttributes(const WCHAR *NtPath, ULONG64 *size, ULONG64 *date, ULONG *attrs);

ASBXDLL_EXPORT  const WCHAR *AsbxDll_GetDrivePath(ULONG DriveIndex);

ASBXDLL_EXPORT  const WCHAR *AsbxDll_GetUserPathEx(WCHAR which);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_TranslateNtToDosPath(WCHAR *path);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_StartAsbxSvc(BOOLEAN retry);

ASBXDLL_EXPORT  const WCHAR *AsbxDll_GetStartError(void);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_SetServiceRegistryValue(
    const WCHAR *name, ULONG type, const void *data, ULONG dataSize);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_GetServiceRegistryValue(
    const WCHAR *name, void *kvpi, ULONG sizeof_kvpi);

ASBXDLL_EXPORT  ULONG AsbxDll_GetLanguage(BOOLEAN *rtl);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_KillOne(ULONG ProcessId);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_KillAll(
    ULONG SessionId, const WCHAR *BoxName);

ASBXDLL_EXPORT  ULONG AsbxDll_GetTokenElevationType(void);

ASBXDLL_EXPORT  WCHAR *AsbxDll_FormatMessage(ULONG code, const WCHAR **ins);

ASBXDLL_EXPORT  WCHAR *AsbxDll_FormatMessage0(ULONG code);

ASBXDLL_EXPORT  WCHAR *AsbxDll_FormatMessage1(ULONG code, const WCHAR *ins1);

ASBXDLL_EXPORT  WCHAR *AsbxDll_FormatMessage2(
    ULONG code, const WCHAR *ins1, const WCHAR *ins2);

ASBXDLL_EXPORT  BOOL AsbxDll_RunSandboxed(
    const WCHAR *box_name, const WCHAR *cmd, const WCHAR *dir,
    ULONG creation_flags, STARTUPINFO *si, PROCESS_INFORMATION *pi);

//---------------------------------------------------------------------------
// Functions (CallSvc)
//---------------------------------------------------------------------------


ASBXDLL_EXPORT  const WCHAR *AsbxDll_PortName(void);

ASBXDLL_EXPORT  struct _MSG_HEADER *AsbxDll_CallServer(
    struct _MSG_HEADER *req);

ASBXDLL_EXPORT  void *AsbxDll_CallServerQueue(
	const WCHAR* queue, void *req, ULONG req_len, ULONG rpl_min_len);

ASBXDLL_EXPORT  void* AsbxDll_AllocMem(ULONG size);

ASBXDLL_EXPORT  void AsbxDll_FreeMem(void *data);

ASBXDLL_EXPORT  ULONG AsbxDll_QueueCreate(
    const WCHAR *QueueName, HANDLE *out_EventHandle);

ASBXDLL_EXPORT  ULONG AsbxDll_QueueGetReq(
    const WCHAR *QueueName, ULONG *out_ClientPid, ULONG *out_ClientTid,
    ULONG *out_RequestId, void **out_DataPtr, ULONG *out_DataLen);

ASBXDLL_EXPORT  ULONG AsbxDll_QueuePutRpl(
    const WCHAR *QueueName, ULONG RequestId, void *DataPtr, ULONG DataLen);

ASBXDLL_EXPORT  ULONG AsbxDll_QueuePutReq(
    const WCHAR *QueueName, void *DataPtr, ULONG DataLen,
    ULONG *out_RequestId, HANDLE *out_EventHandle);

ASBXDLL_EXPORT  ULONG AsbxDll_QueueGetRpl(
    const WCHAR *QueueName, ULONG RequestId,
    void **out_DataPtr, ULONG *out_DataLen);

ASBXDLL_EXPORT  void *AsbxDll_CallProxySvr(
    WCHAR *QueueName, void *req, ULONG req_len, ULONG rpl_min_len, DWORD timeout_sec);

ASBXDLL_EXPORT  ULONG AsbxDll_UpdateConf(
    WCHAR OpCode, const WCHAR *Password, const WCHAR *Section,
    const WCHAR *Setting, const WCHAR *Value);

ASBXDLL_EXPORT  ULONG AsbxDll_QueryConf(
    const WCHAR *Section, const WCHAR *Setting,
    ULONG setting_index, WCHAR *out_buffer, ULONG buffer_len);

//---------------------------------------------------------------------------
// Functions (Other)
//---------------------------------------------------------------------------


ASBXDLL_EXPORT  BOOLEAN AsbxDll_StartCOM(BOOLEAN Async);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_IsOpenCOM(void);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_IsDirectory(const WCHAR *PathW);

ASBXDLL_EXPORT  void *AsbxDll_InitPStore(void);

ASBXDLL_EXPORT  ULONG AsbxDll_GetHandlePath(
    HANDLE FileHandle, WCHAR *OutPath, BOOLEAN *IsBoxedPath);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_RunFromHome(
    const WCHAR *pgmName, const WCHAR *pgmArgs,
    STARTUPINFOW *si, PROCESS_INFORMATION *pi);

ASBXDLL_EXPORT  WCHAR *AsbxDll_AssocQueryCommand(const WCHAR *subj);

ASBXDLL_EXPORT  WCHAR *AsbxDll_AssocQueryProgram(const WCHAR *subj);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_IsBoxedService(HANDLE hService);

ASBXDLL_EXPORT  BOOL AsbxDll_StartBoxedService(
    const WCHAR *ServiceName, BOOLEAN WithAdd);

ASBXDLL_EXPORT  BOOL AsbxDll_CheckProcessLocalSystem(HANDLE ProcessHandle);

ASBXDLL_EXPORT  VOID AsbxDll_SetFakeAdmin(BOOLEAN FakeAdmin);

ASBXDLL_EXPORT  HANDLE AsbxDll_OpenProcess(ACCESS_MASK DesiredAccess, HANDLE idProcess);

ASBXDLL_EXPORT  HRESULT AsbxDll_ComCreateProxy(
    REFIID riid, void *pUnkOuter, void *pChannel, void **ppUnknown);

ASBXDLL_EXPORT  HRESULT AsbxDll_ComCreateStub(
    REFIID riid, void *pUnknown, void **ppStub, void **ppChannel);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_IsOpenClsid(
    REFCLSID rclsid, ULONG clsctx, const WCHAR *BoxName);

ASBXDLL_EXPORT  void AsbxDll_DisableElevationHook(void);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_RegisterDllCallback(void *Callback);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_IsDllSkipHook(const WCHAR* ImageName);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_ExpandAndRunProgram(const WCHAR *Command);


ASBXDLL_EXPORT  ULONG AsbxDll_InjectLow_InitHelper();
ASBXDLL_EXPORT  ULONG AsbxDll_InjectLow_InitSyscalls(BOOLEAN drv_init);
ASBXDLL_EXPORT  ULONG AsbxDll_InjectLow(HANDLE hProcess, ULONG init_flags, BOOLEAN dup_drv_handle);


ASBXDLL_EXPORT  BOOLEAN AsbxDll_MatchImage(const WCHAR* pat_str, const WCHAR* test_str, const WCHAR* BoxName);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_GetStringForStringList(const WCHAR* string, const WCHAR* boxname, const WCHAR* setting, WCHAR* value, ULONG value_size);
ASBXDLL_EXPORT  BOOLEAN AsbxDll_GetStringsForStringList(const WCHAR* string, const WCHAR* boxname, const WCHAR* setting, int pos, WCHAR* value, ULONG value_size);
ASBXDLL_EXPORT  BOOLEAN AsbxDll_CheckStringInList(const WCHAR* string, const WCHAR* boxname, const WCHAR* setting);
ASBXDLL_EXPORT  BOOLEAN AsbxDll_CheckStringInListA(const char* string, const WCHAR* boxname, const WCHAR* setting);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_CheckPatternInList(const WCHAR* string, ULONG length, const WCHAR* boxname, const WCHAR* setting);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_GetSettingsForName(
    const WCHAR* boxname, const WCHAR* name, const WCHAR* setting, WCHAR* value, ULONG value_size, const WCHAR* deftext);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_GetSettingsForName_bool(
    const WCHAR* boxname, const WCHAR* name, const WCHAR* setting, BOOLEAN defval);


ASBXDLL_EXPORT  BOOLEAN AsbxDll_IsReservedFileName(const WCHAR* name);

ASBXDLL_EXPORT  PSECURITY_DESCRIPTOR AsbxDll_GetPublicSD();

ASBXDLL_EXPORT  const WCHAR* AsbxDll_FindArgumentEnd(const WCHAR* arguments);

ASBXDLL_EXPORT  ULONG_PTR AsbxDll_ScmHookSetServiceStatus(VOID* hook);
ASBXDLL_EXPORT  ULONG_PTR AsbxDll_ScmHookStartServiceCtrlDispatcherW(VOID* hook);
ASBXDLL_EXPORT  ULONG_PTR AsbxDll_ScmHookOpenServiceW(VOID* hook);
ASBXDLL_EXPORT  ULONG_PTR AsbxDll_ScmHookCloseServiceHandle(VOID* hook);
ASBXDLL_EXPORT  ULONG_PTR AsbxDll_ScmHookQueryServiceStatusEx(VOID* hook);
ASBXDLL_EXPORT  ULONG_PTR AsbxDll_ScmHookQueryServiceStatus(VOID* hook);
ASBXDLL_EXPORT  ULONG_PTR AsbxDll_ScmHookStartServiceW(VOID* hook);
ASBXDLL_EXPORT  ULONG_PTR AsbxDll_ScmHookControlService(VOID* hook);


#ifdef USE_MATCH_PATH_EX
ASBXDLL_EXPORT ULONG AsbxDll_MatchPathImpl(const WCHAR* path, void* normal_list, void* open_list, void* closed_list, void* write_list, void* read_list);
#else
ASBXDLL_EXPORT ULONG AsbxDll_MatchPathImpl(const WCHAR* path, void* open_list, void* closed_list, void* write_list);
#endif

#define PATH_OPEN_FLAG      0x10
#define PATH_CLOSED_FLAG    0x20
#define PATH_WRITE_FLAG     0x40
#define PATH_READ_FLAG      0x80

#ifdef USE_MATCH_PATH_EX
// for read only paths, handle like open and let the driver deny the write access
#define PATH_IS_OPEN(f)     ((((f) & PATH_OPEN_FLAG) != 0) || PATH_IS_READ(f))
#define PATH_NOT_OPEN(f)    ((((f) & PATH_OPEN_FLAG) == 0) && PATH_NOT_READ(f))
#else
#define PATH_IS_OPEN(f)     (((f) & PATH_OPEN_FLAG) != 0)
#define PATH_NOT_OPEN(f)    (((f) & PATH_OPEN_FLAG) == 0)
#endif

#define PATH_IS_CLOSED(f)   (((f) & PATH_CLOSED_FLAG) != 0)
#define PATH_NOT_CLOSED(f)  (((f) & PATH_CLOSED_FLAG) == 0)

#define PATH_IS_WRITE(f)    (((f) & PATH_WRITE_FLAG) != 0)
#define PATH_NOT_WRITE(f)   (((f) & PATH_WRITE_FLAG) == 0)

#define PATH_IS_READ(f)     (((f) & PATH_READ_FLAG) != 0)
#define PATH_NOT_READ(f)    (((f) & PATH_READ_FLAG) == 0)



ASBXDLL_EXPORT  void DbgPrint(const char* format, ...);
ASBXDLL_EXPORT  void DbgTrace(const char* format, ...);

ASBXDLL_EXPORT  BOOLEAN AsbxDll_DisableCHPE(void);

//---------------------------------------------------------------------------

#ifdef __cplusplus
}
#endif

#endif /* _MY_ASBXDLL_H */
