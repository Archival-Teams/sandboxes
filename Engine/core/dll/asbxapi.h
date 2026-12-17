/*
 * Copyright 2004-2020 Sandboxie Holdings, LLC 
 * Copyright 2020 David Xanatos, xanasoft.com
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
// Archival Sandboxes Application Programming Interface
//---------------------------------------------------------------------------


#ifndef _MY_ASBXAPI_H
#define _MY_ASBXAPI_H


#ifdef __cplusplus
extern "C" {
#endif


#ifndef ASBXAPI_EXPORT
#define ASBXAPI_EXPORT  __declspec(dllexport)
#endif


//---------------------------------------------------------------------------
// Archival Sandboxes API Defines
//---------------------------------------------------------------------------


#include "core/drv/api_flags.h"


//---------------------------------------------------------------------------
// Archival Sandboxes API Calls
//---------------------------------------------------------------------------

ASBXAPI_EXPORT
long AsbxApi_Ioctl(ULONG64* parms);

ASBXAPI_EXPORT
LONG AsbxApi_Call(ULONG api_code, LONG arg_num, ...);

ASBXAPI_EXPORT LONG AsbxApi_GetVersion(
    WCHAR *version_string);         // WCHAR [16]

ASBXAPI_EXPORT LONG AsbxApi_GetVersionEx(
    WCHAR* version_string,          // WCHAR [16]
    ULONG* abi_version);

/*ASBXAPI_EXPORT
LONG AsbxApi_GetWork(
    ULONG SessionId,
    void *Buffer,
    ULONG *Length);*/

ASBXAPI_EXPORT 
ULONG AsbxApi_GetMessage(
	ULONG* MessageNum,
	ULONG SessionId,
	ULONG *MessageId,
	ULONG *Pid,
	wchar_t *Buffer,
	ULONG Length);

ASBXAPI_EXPORT LONG AsbxApi_Log(
    ULONG msgid, const WCHAR *format, ...);

ASBXAPI_EXPORT LONG AsbxApi_LogEx(
    ULONG session_id, ULONG msgid, const WCHAR *format, ...);

ASBXAPI_EXPORT LONG AsbxApi_vLogEx(
    ULONG session_id, ULONG msgid, const WCHAR *format, va_list va_args);

ASBXAPI_EXPORT LONG AsbxApi_LogMsgEx(
	ULONG session_id, ULONG msgid, const WCHAR* msg_data, USHORT msg_len);

ASBXAPI_EXPORT LONG AsbxApi_LogMsgExt(
	ULONG session_id, ULONG msgid, const WCHAR** strings);

ASBXAPI_EXPORT
LONG AsbxApi_GetHomePath(
    WCHAR *NtPath, ULONG NtPathMaxLen,
    WCHAR *DosPath, ULONG DosPathMaxLen);



//---------------------------------------------------------------------------


ASBXAPI_EXPORT
LONG AsbxApi_QueryProcess(
    HANDLE ProcessId,
    WCHAR *out_box_name_wchar34,        // WCHAR [BOXNAME_COUNT]
    WCHAR *out_image_name_wchar96,      // WCHAR [96]
    WCHAR *out_sid_wchar96,             // WCHAR [96]
    ULONG *out_session_id);             // ULONG

ASBXAPI_EXPORT
LONG AsbxApi_QueryProcessEx(
    HANDLE ProcessId,
    ULONG image_name_len_in_wchars,
    WCHAR *out_box_name_wchar34,        // WCHAR [BOXNAME_COUNT]
    WCHAR *out_image_name_wcharXXX,     // WCHAR [?]
    WCHAR *out_sid_wchar96,             // WCHAR [96]
    ULONG *out_session_id);             // ULONG

ASBXAPI_EXPORT
LONG AsbxApi_QueryProcessEx2(
    HANDLE ProcessId,
    ULONG image_name_len_in_wchars,
    WCHAR *out_box_name_wchar34,        // WCHAR [BOXNAME_COUNT]
    WCHAR *out_image_name_wcharXXX,     // WCHAR [?]
    WCHAR *out_sid_wchar96,             // WCHAR [96]
    ULONG *out_session_id,              // ULONG
    ULONG64 *out_create_time);          // ULONG64

ASBXAPI_EXPORT
ULONG64 AsbxApi_QueryProcessInfo(
    HANDLE ProcessId,
    ULONG info_type);

ASBXAPI_EXPORT
ULONG64 AsbxApi_QueryProcessInfoEx(
    HANDLE ProcessId,
    ULONG info_type,
    ULONG64 ext_data);

ASBXAPI_EXPORT
LONG AsbxApi_QueryProcessInfoStr(
    HANDLE ProcessId,
    ULONG info_type,
    WCHAR *out_str,
    ULONG *inout_str_len);

ASBXAPI_EXPORT
LONG AsbxApi_QueryBoxPath(
    const WCHAR *box_name,              // WCHAR [BOXNAME_COUNT]
    WCHAR *out_file_path,
    WCHAR *out_key_path,
    WCHAR *out_ipc_path,
    ULONG *inout_file_path_len,
    ULONG *inout_key_path_len,
    ULONG *inout_ipc_path_len);

ASBXAPI_EXPORT
LONG AsbxApi_QueryProcessPath(
    HANDLE ProcessId,
    WCHAR *out_file_path,
    WCHAR *out_key_path,
    WCHAR *out_ipc_path,
    ULONG *inout_file_path_len,
    ULONG *inout_key_path_len,
    ULONG *inout_ipc_path_len);

ASBXAPI_EXPORT
LONG AsbxApi_QueryPathList(
    ULONG path_code,
    ULONG *path_len,
    WCHAR *path_str,
    HANDLE process_id,
    BOOLEAN prepend_level);

ASBXAPI_EXPORT
LONG AsbxApi_EnumProcessEx(
    const WCHAR* box_name,          // WCHAR [BOXNAME_COUNT]
    BOOLEAN all_sessions,
    ULONG which_session,            // -1 for current session
    ULONG* boxed_pids,             // ULONG [512]
    ULONG* boxed_count);

#define AsbxApi_EnumProcess(box_name,boxed_pids) \
    AsbxApi_EnumProcessEx(box_name,FALSE,-1,boxed_pids, NULL)


//---------------------------------------------------------------------------


ASBXAPI_EXPORT
LONG AsbxApi_SessionLeader(
    ULONG session_id,
    HANDLE *ProcessId);

ASBXAPI_EXPORT
LONG AsbxApi_DisableForceProcess(
    ULONG *NewState,
    ULONG *OldState);


//---------------------------------------------------------------------------


ASBXAPI_EXPORT
LONG AsbxApi_MonitorControl(
    ULONG *NewState,
    ULONG *OldState);

ASBXAPI_EXPORT
    LONG AsbxApi_MonitorPut(
    ULONG Type,
    const WCHAR *Name);

ASBXAPI_EXPORT
LONG AsbxApi_MonitorPut2(
    ULONG Type,
    const WCHAR *Name,
    BOOLEAN bCheckObjectExists);

ASBXAPI_EXPORT
    LONG AsbxApi_MonitorPutMsg(
    ULONG Type,
    const WCHAR *Message);

ASBXAPI_EXPORT
LONG AsbxApi_MonitorPut2Ex(
    ULONG Type,
    ULONG NameLen,
    const WCHAR *Name,
    BOOLEAN bCheckObjectExists,
    BOOLEAN bIsMessage);

LONG AsbxApi_MonitorPutApiTrace(const CHAR *Name);

ASBXAPI_EXPORT
LONG AsbxApi_MonitorPutEx(
    ULONG Type,
    ULONG Pid,
    ULONG Tid,
    const WCHAR *Message);          // WCHAR [256]

//ASBXAPI_EXPORT
//LONG AsbxApi_MonitorGet(
//    ULONG *Type,
//    WCHAR *Name);                   // WCHAR [256]

ASBXAPI_EXPORT
LONG AsbxApi_MonitorGetEx(
	ULONG *Type,
    ULONG *Pid,
    ULONG *Tid,
	WCHAR *Name);                   // WCHAR [256]


//---------------------------------------------------------------------------


ASBXAPI_EXPORT
LONG AsbxApi_HookTramp(void *Source, void *Trampoline);


//---------------------------------------------------------------------------


//ASBXAPI_EXPORT
LONG AsbxApi_RenameFile(
    HANDLE FileHandle,
    const WCHAR *TargetDir, const WCHAR *TargetName,
    BOOLEAN ReplaceIfExists);

ASBXAPI_EXPORT
LONG AsbxApi_GetFileName(
    HANDLE FileHandle,
    WCHAR *NameBuf,
    ULONG *NameLen,
    ULONG *ObjType);

//ASBXAPI_EXPORT
LONG AsbxApi_OpenFile(
    HANDLE *FileHandle,
    const WCHAR *Path);

ASBXAPI_EXPORT
LONG AsbxApi_CheckInternetAccess(
    HANDLE ProcessId,
    const WCHAR *DeviceName32,
    BOOLEAN IssueMessage);

ASBXAPI_EXPORT
LONG AsbxApi_GetBlockedDll(
    WCHAR *DllNameBuf,
    ULONG DllNameLen);


//---------------------------------------------------------------------------


//ASBXAPI_EXPORT
LONG AsbxApi_OpenKey(
    HANDLE *KeyHandle,
    const WCHAR *Path);

//ASBXAPI_EXPORT
LONG AsbxApi_SetLowLabelKey(
    const WCHAR *Path);


//---------------------------------------------------------------------------


//ASBXAPI_EXPORT
LONG AsbxApi_CreateDirOrLink(
    const WCHAR *ObjectName, const WCHAR *TargetName);


//---------------------------------------------------------------------------


//ASBXAPI_EXPORT
LONG AsbxApi_DuplicateObject(
    HANDLE *TargetHandle,
    HANDLE OtherProcessHandle,
    HANDLE SourceHandle,
    ACCESS_MASK DesiredAccess,
    ULONG Options);

ASBXAPI_EXPORT
LONG AsbxApi_OpenProcess(
    HANDLE *ProcessHandle,
    HANDLE ProcessId);

//ASBXAPI_EXPORT
LONG AsbxApi_OpenDeviceMap(
    HANDLE *DirectoryHandle);

//ASBXAPI_EXPORT
LONG AsbxApi_QuerySymbolicLink(
    WCHAR *NameBuf,
    ULONG NameLen);

//---------------------------------------------------------------------------

ASBXAPI_EXPORT
LONG AsbxApi_QueryDrvInfo(
    ULONG info_class,
    VOID* info_data,
    ULONG info_size);

//---------------------------------------------------------------------------


ASBXAPI_EXPORT
LONG AsbxApi_ReloadConf(ULONG session_id, ULONG flags);

ASBXAPI_EXPORT
ULONG AsbxApi_UpdateConf(
    ULONG op, 
    const WCHAR *section_name,
    const WCHAR *setting_name, 
    const WCHAR *value_ptr);

ASBXAPI_EXPORT
LONG AsbxApi_QueryConf(
    const WCHAR *section_name,      // WCHAR [66]
    const WCHAR *setting_name,      // WCHAR [66]
    ULONG setting_index,
    WCHAR *out_buffer,
    ULONG buffer_len);

#define AsbxApi_QueryConfAsIs(bx, st, idx, buf, buflen) \
    AsbxApi_QueryConf((bx), (st), ((idx) | CONF_GET_NO_EXPAND), buf, buflen)

ASBXAPI_EXPORT
BOOLEAN AsbxApi_QueryConfBool(
    const WCHAR *section_name,      // WCHAR [66]
    const WCHAR *setting_name,      // WCHAR [66]
    BOOLEAN def);

ASBXAPI_EXPORT
ULONG AsbxApi_QueryConfNumber(
    const WCHAR *section_name,      // WCHAR [66]
    const WCHAR *setting_name,      // WCHAR [66]
    ULONG def);

ASBXAPI_EXPORT
ULONG64 AsbxApi_QueryConfNumber64(
    const WCHAR *section_name,      // WCHAR [66]
    const WCHAR *setting_name,      // WCHAR [66]
    ULONG64 def);

ASBXAPI_EXPORT
LONG AsbxApi_EnumBoxes(
    LONG index,                     // initialize to -1
    WCHAR *box_name);               // WCHAR [BOXNAME_COUNT]

ASBXAPI_EXPORT
LONG AsbxApi_EnumBoxesEx(
    LONG index,                     // initialize to -1
    WCHAR *box_name,                // WCHAR [BOXNAME_COUNT]
    BOOLEAN ignore_hidden);

ASBXAPI_EXPORT
LONG AsbxApi_IsBoxEnabled(
    const WCHAR *box_name);         // WCHAR [BOXNAME_COUNT]

ASBXAPI_EXPORT
LONG AsbxApi_SetUserName(
    const WCHAR *SidString,
    const WCHAR *UserName);


//---------------------------------------------------------------------------


ASBXAPI_EXPORT
LONG AsbxApi_GetUnmountHive(
    WCHAR *path);                   // WCHAR [256]


//---------------------------------------------------------------------------

ASBXAPI_EXPORT
LONG AsbxApi_ProcessExemptionControl(
	HANDLE process_id,
	ULONG action_id,
	ULONG *NewState,
	ULONG *OldState);

//---------------------------------------------------------------------------


ASBXAPI_EXPORT 
void* AsbxDll_GetSysFunction(
    const WCHAR* name);

ASBXAPI_EXPORT 
BOOL AsbxDll_RunStartExe(
    const WCHAR* cmd, 
    const wchar_t* boxname);

#ifdef __cplusplus
}
#endif

#endif /* _MY_ASBXAPI_H */
