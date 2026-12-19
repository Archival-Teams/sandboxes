/*
 * Copyright 2026 Archival, Inc.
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
#include "ctl.h"

#include <shlobj.h>
#include <stdarg.h>
#include <stdio.h>

static std::mutex Log_Mutex;
static std::wstring Log_Path;
static bool Log_Console = false;

static const ULONG64 Log_MaxSize = 4 * 1024 * 1024;

void Log_Init(bool console)
{
    Log_Console = console;
    if (console) {
        AllocConsole();
    }

    PWSTR local = NULL;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, NULL, &local)) && local) {
        std::wstring dir = std::wstring(local) + L"\\ArchivalSandboxes";
        CreateDirectoryW(dir.c_str(), NULL);
        Log_Path = dir + L"\\AsbxCtl.log";
        CoTaskMemFree(local);
    }
}

void Log(const wchar_t *format, ...)
{
    wchar_t text[2048];
    va_list args;
    va_start(args, format);
    _vsnwprintf_s(text, _countof(text), _TRUNCATE, format, args);
    va_end(args);

    SYSTEMTIME st;
    GetLocalTime(&st);

    wchar_t line[2200];
    _snwprintf_s(line, _countof(line), _TRUNCATE,
        L"%04u-%02u-%02u %02u:%02u:%02u.%03u [%5u] %s\r\n",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
        st.wMilliseconds, GetCurrentThreadId(), text);

    OutputDebugStringW(line);

    std::lock_guard<std::mutex> lock(Log_Mutex);

    if (Log_Console) {
        DWORD written;
        WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), line, (DWORD)wcslen(line), &written, NULL);
    }

    if (Log_Path.empty())
        return;

    WIN32_FILE_ATTRIBUTE_DATA attr;
    if (GetFileAttributesExW(Log_Path.c_str(), GetFileExInfoStandard, &attr)) {
        ULONG64 size = ((ULONG64)attr.nFileSizeHigh << 32) | attr.nFileSizeLow;
        if (size > Log_MaxSize) {
            std::wstring old = Log_Path + L".1";
            MoveFileExW(Log_Path.c_str(), old.c_str(), MOVEFILE_REPLACE_EXISTING);
        }
    }

    HANDLE file = CreateFileW(Log_Path.c_str(), FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file != INVALID_HANDLE_VALUE) {
        std::string utf8 = Utf16ToUtf8(line);
        DWORD written;
        WriteFile(file, utf8.data(), (DWORD)utf8.size(), &written, NULL);
        CloseHandle(file);
    }
}

ULONG Ctl_SessionId()
{
    DWORD session_id = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session_id);
    return session_id;
}

ULONG64 Ctl_NowMs()
{
    return GetTickCount64();
}

ULONG64 Process_CreateTime(HANDLE hProcess)
{
    FILETIME create, exit, kernel, user;
    if (! GetProcessTimes(hProcess, &create, &exit, &kernel, &user))
        return 0;
    return ((ULONG64)create.dwHighDateTime << 32) | create.dwLowDateTime;
}

ULONG64 Process_CreateTimeByPid(ULONG pid)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (! h)
        return 0;
    ULONG64 t = Process_CreateTime(h);
    CloseHandle(h);
    return t;
}

std::wstring Process_ImagePath(HANDLE hProcess)
{
    std::vector<wchar_t> buf(1024);
    for (int attempt = 0; attempt < 3; ++attempt) {
        DWORD len = (DWORD)buf.size();
        if (QueryFullProcessImageNameW(hProcess, 0, buf.data(), &len))
            return std::wstring(buf.data(), len);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER)
            break;
        buf.resize(buf.size() * 4);
    }
    return std::wstring();
}

bool Process_CommandLine(HANDLE hProcess, std::wstring &out)
{
    const PROCESSINFOCLASS ProcessCommandLineInformation_ = (PROCESSINFOCLASS)60;

    ULONG len = 0;
    NTSTATUS status = NtQueryInformationProcess(
        hProcess, ProcessCommandLineInformation_, NULL, 0, &len);
    if (len == 0 || len > 1024 * 1024)
        return false;

    std::vector<BYTE> buf(len);
    status = NtQueryInformationProcess(
        hProcess, ProcessCommandLineInformation_, buf.data(), len, &len);
    if (! NT_SUCCESS(status))
        return false;

    UNICODE_STRING *uni = (UNICODE_STRING *)buf.data();
    if (! uni->Buffer)
        out.clear();
    else
        out.assign(uni->Buffer, uni->Length / sizeof(WCHAR));
    return true;
}

static bool Process_ReadMemory(HANDLE hProcess, ULONG64 address, void *buf, SIZE_T len)
{
    SIZE_T done = 0;
    return ReadProcessMemory(hProcess, (LPCVOID)(ULONG_PTR)address, buf, len, &done)
            && done == len;
}

bool Process_CurrentDirectory(HANDLE hProcess, std::wstring &out)
{
#ifdef _WIN64

    const PROCESSINFOCLASS ProcessWow64Information_ = (PROCESSINFOCLASS)26;

    ULONG_PTR peb32 = 0;
    NTSTATUS status = NtQueryInformationProcess(
        hProcess, ProcessWow64Information_, &peb32, sizeof(peb32), NULL);
    if (! NT_SUCCESS(status))
        return false;

    if (peb32) {
        ULONG params32 = 0;
        if (! Process_ReadMemory(hProcess, peb32 + 0x10, &params32, sizeof(params32)) || ! params32)
            return false;

        struct { USHORT Length; USHORT MaximumLength; ULONG Buffer; } dos32;
        if (! Process_ReadMemory(hProcess, (ULONG64)params32 + 0x24, &dos32, sizeof(dos32)))
            return false;
        if (! dos32.Buffer || dos32.Length == 0 || dos32.Length > 0x8000)
            return false;

        std::vector<WCHAR> text(dos32.Length / sizeof(WCHAR));
        if (! Process_ReadMemory(hProcess, dos32.Buffer, text.data(), dos32.Length))
            return false;
        out.assign(text.data(), text.size());
        return true;
    }

    PROCESS_BASIC_INFORMATION pbi;
    status = NtQueryInformationProcess(
        hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), NULL);
    if (! NT_SUCCESS(status) || ! pbi.PebBaseAddress)
        return false;

    ULONG64 params = 0;
    if (! Process_ReadMemory(hProcess, (ULONG64)(ULONG_PTR)pbi.PebBaseAddress + 0x20, &params, sizeof(params)) || ! params)
        return false;

    struct { USHORT Length; USHORT MaximumLength; ULONG Pad; ULONG64 Buffer; } dos64;
    if (! Process_ReadMemory(hProcess, params + 0x38, &dos64, sizeof(dos64)))
        return false;
    if (! dos64.Buffer || dos64.Length == 0 || dos64.Length > 0x8000)
        return false;

    std::vector<WCHAR> text(dos64.Length / sizeof(WCHAR));
    if (! Process_ReadMemory(hProcess, dos64.Buffer, text.data(), dos64.Length))
        return false;
    out.assign(text.data(), text.size());
    return true;

#else

    BOOL wow64 = FALSE;
    IsWow64Process(GetCurrentProcess(), &wow64);
    BOOL target_wow64 = FALSE;
    IsWow64Process(hProcess, &target_wow64);
    if (wow64 && ! target_wow64)
        return false;

    PROCESS_BASIC_INFORMATION pbi;
    NTSTATUS status = NtQueryInformationProcess(
        hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), NULL);
    if (! NT_SUCCESS(status) || ! pbi.PebBaseAddress)
        return false;

    ULONG params = 0;
    if (! Process_ReadMemory(hProcess, (ULONG64)(ULONG_PTR)pbi.PebBaseAddress + 0x10, &params, sizeof(params)) || ! params)
        return false;

    struct { USHORT Length; USHORT MaximumLength; ULONG Buffer; } dos32;
    if (! Process_ReadMemory(hProcess, (ULONG64)params + 0x24, &dos32, sizeof(dos32)))
        return false;
    if (! dos32.Buffer || dos32.Length == 0 || dos32.Length > 0x8000)
        return false;

    std::vector<WCHAR> text(dos32.Length / sizeof(WCHAR));
    if (! Process_ReadMemory(hProcess, dos32.Buffer, text.data(), dos32.Length))
        return false;
    out.assign(text.data(), text.size());
    return true;

#endif
}

ULONG Process_ParentId(HANDLE hProcess)
{
    PROCESS_BASIC_INFORMATION pbi;
    NTSTATUS status = NtQueryInformationProcess(
        hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), NULL);
    if (! NT_SUCCESS(status))
        return 0;
    return (ULONG)pbi.InheritedFromUniqueProcessId;
}

std::wstring Path_NtToDos(const std::wstring &nt_path)
{
    if (nt_path.compare(0, 4, L"\\??\\") == 0)
        return nt_path.substr(4);

    for (wchar_t letter = L'A'; letter <= L'Z'; ++letter) {
        WCHAR drive[3] = { letter, L':', L'\0' };
        WCHAR device[MAX_PATH];
        if (! QueryDosDeviceW(drive, device, MAX_PATH))
            continue;
        size_t len = wcslen(device);
        if (len && nt_path.size() > len && _wcsnicmp(nt_path.c_str(), device, len) == 0 && nt_path[len] == L'\\')
            return std::wstring(drive) + nt_path.substr(len);
    }
    return nt_path;
}

bool Path_StartsWith(const std::wstring &path, const std::wstring &prefix)
{
    if (prefix.empty() || path.size() < prefix.size())
        return false;
    if (_wcsnicmp(path.c_str(), prefix.c_str(), prefix.size()) != 0)
        return false;
    return path.size() == prefix.size()
        || path[prefix.size()] == L'\\'
        || prefix.back() == L'\\';
}

bool Box_IsValidName(const std::wstring &name)
{
    if (name.empty() || name.size() > (BOXNAME_COUNT - 2))
        return false;
    for (wchar_t c : name) {
        bool ok = (c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'Z')
               || (c >= L'a' && c <= L'z') || c == L'_';
        if (! ok)
            return false;
    }
    return true;
}

bool Box_IsReservedName(const std::wstring &name)
{
    if (_wcsicmp(name.c_str(), L"GlobalSettings") == 0 || _wcsicmp(name.c_str(), L"TemplateSettings") == 0)
        return true;
    static const wchar_t *prefixes[] = { L"Template_", L"UserSettings_" };
    for (const wchar_t *prefix : prefixes) {
        size_t len = wcslen(prefix);
        if (name.size() >= len && _wcsnicmp(name.c_str(), prefix, len) == 0)
            return true;
    }
    return false;
}

std::wstring Str_Lower(const std::wstring &text)
{
    std::wstring out = text;
    if (! out.empty())
        CharLowerBuffW(&out[0], (DWORD)out.size());
    return out;
}

bool Str_IEquals(const std::wstring &a, const std::wstring &b)
{
    return a.size() == b.size() && _wcsicmp(a.c_str(), b.c_str()) == 0;
}

std::wstring Str_Format(const wchar_t *format, ...)
{
    wchar_t text[1024];
    va_list args;
    va_start(args, format);
    _vsnwprintf_s(text, _countof(text), _TRUNCATE, format, args);
    va_end(args);
    return text;
}

std::string Status_Name(NTSTATUS status)
{
    switch (status) {
    case STATUS_SUCCESS:                return "ok";
    case STATUS_ACCESS_DENIED:          return "access_denied";
    case STATUS_INVALID_PARAMETER:      return "invalid_parameter";
    case STATUS_INVALID_CID:            return "not_sandboxed";
    case STATUS_NOT_FOUND:              return "not_found";
    case STATUS_INVALID_SIGNATURE:      return "not_signed";
    case STATUS_DEVICE_ALREADY_ATTACHED: return "leader_exists";
    case STATUS_INVALID_DEVICE_STATE:   return "routing_not_set_up";
    case STATUS_INVALID_DEVICE_REQUEST: return "driver_api_missing";
    case STATUS_OBJECT_NAME_NOT_FOUND:  return "driver_not_found";
    case STATUS_INSUFFICIENT_RESOURCES: return "insufficient_resources";
    }
    char buf[32];
    sprintf_s(buf, sizeof(buf), "status_%08X", (ULONG)status);
    return buf;
}
