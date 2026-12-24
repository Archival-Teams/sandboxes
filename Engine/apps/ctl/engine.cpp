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

namespace Engine {

static bool Engine_IsServiceRunning()
{
    bool running = false;
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, ASBXSVC, SERVICE_QUERY_STATUS);
        if (svc) {
            SERVICE_STATUS status;
            if (QueryServiceStatus(svc, &status))
                running = (status.dwCurrentState == SERVICE_RUNNING);
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    return running;
}

Health GetHealth()
{
    Health health;

    WCHAR version[64] = { 0 };
    ULONG abi = 0;
    if (AsbxApi_GetVersionEx(version, &abi) == STATUS_SUCCESS) {
        health.driver = true;
        health.version = version;
        health.abi = abi;
        health.abi_ok = (abi == MY_ABI_VERSION);
    }

    if (health.driver) {
        ULONG flags = 0;
        if (NT_SUCCESS(AsbxApi_QueryDrvInfo(0, &flags, sizeof(flags))))
            health.dyndata_ok = (flags & ASBX_FEATURE_FLAG_DYNDATA_OK) != 0;
    }

    health.service = Engine_IsServiceRunning();

    return health;
}

NTSTATUS BecomeLeader()
{
    return AsbxApi_SessionLeader(0, NULL);
}

static std::wstring Engine_JoinNames(const std::vector<std::wstring> &names)
{
    std::wstring joined;
    for (const std::wstring &name : names) {
        if (! joined.empty())
            joined += L'|';
        joined += name;
    }
    return joined;
}

NTSTATUS SetRouting(
    const std::vector<std::wstring> &launchers,
    const std::vector<std::wstring> &never,
    HANDLE event)
{
    std::wstring launchers_text = Engine_JoinNames(launchers);
    std::wstring never_text = Engine_JoinNames(never);

    if (launchers_text.size() * sizeof(WCHAR) > ASBX_ROUTING_LIST_MAX_LEN
            || never_text.size() * sizeof(WCHAR) > ASBX_ROUTING_LIST_MAX_LEN)
        return STATUS_INVALID_PARAMETER;

    __declspec(align(8)) UNICODE_STRING64 launchers_uni;
    __declspec(align(8)) UNICODE_STRING64 never_uni;

    launchers_uni.Length = (USHORT)(launchers_text.size() * sizeof(WCHAR));
    launchers_uni.MaximumLength = launchers_uni.Length;
    launchers_uni.Buffer = (ULONG64)(ULONG_PTR)launchers_text.c_str();

    never_uni.Length = (USHORT)(never_text.size() * sizeof(WCHAR));
    never_uni.MaximumLength = never_uni.Length;
    never_uni.Buffer = (ULONG64)(ULONG_PTR)never_text.c_str();

    __declspec(align(8)) ULONG64 parms[API_NUM_ARGS];
    memset(parms, 0, sizeof(parms));
    API_SET_ROUTING_ARGS *args = (API_SET_ROUTING_ARGS *)parms;
    args->func_code = API_SET_ROUTING;
    args->launchers.val64 = (ULONG64)(ULONG_PTR)&launchers_uni;
    args->never.val64 = (ULONG64)(ULONG_PTR)&never_uni;
    args->event_handle.val64 = (ULONG64)(ULONG_PTR)event;

    return AsbxApi_Ioctl(parms);
}

NTSTATUS SetCurrentBox(const std::wstring &box)
{
    WCHAR boxname[BOXNAME_COUNT] = { 0 };
    if (! box.empty())
        wcsncpy_s(boxname, _countof(boxname), box.c_str(), _TRUNCATE);

    __declspec(align(8)) ULONG64 parms[API_NUM_ARGS];
    memset(parms, 0, sizeof(parms));
    API_SET_CURRENT_BOX_ARGS *args = (API_SET_CURRENT_BOX_ARGS *)parms;
    args->func_code = API_SET_CURRENT_BOX;
    args->box_name.val64 = (ULONG64)(ULONG_PTR)boxname;

    return AsbxApi_Ioctl(parms);
}

NTSTATUS QueryRouting(std::wstring &box, ULONG &flags, ULONG64 &leader_pid)
{
    WCHAR boxname[BOXNAME_COUNT] = { 0 };
    flags = 0;
    leader_pid = 0;

    __declspec(align(8)) ULONG64 out_leader = 0;

    __declspec(align(8)) ULONG64 parms[API_NUM_ARGS];
    memset(parms, 0, sizeof(parms));
    API_QUERY_ROUTING_ARGS *args = (API_QUERY_ROUTING_ARGS *)parms;
    args->func_code = API_QUERY_ROUTING;
    args->session_id.val64 = (ULONG64)(ULONG)-1;
    args->box_name.val64 = (ULONG64)(ULONG_PTR)boxname;
    args->flags.val64 = (ULONG64)(ULONG_PTR)&flags;
    args->leader_pid.val64 = (ULONG64)(ULONG_PTR)&out_leader;

    NTSTATUS status = AsbxApi_Ioctl(parms);
    boxname[BOXNAME_COUNT - 1] = L'\0';
    box = boxname;
    leader_pid = out_leader;
    return status;
}

NTSTATUS ExemptProcess(ULONG pid)
{
    return AsbxApi_Call(API_EXEMPT_PROCESS, 1, (ULONG_PTR)pid);
}

NTSTATUS GetProcessEvents(std::vector<ASBX_PROCESS_EVENT> &events, ULONG &lost)
{
    events.resize(256);
    ULONG count = (ULONG)events.size();
    lost = 0;

    __declspec(align(8)) ULONG64 parms[API_NUM_ARGS];
    memset(parms, 0, sizeof(parms));
    API_GET_PROCESS_EVENTS_ARGS *args = (API_GET_PROCESS_EVENTS_ARGS *)parms;
    args->func_code = API_GET_PROCESS_EVENTS;
    args->events.val64 = (ULONG64)(ULONG_PTR)events.data();
    args->count.val64 = (ULONG64)(ULONG_PTR)&count;
    args->lost.val64 = (ULONG64)(ULONG_PTR)&lost;

    NTSTATUS status = AsbxApi_Ioctl(parms);
    if (! NT_SUCCESS(status))
        count = 0;
    events.resize(count);
    return status;
}

NTSTATUS QueryProcess(ULONG pid, std::wstring &box, ULONG64 &create_time, ULONG *out_session_id)
{
    WCHAR boxname[BOXNAME_COUNT] = { 0 };
    ULONG session_id = 0;
    ULONG64 time = 0;

    NTSTATUS status = AsbxApi_QueryProcessEx2(
        (HANDLE)(ULONG_PTR)pid, 0, boxname, NULL, NULL, &session_id, &time);

    if (status == STATUS_SUCCESS) {
        boxname[BOXNAME_COUNT - 1] = L'\0';
        box = boxname;
        create_time = time;
        if (out_session_id)
            *out_session_id = session_id;
    } else {
        box.clear();
        create_time = 0;
    }
    return status;
}

static NTSTATUS Engine_EnumProcesses(const std::wstring &box, BOOLEAN all_sessions, std::vector<ULONG> &pids)
{
    WCHAR boxname[BOXNAME_COUNT] = { 0 };
    if (! box.empty())
        wcsncpy_s(boxname, _countof(boxname), box.c_str(), _TRUNCATE);

    ULONG capacity = 512;
    for (int attempt = 0; attempt < 4; ++attempt) {
        pids.resize(capacity);
        ULONG count = capacity;
        NTSTATUS status = AsbxApi_EnumProcessEx(
            boxname, all_sessions, (ULONG)-1, pids.data(), &count);
        if (! NT_SUCCESS(status)) {
            pids.clear();
            return status;
        }
        if (count < capacity) {
            pids.resize(count);
            return STATUS_SUCCESS;
        }
        capacity *= 4;
    }
    return STATUS_SUCCESS;
}

NTSTATUS EnumProcesses(const std::wstring &box, std::vector<ULONG> &pids)
{
    return Engine_EnumProcesses(box, FALSE, pids);
}

NTSTATUS EnumProcessesAllSessions(const std::wstring &box, std::vector<ULONG> &pids)
{
    return Engine_EnumProcesses(box, TRUE, pids);
}

NTSTATUS UpdateConf(
    ULONG op, const std::wstring &section,
    const std::wstring &setting, const std::wstring *value)
{
    WCHAR x_section[66];
    WCHAR x_setting[66];
    memset(x_section, 0, sizeof(x_section));
    memset(x_setting, 0, sizeof(x_setting));
    wcsncpy_s(x_section, _countof(x_section), section.c_str(), _TRUNCATE);
    if (! setting.empty())
        wcsncpy_s(x_setting, _countof(x_setting), setting.c_str(), _TRUNCATE);

    __declspec(align(8)) UNICODE_STRING64 input;
    if (value) {
        input.Length = (USHORT)(value->size() * sizeof(WCHAR));
        input.MaximumLength = (USHORT)(input.Length + sizeof(WCHAR));
        input.Buffer = (ULONG64)(ULONG_PTR)value->c_str();
    }

    __declspec(align(8)) ULONG64 parms[API_NUM_ARGS];
    memset(parms, 0, sizeof(parms));
    parms[0] = API_UPDATE_CONF;
    parms[1] = (ULONG64)op;
    parms[2] = (ULONG64)(ULONG_PTR)x_section;
    parms[3] = (ULONG64)(ULONG_PTR)(setting.empty() ? NULL : x_setting);
    parms[4] = (ULONG64)(ULONG_PTR)(value ? &input : NULL);

    return AsbxApi_Ioctl(parms);
}

bool QueryConf(
    const std::wstring &section, const std::wstring &setting,
    ULONG index, std::wstring &value, bool expand)
{
    std::vector<WCHAR> buf(1024);
    for (int attempt = 0; attempt < 4; ++attempt) {
        ULONG flags = expand ? 0 : CONF_GET_NO_EXPAND;
        LONG status = AsbxApi_QueryConf(
            section.empty() ? NULL : section.c_str(),
            setting.empty() ? NULL : setting.c_str(),
            index | flags, buf.data(), (ULONG)(buf.size() * sizeof(WCHAR)));

        if (status == STATUS_BUFFER_TOO_SMALL && buf.size() < 32767) {
            buf.resize(buf.size() * 8 < 32767 ? buf.size() * 8 : 32767);
            continue;
        }
        if (status != STATUS_SUCCESS)
            return false;
        buf[buf.size() - 1] = L'\0';
        value = buf.data();
        return true;
    }
    return false;
}

std::vector<std::wstring> QueryConfList(
    const std::wstring &section, const std::wstring &setting, bool expand,
    ULONG flags)
{
    std::vector<std::wstring> values;
    for (ULONG index = 0; index < 10000; ++index) {
        std::wstring value;
        if (! QueryConf(section, setting, index | flags, value, expand))
            break;
        values.push_back(value);
    }
    return values;
}

bool QueryConfBool(
    const std::wstring &section, const std::wstring &setting, bool def)
{
    std::wstring value;
    if (! QueryConf(section, setting, 0, value))
        return def;
    if (value.empty())
        return def;
    wchar_t c = value[0];
    if (c == L'y' || c == L'Y')
        return true;
    if (c == L'n' || c == L'N')
        return false;
    return def;
}

ULONG QueryConfNumber(
    const std::wstring &section, const std::wstring &setting, ULONG def)
{
    std::wstring value;
    if (! QueryConf(section, setting, 0, value) || value.empty())
        return def;
    return wcstoul(value.c_str(), NULL, 10);
}

std::vector<std::wstring> QuerySectionLines(const std::wstring &section)
{
    std::vector<std::wstring> lines;
    std::set<std::wstring> seen;

    for (ULONG index = 0; index < 10000; ++index) {
        std::wstring name;
        if (! QueryConf(section, L"", index | CONF_GET_NO_TEMPLS, name, false))
            break;
        if (name.empty())
            break;

        std::wstring key = Str_Lower(name);
        if (seen.count(key))
            continue;
        seen.insert(key);

        for (ULONG vi = 0; vi < 10000; ++vi) {
            std::wstring value;
            if (! QueryConf(section, name, vi | CONF_GET_NO_TEMPLS | CONF_GET_NO_GLOBAL, value, false))
                break;
            lines.push_back(name + L"=" + value);
        }
    }

    return lines;
}

bool SectionExists(const std::wstring &section)
{
    for (const std::wstring &name : EnumSections()) {
        if (Str_IEquals(name, section))
            return true;
    }
    return false;
}

bool IsBoxEnabled(const std::wstring &box)
{
    WCHAR boxname[BOXNAME_COUNT] = { 0 };
    wcsncpy_s(boxname, _countof(boxname), box.c_str(), _TRUNCATE);
    return AsbxApi_IsBoxEnabled(boxname) == STATUS_SUCCESS;
}

std::vector<std::wstring> EnumSections()
{
    std::vector<std::wstring> names;
    LONG index = -1;
    for (;;) {
        WCHAR name[BOXNAME_COUNT] = { 0 };
        index = AsbxApi_EnumBoxesEx(index, name, TRUE);
        if (index == -1)
            break;
        name[BOXNAME_COUNT - 1] = L'\0';
        names.push_back(name);
    }
    return names;
}

bool QueryBoxFilePath(const std::wstring &box, std::wstring &dos_path)
{
    WCHAR boxname[BOXNAME_COUNT] = { 0 };
    wcsncpy_s(boxname, _countof(boxname), box.c_str(), _TRUNCATE);

    std::vector<WCHAR> file(2048);
    ULONG file_len = (ULONG)(file.size() * sizeof(WCHAR));

    LONG status = AsbxApi_QueryBoxPath(
        boxname, file.data(), NULL, NULL, &file_len, NULL, NULL);
    if (status != STATUS_SUCCESS)
        return false;

    file[file.size() - 1] = L'\0';
    dos_path = Path_NtToDos(file.data());
    return ! dos_path.empty();
}

const std::wstring &HomeDosPath()
{
    static std::wstring home;
    static std::once_flag once;
    std::call_once(once, []() {
        WCHAR dos[1024] = { 0 };
        if (AsbxApi_GetHomePath(NULL, 0, dos, _countof(dos)) == STATUS_SUCCESS) {
            dos[_countof(dos) - 1] = L'\0';
            home = dos;
        }
    });
    return home;
}

bool IsHelper(const std::wstring &image)
{
    std::wstring name = image.substr(image.find_last_of(L'\\') + 1);
    return (! HomeDosPath().empty() && Path_StartsWith(image, HomeDosPath()))
        || Str_IEquals(name, L"conhost.exe") || Str_IEquals(name, L"splwow64.exe");
}

bool RunSandboxed(
    const std::wstring &box, const std::wstring &cmdline,
    const std::wstring &dir, ULONG flags, PROCESS_INFORMATION &pi, DWORD &error)
{
    WCHAR boxname[BOXNAME_COUNT] = { 0 };
    wcsncpy_s(boxname, _countof(boxname), box.c_str(), _TRUNCATE);

    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);

    memset(&pi, 0, sizeof(pi));

    BOOL ok = AsbxDll_RunSandboxed(
        boxname, cmdline.c_str(), dir.c_str(), flags, &si, &pi);
    error = ok ? 0 : GetLastError();
    return ok != FALSE;
}

bool KillAll(const std::wstring &box)
{
    return AsbxDll_KillAll((ULONG)-1, box.c_str()) != FALSE;
}

bool KillOne(ULONG pid)
{
    return AsbxDll_KillOne(pid) != FALSE;
}
}
