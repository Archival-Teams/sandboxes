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

#pragma once

#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "json.h"

#define CTL_PROTOCOL_VERSION        1
#define CTL_PIPE_PREFIX             L"\\\\.\\pipe\\AsbxCtl-"

#define CTL_OWNER_WAIT_DEFAULT_MS   30000

#define CTL_GRACE_DEFAULT_MS        10000
#define CTL_GRACE_MAX_MS            600000

void Log_Init();
void Log(const wchar_t *format, ...);

ULONG Ctl_SessionId();
ULONG64 Ctl_NowMs();

ULONG64 Process_CreateTime(HANDLE hProcess);
ULONG64 Process_CreateTimeByPid(ULONG pid);
std::wstring Process_ImagePath(HANDLE hProcess);
bool Process_CommandLine(HANDLE hProcess, std::wstring &out);
bool Process_CurrentDirectory(HANDLE hProcess, std::wstring &out);
ULONG Process_ParentId(HANDLE hProcess);

std::wstring Path_NtToDos(const std::wstring &nt_path);
bool Path_StartsWith(const std::wstring &path, const std::wstring &prefix);

bool Box_IsValidName(const std::wstring &name);
bool Box_IsReservedName(const std::wstring &name);

std::wstring Str_Lower(const std::wstring &text);
bool Str_IEquals(const std::wstring &a, const std::wstring &b);
std::wstring Str_Format(const wchar_t *format, ...);
std::string Status_Name(NTSTATUS status);

namespace Engine {
    struct Health {
        bool driver = false;
        bool abi_ok = false;
        bool service = false;
        bool dyndata_ok = false;
        std::wstring version;
        ULONG abi = 0;
    };

    Health GetHealth();

    NTSTATUS BecomeLeader();

    NTSTATUS SetRouting(
        const std::vector<std::wstring> &launchers,
        const std::vector<std::wstring> &never,
        HANDLE event);
    NTSTATUS SetCurrentBox(const std::wstring &box);
    NTSTATUS QueryRouting(std::wstring &box, ULONG &flags, ULONG64 &leader_pid);
    NTSTATUS ExemptProcess(ULONG pid);
    NTSTATUS GetProcessEvents(std::vector<ASBX_PROCESS_EVENT> &events, ULONG &lost);

    NTSTATUS QueryProcess(ULONG pid, std::wstring &box, ULONG64 &create_time, ULONG *session_id = NULL);

    NTSTATUS EnumProcesses(const std::wstring &box, std::vector<ULONG> &pids);
    NTSTATUS EnumProcessesAllSessions(const std::wstring &box, std::vector<ULONG> &pids);

    NTSTATUS UpdateConf(
        ULONG op, const std::wstring &section,
        const std::wstring &setting, const std::wstring *value);

    bool QueryConf(
        const std::wstring &section, const std::wstring &setting,
        ULONG index, std::wstring &value, bool expand = true);

    std::vector<std::wstring> QueryConfList(
        const std::wstring &section, const std::wstring &setting,
        bool expand = true, ULONG flags = 0);
    bool QueryConfBool(
        const std::wstring &section, const std::wstring &setting, bool def);
    ULONG QueryConfNumber(
        const std::wstring &section, const std::wstring &setting, ULONG def);

    std::vector<std::wstring> QuerySectionLines(const std::wstring &section);

    bool SectionExists(const std::wstring &section);
    bool IsBoxEnabled(const std::wstring &box);
    std::vector<std::wstring> EnumSections();

    bool QueryBoxFilePath(const std::wstring &box, std::wstring &dos_path);
    const std::wstring &HomeDosPath();

    bool RunSandboxed(
        const std::wstring &box, const std::wstring &cmdline,
        const std::wstring &dir, ULONG flags, PROCESS_INFORMATION &pi, DWORD &error);

    bool KillAll(const std::wstring &box);
    bool KillOne(ULONG pid);
}

struct PackageInfo {
    std::wstring family;
    std::wstring app_id;
};

namespace Package {
    bool ForExe(const std::wstring &exe, PackageInfo &info);
    bool ForTarget(const std::wstring &target, const std::wstring &verb, PackageInfo &info);
    bool ForProcess(HANDLE hProcess, PackageInfo &info);

    bool IsOwners(const std::wstring &family);
}

namespace Templates {
    std::vector<std::wstring> ForCompartment();

    bool IsDenied(const std::wstring &name);

    Json Describe(bool refresh);
}

struct ProcessRecord {
    ULONG pid = 0;
    ULONG64 create_time = 0;
    std::wstring box;
    ULONG parent_pid = 0;
    std::wstring image;
    std::wstring command_line;
    std::wstring cwd;
    std::wstring package;
    bool root = false;
    bool engine = false;
};

namespace Journal {
    bool Init();
    void Start();
    HANDLE EventHandle();

    void Reconcile();

    std::vector<ProcessRecord> List(const std::wstring &box);
    bool Find(ULONG pid, ProcessRecord &out);
    std::set<std::wstring> BoxesWithProcesses();

    Json ToJson(const ProcessRecord &rec, bool refresh);
}

namespace Owner {
    bool Verify(ULONG pid, std::string &reason);

    NTSTATUS Register(ULONG pid, ULONG grace_ms, std::string &error);

    bool IsRegistered();
    bool IsTearingDown();
    bool IsOwner(ULONG pid, ULONG64 create_time);
    ULONG Pid();
    ULONG GraceMs();
}

struct CloseResult {
    std::vector<ULONG> closed;
    std::vector<ProcessRecord> remaining;
    std::vector<ULONG> killed;
};

namespace Closer {
    CloseResult CloseBox(const std::wstring &box, ULONG grace_ms, bool force);

    std::map<std::wstring, CloseResult> CloseAll(ULONG grace_ms, bool force);

    Json ToJson(const CloseResult &result);
}

namespace Server {
    bool Init(const std::wstring &pipe_name);
    void Run(HANDLE shutdown_event);

    void SendEvent(const char *name, const Json &body);
}

namespace Handlers {
    Json Dispatch(
        const std::string &op, const Json &params, ULONG client_pid,
        std::string &error_code, std::string &error_message);

    void RemoveOwnedSandboxes();
}

void Ctl_Shutdown(const wchar_t *reason);
extern HANDLE Ctl_ShutdownEvent;
