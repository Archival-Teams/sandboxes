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

#include <algorithm>
#include <cwctype>

namespace Handlers {

struct Error {
    std::string code;
    std::string message;
};

#define FAIL(c, m)      throw Error{ (c), (m) }

static std::wstring Param_String(const Json &params, const char *name, bool required)
{
    const Json &v = params.Get(name);
    if (v.IsString())
        return v.AsWString();
    if (v.IsNull() && ! required)
        return std::wstring();
    FAIL("bad_request", std::string("\"") + name + "\" must be a string");
}

static ULONG Param_Number(const Json &params, const char *name, ULONG def, ULONG max)
{
    const Json &v = params.Get(name);
    if (v.IsNull())
        return def;
    if (! v.IsInt() || v.AsInt(-1) < 0 || v.AsInt() > (long long)max)
        FAIL("bad_request", std::string("\"") + name + "\" must be a whole number from 0 to " + std::to_string(max));
    return (ULONG)v.AsInt();
}

static bool Param_Bool(const Json &params, const char *name, bool def)
{
    const Json &v = params.Get(name);
    if (v.IsNull())
        return def;
    if (! v.IsBool())
        FAIL("bad_request", std::string("\"") + name + "\" must be true or false");
    return v.AsBool();
}

static std::vector<std::wstring> Param_StringList(const Json &params, const char *name)
{
    std::vector<std::wstring> out;
    const Json &v = params.Get(name);
    if (v.IsNull())
        return out;
    if (! v.IsArray())
        FAIL("bad_request", std::string("\"") + name + "\" must be an array of strings");
    for (size_t i = 0; i < v.Size(); ++i) {
        if (! v.At(i).IsString())
            FAIL("bad_request", std::string("\"") + name + "\" must be an array of strings");
        out.push_back(v.At(i).AsWString());
    }
    return out;
}

static std::wstring Param_Box(const Json &params, const char *name)
{
    std::wstring box = Param_String(params, name, true);
    if (! Box_IsValidName(box))
        FAIL("bad_sandbox_name", "a sandbox name is 1 to 38 letters, digits or '_'");
    if (Box_IsReservedName(box))
        FAIL("bad_sandbox_name", "that name is reserved for engine settings");
    std::wstring first_setting;
    if (! Engine::SectionExists(box) && Engine::QueryConf(box, L"", 0, first_setting, false) && ! first_setting.empty())
        FAIL("bad_sandbox_name", "that name is a section of Templates.ini");
    for (const std::wstring &section : Engine::EnumSections()) {
        if (Str_IEquals(section, box))
            return section;
    }
    return box;
}

static void Check(NTSTATUS status, const char *what)
{
    if (! NT_SUCCESS(status))
        FAIL(Status_Name(status), std::string(what) + " failed: " + Status_Name(status));
}

static void Refuse_Packaged(const PackageInfo &pkg)
{
    FAIL("packaged_app", "this is a packaged app (" + Utf16ToUtf8(pkg.family)
        + "), and a packaged app can't run in a sandbox or as more than one instance");
}

static Json Health_Json()
{
    Engine::Health h = Engine::GetHealth();

    Json j = Json::MakeObject();
    j["engine"] = "Archival Sandboxes";
    j["version"] = h.version;
    j["abi"] = h.abi;
    j["session"] = Ctl_SessionId();

    Json driver = Json::MakeObject();
    driver["loaded"] = h.driver;
    driver["abiOk"] = h.abi_ok;
    driver["dyndataOk"] = h.dyndata_ok;
    j["driver"] = driver;

    Json service = Json::MakeObject();
    service["running"] = h.service;
    j["service"] = service;

    j["healthy"] = h.driver && h.abi_ok && h.service;
    return j;
}

static Json Op_Hello(const Json &params)
{
    const Json &protocol = params.Get("protocol");
    if (! protocol.IsInt())
        FAIL("bad_request", "\"protocol\" must be the client's protocol version");

    if (protocol.AsInt() != CTL_PROTOCOL_VERSION) {
        FAIL("protocol_mismatch", "this engine speaks protocol " + std::to_string(CTL_PROTOCOL_VERSION));
    }

    Json j = Health_Json();
    j["protocol"] = CTL_PROTOCOL_VERSION;
    j["owner"] = Owner::IsRegistered();
    return j;
}

static Json Op_OwnerRegister(const Json &params, ULONG client_pid)
{
    ULONG grace_ms = Param_Number(params, "graceMs", CTL_GRACE_DEFAULT_MS, CTL_GRACE_MAX_MS);

    std::string error;
    NTSTATUS status = Owner::Register(client_pid, grace_ms, error);
    if (! NT_SUCCESS(status))
        FAIL(status == STATUS_ACCESS_DENIED ? "not_allowed" : Status_Name(status), error);

    Journal::Reconcile();

    Json j = Json::MakeObject();
    j["pid"] = client_pid;
    j["graceMs"] = Owner::GraceMs();
    return j;
}

static void Settings_Validate(const std::vector<std::wstring> &lines)
{
    for (const std::wstring &line : lines) {
        size_t eq = line.find(L'=');
        if (eq == std::wstring::npos || eq == 0 || eq > 64)
            FAIL("bad_setting", "each setting is \"Name=Value\", with a name of up to 64 characters: " + Utf16ToUtf8(line));

        for (size_t i = 0; i < eq; ++i) {
            wchar_t c = line[i];
            bool ok = (c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'Z')
                   || (c >= L'a' && c <= L'z') || c == L'_' || c == L'.';
            if (! ok)
                FAIL("bad_setting", "a setting name has letters, digits, '_' or '.': " + Utf16ToUtf8(line));
        }

        if (line.size() - eq - 1 > 8000)
            FAIL("bad_setting", "a setting value is at most 8000 characters");

        if (line.find(L'\n') != std::wstring::npos || line.find(L'\r') != std::wstring::npos)
            FAIL("bad_setting", "a setting can't contain a line break");
    }
}

static std::vector<std::wstring> Settings_Normalize(const std::vector<std::wstring> &lines)
{
    std::vector<std::wstring> out;
    for (const std::wstring &line : lines) {
        size_t eq = line.find(L'=');
        out.push_back(Str_Lower(line.substr(0, eq)) + line.substr(eq));
    }
    std::sort(out.begin(), out.end());
    return out;
}

static Json Op_SandboxEnsure(const Json &params)
{
    std::wstring box = Param_Box(params, "name");
    std::vector<std::wstring> lines = Param_StringList(params, "settings");
    std::wstring profile = Param_String(params, "profile", false);

    Settings_Validate(lines);

    std::vector<std::wstring> added_templates;

    if (Str_IEquals(profile, L"compartment")) {
        for (const std::wstring &line : lines) {
            if (_wcsnicmp(line.c_str(), L"Template=", 9) == 0 && Templates::IsDenied(line.substr(9)))
                FAIL("template_denied", "template " + Utf16ToUtf8(line.substr(9)) + " doesn't suit compartment boxes");
        }

        for (const std::wstring &tmpl : Templates::ForCompartment()) {
            std::wstring line = L"Template=" + tmpl;
            bool present = false;
            for (const std::wstring &existing : lines) {
                if (Str_IEquals(existing, line))
                    present = true;
            }
            if (! present) {
                lines.push_back(line);
                added_templates.push_back(tmpl);
            }
        }

    } else if (! profile.empty() && ! Str_IEquals(profile, L"none")) {
        FAIL("bad_request", "\"profile\" is \"compartment\" or \"none\"");
    }

    bool has_force_setting = false;
    for (const std::wstring &line : lines) {
        if (_wcsnicmp(line.c_str(), L"Force", 5) == 0 || _wcsnicmp(line.c_str(), L"DisableForceRules=", 18) == 0)
            has_force_setting = true;
    }
    if (! has_force_setting) {
        lines.push_back(L"DisableForceRules=y");
    }

    for (size_t i = lines.size(); i--; ) {
        if (_wcsnicmp(lines[i].c_str(), L"AsbxCtlSession=", 15) == 0)
            lines.erase(lines.begin() + i);
    }
    std::wstring own_session = std::to_wstring(Ctl_SessionId());
    for (const std::wstring &tag : Engine::QueryConfList(box, L"AsbxCtlSession", false, CONF_GET_NO_GLOBAL)) {
        if (tag != own_session)
            lines.push_back(L"AsbxCtlSession=" + tag);
    }
    lines.push_back(L"AsbxCtlSession=" + own_session);

    bool exists = Engine::SectionExists(box);
    std::wstring is_virtual;
    if (exists) {
        Engine::QueryConf(box, L"IsVirtual", CONF_GET_PROPERTY, is_virtual, false);
        if (! is_virtual.empty() && (is_virtual[0] == L'n' || is_virtual[0] == L'N'))
            FAIL("sandbox_in_ini", "this sandbox is defined in ArchivalSandboxes.ini, so AsbxCtl doesn't change it");
    }

    bool changed = true;
    if (exists && Settings_Normalize(Engine::QuerySectionLines(box)) == Settings_Normalize(lines))
        changed = false;

    if (changed) {
        if (exists)
            Check(Engine::UpdateConf(CONF_REMOVE_SECTION, box, L"", NULL), "removing the old settings");

        for (const std::wstring &line : lines) {
            size_t eq = line.find(L'=');
            std::wstring name = line.substr(0, eq);
            std::wstring value = line.substr(eq + 1);
            Check(Engine::UpdateConf(CONF_APPEND_VALUE, box, name, &value), "adding a setting");
        }

        Check(Engine::UpdateConf(CONF_UPDATE_TEMPLATES, box, L"", NULL), "merging templates");

    }

    Json j = Json::MakeObject();
    j["name"] = box;
    j["created"] = ! exists;
    j["changed"] = changed;
    j["enabled"] = Engine::IsBoxEnabled(box);
    Json tmpl = Json::MakeArray();
    for (const std::wstring &t : added_templates)
        tmpl.Push(Json(t));
    j["templates"] = tmpl;
    return j;
}

static bool Delete_Tree(const std::wstring &path)
{
    std::wstring spec = path + L"\\*";
    WIN32_FIND_DATAW fd;
    HANDLE find = FindFirstFileW(spec.c_str(), &fd);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            std::wstring name = fd.cFileName;
            if (name == L"." || name == L"..")
                continue;
            std::wstring child = path + L"\\" + name;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY)
                SetFileAttributesW(child.c_str(), fd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                    && ! (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
                Delete_Tree(child);
            else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                RemoveDirectoryW(child.c_str());
            else
                DeleteFileW(child.c_str());
        } while (FindNextFileW(find, &fd));
        FindClose(find);
    }

    DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY))
        SetFileAttributesW(path.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);

    return RemoveDirectoryW(path.c_str()) || GetLastError() == ERROR_FILE_NOT_FOUND
        || GetLastError() == ERROR_PATH_NOT_FOUND;
}

static Json Op_SandboxDelete(const Json &params)
{
    std::wstring box = Param_Box(params, "name");
    bool delete_files = Param_Bool(params, "deleteFiles", true);

    std::vector<ULONG> pids;
    Check(Engine::EnumProcesses(box, pids), "listing the sandbox's processes");
    if (! pids.empty())
        FAIL("sandbox_busy", "the sandbox still has running programs; close it first");

    bool existed = Engine::SectionExists(box);
    if (existed) {
        std::wstring is_virtual;
        Engine::QueryConf(box, L"IsVirtual", CONF_GET_PROPERTY, is_virtual, false);
        if (is_virtual.empty() || is_virtual[0] == L'n' || is_virtual[0] == L'N')
            FAIL("sandbox_in_ini", "this sandbox is defined in ArchivalSandboxes.ini, so AsbxCtl doesn't delete it");
    }

    std::wstring root;
    bool have_root = Engine::QueryBoxFilePath(box, root);

    if (existed)
        Check(Engine::UpdateConf(CONF_REMOVE_SECTION, box, L"", NULL), "removing the sandbox");

    bool dos_path = have_root && root.size() >= 3 && root[1] == L':' && root[2] == L'\\';
    bool files_deleted = delete_files && dos_path;
    if (delete_files && dos_path && GetFileAttributesW(root.c_str()) != INVALID_FILE_ATTRIBUTES) {
        const std::wstring &home = Engine::HomeDosPath();
        if (root.size() < 8 || (! home.empty() && Path_StartsWith(home, root)))
            FAIL("unsafe_path", "the sandbox folder looks wrong; not deleting it");

        files_deleted = false;
        for (int attempt = 0; attempt < 10 && ! files_deleted; ++attempt) {
            files_deleted = Delete_Tree(root);
            if (! files_deleted)
                Sleep(300);
        }
    }

    Json j = Json::MakeObject();
    j["name"] = box;
    j["existed"] = existed;
    j["folder"] = root;
    j["filesDeleted"] = files_deleted;
    return j;
}

static Json Op_SandboxList(const Json &params)
{
    UNREFERENCED_PARAMETER(params);

    Json list = Json::MakeArray();
    for (const std::wstring &name : Engine::EnumSections()) {
        if (! Box_IsValidName(name) || Box_IsReservedName(name))
            continue;

        std::vector<ULONG> pids;
        Engine::EnumProcesses(name, pids);

        std::wstring is_virtual;
        Engine::QueryConf(name, L"IsVirtual", CONF_GET_PROPERTY, is_virtual, false);

        Json b = Json::MakeObject();
        b["name"] = name;
        b["enabled"] = Engine::IsBoxEnabled(name);
        b["processes"] = (ULONG)pids.size();
        b["managed"] = ! is_virtual.empty() && (is_virtual[0] == L'y' || is_virtual[0] == L'Y');
        list.Push(b);
    }

    Json j = Json::MakeObject();
    j["sandboxes"] = list;
    return j;
}

static Json Op_SandboxClose(const Json &params)
{
    std::wstring box = Param_Box(params, "name");
    ULONG grace_ms = Param_Number(params, "graceMs", Owner::GraceMs(), CTL_GRACE_MAX_MS);
    bool force = Param_Bool(params, "force", false);

    CloseResult result = Closer::CloseBox(box, grace_ms, force);

    Json j = Closer::ToJson(result);
    j["name"] = box;
    return j;
}

static std::vector<std::wstring> Routing_Names(const Json &params, const char *name)
{
    std::vector<std::wstring> names = Param_StringList(params, name);
    for (const std::wstring &n : names) {
        if (n.empty() || n.size() > 260 || n.find(L'|') != std::wstring::npos
                || n.find(L'\\') != std::wstring::npos
                || iswspace(n.front()) || iswspace(n.back()))
            FAIL("bad_request", std::string("\"") + name + "\" holds program file names, such as \"explorer.exe\"");
    }
    return names;
}

static Json Op_RoutingConfigure(const Json &params)
{
    std::vector<std::wstring> launchers = Routing_Names(params, "launchers");
    std::vector<std::wstring> never = Routing_Names(params, "never");

    for (const std::vector<std::wstring> *list : { &launchers, &never }) {
        size_t chars = 0;
        for (const std::wstring &n : *list)
            chars += n.size() + 1;
        if (chars * sizeof(WCHAR) > ASBX_ROUTING_LIST_MAX_LEN)
            FAIL("bad_request", "a routing list holds at most " + std::to_string(ASBX_ROUTING_LIST_MAX_LEN / sizeof(WCHAR)) + " characters");
    }

    Check(Engine::SetRouting(launchers, never, Journal::EventHandle()), "setting up routing");


    Json j = Json::MakeObject();
    j["launchers"] = (ULONG)launchers.size();
    j["never"] = (ULONG)never.size();
    return j;
}

static Json Op_RoutingSetCurrent(const Json &params)
{
    std::wstring box;
    const Json &name = params.Get("name");
    if (! name.IsNull()) {
        box = Param_Box(params, "name");
        if (! Engine::IsBoxEnabled(box))
            FAIL("sandbox_not_enabled", "the sandbox doesn't exist or isn't enabled");
    }

    Check(Engine::SetCurrentBox(box), "setting the current sandbox");

    Json j = Json::MakeObject();
    j["current"] = box.empty() ? Json() : Json(box);
    return j;
}

static Json Op_RoutingGet(const Json &params)
{
    UNREFERENCED_PARAMETER(params);

    std::wstring box;
    ULONG flags = 0;
    ULONG64 leader = 0;
    NTSTATUS status = Engine::QueryRouting(box, flags, leader);
    if (status != STATUS_SUCCESS && status != STATUS_NOT_FOUND)
        Check(status, "reading routing");

    Json j = Json::MakeObject();
    j["current"] = box.empty() ? Json() : Json(box);
    j["active"] = (flags & ASBX_ROUTING_FLAG_ACTIVE) != 0;
    j["leaderPid"] = leader;
    return j;
}

static Json Op_ProcessRun(const Json &params)
{
    std::wstring box = Param_Box(params, "sandbox");
    std::wstring exe = Param_String(params, "exe", true);
    std::wstring args = Param_String(params, "args", false);
    std::wstring cwd = Param_String(params, "cwd", false);

    if (exe.empty())
        FAIL("bad_request", "\"exe\" is the program's full path");
    if (! Engine::IsBoxEnabled(box))
        FAIL("sandbox_not_enabled", "the sandbox doesn't exist or isn't enabled");

    PackageInfo pkg;
    if (Package::ForExe(exe, pkg) && ! Package::IsOwners(pkg.family))
        Refuse_Packaged(pkg);

    std::wstring cmdline = exe;
    if (exe.find(L' ') != std::wstring::npos && exe[0] != L'"')
        cmdline = L"\"" + exe + L"\"";
    if (! args.empty())
        cmdline += L" " + args;

    if (cwd.empty()) {
        std::wstring dir = exe;
        if (! dir.empty() && dir[0] == L'"')
            dir = dir.substr(1, dir.find(L'"', 1) - 1);
        size_t slash = dir.find_last_of(L'\\');
        cwd = slash == std::wstring::npos ? L"C:\\" : dir.substr(0, slash);
    }

    PROCESS_INFORMATION pi;
    DWORD error = 0;
    if (! Engine::RunSandboxed(box, cmdline, cwd, CREATE_SUSPENDED, pi, error))
        FAIL("run_failed", "starting the program failed with error " + std::to_string(error));

    bool refused = Package::ForProcess(pi.hProcess, pkg) && ! Package::IsOwners(pkg.family);
    bool resumed = ! refused && ResumeThread(pi.hThread) != (DWORD)-1;
    if (! resumed) {
        error = GetLastError();
        if (! TerminateProcess(pi.hProcess, ERROR_NOT_SUPPORTED))
            Engine::KillOne(pi.dwProcessId);
    }

    ULONG64 create_time = Process_CreateTime(pi.hProcess);
    if (pi.hThread)
        CloseHandle(pi.hThread);
    if (pi.hProcess)
        CloseHandle(pi.hProcess);

    if (refused)
        Refuse_Packaged(pkg);
    if (! resumed)
        FAIL("run_failed", "starting the program failed with error " + std::to_string(error));


    Json j = Json::MakeObject();
    j["pid"] = pi.dwProcessId;
    j["createTime"] = create_time;
    j["sandbox"] = box;
    return j;
}

static std::wstring Quote_Arg(const std::wstring &s)
{
    std::wstring r = L"\"";
    size_t slashes = 0;
    for (WCHAR ch : s) {
        if (ch == L'\\') {
            ++slashes;
            continue;
        }
        if (ch == L'"')
            r.append(slashes * 2 + 1, L'\\');
        else
            r.append(slashes, L'\\');
        slashes = 0;
        r += ch;
    }
    r.append(slashes * 2, L'\\');
    r += L'"';
    return r;
}

static Json Op_ProcessOpen(const Json &params)
{
    std::wstring box = Param_Box(params, "sandbox");
    std::wstring target = Param_String(params, "target", true);
    std::wstring args = Param_String(params, "args", false);
    std::wstring verb = Param_String(params, "verb", false);

    if (target.empty())
        FAIL("bad_request", "\"target\" is a file, folder, shortcut or URL");
    if (! Engine::IsBoxEnabled(box))
        FAIL("sandbox_not_enabled", "the sandbox doesn't exist or isn't enabled");

    PackageInfo pkg;
    if (Package::ForTarget(target, verb, pkg) && ! Package::IsOwners(pkg.family))
        Refuse_Packaged(pkg);

    WCHAR self[MAX_PATH];
    DWORD len = GetModuleFileNameW(NULL, self, MAX_PATH);
    if (! len || len >= MAX_PATH)
        FAIL("open_failed", "AsbxCtl can't find its own path");

    std::wstring cmdline = Quote_Arg(self) + L" --shell-open " + Quote_Arg(verb) + L" " + Quote_Arg(target) + L" " + Quote_Arg(args);

    std::wstring cwd;
    size_t slash = target.find_last_of(L'\\');
    if (target.size() > 2 && target[1] == L':' && slash != std::wstring::npos)
        cwd = target.substr(0, slash ? slash : 1);
    if (cwd.size() == 2)
        cwd += L'\\';
    if (cwd.empty() || GetFileAttributesW(cwd.c_str()) == INVALID_FILE_ATTRIBUTES) {
        WCHAR profile[MAX_PATH];
        DWORD n = GetEnvironmentVariableW(L"USERPROFILE", profile, MAX_PATH);
        cwd = (n && n < MAX_PATH) ? profile : L"C:\\";
    }

    PROCESS_INFORMATION pi;
    DWORD error = 0;
    if (! Engine::RunSandboxed(box, cmdline, cwd, 0, pi, error))
        FAIL("open_failed", "starting the opener in the sandbox failed with error " + std::to_string(error));
    if (pi.hThread)
        CloseHandle(pi.hThread);

    DWORD wait = WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    if (wait != WAIT_OBJECT_0) {
        Json p = Json::MakeObject();
        p["sandbox"] = box;
        p["result"] = "pending";
        p["openerPid"] = pi.dwProcessId;
        return p;
    }
    if (code & 0x80000000) {
        DWORD shell_error = code & 0xFFFF;
        if (shell_error == ERROR_NO_ASSOCIATION)
            FAIL("no_association", "nothing is registered to open that target");
        if (shell_error == ERROR_FILE_NOT_FOUND || shell_error == ERROR_PATH_NOT_FOUND)
            FAIL("not_found", "the target doesn't exist");
        FAIL("open_failed", "opening the target failed with error " + std::to_string(shell_error));
    }

    Json j = Json::MakeObject();
    j["sandbox"] = box;
    if (code) {
        j["result"] = "started";
        j["pid"] = code;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, code);
        j["createTime"] = h ? Process_CreateTime(h) : 0;
        j["package"] = h && Package::ForProcess(h, pkg) ? Json(pkg.family) : Json();
        if (h)
            CloseHandle(h);
        std::wstring where;
        ULONG64 t = 0;
        if (Engine::QueryProcess(code, where, t) == STATUS_SUCCESS)
            j["processSandbox"] = where;
        else
            j["processSandbox"] = Json();
    } else
        j["result"] = "handedOff";

    return j;
}

static Json Op_ProcessCheck(const Json &params)
{
    std::wstring exe = Param_String(params, "exe", false);
    std::wstring target = Param_String(params, "target", false);
    std::wstring verb = Param_String(params, "verb", false);

    if (exe.empty() == target.empty())
        FAIL("bad_request", "give either \"exe\" or \"target\"");

    PackageInfo pkg;
    bool packaged = exe.empty() ? Package::ForTarget(target, verb, pkg) : Package::ForExe(exe, pkg);

    Json j = Json::MakeObject();
    j["packaged"] = packaged;
    j["package"] = packaged ? Json(pkg.family) : Json();
    j["appId"] = packaged && ! pkg.app_id.empty() ? Json(pkg.app_id) : Json();
    return j;
}

static Json Op_ProcessExempt(const Json &params)
{
    ULONG pid = Param_Number(params, "pid", 0, 0xFFFFFFFF);
    if (! pid)
        FAIL("bad_request", "\"pid\" is required");

    Check(Engine::ExemptProcess(pid), "exempting the process");

    Json j = Json::MakeObject();
    j["pid"] = pid;
    return j;
}

static Json Op_ProcessWho(const Json &params)
{
    ULONG pid = Param_Number(params, "pid", 0, 0xFFFFFFFF);
    if (! pid)
        FAIL("bad_request", "\"pid\" is required");

    DWORD process_session = 0;
    std::wstring session_box;
    ULONG64 session_time = 0;
    ULONG boxed_session = 0;
    if (Engine::QueryProcess(pid, session_box, session_time, &boxed_session) == STATUS_SUCCESS)
        process_session = boxed_session;
    else if (! ProcessIdToSessionId(pid, &process_session))
        process_session = Ctl_SessionId();
    if (process_session != Ctl_SessionId())
        FAIL("not_found", "no process with that id in this session");

    Json j = Json::MakeObject();
    j["pid"] = pid;

    ProcessRecord rec;
    if (Journal::Find(pid, rec)) {
        j["sandbox"] = rec.box;
        j["createTime"] = rec.create_time;
        j["root"] = rec.root;
        j["engine"] = rec.engine;
        return j;
    }

    std::wstring box;
    ULONG64 create_time = 0;
    NTSTATUS status = Engine::QueryProcess(pid, box, create_time);
    if (status == STATUS_SUCCESS) {
        j["sandbox"] = box;
        j["createTime"] = create_time;
    } else if (status == STATUS_INVALID_CID) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (! h && GetLastError() != ERROR_ACCESS_DENIED)
            FAIL("not_found", "no process with that id");
        ULONG64 t = h ? Process_CreateTime(h) : 0;
        if (h)
            CloseHandle(h);
        j["sandbox"] = Json();
        j["createTime"] = t;
    } else
        Check(status, "querying the process");

    return j;
}

static Json Op_ProcessList(const Json &params)
{
    std::wstring box;
    if (! params.Get("sandbox").IsNull())
        box = Param_Box(params, "sandbox");

    Json list = Json::MakeArray();
    for (const ProcessRecord &rec : Journal::List(box))
        list.Push(Journal::ToJson(rec, true));

    Json j = Json::MakeObject();
    j["processes"] = list;
    return j;
}

static Json Op_TemplatesDescribe(const Json &params)
{
    return Templates::Describe(Param_Bool(params, "refresh", false));
}

void RemoveOwnedSandboxes()
{
    std::wstring session = std::to_wstring(Ctl_SessionId());

    for (const std::wstring &name : Engine::EnumSections()) {
        if (! Box_IsValidName(name) || Box_IsReservedName(name))
            continue;

        std::wstring is_virtual;
        Engine::QueryConf(name, L"IsVirtual", CONF_GET_PROPERTY, is_virtual, false);
        if (is_virtual.empty() || (is_virtual[0] != L'y' && is_virtual[0] != L'Y'))
            continue;

        std::vector<std::wstring> tags = Engine::QueryConfList(name, L"AsbxCtlSession", false, CONF_GET_NO_GLOBAL);
        bool ours = false, others = false;
        for (const std::wstring &tag : tags) {
            if (tag == session)
                ours = true;
            else
                others = true;
        }
        if (! ours)
            continue;

        if (others) {
            Engine::UpdateConf(CONF_REMOVE_VALUE, name, L"AsbxCtlSession", &session);
            continue;
        }

        std::vector<ULONG> pids;
        if (! NT_SUCCESS(Engine::EnumProcessesAllSessions(name, pids)) || ! pids.empty())
            continue;

        Engine::UpdateConf(CONF_REMOVE_SECTION, name, L"", NULL);
    }
}

Json Dispatch(
    const std::string &op, const Json &params, ULONG client_pid,
    std::string &error_code, std::string &error_message)
{
    try {
        if (op == "hello")                  return Op_Hello(params);
        if (op == "owner.register")         return Op_OwnerRegister(params, client_pid);
        if (op == "engine.health")          return Health_Json();
        if (op == "sandbox.ensure")         return Op_SandboxEnsure(params);
        if (op == "sandbox.delete")         return Op_SandboxDelete(params);
        if (op == "sandbox.list")           return Op_SandboxList(params);
        if (op == "sandbox.close")          return Op_SandboxClose(params);
        if (op == "routing.configure")      return Op_RoutingConfigure(params);
        if (op == "routing.setCurrent")     return Op_RoutingSetCurrent(params);
        if (op == "routing.get")            return Op_RoutingGet(params);
        if (op == "process.run")            return Op_ProcessRun(params);
        if (op == "process.open")           return Op_ProcessOpen(params);
        if (op == "process.check")          return Op_ProcessCheck(params);
        if (op == "process.exempt")         return Op_ProcessExempt(params);
        if (op == "process.who")            return Op_ProcessWho(params);
        if (op == "process.list")           return Op_ProcessList(params);
        if (op == "templates.describe")     return Op_TemplatesDescribe(params);

        FAIL("unknown_op", "no operation named \"" + op.substr(0, 64) + "\"");

    } catch (const Error &e) {
        error_code = e.code;
        error_message = e.message;
        return Json();
    }
}
}
