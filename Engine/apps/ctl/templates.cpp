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

namespace Templates {

static const wchar_t *Templates_PolicySection = L"TemplateCompartment";
static const wchar_t *Templates_BaseTemplate = L"Asbx_Compartment";
static const ULONG64 Templates_CacheMs = 5 * 60 * 1000;

static std::mutex Templates_Mutex;
static bool Templates_Cached = false;
static ULONG64 Templates_CachedAt = 0;
static std::vector<std::wstring> Templates_Detected;

static bool Templates_Glob(const wchar_t *pattern, const wchar_t *text)
{
    const wchar_t *star = NULL;
    const wchar_t *star_text = NULL;

    while (*text) {
        if (*pattern == L'*') {
            star = pattern++;
            star_text = text;
        } else if (*pattern == L'?' || *pattern == *text) {
            ++pattern;
            ++text;
        } else if (star) {
            pattern = star + 1;
            text = ++star_text;
        } else
            return false;
    }
    while (*pattern == L'*')
        ++pattern;
    return *pattern == L'\0';
}

static bool Templates_MatchAny(const std::wstring &pattern, const std::vector<std::wstring> &items)
{
    std::wstring p = Str_Lower(pattern);
    for (const std::wstring &item : items) {
        if (Templates_Glob(p.c_str(), item.c_str()))
            return true;
    }
    return false;
}

static std::wstring Templates_StripProcessPrefix(const std::wstring &value, bool &had_prefix)
{
    had_prefix = false;
    size_t comma = value.find(L',');
    if (comma == std::wstring::npos)
        return value;
    std::wstring head = value.substr(0, comma);
    if (head.find(L'\\') != std::wstring::npos)
        return value;
    if (! head.empty() && (head[0] == L'<' || head.find(L'.') != std::wstring::npos || head == L"!")) {
        had_prefix = true;
        return value.substr(comma + 1);
    }
    return value;
}

struct Templates_Scan {
    std::vector<std::wstring> services;
    std::vector<std::wstring> products;
    std::vector<std::wstring> objects;
    std::vector<std::wstring> classes;
    std::map<std::wstring, std::wstring> shell_folders;
};

static void Templates_ScanServices(Templates_Scan &scan)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    if (! scm)
        return;

    DWORD needed = 0, count = 0, resume = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_TYPE_ALL, SERVICE_STATE_ALL,
        NULL, 0, &needed, &count, &resume, NULL);

    std::vector<BYTE> buf(needed + 4096);
    resume = 0;
    for (;;) {
        BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_TYPE_ALL, SERVICE_STATE_ALL,
            buf.data(), (DWORD)buf.size(), &needed, &count, &resume, NULL);
        DWORD err = ok ? 0 : GetLastError();
        if (! ok && err != ERROR_MORE_DATA)
            break;

        ENUM_SERVICE_STATUS_PROCESSW *svc = (ENUM_SERVICE_STATUS_PROCESSW *)buf.data();
        for (DWORD i = 0; i < count; ++i)
            scan.services.push_back(Str_Lower(svc[i].lpServiceName));

        if (ok)
            break;
        if (needed > buf.size())
            buf.resize(needed + 4096);
    }

    CloseServiceHandle(scm);
}

static void Templates_ScanProducts(Templates_Scan &scan)
{
    static const wchar_t *path = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";

    struct { HKEY root; REGSAM view; } places[] = {
        { HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY },
        { HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY },
        { HKEY_CURRENT_USER,  KEY_WOW64_64KEY },
        { HKEY_CURRENT_USER,  KEY_WOW64_32KEY },
    };

    for (const auto &place : places) {
        HKEY key;
        if (RegOpenKeyExW(place.root, path, 0, KEY_ENUMERATE_SUB_KEYS | place.view, &key) != ERROR_SUCCESS)
            continue;
        for (DWORD index = 0; ; ++index) {
            WCHAR name[256];
            DWORD len = _countof(name);
            if (RegEnumKeyExW(key, index, name, &len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;
            scan.products.push_back(Str_Lower(name));
        }
        RegCloseKey(key);
    }
}

static const wchar_t *Templates_ObjectTypes[] = {
    L"Event", L"Mutant", L"Section", L"Semaphore", L"Port", L"ALPC Port", L"Device",
};

static void Templates_ScanDirectory(Templates_Scan &scan, const std::wstring &dir)
{
    UNICODE_STRING uni;
    RtlInitUnicodeString(&uni, dir.c_str());

    OBJECT_ATTRIBUTES attr;
    InitializeObjectAttributes(&attr, &uni, OBJ_CASE_INSENSITIVE, NULL, NULL);

    HANDLE handle;
    if (! NT_SUCCESS(NtOpenDirectoryObject(&handle, DIRECTORY_QUERY, &attr)))
        return;

    std::wstring prefix = Str_Lower(dir) + L"\\";
    std::vector<BYTE> buf(64 * 1024);
    ULONG context = 0;
    BOOLEAN restart = TRUE;

    for (;;) {
        ULONG len = 0;
        NTSTATUS status = NtQueryDirectoryObject(
            handle, buf.data(), (ULONG)buf.size(), FALSE, restart, &context, &len);
        restart = FALSE;
        if (! NT_SUCCESS(status))
            break;

        OBJECT_DIRECTORY_INFORMATION *info = (OBJECT_DIRECTORY_INFORMATION *)buf.data();
        for (; info->Name.Buffer; ++info) {
            std::wstring type(info->TypeName.Buffer, info->TypeName.Length / sizeof(WCHAR));
            bool wanted = false;
            for (const wchar_t *t : Templates_ObjectTypes) {
                if (Str_IEquals(type, t)) {
                    wanted = true;
                    break;
                }
            }
            if (! wanted)
                continue;

            std::wstring name(info->Name.Buffer, info->Name.Length / sizeof(WCHAR));
            scan.objects.push_back(prefix + Str_Lower(name));
        }

        if (status != STATUS_MORE_ENTRIES)
            break;
    }

    CloseHandle(handle);
}

static BOOL CALLBACK Templates_EnumWindowsProc(HWND hwnd, LPARAM lParam)
{
    Templates_Scan *scan = (Templates_Scan *)lParam;
    WCHAR name[256];
    int len = GetClassNameW(hwnd, name, _countof(name));
    if (len > 0) {
        std::wstring cls(name, (size_t)len);
        if (_wcsnicmp(cls.c_str(), L"Asbx:", 5) != 0)
            scan->classes.push_back(Str_Lower(cls));
    }
    return TRUE;
}

static void Templates_ScanShellFolders(Templates_Scan &scan)
{
    static const wchar_t *path = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders";

    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, path, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS)
        return;

    for (DWORD index = 0; ; ++index) {
        WCHAR name[256];
        DWORD name_len = _countof(name);
        WCHAR data[1024];
        DWORD data_len = sizeof(data) - sizeof(WCHAR);
        DWORD type = 0;
        LONG rc = RegEnumValueW(key, index, name, &name_len, NULL, &type, (BYTE *)data, &data_len);
        if (rc == ERROR_MORE_DATA)
            continue;
        if (rc != ERROR_SUCCESS)
            break;
        if (type != REG_SZ && type != REG_EXPAND_SZ)
            continue;
        data[data_len / sizeof(WCHAR)] = L'\0';
        scan.shell_folders[Str_Lower(name)] = data;
    }

    RegCloseKey(key);
}

static Templates_Scan Templates_ScanMachine()
{
    Templates_Scan scan;

    Templates_ScanServices(scan);
    Templates_ScanProducts(scan);

    Templates_ScanDirectory(scan, L"\\BaseNamedObjects");
    Templates_ScanDirectory(scan, Str_Format(L"\\Sessions\\%u\\BaseNamedObjects", Ctl_SessionId()));
    Templates_ScanDirectory(scan, L"\\RPC Control");
    Templates_ScanDirectory(scan, L"\\Device");

    EnumWindows(Templates_EnumWindowsProc, (LPARAM)&scan);

    Templates_ScanShellFolders(scan);

    return scan;
}

static std::vector<std::wstring> Templates_Values(const std::wstring &tmpl, const wchar_t *setting)
{
    return Engine::QueryConfList(L"Template_" + tmpl, setting, false, CONF_GET_NO_GLOBAL);
}

static bool Templates_KeyExists(const std::wstring &path)
{
    HKEY root = NULL;
    std::wstring sub;

    static const struct { const wchar_t *prefix; HKEY root; } roots[] = {
        { L"\\REGISTRY\\MACHINE\\",     HKEY_LOCAL_MACHINE },
        { L"\\REGISTRY\\USER\\",        HKEY_USERS },
        { L"HKEY_LOCAL_MACHINE\\",      HKEY_LOCAL_MACHINE },
        { L"HKLM\\",                    HKEY_LOCAL_MACHINE },
        { L"HKEY_CURRENT_USER\\",       HKEY_CURRENT_USER },
        { L"HKCU\\",                    HKEY_CURRENT_USER },
        { L"HKEY_USERS\\",              HKEY_USERS },
    };
    for (const auto &r : roots) {
        size_t len = wcslen(r.prefix);
        if (path.size() > len && _wcsnicmp(path.c_str(), r.prefix, len) == 0) {
            root = r.root;
            sub = path.substr(len);
            break;
        }
    }
    if (! root) {
        static const wchar_t *classes[] = { L"HKEY_CLASSES_ROOT\\", L"HKCR\\" };
        for (const wchar_t *prefix : classes) {
            size_t len = wcslen(prefix);
            if (path.size() > len && _wcsnicmp(path.c_str(), prefix, len) == 0) {
                root = HKEY_LOCAL_MACHINE;
                sub = L"SOFTWARE\\Classes\\" + path.substr(len);
                break;
            }
        }
    }
    if (! root)
        return false;

    HKEY key;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS)
        return false;
    RegCloseKey(key);
    return true;
}

static bool Templates_FileExists(const Templates_Scan &scan, const std::wstring &value)
{
    std::wstring path;
    size_t pos = 0;
    while (pos < value.size()) {
        size_t open = value.find(L'%', pos);
        if (open == std::wstring::npos) {
            path += value.substr(pos);
            break;
        }
        size_t close = value.find(L'%', open + 1);
        if (close == std::wstring::npos) {
            path += value.substr(pos);
            break;
        }
        path += value.substr(pos, open - pos);
        std::wstring name = value.substr(open + 1, close - open - 1);
        auto it = scan.shell_folders.find(Str_Lower(name));
        if (it != scan.shell_folders.end())
            path += it->second;
        else
            path += value.substr(open, close - open + 1);
        pos = close + 1;
    }

    WCHAR expanded[2048];
    DWORD len = ExpandEnvironmentStringsW(path.c_str(), expanded, _countof(expanded));
    if (len > 0 && len <= _countof(expanded))
        path = expanded;

    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

static bool Templates_SkipIpc(const std::wstring &value)
{
    std::wstring v = Str_Lower(value);
    static const wchar_t *skip[] = {
        L"\\rpc control\\epmapper", L"\\rpc control\\ole*", L"\\rpc control\\lrpc*",
        L"*\\basenamedobjects*\\namedbuffer*mah*process*api*",
    };
    for (const wchar_t *s : skip) {
        if (Templates_Glob(s, v.c_str()))
            return true;
    }
    return v.compare(0, 2, L"$:") == 0;
}

static bool Templates_IsDetected(const std::wstring &tmpl, const Templates_Scan &scan)
{
    std::wstring letters;
    if (! Engine::QueryConf(L"Template_" + tmpl, L"Tmpl.Scan", CONF_GET_NO_GLOBAL, letters, false))
        return false;
    letters = Str_Lower(letters);

    if (letters.find(L'i') != std::wstring::npos) {
        std::vector<std::wstring> values = Templates_Values(tmpl, L"OpenIpcPath");
        std::vector<std::wstring> more = Templates_Values(tmpl, L"Tmpl.ScanIpc");
        values.insert(values.end(), more.begin(), more.end());

        for (const std::wstring &value : values) {
            bool had_prefix;
            std::wstring v = Templates_StripProcessPrefix(value, had_prefix);
            if (had_prefix || Templates_SkipIpc(v))
                continue;
            if (Templates_MatchAny(v, scan.objects))
                return true;
        }
    }

    if (letters.find(L'w') != std::wstring::npos) {
        std::vector<std::wstring> values = Templates_Values(tmpl, L"OpenWinClass");
        std::vector<std::wstring> more = Templates_Values(tmpl, L"Tmpl.ScanWinClass");
        values.insert(values.end(), more.begin(), more.end());

        for (const std::wstring &value : values) {
            bool had_prefix;
            std::wstring v = Templates_StripProcessPrefix(value, had_prefix);
            if (had_prefix || v.compare(0, 2, L"*:") == 0)
                continue;
            if (Templates_MatchAny(v, scan.classes))
                return true;
        }
    }

    if (letters.find(L's') != std::wstring::npos) {
        for (const std::wstring &v : Templates_Values(tmpl, L"Tmpl.ScanService")) {
            if (Templates_MatchAny(v, scan.services))
                return true;
        }
        for (const std::wstring &v : Templates_Values(tmpl, L"Tmpl.ScanProduct")) {
            if (Templates_MatchAny(v, scan.products))
                return true;
        }
        for (const std::wstring &v : Templates_Values(tmpl, L"Tmpl.ScanKey")) {
            if (Templates_KeyExists(v))
                return true;
        }
        for (const std::wstring &v : Templates_Values(tmpl, L"Tmpl.ScanFile")) {
            if (Templates_FileExists(scan, v))
                return true;
        }
    }

    return false;
}

static std::vector<std::wstring> Templates_PolicyList(const wchar_t *name)
{
    return Engine::QueryConfList(Templates_PolicySection, name, false, CONF_GET_NO_GLOBAL);
}

static bool Templates_Exists(const std::wstring &tmpl)
{
    std::wstring name;
    return Engine::QueryConf(L"Template_" + tmpl, L"", 0, name, false) && ! name.empty();
}

static void Templates_Detect()
{
    ULONG64 start = Ctl_NowMs();
    Templates_Scan scan = Templates_ScanMachine();

    Templates_Detected.clear();
    for (const std::wstring &tmpl : Templates_PolicyList(L"Detect")) {
        if (Templates_IsDetected(tmpl, scan))
            Templates_Detected.push_back(tmpl);
    }

    Templates_Cached = true;
    Templates_CachedAt = Ctl_NowMs();

    Log(L"Templates: %u of %u detected in %u ms (%u services, %u products, %u objects, %u windows)",
        (ULONG)Templates_Detected.size(), (ULONG)Templates_PolicyList(L"Detect").size(),
        (ULONG)(Templates_CachedAt - start), (ULONG)scan.services.size(),
        (ULONG)scan.products.size(), (ULONG)scan.objects.size(), (ULONG)scan.classes.size());
}

bool IsDenied(const std::wstring &name)
{
    std::wstring n = Str_Lower(name);
    for (const std::wstring &pattern : Templates_PolicyList(L"Deny")) {
        if (Templates_Glob(Str_Lower(pattern).c_str(), n.c_str()))
            return true;
    }
    return false;
}

std::vector<std::wstring> ForCompartment()
{
    std::lock_guard<std::mutex> lock(Templates_Mutex);

    if (! Templates_Cached || Ctl_NowMs() - Templates_CachedAt > Templates_CacheMs)
        Templates_Detect();

    std::vector<std::wstring> names;
    names.push_back(Templates_BaseTemplate);
    for (const std::wstring &tmpl : Templates_PolicyList(L"Always"))
        names.push_back(tmpl);
    for (const std::wstring &tmpl : Templates_Detected)
        names.push_back(tmpl);

    std::vector<std::wstring> out;
    std::set<std::wstring> seen;
    for (const std::wstring &tmpl : names) {
        std::wstring key = Str_Lower(tmpl);
        if (seen.count(key) || IsDenied(tmpl) || ! Templates_Exists(tmpl))
            continue;
        seen.insert(key);
        out.push_back(tmpl);
    }
    return out;
}

Json Describe(bool refresh)
{
    std::vector<std::wstring> detected;
    {
        std::lock_guard<std::mutex> lock(Templates_Mutex);
        if (refresh || ! Templates_Cached)
            Templates_Detect();
        detected = Templates_Detected;
    }

    Json j = Json::MakeObject();

    Json applied = Json::MakeArray();
    for (const std::wstring &tmpl : ForCompartment())
        applied.Push(Json(tmpl));
    j["compartment"] = applied;

    Json always = Json::MakeArray();
    for (const std::wstring &tmpl : Templates_PolicyList(L"Always"))
        always.Push(Json(tmpl));
    j["always"] = always;

    Json candidates = Json::MakeArray();
    for (const std::wstring &tmpl : Templates_PolicyList(L"Detect")) {
        Json c = Json::MakeObject();
        c["name"] = tmpl;
        std::wstring title;
        Engine::QueryConf(L"Template_" + tmpl, L"Tmpl.Title", CONF_GET_NO_GLOBAL, title, false);
        c["title"] = title;
        bool found = false;
        for (const std::wstring &d : detected) {
            if (Str_IEquals(d, tmpl))
                found = true;
        }
        c["detected"] = found;
        candidates.Push(c);
    }
    j["detect"] = candidates;

    Json deny = Json::MakeArray();
    for (const std::wstring &tmpl : Templates_PolicyList(L"Deny"))
        deny.Push(Json(tmpl));
    j["deny"] = deny;

    return j;
}
}
