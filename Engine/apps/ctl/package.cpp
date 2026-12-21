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

#include <appmodel.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <winioctl.h>
#include <cwctype>

namespace Package {

static const wchar_t Package_ShellApps[] = L"shell:AppsFolder\\";
static const wchar_t Package_AppsFolder[] = L"::{4234D49B-0245-4DF3-B780-3893943456E1}\\";

static bool Package_ForTarget(
    const std::wstring &target, const std::wstring &verb, PackageInfo &info, int depth);

static bool Package_FullNameOf(const std::wstring &family, std::wstring &full_name)
{
    UINT32 count = 0, len = 0;
    if (GetPackagesByPackageFamily(family.c_str(), &count, NULL, &len, NULL) != ERROR_INSUFFICIENT_BUFFER || ! count)
        return false;

    std::vector<PWSTR> names(count);
    std::vector<WCHAR> buf(len);
    if (GetPackagesByPackageFamily(family.c_str(), &count, names.data(), &len, buf.data()) != ERROR_SUCCESS || ! count)
        return false;

    full_name = names[0];
    return true;
}

static std::wstring Package_PathOf(const std::wstring &full_name)
{
    UINT32 len = 0;
    if (GetPackagePathByFullName(full_name.c_str(), &len, NULL) != ERROR_INSUFFICIENT_BUFFER || ! len)
        return std::wstring();

    std::vector<WCHAR> buf(len);
    if (GetPackagePathByFullName(full_name.c_str(), &len, buf.data()) != ERROR_SUCCESS)
        return std::wstring();
    return buf.data();
}

static bool Package_ForAppId(const std::wstring &app_id, PackageInfo &info)
{
    size_t bang = app_id.find(L'!');
    if (bang == std::wstring::npos || bang == 0)
        return false;

    std::wstring family = app_id.substr(0, bang);
    std::wstring full_name;
    if (! Package_FullNameOf(family, full_name))
        return false;

    info.family = family;
    info.app_id = app_id;
    return true;
}

static bool Package_ForAlias(const std::wstring &path, PackageInfo &info)
{
    HANDLE h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return false;

    std::vector<BYTE> buf(MAXIMUM_REPARSE_DATA_BUFFER_SIZE);
    DWORD got = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, buf.data(), (DWORD)buf.size(), &got, NULL);
    CloseHandle(h);

    if (! ok || got < 12 || *(ULONG *)buf.data() != IO_REPARSE_TAG_APPEXECLINK)
        return false;

    const WCHAR *ptr = (const WCHAR *)(buf.data() + 12);
    const WCHAR *end = (const WCHAR *)(buf.data() + got);
    std::wstring strings[2];
    for (int i = 0; i < 2 && ptr < end; ++i) {
        const WCHAR *stop = ptr;
        while (stop < end && *stop)
            ++stop;
        strings[i].assign(ptr, stop);
        ptr = stop + 1;
    }
    if (strings[0].empty())
        return false;

    info.family = strings[0];
    info.app_id = strings[1];
    return true;
}

static bool Package_ForFolder(const std::wstring &path, PackageInfo &info)
{
    std::wstring dir = path;
    for (;;) {
        size_t slash = dir.find_last_of(L'\\');
        if (slash == std::wstring::npos || slash < 3)
            return false;
        dir.resize(slash);
        std::wstring name = dir.substr(dir.find_last_of(L'\\') + 1);

        WCHAR family[PACKAGE_FAMILY_NAME_MAX_LENGTH + 1];
        UINT32 len = _countof(family);
        std::wstring full_name;
        if (PackageFamilyNameFromFullName(name.c_str(), &len, family) == ERROR_SUCCESS)
            full_name = name;
        else if (Package_FullNameOf(name, full_name))
            wcsncpy_s(family, _countof(family), name.c_str(), _TRUNCATE);
        else
            continue;

        if (Str_IEquals(Package_PathOf(full_name), dir)) {
            info.family = family;
            info.app_id.clear();
            return true;
        }
    }
}

bool ForExe(const std::wstring &exe, PackageInfo &info)
{
    std::wstring path = exe;
    if (path.size() >= 2 && path.front() == L'"' && path.back() == L'"')
        path = path.substr(1, path.size() - 2);
    if (path.empty())
        return false;

    WCHAR buf[MAX_PATH * 2];
    DWORD len;
    if (path.find(L'\\') == std::wstring::npos) {
        len = SearchPathW(NULL, path.c_str(), L".exe", _countof(buf), buf, NULL);
        if (len && len < _countof(buf))
            path = buf;
    }
    len = GetFullPathNameW(path.c_str(), _countof(buf), buf, NULL);
    if (len && len < _countof(buf))
        path = buf;

    return Package_ForAlias(path, info) || Package_ForFolder(path, info);
}

static bool Package_ForAssoc(const std::wstring &assoc, const std::wstring &verb, PackageInfo &info)
{
    const WCHAR *extra = verb.empty() ? NULL : verb.c_str();
    WCHAR buf[1024];

    DWORD len = _countof(buf);
    if (AssocQueryStringW(ASSOCF_NOTRUNCATE, ASSOCSTR_APPID, assoc.c_str(), extra, buf, &len) == S_OK
            && Package_ForAppId(buf, info))
        return true;

    len = _countof(buf);
    if (AssocQueryStringW(ASSOCF_NOTRUNCATE, ASSOCSTR_EXECUTABLE, assoc.c_str(), extra, buf, &len) == S_OK)
        return ForExe(buf, info);

    return false;
}

static bool Package_ForShortcut(
    const std::wstring &path, const std::wstring &verb, PackageInfo &info, int depth)
{
    std::wstring next;
    bool from_id_list = false;
    IShellLinkW *link = NULL;
    if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link)))) {
        IPersistFile *file = NULL;
        if (SUCCEEDED(link->QueryInterface(IID_PPV_ARGS(&file)))) {
            if (SUCCEEDED(file->Load(path.c_str(), STGM_READ))) {
                WCHAR target[MAX_PATH] = { 0 };
                PIDLIST_ABSOLUTE pidl = NULL;
                if (link->GetPath(target, MAX_PATH, NULL, 0) == S_OK && target[0])
                    next = target;
                else if (SUCCEEDED(link->GetIDList(&pidl)) && pidl) {
                    PWSTR name = NULL;
                    if (SUCCEEDED(SHGetNameFromIDList(pidl, SIGDN_DESKTOPABSOLUTEPARSING, &name)) && name) {
                        next = name;
                        from_id_list = true;
                        CoTaskMemFree(name);
                    }
                    CoTaskMemFree(pidl);
                }
            }
            file->Release();
        }
        link->Release();
    }

    if (from_id_list && Package_ForAppId(next, info))
        return true;

    return ! next.empty() && Package_ForTarget(next, verb, info, depth + 1);
}

static std::wstring Package_Scheme(const std::wstring &target)
{
    size_t colon = target.find(L':');
    if (colon == std::wstring::npos || colon < 2 || ! iswalpha(target[0]))
        return std::wstring();
    for (size_t i = 0; i < colon; ++i) {
        wchar_t c = target[i];
        if (! iswalnum(c) && c != L'+' && c != L'-' && c != L'.')
            return std::wstring();
    }
    return target.substr(0, colon);
}

static bool Package_ForTarget(
    const std::wstring &target, const std::wstring &verb, PackageInfo &info, int depth)
{
    if (target.empty() || depth > 2)
        return false;

    for (const wchar_t *prefix : { Package_ShellApps, Package_AppsFolder }) {
        size_t len = wcslen(prefix);
        if (_wcsnicmp(target.c_str(), prefix, len) == 0)
            return Package_ForAppId(target.substr(len), info);
    }

    std::wstring scheme = Package_Scheme(target);
    if (! scheme.empty())
        return Package_ForAssoc(scheme, verb, info);

    DWORD attrs = GetFileAttributesW(target.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY))
        return false;

    const WCHAR *ext = PathFindExtensionW(target.c_str());
    if (_wcsicmp(ext, L".lnk") == 0)
        return Package_ForShortcut(target, verb, info, depth);
    if (_wcsicmp(ext, L".exe") == 0 || _wcsicmp(ext, L".com") == 0)
        return ForExe(target, info);
    return *ext && Package_ForAssoc(ext, verb, info);
}

bool ForTarget(const std::wstring &target, const std::wstring &verb, PackageInfo &info)
{
    HRESULT init = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

    bool packaged = Package_ForTarget(target, verb, info, 0);

    if (SUCCEEDED(init))
        CoUninitialize();
    return packaged;
}

bool ForProcess(HANDLE hProcess, PackageInfo &info)
{
    UINT32 len = 0;
    if (GetPackageFullName(hProcess, &len, NULL) != ERROR_INSUFFICIENT_BUFFER || ! len)
        return false;
    std::vector<WCHAR> full_name(len);
    if (GetPackageFullName(hProcess, &len, full_name.data()) != ERROR_SUCCESS)
        return false;

    std::wstring root = Package_PathOf(full_name.data());
    if (root.empty() || ! Path_StartsWith(Process_ImagePath(hProcess), root))
        return false;

    WCHAR family[PACKAGE_FAMILY_NAME_MAX_LENGTH + 1];
    len = _countof(family);
    if (PackageFamilyNameFromFullName(full_name.data(), &len, family) != ERROR_SUCCESS)
        return false;

    info.family = family;
    info.app_id.clear();

    len = 0;
    if (GetApplicationUserModelId(hProcess, &len, NULL) == ERROR_INSUFFICIENT_BUFFER && len) {
        std::vector<WCHAR> app_id(len);
        if (GetApplicationUserModelId(hProcess, &len, app_id.data()) == ERROR_SUCCESS)
            info.app_id = app_id.data();
    }
    return true;
}

bool IsOwners(const std::wstring &family)
{
    for (const std::wstring &owner : Engine::QueryConfList(L"GlobalSettings", L"CtlOwnerPackage")) {
        if (Str_IEquals(owner, family))
            return true;
    }
    return false;
}
}
