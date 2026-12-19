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

#include <appmodel.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>

namespace Owner {

static std::mutex Owner_Mutex;
static bool Owner_Registered = false;
static ULONG Owner_Pid = 0;
static ULONG64 Owner_CreateTime = 0;
static HANDLE Owner_Process = NULL;
static HANDLE Owner_Wait = NULL;
static ULONG Owner_GraceMs = CTL_GRACE_DEFAULT_MS;
static volatile LONG Owner_TearingDown = 0;

static bool Owner_MatchPackage(HANDLE hProcess)
{
    std::vector<std::wstring> allowed =
        Engine::QueryConfList(L"GlobalSettings", L"CtlOwnerPackage");
    if (allowed.empty())
        return false;

    UINT32 len = 0;
    LONG rc = GetPackageFamilyName(hProcess, &len, NULL);
    if (rc != ERROR_INSUFFICIENT_BUFFER || len == 0)
        return false;

    std::vector<WCHAR> name(len);
    if (GetPackageFamilyName(hProcess, &len, name.data()) != ERROR_SUCCESS)
        return false;

    for (const std::wstring &family : allowed) {
        if (Str_IEquals(family, name.data()))
            return true;
    }
    return false;
}

static std::wstring Owner_SignerThumbprint(const std::wstring &path)
{
    WINTRUST_FILE_INFO file;
    memset(&file, 0, sizeof(file));
    file.cbStruct = sizeof(file);
    file.pcwszFilePath = path.c_str();

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

    WINTRUST_DATA data;
    memset(&data, 0, sizeof(data));
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    std::wstring thumbprint;

    LONG rc = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &data);
    if (rc == ERROR_SUCCESS) {
        CRYPT_PROVIDER_DATA *prov = WTHelperProvDataFromStateData(data.hWVTStateData);
        CRYPT_PROVIDER_SGNR *signer = prov ? WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0) : NULL;
        CRYPT_PROVIDER_CERT *cert = signer ? WTHelperGetProvCertFromChain(signer, 0) : NULL;

        if (cert && cert->pCert) {
            BYTE hash[20];
            DWORD hash_len = sizeof(hash);
            if (CertGetCertificateContextProperty(cert->pCert, CERT_SHA1_HASH_PROP_ID, hash, &hash_len)) {
                for (DWORD i = 0; i < hash_len; ++i)
                    thumbprint += Str_Format(L"%02X", hash[i]);
            }
        }
    }

    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &data);

    return thumbprint;
}

static bool Owner_MatchPublisher(HANDLE hProcess)
{
    std::vector<std::wstring> allowed =
        Engine::QueryConfList(L"GlobalSettings", L"CtlOwnerPublisher");
    if (allowed.empty())
        return false;

    std::wstring image = Process_ImagePath(hProcess);
    if (image.empty())
        return false;

    std::wstring thumbprint = Owner_SignerThumbprint(image);
    if (thumbprint.empty())
        return false;

    for (std::wstring value : allowed) {
        value.erase(std::remove(value.begin(), value.end(), L' '), value.end());
        if (Str_IEquals(value, thumbprint))
            return true;
    }
    return false;
}

bool Verify(ULONG pid, std::string &reason)
{
    DWORD session_id = (DWORD)-1;
    if (! ProcessIdToSessionId(pid, &session_id) || session_id != Ctl_SessionId()) {
        reason = "the client is not in this session";
        return false;
    }

    std::wstring box;
    ULONG64 create_time;
    if (Engine::QueryProcess(pid, box, create_time) != STATUS_INVALID_CID) {
        reason = "the client is sandboxed";
        return false;
    }

    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (! h) {
        reason = "the client process can't be opened";
        return false;
    }

    bool ok = false;

    if (Owner_MatchPackage(h)) {
        Log(L"Owner: pid %u matches CtlOwnerPackage", pid);
        ok = true;
    } else if (Owner_MatchPublisher(h)) {
        Log(L"Owner: pid %u matches CtlOwnerPublisher", pid);
        ok = true;
    } else if (Engine::QueryConfBool(L"GlobalSettings", L"CtlAllowAnyOwner", false)) {
        Log(L"Owner: pid %u accepted because CtlAllowAnyOwner=y. Use this only for development", pid);
        ok = true;
    } else
        reason = "the client is not a configured owner (CtlOwnerPackage, CtlOwnerPublisher)";

    CloseHandle(h);
    return ok;
}

static void Owner_Teardown()
{
    ULONG grace_ms;
    {
        std::lock_guard<std::mutex> lock(Owner_Mutex);
        grace_ms = Owner_GraceMs;
    }

    InterlockedExchange(&Owner_TearingDown, 1);

    Log(L"Owner: the owner (pid %u) exited; stopping routing and closing every box", Owner_Pid);

    Engine::SetCurrentBox(L"");

    std::map<std::wstring, CloseResult> results = Closer::CloseAll(grace_ms, true);
    for (const auto &entry : results) {
        Log(L"Owner: box %s: %u closed, %u force-closed",
            entry.first.c_str(), (ULONG)entry.second.closed.size(), (ULONG)entry.second.killed.size());
    }

    Handlers::RemoveOwnedSandboxes();

    Ctl_Shutdown(L"the owner exited");
}

static VOID CALLBACK Owner_OnExit(PVOID context, BOOLEAN timed_out)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(timed_out);
    Owner_Teardown();
}

NTSTATUS Register(ULONG pid, ULONG grace_ms, std::string &error)
{
    std::lock_guard<std::mutex> lock(Owner_Mutex);

    if (grace_ms > CTL_GRACE_MAX_MS)
        grace_ms = CTL_GRACE_MAX_MS;

    if (Owner_Registered) {
        if (pid == Owner_Pid && Process_CreateTimeByPid(pid) == Owner_CreateTime) {
            Owner_GraceMs = grace_ms;
            return STATUS_SUCCESS;
        }
        error = "another owner is registered";
        return STATUS_ACCESS_DENIED;
    }

    if (! Verify(pid, error))
        return STATUS_ACCESS_DENIED;

    HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (! h) {
        error = "the owner process can't be opened";
        return STATUS_ACCESS_DENIED;
    }

    NTSTATUS status = Engine::SetRouting(
        std::vector<std::wstring>(), std::vector<std::wstring>(), Journal::EventHandle());
    if (! NT_SUCCESS(status)) {
        CloseHandle(h);
        error = "the driver refused routing: " + Status_Name(status);
        return status;
    }

    status = Engine::ExemptProcess(pid);
    if (! NT_SUCCESS(status)) {
        CloseHandle(h);
        error = "the driver refused to exempt the owner: " + Status_Name(status);
        return status;
    }

    if (! RegisterWaitForSingleObject(&Owner_Wait, h, Owner_OnExit, NULL,
                INFINITE, WT_EXECUTEONLYONCE | WT_EXECUTELONGFUNCTION)) {
        CloseHandle(h);
        error = "can't watch the owner process";
        return STATUS_UNSUCCESSFUL;
    }

    Owner_Process = h;
    Owner_Pid = pid;
    Owner_CreateTime = Process_CreateTime(h);
    Owner_GraceMs = grace_ms;
    Owner_Registered = true;

    Log(L"Owner: registered pid %u, grace %u ms", pid, grace_ms);

    return STATUS_SUCCESS;
}

bool IsTearingDown()
{
    return InterlockedCompareExchange(&Owner_TearingDown, 0, 0) != 0;
}

bool IsRegistered()
{
    std::lock_guard<std::mutex> lock(Owner_Mutex);
    return Owner_Registered;
}

bool IsOwner(ULONG pid, ULONG64 create_time)
{
    std::lock_guard<std::mutex> lock(Owner_Mutex);
    return Owner_Registered && pid == Owner_Pid
        && (create_time == 0 || create_time == Owner_CreateTime);
}

ULONG Pid()
{
    std::lock_guard<std::mutex> lock(Owner_Mutex);
    return Owner_Pid;
}

ULONG GraceMs()
{
    std::lock_guard<std::mutex> lock(Owner_Mutex);
    return Owner_GraceMs;
}
}
