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

#include <objbase.h>
#include <shellapi.h>
#include <RestartManager.h>
#include <thread>

HANDLE Ctl_ShutdownEvent = NULL;

void Ctl_Shutdown(const wchar_t *reason)
{
    Log(L"Shutting down: %s", reason);
    SetEvent(Ctl_ShutdownEvent);
}

static void Ctl_HealthThread()
{
    bool last_healthy = true;
    std::string last_reasons;

    while (WaitForSingleObject(Ctl_ShutdownEvent, 2000) == WAIT_TIMEOUT) {
        Engine::Health h = Engine::GetHealth();

        std::string reasons;
        Json list = Json::MakeArray();
        if (! h.driver)          { list.Push(Json("driver_not_running")); reasons += "d"; }
        else if (! h.abi_ok)     { list.Push(Json("driver_version"));     reasons += "v"; }
        if (! h.service)         { list.Push(Json("service_not_running")); reasons += "s"; }
        if (h.driver && ! h.dyndata_ok) { list.Push(Json("kernel_offsets_missing")); reasons += "o"; }

        bool healthy = h.driver && h.abi_ok && h.service;

        if (reasons != last_reasons || healthy != last_healthy) {
            Json ev = Json::MakeObject();
            ev["healthy"] = healthy;
            ev["reasons"] = list;
            Server::SendEvent(healthy ? "engine.healthy" : "engine.degraded", ev);

            Log(L"Health: %s (%S)", healthy ? L"healthy" : L"degraded", reasons.c_str());

            last_reasons = reasons;
            last_healthy = healthy;
        }
    }
}

static void Ctl_OwnerWaitThread(ULONG wait_ms)
{
    while (WaitForSingleObject(Ctl_ShutdownEvent, wait_ms) == WAIT_TIMEOUT) {
        if (! Owner::IsRegistered() && ! Server::HasClients() && ! Journal::HasPrograms())
            Ctl_Shutdown(L"no owner registered and no programs are open");
    }
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow)
{
    UNREFERENCED_PARAMETER(hInstance);
    UNREFERENCED_PARAMETER(hPrevInstance);
    UNREFERENCED_PARAMETER(lpCmdLine);
    UNREFERENCED_PARAMETER(nCmdShow);

    bool bad_args = false;
    std::wstring pipe_name;
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    if (argv && argc >= 4 && _wcsicmp(argv[1], L"--shell-open") == 0) {
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        SHELLEXECUTEINFOW sei;
        memset(&sei, 0, sizeof(sei));
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
        sei.lpVerb = *argv[2] ? argv[2] : NULL;
        sei.lpFile = argv[3];
        sei.lpParameters = (argc >= 5 && *argv[4]) ? argv[4] : NULL;
        sei.nShow = SW_SHOWNORMAL;
        DWORD rc;
        if (! ShellExecuteExW(&sei))
            rc = 0x80000000 | (GetLastError() & 0xFFFF);
        else if (sei.hProcess) {
            rc = GetProcessId(sei.hProcess) & 0x7FFFFFFF;
            CloseHandle(sei.hProcess);
        } else
            rc = 0;
        LocalFree(argv);
        CoUninitialize();
        return (int)rc;
    }

    if (argv && argc >= 3 && _wcsicmp(argv[1], L"--rm-shutdown") == 0) {
        std::vector<RM_UNIQUE_PROCESS> apps;
        for (int i = 2; i < argc && apps.size() < 64; ++i) {
            WCHAR *colon = wcschr(argv[i], L':');
            if (! colon)
                continue;
            ULONG64 create_time = _wcstoui64(colon + 1, NULL, 10);
            RM_UNIQUE_PROCESS app;
            app.dwProcessId = (DWORD)wcstoul(argv[i], NULL, 10);
            app.ProcessStartTime.dwLowDateTime = (DWORD)(create_time & 0xFFFFFFFF);
            app.ProcessStartTime.dwHighDateTime = (DWORD)(create_time >> 32);
            apps.push_back(app);
        }
        LocalFree(argv);
        if (apps.empty())
            return ERROR_BAD_ARGUMENTS;

        DWORD session = 0;
        WCHAR key[CCH_RM_SESSION_KEY + 1] = { 0 };
        DWORD rc = RmStartSession(&session, 0, key);
        if (rc != ERROR_SUCCESS)
            return (int)rc;
        rc = RmRegisterResources(session, 0, NULL, (UINT)apps.size(), apps.data(), 0, NULL);
        if (rc == ERROR_SUCCESS)
            rc = RmShutdown(session, 0, NULL);
        RmEndSession(session);
        return (int)rc;
    }

    for (int i = 1; argv && i < argc; ++i) {
        if (_wcsicmp(argv[i], L"--pipe") == 0 && i + 1 < argc) {
            pipe_name = argv[++i];
            if (pipe_name.empty())
                bad_args = true;
        }
        else
            bad_args = true;
    }
    if (argv)
        LocalFree(argv);

    if (pipe_name.size() > 200)
        bad_args = true;
    for (wchar_t c : pipe_name) {
        bool ok = (c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'Z')
               || (c >= L'a' && c <= L'z') || c == L'_' || c == L'-' || c == L'.';
        if (! ok)
            bad_args = true;
    }

    Log_Init();

    Log(L"AsbxCtl %S starting in session %u, pid %u",
        MY_VERSION_STRING, Ctl_SessionId(), GetCurrentProcessId());

    if (bad_args) {
        Log(L"Usage: AsbxCtl.exe [--pipe <name>]");
        return 6;
    }

    Ctl_ShutdownEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (! Ctl_ShutdownEvent)
        return 6;

    Engine::Health health = Engine::GetHealth();
    if (! health.driver) {
        Log(L"The driver isn't running");
        return 2;
    }
    if (! health.abi_ok) {
        Log(L"The driver's API is %X; this AsbxCtl needs %X", health.abi, MY_ABI_VERSION);
        return 3;
    }
    if (! health.service)
        Log(L"Warning: AsbxSvc isn't running; programs can't start in sandboxes");

    if (! Journal::Init() || ! Server::Init(pipe_name))
        return 5;

    NTSTATUS status = Engine::BecomeLeader();
    if (! NT_SUCCESS(status)) {
        Log(L"Can't become the session leader: %S", Status_Name(status).c_str());
        return 4;
    }

    Handlers::RemoveOwnedSandboxes();

    Journal::Start();
    std::thread(Ctl_HealthThread).detach();

    ULONG wait_ms = Engine::QueryConfNumber(L"GlobalSettings", L"CtlOwnerWaitMs", CTL_OWNER_WAIT_DEFAULT_MS);
    std::thread(Ctl_OwnerWaitThread, wait_ms).detach();

    Server::Run(Ctl_ShutdownEvent);

    Log(L"AsbxCtl exiting");
    ExitProcess(0);
}
