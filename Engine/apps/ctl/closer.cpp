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

#include <RestartManager.h>
#include <thread>

namespace Closer {

static const DWORD Closer_PollMs = 200;
static const DWORD Closer_BackgroundDelayMs = 3000;

struct Closer_Process {
    ULONG pid = 0;
    ULONG64 create_time = 0;
    std::wstring image;
    bool engine = false;
    bool has_window = false;
};

static std::vector<Closer_Process> Closer_Snapshot(const std::wstring &box)
{
    std::vector<Closer_Process> out;
    std::vector<ULONG> pids;
    if (! NT_SUCCESS(Engine::EnumProcesses(box, pids)))
        return out;

    const std::wstring &home = Engine::HomeDosPath();

    for (ULONG pid : pids) {
        Closer_Process p;
        p.pid = pid;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (h) {
            p.create_time = Process_CreateTime(h);
            p.image = Process_ImagePath(h);
            CloseHandle(h);
        }
        size_t slash = p.image.find_last_of(L'\\');
        std::wstring name = slash == std::wstring::npos ? p.image : p.image.substr(slash + 1);
        p.engine = (! home.empty() && Path_StartsWith(p.image, home)) || Str_IEquals(name, L"conhost.exe");
        out.push_back(p);
    }
    return out;
}

static size_t Closer_CountPrograms(const std::vector<Closer_Process> &procs)
{
    size_t n = 0;
    for (const Closer_Process &p : procs) {
        if (! p.engine)
            ++n;
    }
    return n;
}

struct Closer_WindowScan {
    std::set<ULONG> pids;
    std::set<ULONG> with_window;
};

static BOOL CALLBACK Closer_EnumWindowsProc(HWND hwnd, LPARAM lParam)
{
    Closer_WindowScan *scan = (Closer_WindowScan *)lParam;

    if (! IsWindowVisible(hwnd))
        return TRUE;
    if (GetWindow(hwnd, GW_OWNER) != NULL)
        return TRUE;

    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (! scan->pids.count(pid))
        return TRUE;

    scan->with_window.insert(pid);
    PostMessageW(hwnd, WM_CLOSE, 0, 0);
    return TRUE;
}

static std::set<ULONG> Closer_CloseWindows(const std::vector<Closer_Process> &procs)
{
    Closer_WindowScan scan;
    for (const Closer_Process &p : procs) {
        if (! p.engine)
            scan.pids.insert(p.pid);
    }
    if (! scan.pids.empty())
        EnumWindows(Closer_EnumWindowsProc, (LPARAM)&scan);
    return scan.with_window;
}

struct Closer_RmTask {
    DWORD session;
    DWORD result;
};

static DWORD WINAPI Closer_RmThread(LPVOID param)
{
    Closer_RmTask *task = (Closer_RmTask *)param;
    task->result = RmShutdown(task->session, 0, NULL);
    return 0;
}

static void Closer_RestartManager(const std::vector<Closer_Process> &procs, ULONG64 deadline)
{
    std::vector<RM_UNIQUE_PROCESS> apps;
    for (const Closer_Process &p : procs) {
        RM_UNIQUE_PROCESS app;
        app.dwProcessId = p.pid;
        app.ProcessStartTime.dwLowDateTime = (DWORD)(p.create_time & 0xFFFFFFFF);
        app.ProcessStartTime.dwHighDateTime = (DWORD)(p.create_time >> 32);
        apps.push_back(app);
    }
    if (apps.empty())
        return;

    DWORD session = 0;
    WCHAR key[CCH_RM_SESSION_KEY + 1] = { 0 };
    if (RmStartSession(&session, 0, key) != ERROR_SUCCESS)
        return;

    if (RmRegisterResources(session, 0, NULL, (UINT)apps.size(), apps.data(), 0, NULL) == ERROR_SUCCESS) {
        Closer_RmTask *task = new Closer_RmTask;
        task->session = session;
        task->result = ERROR_SUCCESS;

        HANDLE thread = CreateThread(NULL, 0, Closer_RmThread, task, 0, NULL);
        if (! thread)
            delete task;
        else {
            ULONG64 now = Ctl_NowMs();
            DWORD wait = deadline > now ? (DWORD)(deadline - now) : 0;
            bool finished = WaitForSingleObject(thread, wait) == WAIT_OBJECT_0;
            if (! finished) {
                RmCancelCurrentTask(session);
                finished = WaitForSingleObject(thread, 500) == WAIT_OBJECT_0;
            }
            CloseHandle(thread);

            if (! finished) {
                Log(L"Closer: Restart Manager did not return after cancelling");
                return;
            }

            if (task->result != ERROR_SUCCESS)
                Log(L"Closer: Restart Manager returned %u", task->result);
            delete task;
        }
    }

    RmEndSession(session);
}

CloseResult CloseBox(const std::wstring &box, ULONG grace_ms, bool force)
{
    CloseResult result;

    ULONG64 start = Ctl_NowMs();
    ULONG64 deadline = start + grace_ms;

    std::vector<Closer_Process> initial = Closer_Snapshot(box);

    Log(L"Closer: closing box %s: %u programs, grace %u ms, force %d",
        box.c_str(), (ULONG)Closer_CountPrograms(initial), grace_ms, force ? 1 : 0);

    std::set<ULONG> with_window = Closer_CloseWindows(initial);

    bool asked_background = false;

    for (;;) {
        std::vector<Closer_Process> now = Closer_Snapshot(box);
        if (Closer_CountPrograms(now) == 0)
            break;

        ULONG64 t = Ctl_NowMs();
        if (t >= deadline)
            break;

        if (! asked_background && t - start >= min((ULONG64)Closer_BackgroundDelayMs, (ULONG64)grace_ms / 2)) {
            asked_background = true;

            std::vector<Closer_Process> background;
            for (const Closer_Process &p : now) {
                if (! p.engine && ! with_window.count(p.pid))
                    background.push_back(p);
            }
            if (! background.empty())
                Closer_RestartManager(background, deadline);

            std::set<ULONG> more = Closer_CloseWindows(now);
            with_window.insert(more.begin(), more.end());
            continue;
        }

        Sleep(Closer_PollMs);
    }

    std::vector<Closer_Process> left = Closer_Snapshot(box);

    std::set<ULONG> left_pids;
    for (const Closer_Process &p : left)
        left_pids.insert(p.pid);

    for (const Closer_Process &p : initial) {
        if (! p.engine && ! left_pids.count(p.pid))
            result.closed.push_back(p.pid);
    }

    size_t programs_left = Closer_CountPrograms(left);

    if (programs_left == 0 || force) {
        if (! left.empty()) {
            Engine::KillAll(box);
            ULONG64 kill_deadline = Ctl_NowMs() + 5000;
            while (! Closer_Snapshot(box).empty() && Ctl_NowMs() < kill_deadline)
                Sleep(Closer_PollMs);
            Journal::Reconcile();
        }

        for (const Closer_Process &p : left) {
            if (! p.engine)
                result.killed.push_back(p.pid);
        }
    } else {
        for (const Closer_Process &p : left) {
            if (p.engine)
                continue;
            ProcessRecord rec;
            if (! Journal::Find(p.pid, rec) || rec.create_time != p.create_time) {
                rec = ProcessRecord();
                rec.pid = p.pid;
                rec.create_time = p.create_time;
                rec.box = box;
                rec.image = p.image;
            }
            result.remaining.push_back(rec);
        }
    }

    Log(L"Closer: box %s: %u closed, %u remaining, %u force-closed",
        box.c_str(), (ULONG)result.closed.size(), (ULONG)result.remaining.size(),
        (ULONG)result.killed.size());

    return result;
}

std::map<std::wstring, CloseResult> CloseAll(ULONG grace_ms, bool force)
{
    std::map<std::wstring, CloseResult> results;
    std::mutex results_mutex;
    std::vector<std::thread> threads;

    for (const std::wstring &box : Journal::BoxesWithProcesses()) {
        threads.emplace_back([&results, &results_mutex, box, grace_ms, force]() {
            CloseResult r = CloseBox(box, grace_ms, force);
            std::lock_guard<std::mutex> lock(results_mutex);
            results[box] = r;
        });
    }

    for (std::thread &t : threads)
        t.join();

    return results;
}

Json ToJson(const CloseResult &result)
{
    Json j = Json::MakeObject();

    Json closed = Json::MakeArray();
    for (ULONG pid : result.closed)
        closed.Push(Json(pid));
    j["closed"] = closed;

    Json remaining = Json::MakeArray();
    for (const ProcessRecord &rec : result.remaining) {
        Json r = Json::MakeObject();
        r["pid"] = rec.pid;
        r["createTime"] = rec.create_time;
        r["image"] = rec.image;
        r["root"] = rec.root;
        remaining.Push(r);
    }
    j["remaining"] = remaining;

    Json killed = Json::MakeArray();
    for (ULONG pid : result.killed)
        killed.Push(Json(pid));
    j["killed"] = killed;

    return j;
}
}
