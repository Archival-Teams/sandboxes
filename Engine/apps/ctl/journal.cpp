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
#include <thread>

namespace Journal {

static std::mutex Journal_Mutex;
static std::map<ULONG, ProcessRecord> Journal_Records;
static HANDLE Journal_Event = NULL;

static const DWORD Journal_ReconcileMs = 5000;

static void Journal_Enrich(ProcessRecord &rec)
{
    HANDLE h = OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, rec.pid);
    if (! h)
        h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, rec.pid);
    if (! h)
        return;

    ULONG64 create_time = Process_CreateTime(h);
    if (rec.create_time && create_time && create_time != rec.create_time) {
        CloseHandle(h);
        return;
    }
    if (! rec.create_time)
        rec.create_time = create_time;

    if (rec.image.empty())
        rec.image = Process_ImagePath(h);
    if (! rec.parent_pid)
        rec.parent_pid = Process_ParentId(h);
    PackageInfo pkg;
    if (rec.package.empty() && Package::ForProcess(h, pkg))
        rec.package = pkg.family;

    std::wstring text;
    if (Process_CommandLine(h, text))
        rec.command_line = text;
    if (Process_CurrentDirectory(h, text))
        rec.cwd = text;

    CloseHandle(h);
}

static void Journal_Classify(ProcessRecord &rec)
{
    const std::wstring &home = Engine::HomeDosPath();
    size_t slash = rec.image.find_last_of(L'\\');
    std::wstring name = slash == std::wstring::npos ? rec.image : rec.image.substr(slash + 1);
    rec.engine = (! home.empty() && Path_StartsWith(rec.image, home)) || Str_IEquals(name, L"conhost.exe");

    rec.root = ! rec.engine;
    if (rec.root && rec.parent_pid) {
        auto parent = Journal_Records.find(rec.parent_pid);
        if (parent != Journal_Records.end()
                && Str_IEquals(parent->second.box, rec.box)
                && parent->second.create_time <= rec.create_time)
            rec.root = false;
    }
}

static Json Journal_EventJson(const ProcessRecord &rec)
{
    Json ev = Json::MakeObject();
    ev["pid"] = rec.pid;
    ev["createTime"] = rec.create_time;
    ev["sandbox"] = rec.box;
    ev["parentPid"] = rec.parent_pid;
    ev["image"] = rec.image;
    ev["package"] = rec.package.empty() ? Json() : Json(rec.package);
    ev["root"] = rec.root;
    ev["engine"] = rec.engine;
    return ev;
}

static void Journal_Started(ProcessRecord rec)
{
    Journal_Enrich(rec);

    Json ev;
    Json old;
    {
        std::lock_guard<std::mutex> lock(Journal_Mutex);

        auto it = Journal_Records.find(rec.pid);
        if (it != Journal_Records.end() && it->second.create_time == rec.create_time)
            return;

        if (it != Journal_Records.end()) {
            old = Journal_EventJson(it->second);
            Journal_Records.erase(it);
        }

        Journal_Classify(rec);
        Journal_Records[rec.pid] = rec;
        ev = Journal_EventJson(rec);
        ev["commandLine"] = rec.command_line;
    }

    if (! old.IsNull())
        Server::SendEvent("process.exited", old);
    Server::SendEvent("process.started", ev);
}

static void Journal_NotRouted(const ASBX_PROCESS_EVENT &ev, const WCHAR *box)
{
    std::wstring image;
    PackageInfo pkg;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ev.process_id);
    if (h) {
        if (Process_CreateTime(h) == ev.create_time) {
            image = Process_ImagePath(h);
            Package::ForProcess(h, pkg);
        }
        CloseHandle(h);
    }

    Json j = Json::MakeObject();
    j["pid"] = ev.process_id;
    j["createTime"] = ev.create_time;
    j["sandbox"] = box;
    j["parentPid"] = ev.parent_id;
    j["image"] = image;
    j["reason"] = "packaged";
    j["package"] = pkg.family.empty() ? Json() : Json(pkg.family);
    j["appId"] = pkg.app_id.empty() ? Json() : Json(pkg.app_id);
    Server::SendEvent("routing.skipped", j);
}

static void Journal_Exited(ULONG pid, ULONG64 create_time)
{
    Json ev;
    {
        std::lock_guard<std::mutex> lock(Journal_Mutex);

        auto it = Journal_Records.find(pid);
        if (it == Journal_Records.end())
            return;
        if (create_time && it->second.create_time && it->second.create_time != create_time)
            return;

        ev = Journal_EventJson(it->second);
        Journal_Records.erase(it);
    }

    Server::SendEvent("process.exited", ev);
}

void Reconcile()
{
    std::vector<ULONG> pids;
    if (! NT_SUCCESS(Engine::EnumProcesses(L"", pids)))
        return;

    std::set<ULONG> live(pids.begin(), pids.end());

    std::vector<std::pair<ULONG, ULONG64>> gone;
    {
        std::lock_guard<std::mutex> lock(Journal_Mutex);
        for (const auto &entry : Journal_Records) {
            if (! live.count(entry.first))
                gone.push_back(std::make_pair(entry.first, entry.second.create_time));
        }
    }
    for (const auto &g : gone)
        Journal_Exited(g.first, g.second);

    std::vector<ProcessRecord> missing;

    for (ULONG pid : pids) {
        std::wstring box;
        ULONG64 create_time = 0;
        if (Engine::QueryProcess(pid, box, create_time) != STATUS_SUCCESS)
            continue;

        bool known;
        {
            std::lock_guard<std::mutex> lock(Journal_Mutex);
            auto it = Journal_Records.find(pid);
            known = (it != Journal_Records.end() && it->second.create_time == create_time);
        }
        if (known)
            continue;

        ProcessRecord rec;
        rec.pid = pid;
        rec.create_time = create_time;
        rec.box = box;
        missing.push_back(rec);
    }

    std::sort(missing.begin(), missing.end(),
        [](const ProcessRecord &a, const ProcessRecord &b) {
            return a.create_time < b.create_time;
        });

    for (const ProcessRecord &rec : missing)
        Journal_Started(rec);
}

static void Journal_Drain()
{
    for (;;) {
        std::vector<ASBX_PROCESS_EVENT> events;
        ULONG lost = 0;
        NTSTATUS status = Engine::GetProcessEvents(events, lost);
        if (! NT_SUCCESS(status))
            return;

        for (const ASBX_PROCESS_EVENT &ev : events) {
            WCHAR box[BOXNAME_COUNT];
            memcpy(box, ev.box_name, sizeof(box));
            box[BOXNAME_COUNT - 1] = L'\0';

            if (ev.type == ASBX_PROCESS_EVENT_STARTED) {
                ProcessRecord rec;
                rec.pid = ev.process_id;
                rec.parent_pid = ev.parent_id;
                rec.create_time = ev.create_time;
                rec.box = box;
                Journal_Started(rec);

            } else if (ev.type == ASBX_PROCESS_EVENT_EXITED) {
                Journal_Exited(ev.process_id, ev.create_time);

            } else if (ev.type == ASBX_PROCESS_EVENT_NOT_ROUTED) {
                Journal_NotRouted(ev, box);
            }
        }

        if (lost) {
            Log(L"Journal: the driver dropped %u process events; reconciling", lost);
            Reconcile();
        }

        if (events.empty())
            return;
    }
}

static void Journal_Thread()
{
    ULONG64 last_reconcile = Ctl_NowMs();

    for (;;) {
        HANDLE handles[2] = { Journal_Event, Ctl_ShutdownEvent };
        DWORD wait = WaitForMultipleObjects(2, handles, FALSE, 1000);
        if (wait == WAIT_OBJECT_0 + 1)
            break;

        if (! Owner::IsRegistered())
            continue;

        Journal_Drain();

        if (Ctl_NowMs() - last_reconcile >= Journal_ReconcileMs) {
            Reconcile();
            last_reconcile = Ctl_NowMs();
        }
    }
}

bool Init()
{
    Journal_Event = CreateEventW(NULL, FALSE, FALSE, NULL);
    return Journal_Event != NULL;
}

void Start()
{
    std::thread(Journal_Thread).detach();
}

HANDLE EventHandle()
{
    return Journal_Event;
}

std::vector<ProcessRecord> List(const std::wstring &box)
{
    std::lock_guard<std::mutex> lock(Journal_Mutex);
    std::vector<ProcessRecord> out;
    for (const auto &entry : Journal_Records) {
        if (box.empty() || Str_IEquals(entry.second.box, box))
            out.push_back(entry.second);
    }
    return out;
}

bool Find(ULONG pid, ProcessRecord &out)
{
    std::lock_guard<std::mutex> lock(Journal_Mutex);
    auto it = Journal_Records.find(pid);
    if (it == Journal_Records.end())
        return false;
    out = it->second;
    return true;
}

std::set<std::wstring> BoxesWithProcesses()
{
    std::set<std::wstring> boxes;
    std::vector<ULONG> pids;
    if (NT_SUCCESS(Engine::EnumProcesses(L"", pids))) {
        for (ULONG pid : pids) {
            std::wstring box;
            ULONG64 create_time;
            if (Engine::QueryProcess(pid, box, create_time) == STATUS_SUCCESS)
                boxes.insert(box);
        }
    }
    return boxes;
}

Json ToJson(const ProcessRecord &rec_in, bool refresh)
{
    ProcessRecord rec = rec_in;
    if (refresh)
        Journal_Enrich(rec);

    Json j = Journal_EventJson(rec);
    j["commandLine"] = rec.command_line;
    j["cwd"] = rec.cwd;
    return j;
}
}
