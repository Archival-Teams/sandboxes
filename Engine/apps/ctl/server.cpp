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

#include <sddl.h>
#include <thread>

namespace Server {

static const DWORD Server_BufferSize = 64 * 1024;
static const size_t Server_MaxLine = 4 * 1024 * 1024;
static const DWORD Server_WriteTimeoutMs = 10000;

struct Connection {
    HANDLE pipe = INVALID_HANDLE_VALUE;
    ULONG client_pid = 0;
    ULONG64 client_create_time = 0;

    std::mutex write_mutex;
    HANDLE write_event = NULL;
    bool broken = false;

    ~Connection() {
        if (write_event)
            CloseHandle(write_event);
    }

    bool Send(const std::string &line);
};

static HANDLE Server_Pipe = INVALID_HANDLE_VALUE;
static std::mutex Server_Mutex;
static std::shared_ptr<Connection> Server_Current;

bool Connection::Send(const std::string &line)
{
    std::lock_guard<std::mutex> lock(write_mutex);
    if (broken)
        return false;

    std::string data = line + "\n";

    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = write_event;
    ResetEvent(write_event);

    DWORD written = 0;
    BOOL ok = WriteFile(pipe, data.data(), (DWORD)data.size(), &written, &ov);
    if (! ok && GetLastError() == ERROR_IO_PENDING) {
        if (WaitForSingleObject(write_event, Server_WriteTimeoutMs) != WAIT_OBJECT_0) {
            CancelIoEx(pipe, &ov);
            GetOverlappedResult(pipe, &ov, &written, TRUE);
            broken = true;
            Log(L"Server: a write to the client timed out; dropping the connection");
            DisconnectNamedPipe(pipe);
            return false;
        }
        ok = GetOverlappedResult(pipe, &ov, &written, FALSE);
    }
    if (! ok || written != data.size()) {
        broken = true;
        return false;
    }
    return true;
}

void SendEvent(const char *name, const Json &body)
{
    std::shared_ptr<Connection> conn;
    {
        std::lock_guard<std::mutex> lock(Server_Mutex);
        conn = Server_Current;
    }
    if (! conn || ! Owner::IsOwner(conn->client_pid, conn->client_create_time))
        return;

    Json msg = Json::MakeObject();
    msg["event"] = name;
    msg["data"] = body;
    conn->Send(msg.Dump());
}

static void Server_Reply(
    const std::shared_ptr<Connection> &conn, const Json &id,
    bool ok, const Json &result, const std::string &code, const std::string &message)
{
    Json reply = Json::MakeObject();
    reply["id"] = id;
    reply["ok"] = ok;
    if (ok)
        reply["result"] = result;
    else {
        Json error = Json::MakeObject();
        error["code"] = code;
        error["message"] = message;
        reply["error"] = error;
    }
    conn->Send(reply.Dump());
}

static void Server_HandleLine(const std::shared_ptr<Connection> &conn, const std::string &line)
{
    Json request;
    std::string parse_error;
    if (! Json::Parse(line, request, parse_error) || ! request.IsObject()) {
        Server_Reply(conn, Json(), false, Json(), "bad_request", parse_error.empty() ? "not a JSON object" : parse_error);
        return;
    }

    Json id = request.Get("id");
    const std::string &op = request.Get("op").AsString();
    Json params = request.Get("params");
    if (params.IsNull())
        params = Json::MakeObject();

    if (op.empty() || ! params.IsObject()) {
        Server_Reply(conn, id, false, Json(), "bad_request", "a request needs \"op\" and, optionally, a \"params\" object");
        return;
    }

    if (Owner::IsTearingDown()) {
        Server_Reply(conn, id, false, Json(), "shutting_down", "the owner exited; AsbxCtl is closing the sandboxes");
        return;
    }

    bool owner_ready = Owner::IsRegistered();
    bool is_owner = Owner::IsOwner(conn->client_pid, conn->client_create_time);

    if (op != "hello" && op != "owner.register") {
        if (! owner_ready) {
            Server_Reply(conn, id, false, Json(), "no_owner", "register as the owner first (owner.register)");
            return;
        }
        if (! is_owner) {
            Server_Reply(conn, id, false, Json(), "not_owner", "this connection is not the owner's");
            return;
        }
    }

    std::thread([conn, id, op, params]() {
        std::string code, message;
        Json result;
        try {
            result = Handlers::Dispatch(op, params, conn->client_pid, code, message);
        } catch (const std::exception &e) {
            code = "internal_error";
            message = e.what();
        }
        Server_Reply(conn, id, code.empty(), result, code, message);

    }).detach();
}

static bool Server_CreatePipe()
{
    std::wstring sid_text;
    HANDLE token = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        DWORD_PTR buf[64];
        DWORD len = 0;
        if (GetTokenInformation(token, TokenUser, buf, sizeof(buf), &len)) {
            LPWSTR text = NULL;
            if (ConvertSidToStringSidW(((TOKEN_USER *)buf)->User.Sid, &text)) {
                sid_text = text;
                LocalFree(text);
            }
        }
        CloseHandle(token);
    }
    if (sid_text.empty()) {
        Log(L"Server: can't read this process's user");
        return false;
    }

    std::wstring sddl = L"D:P(A;;GA;;;" + sid_text + L")";
    PSECURITY_DESCRIPTOR sd = NULL;
    if (! ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.c_str(), SDDL_REVISION_1, &sd, NULL)) {
        Log(L"Server: can't build the pipe's security descriptor (%u)", GetLastError());
        return false;
    }

    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    std::wstring name = CTL_PIPE_PREFIX + std::to_wstring(Ctl_SessionId());

    Server_Pipe = CreateNamedPipeW(name.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1, Server_BufferSize, Server_BufferSize, 0, &sa);

    LocalFree(sd);

    if (Server_Pipe == INVALID_HANDLE_VALUE) {
        Log(L"Server: can't create %s (%u)", name.c_str(), GetLastError());
        return false;
    }

    Log(L"Server: listening on %s", name.c_str());
    return true;
}

bool Init()
{
    return Server_CreatePipe();
}

static bool Server_Wait(HANDLE pipe, OVERLAPPED &ov, HANDLE shutdown_event, DWORD &bytes)
{
    HANDLE handles[2] = { ov.hEvent, shutdown_event };
    DWORD wait = WaitForMultipleObjects(2, handles, FALSE, INFINITE);
    if (wait != WAIT_OBJECT_0) {
        CancelIoEx(pipe, &ov);
        GetOverlappedResult(pipe, &ov, &bytes, TRUE);
        return false;
    }
    return GetOverlappedResult(pipe, &ov, &bytes, FALSE) != FALSE;
}

static void Server_ServeClient(const std::shared_ptr<Connection> &conn, HANDLE shutdown_event)
{
    std::vector<char> buf(Server_BufferSize);
    std::string pending;

    HANDLE read_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (! read_event)
        return;

    for (;;) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = read_event;
        ResetEvent(read_event);

        DWORD bytes = 0;
        BOOL ok = ReadFile(conn->pipe, buf.data(), (DWORD)buf.size(), &bytes, &ov);
        if (! ok) {
            if (GetLastError() != ERROR_IO_PENDING)
                break;
            if (! Server_Wait(conn->pipe, ov, shutdown_event, bytes))
                break;
        }
        if (bytes == 0)
            continue;

        pending.append(buf.data(), bytes);

        size_t start = 0;
        for (;;) {
            size_t nl = pending.find('\n', start);
            if (nl == std::string::npos)
                break;
            std::string line = pending.substr(start, nl - start);
            if (! line.empty() && line.back() == '\r')
                line.pop_back();
            if (! line.empty())
                Server_HandleLine(conn, line);
            start = nl + 1;
        }
        pending.erase(0, start);

        if (pending.size() > Server_MaxLine) {
            Log(L"Server: a message longer than %u bytes; dropping the connection", (ULONG)Server_MaxLine);
            break;
        }

        if (conn->broken)
            break;
    }

    CloseHandle(read_event);
}

void Run(HANDLE shutdown_event)
{
    HANDLE connect_event = CreateEventW(NULL, TRUE, FALSE, NULL);

    while (WaitForSingleObject(shutdown_event, 0) != WAIT_OBJECT_0) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = connect_event;
        ResetEvent(connect_event);

        BOOL connected = ConnectNamedPipe(Server_Pipe, &ov);
        if (! connected) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                DWORD bytes;
                if (! Server_Wait(Server_Pipe, ov, shutdown_event, bytes))
                    break;
            } else if (err != ERROR_PIPE_CONNECTED) {
                Log(L"Server: ConnectNamedPipe failed (%u)", err);
                DisconnectNamedPipe(Server_Pipe);
                Sleep(200);
                continue;
            }
        }

        auto conn = std::make_shared<Connection>();
        conn->pipe = Server_Pipe;
        conn->write_event = CreateEventW(NULL, TRUE, FALSE, NULL);

        ULONG pid = 0;
        GetNamedPipeClientProcessId(Server_Pipe, &pid);
        conn->client_pid = pid;
        conn->client_create_time = Process_CreateTimeByPid(pid);

        Log(L"Server: client pid %u connected", pid);

        {
            std::lock_guard<std::mutex> lock(Server_Mutex);
            Server_Current = conn;
        }

        Server_ServeClient(conn, shutdown_event);

        {
            std::lock_guard<std::mutex> lock(Server_Mutex);
            Server_Current.reset();
        }
        {
            std::lock_guard<std::mutex> lock(conn->write_mutex);
            conn->broken = true;
        }

        DisconnectNamedPipe(Server_Pipe);

        Log(L"Server: client pid %u disconnected", pid);
    }

    CloseHandle(connect_event);
}
}
