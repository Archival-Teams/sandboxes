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
#include <atomic>
#include <condition_variable>
#include <deque>
#include <thread>

namespace Server {

static const DWORD Server_BufferSize = 64 * 1024;
static const size_t Server_MaxLine = 4 * 1024 * 1024;
static const LONG Server_MaxInstances = 4;
static const ULONG64 Server_UnregisteredMs = 10000;
static const size_t Server_MaxQueuedEvents = 10000;
static const DWORD Server_DrainMs = 1000;

struct Connection {
    HANDLE pipe = INVALID_HANDLE_VALUE;
    ULONG client_pid = 0;
    ULONG64 client_create_time = 0;
    ULONG64 connected_at = 0;
    std::atomic<bool> reject{ false };

    std::mutex mutex;
    std::condition_variable cv;
    std::deque<std::pair<std::string, bool>> queue;
    size_t queued_events = 0;
    ULONG dropped = 0;
    bool closing = false;
    bool writing = false;
    HANDLE close_event = NULL;
    std::thread writer;

    ~Connection() {
        if (close_event)
            CloseHandle(close_event);
    }

    bool Send(const std::string &line, bool is_event);
    void Start();
    void Close(bool drain);
    void WriterLoop();
};

static std::wstring Server_Name;
static HANDLE Server_NextPipe = INVALID_HANDLE_VALUE;
static std::mutex Server_Mutex;
static std::weak_ptr<Connection> Server_OwnerConn;
static std::atomic<LONG> Server_Active{ 0 };

bool Connection::Send(const std::string &line, bool is_event)
{
    std::lock_guard<std::mutex> lock(mutex);
    if (closing)
        return false;
    if (is_event && queued_events >= Server_MaxQueuedEvents) {
        ++dropped;
        return false;
    }
    queue.emplace_back(line, is_event);
    if (is_event)
        ++queued_events;
    cv.notify_one();
    return true;
}

void Connection::Start()
{
    close_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    writer = std::thread([this]() { WriterLoop(); });
}

void Connection::Close(bool drain)
{
    {
        std::unique_lock<std::mutex> lock(mutex);
        if (drain)
            cv.wait_for(lock, std::chrono::milliseconds(Server_DrainMs), [this]() { return queue.empty() && ! writing; });
        closing = true;
    }
    SetEvent(close_event);
    cv.notify_all();
    if (writer.joinable())
        writer.join();
}

void Connection::WriterLoop()
{
    HANDLE write_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (! write_event)
        return;

    for (;;) {
        std::string data;
        {
            std::unique_lock<std::mutex> lock(mutex);
            cv.wait(lock, [this]() { return closing || ! queue.empty() || dropped; });
            if (closing)
                break;
            if (dropped) {
                Json body = Json::MakeObject();
                body["count"] = dropped;
                Json msg = Json::MakeObject();
                msg["event"] = "events.dropped";
                msg["data"] = body;
                data = msg.Dump();
                dropped = 0;
            } else {
                data = queue.front().first;
                if (queue.front().second)
                    --queued_events;
                queue.pop_front();
            }
            writing = true;
            cv.notify_all();
        }
        data += "\n";

        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = write_event;
        ResetEvent(write_event);

        DWORD written = 0;
        BOOL ok = WriteFile(pipe, data.data(), (DWORD)data.size(), &written, &ov);
        if (! ok && GetLastError() == ERROR_IO_PENDING) {
            HANDLE handles[2] = { write_event, close_event };
            if (WaitForMultipleObjects(2, handles, FALSE, INFINITE) != WAIT_OBJECT_0) {
                CancelIoEx(pipe, &ov);
                GetOverlappedResult(pipe, &ov, &written, TRUE);
                break;
            }
            ok = GetOverlappedResult(pipe, &ov, &written, FALSE);
        }
        if (! ok || written != data.size()) {
            std::lock_guard<std::mutex> lock(mutex);
            closing = true;
            writing = false;
            reject = true;
            cv.notify_all();
            break;
        }
        {
            std::lock_guard<std::mutex> lock(mutex);
            writing = false;
        }
        cv.notify_all();
    }

    {
        std::lock_guard<std::mutex> lock(mutex);
        writing = false;
    }
    cv.notify_all();
    CloseHandle(write_event);
}

void SendEvent(const char *name, const Json &body)
{
    std::shared_ptr<Connection> conn;
    {
        std::lock_guard<std::mutex> lock(Server_Mutex);
        conn = Server_OwnerConn.lock();
    }
    if (! conn || ! Owner::IsOwner(conn->client_pid, conn->client_create_time))
        return;

    Json msg = Json::MakeObject();
    msg["event"] = name;
    msg["data"] = body;
    conn->Send(msg.Dump(), true);
}

static void Server_SetOwnerConnection(const std::shared_ptr<Connection> &conn)
{
    std::lock_guard<std::mutex> lock(Server_Mutex);
    Server_OwnerConn = conn;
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
    conn->Send(reply.Dump(), false);
}

static void Server_HandleLine(const std::shared_ptr<Connection> &conn, const std::string &line)
{
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, line.data(), (int)line.size(), NULL, 0) == 0) {
        Server_Reply(conn, Json(), false, Json(), "bad_request", "the message is not valid UTF-8");
        return;
    }

    Json request;
    std::string parse_error;
    if (! Json::Parse(line, request, parse_error) || ! request.IsObject()) {
        Server_Reply(conn, Json(), false, Json(), "bad_request", parse_error.empty() ? "not a JSON object" : parse_error);
        return;
    }

    if (! request.Find("id") || request.Get("id").IsNull()) {
        Server_Reply(conn, Json(), false, Json(), "bad_request", "a request needs an \"id\"");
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

    if (is_owner)
        Server_SetOwnerConnection(conn);

    if (op != "hello" && op != "owner.register") {
        if (! owner_ready) {
            Server_Reply(conn, id, false, Json(), "no_owner", "register as the owner first (owner.register)");
            return;
        }
        if (! is_owner) {
            Server_Reply(conn, id, false, Json(), "not_owner", "this connection is not the owner's");
            conn->reject = true;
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
        if (op == "owner.register" && code.empty())
            Server_SetOwnerConnection(conn);
        Server_Reply(conn, id, code.empty(), result, code, message);
        if (op == "owner.register" && ! code.empty() && Owner::IsRegistered()
                && ! Owner::IsOwner(conn->client_pid, conn->client_create_time))
            conn->reject = true;
    }).detach();
}

static HANDLE Server_CreateInstance(bool first)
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
        return INVALID_HANDLE_VALUE;
    }

    std::wstring sddl = L"D:P(A;;GA;;;" + sid_text + L")";
    PSECURITY_DESCRIPTOR sd = NULL;
    if (! ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.c_str(), SDDL_REVISION_1, &sd, NULL)) {
        Log(L"Server: can't build the pipe's security descriptor (%u)", GetLastError());
        return INVALID_HANDLE_VALUE;
    }

    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    DWORD open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if (first)
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;

    HANDLE pipe = CreateNamedPipeW(Server_Name.c_str(), open_mode,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        Server_MaxInstances, Server_BufferSize, Server_BufferSize, 0, &sa);

    LocalFree(sd);

    if (pipe == INVALID_HANDLE_VALUE)
        Log(L"Server: can't create %s (%u)", Server_Name.c_str(), GetLastError());
    return pipe;
}

bool Init(const std::wstring &pipe_name)
{
    if (pipe_name.empty())
        Server_Name = CTL_PIPE_PREFIX + std::to_wstring(Ctl_SessionId());
    else
        Server_Name = L"\\\\.\\pipe\\" + pipe_name;

    Server_NextPipe = Server_CreateInstance(true);
    if (Server_NextPipe == INVALID_HANDLE_VALUE)
        return false;

    Log(L"Server: listening on %s", Server_Name.c_str());
    return true;
}

static bool Server_ShouldDrop(const std::shared_ptr<Connection> &conn)
{
    if (conn->reject)
        return true;
    if (Owner::IsOwner(conn->client_pid, conn->client_create_time))
        return false;
    return Ctl_NowMs() - conn->connected_at > Server_UnregisteredMs;
}

static void Server_ServeClient(std::shared_ptr<Connection> conn, HANDLE shutdown_event)
{
    std::vector<char> buf(Server_BufferSize);
    std::string pending;

    HANDLE read_event = CreateEventW(NULL, TRUE, FALSE, NULL);

    while (read_event && ! Server_ShouldDrop(conn)) {

        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = read_event;
        ResetEvent(read_event);

        DWORD bytes = 0;
        BOOL ok = ReadFile(conn->pipe, buf.data(), (DWORD)buf.size(), &bytes, &ov);
        if (! ok) {
            if (GetLastError() != ERROR_IO_PENDING)
                break;
            bool aborted = false;
            for (;;) {
                HANDLE handles[2] = { read_event, shutdown_event };
                DWORD wait = WaitForMultipleObjects(2, handles, FALSE, 1000);
                if (wait == WAIT_OBJECT_0) {
                    ok = GetOverlappedResult(conn->pipe, &ov, &bytes, FALSE);
                    break;
                }
                if (wait != WAIT_TIMEOUT || Server_ShouldDrop(conn)) {
                    CancelIoEx(conn->pipe, &ov);
                    GetOverlappedResult(conn->pipe, &ov, &bytes, TRUE);
                    aborted = true;
                    break;
                }
            }
            if (aborted || ! ok)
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
    }

    if (read_event)
        CloseHandle(read_event);
}

static void Server_Session(std::shared_ptr<Connection> conn, HANDLE shutdown_event)
{
    Log(L"Server: client pid %u connected", conn->client_pid);

    Server_ServeClient(conn, shutdown_event);

    conn->Close(true);
    CloseHandle(conn->pipe);
    conn->pipe = INVALID_HANDLE_VALUE;

    Log(L"Server: client pid %u disconnected", conn->client_pid);

    --Server_Active;
}

void Run(HANDLE shutdown_event)
{
    HANDLE connect_event = CreateEventW(NULL, TRUE, FALSE, NULL);

    while (WaitForSingleObject(shutdown_event, 0) != WAIT_OBJECT_0) {

        if (Server_Active >= Server_MaxInstances) {
            WaitForSingleObject(shutdown_event, 200);
            continue;
        }

        HANDLE pipe = Server_NextPipe;
        Server_NextPipe = INVALID_HANDLE_VALUE;
        if (pipe == INVALID_HANDLE_VALUE)
            pipe = Server_CreateInstance(false);
        if (pipe == INVALID_HANDLE_VALUE) {
            WaitForSingleObject(shutdown_event, 1000);
            continue;
        }

        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = connect_event;
        ResetEvent(connect_event);

        bool connected = ConnectNamedPipe(pipe, &ov) != FALSE;
        if (! connected) {
            DWORD err = GetLastError();
            if (err == ERROR_PIPE_CONNECTED)
                connected = true;
            else if (err == ERROR_IO_PENDING) {
                HANDLE handles[2] = { connect_event, shutdown_event };
                if (WaitForMultipleObjects(2, handles, FALSE, INFINITE) == WAIT_OBJECT_0) {
                    DWORD bytes;
                    connected = GetOverlappedResult(pipe, &ov, &bytes, FALSE) != FALSE;
                } else {
                    CancelIoEx(pipe, &ov);
                    DWORD bytes;
                    GetOverlappedResult(pipe, &ov, &bytes, TRUE);
                }
            } else
                Log(L"Server: ConnectNamedPipe failed (%u)", err);
        }

        if (! connected) {
            CloseHandle(pipe);
            continue;
        }

        auto conn = std::make_shared<Connection>();
        conn->pipe = pipe;
        conn->connected_at = Ctl_NowMs();

        ULONG pid = 0;
        GetNamedPipeClientProcessId(pipe, &pid);
        conn->client_pid = pid;
        conn->client_create_time = Process_CreateTimeByPid(pid);
        conn->Start();

        ++Server_Active;
        std::thread(Server_Session, conn, shutdown_event).detach();
    }

    if (Server_NextPipe != INVALID_HANDLE_VALUE)
        CloseHandle(Server_NextPipe);
    CloseHandle(connect_event);
}

}
