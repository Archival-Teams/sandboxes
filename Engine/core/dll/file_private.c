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

#define FILE_PRIVATE_FILE_NAME  L"PrivateFolders.dat"


typedef struct _PRIVATE_FOLDER {
    LIST_ELEM list_elem;
    ULONG len;
    WCHAR path[1];
} PRIVATE_FOLDER;


static BOOLEAN File_PrivateFolders_Enabled = FALSE;
static LIST File_PrivateFolders;
static CRITICAL_SECTION File_PrivateFolders_CritSec;
static WCHAR *File_AppDataPaths[2] = { NULL, NULL };


_FX void File_AddPrivateFolder(const WCHAR *path, ULONG len)
{
    PRIVATE_FOLDER *folder = Dll_Alloc(sizeof(PRIVATE_FOLDER) + len * sizeof(WCHAR));
    folder->len = len;
    wmemcpy(folder->path, path, len);
    folder->path[len] = L'\0';

    EnterCriticalSection(&File_PrivateFolders_CritSec);
    List_Insert_After(&File_PrivateFolders, NULL, folder);
    LeaveCriticalSection(&File_PrivateFolders_CritSec);
}


_FX void File_LoadPrivateFolders(void)
{
    WCHAR *name = Dll_Alloc((Dll_BoxFilePathLen + 32) * sizeof(WCHAR));
    wcscpy(name, Dll_BoxFilePath);
    wcscat(name, L"\\" FILE_PRIVATE_FILE_NAME);

    UNICODE_STRING objname;
    OBJECT_ATTRIBUTES objattrs;
    IO_STATUS_BLOCK iosb;
    HANDLE handle;
    RtlInitUnicodeString(&objname, name);
    InitializeObjectAttributes(&objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS status = NtCreateFile(
        &handle, GENERIC_READ | SYNCHRONIZE, &objattrs, &iosb, NULL, 0,
        FILE_SHARE_VALID_FLAGS, FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0);
    Dll_Free(name);
    if (! NT_SUCCESS(status))
        return;

    FILE_STANDARD_INFORMATION info;
    status = NtQueryInformationFile(handle, &iosb, &info, sizeof(info), FileStandardInformation);
    if (NT_SUCCESS(status) && info.EndOfFile.QuadPart) {

        ULONG size = (ULONG)info.EndOfFile.QuadPart;
        WCHAR *text = Dll_Alloc(size + sizeof(WCHAR));
        status = NtReadFile(handle, NULL, NULL, NULL, &iosb, text, size, NULL, NULL);
        if (NT_SUCCESS(status)) {

            text[iosb.Information / sizeof(WCHAR)] = L'\0';
            WCHAR *end;
            for (WCHAR *line = text; (end = wcschr(line, L'\n')) != NULL; line = end + 1)
                File_AddPrivateFolder(line, (ULONG)(end - line));
        }
        Dll_Free(text);
    }

    NtClose(handle);
}


_FX void File_InitPrivateFolders(void)
{
    static const WCHAR *names[2] = { L"APPDATA", L"LOCALAPPDATA" };
    WCHAR path[MAX_PATH];

    if (! AsbxApi_QueryConfBool(NULL, L"PrivateLockedFolders", FALSE))
        return;

    for (ULONG i = 0; i < 2; ++i) {
        ULONG len = GetEnvironmentVariable(names[i], path, MAX_PATH - 1);
        if (len && len < MAX_PATH - 1) {
            wcscat(path, L"\\");
            File_AppDataPaths[i] = File_TranslateDosToNtPathForDatFile(path);
        }
    }

    List_Init(&File_PrivateFolders);
    InitializeCriticalSectionAndSpinCount(&File_PrivateFolders_CritSec, 1000);
    File_LoadPrivateFolders();
    File_PrivateFolders_Enabled = TRUE;
}


_FX BOOLEAN File_IsPrivatePath(const WCHAR *path)
{
    if (! File_PrivateFolders_Enabled)
        return FALSE;

    EnterCriticalSection(&File_PrivateFolders_CritSec);

    PRIVATE_FOLDER *folder = List_Head(&File_PrivateFolders);
    while (folder) {
        if (_wcsnicmp(path, folder->path, folder->len) == 0
                && (path[folder->len] == L'\\' || path[folder->len] == L'\0'))
            break;
        folder = List_Next(folder);
    }

    LeaveCriticalSection(&File_PrivateFolders_CritSec);

    return folder != NULL;
}


_FX BOOLEAN File_IsLockHeldElsewhere(const WCHAR *path)
{
    UNICODE_STRING objname;
    OBJECT_ATTRIBUTES objattrs;
    IO_STATUS_BLOCK iosb;
    HANDLE handle;
    FILE_STANDARD_INFORMATION info;
    ULONG_PTR pids[128];
    BOOLEAN elsewhere = FALSE;

    RtlInitUnicodeString(&objname, path);
    InitializeObjectAttributes(&objattrs, &objname, OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (! NT_SUCCESS(__sys_NtCreateFile(
            &handle, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &objattrs, &iosb, NULL, 0,
            FILE_SHARE_VALID_FLAGS, FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0)))
        return FALSE;

    if (NT_SUCCESS(__sys_NtQueryInformationFile(
                handle, &iosb, &info, sizeof(info), FileStandardInformation))
            && info.EndOfFile.QuadPart == 0
            && NT_SUCCESS(__sys_NtQueryInformationFile(
                handle, &iosb, pids, sizeof(pids), FileProcessIdsUsingFileInformation))) {

        ULONG count = *(ULONG *)pids;
        for (ULONG i = 1; i <= count; ++i) {

            WCHAR box_name[BOXNAME_COUNT] = { 0 };
            if (pids[i] == Dll_ProcessId)
                continue;

            if (NT_SUCCESS(AsbxApi_QueryProcess((HANDLE)pids[i], box_name, NULL, NULL, NULL))
                    && _wcsicmp(box_name, Dll_BoxName) == 0) {
                elsewhere = FALSE;
                break;
            }
            elsewhere = TRUE;
        }
    }

    NtClose(handle);
    return elsewhere;
}


_FX BOOLEAN File_MakeLockedFolderPrivate(const WCHAR *path)
{
    HANDLE handle;
    IO_STATUS_BLOCK iosb;

    if (! File_PrivateFolders_Enabled)
        return FALSE;

    for (ULONG i = 0; i < 2; ++i) {

        const WCHAR *root = File_AppDataPaths[i];
        ULONG root_len = root ? wcslen(root) : 0;
        if (! root_len || _wcsnicmp(path, root, root_len) != 0)
            continue;

        const WCHAR *end = wcsrchr(path + root_len, L'\\');
        if (! end || _wcsnicmp(path + root_len, L"Temp\\", 5) == 0)
            return FALSE;

        if (! File_IsLockHeldElsewhere(path))
            return FALSE;

        ULONG len = (ULONG)(end - path);
        File_AddPrivateFolder(path, len);

        HANDLE mutex = File_AcquireMutex(FILE_VFS_MUTEX);
        if (File_OpenDataFile(FILE_PRIVATE_FILE_NAME, &handle, TRUE)) {
            NtWriteFile(handle, NULL, NULL, NULL, &iosb, (void *)path, len * sizeof(WCHAR), NULL, NULL);
            NtWriteFile(handle, NULL, NULL, NULL, &iosb, L"\n", sizeof(WCHAR), NULL, NULL);
            NtClose(handle);
        }
        File_ReleaseMutex(mutex);

        return TRUE;
    }

    return FALSE;
}
