/*
 * collector/winfsp_sensor.cpp
 * ===========================
 * Native Windows WinFsp (FUSE-for-Windows) Synchronous Pre-Write Passthrough Sensor.
 *
 * Mirrors Linux collector/fanotify_sensor.c on Windows:
 *   - Exposes a backing directory as a protected WinFsp filesystem mount
 *     (drive letter e.g. Z: or directory mount) without kernel C driver risk.
 *   - Captures exact caller PID synchronously during Create/Open/Rename via
 *     FspFileSystemOperationProcessId() and stores OwnerPid in PTFS_FILE_CONTEXT.
 *   - With --sync-perm, holds write-intent Open / Overwrite / Write / Rename /
 *     SetDelete on regular files until Python Stage 10 captures a pre-write
 *     JournalVault snapshot and replies ALLOW <seq> or DENY <seq>.
 *   - Supports DENY_PID <pid> / ALLOW_PID <pid> / ADD_SAFE_PID <pid> / QUIT
 *     over stdin and skips reads from safe/self PIDs with zero deadlock.
 */

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

// Must include <winfsp/winfsp.h> BEFORE <windows.h> so WinFsp handles
// WIN32_NO_STATUS / <winternl.h> / <ntstatus.h> cleanly without PNTSTATUS collisions.
#pragma warning(push)
#pragma warning(disable: 4324 4200 4201)
#include <winfsp/winfsp.h>
#pragma warning(pop)
#include <strsafe.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#define ARDS_ALLOCATION_UNIT 4096
#define ARDS_FULLPATH_SIZE   (MAX_PATH + FSP_FSCTL_TRANSACT_PATH_SIZEMAX / sizeof(WCHAR))

namespace {

static double NowEpochSeconds() {
    auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration<double>(now).count();
}

static std::string WideToUtf8(const std::wstring& ws) {
    if (ws.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, ws.data(), (int)ws.size(), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out((size_t)needed, '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), (int)ws.size(), &out[0], needed, nullptr, nullptr);
    return out;
}

static std::string EscapeJson(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", (unsigned int)c);
                    out += buf;
                } else {
                    out += char(c);
                }
        }
    }
    return out;
}

struct PermWaiter {
    std::mutex mu;
    std::condition_variable cv;
    bool decided = false;
    bool allow = true;
};

struct PtfsContext {
    FSP_FILE_SYSTEM* FileSystem = nullptr;
    std::wstring BackingRoot;
    std::wstring MountPoint;
    bool SyncPerm = false;
    int PermTimeoutMs = 5000;
    uint32_t SelfPid = 0;

    std::atomic<bool> Running{true};
    std::mutex CtrlMu;
    std::mutex OutMu;
    uint64_t NextSeq = 1;
    std::unordered_set<uint32_t> SafePids;
    std::unordered_set<uint32_t> DeniedPids;
    std::unordered_map<uint64_t, std::shared_ptr<PermWaiter>> PendingPerms;
};

struct PtfsFileContext {
    HANDLE Handle = INVALID_HANDLE_VALUE;
    PVOID DirBuffer = nullptr;
    uint32_t OwnerPid = 0;
    bool IsDirectory = false;
    bool PermVerified = false;
    std::wstring RelativeName;
    std::wstring BackingPath;
};

static PtfsContext* g_ctx = nullptr;

static std::wstring BuildVirtualPath(const PtfsContext* ctx, const std::wstring& rel) {
    if (!ctx) return rel;
    std::wstring m = ctx->MountPoint;
    while (!m.empty() && m.back() == L'\\') m.pop_back();
    if (rel.empty() || rel == L"\\") return m + L"\\";
    if (rel.front() == L'\\') return m + rel;
    return m + L"\\" + rel;
}

static bool BuildBackingPath(const PtfsContext* ctx, const wchar_t* file_name, WCHAR out_buf[ARDS_FULLPATH_SIZE]) {
    if (!ctx || !file_name) return false;
    return SUCCEEDED(StringCbPrintfW(
        out_buf,
        ARDS_FULLPATH_SIZE * sizeof(WCHAR),
        L"%s%s",
        ctx->BackingRoot.c_str(),
        file_name
    ));
}

static void EmitJsonLine(PtfsContext* ctx, const std::string& json_line) {
    std::lock_guard<std::mutex> lk(ctx->OutMu);
    std::cout << json_line << "\n" << std::flush;
}

static void EmitIoEvent(
    PtfsContext* ctx,
    const char* op,
    uint32_t pid,
    const std::wstring& vpath,
    const std::wstring& dest_vpath,
    bool is_dir,
    uint64_t bytes_delta
) {
    if (!ctx || pid == 0) return;
    {
        std::lock_guard<std::mutex> lk(ctx->CtrlMu);
        if (ctx->SafePids.find(pid) != ctx->SafePids.end()) return;
    }
    uint64_t seq = 0;
    {
        std::lock_guard<std::mutex> lk(ctx->CtrlMu);
        seq = ctx->NextSeq++;
    }
    std::string dest_json = dest_vpath.empty()
        ? "null"
        : ("\"" + EscapeJson(WideToUtf8(dest_vpath)) + "\"");

    std::string line =
        std::string("{\"seq\":") + std::to_string(seq) +
        ",\"pid\":" + std::to_string(pid) +
        ",\"operation\":\"" + op + "\"" +
        ",\"file_path\":\"" + EscapeJson(WideToUtf8(vpath)) + "\"" +
        ",\"dest_path\":" + dest_json +
        ",\"timestamp\":" + std::to_string(NowEpochSeconds()) +
        ",\"is_directory\":" + (is_dir ? "true" : "false") +
        ",\"pid_source\":\"winfsp\"" +
        ",\"bytes_delta\":" + std::to_string(bytes_delta) +
        "}";
    EmitJsonLine(ctx, line);
}

static bool CheckAndWaitPreWritePerm(
    PtfsContext* ctx,
    uint32_t pid,
    const std::wstring& vpath,
    const std::wstring& backing_path,
    bool is_dir
) {
    if (!ctx || pid == 0 || is_dir) return true;

    std::shared_ptr<PermWaiter> waiter;
    uint64_t seq = 0;
    {
        std::lock_guard<std::mutex> lk(ctx->CtrlMu);
        if (ctx->SafePids.find(pid) != ctx->SafePids.end()) {
            return true;
        }
        if (ctx->DeniedPids.find(pid) != ctx->DeniedPids.end()) {
            std::string denied =
                std::string("{\"seq\":0,\"pid\":") + std::to_string(pid) +
                ",\"operation\":\"OPEN_PERM_DENIED\"" +
                ",\"file_path\":\"" + EscapeJson(WideToUtf8(vpath)) + "\"" +
                ",\"timestamp\":" + std::to_string(NowEpochSeconds()) +
                ",\"pid_source\":\"winfsp\"}";
            EmitJsonLine(ctx, denied);
            return false;
        }
        if (!ctx->SyncPerm) {
            return true;
        }
        seq = ctx->NextSeq++;
        waiter = std::make_shared<PermWaiter>();
        ctx->PendingPerms.emplace(seq, waiter);
    }

    std::string req =
        std::string("{\"seq\":") + std::to_string(seq) +
        ",\"pid\":" + std::to_string(pid) +
        ",\"operation\":\"PRE_OPEN_PERM\"" +
        ",\"file_path\":\"" + EscapeJson(WideToUtf8(vpath)) + "\"" +
        ",\"backing_path\":\"" + EscapeJson(WideToUtf8(backing_path)) + "\"" +
        ",\"timestamp\":" + std::to_string(NowEpochSeconds()) +
        ",\"is_directory\":false" +
        ",\"pid_source\":\"winfsp\"}";
    EmitJsonLine(ctx, req);

    bool decision = true;
    {
        std::unique_lock<std::mutex> wlk(waiter->mu);
        bool signaled = waiter->cv.wait_for(
            wlk,
            std::chrono::milliseconds(ctx->PermTimeoutMs),
            [&]() { return waiter->decided || !ctx->Running.load(); }
        );
        decision = signaled ? waiter->allow : true; // fail-open if Python monitor dead
    }

    {
        std::lock_guard<std::mutex> lk(ctx->CtrlMu);
        ctx->PendingPerms.erase(seq);
    }
    return decision;
}

static NTSTATUS GetFileInfoInternal(HANDLE handle, FSP_FSCTL_FILE_INFO* file_info) {
    BY_HANDLE_FILE_INFORMATION bhfi{};
    if (!GetFileInformationByHandle(handle, &bhfi)) {
        return FspNtStatusFromWin32(GetLastError());
    }
    file_info->FileAttributes = bhfi.dwFileAttributes;
    file_info->ReparseTag = 0;
    file_info->FileSize = (UINT64(bhfi.nFileSizeHigh) << 32) | UINT64(bhfi.nFileSizeLow);
    file_info->AllocationSize = (file_info->FileSize + ARDS_ALLOCATION_UNIT - 1) / ARDS_ALLOCATION_UNIT * ARDS_ALLOCATION_UNIT;
    file_info->CreationTime = reinterpret_cast<PLARGE_INTEGER>(&bhfi.ftCreationTime)->QuadPart;
    file_info->LastAccessTime = reinterpret_cast<PLARGE_INTEGER>(&bhfi.ftLastAccessTime)->QuadPart;
    file_info->LastWriteTime = reinterpret_cast<PLARGE_INTEGER>(&bhfi.ftLastWriteTime)->QuadPart;
    file_info->ChangeTime = file_info->LastWriteTime;
    file_info->IndexNumber = (UINT64(bhfi.nFileIndexHigh) << 32) | UINT64(bhfi.nFileIndexLow);
    file_info->HardLinks = 0;
    return STATUS_SUCCESS;
}

static NTSTATUS FsGetVolumeInfo(FSP_FILE_SYSTEM* fs, FSP_FSCTL_VOLUME_INFO* vol_info) {
    auto* ctx = static_cast<PtfsContext*>(fs->UserContext);
    WCHAR root[MAX_PATH]{};
    ULARGE_INTEGER total{}, free_sp{};
    if (!GetVolumePathNameW(ctx->BackingRoot.c_str(), root, MAX_PATH)) {
        return FspNtStatusFromWin32(GetLastError());
    }
    if (!GetDiskFreeSpaceExW(root, nullptr, &total, &free_sp)) {
        return FspNtStatusFromWin32(GetLastError());
    }
    vol_info->TotalSize = total.QuadPart;
    vol_info->FreeSize = free_sp.QuadPart;
    return STATUS_SUCCESS;
}

static NTSTATUS FsSetVolumeLabel(FSP_FILE_SYSTEM*, PWSTR, FSP_FSCTL_VOLUME_INFO*) {
    return STATUS_INVALID_DEVICE_REQUEST;
}

static NTSTATUS FsGetSecurityByName(
    FSP_FILE_SYSTEM* fs,
    PWSTR file_name,
    PUINT32 p_attrs,
    PSECURITY_DESCRIPTOR sec_desc,
    SIZE_T* p_sec_size
) {
    auto* ctx = static_cast<PtfsContext*>(fs->UserContext);
    WCHAR full_path[ARDS_FULLPATH_SIZE]{};
    if (!BuildBackingPath(ctx, file_name, full_path)) return STATUS_OBJECT_NAME_INVALID;

    HANDLE h = CreateFileW(
        full_path, FILE_READ_ATTRIBUTES | READ_CONTROL, 0, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr
    );
    if (h == INVALID_HANDLE_VALUE) {
        return FspNtStatusFromWin32(GetLastError());
    }
    NTSTATUS res = STATUS_SUCCESS;
    if (p_attrs) {
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag))) {
            res = FspNtStatusFromWin32(GetLastError());
            CloseHandle(h);
            return res;
        }
        *p_attrs = tag.FileAttributes;
    }
    if (p_sec_size) {
        DWORD needed = 0;
        if (!GetKernelObjectSecurity(
                h,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                sec_desc,
                static_cast<DWORD>(*p_sec_size),
                &needed)) {
            *p_sec_size = needed;
            res = FspNtStatusFromWin32(GetLastError());
            CloseHandle(h);
            return res;
        }
        *p_sec_size = needed;
    }
    CloseHandle(h);
    return STATUS_SUCCESS;
}

static NTSTATUS FsCreate(
    FSP_FILE_SYSTEM* fs,
    PWSTR file_name,
    UINT32 create_options,
    UINT32 granted_access,
    UINT32 file_attrs,
    PSECURITY_DESCRIPTOR sec_desc,
    UINT64 /*alloc_size*/,
    PVOID* p_file_ctx,
    FSP_FSCTL_FILE_INFO* file_info
) {
    auto* ctx = static_cast<PtfsContext*>(fs->UserContext);
    WCHAR full_path[ARDS_FULLPATH_SIZE]{};
    if (!BuildBackingPath(ctx, file_name, full_path)) return STATUS_OBJECT_NAME_INVALID;

    uint32_t pid = FspFileSystemOperationProcessId();
    bool is_dir = (create_options & FILE_DIRECTORY_FILE) != 0;
    std::wstring rel = file_name ? std::wstring(file_name) : std::wstring();
    std::wstring vpath = BuildVirtualPath(ctx, rel);

    // Block denied PIDs immediately on file/dir creation
    {
        std::lock_guard<std::mutex> lk(ctx->CtrlMu);
        if (pid > 0 && ctx->DeniedPids.find(pid) != ctx->DeniedPids.end()) {
            return STATUS_ACCESS_DENIED;
        }
    }

    auto* fctx = new PtfsFileContext();
    fctx->OwnerPid = pid;
    fctx->IsDirectory = is_dir;
    fctx->PermVerified = true;
    fctx->RelativeName = rel;
    fctx->BackingPath = full_path;

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sec_desc;
    sa.bInheritHandle = FALSE;

    ULONG flags = FILE_FLAG_BACKUP_SEMANTICS;
    if (create_options & FILE_DELETE_ON_CLOSE) flags |= FILE_FLAG_DELETE_ON_CLOSE;
    if (is_dir) {
        flags |= FILE_FLAG_POSIX_SEMANTICS;
        file_attrs |= FILE_ATTRIBUTE_DIRECTORY;
    } else {
        file_attrs &= ~FILE_ATTRIBUTE_DIRECTORY;
    }
    if (file_attrs == 0) file_attrs = FILE_ATTRIBUTE_NORMAL;

    fctx->Handle = CreateFileW(
        full_path, granted_access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        &sa, CREATE_NEW, flags | file_attrs, nullptr
    );
    if (fctx->Handle == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        delete fctx;
        return FspNtStatusFromWin32(err);
    }

    NTSTATUS st = GetFileInfoInternal(fctx->Handle, file_info);
    if (NT_SUCCESS(st)) {
        *p_file_ctx = fctx;
        EmitIoEvent(ctx, "created", pid, vpath, L"", is_dir, 0);
    } else {
        CloseHandle(fctx->Handle);
        delete fctx;
    }
    return st;
}

static NTSTATUS FsOpen(
    FSP_FILE_SYSTEM* fs,
    PWSTR file_name,
    UINT32 create_options,
    UINT32 granted_access,
    PVOID* p_file_ctx,
    FSP_FSCTL_FILE_INFO* file_info
) {
    auto* ctx = static_cast<PtfsContext*>(fs->UserContext);
    WCHAR full_path[ARDS_FULLPATH_SIZE]{};
    if (!BuildBackingPath(ctx, file_name, full_path)) return STATUS_OBJECT_NAME_INVALID;

    uint32_t pid = FspFileSystemOperationProcessId();
    std::wstring rel = file_name ? std::wstring(file_name) : std::wstring();
    std::wstring vpath = BuildVirtualPath(ctx, rel);

    DWORD attrs = GetFileAttributesW(full_path);
    bool is_dir = (attrs != INVALID_FILE_ATTRIBUTES) && ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0);

    bool write_intent = (granted_access & (
        FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE |
        GENERIC_WRITE | GENERIC_ALL
    )) != 0;

    if (!is_dir && write_intent && attrs != INVALID_FILE_ATTRIBUTES) {
        if (!CheckAndWaitPreWritePerm(ctx, pid, vpath, full_path, false)) {
            return STATUS_ACCESS_DENIED;
        }
    }

    auto* fctx = new PtfsFileContext();
    fctx->OwnerPid = pid;
    fctx->IsDirectory = is_dir;
    fctx->PermVerified = write_intent;
    fctx->RelativeName = rel;
    fctx->BackingPath = full_path;

    ULONG flags = FILE_FLAG_BACKUP_SEMANTICS;
    if (create_options & FILE_DELETE_ON_CLOSE) flags |= FILE_FLAG_DELETE_ON_CLOSE;

    fctx->Handle = CreateFileW(
        full_path, granted_access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, flags, nullptr
    );
    if (fctx->Handle == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        delete fctx;
        return FspNtStatusFromWin32(err);
    }

    NTSTATUS st = GetFileInfoInternal(fctx->Handle, file_info);
    if (NT_SUCCESS(st)) {
        fctx->IsDirectory = (file_info->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        *p_file_ctx = fctx;
    } else {
        CloseHandle(fctx->Handle);
        delete fctx;
    }
    return st;
}

static NTSTATUS FsOverwrite(
    FSP_FILE_SYSTEM* fs,
    PVOID file_ctx0,
    UINT32 file_attrs,
    BOOLEAN replace_attrs,
    UINT64 /*alloc_size*/,
    FSP_FSCTL_FILE_INFO* file_info
) {
    auto* ctx = static_cast<PtfsContext*>(fs->UserContext);
    auto* fctx = static_cast<PtfsFileContext*>(file_ctx0);
    if (!fctx || fctx->Handle == INVALID_HANDLE_VALUE) return STATUS_INVALID_HANDLE;

    if (!fctx->IsDirectory) {
        std::wstring vpath = BuildVirtualPath(ctx, fctx->RelativeName);
        if (!CheckAndWaitPreWritePerm(ctx, fctx->OwnerPid, vpath, fctx->BackingPath, false)) {
            return STATUS_ACCESS_DENIED;
        }
        fctx->PermVerified = true;
    }

    HANDLE h = fctx->Handle;
    FILE_BASIC_INFO basic{};
    FILE_ALLOCATION_INFO alloc{};
    FILE_ATTRIBUTE_TAG_INFO tag{};

    if (replace_attrs) {
        if (file_attrs == 0) file_attrs = FILE_ATTRIBUTE_NORMAL;
        basic.FileAttributes = file_attrs;
        if (!SetFileInformationByHandle(h, FileBasicInfo, &basic, sizeof(basic))) {
            return FspNtStatusFromWin32(GetLastError());
        }
    } else if (file_attrs != 0) {
        if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag))) {
            return FspNtStatusFromWin32(GetLastError());
        }
        basic.FileAttributes = file_attrs | tag.FileAttributes;
        if (basic.FileAttributes ^ file_attrs) {
            if (!SetFileInformationByHandle(h, FileBasicInfo, &basic, sizeof(basic))) {
                return FspNtStatusFromWin32(GetLastError());
            }
        }
    }

    if (!SetFileInformationByHandle(h, FileAllocationInfo, &alloc, sizeof(alloc))) {
        return FspNtStatusFromWin32(GetLastError());
    }

    NTSTATUS st = GetFileInfoInternal(h, file_info);
    if (NT_SUCCESS(st)) {
        EmitIoEvent(ctx, "modified", fctx->OwnerPid, BuildVirtualPath(ctx, fctx->RelativeName), L"", fctx->IsDirectory, 0);
    }
    return st;
}

static VOID FsCleanup(FSP_FILE_SYSTEM* fs, PVOID file_ctx0, PWSTR file_name, ULONG flags) {
    auto* ctx = static_cast<PtfsContext*>(fs->UserContext);
    auto* fctx = static_cast<PtfsFileContext*>(file_ctx0);
    if (!fctx) return;

    if (flags & FspCleanupDelete) {
        std::wstring vpath = BuildVirtualPath(ctx, file_name ? std::wstring(file_name) : fctx->RelativeName);
        EmitIoEvent(ctx, "deleted", fctx->OwnerPid, vpath, L"", fctx->IsDirectory, 0);
        if (fctx->Handle != INVALID_HANDLE_VALUE) {
            CloseHandle(fctx->Handle);
            fctx->Handle = INVALID_HANDLE_VALUE;
        }
    }
}

static VOID FsClose(FSP_FILE_SYSTEM*, PVOID file_ctx0) {
    auto* fctx = static_cast<PtfsFileContext*>(file_ctx0);
    if (!fctx) return;
    if (fctx->Handle != INVALID_HANDLE_VALUE) {
        CloseHandle(fctx->Handle);
    }
    FspFileSystemDeleteDirectoryBuffer(&fctx->DirBuffer);
    delete fctx;
}

static NTSTATUS FsRead(
    FSP_FILE_SYSTEM*,
    PVOID file_ctx0,
    PVOID buffer,
    UINT64 offset,
    ULONG length,
    PULONG p_bytes
) {
    auto* fctx = static_cast<PtfsFileContext*>(file_ctx0);
    OVERLAPPED ov{};
    ov.Offset = static_cast<DWORD>(offset);
    ov.OffsetHigh = static_cast<DWORD>(offset >> 32);
    if (!ReadFile(fctx->Handle, buffer, length, p_bytes, &ov)) {
        return FspNtStatusFromWin32(GetLastError());
    }
    return STATUS_SUCCESS;
}

static NTSTATUS FsWrite(
    FSP_FILE_SYSTEM* fs,
    PVOID file_ctx0,
    PVOID buffer,
    UINT64 offset,
    ULONG length,
    BOOLEAN /*write_to_eof*/,
    BOOLEAN constrained_io,
    PULONG p_bytes,
    FSP_FSCTL_FILE_INFO* file_info
) {
    auto* ctx = static_cast<PtfsContext*>(fs->UserContext);
    auto* fctx = static_cast<PtfsFileContext*>(file_ctx0);
    if (!fctx || fctx->Handle == INVALID_HANDLE_VALUE) return STATUS_INVALID_HANDLE;

    if (!fctx->IsDirectory) {
        // Re-check denied PID on every Write, and acquire sync pre-write perm if not checked at Open
        std::wstring vpath = BuildVirtualPath(ctx, fctx->RelativeName);
        if (!fctx->PermVerified) {
            if (!CheckAndWaitPreWritePerm(ctx, fctx->OwnerPid, vpath, fctx->BackingPath, false)) {
                return STATUS_ACCESS_DENIED;
            }
            fctx->PermVerified = true;
        } else {
            std::lock_guard<std::mutex> lk(ctx->CtrlMu);
            if (fctx->OwnerPid > 0 && ctx->DeniedPids.find(fctx->OwnerPid) != ctx->DeniedPids.end()) {
                return STATUS_ACCESS_DENIED;
            }
        }
    }

    LARGE_INTEGER fsz{};
    if (constrained_io) {
        if (!GetFileSizeEx(fctx->Handle, &fsz)) {
            return FspNtStatusFromWin32(GetLastError());
        }
        if (offset >= static_cast<UINT64>(fsz.QuadPart)) return STATUS_SUCCESS;
        if (offset + length > static_cast<UINT64>(fsz.QuadPart)) {
            length = static_cast<ULONG>(static_cast<UINT64>(fsz.QuadPart) - offset);
        }
    }

    OVERLAPPED ov{};
    ov.Offset = static_cast<DWORD>(offset);
    ov.OffsetHigh = static_cast<DWORD>(offset >> 32);
    if (!WriteFile(fctx->Handle, buffer, length, p_bytes, &ov)) {
        return FspNtStatusFromWin32(GetLastError());
    }

    NTSTATUS st = GetFileInfoInternal(fctx->Handle, file_info);
    if (NT_SUCCESS(st)) {
        ULONG written = p_bytes ? *p_bytes : length;
        EmitIoEvent(ctx, "modified", fctx->OwnerPid, BuildVirtualPath(ctx, fctx->RelativeName), L"", fctx->IsDirectory, written);
    }
    return st;
}

static NTSTATUS FsFlush(FSP_FILE_SYSTEM*, PVOID file_ctx0, FSP_FSCTL_FILE_INFO* file_info) {
    auto* fctx = static_cast<PtfsFileContext*>(file_ctx0);
    if (!fctx || fctx->Handle == INVALID_HANDLE_VALUE) return STATUS_SUCCESS;
    if (!FlushFileBuffers(fctx->Handle)) {
        return FspNtStatusFromWin32(GetLastError());
    }
    return GetFileInfoInternal(fctx->Handle, file_info);
}

static NTSTATUS FsGetFileInfo(FSP_FILE_SYSTEM*, PVOID file_ctx0, FSP_FSCTL_FILE_INFO* file_info) {
    auto* fctx = static_cast<PtfsFileContext*>(file_ctx0);
    return GetFileInfoInternal(fctx->Handle, file_info);
}

static NTSTATUS FsSetBasicInfo(
    FSP_FILE_SYSTEM*,
    PVOID file_ctx0,
    UINT32 file_attrs,
    UINT64 creation_time,
    UINT64 last_access,
    UINT64 last_write,
    UINT64 /*change_time*/,
    FSP_FSCTL_FILE_INFO* file_info
) {
    auto* fctx = static_cast<PtfsFileContext*>(file_ctx0);
    FILE_BASIC_INFO basic{};
    if (file_attrs == INVALID_FILE_ATTRIBUTES) file_attrs = 0;
    else if (file_attrs == 0) file_attrs = FILE_ATTRIBUTE_NORMAL;
    basic.FileAttributes = file_attrs;
    basic.CreationTime.QuadPart = static_cast<LONGLONG>(creation_time);
    basic.LastAccessTime.QuadPart = static_cast<LONGLONG>(last_access);
    basic.LastWriteTime.QuadPart = static_cast<LONGLONG>(last_write);
    if (!SetFileInformationByHandle(fctx->Handle, FileBasicInfo, &basic, sizeof(basic))) {
        return FspNtStatusFromWin32(GetLastError());
    }
    return GetFileInfoInternal(fctx->Handle, file_info);
}

static NTSTATUS FsSetFileSize(
    FSP_FILE_SYSTEM*,
    PVOID file_ctx0,
    UINT64 new_size,
    BOOLEAN set_alloc,
    FSP_FSCTL_FILE_INFO* file_info
) {
    auto* fctx = static_cast<PtfsFileContext*>(file_ctx0);
    if (set_alloc) {
        FILE_ALLOCATION_INFO alloc{};
        alloc.AllocationSize.QuadPart = static_cast<LONGLONG>(new_size);
        if (!SetFileInformationByHandle(fctx->Handle, FileAllocationInfo, &alloc, sizeof(alloc))) {
            return FspNtStatusFromWin32(GetLastError());
        }
    } else {
        FILE_END_OF_FILE_INFO eof{};
        eof.EndOfFile.QuadPart = static_cast<LONGLONG>(new_size);
        if (!SetFileInformationByHandle(fctx->Handle, FileEndOfFileInfo, &eof, sizeof(eof))) {
            return FspNtStatusFromWin32(GetLastError());
        }
    }
    return GetFileInfoInternal(fctx->Handle, file_info);
}

static NTSTATUS FsRename(
    FSP_FILE_SYSTEM* fs,
    PVOID file_ctx0,
    PWSTR file_name,
    PWSTR new_file_name,
    BOOLEAN replace_if_exists
) {
    auto* ctx = static_cast<PtfsContext*>(fs->UserContext);
    auto* fctx = static_cast<PtfsFileContext*>(file_ctx0);
    WCHAR full_path[ARDS_FULLPATH_SIZE]{};
    WCHAR new_full_path[ARDS_FULLPATH_SIZE]{};
    if (!BuildBackingPath(ctx, file_name, full_path)) return STATUS_OBJECT_NAME_INVALID;
    if (!BuildBackingPath(ctx, new_file_name, new_full_path)) return STATUS_OBJECT_NAME_INVALID;

    uint32_t pid = FspFileSystemOperationProcessId();
    if (pid == 0 && fctx) pid = fctx->OwnerPid;

    std::wstring src_vpath = BuildVirtualPath(ctx, file_name ? std::wstring(file_name) : L"");
    std::wstring dst_vpath = BuildVirtualPath(ctx, new_file_name ? std::wstring(new_file_name) : L"");
    bool is_dir = fctx ? fctx->IsDirectory : false;

    if (!is_dir && !CheckAndWaitPreWritePerm(ctx, pid, src_vpath, full_path, false)) {
        return STATUS_ACCESS_DENIED;
    }

    bool renamed = false;
    if (fctx && fctx->Handle != INVALID_HANDLE_VALUE) {
        std::wstring new_target(new_full_path);
        DWORD name_bytes = static_cast<DWORD>(new_target.size() * sizeof(WCHAR));
        DWORD info_bytes = static_cast<DWORD>(offsetof(FILE_RENAME_INFO, FileName) + name_bytes + sizeof(WCHAR));
        std::vector<uint8_t> rbuf(info_bytes, 0);
        auto* rinfo = reinterpret_cast<FILE_RENAME_INFO*>(rbuf.data());
        rinfo->ReplaceIfExists = replace_if_exists ? TRUE : FALSE;
        rinfo->RootDirectory = nullptr;
        rinfo->FileNameLength = name_bytes;
        memcpy(rinfo->FileName, new_target.c_str(), name_bytes);
        if (SetFileInformationByHandle(fctx->Handle, FileRenameInfo, rinfo, info_bytes)) {
            renamed = true;
        }
    }
    if (!renamed) {
        if (!MoveFileExW(full_path, new_full_path, replace_if_exists ? MOVEFILE_REPLACE_EXISTING : 0)) {
            return FspNtStatusFromWin32(GetLastError());
        }
    }
    if (fctx && new_file_name) {
        fctx->RelativeName = new_file_name;
        fctx->BackingPath = new_full_path;
    }
    EmitIoEvent(ctx, "moved", pid, src_vpath, dst_vpath, is_dir, 0);
    return STATUS_SUCCESS;
}

static NTSTATUS FsGetSecurity(
    FSP_FILE_SYSTEM*,
    PVOID file_ctx0,
    PSECURITY_DESCRIPTOR sec_desc,
    SIZE_T* p_sec_size
) {
    auto* fctx = static_cast<PtfsFileContext*>(file_ctx0);
    DWORD needed = 0;
    if (!GetKernelObjectSecurity(
            fctx->Handle,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            sec_desc,
            static_cast<DWORD>(*p_sec_size),
            &needed)) {
        *p_sec_size = needed;
        return FspNtStatusFromWin32(GetLastError());
    }
    *p_sec_size = needed;
    return STATUS_SUCCESS;
}

static NTSTATUS FsSetSecurity(
    FSP_FILE_SYSTEM*,
    PVOID file_ctx0,
    SECURITY_INFORMATION sec_info,
    PSECURITY_DESCRIPTOR mod_desc
) {
    auto* fctx = static_cast<PtfsFileContext*>(file_ctx0);
    if (!SetKernelObjectSecurity(fctx->Handle, sec_info, mod_desc)) {
        return FspNtStatusFromWin32(GetLastError());
    }
    return STATUS_SUCCESS;
}

static NTSTATUS FsReadDirectory(
    FSP_FILE_SYSTEM*,
    PVOID file_ctx0,
    PWSTR pattern,
    PWSTR marker,
    PVOID buffer,
    ULONG buf_len,
    PULONG p_bytes
) {
    auto* fctx = static_cast<PtfsFileContext*>(file_ctx0);
    HANDLE h = fctx->Handle;
    WCHAR full_path[ARDS_FULLPATH_SIZE]{};
    std::vector<uint8_t> raw_dir_buf(offsetof(FSP_FSCTL_DIR_INFO, FileNameBuf) + (MAX_PATH + 1) * sizeof(WCHAR), 0);
    FSP_FSCTL_DIR_INFO* dir_info = reinterpret_cast<FSP_FSCTL_DIR_INFO*>(raw_dir_buf.data());
    NTSTATUS dir_res = STATUS_SUCCESS;

    if (FspFileSystemAcquireDirectoryBuffer(&fctx->DirBuffer, marker == nullptr, &dir_res)) {
        if (pattern == nullptr) pattern = const_cast<PWSTR>(L"*");
        ULONG pat_len = static_cast<ULONG>(wcslen(pattern));
        ULONG len = GetFinalPathNameByHandleW(h, full_path, ARDS_FULLPATH_SIZE - 1, 0);
        if (len == 0) {
            dir_res = FspNtStatusFromWin32(GetLastError());
        } else if (len + 1 + pat_len >= ARDS_FULLPATH_SIZE) {
            dir_res = STATUS_OBJECT_NAME_INVALID;
        }
        if (!NT_SUCCESS(dir_res)) {
            FspFileSystemReleaseDirectoryBuffer(&fctx->DirBuffer);
            return dir_res;
        }
        if (full_path[len - 1] != L'\\') full_path[len++] = L'\\';
        memcpy(full_path + len, pattern, pat_len * sizeof(WCHAR));
        full_path[len + pat_len] = L'\0';

        WIN32_FIND_DATAW fd{};
        HANDLE find_h = FindFirstFileW(full_path, &fd);
        if (find_h != INVALID_HANDLE_VALUE) {
            do {
                memset(dir_info, 0, sizeof(*dir_info));
                ULONG flen = static_cast<ULONG>(wcslen(fd.cFileName));
                dir_info->Size = static_cast<UINT16>(offsetof(FSP_FSCTL_DIR_INFO, FileNameBuf) + flen * sizeof(WCHAR));
                dir_info->FileInfo.FileAttributes = fd.dwFileAttributes;
                dir_info->FileInfo.FileSize = (UINT64(fd.nFileSizeHigh) << 32) | UINT64(fd.nFileSizeLow);
                dir_info->FileInfo.AllocationSize = (dir_info->FileInfo.FileSize + ARDS_ALLOCATION_UNIT - 1) / ARDS_ALLOCATION_UNIT * ARDS_ALLOCATION_UNIT;
                dir_info->FileInfo.CreationTime = reinterpret_cast<PLARGE_INTEGER>(&fd.ftCreationTime)->QuadPart;
                dir_info->FileInfo.LastAccessTime = reinterpret_cast<PLARGE_INTEGER>(&fd.ftLastAccessTime)->QuadPart;
                dir_info->FileInfo.LastWriteTime = reinterpret_cast<PLARGE_INTEGER>(&fd.ftLastWriteTime)->QuadPart;
                dir_info->FileInfo.ChangeTime = dir_info->FileInfo.LastWriteTime;
                memcpy(dir_info->FileNameBuf, fd.cFileName, flen * sizeof(WCHAR));
                if (!FspFileSystemFillDirectoryBuffer(&fctx->DirBuffer, dir_info, &dir_res)) break;
            } while (FindNextFileW(find_h, &fd));
            FindClose(find_h);
        }
        FspFileSystemReleaseDirectoryBuffer(&fctx->DirBuffer);
    }

    if (!NT_SUCCESS(dir_res)) return dir_res;
    FspFileSystemReadDirectoryBuffer(&fctx->DirBuffer, marker, buffer, buf_len, p_bytes);
    return STATUS_SUCCESS;
}

static NTSTATUS FsSetDelete(FSP_FILE_SYSTEM* fs, PVOID file_ctx0, PWSTR file_name, BOOLEAN delete_file) {
    auto* ctx = static_cast<PtfsContext*>(fs->UserContext);
    auto* fctx = static_cast<PtfsFileContext*>(file_ctx0);
    if (!fctx || fctx->Handle == INVALID_HANDLE_VALUE) return STATUS_INVALID_HANDLE;

    if (delete_file && !fctx->IsDirectory) {
        std::wstring vpath = BuildVirtualPath(ctx, file_name ? std::wstring(file_name) : fctx->RelativeName);
        if (!CheckAndWaitPreWritePerm(ctx, fctx->OwnerPid, vpath, fctx->BackingPath, false)) {
            return STATUS_ACCESS_DENIED;
        }
    }

    FILE_DISPOSITION_INFO disp{};
    disp.DeleteFile = delete_file;
    if (!SetFileInformationByHandle(fctx->Handle, FileDispositionInfo, &disp, sizeof(disp))) {
        return FspNtStatusFromWin32(GetLastError());
    }
    return STATUS_SUCCESS;
}

static FSP_FILE_SYSTEM_INTERFACE BuildInterface() {
    FSP_FILE_SYSTEM_INTERFACE iface{};
    iface.GetVolumeInfo = FsGetVolumeInfo;
    iface.SetVolumeLabel = FsSetVolumeLabel;
    iface.GetSecurityByName = FsGetSecurityByName;
    iface.Create = FsCreate;
    iface.Open = FsOpen;
    iface.Overwrite = FsOverwrite;
    iface.Cleanup = FsCleanup;
    iface.Close = FsClose;
    iface.Read = FsRead;
    iface.Write = FsWrite;
    iface.Flush = FsFlush;
    iface.GetFileInfo = FsGetFileInfo;
    iface.SetBasicInfo = FsSetBasicInfo;
    iface.SetFileSize = FsSetFileSize;
    iface.Rename = FsRename;
    iface.GetSecurity = FsGetSecurity;
    iface.SetSecurity = FsSetSecurity;
    iface.ReadDirectory = FsReadDirectory;
    iface.SetDelete = FsSetDelete;
    return iface;
}

static void RunStdinLoop(PtfsContext* ctx) {
    std::string line;
    while (ctx->Running.load() && std::getline(std::cin, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        if (line.empty()) continue;

        if (line == "QUIT") {
            ctx->Running.store(false);
            break;
        } else if (line.rfind("ALLOW ", 0) == 0 || line.rfind("DENY ", 0) == 0) {
            bool allow = (line[0] == 'A');
            uint64_t seq = std::strtoull(line.c_str() + (allow ? 6 : 5), nullptr, 10);
            std::shared_ptr<PermWaiter> waiter;
            {
                std::lock_guard<std::mutex> lk(ctx->CtrlMu);
                auto it = ctx->PendingPerms.find(seq);
                if (it != ctx->PendingPerms.end()) waiter = it->second;
            }
            if (waiter) {
                std::lock_guard<std::mutex> wlk(waiter->mu);
                waiter->allow = allow;
                waiter->decided = true;
                waiter->cv.notify_all();
            }
        } else if (line.rfind("DENY_PID ", 0) == 0) {
            uint32_t pid = static_cast<uint32_t>(std::strtoul(line.c_str() + 9, nullptr, 10));
            std::lock_guard<std::mutex> lk(ctx->CtrlMu);
            ctx->DeniedPids.insert(pid);
        } else if (line.rfind("ALLOW_PID ", 0) == 0) {
            uint32_t pid = static_cast<uint32_t>(std::strtoul(line.c_str() + 10, nullptr, 10));
            std::lock_guard<std::mutex> lk(ctx->CtrlMu);
            ctx->DeniedPids.erase(pid);
        } else if (line.rfind("ADD_SAFE_PID ", 0) == 0 || line.rfind("SELF_PID ", 0) == 0) {
            size_t offset = (line[0] == 'A') ? 13 : 9;
            uint32_t pid = static_cast<uint32_t>(std::strtoul(line.c_str() + offset, nullptr, 10));
            if (pid > 0) {
                std::lock_guard<std::mutex> lk(ctx->CtrlMu);
                ctx->SafePids.insert(pid);
            }
        }
    }
    ctx->Running.store(false);
    // Wake any pending permission waiters on shutdown
    std::lock_guard<std::mutex> lk(ctx->CtrlMu);
    for (auto& kv : ctx->PendingPerms) {
        std::lock_guard<std::mutex> wlk(kv.second->mu);
        kv.second->allow = true;
        kv.second->decided = true;
        kv.second->cv.notify_all();
    }
}

static BOOL WINAPI CtrlHandler(DWORD) {
    if (g_ctx) {
        g_ctx->Running.store(false);
        if (g_ctx->FileSystem) {
            FspFileSystemStopDispatcher(g_ctx->FileSystem);
        }
    }
    return TRUE;
}

static void PrintUsage() {
    std::cout
        << "collector/winfsp_sensor.exe — Windows WinFsp Synchronous Pre-Write Sensor\n"
        << "Usage: winfsp_sensor.exe --backing <dir> --mount <X:|dir> [options]\n"
        << "  --backing <dir>        Backing NTFS folder exposed through WinFsp\n"
        << "  --mount <X:|dir>       Mount drive letter (e.g. Z:) or directory mount\n"
        << "  --sync-perm            Hold write-intent Open/Overwrite/Rename for ALLOW/DENY\n"
        << "  --perm-timeout-ms <ms> Fail-open timeout for sync-perm hold (default: 5000)\n"
        << "  --self-test            Print JSON capability self-check and exit 0\n"
        << "  --help                 Show this help message and exit\n";
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    std::wstring backing_arg;
    std::wstring mount_arg;
    bool sync_perm = false;
    int perm_timeout_ms = 5000;
    bool self_test = false;

    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--help" || a == L"-h") {
            PrintUsage();
            return 0;
        } else if (a == L"--self-test") {
            self_test = true;
        } else if (a == L"--sync-perm") {
            sync_perm = true;
        } else if (a == L"--backing" && i + 1 < argc) {
            backing_arg = argv[++i];
        } else if (a == L"--mount" && i + 1 < argc) {
            mount_arg = argv[++i];
        } else if (a == L"--perm-timeout-ms" && i + 1 < argc) {
            perm_timeout_ms = std::stoi(argv[++i]);
        }
    }

    if (self_test) {
        bool dll_ok = NT_SUCCESS(FspLoad(nullptr));
        std::cout << "{\"operation\":\"SENSOR_SELF_TEST\",\"pid_source\":\"winfsp\","
                  << "\"winfsp_dll_loaded\":" << (dll_ok ? "true" : "false") << ","
                  << "\"features\":[\"sync_pre_open\",\"owner_pid_context\",\"deny_pid\"]}"
                  << std::endl;
        return dll_ok ? 0 : 3;
    }

    if (backing_arg.empty() || mount_arg.empty()) {
        std::cerr << "[winfsp_sensor] Both --backing and --mount are required.\n";
        return 1;
    }

    if (!NT_SUCCESS(FspLoad(nullptr))) {
        std::cerr << "[winfsp_sensor] Failed to load WinFsp DLL (is WinFsp installed?).\n";
        return 3;
    }

    HANDLE h = CreateFileW(
        backing_arg.c_str(), FILE_READ_ATTRIBUTES, 0, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr
    );
    if (h == INVALID_HANDLE_VALUE) {
        std::cerr << "[winfsp_sensor] Cannot open backing path (" << GetLastError() << ").\n";
        return 2;
    }
    WCHAR resolved_backing[ARDS_FULLPATH_SIZE]{};
    DWORD rlen = GetFinalPathNameByHandleW(h, resolved_backing, ARDS_FULLPATH_SIZE - 1, 0);
    FILETIME create_time{};
    GetFileTime(h, &create_time, nullptr, nullptr);
    CloseHandle(h);
    if (rlen == 0) {
        std::cerr << "[winfsp_sensor] GetFinalPathNameByHandleW failed.\n";
        return 2;
    }
    if (resolved_backing[rlen - 1] == L'\\') resolved_backing[--rlen] = L'\0';
    std::wstring backing_str(resolved_backing);
    if (backing_str.rfind(L"\\\\?\\", 0) == 0 && backing_str.rfind(L"\\\\?\\UNC\\", 0) != 0 && backing_str.size() < MAX_PATH) {
        backing_str = backing_str.substr(4);
    }

    PtfsContext ctx;
    ctx.BackingRoot = backing_str;
    ctx.MountPoint = mount_arg;
    ctx.SyncPerm = sync_perm;
    ctx.PermTimeoutMs = perm_timeout_ms;
    ctx.SelfPid = GetCurrentProcessId();
    ctx.SafePids.insert(ctx.SelfPid);

    FSP_FSCTL_VOLUME_PARAMS vol_params{};
    vol_params.SectorSize = ARDS_ALLOCATION_UNIT;
    vol_params.SectorsPerAllocationUnit = 1;
    vol_params.VolumeCreationTime = reinterpret_cast<PLARGE_INTEGER>(&create_time)->QuadPart;
    vol_params.FileInfoTimeout = 1000;
    vol_params.CasePreservedNames = 1;
    vol_params.UnicodeOnDisk = 1;
    vol_params.PersistentAcls = 1;
    vol_params.PostCleanupWhenModifiedOnly = 1;
    vol_params.PassQueryDirectoryPattern = 1;
    vol_params.FlushAndPurgeOnCleanup = 1;
    vol_params.UmFileContextIsUserContext2 = 1;
    wcscpy_s(vol_params.FileSystemName, _countof(vol_params.FileSystemName), L"ARDS_WinFsp");

    FSP_FILE_SYSTEM_INTERFACE iface = BuildInterface();
    NTSTATUS st = FspFileSystemCreate(
        const_cast<PWSTR>(L"" FSP_FSCTL_DISK_DEVICE_NAME),
        &vol_params,
        &iface,
        &ctx.FileSystem
    );
    if (!NT_SUCCESS(st)) {
        std::cerr << "[winfsp_sensor] FspFileSystemCreate failed: 0x" << std::hex << st << std::dec << "\n";
        return 4;
    }
    ctx.FileSystem->UserContext = &ctx;

    st = FspFileSystemSetMountPoint(ctx.FileSystem, const_cast<PWSTR>(mount_arg.c_str()));
    if (!NT_SUCCESS(st)) {
        std::cerr << "[winfsp_sensor] FspFileSystemSetMountPoint failed: 0x" << std::hex << st << std::dec << "\n";
        FspFileSystemDelete(ctx.FileSystem);
        return 5;
    }

    g_ctx = &ctx;
    SetConsoleCtrlHandler(CtrlHandler, TRUE);

    st = FspFileSystemStartDispatcher(ctx.FileSystem, 0);
    if (!NT_SUCCESS(st)) {
        std::cerr << "[winfsp_sensor] FspFileSystemStartDispatcher failed: 0x" << std::hex << st << std::dec << "\n";
        FspFileSystemDelete(ctx.FileSystem);
        return 6;
    }

    PWSTR active_mp = FspFileSystemMountPoint(ctx.FileSystem);
    std::wstring mp_str = active_mp ? std::wstring(active_mp) : mount_arg;
    ctx.MountPoint = mp_str;

    EmitJsonLine(
        &ctx,
        std::string("{\"operation\":\"SENSOR_READY\",\"pid_source\":\"winfsp\",\"mount\":\"") +
        EscapeJson(WideToUtf8(mp_str)) + "\",\"backing\":\"" +
        EscapeJson(WideToUtf8(ctx.BackingRoot)) + "\"}"
    );

    RunStdinLoop(&ctx);

    FspFileSystemStopDispatcher(ctx.FileSystem);
    FspFileSystemDelete(ctx.FileSystem);
    g_ctx = nullptr;
    return 0;
}
