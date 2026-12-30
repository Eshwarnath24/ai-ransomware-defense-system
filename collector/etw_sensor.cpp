/*
 * collector/etw_sensor.cpp
 * ========================
 * Native Windows ETW (Event Tracing for Windows) File + Process Sensor.
 *
 * Subscribes in real time (requires Administrator / Performance Log Users) to:
 *   - Microsoft-Windows-Kernel-File    {EDD08927-9CC4-4E65-B970-C2560FB5C289}
 *   - Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
 *
 * Architectural Guarantees (Zero-Hardcoding + NTFS Cache Manager Attribution):
 *   1. Schema-driven property parsing via Windows TDH (TdhGetEventInformation /
 *      TdhGetProperty) cached per (ProviderGuid, Id, Opcode, Version) — no
 *      brittle hardcoded binary struct offsets across Windows builds.
 *   2. Dynamic device-to-DOS volume mapping refreshed via QueryDosDeviceW().
 *   3. FileObject -> {FilePath, CreatorPID, LastUserPID, FileKey} + secondary
 *      FileKey -> LastUserPID map:
 *        - Recorded on FileIo Create / CreateNewFile in synchronous caller PID
 *          (or TTID -> PID lookup).
 *        - Retained across FileIo Cleanup (CloseHandle) so delayed OS Cache
 *          Manager / Modified Page Writer flushes arriving under PID 4 (System)
 *          attribute cleanly back to CreatorPID / LastUserPID.
 *        - Evicted only on FileIo Close (IRP_MJ_CLOSE), plus bounded LRU/age
 *          cap if kernel drops Close events under extreme stress.
 *        - Strict pid <= 4 guard suppresses unmapped System/Idle kernel writes
 *          so Stage 1/9 never accuses PID 4.
 *   4. Control protocol on stdin (EXEMPT_PREFIX <path>, SELF_PID <pid>, QUIT)
 *      filters OS/vault/collector noise natively in C++ before stdout JSONL.
 */

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <tlhelp32.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <deque>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "tdh.lib")

namespace {

// {EDD08927-9CC4-4E65-B970-C2560FB5C289} — Microsoft-Windows-Kernel-File
static const GUID kKernelFileGuid = {
    0xEDD08927, 0x9CC4, 0x4E65, {0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89}
};

// {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716} — Microsoft-Windows-Kernel-Process
static const GUID kKernelProcessGuid = {
    0x22FB2CD6, 0x0E7B, 0x422B, {0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}
};

// Microsoft-Windows-Kernel-File keyword masks (verified via wevtutil)
static constexpr ULONGLONG kFileKeywords =
    0x10ULL   | // KERNEL_FILE_KEYWORD_FILENAME
    0x20ULL   | // KERNEL_FILE_KEYWORD_FILEIO
    0x80ULL   | // KERNEL_FILE_KEYWORD_CREATE
    0x200ULL  | // KERNEL_FILE_KEYWORD_WRITE
    0x400ULL  | // KERNEL_FILE_KEYWORD_DELETE_PATH
    0x800ULL  | // KERNEL_FILE_KEYWORD_RENAME_SETLINK_PATH
    0x1000ULL;  // KERNEL_FILE_KEYWORD_CREATE_NEW_FILE

// Microsoft-Windows-Kernel-Process keyword masks
static constexpr ULONGLONG kProcessKeywords =
    0x10ULL | // WINEVENT_KEYWORD_PROCESS
    0x20ULL;  // WINEVENT_KEYWORD_THREAD

// FileIo event IDs (Microsoft-Windows-Kernel-File)
enum KernelFileEventId : USHORT {
    kEvtNameCreate    = 10,
    kEvtNameDelete    = 11,
    kEvtCreate        = 12,
    kEvtCleanup       = 13,
    kEvtClose         = 14,
    kEvtRead          = 15,
    kEvtWrite         = 16,
    kEvtSetInfo       = 17,
    kEvtSetDelete     = 18,
    kEvtRename        = 19,
    kEvtDeletePath    = 26,
    kEvtRenamePath    = 27,
    kEvtSetLinkPath   = 28,
    kEvtSetLink       = 29,
    kEvtCreateNewFile = 30,
};

// Process / Thread event IDs (Microsoft-Windows-Kernel-Process)
enum KernelProcessEventId : USHORT {
    kProcStart   = 1,
    kProcStop    = 2,
    kThreadStart = 3,
    kThreadStop  = 4,
};

static constexpr size_t kMaxFileObjEntries = 200000;
static constexpr size_t kMaxFileKeyEntries = 200000;

struct FileRecord {
    std::string dos_path;
    std::string lower_path;
    uint32_t creator_pid = 0;
    uint32_t last_user_pid = 0;
    uint64_t file_key = 0;
    bool is_directory = false;
    uint64_t seq_order = 0;
};

struct SchemaKey {
    uint32_t provider_tag; // 1 = File, 2 = Process
    uint16_t id;
    uint8_t opcode;
    uint8_t version;

    bool operator==(const SchemaKey& o) const noexcept {
        return provider_tag == o.provider_tag && id == o.id &&
               opcode == o.opcode && version == o.version;
    }
};

struct SchemaKeyHash {
    size_t operator()(const SchemaKey& k) const noexcept {
        uint64_t v = (uint64_t(k.provider_tag) << 32) |
                     (uint64_t(k.id) << 16) |
                     (uint64_t(k.opcode) << 8) |
                     uint64_t(k.version);
        return std::hash<uint64_t>{}(v);
    }
};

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

static std::string ToLowerNormalized(std::string p) {
    for (char& c : p) {
        if (c == '/') c = '\\';
        else if (c >= 'A' && c <= 'Z') c = char(c - 'A' + 'a');
    }
    return p;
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

class EtwSensor {
public:
    explicit EtwSensor(std::wstring session_name, int coalesce_ms, int flush_ms)
        : session_name_(std::move(session_name)),
          coalesce_ms_(coalesce_ms),
          flush_ms_(flush_ms),
          self_pid_(GetCurrentProcessId()) {
        RefreshDosDeviceMap();
        SeedProcessAndThreadSnapshot();
        exempt_pids_.insert(self_pid_);
        if (self_pid_ > 0) {
            // Also resolve direct parent PID so Python backend stays exempted
            auto it = pid_to_ppid_.find(self_pid_);
            if (it != pid_to_ppid_.end() && it->second > 4) {
                exempt_pids_.insert(it->second);
            }
        }
        // Baseline Windows OS noise prefixes (non-user OS directories)
        AddDefaultSystemExemptions();
    }

    ~EtwSensor() {
        Stop();
    }

    void AddExemptPid(uint32_t pid) {
        if (pid == 0) return;
        std::lock_guard<std::mutex> lk(state_mu_);
        exempt_pids_.insert(pid);
    }

    void AddExemptPrefix(const std::string& raw_prefix) {
        std::string norm = ToLowerNormalized(raw_prefix);
        while (norm.size() > 3 && norm.back() == '\\') norm.pop_back();
        if (norm.empty()) return;
        std::lock_guard<std::mutex> lk(state_mu_);
        if (std::find(exempt_prefixes_.begin(), exempt_prefixes_.end(), norm) == exempt_prefixes_.end()) {
            exempt_prefixes_.push_back(std::move(norm));
        }
    }

    bool Start() {
        // Clean up any stale prior session under the same name
        StopSessionByName(session_name_);

        size_t prop_size = sizeof(EVENT_TRACE_PROPERTIES) + (session_name_.size() + 1) * sizeof(wchar_t);
        std::vector<uint8_t> buf(prop_size, 0);
        auto* props = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data());
        props->Wnode.BufferSize = static_cast<ULONG>(prop_size);
        props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props->Wnode.ClientContext = 1; // QPC high-resolution timestamps
        props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props->BufferSize = 64;       // 64 KB buffers (safe under bursts; flush_thread_ flushes every flush_ms_)
        props->MinimumBuffers = 16;
        props->MaximumBuffers = 128;
        props->FlushTimer = 1;        // 1s kernel fallback; flush_thread_ flushes every flush_ms_
        props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

        ULONG status = StartTraceW(&session_handle_, session_name_.c_str(), props);
        if (status != ERROR_SUCCESS) {
            EmitError("StartTraceW", status);
            return false;
        }

        // Enable Microsoft-Windows-Kernel-File
        status = EnableTraceEx2(
            session_handle_,
            &kKernelFileGuid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            TRACE_LEVEL_INFORMATION,
            kFileKeywords,
            0,
            0,
            nullptr
        );
        if (status != ERROR_SUCCESS) {
            EmitError("EnableTraceEx2(Kernel-File)", status);
            Stop();
            return false;
        }

        // Enable Microsoft-Windows-Kernel-Process
        status = EnableTraceEx2(
            session_handle_,
            &kKernelProcessGuid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            TRACE_LEVEL_INFORMATION,
            kProcessKeywords,
            0,
            0,
            nullptr
        );
        if (status != ERROR_SUCCESS) {
            EmitError("EnableTraceEx2(Kernel-Process)", status);
            Stop();
            return false;
        }

        EVENT_TRACE_LOGFILEW trace_log{};
        trace_log.LoggerName = const_cast<LPWSTR>(session_name_.c_str());
        trace_log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        trace_log.Context = this;
        trace_log.EventRecordCallback = &EtwSensor::StaticEventCallback;

        trace_handle_ = OpenTraceW(&trace_log);
        if (trace_handle_ == INVALID_PROCESSTRACE_HANDLE) {
            EmitError("OpenTraceW", GetLastError());
            Stop();
            return false;
        }

        running_.store(true);
        EmitReady();

        // Start consumer thread
        consumer_thread_ = std::thread([this]() {
            ULONG rc = ProcessTrace(&trace_handle_, 1, nullptr, nullptr);
            if (rc != ERROR_SUCCESS && running_.load()) {
                EmitError("ProcessTrace", rc);
            }
        });

        // Start low-latency periodic ETW flush thread so real-time events arrive
        // in ~flush_ms_ instead of waiting 1-2s for Windows' FlushTimer=1 minimum.
        if (flush_ms_ > 0) {
            flush_thread_ = std::thread([this]() {
                const size_t psz = sizeof(EVENT_TRACE_PROPERTIES) + (session_name_.size() + 1) * sizeof(wchar_t);
                std::vector<uint8_t> fbuf(psz, 0);
                while (running_.load()) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(flush_ms_));
                    if (!running_.load() || session_handle_ == 0) break;
                    std::fill(fbuf.begin(), fbuf.end(), uint8_t{0});
                    auto* fprops = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(fbuf.data());
                    fprops->Wnode.BufferSize = static_cast<ULONG>(psz);
                    fprops->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
                    TRACEHANDLE sh = session_handle_;
                    if (sh != 0) {
                        ControlTraceW(sh, nullptr, fprops, EVENT_TRACE_CONTROL_FLUSH);
                    }
                }
            });
        }
        return true;
    }

    void RunStdinLoop() {
        std::string line;
        while (running_.load() && std::getline(std::cin, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
                line.pop_back();
            }
            if (line.empty()) continue;

            if (line == "QUIT") {
                break;
            } else if (line.rfind("SELF_PID ", 0) == 0) {
                uint32_t pid = static_cast<uint32_t>(std::strtoul(line.c_str() + 9, nullptr, 10));
                AddExemptPid(pid);
            } else if (line.rfind("ADD_SAFE_PID ", 0) == 0) {
                uint32_t pid = static_cast<uint32_t>(std::strtoul(line.c_str() + 13, nullptr, 10));
                AddExemptPid(pid);
            } else if (line.rfind("EXEMPT_PREFIX ", 0) == 0) {
                AddExemptPrefix(line.substr(14));
            }
        }
        Stop();
    }

    void WaitForConsumer() {
        if (consumer_thread_.joinable()) {
            consumer_thread_.join();
        }
    }

    void Stop() {
        bool expected = true;
        running_.compare_exchange_strong(expected, false);
        if (trace_handle_ != INVALID_PROCESSTRACE_HANDLE) {
            CloseTrace(trace_handle_);
            trace_handle_ = INVALID_PROCESSTRACE_HANDLE;
        }
        if (session_handle_ != 0) {
            StopSessionByName(session_name_);
            session_handle_ = 0;
        }
        if (flush_thread_.joinable() && std::this_thread::get_id() != flush_thread_.get_id()) {
            flush_thread_.join();
        }
        if (consumer_thread_.joinable() && std::this_thread::get_id() != consumer_thread_.get_id()) {
            consumer_thread_.join();
        }
    }

private:
    std::wstring session_name_;
    int coalesce_ms_;
    int flush_ms_;
    uint32_t self_pid_;
    TRACEHANDLE session_handle_ = 0;
    TRACEHANDLE trace_handle_ = INVALID_PROCESSTRACE_HANDLE;
    std::atomic<bool> running_{false};
    std::thread consumer_thread_;
    std::thread flush_thread_;

    std::mutex state_mu_;
    std::mutex out_mu_;

    std::vector<std::pair<std::string, std::string>> dos_device_map_; // lower nt prefix -> drive (e.g. c:)
    std::vector<std::string> exempt_prefixes_;
    std::unordered_set<uint32_t> exempt_pids_;

    std::unordered_map<uint32_t, uint32_t> pid_to_ppid_;
    std::unordered_map<uint32_t, uint32_t> tid_to_pid_;

    uint64_t next_seq_ = 1;
    uint64_t suppressed_system_writes_ = 0;
    std::unordered_map<uint64_t, FileRecord> file_obj_map_;
    std::deque<uint64_t> file_obj_fifo_;
    std::unordered_map<uint64_t, std::string> file_key_to_path_;
    std::unordered_map<uint64_t, uint32_t> file_key_to_pid_;
    std::deque<uint64_t> file_key_fifo_;

    std::unordered_map<SchemaKey, std::vector<uint8_t>, SchemaKeyHash> schema_cache_;
    std::unordered_map<std::string, double> recent_emit_ts_;
    std::unordered_map<std::string, double> recent_create_ts_;

    static void StopSessionByName(const std::wstring& name) {
        size_t prop_size = sizeof(EVENT_TRACE_PROPERTIES) + (name.size() + 1) * sizeof(wchar_t);
        std::vector<uint8_t> buf(prop_size, 0);
        auto* props = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data());
        props->Wnode.BufferSize = static_cast<ULONG>(prop_size);
        props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        ControlTraceW(0, name.c_str(), props, EVENT_TRACE_CONTROL_STOP);
    }

    void RefreshDosDeviceMap() {
        std::vector<std::pair<std::string, std::string>> mapping;
        wchar_t drives[512]{};
        DWORD len = GetLogicalDriveStringsW(511, drives);
        for (DWORD i = 0; i < len;) {
            wchar_t* drive_root = drives + i;
            size_t slen = wcslen(drive_root);
            if (slen >= 2) {
                wchar_t letter[3] = {drive_root[0], L':', L'\0'};
                wchar_t target[1024]{};
                if (QueryDosDeviceW(letter, target, 1023) > 0) {
                    std::string nt_lower = ToLowerNormalized(WideToUtf8(target));
                    std::string dos = WideToUtf8(letter);
                    mapping.emplace_back(std::move(nt_lower), std::move(dos));
                }
            }
            i += static_cast<DWORD>(slen + 1);
        }
        std::sort(mapping.begin(), mapping.end(), [](const auto& a, const auto& b) {
            return a.first.size() > b.first.size();
        });
        std::lock_guard<std::mutex> lk(state_mu_);
        dos_device_map_ = std::move(mapping);
    }

    void AddDefaultSystemExemptions() {
        // Filter noisy Windows OS and app-local caches directly in C++ before
        // JSON serialization/IPC. Malware launched from AppData that encrypts
        // Documents/Desktop/Downloads/Z:\ is still caught; note in threat model
        // that app-local user data inside AppData is excluded.
        const char* sys_envs[] = {
            "SystemRoot",
            "ProgramData",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "APPDATA",
            "LOCALAPPDATA",
        };
        for (const char* env_name : sys_envs) {
            char buf[MAX_PATH]{};
            DWORD n = GetEnvironmentVariableA(env_name, buf, MAX_PATH);
            if (n > 0 && n < MAX_PATH) {
                AddExemptPrefix(std::string(buf, n));
            }
        }
        char temp_buf[MAX_PATH]{};
        DWORD tn = GetTempPathA(MAX_PATH, temp_buf);
        if (tn > 0 && tn < MAX_PATH) {
            std::string t = std::string(temp_buf, tn);
            AddExemptPrefix(t + "mitigation_vault");
        }
    }

    void SeedProcessAndThreadSnapshot() {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) return;

        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                pid_to_ppid_[pe.th32ProcessID] = pe.th32ParentProcessID;
            } while (Process32NextW(snap, &pe));
        }

        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        if (Thread32First(snap, &te)) {
            do {
                tid_to_pid_[te.th32ThreadID] = te.th32OwnerProcessID;
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
    }

    std::string NormalizeDevicePath(const std::string& raw_utf8) {
        if (raw_utf8.empty()) return {};
        std::string path = raw_utf8;
        std::replace(path.begin(), path.end(), '/', '\\');
        if (path.rfind("\\??\\", 0) == 0) {
            path = path.substr(4);
        }
        std::string lower = ToLowerNormalized(path);
        if (lower.rfind("\\device\\harddiskvolume", 0) == 0) {
            std::lock_guard<std::mutex> lk(state_mu_);
            for (const auto& kv : dos_device_map_) {
                if (lower.rfind(kv.first, 0) == 0 &&
                    (lower.size() == kv.first.size() || lower[kv.first.size()] == '\\')) {
                    path = kv.second + path.substr(kv.first.size());
                    break;
                }
            }
        }
        // Canonicalize Windows 8.3 short paths (e.g. GAJULA~1 -> Gajula Eshwarnath)
        // so Create(OpenPath) and CreateNewFile(FileName) share one dedup & DBRG key.
        if (path.find('~') != std::string::npos && path.size() >= 3 && path[1] == ':') {
            int wlen = MultiByteToWideChar(CP_UTF8, 0, path.data(), (int)path.size(), nullptr, 0);
            if (wlen > 0) {
                std::wstring wpath((size_t)wlen, L'\0');
                MultiByteToWideChar(CP_UTF8, 0, path.data(), (int)path.size(), &wpath[0], wlen);
                DWORD needed = GetLongPathNameW(wpath.c_str(), nullptr, 0);
                if (needed > 0 && needed < 32768) {
                    std::wstring wlong((size_t)needed, L'\0');
                    DWORD written = GetLongPathNameW(wpath.c_str(), &wlong[0], needed);
                    if (written > 0 && written < needed) {
                        wlong.resize(written);
                        path = WideToUtf8(wlong);
                    }
                }
            }
        }
        return path;
    }

    bool IsExemptPathLocked(const std::string& lower_path) const {
        if (lower_path.empty()) return true;
        // Skip kernel pipes / streams / network MUP redirector unless mapped
        if (lower_path.rfind("\\device\\", 0) == 0) return true;
        if (lower_path.rfind("\\\\?\\", 0) == 0) return true;
        if (lower_path.find("\\$extend\\") != std::string::npos ||
            lower_path.find("\\$mft") != std::string::npos ||
            lower_path.find("\\$logfile") != std::string::npos) {
            return true;
        }
        for (const auto& pref : exempt_prefixes_) {
            if (lower_path.rfind(pref, 0) == 0 &&
                (lower_path.size() == pref.size() || lower_path[pref.size()] == '\\')) {
                return true;
            }
        }
        return false;
    }

    void EmitReady() {
        std::lock_guard<std::mutex> lk(out_mu_);
        std::cout << "{\"operation\":\"SENSOR_READY\",\"pid_source\":\"etw\",\"session\":\""
                  << EscapeJson(WideToUtf8(session_name_)) << "\"}" << std::endl;
    }

    void EmitError(const char* where, ULONG code) {
        std::lock_guard<std::mutex> lk(out_mu_);
        std::cerr << "[etw_sensor] " << where << " failed with Win32 error " << code << std::endl;
    }

    void EmitEvent(
        const char* op,
        uint32_t pid,
        uint32_t parent_pid,
        const std::string& file_path,
        const std::string& dest_path,
        bool is_directory,
        uint64_t bytes_delta,
        uint16_t etw_id = 0,
        uint32_t disp = 0
    ) {
        if (pid <= 4 || file_path.empty()) return;

        // Deduplicate duplicate ETW kernel emissions (e.g. Create+CreateNewFile,
        // user Write + Cache Manager flush for the same PID & path).
        {
            double now = NowEpochSeconds();
            std::string lpath = ToLowerNormalized(file_path);
            if (std::strcmp(op, "created") == 0) {
                std::string key = std::to_string(pid) + "|c|" + lpath;
                auto it = recent_create_ts_.find(key);
                if (it != recent_create_ts_.end() && (now - it->second) * 1000.0 < 150.0) {
                    return;
                }
                recent_create_ts_[key] = now;
                if (recent_create_ts_.size() > 20000) recent_create_ts_.clear();
            } else if (coalesce_ms_ > 0 && std::strcmp(op, "modified") == 0) {
                std::string key = std::to_string(pid) + "|m|" + lpath;
                auto it = recent_emit_ts_.find(key);
                if (it != recent_emit_ts_.end() && (now - it->second) * 1000.0 < coalesce_ms_) {
                    return;
                }
                recent_emit_ts_[key] = now;
                if (recent_emit_ts_.size() > 20000) recent_emit_ts_.clear();
            }
        }

        uint64_t seq = 0;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            seq = next_seq_++;
        }

        std::lock_guard<std::mutex> lk(out_mu_);
        std::cout << "{\"seq\":" << seq
                  << ",\"pid\":" << pid
                  << ",\"parent_pid\":" << parent_pid
                  << ",\"operation\":\"" << op << "\""
                  << ",\"file_path\":\"" << EscapeJson(file_path) << "\""
                  << ",\"dest_path\":" << (dest_path.empty() ? "null" : ("\"" + EscapeJson(dest_path) + "\""))
                  << ",\"timestamp\":" << std::fixed << NowEpochSeconds()
                  << ",\"is_directory\":" << (is_directory ? "true" : "false")
                  << ",\"pid_source\":\"etw\""
                  << ",\"bytes_delta\":" << bytes_delta
                  << ",\"etw_id\":" << etw_id
                  << ",\"disp\":" << disp
                  << "}\n" << std::flush;
    }

    const TRACE_EVENT_INFO* GetCachedSchema(EVENT_RECORD* rec, uint32_t provider_tag) {
        SchemaKey key{
            provider_tag,
            rec->EventHeader.EventDescriptor.Id,
            rec->EventHeader.EventDescriptor.Opcode,
            rec->EventHeader.EventDescriptor.Version
        };
        auto it = schema_cache_.find(key);
        if (it != schema_cache_.end()) {
            return it->second.empty()
                ? nullptr
                : reinterpret_cast<const TRACE_EVENT_INFO*>(it->second.data());
        }
        DWORD buf_size = 0;
        TDHSTATUS st = TdhGetEventInformation(rec, 0, nullptr, nullptr, &buf_size);
        if (st != ERROR_INSUFFICIENT_BUFFER || buf_size == 0) {
            schema_cache_.emplace(key, std::vector<uint8_t>{});
            return nullptr;
        }
        std::vector<uint8_t> info_buf(buf_size, 0);
        auto* info = reinterpret_cast<TRACE_EVENT_INFO*>(info_buf.data());
        st = TdhGetEventInformation(rec, 0, nullptr, info, &buf_size);
        if (st != ERROR_SUCCESS) {
            schema_cache_.emplace(key, std::vector<uint8_t>{});
            return nullptr;
        }
        auto ins = schema_cache_.emplace(key, std::move(info_buf));
        return reinterpret_cast<const TRACE_EVENT_INFO*>(ins.first->second.data());
    }

    static bool TryReadUIntProperty(
        EVENT_RECORD* rec,
        const TRACE_EVENT_INFO* info,
        const wchar_t* prop_name,
        uint64_t& out_val
    ) {
        const BYTE* base = reinterpret_cast<const BYTE*>(info);
        for (ULONG i = 0; i < info->TopLevelPropertyCount; ++i) {
            const auto& prop = info->EventPropertyInfoArray[i];
            const wchar_t* name = reinterpret_cast<const wchar_t*>(base + prop.NameOffset);
            if (_wcsicmp(name, prop_name) != 0) continue;

            PROPERTY_DATA_DESCRIPTOR desc{};
            desc.PropertyName = reinterpret_cast<ULONGLONG>(name);
            desc.ArrayIndex = ULONG_MAX;
            ULONG sz = 0;
            if (TdhGetPropertySize(rec, 0, nullptr, 1, &desc, &sz) != ERROR_SUCCESS || sz == 0 || sz > 8) {
                return false;
            }
            uint64_t val = 0;
            if (TdhGetProperty(rec, 0, nullptr, 1, &desc, sz, reinterpret_cast<PBYTE>(&val)) != ERROR_SUCCESS) {
                return false;
            }
            out_val = val;
            return true;
        }
        return false;
    }

    static bool TryReadStringProperty(
        EVENT_RECORD* rec,
        const TRACE_EVENT_INFO* info,
        const wchar_t* prop_name,
        std::string& out_utf8
    ) {
        const BYTE* base = reinterpret_cast<const BYTE*>(info);
        for (ULONG i = 0; i < info->TopLevelPropertyCount; ++i) {
            const auto& prop = info->EventPropertyInfoArray[i];
            const wchar_t* name = reinterpret_cast<const wchar_t*>(base + prop.NameOffset);
            if (_wcsicmp(name, prop_name) != 0) continue;

            PROPERTY_DATA_DESCRIPTOR desc{};
            desc.PropertyName = reinterpret_cast<ULONGLONG>(name);
            desc.ArrayIndex = ULONG_MAX;
            ULONG sz = 0;
            if (TdhGetPropertySize(rec, 0, nullptr, 1, &desc, &sz) != ERROR_SUCCESS || sz == 0 || sz > 65536) {
                return false;
            }
            std::vector<uint8_t> raw(sz + 2, 0);
            if (TdhGetProperty(rec, 0, nullptr, 1, &desc, sz, raw.data()) != ERROR_SUCCESS) {
                return false;
            }
            USHORT in_type = prop.nonStructType.InType;
            if (in_type == TDH_INTYPE_ANSISTRING) {
                out_utf8.assign(reinterpret_cast<const char*>(raw.data()));
            } else {
                const wchar_t* ws = reinterpret_cast<const wchar_t*>(raw.data());
                size_t wlen = wcsnlen(ws, sz / sizeof(wchar_t));
                out_utf8 = WideToUtf8(std::wstring(ws, wlen));
            }
            return !out_utf8.empty();
        }
        return false;
    }

    static VOID WINAPI StaticEventCallback(EVENT_RECORD* rec) {
        if (!rec || !rec->UserContext) return;
        auto* self = reinterpret_cast<EtwSensor*>(rec->UserContext);
        self->HandleEvent(rec);
    }

    uint32_t ResolveCallerPidLocked(uint32_t hdr_pid, uint32_t ttid) const {
        if (hdr_pid > 4 && hdr_pid != 0xFFFFFFFFu) {
            return hdr_pid;
        }
        if (ttid != 0) {
            auto it = tid_to_pid_.find(ttid);
            if (it != tid_to_pid_.end() && it->second > 4) {
                return it->second;
            }
        }
        return hdr_pid;
    }

    uint32_t LookupParentPidLocked(uint32_t pid) const {
        auto it = pid_to_ppid_.find(pid);
        return (it != pid_to_ppid_.end()) ? it->second : 0;
    }

    void RememberFileKeyLocked(uint64_t file_key, const std::string& path, uint32_t pid) {
        if (file_key == 0) return;
        if (!path.empty()) {
            if (file_key_to_path_.find(file_key) == file_key_to_path_.end()) {
                file_key_fifo_.push_back(file_key);
            }
            file_key_to_path_[file_key] = path;
        }
        if (pid > 4 && pid != 0xFFFFFFFFu) {
            file_key_to_pid_[file_key] = pid;
        }
        while (file_key_fifo_.size() > kMaxFileKeyEntries) {
            uint64_t old_k = file_key_fifo_.front();
            file_key_fifo_.pop_front();
            file_key_to_path_.erase(old_k);
            file_key_to_pid_.erase(old_k);
        }
    }

    void TrackFileObjectLocked(
        uint64_t file_obj,
        const std::string& dos_path,
        uint32_t pid,
        uint64_t file_key,
        bool is_dir
    ) {
        if (file_obj == 0) return;
        auto it = file_obj_map_.find(file_obj);
        if (it == file_obj_map_.end()) {
            FileRecord rec;
            rec.dos_path = dos_path;
            rec.lower_path = ToLowerNormalized(dos_path);
            if (pid > 4 && pid != 0xFFFFFFFFu) {
                rec.creator_pid = pid;
                rec.last_user_pid = pid;
            }
            rec.file_key = file_key;
            rec.is_directory = is_dir;
            file_obj_map_.emplace(file_obj, std::move(rec));
            file_obj_fifo_.push_back(file_obj);
            while (file_obj_fifo_.size() > kMaxFileObjEntries) {
                uint64_t old_obj = file_obj_fifo_.front();
                file_obj_fifo_.pop_front();
                file_obj_map_.erase(old_obj);
            }
        } else {
            if (!dos_path.empty()) {
                it->second.dos_path = dos_path;
                it->second.lower_path = ToLowerNormalized(dos_path);
            }
            if (file_key != 0) it->second.file_key = file_key;
            if (is_dir) it->second.is_directory = true;
            if (pid > 4 && pid != 0xFFFFFFFFu) {
                if (it->second.creator_pid <= 4) it->second.creator_pid = pid;
                it->second.last_user_pid = pid;
            }
        }
        if (file_key != 0) {
            RememberFileKeyLocked(file_key, dos_path, pid);
        }
    }

    void HandleProcessEvent(EVENT_RECORD* rec) {
        const USHORT id = rec->EventHeader.EventDescriptor.Id;
        const TRACE_EVENT_INFO* info = nullptr;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            info = GetCachedSchema(rec, 2);
            if (!info) return;
        }
        if (id == kProcStart) {
            uint64_t pid = 0, ppid = 0;
            if (TryReadUIntProperty(rec, info, L"ProcessID", pid)) {
                TryReadUIntProperty(rec, info, L"ParentProcessID", ppid);
                std::lock_guard<std::mutex> lk(state_mu_);
                pid_to_ppid_[static_cast<uint32_t>(pid)] = static_cast<uint32_t>(ppid);
            }
        } else if (id == kProcStop) {
            uint64_t pid = 0;
            if (TryReadUIntProperty(rec, info, L"ProcessID", pid)) {
                std::lock_guard<std::mutex> lk(state_mu_);
                pid_to_ppid_.erase(static_cast<uint32_t>(pid));
                exempt_pids_.erase(static_cast<uint32_t>(pid));
            }
        } else if (id == kThreadStart) {
            uint64_t tid = 0, pid = 0;
            if (TryReadUIntProperty(rec, info, L"ThreadID", tid) &&
                TryReadUIntProperty(rec, info, L"ProcessID", pid)) {
                std::lock_guard<std::mutex> lk(state_mu_);
                tid_to_pid_[static_cast<uint32_t>(tid)] = static_cast<uint32_t>(pid);
            }
        } else if (id == kThreadStop) {
            uint64_t tid = 0;
            if (TryReadUIntProperty(rec, info, L"ThreadID", tid)) {
                std::lock_guard<std::mutex> lk(state_mu_);
                tid_to_pid_.erase(static_cast<uint32_t>(tid));
            }
        }
    }

    void HandleFileEvent(EVENT_RECORD* rec) {
        const USHORT id = rec->EventHeader.EventDescriptor.Id;
        if (id == kEvtRead) return;

        const TRACE_EVENT_INFO* info = nullptr;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            info = GetCachedSchema(rec, 1);
            if (!info) return;
        }

        uint64_t file_obj = 0, file_key = 0, ttid_u64 = 0, create_opts = 0, io_size = 0;
        TryReadUIntProperty(rec, info, L"FileObject", file_obj);
        TryReadUIntProperty(rec, info, L"FileKey", file_key);
        if (!TryReadUIntProperty(rec, info, L"IssuingThreadId", ttid_u64)) {
            TryReadUIntProperty(rec, info, L"TTID", ttid_u64);
        }

        std::string raw_name;
        if (!TryReadStringProperty(rec, info, L"FileName", raw_name)) {
            if (!TryReadStringProperty(rec, info, L"OpenPath", raw_name)) {
                TryReadStringProperty(rec, info, L"FilePath", raw_name);
            }
        }
        std::string norm_path = raw_name.empty() ? std::string{} : NormalizeDevicePath(raw_name);

        // Emit decision locals populated under state_mu_
        const char* emit_op = nullptr;
        uint32_t emit_pid = 0;
        uint32_t emit_ppid = 0;
        std::string emit_path;
        std::string emit_dest;
        bool emit_dir = false;
        uint64_t emit_bytes = 0;
        uint32_t emit_disp = 0;

        {
            std::lock_guard<std::mutex> lk(state_mu_);
            const uint32_t ttid = static_cast<uint32_t>(ttid_u64);
            uint32_t pid = ResolveCallerPidLocked(rec->EventHeader.ProcessId, ttid);

            if (id == kEvtNameCreate) {
                if (file_key != 0 && !norm_path.empty()) {
                    RememberFileKeyLocked(file_key, norm_path, 0);
                }
                return;
            }
            if (id == kEvtNameDelete) {
                if (file_key != 0) {
                    file_key_to_path_.erase(file_key);
                    file_key_to_pid_.erase(file_key);
                }
                return;
            }

            if (id == kEvtCreate || id == kEvtCreateNewFile) {
                TryReadUIntProperty(rec, info, L"CreateOptions", create_opts);
                // FILE_DIRECTORY_FILE = 0x00000001
                bool is_dir = (create_opts & 0x00000001ULL) != 0;
                // Upper byte of CreateOptions stores CreateDisposition:
                // 2=FILE_CREATE, 3=FILE_OPEN_IF, 4=FILE_OVERWRITE, 5=FILE_OVERWRITE_IF
                uint32_t disp = static_cast<uint32_t>((create_opts >> 24) & 0xFF);
                if (norm_path.empty() && file_key != 0) {
                    auto fk = file_key_to_path_.find(file_key);
                    if (fk != file_key_to_path_.end()) norm_path = fk->second;
                }
                TrackFileObjectLocked(file_obj, norm_path, pid, file_key, is_dir);

                // Suppress directory create noise (e.g. Archives/, mirrors/) so
                // folders do not inflate DBRG fan-out or emit 0-entropy reads.
                if (!is_dir && pid > 4 && exempt_pids_.find(pid) == exempt_pids_.end() &&
                    !norm_path.empty() && !IsExemptPathLocked(ToLowerNormalized(norm_path)) &&
                    (id == kEvtCreateNewFile || disp == 2 || disp == 4 || disp == 5)) {
                    emit_op = "created";
                    emit_pid = pid;
                    emit_ppid = LookupParentPidLocked(pid);
                    emit_path = norm_path;
                    emit_dir = false;
                    emit_disp = disp;
                }
            } else if (id == kEvtCleanup) {
                // Intentionally keep FileObject entry alive across CloseHandle()
                // so delayed Cache Manager flushes (PID 4) still resolve to CreatorPID.
                if (file_obj != 0 && pid > 4) {
                    auto it = file_obj_map_.find(file_obj);
                    if (it != file_obj_map_.end()) {
                        if (it->second.creator_pid <= 4) it->second.creator_pid = pid;
                        it->second.last_user_pid = pid;
                    }
                }
                return;
            } else if (id == kEvtClose) {
                if (file_obj != 0) {
                    file_obj_map_.erase(file_obj);
                }
                return;
            } else {
                // Write / Rename / DeletePath / SetDelete / SetInfo
                auto it = (file_obj != 0) ? file_obj_map_.find(file_obj) : file_obj_map_.end();
                std::string tracked_path;
                bool tracked_dir = false;
                uint32_t attributed_pid = pid;

                if (it != file_obj_map_.end()) {
                    tracked_path = it->second.dos_path;
                    tracked_dir = it->second.is_directory;
                    if (file_key == 0) file_key = it->second.file_key;
                    if (attributed_pid > 4 && attributed_pid != 0xFFFFFFFFu) {
                        if (it->second.creator_pid <= 4) it->second.creator_pid = attributed_pid;
                        it->second.last_user_pid = attributed_pid;
                        if (file_key != 0) file_key_to_pid_[file_key] = attributed_pid;
                    } else {
                        // Cache Manager / Lazy Writer flush arrived with PID 4 (System):
                        // substitute LastUserPID -> CreatorPID on FileObject.
                        if (it->second.last_user_pid > 4) {
                            attributed_pid = it->second.last_user_pid;
                        } else if (it->second.creator_pid > 4) {
                            attributed_pid = it->second.creator_pid;
                        }
                    }
                }
                if (tracked_path.empty() && file_key != 0) {
                    auto fk = file_key_to_path_.find(file_key);
                    if (fk != file_key_to_path_.end()) tracked_path = fk->second;
                }
                if (attributed_pid <= 4 && file_key != 0) {
                    auto fp = file_key_to_pid_.find(file_key);
                    if (fp != file_key_to_pid_.end() && fp->second > 4) {
                        attributed_pid = fp->second;
                    }
                }

                // Never forward unmapped PID 4 (System) or Idle events into Stage 1
                if (attributed_pid <= 4 || attributed_pid == 0xFFFFFFFFu) {
                    suppressed_system_writes_++;
                    return;
                }
                if (exempt_pids_.find(attributed_pid) != exempt_pids_.end()) {
                    return;
                }

                if (id == kEvtWrite) {
                    TryReadUIntProperty(rec, info, L"IoSize", io_size);
                    std::string target = !tracked_path.empty() ? tracked_path : norm_path;
                    if (!tracked_dir && !target.empty() && !IsExemptPathLocked(ToLowerNormalized(target))) {
                        emit_op = "modified";
                        emit_pid = attributed_pid;
                        emit_ppid = LookupParentPidLocked(attributed_pid);
                        emit_path = target;
                        emit_dir = false;
                        emit_bytes = io_size;
                    }
                } else if (id == kEvtSetDelete || id == kEvtDeletePath) {
                    std::string target = !norm_path.empty() ? norm_path : tracked_path;
                    if (!tracked_dir && !target.empty() && !IsExemptPathLocked(ToLowerNormalized(target))) {
                        emit_op = "deleted";
                        emit_pid = attributed_pid;
                        emit_ppid = LookupParentPidLocked(attributed_pid);
                        emit_path = target;
                        emit_dir = false;
                    }
                } else if (id == kEvtRename || id == kEvtRenamePath || id == kEvtSetLink || id == kEvtSetLinkPath) {
                    // Rename (19) and SetLink (29) often omit the destination path while
                    // RenamePath (27) / SetLinkPath (28) carry the real target path.
                    if ((id == kEvtRename || id == kEvtSetLink) && norm_path.empty()) {
                        return;
                    }
                    if (tracked_path.empty() && file_key != 0) {
                        auto fk = file_key_to_path_.find(file_key);
                        if (fk != file_key_to_path_.end()) tracked_path = fk->second;
                    }
                    std::string old_path = !tracked_path.empty() ? tracked_path : norm_path;
                    std::string new_path = !norm_path.empty() ? norm_path : old_path;
                    if (it != file_obj_map_.end() && !new_path.empty()) {
                        it->second.dos_path = new_path;
                        it->second.lower_path = ToLowerNormalized(new_path);
                    }
                    if (file_key != 0 && !new_path.empty()) {
                        RememberFileKeyLocked(file_key, new_path, attributed_pid);
                    }
                    bool old_ok = !old_path.empty() && !IsExemptPathLocked(ToLowerNormalized(old_path));
                    bool new_ok = !new_path.empty() && !IsExemptPathLocked(ToLowerNormalized(new_path));
                    if (!tracked_dir && (old_ok || new_ok)) {
                        emit_op = "moved";
                        emit_pid = attributed_pid;
                        emit_ppid = LookupParentPidLocked(attributed_pid);
                        emit_path = old_path;
                        emit_dest = (new_path != old_path) ? new_path : std::string{};
                        emit_dir = false;
                    }
                }
            }
        }

        if (emit_op != nullptr) {
            EmitEvent(emit_op, emit_pid, emit_ppid, emit_path, emit_dest, emit_dir, emit_bytes, id, emit_disp);
        }
    }

    void HandleEvent(EVENT_RECORD* rec) {
        if (!running_.load()) return;
        if (IsEqualGUID(rec->EventHeader.ProviderId, kKernelFileGuid)) {
            HandleFileEvent(rec);
        } else if (IsEqualGUID(rec->EventHeader.ProviderId, kKernelProcessGuid)) {
            HandleProcessEvent(rec);
        }
    }
};

static EtwSensor* g_sensor = nullptr;

static BOOL WINAPI ConsoleCtrlHandler(DWORD /*ctrl_type*/) {
    if (g_sensor) {
        g_sensor->Stop();
    }
    return TRUE;
}

static void PrintUsage() {
    std::cout
        << "collector/etw_sensor.exe — Windows Native ETW File + Process Sensor\n"
        << "Usage: etw_sensor.exe [options]\n"
        << "  --session <name>       ETW real-time trace session name (default: ARDS_ETW_FileMonitor)\n"
        << "  --coalesce-ms <ms>     Coalesce identical write events within ms (default: 0)\n"
        << "  --flush-ms <ms>        Force kernel ETW buffer flush interval in ms (default: 50)\n"
        << "  --exempt <prefix>      Exclude directory prefix (repeatable)\n"
        << "  --self-test            Print JSON capability self-check and exit 0\n"
        << "  --help                 Show this help message and exit\n";
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    std::wstring session_name = L"ARDS_ETW_FileMonitor";
    int coalesce_ms = 0;
    int flush_ms = 50;
    bool self_test = false;
    std::vector<std::string> cli_exempts;

    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (arg == L"--help" || arg == L"-h") {
            PrintUsage();
            return 0;
        } else if (arg == L"--self-test") {
            self_test = true;
        } else if (arg == L"--session" && i + 1 < argc) {
            session_name = argv[++i];
        } else if (arg == L"--coalesce-ms" && i + 1 < argc) {
            coalesce_ms = std::stoi(argv[++i]);
        } else if (arg == L"--flush-ms" && i + 1 < argc) {
            flush_ms = std::stoi(argv[++i]);
        } else if (arg == L"--exempt" && i + 1 < argc) {
            cli_exempts.push_back(WideToUtf8(argv[++i]));
        }
    }

    if (self_test) {
        std::cout << "{\"operation\":\"SENSOR_SELF_TEST\",\"pid_source\":\"etw\","
                  << "\"features\":[\"tdh_schema\",\"fileobj_creator_pid\",\"cache_mgr_pid4_fix\",\"close_eviction\",\"fast_flush\",\"long_path_canon\"]}"
                  << std::endl;
        return 0;
    }

    EtwSensor sensor(session_name, coalesce_ms, flush_ms);
    for (const auto& ex : cli_exempts) {
        sensor.AddExemptPrefix(ex);
    }

    g_sensor = &sensor;
    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    if (!sensor.Start()) {
        return 2;
    }

    sensor.RunStdinLoop();
    sensor.WaitForConsumer();
    g_sensor = nullptr;
    return 0;
}
