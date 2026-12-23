#include "hook/patch_save_safety.h"

#include "common/bw_logger.h"

#include <dbghelp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <exception>
#include <mutex>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace bw {

namespace {

// ---------------------------------------------------------------------------
// Internal Win32 x86 ABI function pointer typedefs
// ---------------------------------------------------------------------------

using ArchiveFlushFn = void(__thiscall*)(ArchiveAbi* self);
using ChunkSaveToFn = int32_t(__thiscall*)(void* self, void* tm_file, bool binary_flag);
using CreateBaseFileFn = BaseFileAbi*(__thiscall*)(void* file_manager,
                                                   const FileOpenStructAbi* open_struct);
using RawArchiveRawWriteFn = uint32_t(__thiscall*)(void* raw_archive,
                                                   const void* buffer,
                                                   uint32_t length);
using SaveSlotSaveFn = void(__thiscall*)(SaveSlotAbi* self);
using SaveSlotCopyDataFromFn = void(__thiscall*)(SaveSlotAbi* self, const SaveSlotAbi* src);
using GameManagerSaveGameFn = bool(__thiscall*)(void* self,
                                                const TmString* slot_name,
                                                uint32_t slot_type);
using KernelRunInternalFn = bool(__cdecl*)(const char* cmd_line);

using BaseFileDeletingDtorFn = void*(__thiscall*)(BaseFileAbi* self, uint32_t flags);
using BaseFileReadFn = uint32_t(__thiscall*)(BaseFileAbi* self, void* buf, uint32_t len);
using BaseFileWriteFn = uint32_t(__thiscall*)(BaseFileAbi* self, const void* buf, uint32_t len);
using BaseFileSeekFn = uint32_t(__thiscall*)(BaseFileAbi* self, int32_t offset, uint32_t origin);
using BaseFileTellFn = uint32_t(__thiscall*)(BaseFileAbi* self);
using BaseFileSizeFn = uint32_t(__thiscall*)(BaseFileAbi* self);

using Msvcr71UncaughtExceptionFn = bool(__cdecl*)();

// Dynamically loaded DbgHelp.dll function pointer typedefs (zero static dbghelp.lib import).
using MiniDumpWriteDumpFn = BOOL(WINAPI*)(HANDLE hProcess,
                                          DWORD ProcessId,
                                          HANDLE hFile,
                                          MINIDUMP_TYPE DumpType,
                                          PMINIDUMP_EXCEPTION_INFORMATION ExceptionParam,
                                          PMINIDUMP_USER_STREAM_INFORMATION UserStreamParam,
                                          PMINIDUMP_CALLBACK_INFORMATION CallbackParam);
using StackWalk64Fn = BOOL(WINAPI*)(DWORD MachineType,
                                    HANDLE hProcess,
                                    HANDLE hThread,
                                    LPSTACKFRAME64 StackFrame,
                                    PVOID ContextRecord,
                                    PREAD_PROCESS_MEMORY_ROUTINE64 ReadMemoryRoutine,
                                    PFUNCTION_TABLE_ACCESS_ROUTINE64 FunctionTableAccessRoutine,
                                    PGET_MODULE_BASE_ROUTINE64 GetModuleBaseRoutine,
                                    PTRANSLATE_ADDRESS_ROUTINE64 TranslateAddress);
using SymFunctionTableAccess64Fn = PVOID(WINAPI*)(HANDLE hProcess, DWORD64 AddrBase);
using SymGetModuleBase64Fn = DWORD64(WINAPI*)(HANDLE hProcess, DWORD64 qwAddr);
using SymInitializeFn = BOOL(WINAPI*)(HANDLE hProcess, PCSTR UserSearchPath, BOOL fInvadeProcess);
using SymCleanupFn = BOOL(WINAPI*)(HANDLE hProcess);
using SymFromAddrFn = BOOL(WINAPI*)(HANDLE hProcess,
                                    DWORD64 Address,
                                    PDWORD64 Displacement,
                                    PSYMBOL_INFO Symbol);

constexpr std::wstring_view kTempSuffixWide = L".bwtmp";
constexpr std::wstring_view kBackupSuffixWide = L".bwbak";
constexpr std::string_view kTempSuffixAscii = ".bwtmp";
constexpr std::string_view kBackupSuffixAscii = ".bwbak";
constexpr size_t kMaxCrashStackFrames = 32u;

// ---------------------------------------------------------------------------
// Active hook state (TMRtl.dll, TMShooter.dll, TMKernel.dll)
// ---------------------------------------------------------------------------

std::mutex g_patch_state_mutex;
TmRtlApi g_tmrtl_api{};
std::atomic<bool> g_tmrtl_hooks_active{false};
std::atomic<bool> g_shooter_hooks_active{false};
std::atomic<bool> g_kernel_hooks_active{false};

std::atomic<ArchiveFlushFn> g_orig_archive_flush{nullptr};
std::atomic<ChunkSaveToFn> g_orig_chunk_save_to{nullptr};
std::atomic<CreateBaseFileFn> g_orig_plane_create_base_file{nullptr};
std::atomic<CreateBaseFileFn> g_orig_pack_create_base_file{nullptr};
std::atomic<RawArchiveRawWriteFn> g_orig_raw_archive_raw_write{nullptr};
std::atomic<SaveSlotSaveFn> g_orig_save_slot_save{nullptr};
std::atomic<SaveSlotCopyDataFromFn> g_orig_save_slot_copy_data_from{nullptr};
std::atomic<GameManagerSaveGameFn> g_orig_game_manager_save_game{nullptr};
std::atomic<KernelRunInternalFn> g_orig_kernel_run_internal{nullptr};

std::atomic<uint32_t*> g_engine_slot_id_counter{nullptr};
std::string g_cached_pack_write_root;

// ---------------------------------------------------------------------------
// Per-thread SaveGame session & active atomic save transaction tracking
// ---------------------------------------------------------------------------

struct ActiveSaveGameSession {
    static constexpr size_t kMaxTrackedInfoSlots = 16u;

    bool archive_flush_failed = false;
    bool slot_copy_failed = false;
    bool save_slot_failed = false;
    std::array<const SaveSlotAbi*, kMaxTrackedInfoSlots> committed_info_slots{};
    size_t committed_info_slot_count = 0u;
    ActiveSaveGameSession* previous = nullptr;

    bool HasCommittedInfoSlot(const SaveSlotAbi* slot) const noexcept {
        for (size_t i = 0u; i < committed_info_slot_count; ++i) {
            if (committed_info_slots[i] == slot) {
                return true;
            }
        }
        return false;
    }

    void MarkCommittedInfoSlot(const SaveSlotAbi* slot) noexcept {
        if (slot == nullptr || HasCommittedInfoSlot(slot)) {
            return;
        }
        if (committed_info_slot_count < kMaxTrackedInfoSlots) {
            committed_info_slots[committed_info_slot_count++] = slot;
        }
    }
};

struct ActiveSaveTransaction {
    AtomicSaveKind kind = AtomicSaveKind::ArchiveFlush;
    std::string expected_source_path;
    void* expected_root_chunk = nullptr;
    ArchiveAbi* archive_to_disarm = nullptr;
    const SaveSlotAbi* save_slot = nullptr;
    std::filesystem::path resolved_tmp_path;
    std::filesystem::path resolved_target_path;
    BaseFileAbi* tracked_base_file = nullptr;
    FlushBuffersFn flush_fn = nullptr;
    AtomicSaveStats stats{};
    bool aborted = false;
    ActiveSaveTransaction* previous = nullptr;
};

struct TrackedBaseFileEntry {
    void** orig_vtable = nullptr;
    ActiveSaveTransaction* tx = nullptr;
    FlushBuffersFn flush_fn = nullptr;
};

thread_local ActiveSaveGameSession* g_tl_save_game_session = nullptr;
thread_local ActiveSaveTransaction* g_tl_active_tx = nullptr;

std::mutex g_tracked_files_mutex;
std::unordered_map<BaseFileAbi*, TrackedBaseFileEntry> g_tracked_files;

// Forward declarations for BaseFile proxy vtable slots (Win32 x86 __thiscall via __fastcall).
void* __fastcall ProxyBaseFileDeletingDtor(BaseFileAbi* self, void* /*edx*/, uint32_t flags);
uint32_t __fastcall ProxyBaseFileRead(BaseFileAbi* self, void* /*edx*/, void* buf, uint32_t len);
uint32_t __fastcall ProxyBaseFileWrite(BaseFileAbi* self,
                                       void* /*edx*/,
                                       const void* buf,
                                       uint32_t len);
uint32_t __fastcall ProxyBaseFileSeek(BaseFileAbi* self,
                                      void* /*edx*/,
                                      int32_t offset,
                                      uint32_t origin);
uint32_t __fastcall ProxyBaseFileTell(BaseFileAbi* self, void* /*edx*/);
uint32_t __fastcall ProxyBaseFileSize(BaseFileAbi* self, void* /*edx*/);

void* g_proxy_base_file_vtable[6] = {
    reinterpret_cast<void*>(&ProxyBaseFileDeletingDtor),
    reinterpret_cast<void*>(&ProxyBaseFileRead),
    reinterpret_cast<void*>(&ProxyBaseFileWrite),
    reinterpret_cast<void*>(&ProxyBaseFileSeek),
    reinterpret_cast<void*>(&ProxyBaseFileTell),
    reinterpret_cast<void*>(&ProxyBaseFileSize),
};

bool LookupTrackedBaseFile(BaseFileAbi* self, TrackedBaseFileEntry& out_entry) noexcept {
    std::lock_guard<std::mutex> lock(g_tracked_files_mutex);
    const auto it = g_tracked_files.find(self);
    if (it == g_tracked_files.end()) {
        return false;
    }
    out_entry = it->second;
    return true;
}

bool PopTrackedBaseFile(BaseFileAbi* self, TrackedBaseFileEntry& out_entry) noexcept {
    std::lock_guard<std::mutex> lock(g_tracked_files_mutex);
    const auto it = g_tracked_files.find(self);
    if (it == g_tracked_files.end()) {
        return false;
    }
    out_entry = it->second;
    g_tracked_files.erase(it);
    return true;
}

void CloseBaseFileHandleOnce(BaseFileAbi* bf) noexcept {
    // Retail TMPlaneFile opens files without FILE_SHARE_DELETE, so an unclosed handle
    // left behind by an exception prevents DeleteFileW from removing .bwtmp. Setting
    // file_handle = INVALID_HANDLE_VALUE after CloseHandle prevents double-close across
    // both unwind cleanup and TMPlaneFile's destructor (which checks != INVALID_HANDLE_VALUE).
    if (bf != nullptr &&
        bf->file_handle != INVALID_HANDLE_VALUE &&
        bf->file_handle != nullptr) {
        CloseHandle(bf->file_handle);
        bf->file_handle = INVALID_HANDLE_VALUE;
    }
}

void DetachTrackedBaseFileForTransaction(ActiveSaveTransaction* tx,
                                         bool close_open_handle) noexcept {
    if (tx == nullptr || tx->tracked_base_file == nullptr) {
        return;
    }
    BaseFileAbi* bf = tx->tracked_base_file;
    {
        std::lock_guard<std::mutex> lock(g_tracked_files_mutex);
        const auto it = g_tracked_files.find(bf);
        if (it != g_tracked_files.end() && it->second.tx == tx) {
            if (bf->vtable == g_proxy_base_file_vtable) {
                bf->vtable = it->second.orig_vtable;
            }
            g_tracked_files.erase(it);
        }
    }

    if (close_open_handle) {
        CloseBaseFileHandleOnce(bf);
    }
    tx->tracked_base_file = nullptr;
}

void* __fastcall ProxyBaseFileDeletingDtor(BaseFileAbi* self, void* /*edx*/, uint32_t flags) {
    TrackedBaseFileEntry entry{};
    if (!PopTrackedBaseFile(self, entry) || entry.orig_vtable == nullptr) {
        return self;
    }

    // Restore the concrete class vtable before calling FlushFileBuffers or original destructor.
    self->vtable = entry.orig_vtable;

    if (entry.tx != nullptr) {
        if (self->file_handle != INVALID_HANDLE_VALUE && self->file_handle != nullptr) {
            const FlushBuffersFn flush_fn =
                entry.flush_fn != nullptr ? entry.flush_fn : &::FlushFileBuffers;
            entry.tx->stats.flush_attempted = true;
            SetLastError(ERROR_SUCCESS);
            const BOOL flushed = flush_fn(self->file_handle);
            if (flushed != FALSE) {
                entry.tx->stats.flush_ok = true;
            } else {
                const DWORD err = GetLastError();
                entry.tx->stats.flush_ok = false;
                entry.tx->stats.last_flush_error =
                    err != ERROR_SUCCESS ? err : ERROR_WRITE_FAULT;
            }
        }
        entry.tx->tracked_base_file = nullptr;
    }

    const auto orig_dtor = reinterpret_cast<BaseFileDeletingDtorFn>(entry.orig_vtable[0]);
    void* res = orig_dtor != nullptr ? orig_dtor(self, flags) : self;
    if (entry.tx != nullptr) {
        entry.tx->stats.file_closed = true;
    }
    return res;
}

uint32_t __fastcall ProxyBaseFileRead(BaseFileAbi* self,
                                      void* /*edx*/,
                                      void* buf,
                                      uint32_t len) {
    TrackedBaseFileEntry entry{};
    if (!LookupTrackedBaseFile(self, entry) || entry.orig_vtable == nullptr) {
        return 0u;
    }
    const auto orig_read = reinterpret_cast<BaseFileReadFn>(entry.orig_vtable[1]);
    return orig_read != nullptr ? orig_read(self, buf, len) : 0u;
}

uint32_t __fastcall ProxyBaseFileWrite(BaseFileAbi* self,
                                       void* /*edx*/,
                                       const void* buf,
                                       uint32_t len) {
    TrackedBaseFileEntry entry{};
    if (!LookupTrackedBaseFile(self, entry) || entry.orig_vtable == nullptr) {
        return 0u;
    }
    const auto orig_write = reinterpret_cast<BaseFileWriteFn>(entry.orig_vtable[2]);
    if (orig_write == nullptr) {
        return 0u;
    }

    SetLastError(ERROR_SUCCESS);
    const uint32_t written = orig_write(self, buf, len);
    const DWORD err = GetLastError();

    if (entry.tx != nullptr) {
        entry.tx->stats.bytes_requested += len;
        entry.tx->stats.bytes_written += written;
        entry.tx->stats.current_offset += written;
        if (entry.tx->stats.current_offset > entry.tx->stats.max_end_offset) {
            entry.tx->stats.max_end_offset = entry.tx->stats.current_offset;
        }
        if (written != len) {
            entry.tx->stats.write_failed = true;
            entry.tx->stats.last_write_error =
                err != ERROR_SUCCESS ? err : ERROR_WRITE_FAULT;
        }
    }
    return written;
}

uint32_t __fastcall ProxyBaseFileSeek(BaseFileAbi* self,
                                      void* /*edx*/,
                                      int32_t offset,
                                      uint32_t origin) {
    TrackedBaseFileEntry entry{};
    if (!LookupTrackedBaseFile(self, entry) || entry.orig_vtable == nullptr) {
        return INVALID_SET_FILE_POINTER;
    }
    const auto orig_seek = reinterpret_cast<BaseFileSeekFn>(entry.orig_vtable[3]);
    if (orig_seek == nullptr) {
        return INVALID_SET_FILE_POINTER;
    }
    const uint32_t pos = orig_seek(self, offset, origin);
    if (entry.tx != nullptr && pos != INVALID_SET_FILE_POINTER) {
        entry.tx->stats.current_offset = pos;
    }
    return pos;
}

uint32_t __fastcall ProxyBaseFileTell(BaseFileAbi* self, void* /*edx*/) {
    TrackedBaseFileEntry entry{};
    if (!LookupTrackedBaseFile(self, entry) || entry.orig_vtable == nullptr) {
        return 0u;
    }
    const auto orig_tell = reinterpret_cast<BaseFileTellFn>(entry.orig_vtable[4]);
    return orig_tell != nullptr ? orig_tell(self) : 0u;
}

uint32_t __fastcall ProxyBaseFileSize(BaseFileAbi* self, void* /*edx*/) {
    TrackedBaseFileEntry entry{};
    if (!LookupTrackedBaseFile(self, entry) || entry.orig_vtable == nullptr) {
        return 0u;
    }
    const auto orig_size = reinterpret_cast<BaseFileSizeFn>(entry.orig_vtable[5]);
    return orig_size != nullptr ? orig_size(self) : 0u;
}

// ---------------------------------------------------------------------------
// SEH-safe leaf runner (no C++ destructors inside __try/__finally)
// ---------------------------------------------------------------------------

void RunWithAbnormalCleanup(void (*run_fn)(void*),
                            void* run_ctx,
                            void (*abort_fn)(void*) noexcept,
                            void* abort_ctx) {
    __try {
        run_fn(run_ctx);
    } __finally {
        if (AbnormalTermination()) {
            abort_fn(abort_ctx);
        }
    }
}

void InvokeStdFunctionThunk(void* ctx) {
    auto* fn = static_cast<const std::function<void()>*>(ctx);
    (*fn)();
}

void AbortTransactionOnUnwind(void* ctx) noexcept {
    auto* tx = static_cast<ActiveSaveTransaction*>(ctx);
    if (tx == nullptr) {
        return;
    }
    tx->aborted = true;
    if (tx->archive_to_disarm != nullptr) {
        tx->archive_to_disarm->write_mode = 0u;
    }
    if (g_tl_save_game_session != nullptr) {
        if (tx->kind == AtomicSaveKind::ArchiveFlush) {
            g_tl_save_game_session->archive_flush_failed = true;
        } else {
            g_tl_save_game_session->save_slot_failed = true;
        }
    }
    DetachTrackedBaseFileForTransaction(tx, /*close_open_handle=*/true);
    if (!tx->resolved_tmp_path.empty()) {
        RemoveTempFileQuietly(tx->resolved_tmp_path);
    }
    if (g_tl_active_tx == tx) {
        g_tl_active_tx = tx->previous;
    }
}

void AbortSaveGameSessionOnUnwind(void* ctx) noexcept {
    auto* session = static_cast<ActiveSaveGameSession*>(ctx);
    if (session == nullptr) {
        return;
    }
    session->archive_flush_failed = true;
    if (g_tl_save_game_session == session) {
        g_tl_save_game_session = session->previous;
    }
}

// ---------------------------------------------------------------------------
// Path & filesystem helpers
// ---------------------------------------------------------------------------

char ToLowerAscii(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

wchar_t ToLowerAsciiW(wchar_t c) noexcept {
    if (c >= L'A' && c <= L'Z') {
        return static_cast<wchar_t>(c - L'A' + L'a');
    }
    return c;
}

bool EqualsIgnoreCaseWide(std::wstring_view a, std::wstring_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0u; i < a.size(); ++i) {
        if (ToLowerAsciiW(a[i]) != ToLowerAsciiW(b[i])) {
            return false;
        }
    }
    return true;
}

bool EndsWithIgnoreCaseAscii(std::string_view text, std::string_view suffix) noexcept {
    if (text.size() < suffix.size()) {
        return false;
    }
    const size_t offset = text.size() - suffix.size();
    for (size_t i = 0u; i < suffix.size(); ++i) {
        if (ToLowerAscii(text[offset + i]) != ToLowerAscii(suffix[i])) {
            return false;
        }
    }
    return true;
}

bool EndsWithIgnoreCaseWide(std::wstring_view text, std::wstring_view suffix) noexcept {
    if (text.size() < suffix.size()) {
        return false;
    }
    const size_t offset = text.size() - suffix.size();
    for (size_t i = 0u; i < suffix.size(); ++i) {
        if (ToLowerAsciiW(text[offset + i]) != ToLowerAsciiW(suffix[i])) {
            return false;
        }
    }
    return true;
}

std::string NormalizeForPathCompare(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    bool prev_slash = false;
    for (char raw : input) {
        char c = (raw == '\\') ? '/' : ToLowerAscii(raw);
        if (c == '/') {
            if (prev_slash) {
                continue;
            }
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        out.push_back(c);
    }
    return out;
}

std::wstring ToLowerWideAscii(std::wstring_view s) {
    std::wstring out;
    out.reserve(s.size());
    for (wchar_t c : s) {
        out.push_back(ToLowerAsciiW(c));
    }
    return out;
}

bool IsRelativeAnsiPath(std::string_view p) noexcept {
    if (p.empty()) {
        return true;
    }
    if (p[0] == '/' || p[0] == '\\') {
        return false;
    }
    if (p.size() >= 2u && p[1] == ':') {
        return false;
    }
    return true;
}

bool QueryRegularFileSize(const std::filesystem::path& path,
                          bool& out_exists,
                          bool& out_is_dir,
                          uint64_t& out_size,
                          DWORD& out_error) noexcept {
    out_exists = false;
    out_is_dir = false;
    out_size = 0u;
    out_error = ERROR_SUCCESS;
    if (path.empty()) {
        out_error = ERROR_INVALID_PARAMETER;
        return false;
    }

    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) {
        const DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            return true;
        }
        out_error = err;
        return false;
    }

    out_exists = true;
    out_is_dir = (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0u;
    if (!out_is_dir) {
        ULARGE_INTEGER sz{};
        sz.LowPart = data.nFileSizeLow;
        sz.HighPart = data.nFileSizeHigh;
        out_size = sz.QuadPart;
    }
    return true;
}

void ClearReadOnlyAttributeQuietly(const std::filesystem::path& path) noexcept {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0u) {
        SetFileAttributesW(path.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    }
}

bool FlushFileAtPath(const std::filesystem::path& path, DWORD& out_error) noexcept {
    out_error = ERROR_SUCCESS;
    HANDLE h = CreateFileW(path.c_str(),
                           GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr,
                           OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        out_error = GetLastError();
        return false;
    }
    const BOOL ok = FlushFileBuffers(h);
    if (ok == FALSE) {
        out_error = GetLastError();
    }
    CloseHandle(h);
    return ok != FALSE;
}

bool MoveFileAtomicWithRetry(const std::filesystem::path& src,
                             const std::filesystem::path& dst,
                             DWORD& out_error) noexcept {
    out_error = ERROR_SUCCESS;
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (MoveFileExW(src.c_str(), dst.c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE) {
            return true;
        }
        out_error = GetLastError();
        if (out_error != ERROR_SHARING_VIOLATION && out_error != ERROR_ACCESS_DENIED) {
            break;
        }
        Sleep(10u);
    }
    return false;
}

bool CopyFileToTempVerified(const std::filesystem::path& src,
                            const std::filesystem::path& dst_tmp,
                            DWORD& out_error) noexcept {
    out_error = ERROR_SUCCESS;

    HANDLE h_src = CreateFileW(src.c_str(),
                               GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr,
                               OPEN_EXISTING,
                               FILE_FLAG_SEQUENTIAL_SCAN,
                               nullptr);
    if (h_src == INVALID_HANDLE_VALUE) {
        out_error = GetLastError();
        return false;
    }

    LARGE_INTEGER src_size{};
    if (!GetFileSizeEx(h_src, &src_size)) {
        out_error = GetLastError();
        CloseHandle(h_src);
        return false;
    }

    ClearReadOnlyAttributeQuietly(dst_tmp);
    HANDLE h_dst = CreateFileW(dst_tmp.c_str(),
                               GENERIC_WRITE,
                               FILE_SHARE_READ,
                               nullptr,
                               CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL,
                               nullptr);
    if (h_dst == INVALID_HANDLE_VALUE) {
        out_error = GetLastError();
        CloseHandle(h_src);
        return false;
    }

    uint8_t buf[65536]{};
    uint64_t total_copied = 0u;
    bool ok = true;
    for (;;) {
        DWORD read = 0u;
        if (!ReadFile(h_src, buf, sizeof(buf), &read, nullptr)) {
            out_error = GetLastError();
            ok = false;
            break;
        }
        if (read == 0u) {
            break;
        }
        DWORD offset = 0u;
        while (offset < read) {
            DWORD written = 0u;
            if (!WriteFile(h_dst, buf + offset, read - offset, &written, nullptr) || written == 0u) {
                const DWORD err = GetLastError();
                out_error = err != ERROR_SUCCESS ? err : ERROR_WRITE_FAULT;
                ok = false;
                break;
            }
            offset += written;
            total_copied += written;
        }
        if (!ok) {
            break;
        }
    }

    if (ok && total_copied != static_cast<uint64_t>(src_size.QuadPart)) {
        out_error = ERROR_WRITE_FAULT;
        ok = false;
    }
    if (ok && !FlushFileBuffers(h_dst)) {
        const DWORD err = GetLastError();
        out_error = err != ERROR_SUCCESS ? err : ERROR_WRITE_FAULT;
        ok = false;
    }

    CloseHandle(h_dst);
    CloseHandle(h_src);

    if (!ok) {
        RemoveTempFileQuietly(dst_tmp);
        return false;
    }
    return true;
}

std::string PathToUtf8Safe(const std::filesystem::path& p) {
    return WideToUtf8(p.wstring());
}

// ---------------------------------------------------------------------------
// QA-07 Crash Handler State & Forward Declarations
// ---------------------------------------------------------------------------

struct InstalledCrashState {
    std::mutex mutex;
    CrashHandlerConfig config{};
    LPTOP_LEVEL_EXCEPTION_FILTER previous_filter = nullptr;
    std::atomic<bool> installed{false};
    std::atomic<bool> in_handler{false};
    std::atomic<uintptr_t> last_reported_record{0u};
    std::atomic<DWORD> last_reported_tid{0u};
};

InstalledCrashState g_crash_state{};

LONG CaptureCrashDiagnosticsIfNotReported(EXCEPTION_POINTERS* ex_ptrs,
                                          bool chain_to_previous);
LONG WINAPI UnhandledExceptionFilterProc(EXCEPTION_POINTERS* ex_ptrs);

void EnsureUnhandledFilterInstalledLocked() noexcept {
    if (!g_crash_state.installed.load(std::memory_order_acquire)) {
        return;
    }
    LPTOP_LEVEL_EXCEPTION_FILTER cur = SetUnhandledExceptionFilter(&UnhandledExceptionFilterProc);
    if (cur != &UnhandledExceptionFilterProc && cur != nullptr) {
        g_crash_state.previous_filter = cur;
    }
}

// ---------------------------------------------------------------------------
// Detours for TMRtl.dll, TMShooter.dll (VF-04) & TMKernel.dll (QA-07)
// ---------------------------------------------------------------------------

void __fastcall DetourArchiveFlush(ArchiveAbi* self, void* /*edx*/) {
    ScopedPatchDetourGuard guard(HookManager::Instance());

    const ArchiveFlushFn orig = g_orig_archive_flush.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return;
    }

    std::string cached_pack_root;
    {
        std::lock_guard<std::mutex> lock(g_patch_state_mutex);
        cached_pack_root = g_cached_pack_write_root;
    }

    const ArchiveFlushProtectedResult res = ExecuteArchiveFlushProtected(
        self,
        [orig](ArchiveAbi* a) { orig(a); },
        /*test_hooks=*/nullptr,
        cached_pack_root);

    if (!res.skipped_already_flushed && !res.skipped_unwinding && !res.commit.committed &&
        self != nullptr && self->root_chunk != nullptr) {
        const std::string_view file_name = ReadTmString(&self->file_name);
        Logger::Logf(LogLevel::Warn, "save_safety",
                     "Archive::Flush atomic commit aborted for '%.*s': %s (err=%lu)",
                     static_cast<int>(file_name.size()), file_name.data(),
                     res.commit.reason.c_str(),
                     static_cast<unsigned long>(res.commit.win32_error));
    }
}

int32_t __fastcall DetourChunkSaveTo(void* self,
                                     void* /*edx*/,
                                     void* tm_file,
                                     bool binary_flag) {
    ScopedPatchDetourGuard guard(HookManager::Instance());

    const ChunkSaveToFn orig = g_orig_chunk_save_to.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return -1;
    }
    const int32_t hr = orig(self, tm_file, binary_flag);
    RecordActiveChunkSaveResult(self, hr);
    return hr;
}

BaseFileAbi* HandleCreateBaseFileDetour(void* file_manager,
                                        const FileOpenStructAbi* open_struct,
                                        CreateBaseFileFn orig,
                                        bool is_pack_manager) {
    if (orig == nullptr) {
        return nullptr;
    }

    TmRtlApi api{};
    {
        std::lock_guard<std::mutex> lock(g_patch_state_mutex);
        api = g_tmrtl_api;
    }

    std::string_view pack_write_root{};
    if (is_pack_manager && file_manager != nullptr) {
        const auto* pack_mgr = static_cast<const PackFileManagerPrefixAbi*>(file_manager);
        if (pack_mgr->has_root != 0u) {
            pack_write_root = ReadTmString(&pack_mgr->write_root);
            if (!pack_write_root.empty()) {
                std::lock_guard<std::mutex> lock(g_patch_state_mutex);
                if (g_cached_pack_write_root != pack_write_root) {
                    g_cached_pack_write_root.assign(pack_write_root);
                }
            }
        }
    }

    BaseFileAbi* redirected_file = nullptr;
    if (RedirectAndWrapBaseFileIfActive(
            api,
            open_struct,
            [orig, file_manager](const FileOpenStructAbi* st) {
                return orig(file_manager, st);
            },
            redirected_file,
            pack_write_root)) {
        return redirected_file;
    }

    return orig(file_manager, open_struct);
}

BaseFileAbi* __fastcall DetourPlaneCreateBaseFile(void* file_manager,
                                                  void* /*edx*/,
                                                  const FileOpenStructAbi* open_struct) {
    ScopedPatchDetourGuard guard(HookManager::Instance());
    return HandleCreateBaseFileDetour(
        file_manager,
        open_struct,
        g_orig_plane_create_base_file.load(std::memory_order_acquire),
        /*is_pack_manager=*/false);
}

BaseFileAbi* __fastcall DetourPackCreateBaseFile(void* file_manager,
                                                 void* /*edx*/,
                                                 const FileOpenStructAbi* open_struct) {
    ScopedPatchDetourGuard guard(HookManager::Instance());
    return HandleCreateBaseFileDetour(
        file_manager,
        open_struct,
        g_orig_pack_create_base_file.load(std::memory_order_acquire),
        /*is_pack_manager=*/true);
}

uint32_t __fastcall DetourRawArchiveRawWrite(void* raw_archive,
                                             void* /*edx*/,
                                             const void* buffer,
                                             uint32_t length) {
    ScopedPatchDetourGuard guard(HookManager::Instance());

    const RawArchiveRawWriteFn orig = g_orig_raw_archive_raw_write.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return 0u;
    }
    const uint32_t written = orig(raw_archive, buffer, length);
    RecordActiveRawWrite(length, written);
    return written;
}

void __fastcall DetourSaveSlotSave(SaveSlotAbi* self, void* /*edx*/) {
    ScopedPatchDetourGuard guard(HookManager::Instance());

    const SaveSlotSaveFn orig = g_orig_save_slot_save.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return;
    }
    if (self == nullptr || !g_tmrtl_hooks_active.load(std::memory_order_acquire)) {
        orig(self);
        return;
    }

    const SaveSlotSaveProtectedResult res = ExecuteSaveSlotSaveProtected(
        self,
        [orig](SaveSlotAbi* s) { orig(s); });

    if (!res.skipped_prior_failure && !res.skipped_redundant_in_session && !res.commit.committed) {
        const std::string_view slot_path = ReadTmString(&self->slot_path);
        Logger::Logf(LogLevel::Warn, "save_safety",
                     "SaveSlot::Save atomic commit aborted for '%.*s': %s (err=%lu)",
                     static_cast<int>(slot_path.size()), slot_path.data(),
                     res.commit.reason.c_str(),
                     static_cast<unsigned long>(res.commit.win32_error));
    }
}

void __fastcall DetourSaveSlotCopyDataFrom(SaveSlotAbi* self,
                                           void* /*edx*/,
                                           const SaveSlotAbi* src) {
    ScopedPatchDetourGuard guard(HookManager::Instance());

    const SaveSlotCopyDataFromFn orig =
        g_orig_save_slot_copy_data_from.load(std::memory_order_acquire);
    if (self == nullptr || src == nullptr || self == src) {
        return;
    }
    if (!g_tmrtl_hooks_active.load(std::memory_order_acquire)) {
        if (orig != nullptr) {
            orig(self, src);
        }
        return;
    }

    const SaveSlotSaveFn orig_save = g_orig_save_slot_save.load(std::memory_order_acquire);
    const SaveSlotCopyResult res = DispatchSaveSlotCopyDataFrom(
        self,
        src,
        [orig](SaveSlotAbi* d, const SaveSlotAbi* s) {
            if (orig != nullptr) {
                orig(d, s);
            }
        },
        [orig_save](SaveSlotAbi* dst) -> bool {
            if (orig_save == nullptr) {
                return false;
            }
            const SaveSlotSaveProtectedResult sr = ExecuteSaveSlotSaveProtected(
                dst,
                [orig_save](SaveSlotAbi* s) { orig_save(s); });
            return sr.commit.committed || sr.skipped_redundant_in_session;
        },
        g_engine_slot_id_counter.load(std::memory_order_acquire));

    if (!res.succeeded && !res.delegated_outside_save_game) {
        Logger::Logf(LogLevel::Warn, "save_safety",
                     "SaveSlot::CopyDataFrom aborted safely: %s (err=%lu, rollback_failed=%d)",
                     res.reason.c_str(),
                     static_cast<unsigned long>(res.win32_error),
                     res.rollback_failed ? 1 : 0);
    }
}

bool __fastcall DetourGameManagerSaveGame(void* self,
                                          void* /*edx*/,
                                          const TmString* slot_name,
                                          uint32_t slot_type) {
    ScopedPatchDetourGuard guard(HookManager::Instance());

    const GameManagerSaveGameFn orig =
        g_orig_game_manager_save_game.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return false;
    }

    return ExecuteSaveGameSessionProtected([orig, self, slot_name, slot_type]() {
        return orig(self, slot_name, slot_type);
    });
}

bool __cdecl DetourKernelRunInternal(const char* cmd_line) {
    ScopedPatchDetourGuard guard(HookManager::Instance());

    const KernelRunInternalFn orig =
        g_orig_kernel_run_internal.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return false;
    }

    // TMKernel.dll::kernel::Run invokes com::RemoveCrashHandler() right before calling
    // RunInternal; re-affirm our SetUnhandledExceptionFilter for non-main threads as well.
    {
        std::lock_guard<std::mutex> lock(g_crash_state.mutex);
        EnsureUnhandledFilterInstalledLocked();
    }

    struct KernelRunBox {
        KernelRunInternalFn fn;
        const char* cmd_line;
        bool result;
    } box{orig, cmd_line, false};

    RunWithCrashCaptureBeforeOuterSeh(
        [](void* raw) {
            auto* b = static_cast<KernelRunBox*>(raw);
            b->result = b->fn(b->cmd_line);
        },
        &box);
    return box.result;
}

// ---------------------------------------------------------------------------
// Module patch installers / unloaders
// ---------------------------------------------------------------------------

bool OnTmRtlLoad(HMODULE module, const PatchContext& ctx) {
    if (module == nullptr || ctx.hooks == nullptr) {
        return false;
    }

    const TmRtlApi api = ResolveTmRtlApi(module);
    if (!api.HasStringApi()) {
        Logger::Log(LogLevel::Error, "save_safety",
                    "TMRtl.dll missing required com::tmstring exports for VF-04");
        return false;
    }

    ArchiveFlushFn orig_flush = nullptr;
    ChunkSaveToFn orig_save_to = nullptr;
    CreateBaseFileFn orig_plane_open = nullptr;
    CreateBaseFileFn orig_pack_open = nullptr;
    RawArchiveRawWriteFn orig_raw_write = nullptr;

    if (!ctx.hooks->CreateExportHook(module, kExportArchiveFlush,
                                     reinterpret_cast<void*>(&DetourArchiveFlush),
                                     reinterpret_cast<void**>(&orig_flush),
                                     "VF04_ArchiveFlush") ||
        !ctx.hooks->CreateExportHook(module, kExportChunkSaveTo,
                                     reinterpret_cast<void*>(&DetourChunkSaveTo),
                                     reinterpret_cast<void**>(&orig_save_to),
                                     "VF04_TMChunkSaveTo") ||
        !ctx.hooks->CreateExportHook(module, kExportPlaneCreateBaseFile,
                                     reinterpret_cast<void*>(&DetourPlaneCreateBaseFile),
                                     reinterpret_cast<void**>(&orig_plane_open),
                                     "VF04_PlaneCreateBaseFile") ||
        !ctx.hooks->CreateExportHook(module, kExportPackCreateBaseFile,
                                     reinterpret_cast<void*>(&DetourPackCreateBaseFile),
                                     reinterpret_cast<void**>(&orig_pack_open),
                                     "VF04_PackCreateBaseFile") ||
        !ctx.hooks->CreateExportHook(module, kExportRawArchiveRawWrite,
                                     reinterpret_cast<void*>(&DetourRawArchiveRawWrite),
                                     reinterpret_cast<void**>(&orig_raw_write),
                                     "VF04_RawArchiveRawWrite")) {
        Logger::Log(LogLevel::Error, "save_safety",
                    "Failed to queue VF-04 atomic save hooks on TMRtl.dll");
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(g_patch_state_mutex);
        g_tmrtl_api = api;
    }
    g_orig_archive_flush.store(orig_flush, std::memory_order_release);
    g_orig_chunk_save_to.store(orig_save_to, std::memory_order_release);
    g_orig_plane_create_base_file.store(orig_plane_open, std::memory_order_release);
    g_orig_pack_create_base_file.store(orig_pack_open, std::memory_order_release);
    g_orig_raw_archive_raw_write.store(orig_raw_write, std::memory_order_release);
    g_tmrtl_hooks_active.store(true, std::memory_order_release);

    Logger::Log(LogLevel::Info, "save_safety",
                "Installed VF-04 atomic save hooks on TMRtl.dll");
    return true;
}

void OnTmRtlUnload(HMODULE /*module*/) {
    g_tmrtl_hooks_active.store(false, std::memory_order_release);
    g_orig_archive_flush.store(nullptr, std::memory_order_release);
    g_orig_chunk_save_to.store(nullptr, std::memory_order_release);
    g_orig_plane_create_base_file.store(nullptr, std::memory_order_release);
    g_orig_pack_create_base_file.store(nullptr, std::memory_order_release);
    g_orig_raw_archive_raw_write.store(nullptr, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(g_patch_state_mutex);
        g_tmrtl_api = TmRtlApi{};
        g_cached_pack_write_root.clear();
    }
    {
        std::lock_guard<std::mutex> lock(g_tracked_files_mutex);
        g_tracked_files.clear();
    }
}

bool OnTmShooterLoad(HMODULE module, const PatchContext& ctx) {
    if (module == nullptr || ctx.hooks == nullptr) {
        return false;
    }

    const void* copy_data_entry =
        reinterpret_cast<const void*>(GetProcAddress(module, kExportSaveSlotCopyDataFrom));
    uint32_t* slot_id_counter = ResolveSaveSlotIdCounterFromCode(copy_data_entry);
    if (slot_id_counter == nullptr) {
        Logger::Log(LogLevel::Error, "save_safety",
                    "Failed to resolve TMShooter.dll SaveSlot ID counter from SaveSlot::CopyDataFrom");
        return false;
    }

    SaveSlotSaveFn orig_save_slot = nullptr;
    SaveSlotCopyDataFromFn orig_copy_data = nullptr;
    GameManagerSaveGameFn orig_save_game = nullptr;

    if (!ctx.hooks->CreateExportHook(module, kExportSaveSlotSave,
                                     reinterpret_cast<void*>(&DetourSaveSlotSave),
                                     reinterpret_cast<void**>(&orig_save_slot),
                                     "VF04_SaveSlotSave") ||
        !ctx.hooks->CreateExportHook(module, kExportSaveSlotCopyDataFrom,
                                     reinterpret_cast<void*>(&DetourSaveSlotCopyDataFrom),
                                     reinterpret_cast<void**>(&orig_copy_data),
                                     "VF04_SaveSlotCopyDataFrom") ||
        !ctx.hooks->CreateSignatureHook(module, kSigGameManagerSaveGame,
                                        reinterpret_cast<void*>(&DetourGameManagerSaveGame),
                                        reinterpret_cast<void**>(&orig_save_game))) {
        Logger::Log(LogLevel::Error, "save_safety",
                    "Failed to queue VF-04 save session hooks on TMShooter.dll");
        return false;
    }

    g_engine_slot_id_counter.store(slot_id_counter, std::memory_order_release);
    g_orig_save_slot_save.store(orig_save_slot, std::memory_order_release);
    g_orig_save_slot_copy_data_from.store(orig_copy_data, std::memory_order_release);
    g_orig_game_manager_save_game.store(orig_save_game, std::memory_order_release);
    g_shooter_hooks_active.store(true, std::memory_order_release);

    Logger::Log(LogLevel::Info, "save_safety",
                "Installed VF-04 SaveGame/CopyDataFrom/SaveSlot::Save hooks on TMShooter.dll");
    return true;
}

void OnTmShooterUnload(HMODULE /*module*/) {
    g_shooter_hooks_active.store(false, std::memory_order_release);
    g_engine_slot_id_counter.store(nullptr, std::memory_order_release);
    g_orig_save_slot_save.store(nullptr, std::memory_order_release);
    g_orig_save_slot_copy_data_from.store(nullptr, std::memory_order_release);
    g_orig_game_manager_save_game.store(nullptr, std::memory_order_release);
}

bool OnTmKernelLoad(HMODULE module, const PatchContext& ctx) {
    if (module == nullptr || ctx.hooks == nullptr) {
        return false;
    }

    KernelRunInternalFn orig_run_internal = nullptr;
    if (!ctx.hooks->CreateSignatureHook(module, kSigKernelRunInternal,
                                        reinterpret_cast<void*>(&DetourKernelRunInternal),
                                        reinterpret_cast<void**>(&orig_run_internal))) {
        Logger::Log(LogLevel::Error, "save_safety",
                    "Failed to queue QA-07 pre-SEH crash capture hook on TMKernel.dll");
        return false;
    }

    g_orig_kernel_run_internal.store(orig_run_internal, std::memory_order_release);
    g_kernel_hooks_active.store(true, std::memory_order_release);

    Logger::Log(LogLevel::Info, "save_safety",
                "Installed QA-07 pre-SEH crash capture hook on TMKernel.dll");
    return true;
}

void OnTmKernelUnload(HMODULE /*module*/) {
    g_kernel_hooks_active.store(false, std::memory_order_release);
    g_orig_kernel_run_internal.store(nullptr, std::memory_order_release);
}

// ---------------------------------------------------------------------------
// QA-07 Crash Formatting, Stack Walk & Dynamic DbgHelp Helpers
// ---------------------------------------------------------------------------

const char* ExceptionCodeToName(DWORD code) noexcept {
    switch (code) {
        case EXCEPTION_ACCESS_VIOLATION:         return "EXCEPTION_ACCESS_VIOLATION";
        case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:    return "EXCEPTION_ARRAY_BOUNDS_EXCEEDED";
        case EXCEPTION_BREAKPOINT:               return "EXCEPTION_BREAKPOINT";
        case EXCEPTION_DATATYPE_MISALIGNMENT:    return "EXCEPTION_DATATYPE_MISALIGNMENT";
        case EXCEPTION_FLT_DIVIDE_BY_ZERO:       return "EXCEPTION_FLT_DIVIDE_BY_ZERO";
        case EXCEPTION_FLT_INVALID_OPERATION:    return "EXCEPTION_FLT_INVALID_OPERATION";
        case EXCEPTION_FLT_OVERFLOW:             return "EXCEPTION_FLT_OVERFLOW";
        case EXCEPTION_ILLEGAL_INSTRUCTION:      return "EXCEPTION_ILLEGAL_INSTRUCTION";
        case EXCEPTION_IN_PAGE_ERROR:            return "EXCEPTION_IN_PAGE_ERROR";
        case EXCEPTION_INT_DIVIDE_BY_ZERO:       return "EXCEPTION_INT_DIVIDE_BY_ZERO";
        case EXCEPTION_INT_OVERFLOW:             return "EXCEPTION_INT_OVERFLOW";
        case EXCEPTION_PRIV_INSTRUCTION:         return "EXCEPTION_PRIV_INSTRUCTION";
        case EXCEPTION_STACK_OVERFLOW:           return "EXCEPTION_STACK_OVERFLOW";
        case 0xE06D7363u:                        return "MSVC_CXX_EXCEPTION";
        default:                                 return "UNKNOWN_EXCEPTION";
    }
}

const char* AccessViolationOpName(uint32_t op) noexcept {
    switch (op) {
        case 0u: return "READ";
        case 1u: return "WRITE";
        case 8u: return "DEP_EXECUTE";
        default: return "UNKNOWN";
    }
}

void FormatUtcTimestamps(std::string& out_iso, std::wstring& out_file_stamp) {
    SYSTEMTIME st{};
    GetSystemTime(&st);

    char iso_buf[32]{};
    std::snprintf(iso_buf, sizeof(iso_buf), "%04u-%02u-%02uT%02u:%02u:%02uZ",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    out_iso = iso_buf;

    wchar_t file_buf[40]{};
    std::swprintf(file_buf, std::size(file_buf), L"%04u%02u%02u_%02u%02u%02u_%03u",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    out_file_stamp = file_buf;
}

bool IsReadableMemoryRange(const void* ptr, size_t bytes) noexcept {
    if (ptr == nullptr || bytes == 0u) {
        return false;
    }
    const uintptr_t addr = reinterpret_cast<uintptr_t>(ptr);
    if (addr < 0x10000u) {
        return false;
    }
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(ptr, &mbi, sizeof(mbi)) != sizeof(mbi)) {
        return false;
    }
    if (mbi.State != MEM_COMMIT) {
        return false;
    }
    const DWORD prot = mbi.Protect & 0xFFu;
    const bool readable =
        prot == PAGE_READONLY || prot == PAGE_READWRITE || prot == PAGE_WRITECOPY ||
        prot == PAGE_EXECUTE_READ || prot == PAGE_EXECUTE_READWRITE ||
        prot == PAGE_EXECUTE_WRITECOPY;
    if (!readable || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0u) {
        return false;
    }
    const uintptr_t region_end =
        reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    return addr + bytes <= region_end && addr + bytes >= addr;
}

void CaptureStackFramesEbpFallback(const CONTEXT& ctx,
                                   std::vector<CrashFrameInfo>& out_frames) {
    out_frames.clear();

    auto push_addr = [&](uint32_t addr) {
        CrashFrameInfo frame{};
        frame.address = addr;
        ResolveModuleAndRva(addr, frame.module_name, frame.rva);
        out_frames.push_back(std::move(frame));
    };

    if (ctx.Eip != 0u) {
        push_addr(static_cast<uint32_t>(ctx.Eip));
    }

    uintptr_t ebp = static_cast<uintptr_t>(ctx.Ebp);
    for (size_t i = 1u; i < kMaxCrashStackFrames; ++i) {
        if (ebp == 0u || (ebp & 0x3u) != 0u) {
            break;
        }
        const auto* slot = reinterpret_cast<const uint32_t*>(ebp);
        if (!IsReadableMemoryRange(slot, sizeof(uint32_t) * 2u)) {
            break;
        }
        const uint32_t next_ebp = slot[0];
        const uint32_t ret_addr = slot[1];
        if (ret_addr == 0u) {
            break;
        }
        push_addr(ret_addr);
        if (next_ebp <= ebp || (next_ebp - ebp) > 0x100000u) {
            break;
        }
        ebp = next_ebp;
    }
}

void CaptureStackFramesDynamic(const CONTEXT& original_ctx,
                               std::vector<CrashFrameInfo>& out_frames) {
    out_frames.clear();

    HMODULE dbghelp = LoadLibraryW(L"DbgHelp.dll");
    if (dbghelp == nullptr) {
        CaptureStackFramesEbpFallback(original_ctx, out_frames);
        return;
    }

    const auto stack_walk64 =
        reinterpret_cast<StackWalk64Fn>(GetProcAddress(dbghelp, "StackWalk64"));
    const auto sym_table_access =
        reinterpret_cast<SymFunctionTableAccess64Fn>(
            GetProcAddress(dbghelp, "SymFunctionTableAccess64"));
    const auto sym_module_base =
        reinterpret_cast<SymGetModuleBase64Fn>(GetProcAddress(dbghelp, "SymGetModuleBase64"));
    const auto sym_init =
        reinterpret_cast<SymInitializeFn>(GetProcAddress(dbghelp, "SymInitialize"));
    const auto sym_cleanup =
        reinterpret_cast<SymCleanupFn>(GetProcAddress(dbghelp, "SymCleanup"));
    const auto sym_from_addr =
        reinterpret_cast<SymFromAddrFn>(GetProcAddress(dbghelp, "SymFromAddr"));

    if (stack_walk64 == nullptr || sym_table_access == nullptr || sym_module_base == nullptr) {
        FreeLibrary(dbghelp);
        CaptureStackFramesEbpFallback(original_ctx, out_frames);
        return;
    }

    HANDLE proc = GetCurrentProcess();
    HANDLE thread = GetCurrentThread();
    bool sym_ready = false;
    if (sym_init != nullptr) {
        sym_ready = sym_init(proc, nullptr, TRUE) != FALSE;
    }

    CONTEXT walk_ctx = original_ctx;
    STACKFRAME64 sf{};
    sf.AddrPC.Offset = walk_ctx.Eip;
    sf.AddrPC.Mode = AddrModeFlat;
    sf.AddrFrame.Offset = walk_ctx.Ebp;
    sf.AddrFrame.Mode = AddrModeFlat;
    sf.AddrStack.Offset = walk_ctx.Esp;
    sf.AddrStack.Mode = AddrModeFlat;

    for (size_t i = 0u; i < kMaxCrashStackFrames; ++i) {
        const BOOL ok = stack_walk64(IMAGE_FILE_MACHINE_I386,
                                     proc,
                                     thread,
                                     &sf,
                                     &walk_ctx,
                                     nullptr,
                                     sym_table_access,
                                     sym_module_base,
                                     nullptr);
        if (!ok || sf.AddrPC.Offset == 0u) {
            break;
        }

        CrashFrameInfo frame{};
        frame.address = static_cast<uint32_t>(sf.AddrPC.Offset);
        ResolveModuleAndRva(frame.address, frame.module_name, frame.rva);

        if (sym_ready && sym_from_addr != nullptr) {
            alignas(SYMBOL_INFO) uint8_t sym_buf[sizeof(SYMBOL_INFO) + MAX_SYM_NAME]{};
            auto* sym = reinterpret_cast<SYMBOL_INFO*>(sym_buf);
            sym->SizeOfStruct = sizeof(SYMBOL_INFO);
            sym->MaxNameLen = MAX_SYM_NAME;
            DWORD64 disp = 0u;
            if (sym_from_addr(proc, sf.AddrPC.Offset, &disp, sym) != FALSE &&
                sym->NameLen > 0u) {
                frame.symbol_name.assign(sym->Name, sym->NameLen);
                frame.symbol_displacement = disp;
            }
        }

        out_frames.push_back(std::move(frame));
    }

    if (sym_ready && sym_cleanup != nullptr) {
        sym_cleanup(proc);
    }
    FreeLibrary(dbghelp);

    if (out_frames.empty()) {
        CaptureStackFramesEbpFallback(original_ctx, out_frames);
    }
}

bool AppendTextToFileUtf8(const std::filesystem::path& file_path,
                          std::string_view text) noexcept {
    HANDLE h = CreateFileW(file_path.c_str(),
                           FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr,
                           OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }

    size_t written_total = 0u;
    bool ok = true;
    while (written_total < text.size()) {
        const DWORD chunk = static_cast<DWORD>(
            std::min<size_t>(text.size() - written_total, 0x40000000u));
        DWORD written = 0u;
        if (!WriteFile(h, text.data() + written_total, chunk, &written, nullptr) ||
            written == 0u) {
            ok = false;
            break;
        }
        written_total += written;
    }

    if (ok) {
        FlushFileBuffers(h);
    }
    CloseHandle(h);
    return ok;
}

LONG CaptureCrashDiagnosticsIfNotReported(EXCEPTION_POINTERS* ex_ptrs,
                                          bool chain_to_previous) {
    // Guard against recursive faults inside the crash reporter or chained previous filter.
    if (g_crash_state.in_handler.exchange(true, std::memory_order_acq_rel)) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    struct ScopedCrashReentrancyReset {
        std::atomic<bool>& flag;
        ~ScopedCrashReentrancyReset() noexcept {
            flag.store(false, std::memory_order_release);
        }
    } reentrancy_reset{g_crash_state.in_handler};

    CrashHandlerConfig cfg{};
    LPTOP_LEVEL_EXCEPTION_FILTER prev = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_crash_state.mutex);
        cfg = g_crash_state.config;
        prev = g_crash_state.previous_filter;
    }

    // Deduplicate when our pre-SEH filter inside TMKernel::RunInternal already captured
    // this exact exception record and returned EXCEPTION_CONTINUE_SEARCH to OS dispatch.
    const uintptr_t rec_addr =
        (ex_ptrs != nullptr) ? reinterpret_cast<uintptr_t>(ex_ptrs->ExceptionRecord) : 0u;
    const DWORD tid = GetCurrentThreadId();
    const bool already_reported =
        (rec_addr != 0u &&
         g_crash_state.last_reported_record.load(std::memory_order_acquire) == rec_addr &&
         g_crash_state.last_reported_tid.load(std::memory_order_acquire) == tid);

    if (!already_reported && !cfg.logs_dir.empty()) {
        if (rec_addr != 0u) {
            g_crash_state.last_reported_tid.store(tid, std::memory_order_release);
            g_crash_state.last_reported_record.store(rec_addr, std::memory_order_release);
        }
        (void)WriteCrashDiagnostics(cfg, ex_ptrs);
    }

    if (chain_to_previous && prev != nullptr && prev != &UnhandledExceptionFilterProc) {
        return prev(ex_ptrs);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

LONG WINAPI UnhandledExceptionFilterProc(EXCEPTION_POINTERS* ex_ptrs) {
    return CaptureCrashDiagnosticsIfNotReported(ex_ptrs, /*chain_to_previous=*/true);
}

LONG FilterExceptionBeforeOuterSeh(EXCEPTION_POINTERS* ex_ptrs) {
    if (!g_crash_state.installed.load(std::memory_order_acquire)) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    // Always record diagnostics and continue search so outer kernel::Run SEH or debugger runs.
    return CaptureCrashDiagnosticsIfNotReported(ex_ptrs, /*chain_to_previous=*/false);
}

} // namespace

// ---------------------------------------------------------------------------
// Public VF-04 path, unwinding & atomic save helpers
// ---------------------------------------------------------------------------

std::filesystem::path MakeAtomicTempPath(const std::filesystem::path& target) {
    if (target.empty()) {
        return {};
    }
    std::wstring w = target.wstring();
    w += kTempSuffixWide;
    return std::filesystem::path(std::move(w));
}

std::filesystem::path MakeAtomicBackupPath(const std::filesystem::path& target) {
    if (target.empty()) {
        return {};
    }
    std::wstring w = target.wstring();
    w += kBackupSuffixWide;
    return std::filesystem::path(std::move(w));
}

std::string MakeAtomicTempPathAscii(std::string_view target) {
    if (target.empty()) {
        return {};
    }
    std::string out(target);
    out.append(kTempSuffixAscii);
    return out;
}

bool HasAtomicSaveSuffix(std::string_view path) noexcept {
    return EndsWithIgnoreCaseAscii(path, kTempSuffixAscii) ||
           EndsWithIgnoreCaseAscii(path, kBackupSuffixAscii);
}

bool HasAtomicSaveSuffix(std::wstring_view path) noexcept {
    return EndsWithIgnoreCaseWide(path, kTempSuffixWide) ||
           EndsWithIgnoreCaseWide(path, kBackupSuffixWide);
}

bool HasAtomicSaveSuffixPath(const std::filesystem::path& path) {
    return HasAtomicSaveSuffix(std::wstring_view(path.native()));
}

bool StripAtomicTempSuffix(const std::filesystem::path& tmp_path,
                           std::filesystem::path& out_target) {
    out_target.clear();
    const std::wstring w = tmp_path.wstring();
    if (!EndsWithIgnoreCaseWide(w, kTempSuffixWide) || w.size() <= kTempSuffixWide.size()) {
        return false;
    }
    out_target = std::filesystem::path(w.substr(0u, w.size() - kTempSuffixWide.size()));
    return true;
}

bool SavePathsMatchNormalized(std::string_view a, std::string_view b) noexcept {
    if (a.empty() || b.empty()) {
        return false;
    }
    return NormalizeForPathCompare(a) == NormalizeForPathCompare(b);
}

std::string BuildExpectedSaveSlotInfoPath(std::string_view slot_path) {
    if (slot_path.empty()) {
        return {};
    }
    // Matches SaveSlot::Save (0x6908bccb EN / 0x6908bc0b RU) literally: slot_path + "info.bin".
    std::string out(slot_path);
    out.append("info.bin");
    return out;
}

uint32_t* ResolveSaveSlotIdCounterFromCode(const void* copy_data_from_entry,
                                           size_t scan_limit) noexcept {
    if (copy_data_from_entry == nullptr || scan_limit < 16u) {
        return nullptr;
    }

    const auto* code = static_cast<const uint8_t*>(copy_data_from_entry);
    // Follow incremental-link 5-byte E9 rel32 thunk if present.
    if (code[0] == 0xE9u) {
        int32_t rel = 0;
        std::memcpy(&rel, code + 1u, sizeof(rel));
        code = code + 5 + rel;
    }

    // Match exact EN & RU SaveSlot::CopyDataFrom sequence:
    //   A1 <ptr>          mov eax, [g_slot_id_counter]
    //   40                inc eax
    //   A3 <ptr>          mov [g_slot_id_counter], eax
    //   8B CE             mov ecx, esi
    //   89 46 08          mov [esi+8], eax
    constexpr size_t kPatternLen = 16u;
    for (size_t i = 0u; i + kPatternLen <= scan_limit; ++i) {
        if (code[i] == 0xA1u &&
            code[i + 5u] == 0x40u &&
            code[i + 6u] == 0xA3u &&
            code[i + 11u] == 0x8Bu &&
            code[i + 12u] == 0xCEu &&
            code[i + 13u] == 0x89u &&
            code[i + 14u] == 0x46u &&
            code[i + 15u] == 0x08u) {
            uint32_t addr1 = 0u;
            uint32_t addr2 = 0u;
            std::memcpy(&addr1, code + i + 1u, sizeof(addr1));
            std::memcpy(&addr2, code + i + 7u, sizeof(addr2));
            if (addr1 != 0u && addr1 == addr2) {
                return reinterpret_cast<uint32_t*>(static_cast<uintptr_t>(addr1));
            }
        }
    }
    return nullptr;
}

bool FitsInTmFileNameWithTempSuffix(std::string_view requested_name,
                                    std::string_view write_root) noexcept {
    if (requested_name.empty()) {
        return false;
    }
    const size_t tmp_len = requested_name.size() + kTempSuffixAscii.size();
    if (tmp_len >= kTmFileNameCapacity) {
        return false;
    }
    if (!write_root.empty() && IsRelativeAnsiPath(requested_name)) {
        const bool root_has_sep = (write_root.back() == '/' || write_root.back() == '\\');
        const size_t combined_len = write_root.size() + (root_has_sep ? 0u : 1u) + tmp_len;
        if (combined_len >= kTmFileNameCapacity) {
            return false;
        }
    }
    return true;
}

uint64_t ComputeExpectedSaveSlotInfoBytes(const SaveSlotAbi* slot) noexcept {
    if (slot == nullptr) {
        return 0u;
    }
    const std::string_view date_str = ReadTmString(&slot->date_string);
    const std::string_view name_str = ReadTmString(&slot->name);
    const std::string_view level_str = ReadTmString(&slot->current_level);
    return static_cast<uint64_t>(kSaveSlotInfoHeaderBytes) +
           static_cast<uint64_t>(kSaveSlotInfoFixedFieldBytes) +
           static_cast<uint64_t>(date_str.size()) +
           static_cast<uint64_t>(name_str.size()) +
           static_cast<uint64_t>(level_str.size());
}

std::filesystem::path AnsiEnginePathToWidePath(std::string_view ansi_path) {
    if (ansi_path.empty()) {
        return {};
    }
    const int needed = MultiByteToWideChar(
        CP_ACP, 0, ansi_path.data(), static_cast<int>(ansi_path.size()), nullptr, 0);
    if (needed <= 0) {
        return {};
    }
    std::wstring wide(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(
        CP_ACP, 0, ansi_path.data(), static_cast<int>(ansi_path.size()), wide.data(), needed);
    return std::filesystem::path(std::move(wide));
}

bool IsCxxExceptionUnwinding() noexcept {
    if (std::uncaught_exceptions() > 0) {
        return true;
    }
    // Retail TMShooter.dll / TMRtl.dll link MSVCR71.dll / MSVCP71.dll, whose per-thread
    // uncaught-exception counter is separate from our static C++20 CRT.
    if (HMODULE msvcr71 = GetModuleHandleW(L"msvcr71.dll")) {
        const auto fn = reinterpret_cast<Msvcr71UncaughtExceptionFn>(
            GetProcAddress(msvcr71, "__uncaught_exception"));
        if (fn != nullptr && fn()) {
            return true;
        }
    }
    if (HMODULE msvcp71 = GetModuleHandleW(L"msvcp71.dll")) {
        const auto fn = reinterpret_cast<Msvcr71UncaughtExceptionFn>(
            GetProcAddress(msvcp71, "?uncaught_exception@std@@YA_NXZ"));
        if (fn != nullptr && fn()) {
            return true;
        }
    }
    return false;
}

bool ValidateAtomicSaveBeforeCommit(AtomicSaveKind kind,
                                    const AtomicSaveStats& stats,
                                    uint64_t expected_info_bytes,
                                    const std::filesystem::path& tmp_path,
                                    std::string& out_reason) {
    out_reason.clear();

    if (stats.path_too_long) {
        out_reason = "redirected .bwtmp path exceeds 256-byte TMFileName limit";
        return false;
    }
    if (!stats.file_opened) {
        out_reason = "temp file was never opened";
        return false;
    }
    if (!stats.file_closed) {
        out_reason = "temp file handle was not cleanly closed";
        return false;
    }
    if (stats.write_failed) {
        out_reason = "partial or failed WriteFile detected";
        return false;
    }
    if (!stats.flush_attempted || !stats.flush_ok) {
        out_reason = "FlushFileBuffers did not succeed";
        return false;
    }
    if (stats.bytes_requested == 0u || stats.bytes_written == 0u) {
        out_reason = "zero bytes written to temp file";
        return false;
    }
    if (stats.bytes_written != stats.bytes_requested) {
        out_reason = "written byte count does not match requested bytes";
        return false;
    }
    if (stats.max_end_offset == 0u) {
        out_reason = "temp file end offset is zero";
        return false;
    }

    if (kind == AtomicSaveKind::ArchiveFlush) {
        if (!stats.chunk_save_called) {
            out_reason = "TMChunk::SaveTo did not execute";
            return false;
        }
        if (stats.chunk_save_result != 0) {
            out_reason = "TMChunk::SaveTo returned failure status";
            return false;
        }
    } else if (kind == AtomicSaveKind::SaveSlotInfo) {
        if (stats.raw_write_calls != kSaveSlotInfoExpectedRawWrites) {
            out_reason = "SaveSlot::Save did not complete all info.bin fields";
            return false;
        }
        if (expected_info_bytes == 0u ||
            stats.raw_write_bytes != expected_info_bytes ||
            stats.bytes_written != expected_info_bytes) {
            out_reason = "SaveSlot::Save byte count mismatch (possible swallowed exception)";
            return false;
        }
    }

    bool exists = false;
    bool is_dir = false;
    uint64_t disk_size = 0u;
    DWORD query_err = ERROR_SUCCESS;
    if (!QueryRegularFileSize(tmp_path, exists, is_dir, disk_size, query_err) ||
        !exists || is_dir) {
        out_reason = "temp file missing on disk after close";
        return false;
    }
    if (disk_size == 0u || disk_size != stats.max_end_offset) {
        out_reason = "on-disk temp file size does not match written extent";
        return false;
    }

    return true;
}

bool RemoveTempFileQuietly(const std::filesystem::path& tmp_path) noexcept {
    if (tmp_path.empty()) {
        return false;
    }
    ClearReadOnlyAttributeQuietly(tmp_path);
    return DeleteFileW(tmp_path.c_str()) != FALSE;
}

struct PreallocatedCommitStatus {
    bool committed = false;
    bool backup_written = false;
    bool temp_cleaned_up = false;
    const char* reason = "";
    DWORD win32_error = ERROR_SUCCESS;
};

PreallocatedCommitStatus CommitVerifiedAtomicTempFilePreallocated(
    const std::filesystem::path& tmp_path,
    const std::filesystem::path& target_path,
    const std::filesystem::path& bak_path,
    const std::filesystem::path& bak_stage,
    bool preserve_backup) noexcept {
    PreallocatedCommitStatus res{};
    if (tmp_path.empty() || target_path.empty()) {
        res.reason = "empty temp or target path";
        return res;
    }

    bool target_exists = false;
    bool target_is_dir = false;
    uint64_t target_size = 0u;
    DWORD query_err = ERROR_SUCCESS;
    if (!QueryRegularFileSize(target_path, target_exists, target_is_dir, target_size, query_err)) {
        res.committed = false;
        res.win32_error = query_err;
        res.reason = "failed to inspect existing target save file";
        res.temp_cleaned_up = RemoveTempFileQuietly(tmp_path);
        return res;
    }
    if (target_exists && target_is_dir) {
        res.committed = false;
        res.win32_error = ERROR_ACCESS_DENIED;
        res.reason = "target save path is a directory";
        res.temp_cleaned_up = RemoveTempFileQuietly(tmp_path);
        return res;
    }

    // When a valid existing save file is present and backup preservation is requested,
    // creating, flushing, and atomically committing <target>.bwbak is MANDATORY: any
    // backup failure aborts replacement so the previous valid save is never lost.
    if (preserve_backup && target_exists && target_size > 0u) {
        if (bak_path.empty() || bak_stage.empty()) {
            res.committed = false;
            res.win32_error = ERROR_INVALID_PARAMETER;
            res.reason = "empty backup path";
            res.temp_cleaned_up = RemoveTempFileQuietly(tmp_path);
            return res;
        }
        ClearReadOnlyAttributeQuietly(bak_stage);

        if (CopyFileW(target_path.c_str(), bak_stage.c_str(), FALSE) == FALSE) {
            const DWORD copy_err = GetLastError();
            RemoveTempFileQuietly(bak_stage);
            res.committed = false;
            res.win32_error = copy_err;
            res.reason = "mandatory .bwbak backup CopyFileW failed";
            res.temp_cleaned_up = RemoveTempFileQuietly(tmp_path);
            return res;
        }

        DWORD flush_err = ERROR_SUCCESS;
        if (!FlushFileAtPath(bak_stage, flush_err)) {
            RemoveTempFileQuietly(bak_stage);
            res.committed = false;
            res.win32_error = flush_err;
            res.reason = "mandatory .bwbak backup FlushFileBuffers failed";
            res.temp_cleaned_up = RemoveTempFileQuietly(tmp_path);
            return res;
        }

        ClearReadOnlyAttributeQuietly(bak_path);
        DWORD bak_err = ERROR_SUCCESS;
        if (!MoveFileAtomicWithRetry(bak_stage, bak_path, bak_err)) {
            RemoveTempFileQuietly(bak_stage);
            res.committed = false;
            res.win32_error = bak_err;
            res.reason = "mandatory .bwbak backup MoveFileExW failed";
            res.temp_cleaned_up = RemoveTempFileQuietly(tmp_path);
            return res;
        }

        res.backup_written = true;
    }

    DWORD move_err = ERROR_SUCCESS;
    if (!MoveFileAtomicWithRetry(tmp_path, target_path, move_err)) {
        res.committed = false;
        res.win32_error = move_err;
        res.reason = "MoveFileExW atomic replace failed";
        res.temp_cleaned_up = RemoveTempFileQuietly(tmp_path);
        return res;
    }

    res.committed = true;
    res.reason = "ok";
    return res;
}

AtomicSaveCommitResult CommitVerifiedAtomicTempFile(const std::filesystem::path& tmp_path,
                                                    const std::filesystem::path& target_path,
                                                    bool preserve_backup) {
    AtomicSaveCommitResult res{};
    if (tmp_path.empty() || target_path.empty()) {
        res.reason = "empty temp or target path";
        return res;
    }

    std::filesystem::path bak_path;
    std::filesystem::path bak_stage;
    if (preserve_backup) {
        try {
            bak_path = MakeAtomicBackupPath(target_path);
            bak_stage = MakeAtomicTempPath(bak_path);
        } catch (...) {
            RemoveTempFileQuietly(tmp_path);
            throw;
        }
    }

    const PreallocatedCommitStatus st = CommitVerifiedAtomicTempFilePreallocated(
        tmp_path, target_path, bak_path, bak_stage, preserve_backup);
    res.committed = st.committed;
    res.backup_written = st.backup_written;
    res.temp_cleaned_up = st.temp_cleaned_up;
    res.win32_error = st.win32_error;
    if (st.reason != nullptr && st.reason[0] != '\0') {
        res.reason = st.reason;
    }
    return res;
}

bool RedirectAndWrapBaseFileIfActive(
    const TmRtlApi& api,
    const FileOpenStructAbi* open_struct,
    const std::function<BaseFileAbi*(const FileOpenStructAbi*)>& invoke_orig,
    BaseFileAbi*& out_file,
    std::string_view pack_write_root,
    const BeforeProxyRegisterHookFn& before_proxy_register_hook) {
    out_file = nullptr;
    ActiveSaveTransaction* tx = g_tl_active_tx;
    if (tx == nullptr || tx->stats.file_opened || open_struct == nullptr) {
        return false;
    }
    // Only intercept write-mode opens (open_mode bit 1).
    if ((open_struct->open_mode & 0x2u) == 0u) {
        return false;
    }

    const std::string_view requested_name = ReadTmString(&open_struct->file_name);
    if (requested_name.empty() || HasAtomicSaveSuffix(requested_name)) {
        return false;
    }
    if (!tx->expected_source_path.empty() &&
        !SavePathsMatchNormalized(requested_name, tx->expected_source_path)) {
        return false;
    }
    if (!api.HasStringApi()) {
        return false;
    }

    // TMPlaneFileManager and TMPackFileManager convert file_name via 256-byte TMFileName
    // (max 255 characters + NUL). Primary rejection happens before entering original
    // Archive::Flush / SaveSlot::Save; as a secondary safety belt inside CreateBaseFile,
    // NEVER return nullptr because io::RawBuffer::RawBuffer dereferences the returned
    // BaseFile* unconditionally (RVA 0x786B5 EN / 0x78675 RU). Instead, delegate an
    // invalid Win32 filename to invoke_orig so TMPlaneFile::Open fails CreateFileA cleanly
    // and throws its native VC++ 7.1 IOException without touching disk or dereferencing null.
    if (!FitsInTmFileNameWithTempSuffix(requested_name, pack_write_root)) {
        tx->stats.path_too_long = true;
        ScopedTmString invalid_tmstr(api, "?:bw_path_limit");
        if (invalid_tmstr.Valid()) {
            FileOpenStructAbi invalid_st = *open_struct;
            invalid_st.file_name = *invalid_tmstr.Ptr();
            out_file = invoke_orig(&invalid_st);
        }
        return true;
    }

    const std::string tmp_ascii = MakeAtomicTempPathAscii(requested_name);
    ScopedTmString tmp_tmstr(api, tmp_ascii);
    if (!tmp_tmstr.Valid()) {
        tx->stats.path_too_long = true;
        ScopedTmString invalid_tmstr(api, "?:bw_path_limit");
        if (invalid_tmstr.Valid()) {
            FileOpenStructAbi invalid_st = *open_struct;
            invalid_st.file_name = *invalid_tmstr.Ptr();
            out_file = invoke_orig(&invalid_st);
        }
        return true;
    }

    FileOpenStructAbi redirected = *open_struct;
    redirected.file_name = *tmp_tmstr.Ptr();

    // Pre-compute fallback wide paths (including pack_write_root for relative paths) BEFORE
    // opening the file so any post-open exception can always locate and remove .bwtmp even
    // if resolving bf->resolved_path later throws std::bad_alloc.
    std::string expected_tmp_ansi = tmp_ascii;
    std::string expected_target_ansi(requested_name);
    if (!pack_write_root.empty() && IsRelativeAnsiPath(requested_name)) {
        const bool root_has_sep =
            (pack_write_root.back() == '/' || pack_write_root.back() == '\\');
        expected_tmp_ansi.assign(pack_write_root);
        if (!root_has_sep) {
            expected_tmp_ansi.push_back('\\');
        }
        expected_tmp_ansi.append(tmp_ascii);

        expected_target_ansi.assign(pack_write_root);
        if (!root_has_sep) {
            expected_target_ansi.push_back('\\');
        }
        expected_target_ansi.append(requested_name);
    }
    tx->resolved_tmp_path = AnsiEnginePathToWidePath(expected_tmp_ansi);
    tx->resolved_target_path = AnsiEnginePathToWidePath(expected_target_ansi);

    BaseFileAbi* bf = invoke_orig(&redirected);
    out_file = bf;
    if (bf == nullptr || bf->file_handle == INVALID_HANDLE_VALUE || bf->vtable == nullptr) {
        return true;
    }

    // Track the opened BaseFile IMMEDIATELY (zero allocations) and guard ALL post-open
    // path conversion / map insertion / proxy installation with RunWithAbnormalCleanup.
    // On any exception before proxy registration completes, close the OS handle once
    // (setting file_handle = INVALID_HANDLE_VALUE to prevent double-close) BEFORE deleting
    // the .bwtmp file so DeleteFileW succeeds even without FILE_SHARE_DELETE.
    tx->tracked_base_file = bf;
    bool proxy_registered = false;

    struct PostOpenCleanupCtx {
        ActiveSaveTransaction* tx;
        BaseFileAbi* bf;
        bool* proxy_registered;
    } cleanup_ctx{tx, bf, &proxy_registered};

    auto post_open_register = [&]() {
        // Prefer the exact OS path resolved by TMPlaneFileManager / TMPackFileManager (handles
        // relative paths resolved via TMPackFileManager::m_WriteRoot identically on EN and RU).
        const std::string_view resolved_ansi = ReadTmString(&bf->resolved_path);
        if (!resolved_ansi.empty()) {
            const std::filesystem::path resolved_tmp = AnsiEnginePathToWidePath(resolved_ansi);
            std::filesystem::path stripped_target;
            if (!StripAtomicTempSuffix(resolved_tmp, stripped_target)) {
                // Safety belt: resolved path lost .bwtmp suffix (unexpected truncation).
                CloseBaseFileHandleOnce(bf);
                tx->tracked_base_file = nullptr;
                tx->stats.path_too_long = true;
                return;
            }
            tx->resolved_tmp_path = resolved_tmp;
            tx->resolved_target_path = stripped_target;
        }

        if (before_proxy_register_hook) {
            before_proxy_register_hook(bf);
        }

        {
            std::lock_guard<std::mutex> lock(g_tracked_files_mutex);
            g_tracked_files[bf] = TrackedBaseFileEntry{
                bf->vtable,
                tx,
                tx->flush_fn,
            };
        }
        bf->vtable = g_proxy_base_file_vtable;
        tx->stats.file_opened = true;
        proxy_registered = true;
    };

    using PostOpenRegisterFn = decltype(post_open_register);
    RunWithAbnormalCleanup(
        [](void* raw) {
            if (raw != nullptr) {
                (*static_cast<PostOpenRegisterFn*>(raw))();
            }
        },
        &post_open_register,
        [](void* raw) noexcept {
            auto* c = static_cast<PostOpenCleanupCtx*>(raw);
            if (c == nullptr || (c->proxy_registered != nullptr && *c->proxy_registered)) {
                return;
            }
            DetachTrackedBaseFileForTransaction(c->tx, /*close_open_handle=*/true);
            CloseBaseFileHandleOnce(c->bf);
            if (c->tx != nullptr && !c->tx->resolved_tmp_path.empty()) {
                RemoveTempFileQuietly(c->tx->resolved_tmp_path);
            }
        },
        &cleanup_ctx);

    return true;
}

void RecordActiveChunkSaveResult(void* chunk, int32_t result) noexcept {
    ActiveSaveTransaction* tx = g_tl_active_tx;
    if (tx == nullptr || tx->kind != AtomicSaveKind::ArchiveFlush) {
        return;
    }
    if (tx->expected_root_chunk != nullptr && chunk != tx->expected_root_chunk) {
        return;
    }
    tx->stats.chunk_save_called = true;
    tx->stats.chunk_save_result = result;
}

void RecordActiveRawWrite(uint32_t requested_bytes, uint32_t written_bytes) noexcept {
    ActiveSaveTransaction* tx = g_tl_active_tx;
    if (tx == nullptr || tx->kind != AtomicSaveKind::SaveSlotInfo) {
        return;
    }
    ++tx->stats.raw_write_calls;
    tx->stats.raw_write_bytes += written_bytes;
    if (written_bytes != requested_bytes) {
        tx->stats.write_failed = true;
    }
}

AtomicSaveCommitResult ExecuteAtomicSaveTransaction(
    AtomicSaveKind kind,
    std::string_view expected_source_path,
    void* expected_root_chunk,
    const SaveSlotAbi* save_slot,
    const std::function<void()>& run_save,
    const AtomicSaveHooksForTest* test_hooks,
    bool preserve_backup) {
    AtomicSaveCommitResult res{};

    ActiveSaveTransaction tx{};
    tx.kind = kind;
    tx.expected_source_path = std::string(expected_source_path);
    tx.expected_root_chunk = expected_root_chunk;
    tx.save_slot = save_slot;
    tx.flush_fn = (test_hooks != nullptr) ? test_hooks->flush_fn : nullptr;
    tx.previous = g_tl_active_tx;
    g_tl_active_tx = &tx;

    RunWithAbnormalCleanup(&InvokeStdFunctionThunk,
                           const_cast<std::function<void()>*>(&run_save),
                           &AbortTransactionOnUnwind,
                           &tx);

    // Normal return path (no uncaught C++ or SEH exception).
    if (g_tl_active_tx == &tx) {
        g_tl_active_tx = tx.previous;
    }
    // If BaseFile was somehow left unclosed on normal return, close the leaked handle before
    // validation/cleanup so DeleteFileW can always delete .bwtmp.
    DetachTrackedBaseFileForTransaction(&tx, /*close_open_handle=*/true);

    const uint64_t expected_info_bytes =
        (kind == AtomicSaveKind::SaveSlotInfo)
            ? ComputeExpectedSaveSlotInfoBytes(save_slot)
            : 0u;

    std::string validation_reason;
    if (!ValidateAtomicSaveBeforeCommit(kind,
                                        tx.stats,
                                        expected_info_bytes,
                                        tx.resolved_tmp_path,
                                        validation_reason)) {
        res.committed = false;
        res.reason = std::move(validation_reason);
        res.win32_error = tx.stats.write_failed ? tx.stats.last_write_error
                                                : tx.stats.last_flush_error;
        res.temp_cleaned_up = RemoveTempFileQuietly(tx.resolved_tmp_path);
        return res;
    }

    return CommitVerifiedAtomicTempFile(tx.resolved_tmp_path,
                                        tx.resolved_target_path,
                                        preserve_backup);
}

ArchiveFlushProtectedResult ExecuteArchiveFlushProtected(
    ArchiveAbi* archive,
    const std::function<void(ArchiveAbi*)>& invoke_orig,
    const AtomicSaveHooksForTest* test_hooks,
    std::string_view pack_write_root_hint) {
    ArchiveFlushProtectedResult out{};
    if (archive == nullptr || archive->root_chunk == nullptr) {
        if (invoke_orig) {
            invoke_orig(archive);
        }
        return out;
    }

    // Already flushed once (e.g. ~Archive() calling Flush() right after explicit Flush())
    // or opened read-only: skip completely so we never overwrite .bwbak with the new save.
    if (archive->write_mode == 0u) {
        out.skipped_already_flushed = true;
        return out;
    }

    // Never publish a half-populated Archive when ~Archive() runs during exception unwinding.
    if (IsCxxExceptionUnwinding()) {
        archive->write_mode = 0u;
        out.skipped_unwinding = true;
        if (g_tl_save_game_session != nullptr) {
            g_tl_save_game_session->archive_flush_failed = true;
        }
        return out;
    }

    const std::string_view file_name = ReadTmString(&archive->file_name);
    if (file_name.empty() || HasAtomicSaveSuffix(file_name)) {
        if (invoke_orig) {
            invoke_orig(archive);
        }
        archive->write_mode = 0u;
        return out;
    }

    // Pre-flight 256-byte TMFileName capacity check BEFORE entering original Archive::Flush
    // so the engine never truncates .bwtmp or enters io::RawBuffer on an overlong path.
    if (!FitsInTmFileNameWithTempSuffix(file_name, pack_write_root_hint)) {
        archive->write_mode = 0u;
        out.commit.committed = false;
        out.commit.reason = "redirected .bwtmp path exceeds 256-byte TMFileName limit";
        if (g_tl_save_game_session != nullptr) {
            g_tl_save_game_session->archive_flush_failed = true;
        }
        return out;
    }

    // Run transaction and disarm archive->write_mode on BOTH normal completion and unwind so
    // ~Archive() can never run a second Flush() on this Archive instance.
    ActiveSaveTransaction tx{};
    tx.kind = AtomicSaveKind::ArchiveFlush;
    tx.expected_source_path = std::string(file_name);
    tx.expected_root_chunk = archive->root_chunk;
    tx.archive_to_disarm = archive;
    tx.flush_fn = (test_hooks != nullptr) ? test_hooks->flush_fn : nullptr;
    tx.previous = g_tl_active_tx;
    g_tl_active_tx = &tx;

    std::function<void()> run_save = [&]() {
        if (invoke_orig) {
            invoke_orig(archive);
        }
    };

    RunWithAbnormalCleanup(&InvokeStdFunctionThunk,
                           &run_save,
                           &AbortTransactionOnUnwind,
                           &tx);

    archive->write_mode = 0u;
    if (g_tl_active_tx == &tx) {
        g_tl_active_tx = tx.previous;
    }
    DetachTrackedBaseFileForTransaction(&tx, /*close_open_handle=*/true);

    std::string validation_reason;
    if (!ValidateAtomicSaveBeforeCommit(AtomicSaveKind::ArchiveFlush,
                                        tx.stats,
                                        0u,
                                        tx.resolved_tmp_path,
                                        validation_reason)) {
        out.commit.committed = false;
        out.commit.reason = std::move(validation_reason);
        out.commit.win32_error = tx.stats.write_failed ? tx.stats.last_write_error
                                                       : tx.stats.last_flush_error;
        out.commit.temp_cleaned_up = RemoveTempFileQuietly(tx.resolved_tmp_path);
        if (g_tl_save_game_session != nullptr) {
            g_tl_save_game_session->archive_flush_failed = true;
        }
        return out;
    }

    out.commit = CommitVerifiedAtomicTempFile(tx.resolved_tmp_path,
                                              tx.resolved_target_path,
                                              /*preserve_backup=*/true);
    if (!out.commit.committed && g_tl_save_game_session != nullptr) {
        g_tl_save_game_session->archive_flush_failed = true;
    }
    return out;
}

bool ExecuteSaveGameSessionProtected(const std::function<bool()>& invoke_orig) {
    ActiveSaveGameSession session{};
    session.previous = g_tl_save_game_session;
    g_tl_save_game_session = &session;

    bool orig_result = false;
    std::function<void()> run_fn = [&]() {
        if (invoke_orig) {
            orig_result = invoke_orig();
        }
    };

    RunWithAbnormalCleanup(&InvokeStdFunctionThunk,
                           &run_fn,
                           &AbortSaveGameSessionOnUnwind,
                           &session);

    if (g_tl_save_game_session == &session) {
        g_tl_save_game_session = session.previous;
    }

    if (session.archive_flush_failed || session.slot_copy_failed || session.save_slot_failed) {
        return false;
    }
    return orig_result;
}

SaveSlotCopyResult ExecuteAtomicSaveSlotCopy(
    SaveSlotAbi* dst_slot,
    const SaveSlotAbi* src_slot,
    const std::function<bool(SaveSlotAbi*)>& invoke_dst_save,
    uint32_t* engine_slot_id_counter,
    CopyFileHookFn copy_fn_override,
    bool force_zero_space_rollback_for_test,
    const AfterCommitFileHookFn& after_commit_file_hook,
    const AfterStageFileHookFn& after_stage_file_hook) {
    SaveSlotCopyResult res{};
    if (dst_slot == nullptr || src_slot == nullptr || dst_slot == src_slot) {
        res.succeeded = true;
        res.reason = "same or null slot";
        return res;
    }

    if (g_tl_save_game_session != nullptr && g_tl_save_game_session->archive_flush_failed) {
        res.succeeded = false;
        res.aborted_prior_failure = true;
        res.reason = "aborted SaveSlot::CopyDataFrom after failed Archive::Flush";
        g_tl_save_game_session->slot_copy_failed = true;
        return res;
    }

    const std::string_view src_path_ansi = ReadTmString(&src_slot->slot_path);
    const std::string_view dst_path_ansi = ReadTmString(&dst_slot->slot_path);
    if (src_path_ansi.empty() || dst_path_ansi.empty()) {
        res.succeeded = false;
        res.reason = "empty source or destination slot path";
        if (g_tl_save_game_session != nullptr) {
            g_tl_save_game_session->slot_copy_failed = true;
        }
        return res;
    }

    const std::filesystem::path src_dir = AnsiEnginePathToWidePath(src_path_ansi);
    const std::filesystem::path dst_dir = AnsiEnginePathToWidePath(dst_path_ansi);

    std::error_code ec;
    if (!std::filesystem::is_directory(src_dir, ec) || ec) {
        res.succeeded = false;
        res.reason = "source save slot directory unavailable";
        if (g_tl_save_game_session != nullptr) {
            g_tl_save_game_session->slot_copy_failed = true;
        }
        return res;
    }

    // 1. Collect source payload files BEFORE touching dst_dir:
    //    - Skip info.bin and .bwtmp/.bwbak artifacts.
    //    - Abort immediately on ANY directory enumeration or is_regular_file error.
    //    - Require mandatory non-empty game.ds (both EN and RU LoadGame open game.ds directly).
    //    - Pre-allocate ALL staging, commit & rollback paths (dst_file, dst_tmp, dst_bak,
    //      dst_bak_stage) up front so Steps 2-4 perform zero heap allocations.
    struct PendingCopy {
        std::wstring filename;
        std::filesystem::path src_file;
        std::filesystem::path dst_file;
        std::filesystem::path dst_tmp;
        std::filesystem::path dst_bak;
        std::filesystem::path dst_bak_stage;
        bool is_primary_archive = false;
        bool stage_attempted = false;
        bool staged = false;
        bool committed = false;
        bool had_prior_backup = false;
    };
    std::vector<PendingCopy> pending;
    std::unordered_set<std::wstring> copied_names_lower;
    bool found_valid_game_ds = false;

    std::filesystem::directory_iterator src_it(src_dir, ec);
    const std::filesystem::directory_iterator dir_end;
    if (ec) {
        res.succeeded = false;
        res.reason = "failed to enumerate source save slot directory";
        if (g_tl_save_game_session != nullptr) {
            g_tl_save_game_session->slot_copy_failed = true;
        }
        return res;
    }

    for (; !ec && src_it != dir_end; src_it.increment(ec)) {
        const auto& entry = *src_it;
        const bool is_reg = entry.is_regular_file(ec);
        if (ec) {
            res.succeeded = false;
            res.reason = "failed to inspect source save slot entry";
            if (g_tl_save_game_session != nullptr) {
                g_tl_save_game_session->slot_copy_failed = true;
            }
            return res;
        }
        if (!is_reg) {
            continue;
        }

        const std::wstring name = entry.path().filename().wstring();
        if (EqualsIgnoreCaseWide(name, L"info.bin") || HasAtomicSaveSuffix(name)) {
            continue;
        }

        const bool is_game_ds = EqualsIgnoreCaseWide(name, L"game.ds");
        if (is_game_ds) {
            bool game_exists = false;
            bool game_is_dir = false;
            uint64_t game_size = 0u;
            DWORD game_err = ERROR_SUCCESS;
            if (!QueryRegularFileSize(entry.path(), game_exists, game_is_dir, game_size, game_err) ||
                !game_exists || game_is_dir || game_size == 0u) {
                res.succeeded = false;
                res.win32_error = game_err;
                res.reason = "source save slot has empty or unreadable game.ds";
                if (g_tl_save_game_session != nullptr) {
                    g_tl_save_game_session->slot_copy_failed = true;
                }
                return res;
            }
            found_valid_game_ds = true;
        }

        PendingCopy pc{};
        pc.filename = name;
        pc.src_file = entry.path();
        pc.dst_file = dst_dir / name;
        pc.dst_tmp = MakeAtomicTempPath(pc.dst_file);
        pc.dst_bak = MakeAtomicBackupPath(pc.dst_file);
        pc.dst_bak_stage = MakeAtomicTempPath(pc.dst_bak);
        pc.is_primary_archive = is_game_ds;
        pending.push_back(std::move(pc));
        if (is_game_ds && pending.size() > 1u) {
            std::swap(pending[0], pending.back());
        }
        copied_names_lower.insert(ToLowerWideAscii(name));
    }

    if (ec) {
        res.succeeded = false;
        res.reason = "failed to enumerate source save slot directory";
        if (g_tl_save_game_session != nullptr) {
            g_tl_save_game_session->slot_copy_failed = true;
        }
        return res;
    }

    if (!found_valid_game_ds) {
        res.succeeded = false;
        res.reason = "source save slot missing mandatory non-empty game.ds";
        if (g_tl_save_game_session != nullptr) {
            g_tl_save_game_session->slot_copy_failed = true;
        }
        return res;
    }

    std::filesystem::create_directories(dst_dir, ec);
    if (ec) {
        res.succeeded = false;
        res.reason = "failed to prepare destination save slot directory";
        if (g_tl_save_game_session != nullptr) {
            g_tl_save_game_session->slot_copy_failed = true;
        }
        return res;
    }

    // 2-4. Protect the ENTIRE staging + commit + info.bin save transaction under one SEH/C++
    //      unwind guard using strictly pre-allocated paths in `pending` and zero heap
    //      allocations during staging, commit, and rollback.
    auto rollback_transaction = [&]() noexcept {
        for (size_t i = 0u; i < pending.size(); ++i) {
            if (!pending[i].committed && (pending[i].stage_attempted || pending[i].staged)) {
                RemoveTempFileQuietly(pending[i].dst_tmp);
                pending[i].stage_attempted = false;
                pending[i].staged = false;
            }
        }

        bool any_committed = false;
        for (size_t idx = pending.size(); idx > 0u; --idx) {
            const PendingCopy& item = pending[idx - 1u];
            if (!item.committed) {
                continue;
            }
            any_committed = true;
            if (item.had_prior_backup) {
                bool restored = false;
                if (!force_zero_space_rollback_for_test) {
                    DWORD copy_err = ERROR_SUCCESS;
                    if (CopyFileToTempVerified(item.dst_bak, item.dst_tmp, copy_err)) {
                        DWORD move_err = ERROR_SUCCESS;
                        if (MoveFileAtomicWithRetry(item.dst_tmp, item.dst_file, move_err)) {
                            restored = true;
                        } else {
                            RemoveTempFileQuietly(item.dst_tmp);
                        }
                    }
                }
                if (!restored) {
                    // Zero-extra-space fallback: atomically rename .bwbak directly back onto dst.
                    DWORD direct_err = ERROR_SUCCESS;
                    if (MoveFileAtomicWithRetry(item.dst_bak, item.dst_file, direct_err)) {
                        restored = true;
                    } else {
                        res.rollback_failed = true;
                        try {
                            Logger::Logf(LogLevel::Error, "save_safety",
                                         "Rollback restore failed for '%s' from '%s' (err=%lu)",
                                         PathToUtf8Safe(item.dst_file).c_str(),
                                         PathToUtf8Safe(item.dst_bak).c_str(),
                                         static_cast<unsigned long>(direct_err));
                        } catch (...) {
                        }
                    }
                }
            } else {
                if (!RemoveTempFileQuietly(item.dst_file)) {
                    const DWORD del_err = GetLastError();
                    if (del_err != ERROR_FILE_NOT_FOUND && del_err != ERROR_PATH_NOT_FOUND) {
                        res.rollback_failed = true;
                        try {
                            Logger::Logf(LogLevel::Error, "save_safety",
                                         "Rollback delete failed for newly added '%s' (err=%lu)",
                                         PathToUtf8Safe(item.dst_file).c_str(),
                                         static_cast<unsigned long>(del_err));
                        } catch (...) {
                        }
                    }
                }
            }
        }
        if (any_committed) {
            res.rollback_performed = true;
        }
    };

    auto rollback_and_mark = [&]() noexcept {
        rollback_transaction();
        if (g_tl_save_game_session != nullptr) {
            g_tl_save_game_session->slot_copy_failed = true;
        }
    };

    const CopyFileHookFn copy_fn =
        copy_fn_override != nullptr ? copy_fn_override : &CopyFileToTempVerified;

    bool stage_failed = false;
    bool stage_failed_primary = false;
    DWORD stage_fail_err = ERROR_SUCCESS;
    bool commit_failed = false;
    DWORD commit_fail_err = ERROR_SUCCESS;
    const char* commit_fail_reason = "";
    bool save_ok = true;

    auto stage_commit_and_save = [&]() {
        // Step 2: Stage every file into sibling .bwtmp using pre-allocated pending[i].dst_tmp
        //         (zero heap allocations during staging) and verify staged game.ds is non-empty.
        for (size_t i = 0u; i < pending.size(); ++i) {
            PendingCopy& item = pending[i];
            item.stage_attempted = true;
            DWORD copy_err = ERROR_SUCCESS;
            bool staged_ok = copy_fn(item.src_file, item.dst_tmp, copy_err);
            if (staged_ok && item.is_primary_archive) {
                bool tmp_exists = false;
                bool tmp_is_dir = false;
                uint64_t tmp_size = 0u;
                DWORD tmp_err = ERROR_SUCCESS;
                if (!QueryRegularFileSize(item.dst_tmp, tmp_exists, tmp_is_dir, tmp_size, tmp_err) ||
                    !tmp_exists || tmp_is_dir || tmp_size == 0u) {
                    staged_ok = false;
                    copy_err = (tmp_err != ERROR_SUCCESS) ? tmp_err : ERROR_FILE_CORRUPT;
                }
            }
            if (!staged_ok) {
                stage_failed = true;
                stage_failed_primary = item.is_primary_archive;
                stage_fail_err = copy_err;
                return;
            }
            item.staged = true;

            if (after_stage_file_hook) {
                after_stage_file_hook(i);
            }
        }

        // Step 3: Atomically commit every staged .bwtmp using pre-allocated paths only.
        for (size_t i = 0u; i < pending.size(); ++i) {
            PendingCopy& item = pending[i];
            const PreallocatedCommitStatus cr = CommitVerifiedAtomicTempFilePreallocated(
                item.dst_tmp,
                item.dst_file,
                item.dst_bak,
                item.dst_bak_stage,
                /*preserve_backup=*/true);
            if (!cr.committed) {
                commit_failed = true;
                commit_fail_err = cr.win32_error;
                commit_fail_reason = cr.reason;
                return;
            }
            item.committed = true;
            item.had_prior_backup = cr.backup_written;

            if (after_commit_file_hook) {
                after_commit_file_hook(i);
            }
        }

        // Step 4: Commit updated info.bin atomically.
        if (invoke_dst_save) {
            save_ok = invoke_dst_save(dst_slot);
        }
    };

    using StageCommitAndSaveFn = decltype(stage_commit_and_save);
    using RollbackAndMarkFn = decltype(rollback_and_mark);

    RunWithAbnormalCleanup(
        [](void* raw) {
            if (raw != nullptr) {
                (*static_cast<StageCommitAndSaveFn*>(raw))();
            }
        },
        &stage_commit_and_save,
        [](void* raw) noexcept {
            if (raw != nullptr) {
                (*static_cast<RollbackAndMarkFn*>(raw))();
            }
        },
        &rollback_and_mark);

    if (stage_failed) {
        rollback_and_mark();
        res.succeeded = false;
        res.win32_error = stage_fail_err;
        res.reason = stage_failed_primary
                         ? "failed to stage mandatory non-empty game.ds into .bwtmp"
                         : "failed to stage slot file copy into .bwtmp";
        return res;
    }

    if (commit_failed) {
        rollback_and_mark();
        res.succeeded = false;
        res.win32_error = commit_fail_err;
        res.reason = std::string("atomic slot file commit failed: ") + commit_fail_reason;
        return res;
    }

    if (!save_ok) {
        rollback_and_mark();
        res.succeeded = false;
        res.reason = "SaveSlot::Save failed after slot file copy; rolled back slot files";
        return res;
    }

    // 5. Update TMShooter.dll's shared global SaveSlot ID counter (+0x08) strictly AFTER
    //    all payload files and info.bin committed cleanly, preserving ID uniqueness across
    //    all loaded/created SaveSlots.
    if (engine_slot_id_counter != nullptr) {
        dst_slot->reserved_08 = ++(*engine_slot_id_counter);
    }

    // 6. Best-effort removal of obsolete level files from destination slot only after all new
    //    files and info.bin have committed cleanly (preserving info.bin, game.ds, .bwbak, and
    //    all newly copied files).
    try {
        std::error_code clean_ec;
        std::filesystem::directory_iterator dst_it(dst_dir, clean_ec);
        for (; !clean_ec && dst_it != dir_end; dst_it.increment(clean_ec)) {
            const auto& entry = *dst_it;
            const bool is_reg = entry.is_regular_file(clean_ec);
            if (clean_ec) {
                break;
            }
            if (!is_reg) {
                continue;
            }
            const std::wstring name = entry.path().filename().wstring();
            if (EqualsIgnoreCaseWide(name, L"info.bin") ||
                EqualsIgnoreCaseWide(name, L"game.ds") ||
                HasAtomicSaveSuffix(name)) {
                continue;
            }
            if (copied_names_lower.find(ToLowerWideAscii(name)) == copied_names_lower.end()) {
                RemoveTempFileQuietly(entry.path());
            }
        }
    } catch (...) {
    }

    res.succeeded = true;
    res.files_copied = pending.size();
    res.reason = "ok";
    return res;
}

SaveSlotCopyResult DispatchSaveSlotCopyDataFrom(
    SaveSlotAbi* dst_slot,
    const SaveSlotAbi* src_slot,
    const std::function<void(SaveSlotAbi*, const SaveSlotAbi*)>& invoke_orig,
    const std::function<bool(SaveSlotAbi*)>& invoke_dst_save,
    uint32_t* engine_slot_id_counter,
    CopyFileHookFn copy_fn_override) {
    SaveSlotCopyResult res{};
    // Outside an active GameManager::SaveGame session (e.g. GameManager::LoadGame copying
    // a save slot into the ephemeral Current working slot), delegate directly to vanilla
    // SaveSlot::CopyDataFrom so LoadGame semantics and error propagation remain untouched.
    if (g_tl_save_game_session == nullptr) {
        if (invoke_orig) {
            invoke_orig(dst_slot, src_slot);
        }
        res.succeeded = true;
        res.delegated_outside_save_game = true;
        res.reason = "delegated to original SaveSlot::CopyDataFrom outside SaveGame";
        return res;
    }

    return ExecuteAtomicSaveSlotCopy(dst_slot,
                                     src_slot,
                                     invoke_dst_save,
                                     engine_slot_id_counter,
                                     copy_fn_override);
}

SaveSlotSaveProtectedResult ExecuteSaveSlotSaveProtected(
    SaveSlotAbi* slot,
    const std::function<void(SaveSlotAbi*)>& invoke_orig,
    const AtomicSaveHooksForTest* test_hooks) {
    SaveSlotSaveProtectedResult out{};
    if (slot == nullptr) {
        if (invoke_orig) {
            invoke_orig(slot);
        }
        return out;
    }

    if (g_tl_save_game_session != nullptr) {
        if (g_tl_save_game_session->archive_flush_failed ||
            g_tl_save_game_session->slot_copy_failed) {
            out.skipped_prior_failure = true;
            g_tl_save_game_session->save_slot_failed = true;
            return out;
        }
        // GameManager::SaveGame calls target_slot->Save() inside CopyDataFrom and then
        // immediately again right after CopyDataFrom. Skip the redundant second rewrite in
        // the same session so info.bin.bwbak preserves the previous save's metadata.
        if (g_tl_save_game_session->HasCommittedInfoSlot(slot)) {
            out.skipped_redundant_in_session = true;
            return out;
        }
    }

    const std::string_view slot_path = ReadTmString(&slot->slot_path);
    if (slot_path.empty()) {
        if (invoke_orig) {
            invoke_orig(slot);
        }
        return out;
    }

    const std::string expected_info_path = BuildExpectedSaveSlotInfoPath(slot_path);
    // Pre-flight 256-byte TMFileName capacity check BEFORE entering original SaveSlot::Save.
    if (!FitsInTmFileNameWithTempSuffix(expected_info_path)) {
        out.commit.committed = false;
        out.commit.reason = "redirected .bwtmp path exceeds 256-byte TMFileName limit";
        if (g_tl_save_game_session != nullptr) {
            g_tl_save_game_session->save_slot_failed = true;
        }
        return out;
    }

    out.commit = ExecuteAtomicSaveTransaction(
        AtomicSaveKind::SaveSlotInfo,
        expected_info_path,
        nullptr,
        slot,
        [&]() {
            if (invoke_orig) {
                invoke_orig(slot);
            }
        },
        test_hooks,
        /*preserve_backup=*/true);

    if (g_tl_save_game_session != nullptr) {
        if (out.commit.committed) {
            g_tl_save_game_session->MarkCommittedInfoSlot(slot);
        } else {
            g_tl_save_game_session->save_slot_failed = true;
        }
    }
    return out;
}

std::string GetActiveSaveContextSnapshot() {
    const ActiveSaveTransaction* tx = g_tl_active_tx;
    if (tx == nullptr) {
        return {};
    }
    const char* kind_str = (tx->kind == AtomicSaveKind::SaveSlotInfo)
                               ? "SaveSlot::Save"
                               : "Archive::Flush";
    std::string out(kind_str);
    if (!tx->expected_source_path.empty()) {
        out.append(" ");
        out.append(tx->expected_source_path);
    }
    return out;
}

// ---------------------------------------------------------------------------
// Public QA-07 Crash Diagnostics & Minidump Implementation
// ---------------------------------------------------------------------------

std::string_view GetSteamDepotId(GameEdition edition) noexcept {
    switch (edition) {
        case GameEdition::SteamEn2006: return "3341441";
        case GameEdition::SteamRu2005: return "3341442";
        case GameEdition::Unknown:     return "unknown";
    }
    return "unknown";
}

bool ResolveModuleAndRva(uint32_t address,
                         std::string& out_module_name,
                         uint32_t& out_rva) {
    out_module_name.clear();
    out_rva = 0u;
    if (address == 0u) {
        return false;
    }

    HMODULE hmod = nullptr;
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(static_cast<uintptr_t>(address)),
            &hmod) ||
        hmod == nullptr) {
        return false;
    }

    const uintptr_t base = reinterpret_cast<uintptr_t>(hmod);
    out_rva = static_cast<uint32_t>(static_cast<uintptr_t>(address) - base);

    wchar_t path_buf[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(hmod, path_buf, MAX_PATH);
    if (len == 0u || len >= MAX_PATH) {
        out_module_name = "<unknown>";
        return true;
    }

    // Keep only the base module filename (never include user/workspace directory paths).
    const std::wstring_view full(path_buf, len);
    const size_t sep = full.find_last_of(L"\\/");
    const std::wstring_view leaf =
        (sep == std::wstring_view::npos) ? full : full.substr(sep + 1u);
    out_module_name = WideToUtf8(leaf);
    return true;
}

std::string FormatCrashReport(const CrashReportData& data) {
    std::ostringstream oss;
    char line[256]{};

    const std::string_view mode_str = ToString(data.launch_mode);
    const std::string_view edition_str = ToString(data.edition);
    const std::string_view depot_str =
        data.depot_id.empty() ? GetSteamDepotId(data.edition)
                              : std::string_view(data.depot_id);

    oss << "=== Utopia City: Basov Works Crash Report ===\n";
    oss << "TimestampUTC: " << (data.timestamp_utc.empty() ? "unknown" : data.timestamp_utc) << "\n";
    oss << "ProcessId:    " << data.process_id << "\n";
    oss << "ThreadId:     " << data.thread_id << "\n";
    oss << "LaunchMode:   " << mode_str << "\n";
    oss << "Edition:      " << edition_str << "\n";
    oss << "Depot:        " << depot_str << "\n";
    oss << "ActiveSave:   "
        << (data.active_save_context.empty() ? "none" : data.active_save_context) << "\n";

    std::snprintf(line, sizeof(line), "Exception:    0x%08X (%s)\n",
                  data.exception_code, ExceptionCodeToName(data.exception_code));
    oss << line;

    std::snprintf(line, sizeof(line), "Flags:        0x%08X\n", data.exception_flags);
    oss << line;

    if (!data.fault_module_name.empty()) {
        std::snprintf(line, sizeof(line), "FaultAddress: 0x%08X (%s+0x%08X)\n",
                      data.exception_address,
                      data.fault_module_name.c_str(),
                      data.fault_module_rva);
    } else {
        std::snprintf(line, sizeof(line), "FaultAddress: 0x%08X (<unknown>)\n",
                      data.exception_address);
    }
    oss << line;

    if (data.has_av_details) {
        std::snprintf(line, sizeof(line), "AccessInfo:   %s at 0x%08X\n",
                      AccessViolationOpName(data.av_access_type),
                      data.av_target_address);
        oss << line;
    }

    oss << "Registers:\n";
    std::snprintf(line, sizeof(line),
                  "  EAX=0x%08X EBX=0x%08X ECX=0x%08X EDX=0x%08X\n",
                  data.eax, data.ebx, data.ecx, data.edx);
    oss << line;
    std::snprintf(line, sizeof(line),
                  "  ESI=0x%08X EDI=0x%08X EBP=0x%08X ESP=0x%08X\n",
                  data.esi, data.edi, data.ebp, data.esp);
    oss << line;
    std::snprintf(line, sizeof(line),
                  "  EIP=0x%08X EFLAGS=0x%08X\n",
                  data.eip, data.eflags);
    oss << line;

    oss << "StackTrace (" << data.frames.size() << " frames):\n";
    for (size_t i = 0u; i < data.frames.size(); ++i) {
        const auto& f = data.frames[i];
        if (!f.module_name.empty()) {
            std::snprintf(line, sizeof(line), "  #%02zu 0x%08X %s+0x%08X",
                          i, f.address, f.module_name.c_str(), f.rva);
        } else {
            std::snprintf(line, sizeof(line), "  #%02zu 0x%08X <unknown>",
                          i, f.address);
        }
        oss << line;
        if (!f.symbol_name.empty()) {
            std::snprintf(line, sizeof(line), " [%s+0x%llX]",
                          f.symbol_name.c_str(),
                          static_cast<unsigned long long>(f.symbol_displacement));
            oss << line;
        }
        oss << "\n";
    }

    if (data.minidump_written) {
        oss << "Minidump:     " << data.minidump_filename << " (ok)\n";
    } else if (!data.minidump_filename.empty()) {
        std::snprintf(line, sizeof(line), "Minidump:     %s (failed, err=%u)\n",
                      data.minidump_filename.c_str(), data.minidump_error);
        oss << line;
    } else {
        oss << "Minidump:     disabled\n";
    }
    oss << "\n";

    return oss.str();
}

bool WriteMinidumpDynamic(const std::filesystem::path& dmp_path,
                          EXCEPTION_POINTERS* ex_ptrs,
                          DWORD& out_error) {
    out_error = ERROR_SUCCESS;
    if (dmp_path.empty()) {
        out_error = ERROR_INVALID_PARAMETER;
        return false;
    }

    HMODULE dbghelp = LoadLibraryW(L"DbgHelp.dll");
    if (dbghelp == nullptr) {
        out_error = GetLastError();
        return false;
    }

    const auto write_dump =
        reinterpret_cast<MiniDumpWriteDumpFn>(GetProcAddress(dbghelp, "MiniDumpWriteDump"));
    if (write_dump == nullptr) {
        out_error = GetLastError();
        FreeLibrary(dbghelp);
        return false;
    }

    HANDLE h_file = CreateFileW(dmp_path.c_str(),
                                GENERIC_WRITE,
                                FILE_SHARE_READ,
                                nullptr,
                                CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL,
                                nullptr);
    if (h_file == INVALID_HANDLE_VALUE) {
        out_error = GetLastError();
        FreeLibrary(dbghelp);
        return false;
    }

    MINIDUMP_EXCEPTION_INFORMATION mei{};
    mei.ThreadId = GetCurrentThreadId();
    mei.ExceptionPointers = ex_ptrs;
    mei.ClientPointers = FALSE;

    const BOOL ok = write_dump(GetCurrentProcess(),
                               GetCurrentProcessId(),
                               h_file,
                               MiniDumpNormal,
                               ex_ptrs != nullptr ? &mei : nullptr,
                               nullptr,
                               nullptr);
    if (ok == FALSE) {
        out_error = GetLastError();
    } else {
        FlushFileBuffers(h_file);
    }

    CloseHandle(h_file);
    FreeLibrary(dbghelp);

    if (ok == FALSE) {
        RemoveTempFileQuietly(dmp_path);
        return false;
    }
    return true;
}

CrashWriteResult WriteCrashDiagnostics(const CrashHandlerConfig& config,
                                       EXCEPTION_POINTERS* ex_ptrs) {
    CrashWriteResult result{};
    if (config.logs_dir.empty()) {
        return result;
    }

    std::error_code ec;
    std::filesystem::create_directories(config.logs_dir, ec);

    std::string iso_utc;
    std::wstring file_stamp;
    FormatUtcTimestamps(iso_utc, file_stamp);

    CrashReportData report{};
    report.timestamp_utc = iso_utc;
    report.process_id = static_cast<uint32_t>(GetCurrentProcessId());
    report.thread_id = static_cast<uint32_t>(GetCurrentThreadId());
    report.launch_mode = config.launch_mode;
    report.edition = config.edition;
    report.depot_id = std::string(GetSteamDepotId(config.edition));
    report.active_save_context = GetActiveSaveContextSnapshot();

    if (ex_ptrs != nullptr && ex_ptrs->ExceptionRecord != nullptr) {
        const EXCEPTION_RECORD& er = *ex_ptrs->ExceptionRecord;
        report.exception_code = static_cast<uint32_t>(er.ExceptionCode);
        report.exception_flags = static_cast<uint32_t>(er.ExceptionFlags);
        report.exception_address =
            static_cast<uint32_t>(reinterpret_cast<uintptr_t>(er.ExceptionAddress));

        if ((er.ExceptionCode == EXCEPTION_ACCESS_VIOLATION ||
             er.ExceptionCode == EXCEPTION_IN_PAGE_ERROR) &&
            er.NumberParameters >= 2u) {
            report.has_av_details = true;
            report.av_access_type = static_cast<uint32_t>(er.ExceptionInformation[0]);
            report.av_target_address = static_cast<uint32_t>(er.ExceptionInformation[1]);
        }
    }

    if (ex_ptrs != nullptr && ex_ptrs->ContextRecord != nullptr) {
        const CONTEXT& c = *ex_ptrs->ContextRecord;
        report.eax = static_cast<uint32_t>(c.Eax);
        report.ebx = static_cast<uint32_t>(c.Ebx);
        report.ecx = static_cast<uint32_t>(c.Ecx);
        report.edx = static_cast<uint32_t>(c.Edx);
        report.esi = static_cast<uint32_t>(c.Esi);
        report.edi = static_cast<uint32_t>(c.Edi);
        report.ebp = static_cast<uint32_t>(c.Ebp);
        report.esp = static_cast<uint32_t>(c.Esp);
        report.eip = static_cast<uint32_t>(c.Eip);
        report.eflags = static_cast<uint32_t>(c.EFlags);
        if (report.exception_address == 0u) {
            report.exception_address = report.eip;
        }
        CaptureStackFramesDynamic(c, report.frames);
    }

    ResolveModuleAndRva(report.exception_address,
                        report.fault_module_name,
                        report.fault_module_rva);

    if (config.write_minidump) {
        const std::wstring dmp_name = L"bw_crash_" + file_stamp + L".dmp";
        result.minidump_path = config.logs_dir / dmp_name;
        report.minidump_filename = WideToUtf8(dmp_name);
        DWORD dmp_err = ERROR_SUCCESS;
        result.minidump_written = WriteMinidumpDynamic(result.minidump_path, ex_ptrs, dmp_err);
        result.minidump_error = dmp_err;
        report.minidump_written = result.minidump_written;
        report.minidump_error = static_cast<uint32_t>(dmp_err);
    }

    result.formatted_report = FormatCrashReport(report);
    result.log_path = config.logs_dir / L"bw_crash.log";
    result.log_written = AppendTextToFileUtf8(result.log_path, result.formatted_report);
    return result;
}

bool InstallCrashHandler(const CrashHandlerConfig& config) {
    if (config.logs_dir.empty()) {
        return false;
    }

    std::lock_guard<std::mutex> lock(g_crash_state.mutex);
    std::error_code ec;
    std::filesystem::create_directories(config.logs_dir, ec);

    g_crash_state.config = config;
    g_crash_state.last_reported_record.store(0u, std::memory_order_release);
    g_crash_state.last_reported_tid.store(0u, std::memory_order_release);
    if (!g_crash_state.installed.load(std::memory_order_acquire)) {
        g_crash_state.previous_filter = SetUnhandledExceptionFilter(&UnhandledExceptionFilterProc);
        g_crash_state.installed.store(true, std::memory_order_release);
    }
    return true;
}

void UninstallCrashHandler() noexcept {
    std::lock_guard<std::mutex> lock(g_crash_state.mutex);
    if (!g_crash_state.installed.load(std::memory_order_acquire)) {
        return;
    }
    LPTOP_LEVEL_EXCEPTION_FILTER prev = g_crash_state.previous_filter;
    LPTOP_LEVEL_EXCEPTION_FILTER current = SetUnhandledExceptionFilter(prev);
    if (current != nullptr && current != &UnhandledExceptionFilterProc && current != prev) {
        // Preserve any outer handler installed after ours.
        SetUnhandledExceptionFilter(current);
    }
    g_crash_state.previous_filter = nullptr;
    g_crash_state.config = CrashHandlerConfig{};
    g_crash_state.last_reported_record.store(0u, std::memory_order_release);
    g_crash_state.last_reported_tid.store(0u, std::memory_order_release);
    g_crash_state.installed.store(false, std::memory_order_release);
}

bool IsCrashHandlerInstalled() noexcept {
    return g_crash_state.installed.load(std::memory_order_acquire);
}

void RunWithCrashCaptureBeforeOuterSeh(void (*fn)(void*), void* ctx) {
    __try {
        fn(ctx);
    } __except (FilterExceptionBeforeOuterSeh(GetExceptionInformation())) {
        // Unreachable: FilterExceptionBeforeOuterSeh always returns EXCEPTION_CONTINUE_SEARCH.
    }
}

LONG InvokeInstalledCrashFilterForTest(EXCEPTION_POINTERS* ex_ptrs) {
    return UnhandledExceptionFilterProc(ex_ptrs);
}

bool RegisterSaveSafetyPatch(HookManager& hooks) {
    const bool ok_rtl = hooks.RegisterModulePatch("VF04_SaveSafety_TMRtl",
                                                  "TMRtl.dll",
                                                  &OnTmRtlLoad,
                                                  &OnTmRtlUnload,
                                                  /*required=*/true);
    const bool ok_shooter = hooks.RegisterModulePatch("VF04_SaveSafety_TMShooter",
                                                      "TMShooter.dll",
                                                      &OnTmShooterLoad,
                                                      &OnTmShooterUnload,
                                                      /*required=*/true);
    const bool ok_kernel = hooks.RegisterModulePatch("QA07_KernelCrashCapture",
                                                     "TMKernel.dll",
                                                     &OnTmKernelLoad,
                                                     &OnTmKernelUnload,
                                                     /*required=*/true);
    return ok_rtl && ok_shooter && ok_kernel;
}

} // namespace bw
