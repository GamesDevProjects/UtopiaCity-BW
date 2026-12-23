#pragma once

#include "common/bw_game_env.h"
#include "common/bw_settings.h"
#include "common/bw_signatures.h"
#include "hook/hook_manager.h"
#include "hook/tmrtl_api.h"

#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace bw {

// ---------------------------------------------------------------------------
// Exported C++ symbols verified 100% identical across Steam EN 2006 & RU 2005
// ---------------------------------------------------------------------------

inline constexpr const char* kExportArchiveFlush =
    "?Flush@Archive@rtl@@QAEXXZ";
inline constexpr const char* kExportChunkSaveTo =
    "?SaveTo@TMChunk@@QAEJPAVTMFile@@_N@Z";
inline constexpr const char* kExportPlaneCreateBaseFile =
    "?CreateBaseFile@TMPlaneFileManager@@UAEPAVBaseFile@io@@PBUFileOpenStruct@3@@Z";
inline constexpr const char* kExportPackCreateBaseFile =
    "?CreateBaseFile@TMPackFileManager@@UAEPAVBaseFile@io@@PBUFileOpenStruct@3@@Z";
inline constexpr const char* kExportRawArchiveRawWrite =
    "?RawWrite@RawArchive@io@@QAEIPBXI@Z";
inline constexpr const char* kExportSaveSlotSave =
    "?Save@SaveSlot@eg@@QAEXXZ";
inline constexpr const char* kExportSaveSlotCopyDataFrom =
    "?CopyDataFrom@SaveSlot@eg@@QAEXPBV12@@Z";
inline constexpr const char* kExportSaveSlotGetInfoFilename =
    "?GetInfoFilename@SaveSlot@eg@@QBE?AVtmstring@com@@XZ";

inline constexpr std::array<const char*, 5> kSaveSafetyTmRtlExports = {{
    kExportArchiveFlush,
    kExportChunkSaveTo,
    kExportPlaneCreateBaseFile,
    kExportPackCreateBaseFile,
    kExportRawArchiveRawWrite,
}};

inline constexpr std::array<const char*, 3> kSaveSafetyTmShooterExports = {{
    kExportSaveSlotSave,
    kExportSaveSlotCopyDataFrom,
    kExportSaveSlotGetInfoFilename,
}};

// Verified 1:1 EN (2006) + RU (2005) ASLR-safe AoB signatures for VF-04 & QA-07.
inline constexpr HookSignature kSigGameManagerSaveGame = {
    "VF04_GameManagerSaveGame",
    "TMShooter.dll",
    "55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 "
    "50 64 89 25 00 00 00 00 81 EC 4C 01 00 00 A1 ?? "
    "?? ?? ?? 53 56 89 45 EC 8B 01 57 89 65 F0 89 8D",
    0x69089740u,
    0x69089680u
};

inline constexpr HookSignature kSigKernelRunInternal = {
    "QA07_KernelRunInternal",
    "TMKernel.dll",
    "55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 "
    "50 64 89 25 00 00 00 00 83 EC 08 8B 45 08 53 56 "
    "57 89 65 F0 50 C7 45 FC 00 00 00 00",
    0x680250c0u,
    0x680252f0u
};

inline constexpr std::array<HookSignature, 2> kStage2SaveSafetySignatures = {{
    kSigGameManagerSaveGame,
    kSigKernelRunInternal
}};

// ---------------------------------------------------------------------------
// Verified Win32 x86 MSVC 7.1 ABI layouts (identical on EN 2006 & RU 2005)
// ---------------------------------------------------------------------------

// TMRtl.dll::rtl::Archive (observed in Archive::Open, Archive::Flush, and ~Archive).
struct ArchiveAbi {
    void* root_chunk = nullptr; // +0x00 (TMChunk*)
    TmString file_name{nullptr}; // +0x04 (com::tmstring)
    void* cur_chunk = nullptr;  // +0x08 (TMChunk*)
    uint8_t write_mode = 0u;    // +0x0C (bool, non-zero when opened for writing)
    uint8_t pad_0d[3]{};        // +0x0D
};

static_assert(offsetof(ArchiveAbi, root_chunk) == 0x00u);
static_assert(offsetof(ArchiveAbi, file_name) == 0x04u);
static_assert(offsetof(ArchiveAbi, cur_chunk) == 0x08u);
static_assert(offsetof(ArchiveAbi, write_mode) == 0x0Cu);
static_assert(sizeof(ArchiveAbi) == 0x10u);

// TMShooter.dll::eg::SaveSlot (observed in SaveSlot::Save, CopyDataFrom, GetInfoFilename).
// SaveSlot::Save builds info_path = slot_path + "info.bin" on the stack, calls PreparePath
// on slot_path if needed, opens info_path via io::RawArchive (mode=2), writes the 32-byte
// ArchiveHeader plus 8 RawWrite calls (date_len, date, slot_type, timestamp, name_len, name,
// level_len, level), and catches/swallows std::exception internally.
struct SaveSlotAbi {
    TmString name{nullptr};          // +0x00 (slot display name)
    TmString current_level{nullptr}; // +0x04 (active level identifier)
    uint32_t reserved_08 = 0u;       // +0x08 (monotonic slot revision counter)
    TmString slot_path{nullptr};     // +0x0C (slot directory path ending in '/')
    uint32_t slot_type = 0u;         // +0x10
    int32_t timestamp = 0;           // +0x14 (time_t)
    TmString date_string{nullptr};   // +0x18
};

static_assert(offsetof(SaveSlotAbi, name) == 0x00u);
static_assert(offsetof(SaveSlotAbi, current_level) == 0x04u);
static_assert(offsetof(SaveSlotAbi, reserved_08) == 0x08u);
static_assert(offsetof(SaveSlotAbi, slot_path) == 0x0Cu);
static_assert(offsetof(SaveSlotAbi, slot_type) == 0x10u);
static_assert(offsetof(SaveSlotAbi, timestamp) == 0x14u);
static_assert(offsetof(SaveSlotAbi, date_string) == 0x18u);
static_assert(sizeof(SaveSlotAbi) == 0x1Cu);

// TMRtl.dll::io::FileOpenStruct passed to TMPlaneFileManager/TMPackFileManager::CreateBaseFile.
struct FileOpenStructAbi {
    void* file_manager = nullptr; // +0x00 (TMFileManager*)
    TmString file_name{nullptr};  // +0x04 (com::tmstring)
    uint32_t open_mode = 0u;      // +0x08 (bit 0 = read, bit 1 = write)
    uint32_t flags = 0u;          // +0x0C
    uint32_t create_disp = 0u;    // +0x10
};

static_assert(offsetof(FileOpenStructAbi, file_manager) == 0x00u);
static_assert(offsetof(FileOpenStructAbi, file_name) == 0x04u);
static_assert(offsetof(FileOpenStructAbi, open_mode) == 0x08u);
static_assert(offsetof(FileOpenStructAbi, flags) == 0x0Cu);
static_assert(offsetof(FileOpenStructAbi, create_disp) == 0x10u);
static_assert(sizeof(FileOpenStructAbi) == 0x14u);

// TMRtl.dll::io::BaseFile / TMPlaneFile concrete instance (12 bytes).
// Vtable slots: [0] deleting_dtor(uint32_t flags), [1] Read, [2] Write, [3] Seek, [4] Tell, [5] Size.
struct BaseFileAbi {
    void** vtable = nullptr;                   // +0x00
    HANDLE file_handle = INVALID_HANDLE_VALUE; // +0x04
    TmString resolved_path{nullptr};           // +0x08 (exact ANSI path passed to CreateFileA)
};

static_assert(offsetof(BaseFileAbi, vtable) == 0x00u);
static_assert(offsetof(BaseFileAbi, file_handle) == 0x04u);
static_assert(offsetof(BaseFileAbi, resolved_path) == 0x08u);
static_assert(sizeof(BaseFileAbi) == 0x0Cu);

// TMRtl.dll::TMPackFileManager write-root prefix view (verified at 0x60473bac EN / 0x60473b6c RU).
struct PackFileManagerPrefixAbi {
    void** vtable = nullptr;     // +0x00
    uint32_t has_root = 0u;      // +0x04
    TmString write_root{nullptr}; // +0x08
};

static_assert(offsetof(PackFileManagerPrefixAbi, has_root) == 0x04u);
static_assert(offsetof(PackFileManagerPrefixAbi, write_root) == 0x08u);

// SaveSlot::Save info.bin exact wire layout constants (identical on EN 2006 & RU 2005).
inline constexpr uint32_t kSaveSlotInfoHeaderBytes = 32u;
inline constexpr uint32_t kSaveSlotInfoFixedFieldBytes = 20u; // 3x string len (12) + slot_type (4) + time_t (4)
inline constexpr uint32_t kSaveSlotInfoExpectedRawWrites = 9u; // 1 header + 8 payload RawWrite calls

// ---------------------------------------------------------------------------
// VF-04: Atomic Save Transaction & File Commit Helpers (Unit-Testable)
// ---------------------------------------------------------------------------

enum class AtomicSaveKind {
    ArchiveFlush,
    SaveSlotInfo
};

struct AtomicSaveStats {
    bool file_opened = false;
    bool file_closed = false;
    bool path_too_long = false;
    bool write_failed = false;
    bool flush_attempted = false;
    bool flush_ok = false;
    bool chunk_save_called = false;
    int32_t chunk_save_result = 0;
    uint32_t raw_write_calls = 0u;
    uint64_t raw_write_bytes = 0u;
    uint64_t bytes_requested = 0u;
    uint64_t bytes_written = 0u;
    uint64_t current_offset = 0u;
    uint64_t max_end_offset = 0u;
    DWORD last_write_error = ERROR_SUCCESS;
    DWORD last_flush_error = ERROR_SUCCESS;
};

struct AtomicSaveCommitResult {
    bool committed = false;
    bool backup_written = false;
    bool temp_cleaned_up = false;
    std::string reason;
    DWORD win32_error = ERROR_SUCCESS;
};

// Path helpers for sibling .bwtmp / .bwbak files and normalized engine path comparisons.
std::filesystem::path MakeAtomicTempPath(const std::filesystem::path& target);
std::filesystem::path MakeAtomicBackupPath(const std::filesystem::path& target);
std::string MakeAtomicTempPathAscii(std::string_view target);
bool HasAtomicSaveSuffix(std::string_view path) noexcept;
bool HasAtomicSaveSuffix(std::wstring_view path) noexcept;
bool HasAtomicSaveSuffixPath(const std::filesystem::path& path);
bool StripAtomicTempSuffix(const std::filesystem::path& tmp_path,
                           std::filesystem::path& out_target);
bool SavePathsMatchNormalized(std::string_view a, std::string_view b) noexcept;
std::string BuildExpectedSaveSlotInfoPath(std::string_view slot_path);

// Decodes TMShooter.dll's global SaveSlot ID counter pointer from SaveSlot::CopyDataFrom
// (following an optional 5-byte E9 thunk and matching A1 <ptr> 40 A3 <ptr> 8B CE 89 46 08).
// Returns nullptr if the expected instruction sequence is not found.
uint32_t* ResolveSaveSlotIdCounterFromCode(const void* copy_data_from_entry,
                                           size_t scan_limit = 64u) noexcept;

// Checks whether a redirected .bwtmp ANSI path fits strictly inside TMRtl's 256-byte TMFileName
// (max 255 characters plus NUL) including any optional write_root prefix for relative paths.
bool FitsInTmFileNameWithTempSuffix(std::string_view requested_name,
                                    std::string_view write_root = {}) noexcept;

// Computes the exact expected byte size of SaveSlot::Save's info.bin payload from SaveSlot fields.
uint64_t ComputeExpectedSaveSlotInfoBytes(const SaveSlotAbi* slot) noexcept;

// Converts a Win32 ANSI (CP_ACP) engine path (matching TMRtl's CreateFileA) to a wide path.
std::filesystem::path AnsiEnginePathToWidePath(std::string_view ansi_path);

// Returns true when either the current C++20 CRT or retail msvcr71.dll is unwinding an exception.
bool IsCxxExceptionUnwinding() noexcept;

// Validates that a completed save transaction wrote every byte cleanly, flushed OS buffers
// without error, closed the file handle, satisfied format-specific completion checks, and
// matches the actual on-disk .bwtmp file size.
bool ValidateAtomicSaveBeforeCommit(AtomicSaveKind kind,
                                    const AtomicSaveStats& stats,
                                    uint64_t expected_info_bytes,
                                    const std::filesystem::path& tmp_path,
                                    std::string& out_reason);

// Atomically commits a verified sibling .bwtmp file over `target_path`:
// 1. Queries `target_path` (aborting on I/O/access errors).
// 2. If `target_path` exists with size > 0 and `preserve_backup` is true, mandatorily copies,
//    flushes, and atomically moves it to `<target>.bwbak` (aborting commit if backup fails).
// 3. Replaces `target_path` via MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH).
// On any failure, removes `tmp_path` while leaving `target_path` intact.
AtomicSaveCommitResult CommitVerifiedAtomicTempFile(const std::filesystem::path& tmp_path,
                                                    const std::filesystem::path& target_path,
                                                    bool preserve_backup = true);

// Best-effort removal of a temporary .bwtmp file on rollback/failure.
bool RemoveTempFileQuietly(const std::filesystem::path& tmp_path) noexcept;

// Reusable high-level atomic save coordinator (used by unit tests and runtime detours).
// Wraps an active thread-local transaction around `run_save()`, capturing BaseFile writes,
// buffer flushes, TMChunk::SaveTo / RawWrite completion, closing leaked handles on unwind,
// and committing or rolling back cleanly.
using FlushBuffersFn = BOOL(WINAPI*)(HANDLE file_handle);

struct AtomicSaveHooksForTest {
    FlushBuffersFn flush_fn = nullptr; // nullptr => Win32 ::FlushFileBuffers
};

AtomicSaveCommitResult ExecuteAtomicSaveTransaction(
    AtomicSaveKind kind,
    std::string_view expected_source_path,
    void* expected_root_chunk,
    const SaveSlotAbi* save_slot,
    const std::function<void()>& run_save,
    const AtomicSaveHooksForTest* test_hooks = nullptr,
    bool preserve_backup = true);

// Protected Archive::Flush wrapper preventing duplicate ~Archive()->Flush() backup clobbering
// and suppressing flushes triggered during C++ exception stack unwinding.
struct ArchiveFlushProtectedResult {
    bool skipped_already_flushed = false;
    bool skipped_unwinding = false;
    AtomicSaveCommitResult commit{};
};

ArchiveFlushProtectedResult ExecuteArchiveFlushProtected(
    ArchiveAbi* archive,
    const std::function<void(ArchiveAbi*)>& invoke_orig,
    const AtomicSaveHooksForTest* test_hooks = nullptr,
    std::string_view pack_write_root_hint = {});

// Protected GameManager::SaveGame session coordinator preventing SaveSlot::CopyDataFrom /
// SaveSlot::Save from publishing metadata or stale files after an Archive::Flush failure.
bool ExecuteSaveGameSessionProtected(const std::function<bool()>& invoke_orig);

// Atomic SaveSlot::CopyDataFrom coordinator (used exclusively within an active SaveGame
// session): copies every source file (excluding info.bin, .bwtmp, .bwbak) into sibling
// .bwtmp files with FlushFileBuffers, atomically commits with mandatory .bwbak backups
// (with guaranteed exception-safe and zero-extra-space rollback on any error), updates the
// engine's global SaveSlot ID counter, removes obsolete slot files only after commit, and
// invokes SaveSlot::Save atomically.
struct SaveSlotCopyResult {
    bool succeeded = false;
    bool aborted_prior_failure = false;
    bool delegated_outside_save_game = false;
    bool rollback_performed = false;
    bool rollback_failed = false;
    size_t files_copied = 0u;
    std::string reason;
    DWORD win32_error = ERROR_SUCCESS;
};

using CopyFileHookFn = bool (*)(const std::filesystem::path& src,
                                const std::filesystem::path& dst_tmp,
                                DWORD& out_error);
using AfterStageFileHookFn = std::function<void(size_t staged_index)>;
using AfterCommitFileHookFn = std::function<void(size_t committed_index)>;
using BeforeProxyRegisterHookFn = std::function<void(BaseFileAbi* opened_file)>;

SaveSlotCopyResult ExecuteAtomicSaveSlotCopy(
    SaveSlotAbi* dst_slot,
    const SaveSlotAbi* src_slot,
    const std::function<bool(SaveSlotAbi*)>& invoke_dst_save,
    uint32_t* engine_slot_id_counter = nullptr,
    CopyFileHookFn copy_fn_override = nullptr,
    bool force_zero_space_rollback_for_test = false,
    const AfterCommitFileHookFn& after_commit_file_hook = {},
    const AfterStageFileHookFn& after_stage_file_hook = {});

// Dispatches SaveSlot::CopyDataFrom: delegates directly to `invoke_orig` outside an active
// SaveGame session (preserving vanilla LoadGame semantics), and runs ExecuteAtomicSaveSlotCopy
// inside an active SaveGame session.
SaveSlotCopyResult DispatchSaveSlotCopyDataFrom(
    SaveSlotAbi* dst_slot,
    const SaveSlotAbi* src_slot,
    const std::function<void(SaveSlotAbi*, const SaveSlotAbi*)>& invoke_orig,
    const std::function<bool(SaveSlotAbi*)>& invoke_dst_save,
    uint32_t* engine_slot_id_counter = nullptr,
    CopyFileHookFn copy_fn_override = nullptr);

// Protected SaveSlot::Save wrapper respecting active SaveGameSession failure & dedup state.
struct SaveSlotSaveProtectedResult {
    bool skipped_prior_failure = false;
    bool skipped_redundant_in_session = false;
    AtomicSaveCommitResult commit{};
};

SaveSlotSaveProtectedResult ExecuteSaveSlotSaveProtected(
    SaveSlotAbi* slot,
    const std::function<void(SaveSlotAbi*)>& invoke_orig,
    const AtomicSaveHooksForTest* test_hooks = nullptr);

// Transaction observation helpers invoked by hooked TMRtl exports (also callable in unit tests).
bool RedirectAndWrapBaseFileIfActive(const TmRtlApi& api,
                                     const FileOpenStructAbi* open_struct,
                                     const std::function<BaseFileAbi*(const FileOpenStructAbi*)>& invoke_orig,
                                     BaseFileAbi*& out_file,
                                     std::string_view pack_write_root = {},
                                     const BeforeProxyRegisterHookFn& before_proxy_register_hook = {});
void RecordActiveChunkSaveResult(void* chunk, int32_t result) noexcept;
void RecordActiveRawWrite(uint32_t requested_bytes, uint32_t written_bytes) noexcept;

// Returns a snapshot of the current thread's active atomic save label (empty when idle).
std::string GetActiveSaveContextSnapshot();

// ---------------------------------------------------------------------------
// QA-07: Structured Crash Diagnostics & Dynamic DbgHelp Minidump Logger
// ---------------------------------------------------------------------------

// Returns Steam depot ID string for a detected GameEdition ("3341441", "3341442", or "unknown").
std::string_view GetSteamDepotId(GameEdition edition) noexcept;

struct CrashHandlerConfig {
    std::filesystem::path logs_dir;
    LaunchMode launch_mode = LaunchMode::Edition;
    GameEdition edition = GameEdition::Unknown;
    bool write_minidump = true;
};

struct CrashFrameInfo {
    uint32_t address = 0u;
    std::string module_name;
    uint32_t rva = 0u;
    std::string symbol_name;
    uint64_t symbol_displacement = 0u;
};

struct CrashReportData {
    std::string timestamp_utc;
    uint32_t process_id = 0u;
    uint32_t thread_id = 0u;
    LaunchMode launch_mode = LaunchMode::Edition;
    GameEdition edition = GameEdition::Unknown;
    std::string depot_id;
    std::string active_save_context;
    uint32_t exception_code = 0u;
    uint32_t exception_flags = 0u;
    uint32_t exception_address = 0u;
    bool has_av_details = false;
    uint32_t av_access_type = 0u;
    uint32_t av_target_address = 0u;
    std::string fault_module_name;
    uint32_t fault_module_rva = 0u;
    uint32_t eax = 0u;
    uint32_t ebx = 0u;
    uint32_t ecx = 0u;
    uint32_t edx = 0u;
    uint32_t esi = 0u;
    uint32_t edi = 0u;
    uint32_t ebp = 0u;
    uint32_t esp = 0u;
    uint32_t eip = 0u;
    uint32_t eflags = 0u;
    std::vector<CrashFrameInfo> frames;
    std::string minidump_filename;
    bool minidump_written = false;
    uint32_t minidump_error = 0u;
};

struct CrashWriteResult {
    bool log_written = false;
    bool minidump_written = false;
    std::filesystem::path log_path;
    std::filesystem::path minidump_path;
    DWORD minidump_error = ERROR_SUCCESS;
    std::string formatted_report;
};

// Formats a human-readable structured QA-07 crash diagnostic report (zero em dashes).
std::string FormatCrashReport(const CrashReportData& data);

// Resolves an address to its module base filename (no directory path) and RVA.
bool ResolveModuleAndRva(uint32_t address,
                         std::string& out_module_name,
                         uint32_t& out_rva);

// Writes a MiniDumpNormal dump to `dmp_path` via dynamically loaded DbgHelp.dll (zero static lib).
bool WriteMinidumpDynamic(const std::filesystem::path& dmp_path,
                          EXCEPTION_POINTERS* ex_ptrs,
                          DWORD& out_error);

// Collects fault diagnostics from `ex_ptrs`, writes `<logs_dir>/bw_crash.log`, and optionally
// writes `<logs_dir>/bw_crash_<timestamp>.dmp` via dynamically loaded DbgHelp.dll.
CrashWriteResult WriteCrashDiagnostics(const CrashHandlerConfig& config,
                                       EXCEPTION_POINTERS* ex_ptrs);

// Installs/uninstalls the process-wide QA-07 SetUnhandledExceptionFilter handler.
// Chains to any previous filter and guards against recursive faults inside the handler.
bool InstallCrashHandler(const CrashHandlerConfig& config);
void UninstallCrashHandler() noexcept;
bool IsCrashHandlerInstalled() noexcept;

// Executes `fn(ctx)` inside an inner SEH filter that records QA-07 crash diagnostics BEFORE
// an outer __except(EXCEPTION_EXECUTE_HANDLER) (such as TMKernel.dll::kernel::Run) can swallow
// the fault and call TerminateProcess, then returns EXCEPTION_CONTINUE_SEARCH.
void RunWithCrashCaptureBeforeOuterSeh(void (*fn)(void*), void* ctx);

// Invokes the currently installed QA-07 filter directly (for deterministic unit tests of
// chaining and recursive-fault suppression without terminating the test process).
LONG InvokeInstalledCrashFilterForTest(EXCEPTION_POINTERS* ex_ptrs);

// Registers the Stage 2 VF-04 atomic save protection patches on TMRtl.dll & TMShooter.dll
// and the QA-07 pre-SEH crash capture hook on TMKernel.dll.
bool RegisterSaveSafetyPatch(HookManager& hooks);

} // namespace bw
