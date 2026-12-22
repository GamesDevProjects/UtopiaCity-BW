#include "hook/hook_manager.h"

#include "common/bw_aob.h"
#include "common/bw_logger.h"

#include <MinHook.h>
#include <tlhelp32.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <fstream>
#include <memory>

namespace bw {

namespace {

// Undocumented-in-WinSDK but MSDN-documented ntdll.dll LDR notification structures (Win32 x86).
struct BwUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct BwLdrDllNotificationModuleData {
    ULONG Flags;
    const BwUnicodeString* FullDllName;
    const BwUnicodeString* BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
};

constexpr ULONG kLdrDllNotificationReasonLoaded = 1;
constexpr ULONG kLdrDllNotificationReasonUnloaded = 2;

using PLdrDllNotificationFn = VOID(CALLBACK*)(ULONG notification_reason,
                                              const void* notification_data,
                                              PVOID context);
using LdrRegisterDllNotificationFn = LONG(NTAPI*)(ULONG flags,
                                                  PLdrDllNotificationFn notification_function,
                                                  PVOID context,
                                                  PVOID* cookie);
using LdrUnregisterDllNotificationFn = LONG(NTAPI*)(PVOID cookie);

constexpr std::array<std::string_view, 8> kWatchedEngineDlls = {
    "TMRtl.dll",
    "TMKernel.dll",
    "TMD3DGil.dll",
    "TMSound.dll",
    "TMShooter.dll",
    "TMUtopia.dll",
    "TMGui.dll",
    "TMVideo.dll"
};

constexpr std::string_view kExportVideoHasPlayedEn = "?HasPlayed@Video@tm_video@@QBE_NXZ";
constexpr std::string_view kExportVideoHasPlayedRu = "?HasPlayed@Video@tm_video@@QAE_NXZ";

// Tracks whether the current thread already holds HookManager::lifecycle_mutex_ so any nested
// LoadLibrary call from inside on_load/on_unload never self-deadlocks.
thread_local bool g_holding_lifecycle_mutex = false;

struct ScopedLoaderDetourGuard {
    HookManager& mgr;
    explicit ScopedLoaderDetourGuard(HookManager& m) noexcept : mgr(m) { mgr.EnterLoaderDetour(); }
    ~ScopedLoaderDetourGuard() noexcept { mgr.LeaveLoaderDetour(); }
    ScopedLoaderDetourGuard(const ScopedLoaderDetourGuard&) = delete;
    ScopedLoaderDetourGuard& operator=(const ScopedLoaderDetourGuard&) = delete;
};

struct ScopedLifecycleLock {
    std::unique_lock<std::mutex> lock;
    bool prev_flag = false;

    explicit ScopedLifecycleLock(std::mutex& m)
        : lock(m), prev_flag(g_holding_lifecycle_mutex) {
        g_holding_lifecycle_mutex = true;
    }

    ~ScopedLifecycleLock() {
        g_holding_lifecycle_mutex = prev_flag;
    }

    ScopedLifecycleLock(const ScopedLifecycleLock&) = delete;
    ScopedLifecycleLock& operator=(const ScopedLifecycleLock&) = delete;
};

char ToLowerAsciiChar(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (ToLowerAsciiChar(a[i]) != ToLowerAsciiChar(b[i])) {
            return false;
        }
    }
    return true;
}

bool RvaToFileOffset(const IMAGE_NT_HEADERS32* nt,
                     const IMAGE_SECTION_HEADER* sections,
                     uint32_t rva,
                     size_t file_size,
                     size_t& out_offset) noexcept {
    if (rva < nt->OptionalHeader.SizeOfHeaders && rva < file_size) {
        out_offset = rva;
        return true;
    }

    const uint16_t count = nt->FileHeader.NumberOfSections;
    for (uint16_t i = 0; i < count; ++i) {
        const auto& sec = sections[i];
        const uint32_t span = std::max(sec.Misc.VirtualSize, sec.SizeOfRawData);
        if (span == 0) {
            continue;
        }
        if (rva >= sec.VirtualAddress && (rva - sec.VirtualAddress) < span) {
            const uint32_t delta = rva - sec.VirtualAddress;
            if (delta >= sec.SizeOfRawData) {
                return false;
            }
            const size_t off = static_cast<size_t>(sec.PointerToRawData) + delta;
            if (off >= file_size) {
                return false;
            }
            out_offset = off;
            return true;
        }
    }
    return false;
}

bool PeFileContainsExport(const std::filesystem::path& pe_path,
                          bool& out_has_en,
                          bool& out_has_ru) {
    out_has_en = false;
    out_has_ru = false;

    std::ifstream in(pe_path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return false;
    }
    const std::streamoff end_pos = in.tellg();
    if (end_pos <= static_cast<std::streamoff>(sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    const size_t file_size = static_cast<size_t>(end_pos);
    std::vector<uint8_t> buf(file_size);
    in.seekg(0, std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(file_size))) {
        return false;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) {
        return false;
    }
    const size_t nt_off = static_cast<size_t>(dos->e_lfanew);
    if (nt_off > file_size || sizeof(IMAGE_NT_HEADERS32) > file_size - nt_off) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf.data() + nt_off);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return false;
    }

    const size_t sections_off = nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) +
                                nt->FileHeader.SizeOfOptionalHeader;
    if (sections_off > file_size ||
        static_cast<size_t>(nt->FileHeader.NumberOfSections) >
            (file_size - sections_off) / sizeof(IMAGE_SECTION_HEADER)) {
        return false;
    }
    const auto* sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(buf.data() + sections_off);

    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
        return false;
    }
    const auto& exp_dir_entry = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dir_entry.VirtualAddress == 0 || exp_dir_entry.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) {
        return false;
    }

    size_t exp_off = 0;
    if (!RvaToFileOffset(nt, sections, exp_dir_entry.VirtualAddress, file_size, exp_off) ||
        sizeof(IMAGE_EXPORT_DIRECTORY) > file_size - exp_off) {
        return false;
    }
    const auto* exp_dir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(buf.data() + exp_off);
    if (exp_dir->NumberOfNames == 0 || exp_dir->AddressOfNames == 0) {
        return true;
    }

    size_t names_off = 0;
    if (!RvaToFileOffset(nt, sections, exp_dir->AddressOfNames, file_size, names_off)) {
        return false;
    }
    if (exp_dir->NumberOfNames > (file_size - names_off) / sizeof(uint32_t)) {
        return false;
    }

    const auto* name_rvas = reinterpret_cast<const uint32_t*>(buf.data() + names_off);
    for (uint32_t i = 0; i < exp_dir->NumberOfNames; ++i) {
        size_t str_off = 0;
        if (!RvaToFileOffset(nt, sections, name_rvas[i], file_size, str_off)) {
            continue;
        }
        const char* start = reinterpret_cast<const char*>(buf.data() + str_off);
        const size_t max_len = file_size - str_off;
        const void* nul = std::memchr(start, '\0', max_len);
        if (!nul) {
            continue;
        }
        const size_t len = static_cast<size_t>(static_cast<const char*>(nul) - start);
        const std::string_view sym(start, len);
        if (sym == kExportVideoHasPlayedEn) {
            out_has_en = true;
        } else if (sym == kExportVideoHasPlayedRu) {
            out_has_ru = true;
        }
    }
    return true;
}

std::wstring AsciiToWide(std::string_view s) {
    std::wstring out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
    }
    return out;
}

std::wstring GetModuleBaseNameWide(HMODULE module) {
    wchar_t buf[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(module, buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return {};
    }
    std::wstring_view full(buf, len);
    const size_t sep = full.find_last_of(L"\\/");
    if (sep == std::wstring_view::npos) {
        return std::wstring(full);
    }
    return std::wstring(full.substr(sep + 1));
}

bool IsDisableOk(MH_STATUS st) noexcept {
    return st == MH_OK || st == MH_ERROR_DISABLED;
}

bool IsRemoveOk(MH_STATUS st) noexcept {
    return st == MH_OK || st == MH_ERROR_NOT_CREATED;
}

} // namespace

ScopedPatchDetourGuard::ScopedPatchDetourGuard(HookManager& mgr) noexcept : mgr_(mgr) {
    mgr_.EnterPatchDetour();
}

ScopedPatchDetourGuard::~ScopedPatchDetourGuard() noexcept {
    mgr_.LeavePatchDetour();
}

std::string_view ToString(GameEdition edition) {
    switch (edition) {
        case GameEdition::SteamEn2006: return "Steam EN 2006";
        case GameEdition::SteamRu2005: return "Steam RU 2005";
        case GameEdition::Unknown:     return "Unknown";
    }
    return "Unknown";
}

ResolvedGamePaths ResolveGamePaths(const std::filesystem::path& dll_dir) {
    ResolvedGamePaths res{};
    if (dll_dir.empty()) {
        return res;
    }

    const std::filesystem::path cleaned = dll_dir.lexically_normal();
    std::filesystem::path trimmed = cleaned;
    if (trimmed.filename().empty() && trimmed.has_parent_path()) {
        trimmed = trimmed.parent_path();
    }

    const std::string leaf = trimmed.filename().string();
    if (EqualsIgnoreCaseAscii(leaf, "bin") && trimmed.has_parent_path()) {
        res.bin_dir = trimmed;
        res.game_root = trimmed.parent_path();
        return res;
    }

    std::error_code ec;
    const std::filesystem::path sub_bin = trimmed / "Bin";
    if (std::filesystem::is_directory(sub_bin, ec)) {
        res.game_root = trimmed;
        res.bin_dir = sub_bin;
        return res;
    }

    if (trimmed.has_parent_path() &&
        std::filesystem::is_directory(trimmed.parent_path() / "data", ec) &&
        !std::filesystem::is_directory(trimmed / "data", ec)) {
        res.bin_dir = trimmed;
        res.game_root = trimmed.parent_path();
        return res;
    }

    res.bin_dir = trimmed;
    res.game_root = trimmed.has_parent_path() ? trimmed.parent_path() : trimmed;
    return res;
}

GameEdition DetectGameEdition(const std::filesystem::path& bin_dir) {
    if (bin_dir.empty()) {
        return GameEdition::Unknown;
    }
    bool has_en = false;
    bool has_ru = false;
    if (!PeFileContainsExport(bin_dir / "TMVideo.dll", has_en, has_ru)) {
        return GameEdition::Unknown;
    }
    if (has_en) {
        return GameEdition::SteamEn2006;
    }
    if (has_ru) {
        return GameEdition::SteamRu2005;
    }
    return GameEdition::Unknown;
}

bool DllNamesEqual(std::string_view ascii_name, std::wstring_view wide_name) {
    if (ascii_name.size() != wide_name.size()) {
        return false;
    }
    for (size_t i = 0; i < ascii_name.size(); ++i) {
        const wchar_t wc = wide_name[i];
        if (wc > 0x7F) {
            return false;
        }
        if (ToLowerAsciiChar(ascii_name[i]) != ToLowerAsciiChar(static_cast<char>(wc))) {
            return false;
        }
    }
    return true;
}

bool DllNamesEqual(std::string_view a, std::string_view b) {
    return EqualsIgnoreCaseAscii(a, b);
}

HookManager& HookManager::Instance() {
    static HookManager instance;
    return instance;
}

bool HookManager::RegisterModulePatch(std::string_view patch_name,
                                      std::string_view module_name,
                                      ModulePatchInstallFn on_load,
                                      ModulePatchUnloadFn on_unload,
                                      bool required) {
    if (teardown_incomplete_.load(std::memory_order_acquire)) {
        Logger::Logf(LogLevel::Error, "hook",
                     "Cannot register patch '%.*s': previous teardown was incomplete",
                     static_cast<int>(patch_name.size()), patch_name.data());
        return false;
    }
    if (initialized_.load(std::memory_order_acquire)) {
        Logger::Logf(LogLevel::Error, "hook",
                     "Cannot register patch '%.*s' after HookManager::Initialize()",
                     static_cast<int>(patch_name.size()), patch_name.data());
        return false;
    }
    if (patch_name.empty() || module_name.empty() || on_load == nullptr) {
        return false;
    }
    if (module_name.size() >= kMaxDllNameChars) {
        return false;
    }
    patches_.push_back(std::make_unique<RegisteredPatch>(
        std::string(patch_name), std::string(module_name), on_load, on_unload, required));
    return true;
}

void HookManager::MarkTeardownIncompleteLocked() noexcept {
    teardown_incomplete_.store(true, std::memory_order_release);
    if (!self_module_pinned_.exchange(true, std::memory_order_acq_rel)) {
        HMODULE pinned_self = nullptr;
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                   GET_MODULE_HANDLE_EX_FLAG_PIN,
                               reinterpret_cast<LPCWSTR>(&HookManager::Instance),
                               &pinned_self)) {
            Logger::Log(LogLevel::Warn, "hook",
                        "Pinned UtopiaCityBW module until process exit due to incomplete teardown");
        } else {
            self_module_pinned_.store(false, std::memory_order_release);
            Logger::Log(LogLevel::Error, "hook",
                        "Failed to pin UtopiaCityBW module after incomplete teardown");
        }
    }
}

bool HookManager::InstallLoaderBridgeHook() {
    HMODULE loader_mod = GetModuleHandleW(L"kernelbase.dll");
    if (loader_mod == nullptr) {
        loader_mod = GetModuleHandleW(L"kernel32.dll");
    }
    if (loader_mod == nullptr) {
        Logger::Log(LogLevel::Error, "hook",
                    "Failed to locate kernelbase.dll/kernel32.dll for loader bridge");
        return false;
    }

    FARPROC proc_load = GetProcAddress(loader_mod, "LoadLibraryExW");
    if (proc_load == nullptr) {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        if (k32 != nullptr) {
            loader_mod = k32;
            proc_load = GetProcAddress(k32, "LoadLibraryExW");
        }
    }
    if (proc_load == nullptr) {
        Logger::Log(LogLevel::Error, "hook", "Failed to resolve LoadLibraryExW export");
        return false;
    }

    void* load_target = reinterpret_cast<void*>(proc_load);
    if (MH_CreateHook(load_target,
                      reinterpret_cast<void*>(&HookManager::DetourLoadLibraryExW),
                      reinterpret_cast<void**>(&orig_load_library_ex_w_)) != MH_OK) {
        Logger::Log(LogLevel::Error, "hook", "MH_CreateHook failed for LoadLibraryExW bridge");
        return false;
    }
    if (MH_QueueEnableHook(load_target) != MH_OK) {
        Logger::Log(LogLevel::Error, "hook", "MH_QueueEnableHook failed for LoadLibraryExW bridge");
        MH_RemoveHook(load_target);
        orig_load_library_ex_w_ = nullptr;
        return false;
    }

    loader_bridge_module_ = loader_mod;
    target_load_library_ex_w_ = load_target;

    const MH_STATUS apply_st = MH_ApplyQueued();
    if (apply_st != MH_OK) {
        Logger::Logf(LogLevel::Error, "hook",
                     "MH_ApplyQueued failed for LoadLibraryExW bridge (status=%d)",
                     static_cast<int>(apply_st));
        const MH_STATUS dis_st = MH_DisableHook(target_load_library_ex_w_);
        std::vector<CodeRange> ranges;
        const bool ranges_ok = CollectQuiesceRanges({orig_load_library_ex_w_}, ranges);
        if (IsDisableOk(dis_st) && ranges_ok &&
            WaitForDetoursQuiescent(active_loader_detours_, ranges, kQuiesceTimeoutMs)) {
            const MH_STATUS rm_st = MH_RemoveHook(target_load_library_ex_w_);
            if (IsRemoveOk(rm_st)) {
                target_load_library_ex_w_ = nullptr;
                orig_load_library_ex_w_ = nullptr;
                loader_bridge_module_ = nullptr;
            } else {
                ScopedLifecycleLock lock(lifecycle_mutex_);
                MarkTeardownIncompleteLocked();
            }
        } else {
            ScopedLifecycleLock lock(lifecycle_mutex_);
            MarkTeardownIncompleteLocked();
        }
        return false;
    }

    return true;
}

bool HookManager::Initialize(const PatchContext& ctx) {
    if (teardown_incomplete_.load(std::memory_order_acquire)) {
        Logger::Log(LogLevel::Error, "hook",
                    "Refusing HookManager::Initialize(): previous teardown was incomplete");
        return false;
    }
    if (initialized_.load(std::memory_order_acquire)) {
        return true;
    }

    required_patch_failed_.store(false, std::memory_order_release);
    unload_teardown_failed_.store(false, std::memory_order_release);
    ctx_ = ctx;
    ctx_.hooks = this;

    const MH_STATUS mh_status = MH_Initialize();
    if (mh_status != MH_OK && mh_status != MH_ERROR_ALREADY_INITIALIZED) {
        Logger::Logf(LogLevel::Error, "hook", "MH_Initialize failed (%d)",
                     static_cast<int>(mh_status));
        Shutdown();
        return false;
    }
    minhook_initialized_ = true;

    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        Logger::Log(LogLevel::Error, "hook", "GetModuleHandleW(ntdll.dll) failed");
        Shutdown();
        return false;
    }

    const auto register_fn = reinterpret_cast<LdrRegisterDllNotificationFn>(
        GetProcAddress(ntdll, "LdrRegisterDllNotification"));
    if (register_fn == nullptr) {
        Logger::Log(LogLevel::Error, "hook",
                    "ntdll.dll!LdrRegisterDllNotification export not found");
        Shutdown();
        return false;
    }

    // Install LoadLibraryExW exit bridge hook so events recorded by LdrDllNotification are
    // drained and activated synchronously outside the OS loader lock before LoadLibrary returns.
    if (!InstallLoaderBridgeHook()) {
        Shutdown();
        return false;
    }

    // Reset ring buffer and monotonic sequence counters before enabling LdrDllNotificationCallback.
    while (event_ring_lock_.test_and_set(std::memory_order_acquire)) {}
    event_ring_count_ = 0;
    event_ring_overflow_ = false;
    recorded_seq_.store(0, std::memory_order_relaxed);
    processed_seq_.store(0, std::memory_order_relaxed);
    event_ring_lock_.clear(std::memory_order_release);

    initialized_.store(true, std::memory_order_release);
    ldr_active_.store(true, std::memory_order_release);

    PVOID cookie = nullptr;
    const LONG nt_status = register_fn(0, &HookManager::LdrDllNotificationCallback, this, &cookie);
    if (nt_status < 0 || cookie == nullptr) {
        Logger::Logf(LogLevel::Error, "hook",
                     "LdrRegisterDllNotification failed (NTSTATUS=0x%08lX)",
                     static_cast<unsigned long>(nt_status));
        Shutdown();
        return false;
    }

    ldr_cookie_ = cookie;
    Logger::Logf(LogLevel::Info, "hook",
                 "LdrRegisterDllNotification active (%zu registered module patch(es))",
                 patches_.size());

    bool initial_ok = true;
    {
        ScopedLifecycleLock lock(lifecycle_mutex_);
        initial_ok = DispatchAlreadyLoadedModulesLocked();
    }
    const uint64_t pending_seq = RecordedEventSeq();
    if (initial_ok && ProcessedEventSeq() < pending_seq) {
        initial_ok = FlushPendingEventsUpTo(pending_seq);
    }
    if (!initial_ok || required_patch_failed_.load(std::memory_order_acquire)) {
        Logger::Log(LogLevel::Error, "hook",
                    "Required patch failed during HookManager::Initialize; rolling back");
        Shutdown();
        return false;
    }

    return true;
}

bool HookManager::Shutdown() {
    initialized_.store(false, std::memory_order_release);
    ldr_active_.store(false, std::memory_order_release);

    // 1. Stop new loader notifications first.
    if (ldr_cookie_ != nullptr) {
        const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll != nullptr) {
            const auto unregister_fn = reinterpret_cast<LdrUnregisterDllNotificationFn>(
                GetProcAddress(ntdll, "LdrUnregisterDllNotification"));
            if (unregister_fn != nullptr) {
                const LONG st = unregister_fn(ldr_cookie_);
                if (st < 0) {
                    Logger::Logf(LogLevel::Warn, "hook",
                                 "LdrUnregisterDllNotification returned 0x%08lX",
                                 static_cast<unsigned long>(st));
                }
            }
        }
        ldr_cookie_ = nullptr;
    }

    // 2. Disable LoadLibraryExW bridge hook and verify zero sibling threads remain inside
    //    active loader detours, the entire hook module image, or the loader trampoline
    //    OUTSIDE lifecycle_mutex_, preventing any deadlock with a thread in FlushPendingEventsUpTo.
    bool loader_disabled_and_quiesced = true;
    if (target_load_library_ex_w_ != nullptr) {
        const MH_STATUS dis_st = MH_DisableHook(target_load_library_ex_w_);
        if (!IsDisableOk(dis_st)) {
            Logger::Logf(LogLevel::Error, "hook",
                         "MH_DisableHook failed for LoadLibraryExW bridge (status=%d)",
                         static_cast<int>(dis_st));
            loader_disabled_and_quiesced = false;
        } else {
            std::vector<CodeRange> loader_ranges;
            const bool ranges_ok = CollectQuiesceRanges({orig_load_library_ex_w_}, loader_ranges);
            if (!ranges_ok ||
                !WaitForDetoursQuiescent(active_loader_detours_, loader_ranges, kQuiesceTimeoutMs)) {
                Logger::Log(LogLevel::Error, "hook",
                            "Could not confirm LoadLibraryExW detour quiescence; preserving trampoline");
                loader_disabled_and_quiesced = false;
            }
        }
    }

    ScopedLifecycleLock lock(lifecycle_mutex_);

    // 3. Stop new patch detour entries first while trampolines, module pins, and patch state stay intact.
    bool all_patches_disabled = true;
    std::vector<const void*> patch_trampolines;
    patch_trampolines.reserve(installed_hooks_.size());

    for (const auto& hk : installed_hooks_) {
        if (hk.trampoline != nullptr) {
            patch_trampolines.push_back(hk.trampoline);
        }

        if (!IsAddressMappedInModule(hk.target, hk.owner_module)) {
            Logger::Logf(LogLevel::Error, "hook",
                         "Hook target '%s' at 0x%p is not mapped during Shutdown",
                         hk.label.c_str(), hk.target);
            all_patches_disabled = false;
            continue;
        }
        const MH_STATUS st = MH_DisableHook(hk.target);
        if (!IsDisableOk(st)) {
            Logger::Logf(LogLevel::Error, "hook",
                         "MH_DisableHook failed for '%s' at 0x%p (status=%d)",
                         hk.label.c_str(), hk.target, static_cast<int>(st));
            all_patches_disabled = false;
        }
    }

    // 4. Verify active_patch_detours_ == 0 AND no sibling thread's EIP is inside our entire
    //    module image (covering all ILT jump thunks, detour bodies, and helpers) or any
    //    MinHook trampoline memory region.
    bool patches_quiesced = true;
    if (!installed_hooks_.empty()) {
        std::vector<CodeRange> patch_ranges;
        const bool ranges_ok = CollectQuiesceRanges(patch_trampolines, patch_ranges);
        patches_quiesced =
            ranges_ok &&
            WaitForDetoursQuiescent(active_patch_detours_, patch_ranges, kQuiesceTimeoutMs);
        if (!patches_quiesced) {
            Logger::Log(LogLevel::Error, "hook",
                        "Could not confirm patch detour quiescence; preserving patch state and trampolines");
        }
    }

    const bool safe_to_teardown_patches = all_patches_disabled && patches_quiesced;

    // 5. Invoke on_unload callbacks ONLY after all hooks are disabled and quiesced.
    if (safe_to_teardown_patches) {
        for (const auto& patch : patches_) {
            const HMODULE prev = patch->installed_module.exchange(nullptr, std::memory_order_acq_rel);
            if (prev != nullptr && patch->on_unload != nullptr) {
                patch->on_unload(prev);
            }
        }
    }

    // 6. Remove hooks and free trampolines ONLY when confirmed disabled and quiesced.
    bool all_hooks_removed = loader_disabled_and_quiesced && safe_to_teardown_patches;
    if (loader_disabled_and_quiesced && target_load_library_ex_w_ != nullptr) {
        const MH_STATUS rm_st = MH_RemoveHook(target_load_library_ex_w_);
        if (IsRemoveOk(rm_st)) {
            target_load_library_ex_w_ = nullptr;
            orig_load_library_ex_w_ = nullptr;
            loader_bridge_module_ = nullptr;
        } else {
            Logger::Logf(LogLevel::Error, "hook",
                         "MH_RemoveHook failed for LoadLibraryExW bridge (status=%d)",
                         static_cast<int>(rm_st));
            all_hooks_removed = false;
        }
    }

    if (safe_to_teardown_patches) {
        auto it = installed_hooks_.begin();
        while (it != installed_hooks_.end()) {
            const MH_STATUS rm_st = MH_RemoveHook(it->target);
            if (IsRemoveOk(rm_st)) {
                it = installed_hooks_.erase(it);
            } else {
                Logger::Logf(LogLevel::Error, "hook",
                             "MH_RemoveHook failed for '%s' at 0x%p (status=%d)",
                             it->label.c_str(), it->target, static_cast<int>(rm_st));
                all_hooks_removed = false;
                ++it;
            }
        }
    }

    // 7. Uninitialize MinHook and release pinned hooked modules ONLY if every hook was cleanly
    //    removed AND no patch reported an incomplete non-MinHook teardown (e.g., WndProc subclass).
    bool clean_teardown = false;
    const bool unload_clean = !unload_teardown_failed_.load(std::memory_order_acquire);
    if (all_hooks_removed && unload_clean && installed_hooks_.empty() &&
        target_load_library_ex_w_ == nullptr) {
        bool mh_uninit_ok = true;
        if (minhook_initialized_) {
            const MH_STATUS uninit_st = MH_Uninitialize();
            if (uninit_st == MH_OK || uninit_st == MH_ERROR_NOT_INITIALIZED) {
                minhook_initialized_ = false;
            } else {
                Logger::Logf(LogLevel::Error, "hook", "MH_Uninitialize failed (status=%d)",
                             static_cast<int>(uninit_st));
                mh_uninit_ok = false;
            }
        }

        if (mh_uninit_ok) {
            for (HMODULE pinned : pinned_modules_) {
                if (pinned != nullptr) {
                    ::FreeLibrary(pinned);
                }
            }
            pinned_modules_.clear();
            clean_teardown = true;
        }
    }

    while (event_ring_lock_.test_and_set(std::memory_order_acquire)) {}
    event_ring_count_ = 0;
    event_ring_overflow_ = false;
    recorded_seq_.store(0, std::memory_order_relaxed);
    processed_seq_.store(0, std::memory_order_relaxed);
    event_ring_lock_.clear(std::memory_order_release);

    if (clean_teardown) {
        patches_.clear();
        ctx_ = PatchContext{};
        return true;
    }

    // Incomplete teardown: permanently pin UtopiaCityBW.dll until process exit so any
    // caller calling FreeLibrary cannot unmap detour code while hooks/trampolines remain alive,
    // and block future re-initialization on top of degraded state.
    MarkTeardownIncompleteLocked();
    Logger::Log(LogLevel::Error, "hook",
                "Shutdown incomplete: retaining UtopiaCityBW module, MinHook trampolines, and pinned modules until process exit");
    return false;
}

bool HookManager::IsInitialized() const noexcept {
    return initialized_.load(std::memory_order_acquire);
}

bool HookManager::IsLdrNotificationRegistered() const noexcept {
    return ldr_cookie_ != nullptr;
}

bool HookManager::HasRequiredPatchFailed() const noexcept {
    return required_patch_failed_.load(std::memory_order_acquire);
}

bool HookManager::IsTeardownIncomplete() const noexcept {
    return teardown_incomplete_.load(std::memory_order_acquire);
}

bool HookManager::HasActiveState() const noexcept {
    return initialized_.load(std::memory_order_acquire) ||
           teardown_incomplete_.load(std::memory_order_acquire) ||
           ldr_cookie_ != nullptr ||
           minhook_initialized_ ||
           target_load_library_ex_w_ != nullptr;
}

void HookManager::ReportIncompleteTeardown(std::string_view reason) noexcept {
    unload_teardown_failed_.store(true, std::memory_order_release);
    Logger::Logf(LogLevel::Error, "hook",
                 "Patch reported incomplete teardown: %.*s",
                 static_cast<int>(reason.size()), reason.data());
    MarkTeardownIncompleteLocked();
}

void HookManager::EnterPatchDetour() noexcept {
    active_patch_detours_.fetch_add(1, std::memory_order_acq_rel);
}

void HookManager::LeavePatchDetour() noexcept {
    active_patch_detours_.fetch_sub(1, std::memory_order_acq_rel);
}

void HookManager::EnterLoaderDetour() noexcept {
    active_loader_detours_.fetch_add(1, std::memory_order_acq_rel);
}

void HookManager::LeaveLoaderDetour() noexcept {
    active_loader_detours_.fetch_sub(1, std::memory_order_acq_rel);
}

uint64_t HookManager::RecordedEventSeq() const noexcept {
    return recorded_seq_.load(std::memory_order_acquire);
}

uint64_t HookManager::ProcessedEventSeq() const noexcept {
    return processed_seq_.load(std::memory_order_acquire);
}

HMODULE HookManager::CallOriginalLoadLibraryExW(LPCWSTR file_name,
                                                HANDLE file_handle,
                                                DWORD flags) const noexcept {
    if (orig_load_library_ex_w_ != nullptr) {
        return orig_load_library_ex_w_(file_name, file_handle, flags);
    }
    return ::LoadLibraryExW(file_name, file_handle, flags);
}

bool HookManager::IsAddressMappedInModule(void* target, HMODULE owner_module) noexcept {
    if (target == nullptr || owner_module == nullptr) {
        return false;
    }
    MEMORY_BASIC_INFORMATION mbi{};
    return VirtualQuery(target, &mbi, sizeof(mbi)) == sizeof(mbi) &&
           mbi.State == MEM_COMMIT &&
           mbi.AllocationBase == owner_module;
}

bool HookManager::GetModuleImageRangeForAddress(const void* addr,
                                                uintptr_t& out_start,
                                                uintptr_t& out_end) noexcept {
    out_start = 0;
    out_end = 0;
    if (addr == nullptr) {
        return false;
    }

    HMODULE mod = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(addr),
                            &mod) ||
        mod == nullptr) {
        return false;
    }

    const auto base = reinterpret_cast<uintptr_t>(mod);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) {
        return false;
    }
    const auto* nt =
        reinterpret_cast<const IMAGE_NT_HEADERS32*>(base + static_cast<size_t>(dos->e_lfanew));
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC ||
        nt->OptionalHeader.SizeOfImage == 0) {
        return false;
    }

    const uintptr_t end = base + static_cast<uintptr_t>(nt->OptionalHeader.SizeOfImage);
    if (end <= base) {
        return false;
    }
    out_start = base;
    out_end = end;
    return true;
}

bool HookManager::AppendCodeRangeForRegion(const void* addr,
                                           std::vector<CodeRange>& out_ranges) noexcept {
    if (addr == nullptr) {
        return true;
    }
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(addr, &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != MEM_COMMIT ||
        mbi.RegionSize == 0) {
        return false;
    }
    const auto start = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
    const uintptr_t end = start + static_cast<uintptr_t>(mbi.RegionSize);
    if (end <= start) {
        return false;
    }
    for (const auto& existing : out_ranges) {
        if (existing.start == start && existing.end == end) {
            return true;
        }
    }
    out_ranges.push_back(CodeRange{start, end});
    return true;
}

bool HookManager::CollectQuiesceRanges(const std::vector<const void*>& trampolines,
                                       std::vector<CodeRange>& out_ranges) noexcept {
    out_ranges.clear();

    // Always cover the ENTIRE image of our own module (UtopiaCityBW.dll / bw_tests.exe),
    // which includes every ILT jump thunk, detour function body, helper (Instance/EnterDetour),
    // and epilogue regardless of incremental linking or compiler codegen layout.
    uintptr_t self_start = 0;
    uintptr_t self_end = 0;
    if (!GetModuleImageRangeForAddress(reinterpret_cast<const void*>(&HookManager::Instance),
                                       self_start,
                                       self_end)) {
        return false;
    }
    out_ranges.push_back(CodeRange{self_start, self_end});

    // Also cover the entire committed memory region of every active MinHook trampoline.
    for (const void* tramp : trampolines) {
        if (!AppendCodeRangeForRegion(tramp, out_ranges)) {
            return false;
        }
    }
    return true;
}

bool HookManager::WaitForDetoursQuiescent(const std::atomic<uint32_t>& counter,
                                          const std::vector<CodeRange>& ranges,
                                          DWORD timeout_ms) noexcept {
    if (ranges.empty()) {
        return false;
    }

    const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(timeout_ms);
    const DWORD pid = GetCurrentProcessId();
    const DWORD self_tid = GetCurrentThreadId();

    for (uint32_t iter = 0;; ++iter) {
        if (counter.load(std::memory_order_acquire) == 0) {
            bool any_thread_in_range = false;
            bool scan_ok = true;

            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (snap == INVALID_HANDLE_VALUE) {
                scan_ok = false;
            } else {
                THREADENTRY32 te{};
                te.dwSize = sizeof(te);
                if (!Thread32First(snap, &te)) {
                    scan_ok = false;
                } else {
                    do {
                        if (te.dwSize >= FIELD_OFFSET(THREADENTRY32, th32OwnerProcessID) + sizeof(DWORD) &&
                            te.th32OwnerProcessID == pid &&
                            te.th32ThreadID != self_tid) {
                            HANDLE h_thread = OpenThread(
                                THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION,
                                FALSE,
                                te.th32ThreadID);
                            if (h_thread == nullptr) {
                                // Only ERROR_INVALID_PARAMETER indicates the thread already exited.
                                if (GetLastError() != ERROR_INVALID_PARAMETER) {
                                    scan_ok = false;
                                    break;
                                }
                            } else {
                                if (SuspendThread(h_thread) == static_cast<DWORD>(-1)) {
                                    DWORD exit_code = 0;
                                    const bool exited =
                                        GetExitCodeThread(h_thread, &exit_code) &&
                                        exit_code != STILL_ACTIVE;
                                    CloseHandle(h_thread);
                                    if (!exited) {
                                        scan_ok = false;
                                        break;
                                    }
                                } else {
                                    CONTEXT ctx{};
                                    ctx.ContextFlags = CONTEXT_CONTROL;
                                    const BOOL got_ctx = GetThreadContext(h_thread, &ctx);
                                    if (got_ctx) {
                                        const uintptr_t ip = static_cast<uintptr_t>(ctx.Eip);
                                        for (const auto& r : ranges) {
                                            if (ip >= r.start && ip < r.end) {
                                                any_thread_in_range = true;
                                                break;
                                            }
                                        }
                                    } else {
                                        scan_ok = false;
                                    }
                                    ResumeThread(h_thread);
                                    CloseHandle(h_thread);
                                    if (!scan_ok || any_thread_in_range) {
                                        break;
                                    }
                                }
                            }
                        }
                        te.dwSize = sizeof(te);
                    } while (Thread32Next(snap, &te));
                }
                CloseHandle(snap);
            }

            if (scan_ok && !any_thread_in_range &&
                counter.load(std::memory_order_acquire) == 0) {
                return true;
            }
        }

        if (GetTickCount64() >= deadline) {
            return false;
        }
        if (iter < 64) {
            SwitchToThread();
        } else {
            Sleep(1);
        }
    }
}

bool HookManager::CreateExportHook(HMODULE module,
                                   const char* export_name,
                                   void* detour,
                                   void** original,
                                   std::string_view hook_label) {
    if (module == nullptr || export_name == nullptr || detour == nullptr) {
        return false;
    }
    FARPROC proc = GetProcAddress(module, export_name);
    if (proc == nullptr) {
        Logger::Logf(LogLevel::Error, "hook",
                     "Export '%s' not found for hook '%.*s'",
                     export_name,
                     static_cast<int>(hook_label.size()), hook_label.data());
        return false;
    }
    return CreateAddressHook(module, reinterpret_cast<void*>(proc), detour, original, hook_label);
}

bool HookManager::CreateAddressHook(HMODULE module,
                                    void* target,
                                    void* detour,
                                    void** original,
                                    std::string_view hook_label) {
    if (module == nullptr || target == nullptr || detour == nullptr) {
        return false;
    }

    void* trampoline = nullptr;
    const MH_STATUS create_st = MH_CreateHook(target, detour, &trampoline);
    if (create_st != MH_OK) {
        Logger::Logf(LogLevel::Error, "hook",
                     "MH_CreateHook failed for '%.*s' at 0x%p (status=%d)",
                     static_cast<int>(hook_label.size()), hook_label.data(),
                     target, static_cast<int>(create_st));
        return false;
    }
    if (original != nullptr) {
        *original = trampoline;
    }

    const MH_STATUS queue_st = MH_QueueEnableHook(target);
    if (queue_st != MH_OK) {
        Logger::Logf(LogLevel::Error, "hook",
                     "MH_QueueEnableHook failed for '%.*s' at 0x%p (status=%d)",
                     static_cast<int>(hook_label.size()), hook_label.data(),
                     target, static_cast<int>(queue_st));
        MH_RemoveHook(target);
        if (original != nullptr) {
            *original = nullptr;
        }
        return false;
    }

    // Caller holds lifecycle_mutex_ during InstallPatchesForModuleLocked.
    installed_hooks_.push_back(
        InstalledHook{module, target, detour, trampoline, std::string(hook_label)});
    Logger::Logf(LogLevel::Info, "hook", "Queued hook '%.*s' at 0x%p",
                 static_cast<int>(hook_label.size()), hook_label.data(), target);
    return true;
}

bool HookManager::CreateSignatureHook(HMODULE module,
                                      const HookSignature& sig,
                                      void* detour,
                                      void** original) {
    const auto pattern = AoBPattern::Parse(sig.pattern);
    if (!pattern.has_value()) {
        Logger::Logf(LogLevel::Error, "hook", "Invalid AoB pattern for signature '%s'", sig.name);
        return false;
    }
    const auto addr = FindUniqueInModule(module, *pattern);
    if (!addr.has_value()) {
        Logger::Logf(LogLevel::Error, "hook",
                     "Signature '%s' did not match uniquely in %s",
                     sig.name, sig.module_name);
        return false;
    }
    return CreateAddressHook(module, reinterpret_cast<void*>(*addr), detour, original, sig.name);
}

void HookManager::RetainModulePinLocked(HMODULE pinned_module) {
    if (pinned_module == nullptr) {
        return;
    }
    const bool already_pinned =
        std::find(pinned_modules_.begin(), pinned_modules_.end(), pinned_module) !=
        pinned_modules_.end();
    if (!already_pinned) {
        pinned_modules_.push_back(pinned_module);
    } else {
        // Already hold a pin for this HMODULE; release the extra temporary reference.
        ::FreeLibrary(pinned_module);
    }
}

bool HookManager::RollbackHooksRangeLocked(size_t hooks_before,
                                           const std::vector<RegisteredPatch*>& activated_patches,
                                           HMODULE module,
                                           bool hooks_were_applied) {
    if (hooks_were_applied) {
        // 1. Disable any hooks in [hooks_before .. end) that MH_ApplyQueued may have partially enabled.
        bool all_disabled = true;
        std::vector<const void*> trampolines;
        for (size_t i = hooks_before; i < installed_hooks_.size(); ++i) {
            const auto& hk = installed_hooks_[i];
            if (hk.trampoline != nullptr) {
                trampolines.push_back(hk.trampoline);
            }
            if (IsAddressMappedInModule(hk.target, hk.owner_module)) {
                const MH_STATUS st = MH_DisableHook(hk.target);
                if (!IsDisableOk(st)) {
                    Logger::Logf(LogLevel::Error, "hook",
                                 "Rollback MH_DisableHook failed for '%s' (status=%d)",
                                 hk.label.c_str(), static_cast<int>(st));
                    all_disabled = false;
                }
            } else {
                all_disabled = false;
            }
        }

        // 2. Verify zero sibling threads remain in detours, our module image, or trampolines.
        std::vector<CodeRange> ranges;
        const bool ranges_ok = CollectQuiesceRanges(trampolines, ranges);
        const bool quiesced =
            ranges_ok &&
            WaitForDetoursQuiescent(active_patch_detours_, ranges, kQuiesceTimeoutMs);
        if (!all_disabled || !quiesced) {
            MarkTeardownIncompleteLocked();
            Logger::Log(LogLevel::Error, "hook",
                        "Rollback could not quiesce all hooks; keeping module, state, and trampolines intact");
            return false;
        }
    }

    // 3. Reset patch state and invoke on_unload for every patch in this rolled-back batch.
    for (RegisteredPatch* patch : activated_patches) {
        patch->installed_module.store(nullptr, std::memory_order_release);
        if (patch->on_unload != nullptr) {
            patch->on_unload(module);
        }
    }

    // 4. Remove hooks and free trampolines.
    bool all_removed = !unload_teardown_failed_.load(std::memory_order_acquire);
    for (size_t i = hooks_before; i < installed_hooks_.size(); ++i) {
        if (IsAddressMappedInModule(installed_hooks_[i].target, installed_hooks_[i].owner_module)) {
            const MH_STATUS rm_st = MH_RemoveHook(installed_hooks_[i].target);
            if (!IsRemoveOk(rm_st)) {
                Logger::Logf(LogLevel::Error, "hook",
                             "Rollback MH_RemoveHook failed for '%s' (status=%d)",
                             installed_hooks_[i].label.c_str(), static_cast<int>(rm_st));
                all_removed = false;
            }
        }
    }
    if (all_removed) {
        installed_hooks_.resize(hooks_before);
    } else {
        MarkTeardownIncompleteLocked();
    }
    return all_removed;
}

bool HookManager::InstallPatchesForModuleLocked(std::wstring_view base_dll_name,
                                                HMODULE pinned_module,
                                                bool& out_retain_pin) {
    out_retain_pin = false;
    if (!initialized_.load(std::memory_order_acquire) || pinned_module == nullptr ||
        base_dll_name.empty()) {
        return true;
    }

    const bool watched = IsWatchedEngineDll(base_dll_name);
    bool any_matched = false;
    bool all_required_ok = true;

    std::vector<RegisteredPatch*> batch_patches;
    const size_t batch_hooks_before = installed_hooks_.size();

    for (const auto& patch_ptr : patches_) {
        RegisteredPatch* patch = patch_ptr.get();
        if (!DllNamesEqual(patch->module_name, base_dll_name)) {
            continue;
        }
        any_matched = true;

        HMODULE expected = nullptr;
        if (!patch->installed_module.compare_exchange_strong(
                expected, pinned_module, std::memory_order_acq_rel)) {
            continue;
        }

        const size_t patch_hooks_before = installed_hooks_.size();
        Logger::Logf(LogLevel::Info, "hook",
                     "Installing patch '%s' on %s (base=0x%p)",
                     patch->patch_name.c_str(),
                     patch->module_name.c_str(),
                     static_cast<void*>(pinned_module));

        const bool ok = patch->on_load(pinned_module, ctx_);
        if (ok) {
            batch_patches.push_back(patch);
        } else {
            const std::vector<RegisteredPatch*> single_patch{patch};
            const bool rolled_back = RollbackHooksRangeLocked(
                patch_hooks_before, single_patch, pinned_module, /*hooks_were_applied=*/false);
            if (!rolled_back) {
                out_retain_pin = true;
            }

            Logger::Logf(LogLevel::Error, "hook",
                         "Patch '%s' failed to install on %s (required=%d)",
                         patch->patch_name.c_str(),
                         patch->module_name.c_str(),
                         patch->required ? 1 : 0);

            if (patch->required) {
                all_required_ok = false;
                required_patch_failed_.store(true, std::memory_order_release);
            }
        }
    }

    if (!all_required_ok) {
        if (!RollbackHooksRangeLocked(
                batch_hooks_before, batch_patches, pinned_module, /*hooks_were_applied=*/false)) {
            out_retain_pin = true;
        }
        return false;
    }

    if (installed_hooks_.size() > batch_hooks_before) {
        const MH_STATUS apply_st = MH_ApplyQueued();
        if (apply_st != MH_OK) {
            Logger::Logf(LogLevel::Error, "hook",
                         "MH_ApplyQueued failed for module (status=%d); rolling back %zu hook(s)",
                         static_cast<int>(apply_st),
                         installed_hooks_.size() - batch_hooks_before);

            const bool batch_has_required = std::any_of(
                batch_patches.begin(), batch_patches.end(),
                [](const RegisteredPatch* p) { return p->required; });

            if (!RollbackHooksRangeLocked(
                    batch_hooks_before, batch_patches, pinned_module, /*hooks_were_applied=*/true)) {
                out_retain_pin = true;
            }

            if (batch_has_required) {
                required_patch_failed_.store(true, std::memory_order_release);
                return false;
            }
            return true;
        }
    } else if (watched && !any_matched) {
        const std::string dll_ascii = WideToAsciiLossy(base_dll_name);
        Logger::Logf(LogLevel::Info, "hook",
                     "Observed engine DLL load: %s (base=0x%p, no patches registered)",
                     dll_ascii.c_str(), static_cast<void*>(pinned_module));
    }

    // Pin any module with active patches/hooks until Shutdown() cleanly tears them down,
    // preventing cascading FreeLibrary dependency unloads from unmapping hooked code.
    if (!batch_patches.empty() || installed_hooks_.size() > batch_hooks_before) {
        out_retain_pin = true;
    }

    return true;
}

bool HookManager::FlushPendingEventsUpTo(uint64_t target_seq) {
    if (!initialized_.load(std::memory_order_acquire)) {
        return !required_patch_failed_.load(std::memory_order_acquire);
    }

    // Avoid self-deadlock if on_load/on_unload triggers a nested LoadLibrary on the same thread;
    // the outer FlushPendingEventsUpTo loop will drain and process those events before releasing.
    if (g_holding_lifecycle_mutex) {
        return !required_patch_failed_.load(std::memory_order_acquire);
    }

    // Acquire lifecycle_mutex_ BEFORE draining event_ring_ so that if Thread B already drained
    // a module-load event, Thread A blocks here until Thread B finishes activating all hooks
    // and advances processed_seq_ >= target_seq.
    ScopedLifecycleLock lock(lifecycle_mutex_);
    if (!initialized_.load(std::memory_order_acquire)) {
        return !required_patch_failed_.load(std::memory_order_acquire);
    }

    bool overall_ok = true;
    std::array<PendingDllEvent, kEventRingCapacity> batch{};

    for (;;) {
        uint64_t batch_max_seq = 0;
        bool overflowed = false;
        const size_t count = DrainPendingEvents(batch, batch_max_seq, overflowed);
        if (count == 0 && !overflowed) {
            break;
        }

        for (size_t i = 0; i < count; ++i) {
            const auto& ev = batch[i];
            const std::wstring_view ev_name(ev.base_name, ev.name_len);

            if (ev.is_load) {
                HMODULE pinned = nullptr;
                if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                                       reinterpret_cast<LPCWSTR>(ev.module),
                                       &pinned) &&
                    pinned == ev.module) {
                    const std::wstring actual_name = GetModuleBaseNameWide(pinned);
                    const std::wstring_view effective_name =
                        actual_name.empty() ? ev_name : std::wstring_view(actual_name);
                    bool retain_pin = false;
                    if (!InstallPatchesForModuleLocked(effective_name, pinned, retain_pin)) {
                        overall_ok = false;
                    }
                    if (retain_pin) {
                        RetainModulePinLocked(pinned);
                    } else {
                        ::FreeLibrary(pinned);
                    }
                }
            }
        }

        if (overflowed) {
            Logger::Log(LogLevel::Warn, "hook",
                        "LdrDllNotification event ring overflowed; rescanning registered modules");
            if (!DispatchAlreadyLoadedModulesLocked()) {
                overall_ok = false;
            }
        }

        if (batch_max_seq > processed_seq_.load(std::memory_order_relaxed)) {
            processed_seq_.store(batch_max_seq, std::memory_order_release);
        }
    }

    (void)target_seq;
    return overall_ok && !required_patch_failed_.load(std::memory_order_acquire);
}

bool HookManager::DispatchAlreadyLoadedModulesLocked() {
    std::vector<std::string> checked;
    bool all_ok = true;

    for (const auto& patch : patches_) {
        const bool seen = std::any_of(
            checked.begin(), checked.end(),
            [&](const std::string& m) { return DllNamesEqual(m, patch->module_name); });
        if (seen) {
            continue;
        }
        checked.push_back(patch->module_name);

        const std::wstring wide_name = AsciiToWide(patch->module_name);
        HMODULE pinned = nullptr;
        if (GetModuleHandleExW(0, wide_name.c_str(), &pinned) && pinned != nullptr) {
            bool retain_pin = false;
            if (!InstallPatchesForModuleLocked(wide_name, pinned, retain_pin)) {
                all_ok = false;
            }
            if (retain_pin) {
                RetainModulePinLocked(pinned);
            } else {
                ::FreeLibrary(pinned);
            }
            if (!all_ok) {
                return false;
            }
        }
    }

    return all_ok;
}

bool HookManager::IsWatchedEngineDll(std::wstring_view base_dll_name) noexcept {
    for (const std::string_view watched : kWatchedEngineDlls) {
        if (DllNamesEqual(watched, base_dll_name)) {
            return true;
        }
    }
    return false;
}

bool HookManager::IsRelevantDllNoAlloc(std::wstring_view base_dll_name) const noexcept {
    if (IsWatchedEngineDll(base_dll_name)) {
        return true;
    }
    for (const auto& patch : patches_) {
        if (DllNamesEqual(patch->module_name, base_dll_name)) {
            return true;
        }
    }
    return false;
}

void HookManager::RecordLdrEventNoAlloc(bool is_load,
                                        HMODULE module,
                                        std::wstring_view base_dll_name) noexcept {
    // Strictly loader-lock-safe: no heap allocation, no CRT I/O, no Win32 API calls.
    while (event_ring_lock_.test_and_set(std::memory_order_acquire)) {}

    const uint64_t next_seq = recorded_seq_.load(std::memory_order_relaxed) + 1;
    if (event_ring_count_ < kEventRingCapacity) {
        PendingDllEvent& slot = event_ring_[event_ring_count_++];
        slot.seq = next_seq;
        slot.is_load = is_load;
        slot.module = module;
        const size_t copy_len = std::min<size_t>(base_dll_name.size(), kMaxDllNameChars - 1);
        slot.name_len = copy_len;
        for (size_t i = 0; i < copy_len; ++i) {
            slot.base_name[i] = base_dll_name[i];
        }
        slot.base_name[copy_len] = L'\0';
    } else {
        event_ring_overflow_ = true;
    }
    recorded_seq_.store(next_seq, std::memory_order_release);

    event_ring_lock_.clear(std::memory_order_release);
}

size_t HookManager::DrainPendingEvents(std::array<PendingDllEvent, kEventRingCapacity>& out_batch,
                                       uint64_t& out_max_seq,
                                       bool& out_overflowed) noexcept {
    size_t count = 0;
    out_max_seq = 0;
    out_overflowed = false;

    while (event_ring_lock_.test_and_set(std::memory_order_acquire)) {}
    count = event_ring_count_;
    for (size_t i = 0; i < count; ++i) {
        out_batch[i] = event_ring_[i];
    }
    event_ring_count_ = 0;
    out_overflowed = event_ring_overflow_;
    event_ring_overflow_ = false;
    out_max_seq = recorded_seq_.load(std::memory_order_relaxed);
    event_ring_lock_.clear(std::memory_order_release);

    return count;
}

std::string HookManager::WideToAsciiLossy(std::wstring_view ws) {
    std::string out;
    out.reserve(ws.size());
    for (wchar_t wc : ws) {
        out.push_back((wc >= 0x20 && wc <= 0x7E) ? static_cast<char>(wc) : '?');
    }
    return out;
}

void CALLBACK HookManager::LdrDllNotificationCallback(ULONG notification_reason,
                                                      const void* notification_data,
                                                      PVOID context) {
    // Runs under the OS loader lock: NEVER log, allocate, acquire std::mutex,
    // call GetProcAddress, or call MinHook here. Only record relevant module events
    // into our preallocated fixed-size ring buffer.
    auto* mgr = static_cast<HookManager*>(context);
    if (mgr == nullptr || notification_data == nullptr ||
        !mgr->ldr_active_.load(std::memory_order_acquire)) {
        return;
    }

    const auto* data = static_cast<const BwLdrDllNotificationModuleData*>(notification_data);
    if (data->BaseDllName == nullptr || data->BaseDllName->Buffer == nullptr ||
        data->BaseDllName->Length == 0 || data->DllBase == nullptr) {
        return;
    }

    const std::wstring_view base_name(
        data->BaseDllName->Buffer,
        static_cast<size_t>(data->BaseDllName->Length / sizeof(wchar_t)));

    if (!mgr->IsRelevantDllNoAlloc(base_name)) {
        return;
    }

    const HMODULE mod = static_cast<HMODULE>(data->DllBase);
    if (notification_reason == kLdrDllNotificationReasonLoaded) {
        mgr->RecordLdrEventNoAlloc(true, mod, base_name);
    }
}

HMODULE WINAPI HookManager::DetourLoadLibraryExW(LPCWSTR lpLibFileName,
                                                 HANDLE hFile,
                                                 DWORD dwFlags) {
    auto& mgr = HookManager::Instance();
    ScopedLoaderDetourGuard guard(mgr);
    const HMODULE result = mgr.CallOriginalLoadLibraryExW(lpLibFileName, hFile, dwFlags);
    const uint64_t target_seq = mgr.RecordedEventSeq();
    if (mgr.ProcessedEventSeq() < target_seq) {
        mgr.FlushPendingEventsUpTo(target_seq);
    }
    return result;
}

} // namespace bw
