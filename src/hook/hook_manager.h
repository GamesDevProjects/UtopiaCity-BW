#pragma once

#include "common/bw_game_env.h"
#include "common/bw_settings.h"
#include "common/bw_signatures.h"

#include <windows.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace bw {

// Case-insensitive ASCII comparison for Windows DLL base names (e.g. "TMRtl.dll" vs L"tmrtl.dll").
bool DllNamesEqual(std::string_view ascii_name, std::wstring_view wide_name);
bool DllNamesEqual(std::string_view a, std::string_view b);

class HookManager;

struct PatchContext {
    Settings settings{};
    GameEdition edition = GameEdition::Unknown;
    std::filesystem::path game_root;
    std::filesystem::path bin_dir;
    HookManager* hooks = nullptr;
};

using ModulePatchInstallFn = bool (*)(HMODULE module, const PatchContext& ctx);
using ModulePatchPreDisableFn = void (*)(HMODULE module);
using ModulePatchUnloadFn = void (*)(HMODULE module);

// RAII guard placed at the top of every patch detour function so HookManager can drain
// all in-flight detour calls before invoking on_unload() or freeing MinHook trampolines.
class ScopedPatchDetourGuard {
public:
    explicit ScopedPatchDetourGuard(HookManager& mgr) noexcept;
    ~ScopedPatchDetourGuard() noexcept;

    ScopedPatchDetourGuard(const ScopedPatchDetourGuard&) = delete;
    ScopedPatchDetourGuard& operator=(const ScopedPatchDetourGuard&) = delete;

private:
    HookManager& mgr_;
};

class HookManager {
public:
    static HookManager& Instance();

    HookManager(const HookManager&) = delete;
    HookManager& operator=(const HookManager&) = delete;

    // Registers a patch installer for a specific engine DLL (e.g. "TMRtl.dll", "TMD3DGil.dll").
    // Must be called before Initialize() registers LdrRegisterDllNotification so the patch
    // registry remains immutable during loader notifications.
    // When `required` is true (default), failure on an already-loaded module fails Initialize()
    // with full rollback, and failure on a dynamically loaded module rolls back and sets
    // HasRequiredPatchFailed().
    // Optional `on_pre_disable` is invoked in Shutdown() and rollback BEFORE MH_DisableHook
    // and WaitForDetoursQuiescent so patches owning worker threads can stop and join them
    // cleanly while detours are still active.
    bool RegisterModulePatch(std::string_view patch_name,
                             std::string_view module_name,
                             ModulePatchInstallFn on_load,
                             ModulePatchUnloadFn on_unload = nullptr,
                             bool required = true,
                             ModulePatchPreDisableFn on_pre_disable = nullptr);

    // Initializes MinHook, installs the LoadLibraryExW exit bridge hook, registers
    // loader-lock-safe LdrRegisterDllNotification, and synchronously dispatches any
    // already-loaded target DLLs while pinning hooked modules via GetModuleHandleExW.
    // Rolls back and returns false if any required initialization or patch step fails.
    bool Initialize(const PatchContext& ctx);

    // Unregisters LdrRegisterDllNotification, disables hooks (checking MH_STATUS), verifies
    // zero threads remain in active detours, the hook module image, or MinHook trampolines,
    // invokes on_unload callbacks, frees trampolines, uninitializes MinHook, and releases
    // pinned module references.
    // Returns true on complete teardown. Returns false if any hook could not be cleanly disabled,
    // quiesced, or removed: in that case, UtopiaCityBW.dll is permanently pinned until process
    // exit, trampolines/game module pins are preserved, and re-initialization is refused.
    bool Shutdown();

    bool IsInitialized() const noexcept;
    bool IsLdrNotificationRegistered() const noexcept;
    bool HasRequiredPatchFailed() const noexcept;
    bool IsTeardownIncomplete() const noexcept;
    bool HasActiveState() const noexcept;
    const PatchContext& Context() const noexcept { return ctx_; }

    // Called by a patch's on_unload callback when non-MinHook state (e.g., an HWND WndProc
    // subclass still referenced in an outer chain or in-flight call) cannot be confirmed
    // cleanly detached. Causes Shutdown() to pin the module and return false.
    void ReportIncompleteTeardown(std::string_view reason) noexcept;

    // Resolves an exported C++ symbol via GetProcAddress and queues a MinHook detour.
    // Activation is performed atomically by HookManager after all patches for a module queue.
    bool CreateExportHook(HMODULE module,
                          const char* export_name,
                          void* detour,
                          void** original,
                          std::string_view hook_label);

    // Queues a MinHook detour at a resolved target address inside `module`.
    // When `defer_disable` is true, Shutdown() and rollback disable and quiesce all
    // non-deferred hooks first before disabling this hook (used e.g. to keep a non-blocking
    // callback detour active until every caller detour that can trigger it has quiesced).
    bool CreateAddressHook(HMODULE module,
                           void* target,
                           void* detour,
                           void** original,
                           std::string_view hook_label,
                           bool defer_disable = false);

    // Resolves a unique ASLR-safe AoB signature inside `module` and queues a MinHook detour.
    bool CreateSignatureHook(HMODULE module,
                             const HookSignature& sig,
                             void* detour,
                             void** original,
                             bool defer_disable = false);

    // Synchronously drains and processes all recorded LDR events up to at least `target_seq`
    // outside the OS loader lock. Guarantees every thread returning from LoadLibrary observes
    // all hooks for loaded modules already active before using the module.
    bool FlushPendingEventsUpTo(uint64_t target_seq);

    // HookManager internal lifecycle helpers used by loader bridge detour and RAII guards.
    void EnterPatchDetour() noexcept;
    void LeavePatchDetour() noexcept;
    void EnterLoaderDetour() noexcept;
    void LeaveLoaderDetour() noexcept;
    uint64_t RecordedEventSeq() const noexcept;
    uint64_t ProcessedEventSeq() const noexcept;
    HMODULE CallOriginalLoadLibraryExW(LPCWSTR file_name, HANDLE file_handle, DWORD flags) const noexcept;

    // Returns [base, base + SizeOfImage) of the PE32 module containing `addr`.
    static bool GetModuleImageRangeForAddress(const void* addr,
                                              uintptr_t& out_start,
                                              uintptr_t& out_end) noexcept;

private:
    friend class ScopedPatchDetourGuard;

    HookManager() = default;
    ~HookManager() = default;

    static constexpr size_t kMaxDllNameChars = 64;
    static constexpr size_t kEventRingCapacity = 64;
    static constexpr DWORD kQuiesceTimeoutMs = 2000;

    struct PendingDllEvent {
        uint64_t seq = 0;
        bool is_load = false;
        HMODULE module = nullptr;
        size_t name_len = 0;
        wchar_t base_name[kMaxDllNameChars]{};
    };

    struct RegisteredPatch {
        std::string patch_name;
        std::string module_name;
        ModulePatchInstallFn on_load = nullptr;
        ModulePatchUnloadFn on_unload = nullptr;
        ModulePatchPreDisableFn on_pre_disable = nullptr;
        bool required = true;
        std::atomic<HMODULE> installed_module{nullptr};
        std::atomic<bool> pre_disabled{false};

        RegisteredPatch(std::string name,
                        std::string mod,
                        ModulePatchInstallFn load_fn,
                        ModulePatchUnloadFn unload_fn,
                        bool is_required,
                        ModulePatchPreDisableFn pre_disable_fn)
            : patch_name(std::move(name)),
              module_name(std::move(mod)),
              on_load(load_fn),
              on_unload(unload_fn),
              on_pre_disable(pre_disable_fn),
              required(is_required) {}

        RegisteredPatch(const RegisteredPatch&) = delete;
        RegisteredPatch& operator=(const RegisteredPatch&) = delete;
    };

    struct InstalledHook {
        HMODULE owner_module = nullptr;
        void* target = nullptr;
        void* detour = nullptr;
        void* trampoline = nullptr;
        std::string label;
        bool defer_disable = false;
    };

    struct CodeRange {
        uintptr_t start = 0;
        uintptr_t end = 0;
    };

    using LoadLibraryExWFn = HMODULE(WINAPI*)(LPCWSTR, HANDLE, DWORD);

    static void CALLBACK LdrDllNotificationCallback(ULONG notification_reason,
                                                    const void* notification_data,
                                                    PVOID context);
    static HMODULE WINAPI DetourLoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags);

    static bool IsWatchedEngineDll(std::wstring_view base_dll_name) noexcept;
    static std::string WideToAsciiLossy(std::wstring_view ws);
    static bool IsAddressMappedInModule(void* target, HMODULE owner_module) noexcept;
    static bool AppendCodeRangeForRegion(const void* addr, std::vector<CodeRange>& out_ranges) noexcept;
    static bool CollectQuiesceRanges(const std::vector<const void*>& trampolines,
                                     std::vector<CodeRange>& out_ranges) noexcept;
    static bool WaitForDetoursQuiescent(const std::atomic<uint32_t>& counter,
                                        const std::vector<CodeRange>& ranges,
                                        DWORD timeout_ms) noexcept;

    bool IsRelevantDllNoAlloc(std::wstring_view base_dll_name) const noexcept;
    void RecordLdrEventNoAlloc(bool is_load, HMODULE module, std::wstring_view base_dll_name) noexcept;
    size_t DrainPendingEvents(std::array<PendingDllEvent, kEventRingCapacity>& out_batch,
                              uint64_t& out_max_seq,
                              bool& out_overflowed) noexcept;

    void MarkTeardownIncompleteLocked() noexcept;
    bool InstallLoaderBridgeHook();
    bool InstallPatchesForModuleLocked(std::wstring_view base_dll_name,
                                       HMODULE pinned_module,
                                       bool& out_retain_pin);
    void RetainModulePinLocked(HMODULE pinned_module);
    bool RollbackHooksRangeLocked(size_t hooks_before,
                                  const std::vector<RegisteredPatch*>& activated_patches,
                                  HMODULE module,
                                  bool hooks_were_applied);
    bool DispatchAlreadyLoadedModulesLocked();

    PatchContext ctx_{};
    std::atomic<bool> initialized_{false};
    std::atomic<bool> ldr_active_{false};
    std::atomic<bool> required_patch_failed_{false};
    std::atomic<bool> teardown_incomplete_{false};
    std::atomic<bool> unload_teardown_failed_{false};
    std::atomic<bool> self_module_pinned_{false};
    bool minhook_initialized_ = false;
    PVOID ldr_cookie_ = nullptr;

    // Loader-exit bridge hook (kernelbase.dll / kernel32.dll LoadLibraryExW).
    HMODULE loader_bridge_module_ = nullptr;
    void* target_load_library_ex_w_ = nullptr;
    LoadLibraryExWFn orig_load_library_ex_w_ = nullptr;

    // In-flight detour counters drained strictly AFTER MH_DisableHook and BEFORE on_unload / MH_RemoveHook.
    std::atomic<uint32_t> active_patch_detours_{0};
    std::atomic<uint32_t> active_loader_detours_{0};

    // Strict leaf spinlock guarding ONLY fixed-size event_ring_ and sequence counters (safe under OS loader lock).
    mutable std::atomic_flag event_ring_lock_ = ATOMIC_FLAG_INIT;
    std::array<PendingDllEvent, kEventRingCapacity> event_ring_{};
    size_t event_ring_count_ = 0;
    bool event_ring_overflow_ = false;
    std::atomic<uint64_t> recorded_seq_{0};
    std::atomic<uint64_t> processed_seq_{0};

    // Immutable between Initialize() and Shutdown() so LdrDllNotificationCallback reads it lock-free.
    std::vector<std::unique_ptr<RegisteredPatch>> patches_;

    // Serializes all outside-loader-lock lifecycle transitions (drain, install, rollback, shutdown).
    // NEVER acquired inside LdrDllNotificationCallback or inside any patch detour.
    std::mutex lifecycle_mutex_;
    std::vector<InstalledHook> installed_hooks_;
    // Extra GetModuleHandleExW references pinning every module with active patches/hooks so
    // cascading FreeLibrary cannot unmap a hooked DLL before safe Shutdown().
    std::vector<HMODULE> pinned_modules_;
};

} // namespace bw
