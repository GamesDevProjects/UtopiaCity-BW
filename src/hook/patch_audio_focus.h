#pragma once

#include "common/bw_settings.h"
#include "common/bw_signatures.h"
#include "hook/hook_manager.h"
#include "hook/tmrtl_api.h"

#include <windows.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string_view>
#include <thread>

namespace bw {

// DirectSound8 cooperative level constants (no DirectX SDK header required).
inline constexpr uint32_t kDssclNormal = 1u;
inline constexpr uint32_t kDssclPriority = 2u;
inline constexpr uint32_t kDssclExclusive = 3u;
inline constexpr uint32_t kDssclWritePrimary = 4u;

// Engine CVar defaults & Stage 1 REQ-7 target values.
inline constexpr int32_t kInactiveSleepTimeMs = 20;
inline constexpr float kEngineDefaultMouseSensitivity = 8.0f;

// Exported C++ symbols resolved via GetProcAddress (identical in Steam EN 2006 & Steam RU 2005).
inline constexpr const char* kExportKernelLoadState =
    "?LoadState@KernelSystem@kernel@@QAEXXZ";
inline constexpr const char* kExportInitializeShooterEngine =
    "?InitializeShooterEngine@eg@@YAXABVtmstring@com@@0_N@Z";

// Exact Win32 x86 __cdecl ABI of TMShooter.dll!eg::InitializeShooterEngine
// (0x6902df10 in EN & RU; exported via ILT jump thunk as kExportInitializeShooterEngine).
using InitializeShooterEngineFn = void(__cdecl*)(const void* arg0_tmstring,
                                                 const void* arg1_tmstring,
                                                 bool arg2_flag);

// Verified ASLR-safe dual-depot AoB signatures (1 exact hit in Steam EN 2006 & Steam RU 2005,
// zero unmasked PE32 relocations).

// TMD3DGil device constructor (sole caller of CreateGameWindow; avoids double-hooking
// CreateGameWindow which is already owned by patch_display_mode).
// __thiscall void*(void* self, u32 p1..p7), RET 0x1C; HWND is at self + 0x34.
inline constexpr HookSignature kSigGilDevCtor = {
    "AudioFocus_GilDevCtor",
    "TMD3DGil.dll",
    "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 "
    "25 00 00 00 00 51 53 55 8B E9 56 57 89 6C 24 10 "
    "C7 45 00 ?? ?? ?? ?? C7 45 04 01 00 00 00 8B 44",
    0x610b5210u,
    0x610b5db0u
};

// TMSound player factory: __cdecl void*(int use_directsound), RET 0.
// use_directsound == 1 instantiates DirectSound8 player; 0 instantiates <Null player>
// (real-time cursor simulation keeping Lift_Cabin.lua OnFinish callbacks alive).
inline constexpr HookSignature kSigTmSoundCreatePlayer = {
    "AudioFocus_TmSoundCreatePlayer",
    "TMSound.dll",
    "55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 "
    "50 64 89 25 00 00 00 00 83 EC 08 8B 45 08 48 53 "
    "56 57 89 65 F0 C7 45 FC 00 00 00 00 75 72 68 8C "
    "00 00 00",
    0x6140c500u,
    0x6140c500u
};

// TMSound DirectSound8 creation & SetCooperativeLevel(..., DSSCL_EXCLUSIVE) helper.
// __thiscall void(void* self), RET 0; HWND at self + 0x04, IDirectSound8* at self + 0x08.
inline constexpr HookSignature kSigTmSoundDs8Init = {
    "AudioFocus_Ds8Init",
    "TMSound.dll",
    "83 EC 0C 56 57 8B F1 6A 00 8D 7E 08 57 6A 00 E8 "
    "?? ?? ?? ?? 85 C0 7C 14 8B 56 04 8B 07 8B 08 6A "
    "03 52 50 FF 51 18",
    0x614038e0u,
    0x614038e0u
};

// TMGui InputManager::SetFocus(TMInputUser* user), __thiscall void(void*, void*), RET 0x04.
inline constexpr HookSignature kSigTmGuiSetFocus = {
    "AudioFocus_TmGuiSetFocus",
    "TMGui.dll",
    "51 53 8B D9 8B 83 D8 04 00 00 57 8B 7C 24 10 3B "
    "C7 89 5C 24 08 0F 84 BF 00 00 00 A1 ?? ?? ?? ?? "
    "85 C0 0F 84 88 00 00 00 85 FF 55 56 74 56",
    0x62c37be0u,
    0x62c37be0u
};

// TMGui DirectInput SetCooperativeLevel applier (reads in_exclusiveMode), RET 0x04.
inline constexpr HookSignature kSigTmGuiExclusiveMode = {
    "AudioFocus_TmGuiExclusiveMode",
    "TMGui.dll",
    "8A 44 24 04 84 C0 56 8B F1 75 13 B9 ?? ?? ?? ?? "
    "FF 15 ?? ?? ?? ?? 84 C0 0F 84 9A 00 00 00 8B 46 "
    "0C 8B 08 53 57 50 FF 51 20",
    0x62c3a550u,
    0x62c3a550u
};

// TMShooter linked copy of InputManager::SetFocus(TMInputUser* user), RET 0x04.
inline constexpr HookSignature kSigTmShooterSetFocus = {
    "AudioFocus_TmShooterSetFocus",
    "TMShooter.dll",
    "51 53 8B D9 8B 83 D8 04 00 00 57 8B 7C 24 10 3B "
    "C7 89 5C 24 08 0F 84 BF 00 00 00 A1 ?? ?? ?? ?? "
    "85 C0 0F 84 88 00 00 00 85 FF 55 56 74 56",
    0x6916fd90u,
    0x6916fca0u
};

// TMShooter linked copy of DirectInput SetCooperativeLevel applier (reads in_exclusiveMode), RET 0x04.
inline constexpr HookSignature kSigTmShooterExclusiveMode = {
    "AudioFocus_TmShooterExclusiveMode",
    "TMShooter.dll",
    "8A 44 24 04 84 C0 56 8B F1 75 13 B9 ?? ?? ?? ?? "
    "FF 15 ?? ?? ?? ?? 84 C0 0F 84 9A 00 00 00 8B 46 "
    "0C 8B 08 53 57 50 FF 51 20",
    0x691726d0u,
    0x691725e0u
};

struct FocusState {
    bool window_active = true;
    bool app_active = true;
    bool keyboard_focused = true;
    bool minimized = false;

    constexpr bool IsFocused() const noexcept {
        return window_active && app_active && !minimized;
    }

    constexpr bool HasFullInputFocus() const noexcept {
        return IsFocused() && keyboard_focused;
    }

    constexpr bool operator==(const FocusState&) const noexcept = default;
};

enum class InputFocusOwner {
    None,
    Gameplay,
    MenuOrUi
};

enum class WasapiSyncStatus {
    NotStarted,
    Applied,         // At least one render endpoint had SetMute succeed with zero errors
    NoAudioEndpoint, // COM initialized, but zero active render endpoints were present
    Failed,          // Worker/COM initialization failed or ISimpleAudioVolume::SetMute failed
    TimedOut         // Initial or explicit wait expired before worker finished applying mute
};

enum class EndpointRoleBindResult {
    Bound,
    DuplicateDevice,
    NotFound,
    Failed
};

// Matches Win32 E_NOTFOUND (HRESULT_FROM_WIN32(ERROR_NOT_FOUND) == 0x80070490).
inline constexpr long kHresultEndpointNotFound = static_cast<long>(0x80070490UL);

std::string_view ToString(WasapiSyncStatus status) noexcept;

// Classifies IMMDeviceEnumerator::GetDefaultAudioEndpoint + IMMDevice::Activate outcomes.
// Only E_NOTFOUND represents an absent render endpoint; any other error (including Activate
// failure on a present device) is classified as Failed so muted mode never mistakes it for NoAudioEndpoint.
EndpointRoleBindResult ClassifyEndpointRoleBind(long hr_get_default_endpoint,
                                                bool has_device,
                                                bool is_duplicate_device,
                                                long hr_activate_session_mgr,
                                                bool has_session_mgr) noexcept;

// Resolves overall ApplyMute status across bound endpoints and role-binding errors.
// Any role_bind_failures > 0 yields Failed (never NoAudioEndpoint and never false Applied).
WasapiSyncStatus ResolveWasapiApplyMuteStatus(size_t bound_endpoints,
                                              size_t role_bind_failures,
                                              size_t mute_succeeded_calls,
                                              size_t mute_failed_calls) noexcept;

struct EarlyAudioInitResult {
    bool ok = false;
    WasapiSyncStatus status = WasapiSyncStatus::NotStarted;
};

struct BootCVarSyncPlan {
    int32_t sound_volume = 100;         // s_soundVolume [0, 100]
    int32_t music_volume = 100;         // s_musicVolume [0, 100]
    float mouse_sensitivity = 8.0f;     // in_mouseSensitivity (launcher [0.1, 3.0] * 8.0)
    int32_t mouse_invert = 0;           // in_mouseInvert (0 or 1)
    int32_t exclusive_mode = 0;         // in_exclusiveMode (0 in Borderless/Windowed, 1 in Fullscreen)
    int32_t pause_without_focus = 1;    // eg_pauseWithoutFocus (0 or 1)
    int32_t sleep_time_inactive = 20;   // eg_sleepTimeInactive (20 ms)
    bool touch_s_disable = false;       // Always false: keep SoundImpl/OnFinish callbacks alive
};

// Computes desired process-level WASAPI mute state for all 3 launcher audio modes.
bool ComputeDesiredMute(AudioMode mode, const FocusState& focus) noexcept;

// Returns true when startup may proceed safely for `mode` given `status`.
// For AudioMode::Muted, requires confirmed Applied or NoAudioEndpoint (fail-closed on Failed/TimedOut).
bool IsFrame0MuteStartupAllowed(AudioMode mode, WasapiSyncStatus status) noexcept;

// Returns true when TMSound is permitted to open DirectSound8 for `mode` given `status`.
// For AudioMode::Muted, refuses opening DirectSound8 unless mute is confirmed (or zero endpoints exist).
bool ShouldOpenDirectSound8(AudioMode mode, WasapiSyncStatus status) noexcept;

// Updates FocusState from Win32 window messages (WM_ACTIVATE, WM_ACTIVATEAPP, WM_KILLFOCUS,
// WM_SETFOCUS, WM_SIZE). `is_actual_foreground` reflects GetForegroundWindow() == hwnd so
// WM_ACTIVATEAPP(TRUE) for another process window never falsely activates the game window.
bool ApplyWindowMessageToFocusState(FocusState& focus,
                                    uint32_t msg,
                                    uintptr_t wparam,
                                    bool is_actual_foreground = true) noexcept;

// Classifies an in::TMInputUser RTTI name (e.g. ".?AVTMGameInputManager@eg@@" vs
// ".?AVTMGUI@gui@@" / ".?AVTMGUIManager@eg@@" / ".?AVConsoleActor@eg@@").
InputFocusOwner ClassifyInputFocusOwner(std::string_view rtti_name) noexcept;

// Determines whether foreground gameplay ClipCursor should be engaged.
// Clips ONLY when the game window has full input focus, is the actual foreground window,
// is visible, is in active gameplay (non-menu), is not in a size/move loop, and is running
// in Borderless or Windowed mode (in_exclusiveMode 0).
bool ShouldClipCursor(const FocusState& focus,
                      InputFocusOwner input_owner,
                      DisplayMode display_mode,
                      bool window_ready,
                      bool in_size_move,
                      bool is_actual_foreground) noexcept;

// Downgrades DirectSound8 cooperative level DSSCL_EXCLUSIVE (3) (or higher) to DSSCL_PRIORITY (2).
uint32_t DowngradeDirectSoundCoopLevel(uint32_t requested_level) noexcept;

// Converts launcher mouse_sensitivity [0.1, 3.0] (1.0 = stock default) to engine
// in_mouseSensitivity (stock engine default = 8.0).
float ConvertLauncherMouseSensitivity(float launcher_sensitivity) noexcept;

// Builds the deterministic boot CVar sync plan from sanitized launcher Settings.
BootCVarSyncPlan BuildBootCVarSyncPlan(const Settings& settings) noexcept;

class IAudioMuteBackend {
public:
    virtual ~IAudioMuteBackend() = default;
    virtual void SetMuted(bool muted) = 0;
    virtual void RequestResync() = 0;
};

class ICursorClipBackend {
public:
    virtual ~ICursorClipBackend() = default;
    virtual bool ClipToWindowClient(HWND hwnd) = 0;
    virtual void ReleaseClip() = 0;
};

// Shared lifetime-safe callback gate held via std::shared_ptr by COM notification callbacks
// (IAudioSessionNotification / IMMNotificationClient) and the WASAPI worker thread.
// Guarantees: (1) zero raw pointers to signal state or HANDLEs, (2) all in-flight callbacks
// drain before shutdown restores audio / frees resources / unloads DLL, and (3) OnSessionCreated
// fast-path SetMute(TRUE) is serialized against shutdown unmute via mute_apply_mutex.
class WasapiCallbackContext {
public:
    struct Impl;
    explicit WasapiCallbackContext(std::shared_ptr<Impl> impl) noexcept;

    class ScopedCallbackGuard {
    public:
        explicit ScopedCallbackGuard(const std::shared_ptr<WasapiCallbackContext>& ctx) noexcept;
        ~ScopedCallbackGuard() noexcept;

        ScopedCallbackGuard(const ScopedCallbackGuard&) = delete;
        ScopedCallbackGuard& operator=(const ScopedCallbackGuard&) = delete;

        bool Entered() const noexcept { return entered_; }

    private:
        std::shared_ptr<WasapiCallbackContext> ctx_;
        bool entered_ = false;
    };

    DWORD ProcessId() const noexcept;
    bool IsDesiredMuted() const noexcept;

    // Non-blocking fast-path: executes `fn()` while holding the mute-apply gate ONLY IF the
    // gate is currently uncontended, callbacks are still open, stop has not been requested, and
    // desired_muted is still true. Never blocks waiting on the worker thread's ApplyMute()
    // (callers always follow with SignalSessionsDirty() so the worker reconciles any session
    // created while ApplyMute() was in progress), while preventing a delayed OnSessionCreated
    // from muting after shutdown unmute.
    bool ExecuteIfStillMuted(const std::function<void()>& fn) noexcept;

    void SignalSessionsDirty() noexcept;
    void SignalDeviceDirty() noexcept;

private:
    friend class WasapiAudioController;
    bool TryEnterCallback() noexcept;
    void LeaveCallback() noexcept;
    std::shared_ptr<Impl> impl_;
};

// Optional worker-thread operations abstraction for WasapiAudioController so unit tests can
// deterministically verify delayed initialization, missing audio endpoints, SetMute errors,
// COM retry recovery, and in-flight callback draining before shutdown unmute.
class IWasapiWorkerOps {
public:
    virtual ~IWasapiWorkerOps() = default;
    virtual bool InitializeOnWorker(std::shared_ptr<WasapiCallbackContext> callback_ctx) = 0;
    virtual void RebindEndpoints() = 0;
    // Collects/binds target ISimpleAudioVolume handles (GetSimpleAudioVolume and
    // GetSessionEnumerator) OUTSIDE mute_apply_busy so synchronous audiosrv notifications
    // never contend with the worker's mute-apply gate.
    virtual void CollectMuteTargets() {}
    // Applies SetMute(muted) to previously collected targets while holding mute_apply_busy.
    virtual WasapiSyncStatus ApplyMute(bool muted) = 0;
    // Releases target COM handles collected by CollectMuteTargets() OUTSIDE mute_apply_busy.
    virtual void ReleaseMuteTargets() {}
    // Unregisters COM notification callbacks BEFORE draining active callbacks and final unmute.
    virtual void UnregisterNotificationsOnWorker() = 0;
    // Releases remaining COM objects and calls CoUninitialize AFTER final unmute.
    virtual void ShutdownOnWorker() = 0;
};

// Coordinates audio mute state, WM_ACTIVATE/WM_ACTIVATEAPP focus tracking, and foreground
// gameplay ClipCursor without holding locks across backend/OS calls.
class AudioFocusController {
public:
    AudioFocusController() = default;

    void Configure(AudioMode audio_mode,
                   DisplayMode display_mode,
                   IAudioMuteBackend* audio_backend,
                   ICursorClipBackend* cursor_backend);

    // Applies frame-0 audio policy immediately (silences Muted mode before any audio opens,
    // and ensures AlwaysOn / focused BackgroundMute are unmuted).
    void ApplyInitialAudioPolicy();

    // Attaches the game HWND and syncs initial foreground/minimized focus state.
    void OnWindowAttached(HWND hwnd, bool is_foreground, bool is_minimized);

    // Processes Win32 window messages from the subclassed WndProc without re-entrancy hazards.
    void OnWindowMessage(HWND hwnd,
                         uint32_t msg,
                         uintptr_t wparam,
                         bool window_visible,
                         bool is_actual_foreground);

    // Updates gameplay vs menu/UI input focus owner from InputManager::SetFocus.
    void OnInputFocusOwnerChanged(InputFocusOwner owner,
                                  bool window_visible,
                                  bool is_actual_foreground);

    // Re-applies audio mute (e.g. right after DirectSoundCreate8 opens a new audio session).
    void RequestAudioResync();

    // Releases ClipCursor if engaged and clears window association.
    void OnWindowDetached();

    FocusState CurrentFocusState() const noexcept;
    InputFocusOwner CurrentInputFocusOwner() const noexcept;
    bool IsAudioMuted() const noexcept;
    bool IsCursorClipped() const noexcept;

private:
    struct PendingActions {
        bool update_audio = false;
        bool desired_muted = false;
        bool update_cursor = false;
        bool desired_clip = false;
        bool refresh_clip_rect = false;
        HWND hwnd = nullptr;
        IAudioMuteBackend* audio_backend = nullptr;
        ICursorClipBackend* cursor_backend = nullptr;
    };

    PendingActions EvaluateLocked(bool force_audio,
                                  bool force_clip_refresh,
                                  bool window_visible,
                                  bool is_actual_foreground) noexcept;
    void ExecuteActions(const PendingActions& actions);

    mutable std::mutex mutex_;
    AudioMode audio_mode_ = AudioMode::BackgroundMute;
    DisplayMode display_mode_ = DisplayMode::Borderless;
    IAudioMuteBackend* audio_backend_ = nullptr;
    ICursorClipBackend* cursor_backend_ = nullptr;
    HWND hwnd_ = nullptr;
    FocusState focus_{};
    InputFocusOwner input_owner_ = InputFocusOwner::None;
    bool in_size_move_ = false;
    bool audio_initialized_ = false;
    bool last_applied_muted_ = false;
    bool cursor_clipped_by_us_ = false;
};

// Process-level Windows WASAPI ISimpleAudioVolume controller.
// Runs all COM calls on a dedicated MTA worker thread so WndProc never blocks or pumps STA COM.
// Pre-binds the process default session via IAudioSessionManager2::GetSimpleAudioVolume(NULL, 0)
// for frame-0 silence, monitors late sessions via IAudioSessionNotification, tracks default render
// endpoint changes via IMMNotificationClient, drains active callbacks before final unmute, and
// restores unmuted state cleanly on shutdown.
class WasapiAudioController final : public IAudioMuteBackend {
public:
    WasapiAudioController() = default;
    ~WasapiAudioController() override;

    WasapiAudioController(const WasapiAudioController&) = delete;
    WasapiAudioController& operator=(const WasapiAudioController&) = delete;

    // Starts the dedicated WASAPI MTA worker thread and waits up to `initial_wait_ms` for the
    // first mute pass to complete. Returns the actual confirmed sync outcome (Applied /
    // NoAudioEndpoint / Failed / TimedOut) instead of assuming success.
    WasapiSyncStatus Start(bool initial_muted,
                           bool restore_unmuted_on_stop = true,
                           uint32_t initial_wait_ms = 2000u,
                           std::shared_ptr<IWasapiWorkerOps> custom_ops = nullptr);

    // Waits up to `timeout_ms` for the latest queued mute/resync pass to finish and returns its status.
    WasapiSyncStatus WaitForSync(uint32_t timeout_ms) const;

    // Stops the worker thread: closes and drains all active COM callbacks, unregisters
    // notifications, restores unmuted state (if requested), releases COM interfaces, and calls
    // CoUninitialize cleanly. If active callbacks fail to drain within `callback_drain_timeout_ms`
    // (e.g. a callback hung inside SetMute holding mute_apply_mutex), skips final unmute and COM
    // teardown, retains state safely until process exit without deadlocking, and returns false.
    bool Stop(uint32_t callback_drain_timeout_ms = 2000u);

    bool IsRunning() const noexcept;
    WasapiSyncStatus LastSyncStatus() const noexcept;
    bool IsMuteConfirmed() const noexcept;
    bool IsWorkerWaitingForMuteLock() const noexcept;

    void SetMuted(bool muted) override;
    void RequestResync() override;

private:
    struct SharedSignal;
    void WorkerMain(std::shared_ptr<SharedSignal> signal,
                    bool restore_unmuted_on_stop,
                    std::shared_ptr<IWasapiWorkerOps> ops);

    mutable std::mutex lifecycle_mutex_;
    std::shared_ptr<SharedSignal> signal_;
    std::thread worker_;
    bool running_ = false;
};

// Re-entrancy-safe Win32 HWND WndProc subclass helper (unit-testable with real dummy HWNDs).
class GameWindowSubclass {
public:
    GameWindowSubclass() = default;
    ~GameWindowSubclass();

    GameWindowSubclass(const GameWindowSubclass&) = delete;
    GameWindowSubclass& operator=(const GameWindowSubclass&) = delete;

    // Subclasses `hwnd` using SetWindowLongPtrA(GWLP_WNDPROC), invokes optional `on_close`
    // on WM_CLOSE while active, and forwards messages to `controller` before delegating to
    // the original WndProc via CallWindowProcA.
    bool Attach(HWND hwnd,
                AudioFocusController* controller,
                std::function<void()> on_close = nullptr);

    // Restores the original WndProc and confirms zero calls remain in-flight.
    // When called from a foreign thread, serializes detachment onto the window's own thread
    // via a synchronous private detach message followed by a WM_NULL barrier so no thread can
    // be preempted inside SubclassWndProc before/after in_flight updates.
    // Returns false if another outer subclass remains stacked on top, if restoration failed,
    // or if owner-thread quiescence could not be confirmed (DLL must not be unloaded).
    bool Detach(uint32_t cross_thread_timeout_ms = 1000u);

    bool IsAttached() const noexcept;
    HWND AttachedHwnd() const noexcept;

private:
    static LRESULT CALLBACK SubclassWndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);

    struct Slot;
    std::shared_ptr<Slot> slot_;
};

// Signals rtl::ApplicationData::Quit() (when resolved in `rtl_api`) and posts WM_QUIT(0)
// so closing the game window via X / WM_CLOSE terminates the game loop cleanly instead of
// leaving a headless process alive. Returns true when ApplicationData::Quit() is signaled.
bool SignalGameWindowCloseQuit(const TmRtlApi& rtl_api,
                               const std::function<void(int)>& post_quit_fn = nullptr) noexcept;

// Decodes the ASLR-relocated in_exclusiveMode TMBBVar* address from the
// `B9 <imm32>` (MOV ECX, &in_exclusiveMode) instruction at offset +11 in
// TMGui/TMShooter ExclusiveMode functions (EN & RU).
std::optional<uintptr_t> DecodeExclusiveModeCVarAddress(const uint8_t* func_bytes,
                                                        size_t func_size) noexcept;

// Starts process-level WASAPI controller outside HookManager::lifecycle_mutex_ (before
// LoadLibraryExW hooks are active) so COM loads cleanly and frame-0 mute is confirmed early.
// For AudioMode::Muted, fails closed (stops worker & returns ok=false) unless mute is confirmed
// or zero audio endpoints exist.
EarlyAudioInitResult InitializeAudioFocusEarly(
    const Settings& settings,
    std::shared_ptr<IWasapiWorkerOps> custom_ops = nullptr,
    uint32_t initial_wait_ms = 2000u);

// Stops the early-started WASAPI controller outside HookManager::lifecycle_mutex_.
// Returns false (and pins our module via HookManager::ReportIncompleteTeardown) if in-flight
// WASAPI notification callbacks did not drain before timeout.
bool ShutdownAudioFocusEarly(uint32_t drain_timeout_ms = 2000u);

// Registers REQ-7 audio mute, focus handling, DirectSound8 priority downgrade, CVar sync,
// and foreground ClipCursor patches with HookManager.
bool RegisterAudioFocusPatch(HookManager& hooks);

} // namespace bw
