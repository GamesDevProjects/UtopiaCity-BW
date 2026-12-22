#pragma once

#include "common/bw_settings.h"
#include "common/bw_signatures.h"
#include "hook/hook_manager.h"

#include <windows.h>

#include <cstddef>
#include <cstdint>

namespace bw {

// Exact Win32 x86 ABI offsets inside TMShooter.dll's TimeManager object
// (verified identical in Steam EN 2006 & Steam RU 2005 at 0x69040580, 0x69040720, 0x69040790, 0x69040e40).
inline constexpr size_t kTimeManagerCurGameTimeMsOffset = 0x04u;
inline constexpr size_t kTimeManagerPrevGameTimeMsOffset = 0x08u;
inline constexpr size_t kTimeManagerGameDtMsOffset = 0x0Cu;
inline constexpr size_t kTimeManagerGameDtSecOffset = 0x10u;
inline constexpr size_t kTimeManagerCurRealTimeMsOffset = 0x14u;
inline constexpr size_t kTimeManagerPrevRealTimeMsOffset = 0x18u;
inline constexpr size_t kTimeManagerRealDtMsOffset = 0x1Cu;
inline constexpr size_t kTimeManagerRealDtSecOffset = 0x20u;
inline constexpr size_t kTimeManagerLastFrameMsOffset = 0x4D0u;
inline constexpr size_t kTimeManagerPrevSysTimeMsOffset = 0x4D4u;
inline constexpr size_t kTimeManagerTimeFreezeActiveOffset = 0x4DAu;
inline constexpr size_t kTimeManagerTimeScaleOffset = 0x4DCu;
inline constexpr size_t kTimeManagerIsPausedVtableIndex = 4u; // vtable + 0x10

// Exported C++ symbols in TMRtl.dll (verified identical in Steam EN 2006 & Steam RU 2005).
inline constexpr const char* kExportSysGetTime = "?Sys_GetTime@@YAIXZ";
inline constexpr const char* kExportAppDataGetInstance =
    "?GetInstance@ApplicationData@rtl@@SAPAV12@XZ";
inline constexpr const char* kExportAppDataQuit =
    "?Quit@ApplicationData@rtl@@QAEXXZ";
inline constexpr const char* kExportAppDataIsQuitSignaled =
    "?IsQuitSignaled@ApplicationData@rtl@@QBE_NXZ";

// Verified ASLR-safe dual-depot AoB signature for TMShooter.dll::TimeManager::Update
// (EN & RU 0x69040e40, __thiscall void(TimeManager* self), RET 0).
// Guards scaled game-time delta (real_dt_ms * m_timeScale -> _ftol) so channel 0 of
// TMPhysics.dll::DRigidEngine::Do never receives dt == 0 (0.0 / 0.0 NaN).
inline constexpr HookSignature kSigTimeManagerUpdate = {
    "QPC_TimeManagerUpdate",
    "TMShooter.dll",
    "51 53 55 56 57 8B F1 FF 15 ?? ?? ?? ?? 8B 3D ?? "
    "?? ?? ?? 8B 2D ?? ?? ?? ?? 8B D8 2B C7 50 8D 4E "
    "34 FF D5",
    0x69040e40u,
    0x69040e40u
};

// Exact Win32 x86 ABI prefix of TimeManager (+0x00 .. +0x24) written by TimeManager::Update
// and forwarded to TMPhysics.dll::DRigidEngine::Do (channel 0 = game time, channel 1 = real time).
struct TimeManagerTimeFieldsAbi {
    void* vtable;             // +0x00
    uint32_t cur_game_ms;     // +0x04
    uint32_t prev_game_ms;    // +0x08
    uint32_t game_dt_ms;      // +0x0C
    float game_dt_sec;        // +0x10
    uint32_t cur_real_ms;     // +0x14
    uint32_t prev_real_ms;    // +0x18
    uint32_t real_dt_ms;      // +0x1C
    float real_dt_sec;        // +0x20
};
static_assert(offsetof(TimeManagerTimeFieldsAbi, cur_game_ms) == kTimeManagerCurGameTimeMsOffset);
static_assert(offsetof(TimeManagerTimeFieldsAbi, prev_game_ms) == kTimeManagerPrevGameTimeMsOffset);
static_assert(offsetof(TimeManagerTimeFieldsAbi, game_dt_ms) == kTimeManagerGameDtMsOffset);
static_assert(offsetof(TimeManagerTimeFieldsAbi, game_dt_sec) == kTimeManagerGameDtSecOffset);
static_assert(offsetof(TimeManagerTimeFieldsAbi, cur_real_ms) == kTimeManagerCurRealTimeMsOffset);
static_assert(offsetof(TimeManagerTimeFieldsAbi, prev_real_ms) == kTimeManagerPrevRealTimeMsOffset);
static_assert(offsetof(TimeManagerTimeFieldsAbi, real_dt_ms) == kTimeManagerRealDtMsOffset);
static_assert(offsetof(TimeManagerTimeFieldsAbi, real_dt_sec) == kTimeManagerRealDtSecOffset);

// Stage 1 QPC hybrid sleep+spin defaults and catastrophic clock-failure detection thresholds.
inline constexpr int kDefaultFpsLimit = 120;
inline constexpr int64_t kDefaultSpinThresholdUs = 2000;    // 2.0 ms spin window
inline constexpr int64_t kMinFrameFloorMs = 1;              // Hard >= 1 ms real-time floor
inline constexpr float kDefaultTimeFreezeScale = 0.2f;      // Stock eg_timeFreezeScale default
inline constexpr uint32_t kMaxTimeScaleFloorMs = 20u;       // Caps slow-mo real-time pacing floor at 20 ms
inline constexpr int64_t kCatastrophicClockStallMs = 5000;  // 5 s zero-tick threshold -> controlled Quit (never normal frame)
inline constexpr uint32_t kMaxFrozenQpcSpinPolls = 100000u; // Consecutive identical QPC spins before sleep probe
inline constexpr uint32_t kMaxFrozenClockSleepPolls = 50u;  // Consecutive 1 ms sleeps with zero QPC progress -> clock failure

using SysGetTimeFn = uint32_t(__cdecl*)();

struct FramePacerConfig {
    int fps_limit = kDefaultFpsLimit;
    int64_t spin_threshold_us = kDefaultSpinThresholdUs;
    int64_t catastrophic_stall_ms = kCatastrophicClockStallMs;
    uint32_t max_frozen_qpc_spin_polls = kMaxFrozenQpcSpinPolls;
    uint32_t max_frozen_clock_sleep_polls = kMaxFrozenClockSleepPolls;
};

struct FramePacerClock {
    int64_t qpc_freq = 0;
    int64_t (*read_qpc)(void* user) noexcept = nullptr;
    uint32_t (*read_sys_time_ms)(void* user) noexcept = nullptr;
    void (*sleep_ms)(uint32_t ms, void* user) noexcept = nullptr;
    void (*spin_yield)(void* user) noexcept = nullptr;
    bool (*should_abort)(void* user) noexcept = nullptr; // optional: early exit on Shutdown / Quit
    void (*request_quit)(void* user) noexcept = nullptr; // optional: controlled shutdown on catastrophic clock failure
    void* user = nullptr;
};

struct FramePaceResult {
    int64_t target_qpc = 0;
    int64_t end_qpc = 0;
    uint32_t end_sys_time_ms = 0;
    uint32_t required_sys_advance_ms = 1u;
    uint32_t total_sleep_ms = 0;
    uint32_t sleep_calls = 0;
    uint32_t qpc_spin_iters = 0;
    uint32_t floor_spin_iters = 0;
    uint32_t floor_sleep_calls = 0;
    bool paced_qpc = false;
    bool floor_enforced = false;
    bool clock_failed = false;
    bool aborted = false;
    bool anchor_reset = false;
};

// Clamps fps_limit into [kMinFpsLimit (60), kMaxFpsLimit (240)].
int ClampFpsLimit(int fps_limit) noexcept;

// Computes exact target frame interval in microseconds for clamped fps_limit (1e6 / fps).
double ComputeFrameIntervalUs(int fps_limit) noexcept;

// Converts microseconds to QPC ticks using overflow-safe 64-bit integer arithmetic (rounded).
// Returns 0 if microseconds <= 0 or qpc_freq <= 0.
int64_t MicrosecondsToQpcTicks(int64_t microseconds, int64_t qpc_freq) noexcept;

// Computes the ceiling QPC tick count for `floor_ms` milliseconds (always >= 1 when qpc_freq > 0 and floor_ms >= 1).
int64_t ComputeMinFloorTicksMs(uint32_t floor_ms, int64_t qpc_freq) noexcept;

// Computes the minimum 1 ms floor in QPC ticks (ceiling, always >= 1 when qpc_freq > 0).
int64_t ComputeMinFloorTicks(int64_t qpc_freq) noexcept;

// Computes exact target frame interval in QPC ticks for clamped fps_limit, always >= 1 ms floor.
// Returns 0 if qpc_freq <= 0.
int64_t ComputeFrameIntervalTicks(int fps_limit, int64_t qpc_freq) noexcept;

// Computes the hybrid sleep->spin threshold in QPC ticks (clamped to >= 0).
int64_t ComputeSpinThresholdTicks(int64_t qpc_freq,
                                  int64_t spin_threshold_us = kDefaultSpinThresholdUs) noexcept;

// Computes the coarse OS Sleep(ms) duration for a remaining QPC tick budget.
// Returns 0 whenever remaining_ticks <= spin_threshold_ticks or less than 1 full ms of
// coarse sleep budget remains (so Sleep() never overshoots into or past the deadline).
uint32_t ComputeCoarseSleepMs(int64_t remaining_ticks,
                              int64_t qpc_freq,
                              int64_t spin_threshold_ticks) noexcept;

// Computes the minimum integer real_dt_ms required so that TimeManager::Update's scaled
// truncation `static_cast<uint32_t>(static_cast<float>(real_dt_ms) * time_scale)` is >= 1.
// For example, stock eg_timeFreezeScale = 0.2f requires >= 5 ms (4 * 0.2 = 0.8 -> 0; 5 * 0.2 = 1).
// When time_freeze_active is true, conservatively uses min(time_scale, kDefaultTimeFreezeScale)
// so ramp-down transition frames at 240 FPS also satisfy game_dt_ms >= 1.
uint32_t ComputeMinRealDtMsForTimeScale(float time_scale,
                                        bool time_freeze_active = false,
                                        uint32_t max_allowed_ms = kMaxTimeScaleFloorMs) noexcept;

// Returns true iff current_ms has strictly advanced by >= min_advance_ms past baseline_ms in
// wrap-safe unsigned 32-bit modular arithmetic (handles 49.7-day uint32 rollover).
bool HasSysTimeAdvancedAtLeastMs(uint32_t current_ms,
                                 uint32_t baseline_ms,
                                 uint32_t min_advance_ms) noexcept;

// Convenience overload for the >= 1 ms floor.
bool HasSysTimeAdvancedAtLeast1Ms(uint32_t current_ms, uint32_t baseline_ms) noexcept;

// Fail-closed resolver for TMRtl.dll!?Sys_GetTime@@YAIXZ. Returns nullptr if rtl_module is null
// or does not export the engine clock symbol (never substitutes an incompatible OS clock).
SysGetTimeFn ResolveEngineSysGetTime(HMODULE rtl_module) noexcept;

// Teardown safety helper invoked ONLY on catastrophic clock failure (while controlled engine Quit
// is in progress): backdates TimeManager's +0x4D0/+0x4D4 baseline so any remaining exit tick
// cannot pass dt == 0 into DRigidEngine::Do.
bool ApplyStalledSysTimeGuard(uint8_t* time_manager_bytes,
                              uint32_t current_sys_ms,
                              uint32_t required_ms) noexcept;

// Unconditional post-Update invariant guard for unpaused frames:
// ensures real_dt_ms >= 1 and game_dt_ms >= 1 (updating cur_* = prev_* + 1 and *_dt_sec = 0.001f)
// so TMPhysics.dll::DRigidEngine::Do channel 0 (cur_game_ms - prev_game_ms) never divides 0.0 / 0.0.
// Returns true if either delta was repaired from 0 to 1 ms.
bool EnforceNonZeroTimeManagerDeltas(TimeManagerTimeFieldsAbi* fields) noexcept;

// Stateful QPC hybrid sleep+spin frame pacer with hard Sys_GetTime() advance floor.
class HybridFramePacer {
public:
    HybridFramePacer() noexcept = default;

    void Reset() noexcept;
    void Configure(const FramePacerConfig& config) noexcept;
    FramePacerConfig Config() const noexcept { return config_; }

    // Paces a single frame using the supplied clock/sleep callbacks:
    // 1. Computes required real-time Sys_GetTime() advance (>= 1 ms normally; >= ceil(1/scale)
    //    during slow-motion / time-freeze, e.g. 5 ms at eg_timeFreezeScale = 0.2f).
    // 2. Waits until the drift-free QPC deadline (at least required_ms) via coarse Sleep() + QPC spin,
    //    detecting a completely frozen QPC hardware counter without infinite looping.
    // 3. Independently waits (spin during spin window, then Sleep(1) for delayed ticks of any
    //    duration below catastrophic_stall_ms) until Sys_GetTime() ACTUALLY advances by >= required_ms.
    //    Never completes a normal frame without an actual Sys_GetTime() tick; on catastrophic clock
    //    failure (frozen QPC or permanent stall), sets clock_failed = true and calls request_quit.
    FramePaceResult PaceFrame(const FramePacerClock& clock,
                              bool has_engine_last_ms,
                              uint32_t engine_last_frame_ms,
                              float time_scale = 1.0f,
                              bool time_freeze_active = false) noexcept;

private:
    FramePacerConfig config_{};
    bool has_qpc_anchor_ = false;
    int64_t last_frame_end_qpc_ = 0;
    bool has_last_paced_ms_ = false;
    uint32_t last_paced_ms_ = 0;
};

// Registers REQ-9 (QA-03 Safe QPC Frame Pacer & Physics NaN Guard) on TMShooter.dll with HookManager.
bool RegisterFramePacerPatch(HookManager& hooks);

} // namespace bw
