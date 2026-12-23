#pragma once

#include "common/bw_settings.h"
#include "common/bw_signatures.h"
#include "hook/hook_manager.h"
#include "hook/tmrtl_api.h"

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

// Threshold above which a real_dt_ms step is treated as a time jump (e.g. loading stall,
// debugger pause, or synthetic discontinuity) and resets any carried sub-millisecond remainder.
inline constexpr uint32_t kScaledTimeJumpDeltaThresholdMs = 500u;

struct ScaledTimeStepResult {
    bool applied = false;           // true when fractional accumulation updated scaled fields
    bool accumulator_reset = false; // true when remainder was reset (scale>=1, invalid, or jump)
    uint32_t scaled_delta_ms = 0u;  // resulting m_uScaledDeltaMs (+0x0c)
    double remainder_ms = 0.0;      // remaining fractional ms carried in [0.0, 1.0)
};

// VF-26 double-precision fractional-ms accumulator extending TMShooter.dll's existing
// TimeManagerImpl::Tick (0x69040e40) hook so high-FPS frames (120-240+ FPS) during Time Freeze
// (m_fTimeScale < 1.0f) never lose sub-millisecond scaled time to _ftol truncation.
// Individual frames may emit scaled_delta_ms == 0 while retaining the fractional remainder;
// TMPhysics.dll DRigidEngine::Step guard prevents channel[0].dt == 0 divide-by-zero NaN.
class ScaledTimeFractionalAccumulator {
public:
    void Reset() noexcept;
    double RemainderMs() const noexcept { return remainder_ms_; }

    ScaledTimeStepResult ApplyPostTick(TimeManagerTimeFieldsAbi* fields,
                                       float time_scale,
                                       const void* time_manager_instance = nullptr) noexcept;

private:
    double remainder_ms_ = 0.0;
    bool has_tracking_ = false;
    const void* last_instance_ = nullptr;
    uint32_t last_cur_game_ms_ = 0u;
    uint32_t last_cur_real_ms_ = 0u;
};

// Returns the most recently observed live TMShooter.dll TimeManagerImpl* pointer captured
// by patch_frame_pacer's hooks (nullptr before first tick or after TMShooter unload).
const void* GetLiveTimeManagerPtr() noexcept;

struct TimeManagerPostTickResult {
    bool fractional_applied = false;
    bool full_freeze_zero_preserved = false;
    bool nonzero_guard_repaired = false;
    ScaledTimeStepResult scaled_step{};
};

// Executes the complete post-Tick clock update used by DetourTimeManagerUpdate on unpaused frames:
// - 0.0f < time_scale < 1.0f: keeps real_dt_ms >= 1 and applies ScaledTimeFractionalAccumulator
//   (preserving individual 0-ms integer carry frames while DRigidEngine::Step guards physics).
// - time_scale == 0.0f: keeps real_dt_ms >= 1, resets fractional remainder, and preserves exact
//   zero scaled delta (game_dt_ms = 0, cur_game_ms = prev_game_ms, game_dt_sec = 0.0f) so bot
//   timers stay fully frozen while DRigidEngine::Step guards player physics against ch[0].dt == 0.
// - Otherwise (scale >= 1.0f or negative/non-finite): resets remainder and enforces >= 1 ms deltas.
TimeManagerPostTickResult ApplyTimeManagerUpdatePostTick(
    TimeManagerTimeFieldsAbi* fields,
    float time_scale,
    ScaledTimeFractionalAccumulator& scaled_accum,
    const void* time_manager_instance = nullptr) noexcept;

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
