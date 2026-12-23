#include "hook/patch_frame_pacer.h"

#include "common/bw_logger.h"
#include "common/bw_signatures.h"

#include <windows.h>
#include <mmsystem.h>
#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <limits>
#include <mutex>
#include <string_view>

namespace bw {

namespace {

// Exact Win32 x86 __thiscall ABIs inside TMShooter.dll & TMRtl.dll (identical in EN 2006 & RU 2005):
// - TimeManager::WaitFrame (0x69040580, RET 0x08): passing max_fps == 0 preserves stock inactive
//   MsgWaitForMultipleObjects + message pump while bypassing the broken integer-ms limiter.
// - TimeManager::Update    (0x69040e40, RET 0): computes real_dt_ms and scaled game_dt_ms.
// - TimeManager::IsPaused  (vtable + 0x10, RET 0): pure getter returning non-zero when paused.
using TimeManagerWaitFrameFn = void(__thiscall*)(void* self, uint32_t max_fps, uint8_t inactive);
using TimeManagerUpdateFn = void(__thiscall*)(void* self);
using TimeManagerIsPausedFn = bool(__thiscall*)(void* self);

struct FramePacerState {
    std::atomic<bool> active{false};
    std::atomic<bool> timer_period_active{false};
    std::atomic<bool> clock_failed{false};
    std::atomic<const void*> live_time_manager{nullptr};
    TimeManagerWaitFrameFn orig_wait_frame = nullptr;
    TimeManagerUpdateFn orig_update = nullptr;
    TmRtlApi rtl_api{};
    int64_t qpc_freq = 0;

    std::mutex pacer_mutex;
    HybridFramePacer pacer{};
    ScaledTimeFractionalAccumulator scaled_accum{};
    bool logged_initial = false;
    bool logged_clock_failure = false;
    bool logged_update_guard = false;
    bool logged_fractional_accum = false;
};

FramePacerState g_pacer_state{};

const HookSignature* FindStage1Signature(std::string_view name) noexcept {
    for (const auto& sig : kStage1Signatures) {
        if (name == sig.name) {
            return &sig;
        }
    }
    return nullptr;
}

int64_t RealReadQpc(void* /*user*/) noexcept {
    LARGE_INTEGER counter{};
    QueryPerformanceCounter(&counter);
    return static_cast<int64_t>(counter.QuadPart);
}

uint32_t RealReadSysTimeMs(void* user) noexcept {
    const auto* st = static_cast<const FramePacerState*>(user);
    // sys_get_time is guaranteed non-null whenever the patch is active (fail-closed install).
    return st->rtl_api.sys_get_time();
}

void RealSleepMs(uint32_t ms, void* /*user*/) noexcept {
    if (ms > 0) {
        Sleep(static_cast<DWORD>(ms));
    }
}

void RealSpinYield(void* /*user*/) noexcept {
    _mm_pause();
}

bool RealShouldAbort(void* user) noexcept {
    const auto* st = static_cast<const FramePacerState*>(user);
    if (st == nullptr ||
        !st->active.load(std::memory_order_acquire) ||
        st->clock_failed.load(std::memory_order_acquire)) {
        return true;
    }
    if (st->rtl_api.app_data_get_instance != nullptr &&
        st->rtl_api.app_data_is_quit_signaled != nullptr) {
        const void* app_data = st->rtl_api.app_data_get_instance();
        if (app_data != nullptr && st->rtl_api.app_data_is_quit_signaled(app_data)) {
            return true;
        }
    }
    return false;
}

void RealRequestControlledQuit(void* user) noexcept {
    auto* st = static_cast<FramePacerState*>(user);
    if (st == nullptr) {
        return;
    }
    st->clock_failed.store(true, std::memory_order_release);
    if (st->rtl_api.app_data_get_instance != nullptr && st->rtl_api.app_data_quit != nullptr) {
        void* app_data = st->rtl_api.app_data_get_instance();
        if (app_data != nullptr) {
            st->rtl_api.app_data_quit(app_data);
            return;
        }
    }
    PostQuitMessage(1);
}

bool IsTimeManagerPaused(void* self) noexcept {
    if (self == nullptr) {
        return false;
    }
    auto* const* vtable = *reinterpret_cast<void* const* const*>(self);
    if (vtable == nullptr || vtable[kTimeManagerIsPausedVtableIndex] == nullptr) {
        return false;
    }
    const auto is_paused_fn = reinterpret_cast<TimeManagerIsPausedFn>(
        vtable[kTimeManagerIsPausedVtableIndex]);
    return is_paused_fn(self);
}

void __fastcall DetourTimeManagerWaitFrame(void* self,
                                           void* /*edx*/,
                                           uint32_t max_fps,
                                           uint8_t inactive) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    if (self != nullptr) {
        g_pacer_state.live_time_manager.store(self, std::memory_order_release);
    }

    const TimeManagerWaitFrameFn orig_fn = g_pacer_state.orig_wait_frame;
    if (orig_fn == nullptr) {
        return;
    }
    if (!g_pacer_state.active.load(std::memory_order_acquire) ||
        g_pacer_state.rtl_api.sys_get_time == nullptr) {
        orig_fn(self, max_fps, inactive);
        return;
    }

    // Preserve stock inactive MsgWaitForMultipleObjects + message pump while bypassing
    // the stock truncated integer-ms frame limiter (max_fps = 0).
    orig_fn(self, 0u, inactive);

    if (!g_pacer_state.active.load(std::memory_order_acquire)) {
        return;
    }

    auto* const tm_bytes = static_cast<uint8_t*>(self);
    const bool has_engine_last_ms = (tm_bytes != nullptr);
    uint32_t engine_prev_ms = 0u;
    float time_scale = 1.0f;
    bool time_freeze_active = false;
    if (has_engine_last_ms) {
        engine_prev_ms = *reinterpret_cast<const uint32_t*>(
            tm_bytes + kTimeManagerPrevSysTimeMsOffset);
        time_freeze_active =
            (*reinterpret_cast<const uint8_t*>(tm_bytes + kTimeManagerTimeFreezeActiveOffset) != 0u);
        time_scale = *reinterpret_cast<const float*>(tm_bytes + kTimeManagerTimeScaleOffset);
    }

    // If a prior frame already triggered controlled shutdown due to hardware clock failure,
    // keep any teardown ticks safe against dt == 0 without blocking process exit.
    if (g_pacer_state.clock_failed.load(std::memory_order_acquire)) {
        if (tm_bytes != nullptr) {
            const uint32_t req = ComputeMinRealDtMsForTimeScale(
                time_scale, time_freeze_active, kMaxTimeScaleFloorMs);
            ApplyStalledSysTimeGuard(tm_bytes, g_pacer_state.rtl_api.sys_get_time(), req);
        }
        return;
    }

    FramePacerClock clock{};
    clock.qpc_freq = g_pacer_state.qpc_freq;
    clock.read_qpc = &RealReadQpc;
    clock.read_sys_time_ms = &RealReadSysTimeMs;
    clock.sleep_ms = &RealSleepMs;
    clock.spin_yield = &RealSpinYield;
    clock.should_abort = &RealShouldAbort;
    clock.request_quit = &RealRequestControlledQuit;
    clock.user = &g_pacer_state;

    FramePaceResult result{};
    bool log_initial = false;
    bool log_clock_failure = false;
    int active_fps = kDefaultFpsLimit;
    {
        std::lock_guard<std::mutex> lock(g_pacer_state.pacer_mutex);
        active_fps = g_pacer_state.pacer.Config().fps_limit;
        result = g_pacer_state.pacer.PaceFrame(
            clock, has_engine_last_ms, engine_prev_ms, time_scale, time_freeze_active);
        if (!g_pacer_state.logged_initial && !result.clock_failed) {
            g_pacer_state.logged_initial = true;
            log_initial = true;
        }
        if (result.clock_failed) {
            // Controlled failure: PaceFrame already signaled ApplicationData::Quit();
            // also backdate TimeManager's baseline so any final exit tick never passes dt == 0.
            if (tm_bytes != nullptr) {
                ApplyStalledSysTimeGuard(
                    tm_bytes, result.end_sys_time_ms, result.required_sys_advance_ms);
            }
            if (!g_pacer_state.logged_clock_failure) {
                g_pacer_state.logged_clock_failure = true;
                log_clock_failure = true;
            }
        }
    }

    if (log_initial) {
        Logger::Logf(LogLevel::Info, "pacer",
                     "QPC frame pacer active: target=%d FPS (%.3f ms/frame, QPC=%lld Hz, clock=TMRtl!Sys_GetTime)",
                     active_fps,
                     ComputeFrameIntervalUs(active_fps) / 1000.0,
                     static_cast<long long>(g_pacer_state.qpc_freq));
    }
    if (log_clock_failure) {
        Logger::Logf(LogLevel::Error, "pacer",
                     "Catastrophic clock failure: QPC / TMRtl!Sys_GetTime stopped advancing (required_ms=%u); "
                     "signaled controlled engine Quit to uphold REQ-9",
                     result.required_sys_advance_ms);
    }
}

void __fastcall DetourTimeManagerUpdate(void* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    if (self != nullptr) {
        g_pacer_state.live_time_manager.store(self, std::memory_order_release);
    }

    const TimeManagerUpdateFn orig_fn = g_pacer_state.orig_update;
    if (orig_fn == nullptr) {
        return;
    }

    orig_fn(self);

    if (!g_pacer_state.active.load(std::memory_order_acquire) || self == nullptr) {
        return;
    }

    // Do not advance game/real time while the engine is explicitly paused.
    if (IsTimeManagerPaused(self)) {
        return;
    }

    auto* fields = reinterpret_cast<TimeManagerTimeFieldsAbi*>(self);
    const float scale = *reinterpret_cast<const float*>(
        static_cast<const uint8_t*>(self) + kTimeManagerTimeScaleOffset);

    TimeManagerPostTickResult post{};
    bool log_fractional = false;
    bool log_guard = false;
    {
        std::lock_guard<std::mutex> lock(g_pacer_state.pacer_mutex);
        post = ApplyTimeManagerUpdatePostTick(fields, scale, g_pacer_state.scaled_accum, self);
        if (post.fractional_applied && !g_pacer_state.logged_fractional_accum) {
            g_pacer_state.logged_fractional_accum = true;
            log_fractional = true;
        }
        if (post.nonzero_guard_repaired && !g_pacer_state.logged_update_guard) {
            g_pacer_state.logged_update_guard = true;
            log_guard = true;
        }
    }

    if (log_fractional) {
        Logger::Logf(LogLevel::Info, "pacer",
                     "TimeManager::Update VF-26 fractional accumulator active "
                     "(time_scale=%.3f, real_dt=%u ms, scaled_dt=%u ms, rem=%.3f ms)",
                     static_cast<double>(scale),
                     fields->real_dt_ms,
                     post.scaled_step.scaled_delta_ms,
                     post.scaled_step.remainder_ms);
    }
    if (log_guard) {
        Logger::Logf(LogLevel::Info, "pacer",
                     "TimeManager::Update physics NaN guard clamped zero delta to >= 1 ms (time_scale=%.3f)",
                     static_cast<double>(scale));
    }
}

bool InstallFramePacerOnTmShooter(HMODULE shooter_module, const PatchContext& ctx) {
    g_pacer_state.active.store(false, std::memory_order_release);
    g_pacer_state.clock_failed.store(false, std::memory_order_release);
    g_pacer_state.live_time_manager.store(nullptr, std::memory_order_release);
    g_pacer_state.orig_wait_frame = nullptr;
    g_pacer_state.orig_update = nullptr;
    g_pacer_state.rtl_api = TmRtlApi{};
    g_pacer_state.qpc_freq = 0;

    LARGE_INTEGER freq{};
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0) {
        Logger::Log(LogLevel::Error, "pacer",
                    "QueryPerformanceFrequency failed; cannot initialize QPC frame pacer");
        return false;
    }
    g_pacer_state.qpc_freq = static_cast<int64_t>(freq.QuadPart);

    // Fail closed if TMRtl.dll!Sys_GetTime cannot be resolved: substituting an unrelated OS
    // clock (such as timeGetTime) cannot guarantee advancement of the engine's QPC-derived clock.
    const HMODULE rtl_mod = GetModuleHandleW(L"TMRtl.dll");
    g_pacer_state.rtl_api = ResolveTmRtlApi(rtl_mod);
    if (g_pacer_state.rtl_api.sys_get_time == nullptr) {
        Logger::Log(LogLevel::Error, "pacer",
                    "Failed to resolve TMRtl.dll!?Sys_GetTime@@YAIXZ; refusing incompatible clock fallback");
        return false;
    }

    FramePacerConfig cfg{};
    cfg.fps_limit = ClampFpsLimit(ctx.settings.fps_limit);
    cfg.spin_threshold_us = kDefaultSpinThresholdUs;
    cfg.catastrophic_stall_ms = kCatastrophicClockStallMs;
    cfg.max_frozen_qpc_spin_polls = kMaxFrozenQpcSpinPolls;
    cfg.max_frozen_clock_sleep_polls = kMaxFrozenClockSleepPolls;
    {
        std::lock_guard<std::mutex> lock(g_pacer_state.pacer_mutex);
        g_pacer_state.pacer.Reset();
        g_pacer_state.pacer.Configure(cfg);
        g_pacer_state.scaled_accum.Reset();
        g_pacer_state.logged_initial = false;
        g_pacer_state.logged_clock_failure = false;
        g_pacer_state.logged_update_guard = false;
        g_pacer_state.logged_fractional_accum = false;
    }

    const HookSignature* sig_limiter = FindStage1Signature("QPC_FrameLimiter");
    if (sig_limiter == nullptr) {
        Logger::Log(LogLevel::Error, "pacer", "Missing QPC_FrameLimiter signature definition");
        return false;
    }

    if (!ctx.hooks->CreateSignatureHook(
            shooter_module,
            *sig_limiter,
            reinterpret_cast<void*>(&DetourTimeManagerWaitFrame),
            reinterpret_cast<void**>(&g_pacer_state.orig_wait_frame))) {
        Logger::Log(LogLevel::Error, "pacer",
                    "Failed to hook TMShooter.dll QPC_FrameLimiter");
        return false;
    }

    if (!ctx.hooks->CreateSignatureHook(
            shooter_module,
            kSigTimeManagerUpdate,
            reinterpret_cast<void*>(&DetourTimeManagerUpdate),
            reinterpret_cast<void**>(&g_pacer_state.orig_update))) {
        Logger::Log(LogLevel::Error, "pacer",
                    "Failed to hook TMShooter.dll QPC_TimeManagerUpdate");
        return false;
    }

    if (!g_pacer_state.timer_period_active.load(std::memory_order_acquire)) {
        if (timeBeginPeriod(1) == TIMERR_NOERROR) {
            g_pacer_state.timer_period_active.store(true, std::memory_order_release);
        } else {
            Logger::Log(LogLevel::Warn, "pacer",
                        "timeBeginPeriod(1) failed; coarse Sleep() granularity may be reduced");
        }
    }

    g_pacer_state.active.store(true, std::memory_order_release);
    Logger::Logf(LogLevel::Info, "pacer",
                 "REQ-9/QA-03 TMShooter QPC frame pacer + Update NaN guard queued (fps_limit=%d, spin_threshold=%lld us)",
                 cfg.fps_limit,
                 static_cast<long long>(cfg.spin_threshold_us));
    return true;
}

void UnloadFramePacerOnTmShooter(HMODULE /*shooter_module*/) {
    g_pacer_state.active.store(false, std::memory_order_release);
    g_pacer_state.clock_failed.store(false, std::memory_order_release);
    g_pacer_state.live_time_manager.store(nullptr, std::memory_order_release);
    g_pacer_state.orig_wait_frame = nullptr;
    g_pacer_state.orig_update = nullptr;
    g_pacer_state.rtl_api = TmRtlApi{};
    g_pacer_state.qpc_freq = 0;

    if (g_pacer_state.timer_period_active.exchange(false, std::memory_order_acq_rel)) {
        timeEndPeriod(1);
    }

    std::lock_guard<std::mutex> lock(g_pacer_state.pacer_mutex);
    g_pacer_state.pacer.Reset();
    g_pacer_state.scaled_accum.Reset();
    g_pacer_state.logged_initial = false;
    g_pacer_state.logged_clock_failure = false;
    g_pacer_state.logged_update_guard = false;
    g_pacer_state.logged_fractional_accum = false;
}

} // namespace

int ClampFpsLimit(int fps_limit) noexcept {
    return std::clamp(fps_limit, kMinFpsLimit, kMaxFpsLimit);
}

double ComputeFrameIntervalUs(int fps_limit) noexcept {
    const int clamped = ClampFpsLimit(fps_limit);
    return 1000000.0 / static_cast<double>(clamped);
}

int64_t MicrosecondsToQpcTicks(int64_t microseconds, int64_t qpc_freq) noexcept {
    if (microseconds <= 0 || qpc_freq <= 0) {
        return 0;
    }
    const uint64_t us = static_cast<uint64_t>(microseconds);
    const uint64_t freq = static_cast<uint64_t>(qpc_freq);

    // Split (freq * us) / 1,000,000 to prevent 64-bit intermediate overflow at GHz frequencies.
    constexpr uint64_t kUsPerSec = 1000000ull;
    const uint64_t whole = (freq / kUsPerSec) * us;
    const uint64_t rem_freq = freq % kUsPerSec;
    const uint64_t whole_us = us / kUsPerSec;
    const uint64_t rem_us = us % kUsPerSec;
    const uint64_t frac =
        (rem_freq * whole_us) + ((rem_freq * rem_us + (kUsPerSec / 2ull)) / kUsPerSec);

    const uint64_t total = whole + frac;
    const uint64_t max_i64 = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    return static_cast<int64_t>(std::min(total, max_i64));
}

int64_t ComputeMinFloorTicksMs(uint32_t floor_ms, int64_t qpc_freq) noexcept {
    if (qpc_freq <= 0 || floor_ms == 0u) {
        return 0;
    }
    const uint64_t freq = static_cast<uint64_t>(qpc_freq);
    const uint64_t ms = static_cast<uint64_t>(floor_ms);
    const uint64_t whole = (freq / 1000ull) * ms;
    const uint64_t rem = (freq % 1000ull) * ms;
    const uint64_t ceil_rem = (rem + 999ull) / 1000ull;
    const uint64_t ticks = std::max<uint64_t>(1ull, whole + ceil_rem);
    const uint64_t max_i64 = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    return static_cast<int64_t>(std::min(ticks, max_i64));
}

int64_t ComputeMinFloorTicks(int64_t qpc_freq) noexcept {
    return ComputeMinFloorTicksMs(static_cast<uint32_t>(kMinFrameFloorMs), qpc_freq);
}

int64_t ComputeFrameIntervalTicks(int fps_limit, int64_t qpc_freq) noexcept {
    if (qpc_freq <= 0) {
        return 0;
    }
    const uint64_t fps = static_cast<uint64_t>(ClampFpsLimit(fps_limit));
    const uint64_t freq = static_cast<uint64_t>(qpc_freq);
    const uint64_t ticks = (freq + (fps / 2ull)) / fps;
    const int64_t floor_ticks = ComputeMinFloorTicks(qpc_freq);
    return std::max<int64_t>(static_cast<int64_t>(ticks), floor_ticks);
}

int64_t ComputeSpinThresholdTicks(int64_t qpc_freq, int64_t spin_threshold_us) noexcept {
    if (qpc_freq <= 0 || spin_threshold_us <= 0) {
        return 0;
    }
    return MicrosecondsToQpcTicks(spin_threshold_us, qpc_freq);
}

uint32_t ComputeCoarseSleepMs(int64_t remaining_ticks,
                              int64_t qpc_freq,
                              int64_t spin_threshold_ticks) noexcept {
    if (remaining_ticks <= 0 || qpc_freq <= 0) {
        return 0u;
    }
    const int64_t clamped_spin = std::max<int64_t>(0, spin_threshold_ticks);
    if (remaining_ticks <= clamped_spin) {
        return 0u;
    }

    const uint64_t budget = static_cast<uint64_t>(remaining_ticks - clamped_spin);
    const uint64_t freq = static_cast<uint64_t>(qpc_freq);

    // Floor whole milliseconds so coarse Sleep() leaves at least spin_threshold_ticks for QPC spin.
    const uint64_t whole_sec_ms = (budget / freq) * 1000ull;
    const uint64_t rem_ms = ((budget % freq) * 1000ull) / freq;
    const uint64_t total_ms = whole_sec_ms + rem_ms;
    if (total_ms == 0ull) {
        return 0u;
    }
    constexpr uint64_t kMaxSingleSleepMs = 1000ull;
    return static_cast<uint32_t>(std::min(total_ms, kMaxSingleSleepMs));
}

uint32_t ComputeMinRealDtMsForTimeScale(float time_scale,
                                        bool time_freeze_active,
                                        uint32_t max_allowed_ms) noexcept {
    const uint32_t cap = std::max<uint32_t>(1u, max_allowed_ms);

    float effective_scale = time_scale;
    if (!std::isfinite(effective_scale)) {
        effective_scale = time_freeze_active ? kDefaultTimeFreezeScale : 1.0f;
    } else if (time_freeze_active && effective_scale > kDefaultTimeFreezeScale) {
        effective_scale = kDefaultTimeFreezeScale;
    }

    if (effective_scale >= 1.0f || effective_scale <= 0.0f) {
        return 1u;
    }

    const double exact = std::ceil(1.0 / static_cast<double>(effective_scale));
    uint32_t ms = (exact >= static_cast<double>(cap))
                      ? cap
                      : std::max<uint32_t>(1u, static_cast<uint32_t>(exact));

    // Verify against actual IEEE-754 float32 multiplication + truncation (matches TimeManager::Update
    // `FMUL [ESI+0x4DC]; CALL _ftol` at 0x69040ed2 in both EN and RU).
    while (ms < cap &&
           static_cast<uint32_t>(static_cast<float>(ms) * effective_scale) < 1u) {
        ++ms;
    }
    return ms;
}

bool HasSysTimeAdvancedAtLeastMs(uint32_t current_ms,
                                 uint32_t baseline_ms,
                                 uint32_t min_advance_ms) noexcept {
    const uint32_t required = std::max<uint32_t>(1u, min_advance_ms);
    const uint32_t elapsed = current_ms - baseline_ms;
    return elapsed >= required && elapsed < 0x80000000u;
}

bool HasSysTimeAdvancedAtLeast1Ms(uint32_t current_ms, uint32_t baseline_ms) noexcept {
    return HasSysTimeAdvancedAtLeastMs(current_ms, baseline_ms, 1u);
}

SysGetTimeFn ResolveEngineSysGetTime(HMODULE rtl_module) noexcept {
    return ResolveTmRtlApi(rtl_module).sys_get_time;
}

bool ApplyStalledSysTimeGuard(uint8_t* time_manager_bytes,
                              uint32_t current_sys_ms,
                              uint32_t required_ms) noexcept {
    if (time_manager_bytes == nullptr) {
        return false;
    }
    const uint32_t req = std::max<uint32_t>(1u, required_ms);
    auto* const last_frame_ms = reinterpret_cast<uint32_t*>(
        time_manager_bytes + kTimeManagerLastFrameMsOffset);
    auto* const prev_sys_ms = reinterpret_cast<uint32_t*>(
        time_manager_bytes + kTimeManagerPrevSysTimeMsOffset);

    if (HasSysTimeAdvancedAtLeastMs(current_sys_ms, *prev_sys_ms, req) &&
        HasSysTimeAdvancedAtLeastMs(current_sys_ms, *last_frame_ms, req)) {
        return false;
    }

    const uint32_t safe_baseline = current_sys_ms - req;
    *prev_sys_ms = safe_baseline;
    *last_frame_ms = safe_baseline;
    return true;
}

bool EnforceNonZeroTimeManagerDeltas(TimeManagerTimeFieldsAbi* fields) noexcept {
    if (fields == nullptr) {
        return false;
    }

    bool repaired = false;
    if (fields->real_dt_ms == 0u || fields->cur_real_ms == fields->prev_real_ms) {
        fields->real_dt_ms = 1u;
        fields->cur_real_ms = fields->prev_real_ms + 1u;
        fields->real_dt_sec = 0.001f;
        repaired = true;
    }

    if (fields->game_dt_ms == 0u || fields->cur_game_ms == fields->prev_game_ms) {
        fields->game_dt_ms = 1u;
        fields->cur_game_ms = fields->prev_game_ms + 1u;
        fields->game_dt_sec = 0.001f;
        repaired = true;
    }

    return repaired;
}

void ScaledTimeFractionalAccumulator::Reset() noexcept {
    remainder_ms_ = 0.0;
    has_tracking_ = false;
    last_instance_ = nullptr;
    last_cur_game_ms_ = 0u;
    last_cur_real_ms_ = 0u;
}

ScaledTimeStepResult ScaledTimeFractionalAccumulator::ApplyPostTick(
    TimeManagerTimeFieldsAbi* fields,
    float time_scale,
    const void* time_manager_instance) noexcept {
    ScaledTimeStepResult result{};
    if (fields == nullptr) {
        return result;
    }

    const bool fractional_active =
        std::isfinite(time_scale) && time_scale > 0.0f && time_scale < 1.0f;
    if (!fractional_active) {
        if (remainder_ms_ != 0.0 || has_tracking_) {
            result.accumulator_reset = true;
        }
        Reset();
        result.scaled_delta_ms = fields->game_dt_ms;
        result.remainder_ms = 0.0;
        return result;
    }

    const bool huge_delta = (fields->real_dt_ms > kScaledTimeJumpDeltaThresholdMs);
    if (has_tracking_) {
        const bool instance_changed = (time_manager_instance != last_instance_);
        const bool clock_jumped =
            (fields->prev_game_ms != last_cur_game_ms_) ||
            (fields->prev_real_ms != last_cur_real_ms_);
        if (instance_changed || clock_jumped || huge_delta) {
            remainder_ms_ = 0.0;
            result.accumulator_reset = true;
        }
    } else if (huge_delta) {
        remainder_ms_ = 0.0;
        result.accumulator_reset = true;
    }

    if (fields->real_dt_ms == 0u) {
        has_tracking_ = true;
        last_instance_ = time_manager_instance;
        last_cur_game_ms_ = fields->cur_game_ms;
        last_cur_real_ms_ = fields->cur_real_ms;
        result.scaled_delta_ms = fields->game_dt_ms;
        result.remainder_ms = remainder_ms_;
        return result;
    }

    const double exact_ms =
        remainder_ms_ +
        static_cast<double>(fields->real_dt_ms) * static_cast<double>(time_scale);
    const double floored = std::floor(exact_ms);
    const double clamped_whole = std::clamp(
        floored, 0.0, static_cast<double>(std::numeric_limits<uint32_t>::max()));
    const uint32_t scaled_dt_ms = static_cast<uint32_t>(clamped_whole);

    double new_rem = exact_ms - static_cast<double>(scaled_dt_ms);
    if (!std::isfinite(new_rem) || new_rem < 0.0) {
        new_rem = 0.0;
    } else if (new_rem >= 1.0) {
        new_rem = std::nextafter(1.0, 0.0);
    }
    remainder_ms_ = new_rem;

    // fields->prev_game_ms (+0x08) was already copied from the previous cur_game_ms by
    // vanilla TimeManagerImpl::Tick; recompute +0x04/+0x0c/+0x10 consistently from it.
    fields->cur_game_ms = fields->prev_game_ms + scaled_dt_ms;
    fields->game_dt_ms = scaled_dt_ms;
    fields->game_dt_sec = static_cast<float>(scaled_dt_ms) * 0.001f;

    has_tracking_ = true;
    last_instance_ = time_manager_instance;
    last_cur_game_ms_ = fields->cur_game_ms;
    last_cur_real_ms_ = fields->cur_real_ms;

    result.applied = true;
    result.scaled_delta_ms = scaled_dt_ms;
    result.remainder_ms = remainder_ms_;
    return result;
}

const void* GetLiveTimeManagerPtr() noexcept {
    return g_pacer_state.live_time_manager.load(std::memory_order_acquire);
}

TimeManagerPostTickResult ApplyTimeManagerUpdatePostTick(
    TimeManagerTimeFieldsAbi* fields,
    float time_scale,
    ScaledTimeFractionalAccumulator& scaled_accum,
    const void* time_manager_instance) noexcept {
    TimeManagerPostTickResult out{};
    if (fields == nullptr) {
        return out;
    }

    const bool full_freeze = std::isfinite(time_scale) && time_scale == 0.0f;
    if (full_freeze) {
        // Keep real-time channel >= 1 ms on unpaused frames, but preserve exact zero scaled
        // game delta so frozen world/bot timers never drift by +1 ms/frame. TMPhysics
        // DRigidEngine::Step's channel[0] guard prevents ch[1].dt / 0.0f = +INF -> NaN.
        if (fields->real_dt_ms == 0u || fields->cur_real_ms == fields->prev_real_ms) {
            fields->real_dt_ms = 1u;
            fields->cur_real_ms = fields->prev_real_ms + 1u;
            fields->real_dt_sec = 0.001f;
        }
        out.scaled_step = scaled_accum.ApplyPostTick(fields, time_scale, time_manager_instance);
        fields->cur_game_ms = fields->prev_game_ms;
        fields->game_dt_ms = 0u;
        fields->game_dt_sec = 0.0f;
        out.scaled_step.scaled_delta_ms = 0u;
        out.scaled_step.remainder_ms = 0.0;
        out.full_freeze_zero_preserved = true;
        return out;
    }

    const bool fractional_active =
        std::isfinite(time_scale) && time_scale > 0.0f && time_scale < 1.0f;
    if (fractional_active) {
        // Keep unscaled real-time delta >= 1 ms on unpaused frames, then compute exact scaled
        // delta with double fractional-ms accumulation (preserving sub-ms carry across frames).
        if (fields->real_dt_ms == 0u || fields->cur_real_ms == fields->prev_real_ms) {
            fields->real_dt_ms = 1u;
            fields->cur_real_ms = fields->prev_real_ms + 1u;
            fields->real_dt_sec = 0.001f;
        }
        out.scaled_step = scaled_accum.ApplyPostTick(fields, time_scale, time_manager_instance);
        out.fractional_applied = out.scaled_step.applied;
        return out;
    }

    // Normal speed (scale >= 1.0f) or negative/non-finite scale: reset fractional remainder
    // cleanly and keep the Stage 1 non-zero delta guard active.
    out.scaled_step = scaled_accum.ApplyPostTick(fields, time_scale, time_manager_instance);
    out.nonzero_guard_repaired = EnforceNonZeroTimeManagerDeltas(fields);
    out.scaled_step.scaled_delta_ms = fields->game_dt_ms;
    return out;
}

void HybridFramePacer::Reset() noexcept {
    has_qpc_anchor_ = false;
    last_frame_end_qpc_ = 0;
    has_last_paced_ms_ = false;
    last_paced_ms_ = 0u;
}

void HybridFramePacer::Configure(const FramePacerConfig& config) noexcept {
    config_ = config;
    config_.fps_limit = ClampFpsLimit(config_.fps_limit);
    config_.spin_threshold_us = std::max<int64_t>(0, config_.spin_threshold_us);
    config_.catastrophic_stall_ms = std::max<int64_t>(0, config_.catastrophic_stall_ms);
}

FramePaceResult HybridFramePacer::PaceFrame(const FramePacerClock& clock,
                                            bool has_engine_last_ms,
                                            uint32_t engine_last_frame_ms,
                                            float time_scale,
                                            bool time_freeze_active) noexcept {
    FramePaceResult res{};
    if (clock.read_qpc == nullptr || clock.read_sys_time_ms == nullptr || clock.qpc_freq <= 0) {
        res.clock_failed = true;
        if (clock.request_quit != nullptr) {
            clock.request_quit(clock.user);
        }
        return res;
    }

    const uint32_t required_sys_ms =
        ComputeMinRealDtMsForTimeScale(time_scale, time_freeze_active, kMaxTimeScaleFloorMs);
    res.required_sys_advance_ms = required_sys_ms;

    const int64_t fps_interval_ticks = ComputeFrameIntervalTicks(config_.fps_limit, clock.qpc_freq);
    const int64_t floor_interval_ticks = ComputeMinFloorTicksMs(required_sys_ms, clock.qpc_freq);
    const int64_t interval_ticks = std::max(fps_interval_ticks, floor_interval_ticks);
    const int64_t spin_threshold_ticks =
        ComputeSpinThresholdTicks(clock.qpc_freq, config_.spin_threshold_us);

    int64_t now_qpc = clock.read_qpc(clock.user);
    bool used_qpc_target = false;
    int64_t target_qpc = now_qpc;

    if (!has_qpc_anchor_ || now_qpc < last_frame_end_qpc_) {
        res.anchor_reset = true;
    } else {
        target_qpc = last_frame_end_qpc_ + interval_ticks;
        if (now_qpc >= target_qpc) {
            // Frame overran target budget (hitch / loading / inactive sleep): do not accumulate debt.
            res.anchor_reset = true;
        } else {
            used_qpc_target = true;
            res.paced_qpc = true;

            // Phase 1: Coarse Sleep() while remaining > spin_threshold + 1 ms.
            if (clock.sleep_ms != nullptr) {
                while (now_qpc < target_qpc) {
                    if (clock.should_abort != nullptr && clock.should_abort(clock.user)) {
                        res.aborted = true;
                        break;
                    }
                    const uint32_t sleep_ms = ComputeCoarseSleepMs(
                        target_qpc - now_qpc, clock.qpc_freq, spin_threshold_ticks);
                    if (sleep_ms == 0u) {
                        break;
                    }
                    const int64_t before_sleep = now_qpc;
                    clock.sleep_ms(sleep_ms, clock.user);
                    res.total_sleep_ms += sleep_ms;
                    ++res.sleep_calls;
                    now_qpc = clock.read_qpc(clock.user);
                    if (now_qpc <= before_sleep) {
                        break;
                    }
                }
            }

            // Phase 2: High-precision QPC spin for the final <= spin_threshold window,
            // with frozen-QPC detection so a dead hardware counter never loops infinitely.
            uint32_t unchanged_qpc_spins = 0u;
            uint32_t frozen_qpc_sleeps = 0u;
            while (!res.aborted && now_qpc < target_qpc) {
                if (clock.should_abort != nullptr && clock.should_abort(clock.user)) {
                    res.aborted = true;
                    break;
                }
                const int64_t prev_qpc = now_qpc;
                if (config_.max_frozen_qpc_spin_polls > 0u &&
                    unchanged_qpc_spins >= config_.max_frozen_qpc_spin_polls) {
                    if (clock.sleep_ms != nullptr &&
                        (config_.max_frozen_clock_sleep_polls == 0u ||
                         frozen_qpc_sleeps < config_.max_frozen_clock_sleep_polls)) {
                        clock.sleep_ms(1u, clock.user);
                        res.total_sleep_ms += 1u;
                        ++res.sleep_calls;
                        ++frozen_qpc_sleeps;
                    } else {
                        res.clock_failed = true;
                        break;
                    }
                } else {
                    if (clock.spin_yield != nullptr) {
                        clock.spin_yield(clock.user);
                    }
                    ++res.qpc_spin_iters;
                }

                now_qpc = clock.read_qpc(clock.user);
                if (now_qpc <= prev_qpc) {
                    ++unchanged_qpc_spins;
                    if (config_.max_frozen_clock_sleep_polls > 0u &&
                        frozen_qpc_sleeps >= config_.max_frozen_clock_sleep_polls) {
                        res.clock_failed = true;
                        break;
                    }
                } else {
                    unchanged_qpc_spins = 0u;
                    frozen_qpc_sleeps = 0u;
                }
            }
        }
    }

    // Phase 3: Hard Sys_GetTime() advance floor (independent of QPC).
    // Never completes a normal frame without an actual Sys_GetTime() advance of >= required_sys_ms
    // (1 ms normal, >= ceil(1/scale) during time-freeze such as 5 ms at eg_timeFreezeScale = 0.2f).
    // Spins during the short spin window, then yields with Sleep(1) for delayed ticks (e.g. 27 ms+).
    // Only terminates without an actual tick on explicit abort (Shutdown/Quit) or catastrophic
    // hardware clock failure (which signals controlled Quit via request_quit).
    auto floor_satisfied = [&](uint32_t sys_ms) noexcept -> bool {
        if (has_engine_last_ms &&
            !HasSysTimeAdvancedAtLeastMs(sys_ms, engine_last_frame_ms, required_sys_ms)) {
            return false;
        }
        if (has_last_paced_ms_ &&
            !HasSysTimeAdvancedAtLeastMs(sys_ms, last_paced_ms_, required_sys_ms)) {
            return false;
        }
        return true;
    };

    uint32_t now_ms = clock.read_sys_time_ms(clock.user);
    if (!res.aborted && !res.clock_failed && !floor_satisfied(now_ms)) {
        res.floor_enforced = true;
        const int64_t floor_start_qpc = now_qpc;
        const int64_t catastrophic_ticks =
            (config_.catastrophic_stall_ms > 0)
                ? MicrosecondsToQpcTicks(
                      std::max<int64_t>(
                          config_.catastrophic_stall_ms,
                          static_cast<int64_t>(required_sys_ms) + 100) *
                          1000,
                      clock.qpc_freq)
                : 0;

        uint32_t unchanged_qpc_spins = 0u;
        uint32_t frozen_qpc_sleeps = 0u;

        while (!floor_satisfied(now_ms)) {
            if (clock.should_abort != nullptr && clock.should_abort(clock.user)) {
                res.aborted = true;
                break;
            }
            if (catastrophic_ticks > 0 && (now_qpc - floor_start_qpc) >= catastrophic_ticks) {
                res.clock_failed = true;
                break;
            }

            const int64_t prev_qpc = now_qpc;
            const bool within_spin_window =
                (now_qpc - floor_start_qpc) <= spin_threshold_ticks &&
                (config_.max_frozen_qpc_spin_polls == 0u ||
                 unchanged_qpc_spins < config_.max_frozen_qpc_spin_polls);

            bool slept_this_iter = false;
            if (within_spin_window) {
                if (clock.spin_yield != nullptr) {
                    clock.spin_yield(clock.user);
                }
                ++res.floor_spin_iters;
            } else if (clock.sleep_ms != nullptr) {
                clock.sleep_ms(1u, clock.user);
                res.total_sleep_ms += 1u;
                ++res.floor_sleep_calls;
                slept_this_iter = true;
            } else {
                if (config_.max_frozen_qpc_spin_polls > 0u &&
                    unchanged_qpc_spins >= config_.max_frozen_qpc_spin_polls) {
                    res.clock_failed = true;
                    break;
                }
                if (clock.spin_yield != nullptr) {
                    clock.spin_yield(clock.user);
                }
                ++res.floor_spin_iters;
            }

            now_qpc = clock.read_qpc(clock.user);
            now_ms = clock.read_sys_time_ms(clock.user);

            if (now_qpc <= prev_qpc) {
                ++unchanged_qpc_spins;
                if (slept_this_iter) {
                    ++frozen_qpc_sleeps;
                }
                if (config_.max_frozen_clock_sleep_polls > 0u &&
                    frozen_qpc_sleeps >= config_.max_frozen_clock_sleep_polls &&
                    !floor_satisfied(now_ms)) {
                    res.clock_failed = true;
                    break;
                }
            } else {
                unchanged_qpc_spins = 0u;
                frozen_qpc_sleeps = 0u;
            }
        }
    }

    if (res.clock_failed) {
        if (clock.request_quit != nullptr) {
            clock.request_quit(clock.user);
        }
        res.target_qpc = target_qpc;
        res.end_qpc = now_qpc;
        res.end_sys_time_ms = now_ms;
        return res;
    }

    if (!res.aborted) {
        // Drift-free anchor update: retain exact target_qpc on small normal wake jitter (<= interval/4)
        // so long-term FPS hits the exact requested cap; reset to now_qpc on larger overshoots or
        // hitch recovery so the following frame never bursts.
        if (used_qpc_target && now_qpc >= target_qpc) {
            const int64_t overshoot = now_qpc - target_qpc;
            const int64_t max_carry = interval_ticks / 4;
            if (overshoot <= max_carry) {
                last_frame_end_qpc_ = target_qpc;
            } else {
                last_frame_end_qpc_ = now_qpc;
                res.anchor_reset = true;
            }
        } else {
            last_frame_end_qpc_ = now_qpc;
        }
        has_qpc_anchor_ = true;

        last_paced_ms_ = now_ms;
        has_last_paced_ms_ = true;
    }

    res.target_qpc = target_qpc;
    res.end_qpc = now_qpc;
    res.end_sys_time_ms = now_ms;
    return res;
}

bool RegisterFramePacerPatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
        "REQ9_QpcFramePacer",
        "TMShooter.dll",
        &InstallFramePacerOnTmShooter,
        &UnloadFramePacerOnTmShooter,
        /*required=*/true);
}

} // namespace bw
