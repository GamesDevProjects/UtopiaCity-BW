#include "hook/patch_timefreeze_fix.h"

#include "common/bw_logger.h"
#include "common/bw_signatures.h"
#include "hook/patch_frame_pacer.h"

#include <algorithm>
#include <cmath>

namespace bw {

namespace {

TimeFreezePhysicsHookState g_tf_physics{};
TimeFreezeShooterHookState g_tf_shooter{};

void __fastcall DetourRigidEngineStep(void* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    RunRigidEngineStepDetour(g_tf_physics, self);
}

void __fastcall DetourCreatureTimeTick(void* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    RunCreatureTimeTickDetour(g_tf_shooter, self);
}

bool InstallTimeFreezeOnPhysics(HMODULE physics_mod, const PatchContext& ctx) {
    ResetTimeFreezePhysicsHookState(g_tf_physics);

    RigidEngineStepFn orig_step = nullptr;
    if (!ctx.hooks->CreateSignatureHook(
            physics_mod,
            kSigRigidEngineStep,
            reinterpret_cast<void*>(&DetourRigidEngineStep),
            reinterpret_cast<void**>(&orig_step))) {
        Logger::Log(LogLevel::Error,
                    "timefreeze",
                    "TMPhysics.dll: failed to install VF-26 DRigidEngine::Step hook");
        return false;
    }

    g_tf_physics.orig_rigid_engine_step.store(orig_step, std::memory_order_release);
    g_tf_physics.active.store(true, std::memory_order_release);

    Logger::Log(LogLevel::Info,
                "timefreeze",
                "TMPhysics.dll: VF-26 DRigidEngine::Step zero-dt divide-by-zero guard active");
    return true;
}

void UnloadTimeFreezeOnPhysics(HMODULE /*physics_mod*/) {
    ResetTimeFreezePhysicsHookState(g_tf_physics);
}

bool InstallTimeFreezeOnShooter(HMODULE shooter_mod, const PatchContext& ctx) {
    ResetTimeFreezeShooterHookState(g_tf_shooter);

    CreatureTimeTickFn orig_time_tick = nullptr;
    if (!ctx.hooks->CreateExportHook(
            shooter_mod,
            kExportCreatureTimeTick,
            reinterpret_cast<void*>(&DetourCreatureTimeTick),
            reinterpret_cast<void**>(&orig_time_tick),
            "VF26_CreatureTimeTick")) {
        Logger::Log(LogLevel::Error,
                    "timefreeze",
                    "TMShooter.dll: failed to install VF-26 eg::Creature::TimeTick export hook");
        return false;
    }

    g_tf_shooter.orig_creature_time_tick.store(orig_time_tick, std::memory_order_release);
    g_tf_shooter.time_manager_provider.store(&GetLiveTimeManagerPtr, std::memory_order_release);
    g_tf_shooter.active.store(true, std::memory_order_release);

    Logger::Log(LogLevel::Info,
                "timefreeze",
                "TMShooter.dll: VF-26 bot Creature::TimeTick scaled cooldown compensation active");
    return true;
}

void UnloadTimeFreezeOnShooter(HMODULE /*shooter_mod*/) {
    ResetTimeFreezeShooterHookState(g_tf_shooter);
}

} // namespace

void ResetTimeFreezePhysicsHookState(TimeFreezePhysicsHookState& state) noexcept {
    state.active.store(false, std::memory_order_release);
    state.orig_rigid_engine_step.store(nullptr, std::memory_order_release);
    state.logged_zero_dt_guard.store(false, std::memory_order_release);
}

void ResetTimeFreezeShooterHookState(TimeFreezeShooterHookState& state) noexcept {
    state.active.store(false, std::memory_order_release);
    state.orig_creature_time_tick.store(nullptr, std::memory_order_release);
    state.time_manager_provider.store(nullptr, std::memory_order_release);
    state.logged_bot_cooldown_scale.store(false, std::memory_order_release);
}

bool HasPositiveRigidChannelDelta(const RigidTimeChannelAbi& ch) noexcept {
    const uint32_t delta = ch.cur_time_ms - ch.prev_time_ms;
    return delta > 0u && delta < 0x80000000u;
}

ScopedRigidChannel0Floor::ScopedRigidChannel0Floor(void* rigid_engine) noexcept {
    if (rigid_engine == nullptr) {
        return;
    }

    const auto* bytes = static_cast<const uint8_t*>(rigid_engine);
    auto* begin = *reinterpret_cast<RigidTimeChannelAbi* const*>(
        bytes + kRigidEngineChannelsBeginOffset);
    auto* end = *reinterpret_cast<RigidTimeChannelAbi* const*>(
        bytes + kRigidEngineChannelsEndOffset);
    if (begin == nullptr || end == nullptr || end <= begin) {
        return;
    }

    const uintptr_t span =
        reinterpret_cast<uintptr_t>(end) - reinterpret_cast<uintptr_t>(begin);
    if ((span % sizeof(RigidTimeChannelAbi)) != 0u) {
        return;
    }

    const size_t count = span / sizeof(RigidTimeChannelAbi);
    if (count < 2u || count > kRigidEngineMaxSaneChannels) {
        return;
    }

    // Only intervene when channel[0] (scaled world/bots) would produce m_fTimeStep == 0.0f
    // while channel[1] (player) or another active channel has positive dt > 0.
    if (begin[0].cur_time_ms != begin[0].prev_time_ms) {
        return;
    }

    bool any_other_positive = false;
    for (size_t i = 1u; i < count; ++i) {
        if (HasPositiveRigidChannelDelta(begin[i])) {
            any_other_positive = true;
            break;
        }
    }
    if (!any_other_positive) {
        return;
    }

    ch0_ = &begin[0];
    saved_prev_ms_ = begin[0].prev_time_ms;
    patched_prev_ms_ = begin[0].cur_time_ms - 1u;
    begin[0].prev_time_ms = patched_prev_ms_;
    applied_ = true;
}

ScopedRigidChannel0Floor::~ScopedRigidChannel0Floor() noexcept {
    if (applied_ && ch0_ != nullptr && ch0_->prev_time_ms == patched_prev_ms_) {
        ch0_->prev_time_ms = saved_prev_ms_;
    }
}

bool CompensateBotCreatureCooldown(float cooldown_before,
                                   float& cooldown_after_io,
                                   float scaled_dt_sec,
                                   float unscaled_dt_sec,
                                   float time_scale) noexcept {
    if (!std::isfinite(time_scale) || time_scale < 0.0f || time_scale >= 1.0f) {
        return false;
    }
    if (!std::isfinite(cooldown_before) || cooldown_before <= 0.0f) {
        return false;
    }
    if (!std::isfinite(cooldown_after_io) ||
        !std::isfinite(scaled_dt_sec) ||
        !std::isfinite(unscaled_dt_sec)) {
        return false;
    }
    if (unscaled_dt_sec <= 0.0f || scaled_dt_sec < 0.0f) {
        return false;
    }

    // Verify vanilla Creature::TimeTick actually performed `cooldown -= m_fUnscaledDeltaSec`
    // rather than resetting or reassigning the cooldown inside anim/controller updates.
    const float actual_drop = cooldown_before - cooldown_after_io;
    const float tol = std::max({1e-4f, unscaled_dt_sec * 1e-3f, std::fabs(cooldown_before) * 1e-5f});
    if (std::fabs(actual_drop - unscaled_dt_sec) > tol) {
        return false;
    }

    cooldown_after_io = std::max(0.0f, cooldown_before - scaled_dt_sec);
    return true;
}

void RunRigidEngineStepDetour(TimeFreezePhysicsHookState& state, void* self) {
    const RigidEngineStepFn orig =
        state.orig_rigid_engine_step.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return;
    }
    if (!state.active.load(std::memory_order_acquire) || self == nullptr) {
        orig(self);
        return;
    }

    ScopedRigidChannel0Floor ch0_guard(self);
    if (ch0_guard.Applied() &&
        !state.logged_zero_dt_guard.exchange(true, std::memory_order_acq_rel)) {
        Logger::Log(LogLevel::Info,
                    "timefreeze",
                    "DRigidEngine::Step applied 1 ms channel[0] floor to prevent +INF/NaN player physics");
    }

    orig(self);
}

void RunCreatureTimeTickDetour(TimeFreezeShooterHookState& state, void* self) {
    const CreatureTimeTickFn orig =
        state.orig_creature_time_tick.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return;
    }
    if (!state.active.load(std::memory_order_acquire) || self == nullptr) {
        orig(self);
        return;
    }

    auto* const creature_bytes = static_cast<uint8_t*>(self);
    const int32_t creature_type =
        *reinterpret_cast<const int32_t*>(creature_bytes + kCreatureTypeOffset);
    if (creature_type == kCreatureTypePlayer) {
        orig(self);
        return;
    }

    const TimeManagerProviderFn provider =
        state.time_manager_provider.load(std::memory_order_acquire);
    const void* tm = (provider != nullptr) ? provider() : nullptr;
    if (tm == nullptr) {
        orig(self);
        return;
    }

    const auto* const tm_bytes = static_cast<const uint8_t*>(tm);
    const float time_scale =
        *reinterpret_cast<const float*>(tm_bytes + kTimeManagerTimeScaleOffset);
    if (!std::isfinite(time_scale) || time_scale < 0.0f || time_scale >= 1.0f) {
        orig(self);
        return;
    }

    const float scaled_dt_sec =
        *reinterpret_cast<const float*>(tm_bytes + kTimeManagerGameDtSecOffset);
    const float unscaled_dt_sec =
        *reinterpret_cast<const float*>(tm_bytes + kTimeManagerRealDtSecOffset);
    const float cooldown_before =
        *reinterpret_cast<const float*>(creature_bytes + kCreatureCooldownTimerOffset);

    orig(self);

    float cooldown_after =
        *reinterpret_cast<const float*>(creature_bytes + kCreatureCooldownTimerOffset);
    if (CompensateBotCreatureCooldown(
            cooldown_before, cooldown_after, scaled_dt_sec, unscaled_dt_sec, time_scale)) {
        *reinterpret_cast<float*>(creature_bytes + kCreatureCooldownTimerOffset) = cooldown_after;
        if (!state.logged_bot_cooldown_scale.exchange(true, std::memory_order_acq_rel)) {
            Logger::Logf(LogLevel::Info,
                         "timefreeze",
                         "Creature::TimeTick scaled bot cooldown by m_fScaledDeltaSec "
                         "(type=%d, scale=%.3f, scaled_dt=%.4f, unscaled_dt=%.4f)",
                         creature_type,
                         static_cast<double>(time_scale),
                         static_cast<double>(scaled_dt_sec),
                         static_cast<double>(unscaled_dt_sec));
        }
    }
}

bool RegisterTimeFreezeFixPatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
               "vf26_timefreeze_physics",
               "TMPhysics.dll",
               &InstallTimeFreezeOnPhysics,
               &UnloadTimeFreezeOnPhysics,
               /*required=*/true) &&
           hooks.RegisterModulePatch(
               "vf26_timefreeze_shooter",
               "TMShooter.dll",
               &InstallTimeFreezeOnShooter,
               &UnloadTimeFreezeOnShooter,
               /*required=*/true);
}

} // namespace bw
