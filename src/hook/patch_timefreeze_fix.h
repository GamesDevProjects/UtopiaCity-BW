#pragma once

#include "hook/hook_manager.h"

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace bw {

// Exact Win32 x86 ABI offsets inside TMPhysics.dll DRigidEngine (verified identical in
// Steam EN 2006 0x61c36bc0 & Steam RU 2005 0x61c36c30 DRigidEngine::Do / Step).
inline constexpr size_t kRigidEngineTimeStepOffset = 0xE34u;
inline constexpr size_t kRigidEngineChannelsBeginOffset = 0xE84u;
inline constexpr size_t kRigidEngineChannelsEndOffset = 0xE88u;
inline constexpr size_t kRigidEngineMaxSaneChannels = 64u;

// Exact Win32 x86 ABI offsets inside TMShooter.dll eg::Creature (verified identical in
// Steam EN 2006 & Steam RU 2005 Creature::TimeTick and Weapon::Update).
inline constexpr size_t kCreatureTypeOffset = 0x4Cu;
inline constexpr int32_t kCreatureTypePlayer = 1;
inline constexpr size_t kCreatureCooldownTimerOffset = 0x3770u;

// Exact 12-byte Win32 x86 element layout of DRigidEngine's time channel vector at +0xE84..+0xE88:
// channel[0] = scaled world/bots time, channel[1] = unscaled player time.
struct RigidTimeChannelAbi {
    uint32_t prev_time_ms; // +0x00 (written by DRigidEngine::SetTime)
    uint32_t cur_time_ms;  // +0x04 (written by DRigidEngine::UpdateTime)
    float dt_or_factor;    // +0x08 (computed as dt_sec, then overwritten with dt_sec / m_fTimeStep)
};

static_assert(offsetof(RigidTimeChannelAbi, prev_time_ms) == 0x00u);
static_assert(offsetof(RigidTimeChannelAbi, cur_time_ms) == 0x04u);
static_assert(offsetof(RigidTimeChannelAbi, dt_or_factor) == 0x08u);
static_assert(sizeof(RigidTimeChannelAbi) == 0x0Cu);

// Exact Win32 x86 __thiscall function pointer types for hooked TMPhysics.dll & TMShooter.dll targets.
using RigidEngineStepFn = void(__thiscall*)(void* self);
using CreatureTimeTickFn = void(__thiscall*)(void* self);
using TimeManagerProviderFn = const void* (*)() noexcept;

struct TimeFreezePhysicsHookState {
    std::atomic<bool> active{false};
    std::atomic<RigidEngineStepFn> orig_rigid_engine_step{nullptr};
    std::atomic<bool> logged_zero_dt_guard{false};
};

struct TimeFreezeShooterHookState {
    std::atomic<bool> active{false};
    std::atomic<CreatureTimeTickFn> orig_creature_time_tick{nullptr};
    std::atomic<TimeManagerProviderFn> time_manager_provider{nullptr};
    std::atomic<bool> logged_bot_cooldown_scale{false};
};

// Resets hook state cleanly.
void ResetTimeFreezePhysicsHookState(TimeFreezePhysicsHookState& state) noexcept;
void ResetTimeFreezeShooterHookState(TimeFreezeShooterHookState& state) noexcept;

// Returns true iff channel timestamps represent a strictly positive forward delta in wrap-safe
// 32-bit unsigned modular arithmetic.
bool HasPositiveRigidChannelDelta(const RigidTimeChannelAbi& ch) noexcept;

// RAII guard applied before calling TMPhysics.dll DRigidEngine::Step (DRigidEngine::Do):
// whenever channel[0] (scaled world/bots) would produce m_fTimeStep == 0.0f while channel[1]
// (player, or any other channel) has positive dt > 0, temporarily gives channel[0] a 1 ms
// non-zero floor (prev_time_ms = cur_time_ms - 1u) so ch[1].dt / m_fTimeStep never produces
// +INF -> +INF * 0.0f = NaN in SimulationStep, and restores channel[0].prev_time_ms on scope exit.
class ScopedRigidChannel0Floor {
public:
    explicit ScopedRigidChannel0Floor(void* rigid_engine) noexcept;
    ~ScopedRigidChannel0Floor() noexcept;

    ScopedRigidChannel0Floor(const ScopedRigidChannel0Floor&) = delete;
    ScopedRigidChannel0Floor& operator=(const ScopedRigidChannel0Floor&) = delete;

    bool Applied() const noexcept { return applied_; }

private:
    RigidTimeChannelAbi* ch0_ = nullptr;
    uint32_t saved_prev_ms_ = 0u;
    uint32_t patched_prev_ms_ = 0u;
    bool applied_ = false;
};

// Pure helper compensating vanilla eg::Creature::TimeTick's unscaled (+0x20) subtraction on
// Creature + 0x3770 for non-player creatures during Time Freeze (0 < time_scale < 1):
// replaces the unscaled decrement with m_fScaledDeltaSec (+0x10), clamping at 0.0f, while
// leaving untouched any cooldown that was already <= 0.0f or modified/cleared by other logic.
bool CompensateBotCreatureCooldown(float cooldown_before,
                                   float& cooldown_after_io,
                                   float scaled_dt_sec,
                                   float unscaled_dt_sec,
                                   float time_scale) noexcept;

// Production detour entry points invoked by the MinHook trampolines and unit tests.
void RunRigidEngineStepDetour(TimeFreezePhysicsHookState& state, void* self);
void RunCreatureTimeTickDetour(TimeFreezeShooterHookState& state, void* self);

// Registers the Stage 2 VF-26 Time Freeze physics & Creature::TimeTick patches on
// TMPhysics.dll and TMShooter.dll (TimeManagerImpl::Tick fractional accumulation lives in
// patch_frame_pacer without double-hooking 0x69040e40).
bool RegisterTimeFreezeFixPatch(HookManager& hooks);

} // namespace bw
