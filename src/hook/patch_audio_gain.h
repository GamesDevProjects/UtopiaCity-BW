#pragma once

#include "hook/hook_manager.h"
#include "hook/tmrtl_api.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace bw {

// Verified Win32 x86 MSVC 7.1 struct offsets in TMSound.dll (identical in Steam EN 2006 & RU 2005).
inline constexpr size_t kSoundInstanceResourceOffset = 0x40u; // SoundInstance::m_pResource (SoundResource*)
inline constexpr size_t kSoundResourceFileNameOffset = 0x34u; // SoundResource::m_FileName (com::tmstring)

// Targeted linear gain attenuation factors applied on top of vanilla CalcEffectiveGain
// (DirectSound DSChannel::SetVolume converts linear gain via log2 while respecting s_soundVolume).
inline constexpr float kAudioGainAlarmMultiplier = 0.25f;     // -12 dB (alarm01.wav, alarm02.wav)
inline constexpr float kAudioGainMetalDoorMultiplier = 0.5f;  // -6 dB (metal_door_open1.wav, metal_door_open2.wav)

// Exact Win32 x86 __thiscall ABI in TMSound.dll (verified EN & RU 0x614120b0):
// float __thiscall SoundInstance::CalcEffectiveGain(SoundInstance* this), ret 0, float in x87 ST(0).
using SoundCalcEffectiveGainFn = float(__thiscall*)(void* self);

struct AudioGainHookState {
    std::atomic<bool> active{false};
    std::atomic<SoundCalcEffectiveGainFn> orig_calc_effective_gain{nullptr};
    std::atomic<uint32_t> attenuated_alarm_count{0u};
    std::atomic<uint32_t> attenuated_door_count{0u};
};

// Resets all VF-35 hook pointers and diagnostic counters cleanly.
void ResetAudioGainHookState(AudioGainHookState& state) noexcept;

// Extracts the trailing filename component from a sound path, handling both '/' and '\\'.
std::string_view ExtractAudioFileBasename(std::string_view path) noexcept;

// Returns the linear gain multiplier for `sound_path` based on an exact ASCII case-insensitive
// match of its basename:
// - alarm01.wav / alarm02.wav -> 0.25f (-12 dB)
// - metal_door_open1.wav / metal_door_open2.wav -> 0.5f (-6 dB)
// - all other sounds (or empty path) -> 1.0f (passthrough)
float GetAudioGainMultiplier(std::string_view sound_path) noexcept;

// Safely reads SoundInstance::m_pResource (+0x40) -> SoundResource::m_FileName (+0x34)
// via ReadTmString, returning an empty view if either pointer or string is null/empty.
std::string_view ReadSoundInstanceFileName(const void* sound_instance) noexcept;

// Production detour body invoked by the MinHook trampoline and directly tested by unit tests.
float RunCalcEffectiveGainDetour(AudioGainHookState& state, void* self);

// Registers the Stage 2 VF-35 audio gain balance patch on TMSound.dll.
bool RegisterAudioGainPatch(HookManager& hooks);

} // namespace bw
