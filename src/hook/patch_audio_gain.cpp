#include "hook/patch_audio_gain.h"

#include "common/bw_logger.h"
#include "common/bw_signatures.h"

#include <windows.h>

#include <cstring>

namespace bw {

namespace {

constexpr uint32_t kMaxAudioGainLogsPerCategory = 8u;

AudioGainHookState g_audio_gain_state{};

char AsciiToLower(char ch) noexcept {
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<char>(ch + ('a' - 'A'));
    }
    return ch;
}

bool EqualsAsciiIgnoreCase(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0u; i < a.size(); ++i) {
        if (AsciiToLower(a[i]) != AsciiToLower(b[i])) {
            return false;
        }
    }
    return true;
}

// Detour for TMSound.dll SoundInstance::CalcEffectiveGain (EN & RU 0x614120b0).
// Win32 x86 __thiscall with zero stack arguments maps to __fastcall(this, edx) with ret 0
// and returns the effective linear gain float in x87 ST(0).
float __fastcall DetourCalcEffectiveGain(void* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    return RunCalcEffectiveGainDetour(g_audio_gain_state, self);
}

bool InstallAudioGainOnTmSound(HMODULE sound_mod, const PatchContext& ctx) {
    ResetAudioGainHookState(g_audio_gain_state);

    SoundCalcEffectiveGainFn orig_calc_gain = nullptr;
    const bool ok = ctx.hooks->CreateSignatureHook(
        sound_mod,
        kSigSoundInstanceCalcEffectiveGain,
        reinterpret_cast<void*>(&DetourCalcEffectiveGain),
        reinterpret_cast<void**>(&orig_calc_gain));

    if (!ok) {
        Logger::Log(LogLevel::Error,
                    "audio_gain",
                    "TMSound.dll: failed to install VF-35 SoundInstance::CalcEffectiveGain hook");
        return false;
    }

    g_audio_gain_state.orig_calc_effective_gain.store(orig_calc_gain, std::memory_order_release);
    g_audio_gain_state.active.store(true, std::memory_order_release);

    Logger::Log(LogLevel::Info,
                "audio_gain",
                "TMSound.dll: VF-35 alarm (-12 dB) and metal door (-6 dB) gain balance active");
    return true;
}

void UnloadAudioGainOnTmSound(HMODULE /*sound_mod*/) {
    ResetAudioGainHookState(g_audio_gain_state);
}

} // namespace

void ResetAudioGainHookState(AudioGainHookState& state) noexcept {
    state.active.store(false, std::memory_order_release);
    state.orig_calc_effective_gain.store(nullptr, std::memory_order_release);
    state.attenuated_alarm_count.store(0u, std::memory_order_release);
    state.attenuated_door_count.store(0u, std::memory_order_release);
}

std::string_view ExtractAudioFileBasename(std::string_view path) noexcept {
    if (path.empty()) {
        return {};
    }
    const size_t sep = path.find_last_of("/\\");
    if (sep == std::string_view::npos) {
        return path;
    }
    return path.substr(sep + 1u);
}

float GetAudioGainMultiplier(std::string_view sound_path) noexcept {
    const std::string_view base = ExtractAudioFileBasename(sound_path);
    if (base.empty()) {
        return 1.0f;
    }

    if (EqualsAsciiIgnoreCase(base, "alarm01.wav") ||
        EqualsAsciiIgnoreCase(base, "alarm02.wav")) {
        return kAudioGainAlarmMultiplier;
    }

    if (EqualsAsciiIgnoreCase(base, "metal_door_open1.wav") ||
        EqualsAsciiIgnoreCase(base, "metal_door_open2.wav")) {
        return kAudioGainMetalDoorMultiplier;
    }

    return 1.0f;
}

std::string_view ReadSoundInstanceFileName(const void* sound_instance) noexcept {
    if (sound_instance == nullptr) {
        return {};
    }

    const auto* const inst_bytes = static_cast<const uint8_t*>(sound_instance);
    const void* resource = nullptr;
    std::memcpy(&resource, inst_bytes + kSoundInstanceResourceOffset, sizeof(resource));
    if (resource == nullptr) {
        return {};
    }

    const auto* const res_bytes = static_cast<const uint8_t*>(resource);
    const auto* const file_name_str =
        reinterpret_cast<const TmString*>(res_bytes + kSoundResourceFileNameOffset);
    return ReadTmString(file_name_str);
}

float RunCalcEffectiveGainDetour(AudioGainHookState& state, void* self) {
    const SoundCalcEffectiveGainFn orig =
        state.orig_calc_effective_gain.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return 0.0f;
    }

    const float gain = orig(self);
    if (!state.active.load(std::memory_order_acquire) || self == nullptr) {
        return gain;
    }

    const std::string_view file_name = ReadSoundInstanceFileName(self);
    const float multiplier = GetAudioGainMultiplier(file_name);
    if (multiplier == 1.0f) {
        return gain;
    }

    const float adjusted = gain * multiplier;
    if (multiplier == kAudioGainAlarmMultiplier) {
        const uint32_t count =
            state.attenuated_alarm_count.fetch_add(1u, std::memory_order_acq_rel) + 1u;
        if (count <= kMaxAudioGainLogsPerCategory) {
            Logger::Logf(LogLevel::Info,
                         "audio_gain",
                         "VF-35 attenuated alarm '%.*s' gain %.4f -> %.4f (-12 dB)",
                         static_cast<int>(file_name.size()),
                         file_name.data(),
                         static_cast<double>(gain),
                         static_cast<double>(adjusted));
        }
    } else if (multiplier == kAudioGainMetalDoorMultiplier) {
        const uint32_t count =
            state.attenuated_door_count.fetch_add(1u, std::memory_order_acq_rel) + 1u;
        if (count <= kMaxAudioGainLogsPerCategory) {
            Logger::Logf(LogLevel::Info,
                         "audio_gain",
                         "VF-35 attenuated metal door '%.*s' gain %.4f -> %.4f (-6 dB)",
                         static_cast<int>(file_name.size()),
                         file_name.data(),
                         static_cast<double>(gain),
                         static_cast<double>(adjusted));
        }
    }

    return adjusted;
}

bool RegisterAudioGainPatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
        "vf35_audio_gain",
        "TMSound.dll",
        &InstallAudioGainOnTmSound,
        &UnloadAudioGainOnTmSound,
        /*required=*/true);
}

} // namespace bw
