#include "hook/patch_thorne_firerate.h"

#include "common/bw_logger.h"

#include <windows.h>

namespace bw {

namespace {

constexpr uint32_t kMaxOverrideLogs = 8u;

ThorneFireRateHookState g_thorne_state{};

char AsciiToLower(char ch) noexcept {
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<char>(ch + ('a' - 'A'));
    }
    return ch;
}

void __fastcall DetourSetAttackPauseDuarations(void* self,
                                               void* /*edx*/,
                                               uint32_t burst_ms,
                                               uint32_t pause_ms) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    RunBotSetAttackPauseDurationsDetour(g_thorne_state, self, burst_ms, pause_ms);
}

bool InstallThorneFireRateOnTmai(HMODULE tmai_mod, const PatchContext& ctx) {
    ResetThorneFireRateHookState(g_thorne_state);

    // TMAI.dll statically imports TMRtl.dll, so TMRtl.dll is loaded before TMAI.dll runs.
    // Require TMRtl string release exports before hooking so sret com::tmstring never leaks.
    const HMODULE tmrtl_mod = GetModuleHandleW(L"TMRtl.dll");
    const TmRtlApi rtl_api = ResolveTmRtlApi(tmrtl_mod);
    if (!rtl_api.HasStringReleaseApi()) {
        Logger::Log(LogLevel::Error,
                    "thorne_firerate",
                    "TMAI.dll: failed to resolve TMRtl.dll com::tmstring release exports");
        return false;
    }

    const auto get_name = reinterpret_cast<BotGetNameFn>(
        GetProcAddress(tmai_mod, kExportBotObjectGetName));
    if (get_name == nullptr) {
        Logger::Log(LogLevel::Error,
                    "thorne_firerate",
                    "TMAI.dll: failed to resolve exported ai::IBotObject::GetName");
        return false;
    }

    BotSetAttackPauseDurationsFn orig_set_durations = nullptr;
    if (!ctx.hooks->CreateExportHook(
            tmai_mod,
            kExportBotObjectSetAttackPauseDuarations,
            reinterpret_cast<void*>(&DetourSetAttackPauseDuarations),
            reinterpret_cast<void**>(&orig_set_durations),
            "VF28_BotObjectSetAttackPauseDuarations")) {
        Logger::Log(LogLevel::Error,
                    "thorne_firerate",
                    "TMAI.dll: failed to install VF-28 SetAttackPauseDuarations export hook");
        return false;
    }

    g_thorne_state.rtl_api = rtl_api;
    g_thorne_state.bot_get_name.store(get_name, std::memory_order_release);
    g_thorne_state.orig_set_attack_pause_durations.store(orig_set_durations,
                                                         std::memory_order_release);
    g_thorne_state.active.store(true, std::memory_order_release);

    Logger::Log(LogLevel::Info,
                "thorne_firerate",
                "TMAI.dll: VF-28 Thorne boss burst/pause override active (300/800 ms)");
    return true;
}

void UnloadThorneFireRateOnTmai(HMODULE /*tmai_mod*/) {
    ResetThorneFireRateHookState(g_thorne_state);
}

} // namespace

void ResetThorneFireRateHookState(ThorneFireRateHookState& state) noexcept {
    state.active.store(false, std::memory_order_release);
    state.orig_set_attack_pause_durations.store(nullptr, std::memory_order_release);
    state.bot_get_name.store(nullptr, std::memory_order_release);
    state.override_count.store(0u, std::memory_order_release);
    state.rtl_api = TmRtlApi{};
}

bool IsThorneBotName(std::string_view bot_name) noexcept {
    if (bot_name.size() != kThorneBotName.size()) {
        return false;
    }
    for (size_t i = 0u; i < kThorneBotName.size(); ++i) {
        if (AsciiToLower(bot_name[i]) != AsciiToLower(kThorneBotName[i])) {
            return false;
        }
    }
    return true;
}

bool IsThorneBrokenFireRate(uint32_t burst_ms, uint32_t pause_ms) noexcept {
    const uint64_t cycle_ms =
        static_cast<uint64_t>(burst_ms) + static_cast<uint64_t>(pause_ms);
    return (cycle_ms <= static_cast<uint64_t>(kThorneBrokenCycleMaxMs)) ||
           (pause_ms < kThorneMinSafePauseMs);
}

BotAttackPauseDurations ResolveBotAttackPauseDurations(std::string_view bot_name,
                                                       uint32_t burst_ms,
                                                       uint32_t pause_ms) noexcept {
    BotAttackPauseDurations resolved{burst_ms, pause_ms, false};
    if (IsThorneBotName(bot_name) && IsThorneBrokenFireRate(burst_ms, pause_ms)) {
        resolved.burst_ms = kThorneOverrideBurstMs;
        resolved.pause_ms = kThorneOverridePauseMs;
        resolved.overridden = true;
    }
    return resolved;
}

void RunBotSetAttackPauseDurationsDetour(ThorneFireRateHookState& state,
                                         void* self,
                                         uint32_t burst_ms,
                                         uint32_t pause_ms) {
    const BotSetAttackPauseDurationsFn orig =
        state.orig_set_attack_pause_durations.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return;
    }

    if (!state.active.load(std::memory_order_acquire) || self == nullptr) {
        orig(self, burst_ms, pause_ms);
        return;
    }

    const BotGetNameFn get_name = state.bot_get_name.load(std::memory_order_acquire);
    if (get_name == nullptr || !state.rtl_api.HasStringReleaseApi()) {
        orig(self, burst_ms, pause_ms);
        return;
    }

    BotAttackPauseDurations resolved{burst_ms, pause_ms, false};
    {
        // Release sret com::tmstring deterministically before invoking orig(...) and on any unwind.
        ScopedSretTmString bot_name(state.rtl_api);
        (void)get_name(self, bot_name.OutPtr());
        resolved = ResolveBotAttackPauseDurations(bot_name.View(), burst_ms, pause_ms);
    }

    if (resolved.overridden) {
        const uint32_t count =
            state.override_count.fetch_add(1u, std::memory_order_acq_rel) + 1u;
        if (count <= kMaxOverrideLogs) {
            Logger::Logf(LogLevel::Info,
                         "thorne_firerate",
                         "VF-28 Torn burst/pause overridden (%u, %u) -> (%u, %u) ms",
                         burst_ms,
                         pause_ms,
                         resolved.burst_ms,
                         resolved.pause_ms);
        }
    }

    orig(self, resolved.burst_ms, resolved.pause_ms);
}

bool RegisterThorneFireRatePatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
        "vf28_thorne_firerate",
        "TMAI.dll",
        &InstallThorneFireRateOnTmai,
        &UnloadThorneFireRateOnTmai,
        /*required=*/true);
}

} // namespace bw
