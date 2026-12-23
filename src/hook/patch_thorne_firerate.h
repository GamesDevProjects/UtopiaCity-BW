#pragma once

#include "hook/hook_manager.h"
#include "hook/tmrtl_api.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <string_view>

namespace bw {

// Exported C++ symbols in TMAI.dll (100% identical mangled names in Steam EN 2006 & Steam RU 2005).
inline constexpr const char* kExportBotObjectSetAttackPauseDuarations =
    "?SetAttackPauseDuarations@IBotObject@ai@@QAEXII@Z";
inline constexpr const char* kExportBotObjectGetName =
    "?GetName@IBotObject@ai@@QBE?AVtmstring@com@@XZ";

inline constexpr std::array<const char*, 2> kThorneFireRateTmaiExports = {{
    kExportBotObjectSetAttackPauseDuarations,
    kExportBotObjectGetName,
}};

// VF-28 Thorne boss burst/pause override constants.
// Thorne's equipped Tornado (inv_autogun) enforces MinBurstPerFire=3 at 14 rounds/sec
// (214.3 ms minimum burst lockout). Vanilla torn.bot sets (100, 100) ms, so the 100 ms
// pause expires before the 214.3 ms minimum burst finishes and Weapon::AttackEnd never fires.
inline constexpr std::string_view kThorneBotName = "Torn";
inline constexpr uint32_t kThorneBrokenCycleMaxMs = 220u;
inline constexpr uint32_t kThorneMinSafePauseMs = 250u;
inline constexpr uint32_t kThorneOverrideBurstMs = 300u;
inline constexpr uint32_t kThorneOverridePauseMs = 800u;

// Exact Win32 x86 __thiscall ABI of TMAI.dll ai::IBotObject::SetAttackPauseDuarations
// (EN 0x1001ca00 / RU 0x1001c930, ret 8).
using BotSetAttackPauseDurationsFn = void(__thiscall*)(void* self,
                                                       uint32_t burst_ms,
                                                       uint32_t pause_ms);

// Exact Win32 x86 __thiscall ABI of TMAI.dll ai::IBotObject::GetName
// (EN 0x10001940 / RU 0x10001920, ret 4): hidden sret com::tmstring* is passed as the first
// stack argument, populated with an owning refcount-incremented repository, and returned in EAX.
using BotGetNameFn = TmString*(__thiscall*)(const void* self, TmString* sret_out);

// RAII owner for an engine-returned sret com::tmstring that deterministically releases its
// refcount via TMRtl's ReleaseTmString on every exit path (normal return or exception unwind).
class ScopedSretTmString {
public:
    explicit ScopedSretTmString(const TmRtlApi& api) noexcept : api_(api) {}
    ~ScopedSretTmString() noexcept { ReleaseTmString(api_, str_); }

    ScopedSretTmString(const ScopedSretTmString&) = delete;
    ScopedSretTmString& operator=(const ScopedSretTmString&) = delete;

    TmString* OutPtr() noexcept { return &str_; }
    const TmString* Ptr() const noexcept { return &str_; }
    std::string_view View() const noexcept { return ReadTmString(&str_); }

private:
    TmRtlApi api_{};
    TmString str_{nullptr};
};

struct BotAttackPauseDurations {
    uint32_t burst_ms = 0u;
    uint32_t pause_ms = 0u;
    bool overridden = false;
};

struct ThorneFireRateHookState {
    std::atomic<bool> active{false};
    std::atomic<BotSetAttackPauseDurationsFn> orig_set_attack_pause_durations{nullptr};
    std::atomic<BotGetNameFn> bot_get_name{nullptr};
    std::atomic<uint32_t> override_count{0u};
    TmRtlApi rtl_api{};
};

// Resets hook state cleanly (used during install initialization, unload, and unit tests).
void ResetThorneFireRateHookState(ThorneFireRateHookState& state) noexcept;

// Returns true iff bot_name equals "Torn" (ASCII case-insensitive exact match).
bool IsThorneBotName(std::string_view bot_name) noexcept;

// Overflow-safe check for Thorne's broken burst/pause timing:
// returns true when (uint64_t(burst_ms) + uint64_t(pause_ms) <= 220) || (pause_ms < 250).
bool IsThorneBrokenFireRate(uint32_t burst_ms, uint32_t pause_ms) noexcept;

// Resolves final (burst_ms, pause_ms) for a bot: overrides "Torn" when broken timing is
// detected to (300, 800) ms, and passes all other bots or non-bugged timings through untouched.
BotAttackPauseDurations ResolveBotAttackPauseDurations(std::string_view bot_name,
                                                       uint32_t burst_ms,
                                                       uint32_t pause_ms) noexcept;

// Production detour body invoked by the MinHook trampoline and directly tested by unit tests.
void RunBotSetAttackPauseDurationsDetour(ThorneFireRateHookState& state,
                                         void* self,
                                         uint32_t burst_ms,
                                         uint32_t pause_ms);

// Registers the Stage 2 VF-28 Thorne boss fire-rate patch on TMAI.dll.
bool RegisterThorneFireRatePatch(HookManager& hooks);

} // namespace bw
