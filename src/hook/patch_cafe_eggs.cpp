#include "hook/patch_cafe_eggs.h"

#include "common/bw_logger.h"

#include <windows.h>

#include <string_view>

namespace bw {

namespace {

constexpr uint32_t kMaxSuppressedLogs = 8u;

CafeEggsHookState g_cafe_eggs_state{};

bool IsAsciiWhitespace(char ch) noexcept {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\v' || ch == '\f';
}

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

// Detour for TMShooter.dll eg::Player::Command_Hit (EN 0x6900b974 / RU 0x6900b97e).
// Win32 x86 __thiscall with one stack argument maps to __fastcall(this, edx, cmd_line) with ret 4.
void __fastcall DetourPlayerCommandHit(void* self, void* /*edx*/, const char* cmd_line) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    RunPlayerCommandHitDetour(g_cafe_eggs_state, self, cmd_line);
}

bool InstallCafeEggsOnShooter(HMODULE shooter_mod, const PatchContext& ctx) {
    ResetCafeEggsHookState(g_cafe_eggs_state);

    PlayerCommandHitFn orig_command_hit = nullptr;
    if (!ctx.hooks->CreateExportHook(
            shooter_mod,
            kExportPlayerCommandHit,
            reinterpret_cast<void*>(&DetourPlayerCommandHit),
            reinterpret_cast<void**>(&orig_command_hit),
            "VF30_PlayerCommandHit")) {
        Logger::Log(LogLevel::Error,
                    "cafe_eggs",
                    "TMShooter.dll: failed to install VF-30 eg::Player::Command_Hit export hook");
        return false;
    }

    g_cafe_eggs_state.orig_command_hit.store(orig_command_hit, std::memory_order_release);
    g_cafe_eggs_state.active.store(true, std::memory_order_release);

    Logger::Log(LogLevel::Info,
                "cafe_eggs",
                "TMShooter.dll: VF-30 Cafe glowing eggs damage filter active ('Player_hit 20')");
    return true;
}

void UnloadCafeEggsOnShooter(HMODULE /*shooter_mod*/) {
    ResetCafeEggsHookState(g_cafe_eggs_state);
}

} // namespace

void ResetCafeEggsHookState(CafeEggsHookState& state) noexcept {
    state.active.store(false, std::memory_order_release);
    state.orig_command_hit.store(nullptr, std::memory_order_release);
    state.suppressed_count.store(0u, std::memory_order_release);
}

bool IsCafeEggsDamageCommand(const char* cmd_line) noexcept {
    if (cmd_line == nullptr) {
        return false;
    }

    const std::string_view input(cmd_line);
    const size_t len = input.size();
    size_t pos = 0u;

    // Skip leading ASCII whitespace.
    while (pos < len && IsAsciiWhitespace(input[pos])) {
        ++pos;
    }

    // Token 1: command name ("player_hit", ASCII case-insensitive).
    const size_t cmd_start = pos;
    while (pos < len && !IsAsciiWhitespace(input[pos])) {
        ++pos;
    }
    const std::string_view cmd_token = input.substr(cmd_start, pos - cmd_start);
    if (!EqualsAsciiIgnoreCase(cmd_token, "player_hit")) {
        return false;
    }

    // Require at least one ASCII whitespace separator before token 2.
    const size_t ws_start = pos;
    while (pos < len && IsAsciiWhitespace(input[pos])) {
        ++pos;
    }
    if (pos == ws_start || pos >= len) {
        return false;
    }

    // Token 2: exact "20" argument (rejects 200, 20.5, 020, +20, 20;, etc.).
    const size_t arg_start = pos;
    while (pos < len && !IsAsciiWhitespace(input[pos])) {
        ++pos;
    }
    const std::string_view arg_token = input.substr(arg_start, pos - arg_start);
    if (arg_token != "20") {
        return false;
    }

    // Skip trailing ASCII whitespace and reject any extra tokens.
    while (pos < len && IsAsciiWhitespace(input[pos])) {
        ++pos;
    }
    return pos == len;
}

void RunPlayerCommandHitDetour(CafeEggsHookState& state, void* self, const char* cmd_line) {
    const PlayerCommandHitFn orig = state.orig_command_hit.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return;
    }

    if (!state.active.load(std::memory_order_acquire) || self == nullptr) {
        orig(self, cmd_line);
        return;
    }

    if (IsCafeEggsDamageCommand(cmd_line)) {
        const uint32_t count =
            state.suppressed_count.fetch_add(1u, std::memory_order_acq_rel) + 1u;
        if (count <= kMaxSuppressedLogs) {
            Logger::Log(LogLevel::Info,
                        "cafe_eggs",
                        "VF-30 suppressed Cafe glowing eggs damage trigger ('Player_hit 20')");
        }
        return;
    }

    orig(self, cmd_line);
}

bool RegisterCafeEggsPatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
        "vf30_cafe_eggs",
        "TMShooter.dll",
        &InstallCafeEggsOnShooter,
        &UnloadCafeEggsOnShooter,
        /*required=*/true);
}

} // namespace bw
