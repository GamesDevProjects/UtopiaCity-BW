#pragma once

#include "hook/hook_manager.h"

#include <atomic>
#include <cstdint>

namespace bw {

// Exported C++ symbol in TMShooter.dll (identical mangled name in Steam EN 2006 & Steam RU 2005):
// void __thiscall eg::Player::Command_Hit(const char* cmdLine), ret 4.
// EN export thunk VA 0x6900b974 -> body 0x69165280; RU export thunk VA 0x6900b97e -> body 0x69165190.
inline constexpr const char* kExportPlayerCommandHit = "?Command_Hit@Player@eg@@QAEXPBD@Z";

// Exact Win32 x86 __thiscall ABI of TMShooter.dll eg::Player::Command_Hit (ret 4).
using PlayerCommandHitFn = void(__thiscall*)(void* self, const char* cmd_line);

struct CafeEggsHookState {
    std::atomic<bool> active{false};
    std::atomic<PlayerCommandHitFn> orig_command_hit{nullptr};
    std::atomic<uint32_t> suppressed_count{0u};
};

// Resets all VF-30 hook pointers and diagnostic counters cleanly.
void ResetCafeEggsHookState(CafeEggsHookState& state) noexcept;

// Returns true iff `cmd_line` (non-null) contains exactly two ASCII-whitespace-separated
// tokens: ASCII case-insensitive "player_hit" followed by exact "20", with optional
// leading/trailing ASCII whitespace and no extra tokens or characters.
// Across all 21 retail .bsf levels and all .lua scripts, "Player_hit 20" is unique to
// the Cafe Restaurant/Kitchen glowing eggs trigger (S_Dem -> Logic_416).
bool IsCafeEggsDamageCommand(const char* cmd_line) noexcept;

// Production detour body invoked by the MinHook trampoline and directly tested by unit tests.
void RunPlayerCommandHitDetour(CafeEggsHookState& state, void* self, const char* cmd_line);

// Registers the Stage 2 VF-30 Cafe glowing eggs damage fix on TMShooter.dll.
bool RegisterCafeEggsPatch(HookManager& hooks);

} // namespace bw
