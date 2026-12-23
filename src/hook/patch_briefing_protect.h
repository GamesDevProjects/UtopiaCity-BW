#pragma once

#include "hook/hook_manager.h"
#include "hook/tmrtl_api.h"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace bw {

// Exported C++ symbols resolved with zero AoBs (100% identical mangled names in Steam EN 2006 & RU 2005).
inline constexpr const char* kExportCreatureApplyDamage =
    "?ApplyDamage@Creature@eg@@UAEXABUDamage@game@@@Z";
inline constexpr const char* kExportGuiManagerGlobal =
    "?g_pGUIManager@eg@@3PAVGUIManagerAbstr@1@A";
inline constexpr const char* kExportEntityManagerGlobal =
    "?g_pEntityManager@eg@@3PAVEntityManager@1@A";

// Verified Win32 x86 MSVC 7.1 struct offsets & vtable indices (identical in Steam EN & RU).
inline constexpr size_t kEntityManagerPlayerOffset = 0x0Cu;       // eg::EntityManager::m_pPlayer
inline constexpr size_t kGuiManagerGetGuiVtableIndex = 25u;       // UtopiaGUI::GetGUI()
inline constexpr size_t kGuiManagerGetGuiVtableOffset = 0x64u;    // 25 * sizeof(void*)
inline constexpr size_t kTmGuiScreenStackBeginOffset = 0x4E0u;    // gui::TMGUI::m_ScreenStack._Myfirst
inline constexpr size_t kTmGuiScreenStackEndOffset = 0x4E4u;      // gui::TMGUI::m_ScreenStack._Mylast
inline constexpr size_t kGuiLayerNameOffset = 0x10u;              // gui::GUILayer::m_Name (com::tmstring)
inline constexpr size_t kMaxSaneGuiScreenStackDepth = 64u;

static_assert(kGuiManagerGetGuiVtableIndex * sizeof(void*) == kGuiManagerGetGuiVtableOffset,
              "UtopiaGUI::GetGUI vtable slot 25 must be at +0x64 on Win32 x86");

// Lua helper name exposed via patch_lua_hooks for camera briefing protection (VF-23).
inline constexpr std::string_view kLuaFuncSetCameraBriefingActive = "BW_SetCameraBriefingActive";

// The 10 protected face.gui modal screens (4 Group A interactive + 6 Group B timed code popups).
// Protecting the player in eg::Creature::ApplyDamage instead of forcing simulation pause avoids
// freezing Group B code_* auto-dismiss timers and requires zero binary face.gui modifications.
inline constexpr std::array<std::string_view, 10> kProtectedBriefingModalScreens = {{
    "pager",
    "pager_history",
    "characteristic_all",
    "code_kinglux",
    "code_police_01",
    "code_police_02",
    "code_base",
    "code_club",
    "code_rooms",
    "skip_tutorial",
}};

// Exact Win32 x86 __thiscall ABI of TMShooter.dll eg::Creature::ApplyDamage
// (EN 0x69005f15 -> 0x6914ccd0, RU 0x69005f15 -> 0x6914cbe0, ret 0x4).
using CreatureApplyDamageFn = void(__thiscall*)(void* self, const void* damage);

// Exact Win32 x86 __thiscall ABI of TMUtopia.dll UtopiaGUI::GetGUI
// (vtable slot 25 at +0x64, returns gui::TMGUI*, ret).
using GuiManagerGetGuiFn = void*(__thiscall*)(void* self);

struct BriefingProtectHookState {
    std::atomic<bool> active{false};
    std::atomic<CreatureApplyDamageFn> orig_apply_damage{nullptr};
    std::atomic<void* const*> entity_manager_global{nullptr};
    std::atomic<void* const*> gui_manager_global{nullptr};
    std::atomic<bool> camera_briefing_active{false};
    std::atomic<const void*> camera_briefing_player{nullptr};
    std::atomic<uint32_t> blocked_damage_count{0u};
};

struct DamageProtectionDecision {
    bool should_block = false;
    bool by_camera_briefing = false;
    bool by_modal_screen = false;
    bool stale_camera_reset = false;
    std::string_view matched_screen{};
};

// Resets all VF-23 hook pointers, camera briefing flag, and counters cleanly.
void ResetBriefingProtectHookState(BriefingProtectHookState& state) noexcept;

// Updates the camera briefing protection flag and tracks the active player pointer so a
// level/QuickLoad player swap automatically clears any stale briefing flag.
void SetCameraBriefingActive(BriefingProtectHookState& state, bool active) noexcept;

// Returns whether camera briefing protection is currently active in `state`.
bool IsCameraBriefingActive(const BriefingProtectHookState& state) noexcept;

// Returns true iff `screen_name` matches one of the 10 protected modal screens
// (exact ASCII case-insensitive match).
bool IsProtectedModalScreenName(std::string_view screen_name) noexcept;

// Safely reads the live player entity pointer from *entity_manager_global + 0x0C.
const void* ReadCurrentPlayerPtr(void* const* entity_manager_global) noexcept;

// Safely resolves gui::TMGUI* via (*gui_manager_global)->vtable[+0x64]().
void* ResolveTmGuiFromManager(void* const* gui_manager_global) noexcept;

// Safely walks TMGUI::m_ScreenStack (+0x4E0..+0x4E4, bounded by <= 64 entries) and checks
// each non-null GUILayer's m_Name (+0x10) via ReadTmString against the 10 protected screens.
bool HasProtectedModalScreenOnStack(const void* tm_gui,
                                    std::string_view* out_matched_screen = nullptr) noexcept;

// Evaluates whether a damage call for `creature_self` should be blocked.
// Non-player creatures (creature_self != player) always return should_block == false.
DamageProtectionDecision EvaluatePlayerDamageProtection(BriefingProtectHookState& state,
                                                        const void* creature_self) noexcept;

// Production detour body invoked by the MinHook trampoline and directly tested by unit tests.
void RunCreatureApplyDamageDetour(BriefingProtectHookState& state,
                                  void* self,
                                  const void* damage);

// Production Lua callback body for BW_SetCameraBriefingActive(bool), testable with mock TmRtlApi.
int RunLuaSetCameraBriefingActive(BriefingProtectHookState& state,
                                  const TmRtlApi& rtl,
                                  LuaState* L,
                                  int top_or_neg1 = -1) noexcept;

// Registers the Stage 2 VF-23 briefing and modal popup damage protection patch on TMShooter.dll.
bool RegisterBriefingProtectPatch(HookManager& hooks);

} // namespace bw
