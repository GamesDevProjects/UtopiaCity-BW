#include "hook/patch_briefing_protect.h"

#include "common/bw_logger.h"
#include "hook/patch_lua_hooks.h"

#include <windows.h>

namespace bw {

namespace {

constexpr uint32_t kMaxBlockedDamageLogs = 16u;

BriefingProtectHookState g_briefing_state{};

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

void __fastcall DetourCreatureApplyDamage(void* self, void* /*edx*/, const void* damage) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    RunCreatureApplyDamageDetour(g_briefing_state, self, damage);
}

int __cdecl LuaSetCameraBriefingActive(LuaState* L) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    const TmRtlApi rtl = GetActiveLuaTmRtlApi();
    return RunLuaSetCameraBriefingActive(g_briefing_state, rtl, L);
}

bool InstallBriefingProtectOnShooter(HMODULE shooter_mod, const PatchContext& ctx) {
    ResetBriefingProtectHookState(g_briefing_state);

    // TMShooter.dll statically imports TMKernel.dll, so TMKernel.dll is loaded before TMShooter.dll.
    const HMODULE tmkernel_mod = GetModuleHandleW(L"TMKernel.dll");
    if (tmkernel_mod == nullptr) {
        Logger::Log(LogLevel::Error,
                    "briefing_protect",
                    "TMShooter.dll: TMKernel.dll module handle not found for VF-23");
        return false;
    }

    const auto entity_mgr_global = reinterpret_cast<void* const*>(
        GetProcAddress(tmkernel_mod, kExportEntityManagerGlobal));
    if (entity_mgr_global == nullptr) {
        Logger::Log(LogLevel::Error,
                    "briefing_protect",
                    "TMKernel.dll: failed to resolve exported eg::g_pEntityManager");
        return false;
    }

    const auto gui_mgr_global = reinterpret_cast<void* const*>(
        GetProcAddress(shooter_mod, kExportGuiManagerGlobal));
    if (gui_mgr_global == nullptr) {
        Logger::Log(LogLevel::Error,
                    "briefing_protect",
                    "TMShooter.dll: failed to resolve exported eg::g_pGUIManager");
        return false;
    }

    CreatureApplyDamageFn orig_apply_damage = nullptr;
    if (!ctx.hooks->CreateExportHook(
            shooter_mod,
            kExportCreatureApplyDamage,
            reinterpret_cast<void*>(&DetourCreatureApplyDamage),
            reinterpret_cast<void**>(&orig_apply_damage),
            "VF23_CreatureApplyDamage")) {
        Logger::Log(LogLevel::Error,
                    "briefing_protect",
                    "TMShooter.dll: failed to install VF-23 eg::Creature::ApplyDamage export hook");
        return false;
    }

    if (!RegisterBwLuaFunction(kLuaFuncSetCameraBriefingActive, &LuaSetCameraBriefingActive)) {
        Logger::Log(LogLevel::Error,
                    "briefing_protect",
                    "TMShooter.dll: failed to register BW_SetCameraBriefingActive Lua helper");
        return false;
    }

    g_briefing_state.entity_manager_global.store(entity_mgr_global, std::memory_order_release);
    g_briefing_state.gui_manager_global.store(gui_mgr_global, std::memory_order_release);
    g_briefing_state.orig_apply_damage.store(orig_apply_damage, std::memory_order_release);
    g_briefing_state.active.store(true, std::memory_order_release);

    Logger::Log(LogLevel::Info,
                "briefing_protect",
                "TMShooter.dll: VF-23 briefing & modal popup player damage protection active "
                "(10 screens + BW_SetCameraBriefingActive)");
    return true;
}

void UnloadBriefingProtectOnShooter(HMODULE /*shooter_mod*/) {
    (void)UnregisterBwLuaFunction(kLuaFuncSetCameraBriefingActive);
    ResetBriefingProtectHookState(g_briefing_state);
}

} // namespace

void ResetBriefingProtectHookState(BriefingProtectHookState& state) noexcept {
    state.active.store(false, std::memory_order_release);
    state.orig_apply_damage.store(nullptr, std::memory_order_release);
    state.entity_manager_global.store(nullptr, std::memory_order_release);
    state.gui_manager_global.store(nullptr, std::memory_order_release);
    state.camera_briefing_active.store(false, std::memory_order_release);
    state.camera_briefing_player.store(nullptr, std::memory_order_release);
    state.blocked_damage_count.store(0u, std::memory_order_release);
}

void SetCameraBriefingActive(BriefingProtectHookState& state, bool active) noexcept {
    if (active) {
        const void* const player =
            ReadCurrentPlayerPtr(state.entity_manager_global.load(std::memory_order_acquire));
        state.camera_briefing_player.store(player, std::memory_order_release);
        state.camera_briefing_active.store(true, std::memory_order_release);
    } else {
        state.camera_briefing_active.store(false, std::memory_order_release);
        state.camera_briefing_player.store(nullptr, std::memory_order_release);
    }
}

bool IsCameraBriefingActive(const BriefingProtectHookState& state) noexcept {
    return state.camera_briefing_active.load(std::memory_order_acquire);
}

bool IsProtectedModalScreenName(std::string_view screen_name) noexcept {
    if (screen_name.empty()) {
        return false;
    }
    for (const std::string_view candidate : kProtectedBriefingModalScreens) {
        if (EqualsAsciiIgnoreCase(screen_name, candidate)) {
            return true;
        }
    }
    return false;
}

const void* ReadCurrentPlayerPtr(void* const* entity_manager_global) noexcept {
    if (entity_manager_global == nullptr) {
        return nullptr;
    }
    const void* const ent_mgr = *entity_manager_global;
    if (ent_mgr == nullptr) {
        return nullptr;
    }
    const auto* const bytes = static_cast<const uint8_t*>(ent_mgr);
    return *reinterpret_cast<void* const*>(bytes + kEntityManagerPlayerOffset);
}

void* ResolveTmGuiFromManager(void* const* gui_manager_global) noexcept {
    if (gui_manager_global == nullptr) {
        return nullptr;
    }
    void* const gui_mgr = *gui_manager_global;
    if (gui_mgr == nullptr) {
        return nullptr;
    }
    void* const* const vtable = *reinterpret_cast<void* const* const*>(gui_mgr);
    if (vtable == nullptr) {
        return nullptr;
    }
    const auto get_gui =
        reinterpret_cast<GuiManagerGetGuiFn>(vtable[kGuiManagerGetGuiVtableIndex]);
    if (get_gui == nullptr) {
        return nullptr;
    }
    return get_gui(gui_mgr);
}

bool HasProtectedModalScreenOnStack(const void* tm_gui,
                                    std::string_view* out_matched_screen) noexcept {
    if (out_matched_screen != nullptr) {
        *out_matched_screen = {};
    }
    if (tm_gui == nullptr) {
        return false;
    }

    const auto* const gui_bytes = static_cast<const uint8_t*>(tm_gui);
    const void* const* const begin = *reinterpret_cast<const void* const* const*>(
        gui_bytes + kTmGuiScreenStackBeginOffset);
    const void* const* const end = *reinterpret_cast<const void* const* const*>(
        gui_bytes + kTmGuiScreenStackEndOffset);
    if (begin == nullptr || end == nullptr) {
        return false;
    }

    const uintptr_t begin_addr = reinterpret_cast<uintptr_t>(begin);
    const uintptr_t end_addr = reinterpret_cast<uintptr_t>(end);
    if (end_addr <= begin_addr) {
        return false;
    }

    const uintptr_t span = end_addr - begin_addr;
    if ((span % sizeof(void*)) != 0u) {
        return false;
    }

    const size_t count = span / sizeof(void*);
    if (count == 0u || count > kMaxSaneGuiScreenStackDepth) {
        return false;
    }

    for (size_t i = 0u; i < count; ++i) {
        const void* const layer = begin[i];
        if (layer == nullptr) {
            continue;
        }
        const auto* const name_str = reinterpret_cast<const TmString*>(
            static_cast<const uint8_t*>(layer) + kGuiLayerNameOffset);
        const std::string_view name = ReadTmString(name_str);
        if (IsProtectedModalScreenName(name)) {
            if (out_matched_screen != nullptr) {
                *out_matched_screen = name;
            }
            return true;
        }
    }
    return false;
}

DamageProtectionDecision EvaluatePlayerDamageProtection(BriefingProtectHookState& state,
                                                        const void* creature_self) noexcept {
    DamageProtectionDecision decision{};
    if (!state.active.load(std::memory_order_acquire) || creature_self == nullptr) {
        return decision;
    }

    const void* const player =
        ReadCurrentPlayerPtr(state.entity_manager_global.load(std::memory_order_acquire));
    if (player == nullptr) {
        // Player entity was torn down (level unload/reload); clear any stale briefing flag.
        if (state.camera_briefing_active.load(std::memory_order_acquire) &&
            state.camera_briefing_player.load(std::memory_order_acquire) != nullptr) {
            state.camera_briefing_active.store(false, std::memory_order_release);
            state.camera_briefing_player.store(nullptr, std::memory_order_release);
            decision.stale_camera_reset = true;
        }
        return decision;
    }

    // Non-player creatures (bots/NPCs) always take normal damage.
    if (creature_self != player) {
        return decision;
    }

    // 1. Check camera briefing flag with stale-player auto-reset on level/QuickLoad swap.
    if (state.camera_briefing_active.load(std::memory_order_acquire)) {
        const void* const captured_player =
            state.camera_briefing_player.load(std::memory_order_acquire);
        if (captured_player != nullptr && captured_player != player) {
            state.camera_briefing_active.store(false, std::memory_order_release);
            state.camera_briefing_player.store(nullptr, std::memory_order_release);
            decision.stale_camera_reset = true;
        } else {
            decision.should_block = true;
            decision.by_camera_briefing = true;
            return decision;
        }
    }

    // 2. Check active TMGUI::m_ScreenStack for any of the 10 protected modal screens.
    const void* const tm_gui =
        ResolveTmGuiFromManager(state.gui_manager_global.load(std::memory_order_acquire));
    std::string_view matched_screen{};
    if (HasProtectedModalScreenOnStack(tm_gui, &matched_screen)) {
        decision.should_block = true;
        decision.by_modal_screen = true;
        decision.matched_screen = matched_screen;
        return decision;
    }

    return decision;
}

void RunCreatureApplyDamageDetour(BriefingProtectHookState& state,
                                  void* self,
                                  const void* damage) {
    const CreatureApplyDamageFn orig =
        state.orig_apply_damage.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return;
    }

    const DamageProtectionDecision decision = EvaluatePlayerDamageProtection(state, self);
    if (decision.should_block) {
        const uint32_t count =
            state.blocked_damage_count.fetch_add(1u, std::memory_order_acq_rel) + 1u;
        if (count <= kMaxBlockedDamageLogs) {
            if (decision.by_camera_briefing) {
                Logger::Log(LogLevel::Info,
                            "briefing_protect",
                            "VF-23 blocked player damage during camera briefing");
            } else {
                Logger::Logf(LogLevel::Info,
                             "briefing_protect",
                             "VF-23 blocked player damage during modal screen '%.*s'",
                             static_cast<int>(decision.matched_screen.size()),
                             decision.matched_screen.data());
            }
        }
        return;
    }

    orig(self, damage);
}

int RunLuaSetCameraBriefingActive(BriefingProtectHookState& state,
                                  const TmRtlApi& rtl,
                                  LuaState* L,
                                  int top_or_neg1) noexcept {
    bool active = false;
    if (!LuaTryGetBool(rtl, L, 1, active, top_or_neg1)) {
        return 0;
    }
    SetCameraBriefingActive(state, active);
    return 0;
}

bool RegisterBriefingProtectPatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
        "vf23_briefing_protect",
        "TMShooter.dll",
        &InstallBriefingProtectOnShooter,
        &UnloadBriefingProtectOnShooter,
        /*required=*/true);
}

} // namespace bw
