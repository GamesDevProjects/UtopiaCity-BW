#include "hook/patch_crouch_fix.h"

#include "common/bw_logger.h"
#include "common/bw_signatures.h"

namespace bw {

namespace {

CrouchFixHookState g_crouch_fix{};

bool __fastcall DetourInputDispatcherOnEvent(void* self,
                                             void* /*edx*/,
                                             int32_t event_type,
                                             uint32_t key_code,
                                             void* payload) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    return RunInputDispatcherOnEventDetour(g_crouch_fix, self, event_type, key_code, payload);
}

void __fastcall DetourCreatureBodyUpdateCrouch(CreatureBodyCrouchAbi* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    RunCreatureUpdateCrouchDetour(g_crouch_fix, self);
}

bool InstallCrouchFixOnShooter(HMODULE shooter_mod, const PatchContext& ctx) {
    ResetCrouchFixHookState(g_crouch_fix);

    InputDispatcherOnEventFn orig_on_event = nullptr;
    CreatureBodyUpdateCrouchFn orig_update_crouch = nullptr;

    const bool ok_input = ctx.hooks->CreateSignatureHook(
        shooter_mod,
        kSigShooterInputDispatcherOnEvent,
        reinterpret_cast<void*>(&DetourInputDispatcherOnEvent),
        reinterpret_cast<void**>(&orig_on_event));

    const bool ok_crouch = ctx.hooks->CreateSignatureHook(
        shooter_mod,
        kSigCreatureBodyUpdateCrouch,
        reinterpret_cast<void*>(&DetourCreatureBodyUpdateCrouch),
        reinterpret_cast<void**>(&orig_update_crouch));

    if (!ok_input || !ok_crouch) {
        Logger::Log(LogLevel::Error,
                    "crouch",
                    "TMShooter.dll: failed to install VF-12 InputDispatcher::OnEvent / "
                    "CreatureBody::UpdateCrouch hooks");
        return false;
    }

    g_crouch_fix.orig_on_event.store(orig_on_event, std::memory_order_release);
    g_crouch_fix.orig_update_crouch.store(orig_update_crouch, std::memory_order_release);
    g_crouch_fix.held_modifiers.store(0u, std::memory_order_release);
    g_crouch_fix.active.store(true, std::memory_order_release);

    Logger::Log(LogLevel::Info,
                "crouch",
                "TMShooter.dll: VF-12 stuck-crouch and Shift+Crouch modifier fix active");
    return true;
}

void UnloadCrouchFixOnShooter(HMODULE /*shooter_mod*/) {
    ResetCrouchFixHookState(g_crouch_fix);
}

} // namespace

uint8_t ModifierKeyCodeToMask(uint32_t key_code) noexcept {
    switch (key_code) {
        case kEngineKeyLShift:
            return kModifierMaskLShift;
        case kEngineKeyRShift:
            return kModifierMaskRShift;
        case kEngineKeyLCtrl:
            return kModifierMaskLCtrl;
        case kEngineKeyRCtrl:
            return kModifierMaskRCtrl;
        case kEngineKeyLAlt:
            return kModifierMaskLAlt;
        case kEngineKeyRAlt:
            return kModifierMaskRAlt;
        default:
            return 0u;
    }
}

bool IsModifierKeyCode(uint32_t key_code) noexcept {
    return ModifierKeyCodeToMask(key_code) != 0u;
}

void ResetCrouchFixHookState(CrouchFixHookState& state) noexcept {
    state.active.store(false, std::memory_order_release);
    state.orig_on_event.store(nullptr, std::memory_order_release);
    state.orig_update_crouch.store(nullptr, std::memory_order_release);
    state.held_modifiers.store(0u, std::memory_order_release);
}

bool PrepareCreatureCrouchRecovery(CreatureBodyCrouchAbi& body) noexcept {
    if (body.move_mode == kCreatureMoveModeNoclip) {
        return false;
    }

    const bool crouch_held = (body.buttons & kGameInputButtonCrouch) != 0u;
    const bool is_crouched = (body.move_flags & kCreatureMoveFlagCrouched) != 0u;
    const bool is_ducking = (body.is_ducking != 0u);

    if (!crouch_held && is_crouched && !is_ducking) {
        const bool missing_release_edge = (body.buttons_released & kGameInputButtonCrouch) == 0u;
        body.buttons_released |= kGameInputButtonCrouch;
        return missing_release_edge;
    }

    // Keep m_bDucked consistent if already fully standing and not transitioning.
    if (!crouch_held && !is_crouched && !is_ducking && body.is_ducked != 0u) {
        body.is_ducked = 0u;
    }

    return false;
}

bool RunInputDispatcherOnEventDetour(CrouchFixHookState& state,
                                     void* self,
                                     int32_t event_type,
                                     uint32_t key_code,
                                     void* payload) {
    const InputDispatcherOnEventFn orig = state.orig_on_event.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return false;
    }
    if (!state.active.load(std::memory_order_acquire)) {
        return orig(self, event_type, key_code, payload);
    }

    if (event_type == kCrouchInputEventFocusReset) {
        // Release every currently held modifier key cleanly before forwarding the engine's
        // focus-reset event so -movedown / -runwalk never stay latched across Alt+Tab.
        const uint8_t held = state.held_modifiers.exchange(0u, std::memory_order_acq_rel);
        if (self != nullptr && held != 0u) {
            for (const auto& entry : kTrackedModifierKeys) {
                if ((held & entry.mask_bit) != 0u) {
                    (void)orig(self, kCrouchInputEventKeyUp, entry.key_code, nullptr);
                }
            }
        }
        return orig(self, event_type, key_code, payload);
    }

    if (self != nullptr &&
        (event_type == kCrouchInputEventKeyDown || event_type == kCrouchInputEventKeyRepeat ||
         event_type == kCrouchInputEventKeyUp)) {
        const uint8_t mod_mask = ModifierKeyCodeToMask(key_code);
        if (mod_mask != 0u) {
            if (event_type == kCrouchInputEventKeyUp) {
                state.held_modifiers.fetch_and(
                    static_cast<uint8_t>(~mod_mask), std::memory_order_acq_rel);
            } else {
                state.held_modifiers.fetch_or(mod_mask, std::memory_order_acq_rel);
            }
            // Strip cross-modifier bits from payload for modifier key transitions so vanilla
            // InputDispatcher::OnEvent never hits its bound-other-modifier skip branch
            // (e.g., Shift+Ctrl) or unbound-modifier miss + modifier early-return swallow
            // (e.g., Alt+Ctrl) and drops -movedown / -runwalk.
            return orig(self, event_type, key_code, nullptr);
        }
    }

    // Non-modifier keys, mouse delta (eventType=8), and VF-11 normalized joystick payloads
    // (eventType=9) pass straight through unchanged.
    return orig(self, event_type, key_code, payload);
}

void RunCreatureUpdateCrouchDetour(CrouchFixHookState& state, CreatureBodyCrouchAbi* self) {
    const CreatureBodyUpdateCrouchFn orig =
        state.orig_update_crouch.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return;
    }
    if (state.active.load(std::memory_order_acquire) && self != nullptr) {
        (void)PrepareCreatureCrouchRecovery(*self);
    }
    orig(self);
}

bool RegisterCrouchFixPatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
        "vf12_crouch_fix",
        "TMShooter.dll",
        &InstallCrouchFixOnShooter,
        &UnloadCrouchFixOnShooter,
        /*required=*/true);
}

} // namespace bw
