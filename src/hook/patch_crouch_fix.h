#pragma once

#include "hook/hook_manager.h"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>

namespace bw {

// Engine input event types handled by TMShooter.dll InputDispatcher::OnEvent
// (identical in Steam EN 2006 and Steam RU 2005).
inline constexpr int32_t kCrouchInputEventKeyDown = 0;
inline constexpr int32_t kCrouchInputEventKeyRepeat = 1;
inline constexpr int32_t kCrouchInputEventKeyUp = 2;
inline constexpr int32_t kCrouchInputEventMouseDelta = 8;
inline constexpr int32_t kCrouchInputEventJoystickMove = 9; // VF-11 normalized float[5] payload
inline constexpr int32_t kCrouchInputEventFocusReset = 10;

// Engine virtual key codes for keyboard modifiers (0x84..0x89), verified against
// TMShooter.dll key name tables (EN 0x692c4050 / RU 0x692c3ff0).
inline constexpr uint32_t kEngineKeyLAlt = 0x84u;
inline constexpr uint32_t kEngineKeyLCtrl = 0x85u;
inline constexpr uint32_t kEngineKeyLShift = 0x86u;
inline constexpr uint32_t kEngineKeyRAlt = 0x87u;
inline constexpr uint32_t kEngineKeyRCtrl = 0x88u;
inline constexpr uint32_t kEngineKeyRShift = 0x89u;

// InputDispatcher::OnEvent keyboard payload modifier bitmask (verified EN 0x6906ebc2 / RU 0x6906eb02):
//   bit 0 (0x1) = Shift (cleared for LSHIFT 0x86 / RSHIFT 0x89)
//   bit 1 (0x2) = Alt   (cleared for LALT   0x84 / RALT   0x87)
//   bit 2 (0x4) = Ctrl  (cleared for LCTRL  0x85 / RCTRL  0x88)
inline constexpr uintptr_t kInputPayloadShiftBit = 0x1u;
inline constexpr uintptr_t kInputPayloadAltBit = 0x2u;
inline constexpr uintptr_t kInputPayloadCtrlBit = 0x4u;

// Bitmask bits tracking currently held modifier keys across OnEvent calls.
inline constexpr uint8_t kModifierMaskLShift = 1u << 0;
inline constexpr uint8_t kModifierMaskRShift = 1u << 1;
inline constexpr uint8_t kModifierMaskLCtrl = 1u << 2;
inline constexpr uint8_t kModifierMaskRCtrl = 1u << 3;
inline constexpr uint8_t kModifierMaskLAlt = 1u << 4;
inline constexpr uint8_t kModifierMaskRAlt = 1u << 5;

struct TrackedModifierKey {
    uint32_t key_code;
    uint8_t mask_bit;
};

inline constexpr std::array<TrackedModifierKey, 6> kTrackedModifierKeys = {{
    {kEngineKeyLShift, kModifierMaskLShift},
    {kEngineKeyRShift, kModifierMaskRShift},
    {kEngineKeyLCtrl, kModifierMaskLCtrl},
    {kEngineKeyRCtrl, kModifierMaskRCtrl},
    {kEngineKeyLAlt, kModifierMaskLAlt},
    {kEngineKeyRAlt, kModifierMaskRAlt},
}};

// Verified CreatureBody / GameInput constants (identical in EN & RU TMShooter.dll).
inline constexpr int32_t kCreatureOwnerTypePlayer = 1; // *(int32_t*)(m_pOwner + 0x4c) == 1
inline constexpr int32_t kCreatureMoveModeNoclip = 1;  // +0x4e8 == 1
inline constexpr uint32_t kGameInputButtonCrouch = 0x8000u;
inline constexpr uint32_t kCreatureMoveFlagCrouched = 0x1u;
inline constexpr float kCreatureDuckTimeInitialMs = 1000.0f;

// Exact Win32 x86 MSVC 7.1 ABI slice of eg::CreatureBody accessed by
// TMShooter.dll CreatureBody::UpdateCrouch (EN 0x691670b0 / RU 0x69166fc0).
struct CreatureBodyCrouchAbi {
    uint8_t pad_00[0x34];
    void* owner;               // +0x34 m_pOwner (eg::Creature*, type at +0x4c == 1 for Player)
    float forward_move;        // +0x38 GameInput::forwardMove
    float strafe_move;         // +0x3c GameInput::strafeMove
    float up_move;             // +0x40 GameInput::upMove
    uint8_t pad_44[0x14];      // +0x44..+0x57 look deltas & reserved
    uint32_t buttons;          // +0x58 GameInput::buttons (0x8000 = crouch)
    uint32_t buttons_pressed;  // +0x5c GameInput::buttonsPressed
    uint32_t buttons_released; // +0x60 GameInput::buttonsReleased
    uint8_t pad_64[0x0c];      // +0x64..+0x6f weaponSlot / pad / timeMs
    uint8_t on_ground;         // +0x70 m_bOnGround
    uint8_t pad_71[0x477];     // +0x71..+0x4e7 embedded ph::DPersonBody (+0x74) & fields
    int32_t move_mode;         // +0x4e8 m_moveMode (1 = noclip / fly)
    uint32_t move_flags;       // +0x4ec m_uiMoveFlags (& 1 = crouched)
    uint8_t pad_4f0[0x04];
    float eye_height;          // +0x4f4 m_flEyeHeight
    uint8_t pad_4f8[0x1c];
    uint8_t is_ducking;        // +0x514 m_bDucking
    uint8_t pad_515[0x03];
    float duck_time_ms;        // +0x518 m_flDucktime
    uint8_t is_ducked;         // +0x51c m_bDucked
    uint8_t pad_51d[0x03];
};

static_assert(offsetof(CreatureBodyCrouchAbi, owner) == 0x34u);
static_assert(offsetof(CreatureBodyCrouchAbi, forward_move) == 0x38u);
static_assert(offsetof(CreatureBodyCrouchAbi, strafe_move) == 0x3cu);
static_assert(offsetof(CreatureBodyCrouchAbi, up_move) == 0x40u);
static_assert(offsetof(CreatureBodyCrouchAbi, buttons) == 0x58u);
static_assert(offsetof(CreatureBodyCrouchAbi, buttons_pressed) == 0x5cu);
static_assert(offsetof(CreatureBodyCrouchAbi, buttons_released) == 0x60u);
static_assert(offsetof(CreatureBodyCrouchAbi, on_ground) == 0x70u);
static_assert(offsetof(CreatureBodyCrouchAbi, move_mode) == 0x4e8u);
static_assert(offsetof(CreatureBodyCrouchAbi, move_flags) == 0x4ecu);
static_assert(offsetof(CreatureBodyCrouchAbi, eye_height) == 0x4f4u);
static_assert(offsetof(CreatureBodyCrouchAbi, is_ducking) == 0x514u);
static_assert(offsetof(CreatureBodyCrouchAbi, duck_time_ms) == 0x518u);
static_assert(offsetof(CreatureBodyCrouchAbi, is_ducked) == 0x51cu);
static_assert(sizeof(CreatureBodyCrouchAbi) == 0x520u);

// Exact Win32 x86 __thiscall function pointer types for hooked TMShooter.dll methods.
using InputDispatcherOnEventFn = bool(__thiscall*)(void* self,
                                                   int32_t event_type,
                                                   uint32_t key_code,
                                                   void* payload);
using CreatureBodyUpdateCrouchFn = void(__thiscall*)(CreatureBodyCrouchAbi* self);

// Shared hook state for VF-12 detours and production-path unit tests.
struct CrouchFixHookState {
    std::atomic<bool> active{false};
    std::atomic<InputDispatcherOnEventFn> orig_on_event{nullptr};
    std::atomic<CreatureBodyUpdateCrouchFn> orig_update_crouch{nullptr};
    std::atomic<uint8_t> held_modifiers{0u};
};

// Maps engine modifier key codes (0x84..0x89) to their tracker bitmask, or 0 for other keys.
uint8_t ModifierKeyCodeToMask(uint32_t key_code) noexcept;
bool IsModifierKeyCode(uint32_t key_code) noexcept;

// Resets hook pointers, active flag, and tracked held-modifier state.
void ResetCrouchFixHookState(CrouchFixHookState& state) noexcept;

// Inspects CreatureBody crouch state prior to vanilla UpdateCrouch(this).
// When crouch is not held (+0x58 & 0x8000 == 0), body is still crouched (+0x4ec & 1 != 0),
// and not currently ducking (+0x514 == 0), synthesizes the missing release edge bit
// (+0x60 |= 0x8000) so vanilla UpdateCrouch cleanly executes CanStandUp() and FinishStandUp().
// Also clears stale is_ducked (+0x51c) when already standing and not ducking.
// Returns true if the missing +0x60 release bit was synthesized on this call.
bool PrepareCreatureCrouchRecovery(CreatureBodyCrouchAbi& body) noexcept;

// Production detour entry points invoked by DetourInputDispatcherOnEvent and
// DetourCreatureBodyUpdateCrouch.
bool RunInputDispatcherOnEventDetour(CrouchFixHookState& state,
                                     void* self,
                                     int32_t event_type,
                                     uint32_t key_code,
                                     void* payload);
void RunCreatureUpdateCrouchDetour(CrouchFixHookState& state, CreatureBodyCrouchAbi* self);

// Registers the Stage 2 VF-12 stuck-crouch & Shift+Crouch fix on TMShooter.dll.
bool RegisterCrouchFixPatch(HookManager& hooks);

} // namespace bw
