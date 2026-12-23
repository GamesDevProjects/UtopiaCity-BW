#pragma once

#include "hook/hook_manager.h"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <mutex>

namespace bw {

// Engine input event type constants shared by TMShooter.dll and TMGui.dll InputSystem.
inline constexpr int32_t kJoystickEventKeyDown = 0;
inline constexpr int32_t kJoystickEventKeyUp = 2;
inline constexpr int32_t kJoystickEventMove = 9; // ET_JOYSTICK_MOVE, payload = float[5]

// Engine EnumObjects configures DIPROP_RANGE = [-1000, 1000] on every DirectInput axis
// (TMShooter.dll EN 0x69171c80 / RU 0x69171b90, TMGui.dll EN & RU 0x62c39ae0).
// Devices/drivers that ignore SetProperty(DIPROP_RANGE) report raw 16-bit HID values
// ([0..65535] centered near 32768, or signed [-32768..32767] centered near 0).
inline constexpr float kJoystickEngineDefaultHalfRange = 1000.0f;
inline constexpr float kJoystick16BitHalfRange = 32767.0f;
inline constexpr float kJoystickAxisHalfRange = kJoystick16BitHalfRange;
inline constexpr float kJoystickRadialDeadzone = 0.15f;
inline constexpr float kJoystickDefaultSensitivity = 8.0f;
inline constexpr float kJoystickLookScalePerSens = 0.1f;
inline constexpr float kJoystickMaxAxisOutput = 1.0f;

// Verified DirectInput8 COM ABI constants (Windows SDK dinput.h & EnumObjects disassembly).
inline constexpr size_t kDirectInputDeviceGetPropertyVtblIndex = 5u; // IDirectInputDevice8A +0x14
inline constexpr uint32_t kDirectInputPropRangeId = 4u;              // DIPROP_RANGE = MAKEDIPROP(4)
inline constexpr uint32_t kDirectInputPropByOffset = 1u;             // DIPH_BYOFFSET
inline constexpr int32_t kDirectInputRangeNoMin = std::numeric_limits<int32_t>::min();
inline constexpr int32_t kDirectInputRangeNoMax = std::numeric_limits<int32_t>::max();

// Verified relative opcode offsets inside JoystickDevice::Poll (identical in TMShooter.dll
// EN/RU and TMGui.dll EN/RU) for ASLR-safe extraction of live CVar storage addresses:
//   +0x10B: D8 0D <float*>   (fmuls dword ptr [in_joystickSensitivity])
//   +0x16B: A1 <int32_t*>    (mov eax, dword ptr [in_joystickInvert])
inline constexpr size_t kJoystickPollSensOpcodeOffset = 0x10Bu;
inline constexpr size_t kJoystickPollInvertOpcodeOffset = 0x16Bu;
inline constexpr size_t kJoystickPollInspectMinBytes = 0x170u;

// Verified axis array indices inside JoystickDeviceAbi::axis_center / axis_calibrated / raw_axes
// and their corresponding DirectInput DIJOYSTATE dwOfs values (dwOfs == index * 4).
inline constexpr size_t kJoystickAxisIndexX = 0u;    // dwOfs 0x00 -> out_x  (+0x38)
inline constexpr size_t kJoystickAxisIndexY = 1u;    // dwOfs 0x04 -> out_y  (+0x3c)
inline constexpr size_t kJoystickAxisIndexRY = 5u;   // dwOfs 0x14 -> out_ry (+0x44, deltaPitch)
inline constexpr size_t kJoystickAxisIndexRZ = 6u;   // dwOfs 0x18 -> out_rz (+0x40, deltaYaw)
inline constexpr size_t kJoystickAxisIndexPOV0 = 8u; // dwOfs 0x20 -> out_pov0 (+0x48)

inline constexpr uint32_t kJoystickAxisDwOfsX = static_cast<uint32_t>(kJoystickAxisIndexX * 4u);
inline constexpr uint32_t kJoystickAxisDwOfsY = static_cast<uint32_t>(kJoystickAxisIndexY * 4u);
inline constexpr uint32_t kJoystickAxisDwOfsRY = static_cast<uint32_t>(kJoystickAxisIndexRY * 4u);
inline constexpr uint32_t kJoystickAxisDwOfsRZ = static_cast<uint32_t>(kJoystickAxisIndexRZ * 4u);

// Exact Win32 x86 DirectInput DIPROPHEADER / DIPROPRANGE ABI (no dinput8.lib link dependency).
struct DirectInputPropHeaderAbi {
    uint32_t dwSize = 0x18u;
    uint32_t dwHeaderSize = 0x10u;
    uint32_t dwObj = 0u;
    uint32_t dwHow = kDirectInputPropByOffset;
};

struct DirectInputPropRangeAbi {
    DirectInputPropHeaderAbi diph{};
    int32_t lMin = 0;
    int32_t lMax = 0;
};

static_assert(sizeof(DirectInputPropHeaderAbi) == 0x10u);
static_assert(sizeof(DirectInputPropRangeAbi) == 0x18u);
static_assert(offsetof(DirectInputPropRangeAbi, lMin) == 0x10u);
static_assert(offsetof(DirectInputPropRangeAbi, lMax) == 0x14u);

// Exact Win32 x86 MSVC 7.1 ABI layout of JoystickDevice shared identically by
// TMShooter.dll (EN 0x691718b0 / RU 0x691717c0) and TMGui.dll (EN & RU 0x62c39710).
struct JoystickDeviceAbi {
    void* vtable;               // +0x00
    void* input_system;         // +0x04 (ECX for InputSystem::DispatchEvent)
    uint32_t reserved_08;       // +0x08
    void* di_device;            // +0x0c (IDirectInputDevice8A*)
    int32_t axis_center[8];     // +0x10..+0x2c (X=+0x10, Y=+0x14, RY=+0x24, RZ=+0x28)
    uint8_t axis_calibrated[8]; // +0x30..+0x37
    float out_x;                // +0x38 (payload[0] -> strafeMove)
    float out_y;                // +0x3c (payload[1] -> forwardMove)
    float out_rz;               // +0x40 (payload[2] -> deltaYaw)
    float out_ry;               // +0x44 (payload[3] -> deltaPitch)
    int32_t out_pov0;           // +0x48 (payload[4] -> POV0, hundredths of degree or -1)
    int32_t raw_axes[12];       // +0x4c..+0x78 (X=+0x4c, Y=+0x50, RY=+0x60, RZ=+0x64, POV0=+0x6c)
};

static_assert(offsetof(JoystickDeviceAbi, input_system) == 0x04u);
static_assert(offsetof(JoystickDeviceAbi, di_device) == 0x0cu);
static_assert(offsetof(JoystickDeviceAbi, axis_center) == 0x10u);
static_assert(offsetof(JoystickDeviceAbi, axis_calibrated) == 0x30u);
static_assert(offsetof(JoystickDeviceAbi, out_x) == 0x38u);
static_assert(offsetof(JoystickDeviceAbi, out_y) == 0x3cu);
static_assert(offsetof(JoystickDeviceAbi, out_rz) == 0x40u);
static_assert(offsetof(JoystickDeviceAbi, out_ry) == 0x44u);
static_assert(offsetof(JoystickDeviceAbi, out_pov0) == 0x48u);
static_assert(offsetof(JoystickDeviceAbi, raw_axes) == 0x4cu);
static_assert(sizeof(JoystickDeviceAbi) == 0x7cu);

// Exact 20-byte payload block passed to InputSystem::DispatchEvent(9, 0, &device->out_x).
struct JoystickPayloadAbi {
    float out_x;      // +0x00
    float out_y;      // +0x04
    float out_rz;     // +0x08
    float out_ry;     // +0x0c
    int32_t out_pov0; // +0x10
};

static_assert(sizeof(JoystickPayloadAbi) == 20u);
static_assert(offsetof(JoystickPayloadAbi, out_pov0) == 0x10u);

struct JoystickAxisPair {
    float x = 0.0f;
    float y = 0.0f;
};

struct JoystickAxisRange {
    bool valid = false;
    int32_t min_value = 0;
    int32_t max_value = 0;
    bool range_exceeded = false;
};

struct JoystickAxisRangeSet {
    bool queried = false;
    JoystickAxisRange x{};
    JoystickAxisRange y{};
    JoystickAxisRange ry{};
    JoystickAxisRange rz{};
};

struct JoystickAxisHalfRanges {
    float x = 0.0f;  // 0.0f = auto-resolve from queried DIPROP_RANGE or fallback
    float y = 0.0f;
    float ry = 0.0f;
    float rz = 0.0f;
};

struct JoystickClampConfig {
    float sensitivity = kJoystickDefaultSensitivity;
    bool invert_y = false;
    float deadzone = kJoystickRadialDeadzone;
    JoystickAxisHalfRanges axis_half_ranges{};
    JoystickAxisRangeSet queried_ranges{};
};

// Queries IDirectInputDevice8A::GetProperty(DIPROP_RANGE, DIPH_BYOFFSET) for a single axis.
// Returns false if di_device is null, GetProperty fails, or the range is degenerate/unbounded.
bool QueryDirectInputAxisRange(void* di_device,
                               uint32_t axis_dw_ofs,
                               JoystickAxisRange& out_range) noexcept;

// Queries DIPROP_RANGE for all four analog axes (X, Y, RY, RZ) on di_device.
JoystickAxisRangeSet QueryDirectInputAxisRanges(void* di_device) noexcept;

// Returns true when absolute raw_value or center_value falls outside the axis's expected
// coordinate range ([min_value, max_value] when queried_range.valid, or [-1000, 1000] fallback).
bool SampleExceedsAxisRange(int32_t raw_value,
                            int32_t center_value,
                            const JoystickAxisRange& queried_range) noexcept;

// Resolves the half-range divisor for one axis from explicit override, validated DIPROP_RANGE,
// or safe fallback supporting both [-1000, 1000] engine range and 16-bit HID ranges.
float ResolveJoystickAxisHalfRange(int32_t raw_value,
                                   int32_t center_value,
                                   const JoystickAxisRange& queried_range,
                                   float explicit_half_range = 0.0f) noexcept;

// Normalizes a raw DirectInput axis delta (raw_value - center_value) into [-1.0f, 1.0f]
// using 64-bit integer subtraction to avoid signed 32-bit overflow.
float NormalizeJoystickRawDelta(int32_t raw_value,
                                int32_t center_value,
                                float half_range) noexcept;

// Applies a 2D circular radial deadzone with smooth linear rescaling from [deadzone, 1.0]
// onto [0.0, 1.0], clamping radial magnitude to 1.0 so diagonal stick inputs stay within the
// unit disk and each axis strictly stays in [-1.0f, 1.0f].
JoystickAxisPair ApplyRadialDeadzone(float x,
                                     float y,
                                     float deadzone = kJoystickRadialDeadzone) noexcept;

// Recomputes device.out_x, device.out_y, device.out_rz, and device.out_ry directly from
// device.raw_axes, device.axis_center, device.axis_calibrated, and resolved per-axis ranges.
// Preserves device.out_pov0 (+0x48), raw_axes, axis_center, and axis_calibrated verbatim.
void NormalizeJoystickDeviceAxes(JoystickDeviceAbi& device,
                                 const JoystickClampConfig& cfg) noexcept;

// Extracts ASLR-relocated pointers to in_joystickSensitivity (float) and in_joystickInvert
// (int32_t) directly from JoystickDevice::Poll machine code after validating opcodes and
// verifying both pointers lie inside [module_start, module_end).
bool ExtractJoystickCvarPointers(const uint8_t* poll_code,
                                 size_t available_bytes,
                                 uintptr_t module_start,
                                 uintptr_t module_end,
                                 const float*& out_sensitivity_ptr,
                                 const int32_t*& out_invert_y_ptr) noexcept;

// Exact Win32 x86 __thiscall function pointer types for the hooked engine methods.
using JoystickPollFn = void(__thiscall*)(JoystickDeviceAbi* self);
using InputDispatchEventFn = bool(__thiscall*)(void* input_system,
                                               int32_t event_type,
                                               uint32_t event_code,
                                               void* payload);

struct JoystickDeviceRangeCacheEntry {
    const JoystickDeviceAbi* device = nullptr;
    const void* di_device = nullptr;
    bool populated = false;
    JoystickAxisRangeSet ranges{};
};

inline constexpr size_t kJoystickRangeCacheCapacity = 8u;

// Per-module hook state shared by TMShooter.dll, TMGui.dll, and production detour tests.
struct JoystickModuleHookState {
    std::atomic<bool> active{false};
    std::atomic<JoystickPollFn> orig_poll{nullptr};
    std::atomic<InputDispatchEventFn> orig_dispatch{nullptr};
    std::atomic<const float*> sensitivity_ptr{nullptr};
    std::atomic<const int32_t*> invert_y_ptr{nullptr};
    std::mutex range_cache_mutex{};
    std::array<JoystickDeviceRangeCacheEntry, kJoystickRangeCacheCapacity> range_cache{};
    size_t range_cache_next_slot = 0u;
};

// Resets hook pointers, active flag, and cached per-device DIPROP_RANGE entries.
void ResetJoystickModuleHookState(JoystickModuleHookState& state) noexcept;

// Production detour entry points invoked directly by DetourShooter* and DetourGui*.
void RunJoystickPollDetour(JoystickModuleHookState& state, JoystickDeviceAbi* self);
bool RunJoystickDispatchEventDetour(JoystickModuleHookState& state,
                                    void* input_system,
                                    int32_t event_type,
                                    uint32_t event_code,
                                    void* payload);

// Thread-local RAII context binding an active JoystickDevice::Poll invocation to its
// module's InputSystem::DispatchEvent detour so ET_JOYSTICK_MOVE (type=9, code=0) payloads
// are normalized BEFORE the engine input handler consumes them.
class ScopedJoystickPollContext {
public:
    ScopedJoystickPollContext(JoystickDeviceAbi* device,
                              const float* sensitivity_ptr,
                              const int32_t* invert_y_ptr,
                              const JoystickAxisRangeSet* initial_ranges = nullptr) noexcept;
    ~ScopedJoystickPollContext() noexcept;

    ScopedJoystickPollContext(const ScopedJoystickPollContext&) = delete;
    ScopedJoystickPollContext& operator=(const ScopedJoystickPollContext&) = delete;

    const JoystickAxisRangeSet& Ranges() const noexcept { return frame_.ranges; }

private:
    struct Frame {
        JoystickDeviceAbi* device = nullptr;
        const float* sensitivity_ptr = nullptr;
        const int32_t* invert_y_ptr = nullptr;
        bool has_initial_ranges = false;
        JoystickAxisRangeSet ranges{};
        Frame* prev = nullptr;
    };

    Frame frame_{};

    friend bool NormalizeActiveJoystickPayload(void* input_system,
                                               int32_t event_type,
                                               uint32_t event_code,
                                               void* payload) noexcept;
};

// Normalizes the active JoystickDevice's float[5] payload when InputSystem::DispatchEvent
// receives ET_JOYSTICK_MOVE (type == 9, code == 0) matching an active Poll frame on this
// thread. Returns true if normalized; leaves POV0, button events (type 0/2), and unrelated
// events completely untouched.
bool NormalizeActiveJoystickPayload(void* input_system,
                                    int32_t event_type,
                                    uint32_t event_code,
                                    void* payload) noexcept;

// Registers the Stage 2 VF-11 analog joystick normalization & clamping patch on both
// TMShooter.dll and TMGui.dll.
bool RegisterJoystickClampPatch(HookManager& hooks);

} // namespace bw
