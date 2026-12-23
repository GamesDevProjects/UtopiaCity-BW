#include "hook/patch_joystick_clamp.h"

#include "common/bw_aob.h"
#include "common/bw_logger.h"
#include "common/bw_signatures.h"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace bw {

namespace {

using DirectInputGetPropertyFn = HRESULT(__stdcall*)(void* di_device,
                                                     const void* prop_guid,
                                                     DirectInputPropHeaderAbi* prop_header);

JoystickModuleHookState g_shooter_joystick{};
JoystickModuleHookState g_gui_joystick{};

float SanitizeSensitivity(float sensitivity) noexcept {
    if (!std::isfinite(sensitivity)) {
        return kJoystickDefaultSensitivity;
    }
    return std::max(0.0f, sensitivity);
}

void UpdatePerAxisRangeExceeded(const JoystickDeviceAbi& device,
                                JoystickAxisRangeSet& ranges) noexcept {
    auto latch = [&](size_t idx, JoystickAxisRange& axis_range) {
        if (device.axis_calibrated[idx] != 0u && !axis_range.range_exceeded) {
            if (SampleExceedsAxisRange(device.raw_axes[idx], device.axis_center[idx], axis_range)) {
                axis_range.range_exceeded = true;
            }
        }
    };
    latch(kJoystickAxisIndexX, ranges.x);
    latch(kJoystickAxisIndexY, ranges.y);
    latch(kJoystickAxisIndexRY, ranges.ry);
    latch(kJoystickAxisIndexRZ, ranges.rz);
}

bool HasRangeExceededChange(const JoystickAxisRangeSet& after,
                            const JoystickAxisRangeSet& before) noexcept {
    return (after.x.range_exceeded && !before.x.range_exceeded) ||
           (after.y.range_exceeded && !before.y.range_exceeded) ||
           (after.ry.range_exceeded && !before.ry.range_exceeded) ||
           (after.rz.range_exceeded && !before.rz.range_exceeded);
}

JoystickAxisRangeSet LookupOrQueryCachedRanges(JoystickModuleHookState& state,
                                               const JoystickDeviceAbi* device) {
    if (device == nullptr) {
        return {};
    }
    void* const di_device = device->di_device;
    {
        std::lock_guard<std::mutex> lock(state.range_cache_mutex);
        for (const auto& entry : state.range_cache) {
            if (entry.populated && entry.device == device && entry.di_device == di_device) {
                return entry.ranges;
            }
        }
    }

    // Never hold range_cache_mutex across a DirectInput COM call.
    JoystickAxisRangeSet queried = QueryDirectInputAxisRanges(di_device);

    {
        std::lock_guard<std::mutex> lock(state.range_cache_mutex);
        for (const auto& entry : state.range_cache) {
            if (entry.populated && entry.device == device && entry.di_device == di_device) {
                return entry.ranges;
            }
        }
        // Reuse an existing slot for the same JoystickDeviceAbi* if di_device changed.
        for (auto& entry : state.range_cache) {
            if (entry.populated && entry.device == device) {
                entry.di_device = di_device;
                entry.ranges = queried;
                return queried;
            }
        }
        const size_t slot = state.range_cache_next_slot % state.range_cache.size();
        state.range_cache_next_slot = (slot + 1u) % state.range_cache.size();
        state.range_cache[slot].device = device;
        state.range_cache[slot].di_device = di_device;
        state.range_cache[slot].populated = true;
        state.range_cache[slot].ranges = queried;
    }
    return queried;
}

void UpdateCachedRangeExceeded(JoystickModuleHookState& state,
                               const JoystickDeviceAbi* device,
                               const void* di_device,
                               const JoystickAxisRangeSet& updated) noexcept {
    if (device == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lock(state.range_cache_mutex);
    for (auto& entry : state.range_cache) {
        if (entry.populated && entry.device == device && entry.di_device == di_device) {
            entry.ranges.x.range_exceeded =
                entry.ranges.x.range_exceeded || updated.x.range_exceeded;
            entry.ranges.y.range_exceeded =
                entry.ranges.y.range_exceeded || updated.y.range_exceeded;
            entry.ranges.ry.range_exceeded =
                entry.ranges.ry.range_exceeded || updated.ry.range_exceeded;
            entry.ranges.rz.range_exceeded =
                entry.ranges.rz.range_exceeded || updated.rz.range_exceeded;
            return;
        }
    }
}

// Detours for TMShooter.dll JoystickDevice::Poll & InputSystem::DispatchEvent.
void __fastcall DetourShooterJoystickPoll(JoystickDeviceAbi* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    RunJoystickPollDetour(g_shooter_joystick, self);
}

bool __fastcall DetourShooterInputDispatchEvent(void* input_system,
                                                void* /*edx*/,
                                                int32_t event_type,
                                                uint32_t event_code,
                                                void* payload) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    return RunJoystickDispatchEventDetour(
        g_shooter_joystick, input_system, event_type, event_code, payload);
}

// Detours for TMGui.dll JoystickDevice::Poll & InputSystem::DispatchEvent.
void __fastcall DetourGuiJoystickPoll(JoystickDeviceAbi* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    RunJoystickPollDetour(g_gui_joystick, self);
}

bool __fastcall DetourGuiInputDispatchEvent(void* input_system,
                                            void* /*edx*/,
                                            int32_t event_type,
                                            uint32_t event_code,
                                            void* payload) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    return RunJoystickDispatchEventDetour(
        g_gui_joystick, input_system, event_type, event_code, payload);
}

bool InstallJoystickClampOnModule(HMODULE module,
                                  const PatchContext& ctx,
                                  const char* tag,
                                  const HookSignature& sig_poll,
                                  const HookSignature& sig_dispatch,
                                  void* poll_detour,
                                  void* dispatch_detour,
                                  JoystickModuleHookState& state) {
    ResetJoystickModuleHookState(state);

    const auto poll_pattern = AoBPattern::Parse(sig_poll.pattern);
    if (!poll_pattern.has_value()) {
        Logger::Logf(LogLevel::Error, "joystick",
                     "%s: failed to parse signature '%s'", tag, sig_poll.name);
        return false;
    }

    const auto poll_match = FindUniqueInModule(module, *poll_pattern);
    if (!poll_match.has_value()) {
        Logger::Logf(LogLevel::Error, "joystick",
                     "%s: signature '%s' did not match uniquely", tag, sig_poll.name);
        return false;
    }

    uintptr_t mod_start = 0u;
    uintptr_t mod_end = 0u;
    const float* sens_ptr = nullptr;
    const int32_t* inv_ptr = nullptr;
    if (HookManager::GetModuleImageRangeForAddress(
            reinterpret_cast<const void*>(*poll_match), mod_start, mod_end) &&
        *poll_match >= mod_start && *poll_match < mod_end) {
        const size_t avail = static_cast<size_t>(mod_end - *poll_match);
        if (!ExtractJoystickCvarPointers(reinterpret_cast<const uint8_t*>(*poll_match),
                                         avail,
                                         mod_start,
                                         mod_end,
                                         sens_ptr,
                                         inv_ptr)) {
            Logger::Logf(LogLevel::Warn, "joystick",
                         "%s: could not extract live joystick CVar pointers; using defaults",
                         tag);
        }
    }

    JoystickPollFn orig_poll = nullptr;
    InputDispatchEventFn orig_dispatch = nullptr;

    // Phase-1 hook: Poll is disabled and quiesced BEFORE DispatchEvent in Shutdown/rollback.
    const bool ok_poll = ctx.hooks->CreateAddressHook(
        module,
        reinterpret_cast<void*>(*poll_match),
        poll_detour,
        reinterpret_cast<void**>(&orig_poll),
        sig_poll.name,
        /*defer_disable=*/false);

    // Phase-2 (deferred-disable) hook: stays active until any in-flight Poll has quiesced so
    // DispatchEvent(9, 0, &dev->out_x) always observes normalized values during teardown.
    const bool ok_dispatch = ctx.hooks->CreateSignatureHook(
        module,
        sig_dispatch,
        dispatch_detour,
        reinterpret_cast<void**>(&orig_dispatch),
        /*defer_disable=*/true);

    if (!ok_poll || !ok_dispatch) {
        Logger::Logf(LogLevel::Error, "joystick",
                     "%s: failed to install JoystickDevice::Poll / InputSystem::DispatchEvent hooks",
                     tag);
        return false;
    }

    state.orig_poll.store(orig_poll, std::memory_order_release);
    state.orig_dispatch.store(orig_dispatch, std::memory_order_release);
    state.sensitivity_ptr.store(sens_ptr, std::memory_order_release);
    state.invert_y_ptr.store(inv_ptr, std::memory_order_release);
    state.active.store(true, std::memory_order_release);

    Logger::Logf(LogLevel::Info, "joystick",
                 "%s: VF-11 analog joystick clamp active (poll=0x%08X, cvar_ptrs=%s)",
                 tag,
                 static_cast<unsigned int>(*poll_match),
                 (sens_ptr != nullptr && inv_ptr != nullptr) ? "live" : "fallback");
    return true;
}

bool InstallJoystickClampOnShooter(HMODULE shooter_mod, const PatchContext& ctx) {
    return InstallJoystickClampOnModule(shooter_mod,
                                        ctx,
                                        "TMShooter.dll",
                                        kSigShooterJoystickPoll,
                                        kSigShooterInputDispatchEvent,
                                        reinterpret_cast<void*>(&DetourShooterJoystickPoll),
                                        reinterpret_cast<void*>(&DetourShooterInputDispatchEvent),
                                        g_shooter_joystick);
}

void UnloadJoystickClampOnShooter(HMODULE /*shooter_mod*/) {
    ResetJoystickModuleHookState(g_shooter_joystick);
}

bool InstallJoystickClampOnGui(HMODULE gui_mod, const PatchContext& ctx) {
    return InstallJoystickClampOnModule(gui_mod,
                                        ctx,
                                        "TMGui.dll",
                                        kSigGuiJoystickPoll,
                                        kSigGuiInputDispatchEvent,
                                        reinterpret_cast<void*>(&DetourGuiJoystickPoll),
                                        reinterpret_cast<void*>(&DetourGuiInputDispatchEvent),
                                        g_gui_joystick);
}

void UnloadJoystickClampOnGui(HMODULE /*gui_mod*/) {
    ResetJoystickModuleHookState(g_gui_joystick);
}

// Thread-local stack of active JoystickDevice::Poll frames (supports nested/cross-module calls).
thread_local void* g_tls_joystick_poll_top = nullptr;

} // namespace

bool QueryDirectInputAxisRange(void* di_device,
                               uint32_t axis_dw_ofs,
                               JoystickAxisRange& out_range) noexcept {
    out_range = {};
    if (di_device == nullptr) {
        return false;
    }

    void* const* vtable = *reinterpret_cast<void* const* const*>(di_device);
    if (vtable == nullptr) {
        return false;
    }

    const auto get_property = reinterpret_cast<DirectInputGetPropertyFn>(
        vtable[kDirectInputDeviceGetPropertyVtblIndex]);
    if (get_property == nullptr) {
        return false;
    }

    DirectInputPropRangeAbi prop{};
    prop.diph.dwSize = sizeof(DirectInputPropRangeAbi);
    prop.diph.dwHeaderSize = sizeof(DirectInputPropHeaderAbi);
    prop.diph.dwObj = axis_dw_ofs;
    prop.diph.dwHow = kDirectInputPropByOffset;
    prop.lMin = 0;
    prop.lMax = 0;

    const HRESULT hr = get_property(
        di_device,
        reinterpret_cast<const void*>(static_cast<uintptr_t>(kDirectInputPropRangeId)),
        &prop.diph);
    if (FAILED(hr)) {
        return false;
    }

    if (prop.lMin == kDirectInputRangeNoMin || prop.lMax == kDirectInputRangeNoMax) {
        return false;
    }

    const int64_t span = static_cast<int64_t>(prop.lMax) - static_cast<int64_t>(prop.lMin);
    if (span < 2) {
        return false;
    }

    out_range.valid = true;
    out_range.min_value = prop.lMin;
    out_range.max_value = prop.lMax;
    return true;
}

JoystickAxisRangeSet QueryDirectInputAxisRanges(void* di_device) noexcept {
    JoystickAxisRangeSet result{};
    if (di_device == nullptr) {
        return result;
    }
    result.queried = true;
    (void)QueryDirectInputAxisRange(di_device, kJoystickAxisDwOfsX, result.x);
    (void)QueryDirectInputAxisRange(di_device, kJoystickAxisDwOfsY, result.y);
    (void)QueryDirectInputAxisRange(di_device, kJoystickAxisDwOfsRY, result.ry);
    (void)QueryDirectInputAxisRange(di_device, kJoystickAxisDwOfsRZ, result.rz);
    return result;
}

bool SampleExceedsAxisRange(int32_t raw_value,
                            int32_t center_value,
                            const JoystickAxisRange& queried_range) noexcept {
    double dmin = 0.0;
    double dmax = 0.0;
    if (queried_range.valid && queried_range.max_value > queried_range.min_value) {
        const double span = static_cast<double>(queried_range.max_value) -
                            static_cast<double>(queried_range.min_value);
        const double tol = std::max(16.0, span * 0.01);
        dmin = static_cast<double>(queried_range.min_value) - tol;
        dmax = static_cast<double>(queried_range.max_value) + tol;
    } else {
        // Fallback when DIPROP_RANGE is unavailable: engine EnumObjects configures [-1000, 1000].
        // Evaluate strictly against absolute sample bounds (raw and center), NEVER |raw - center|,
        // so off-center calibration inside [-1000, 1000] never falsely switches to 16-bit scale.
        constexpr double kFallbackBound = static_cast<double>(kJoystickEngineDefaultHalfRange) + 20.0;
        dmin = -kFallbackBound;
        dmax = kFallbackBound;
    }
    const double draw = static_cast<double>(raw_value);
    const double dcenter = static_cast<double>(center_value);
    return (draw < dmin || draw > dmax || dcenter < dmin || dcenter > dmax);
}

float ResolveJoystickAxisHalfRange(int32_t raw_value,
                                   int32_t center_value,
                                   const JoystickAxisRange& queried_range,
                                   float explicit_half_range) noexcept {
    if (std::isfinite(explicit_half_range) && explicit_half_range >= 1.0f) {
        return explicit_half_range;
    }

    // Sticky per-axis range violation or live sample outside expected absolute bounds ->
    // switch this axis to 16-bit HID scale.
    if (queried_range.range_exceeded ||
        SampleExceedsAxisRange(raw_value, center_value, queried_range)) {
        return kJoystick16BitHalfRange;
    }

    if (queried_range.valid && queried_range.max_value > queried_range.min_value) {
        const double half_span =
            (static_cast<double>(queried_range.max_value) -
             static_cast<double>(queried_range.min_value)) * 0.5;
        if (half_span >= 1.0) {
            return static_cast<float>(half_span);
        }
    }

    return kJoystickEngineDefaultHalfRange;
}

float NormalizeJoystickRawDelta(int32_t raw_value,
                                int32_t center_value,
                                float half_range) noexcept {
    const double denom =
        (std::isfinite(half_range) && half_range >= 1.0f)
            ? static_cast<double>(half_range)
            : static_cast<double>(ResolveJoystickAxisHalfRange(raw_value, center_value, {}));
    const int64_t delta = static_cast<int64_t>(raw_value) - static_cast<int64_t>(center_value);
    const double norm = static_cast<double>(delta) / denom;
    return static_cast<float>(std::clamp(norm, -1.0, 1.0));
}

JoystickAxisPair ApplyRadialDeadzone(float x, float y, float deadzone) noexcept {
    if (!std::isfinite(x)) {
        x = 0.0f;
    }
    if (!std::isfinite(y)) {
        y = 0.0f;
    }

    const float dz = std::isfinite(deadzone) ? std::clamp(deadzone, 0.0f, 0.99f)
                                             : kJoystickRadialDeadzone;
    const double dx = static_cast<double>(x);
    const double dy = static_cast<double>(y);
    const double mag = std::sqrt(dx * dx + dy * dy);
    if (mag <= static_cast<double>(dz) || mag <= 1e-6) {
        return {0.0f, 0.0f};
    }

    const double clamped_mag = std::min(mag, 1.0);
    const double scaled_mag =
        (clamped_mag - static_cast<double>(dz)) / (1.0 - static_cast<double>(dz));
    const double factor = scaled_mag / mag;
    return {
        std::clamp(static_cast<float>(dx * factor), -kJoystickMaxAxisOutput, kJoystickMaxAxisOutput),
        std::clamp(static_cast<float>(dy * factor), -kJoystickMaxAxisOutput, kJoystickMaxAxisOutput)
    };
}

void NormalizeJoystickDeviceAxes(JoystickDeviceAbi& device,
                                 const JoystickClampConfig& cfg) noexcept {
    JoystickAxisRangeSet ranges = cfg.queried_ranges;
    if (!ranges.queried && !ranges.x.valid && !ranges.y.valid && !ranges.ry.valid &&
        !ranges.rz.valid && device.di_device != nullptr) {
        const bool exc_x = ranges.x.range_exceeded;
        const bool exc_y = ranges.y.range_exceeded;
        const bool exc_ry = ranges.ry.range_exceeded;
        const bool exc_rz = ranges.rz.range_exceeded;
        ranges = QueryDirectInputAxisRanges(device.di_device);
        ranges.x.range_exceeded = exc_x;
        ranges.y.range_exceeded = exc_y;
        ranges.ry.range_exceeded = exc_ry;
        ranges.rz.range_exceeded = exc_rz;
    }
    UpdatePerAxisRangeExceeded(device, ranges);

    // 1. Movement stick (X -> strafeMove, Y -> forwardMove).
    // Vanilla sign convention:
    //   out_x (+0x38): +delta_x
    //   out_y (+0x3c): -delta_y when invert_y == false, +delta_y when invert_y == true
    float raw_nx = 0.0f;
    if (device.axis_calibrated[kJoystickAxisIndexX] != 0u) {
        const float half_x = ResolveJoystickAxisHalfRange(
            device.raw_axes[kJoystickAxisIndexX],
            device.axis_center[kJoystickAxisIndexX],
            ranges.x,
            cfg.axis_half_ranges.x);
        raw_nx = NormalizeJoystickRawDelta(
            device.raw_axes[kJoystickAxisIndexX],
            device.axis_center[kJoystickAxisIndexX],
            half_x);
    }

    float raw_ny = 0.0f;
    if (device.axis_calibrated[kJoystickAxisIndexY] != 0u) {
        const float half_y = ResolveJoystickAxisHalfRange(
            device.raw_axes[kJoystickAxisIndexY],
            device.axis_center[kJoystickAxisIndexY],
            ranges.y,
            cfg.axis_half_ranges.y);
        raw_ny = NormalizeJoystickRawDelta(
            device.raw_axes[kJoystickAxisIndexY],
            device.axis_center[kJoystickAxisIndexY],
            half_y);
    }

    const float signed_ny = cfg.invert_y ? raw_ny : -raw_ny;
    const JoystickAxisPair move = ApplyRadialDeadzone(raw_nx, signed_ny, cfg.deadzone);
    device.out_x = std::clamp(move.x, -kJoystickMaxAxisOutput, kJoystickMaxAxisOutput);
    device.out_y = std::clamp(move.y, -kJoystickMaxAxisOutput, kJoystickMaxAxisOutput);

    // 2. Look stick (RZ -> deltaYaw, RY -> deltaPitch).
    // Vanilla sign convention:
    //   out_rz (+0x40): -delta_rz * (sens * 0.0001f)
    //   out_ry (+0x44): +delta_ry * (sens * 0.0001f)
    float raw_nrz = 0.0f;
    if (device.axis_calibrated[kJoystickAxisIndexRZ] != 0u) {
        const float half_rz = ResolveJoystickAxisHalfRange(
            device.raw_axes[kJoystickAxisIndexRZ],
            device.axis_center[kJoystickAxisIndexRZ],
            ranges.rz,
            cfg.axis_half_ranges.rz);
        raw_nrz = NormalizeJoystickRawDelta(
            device.raw_axes[kJoystickAxisIndexRZ],
            device.axis_center[kJoystickAxisIndexRZ],
            half_rz);
    }

    float raw_nry = 0.0f;
    if (device.axis_calibrated[kJoystickAxisIndexRY] != 0u) {
        const float half_ry = ResolveJoystickAxisHalfRange(
            device.raw_axes[kJoystickAxisIndexRY],
            device.axis_center[kJoystickAxisIndexRY],
            ranges.ry,
            cfg.axis_half_ranges.ry);
        raw_nry = NormalizeJoystickRawDelta(
            device.raw_axes[kJoystickAxisIndexRY],
            device.axis_center[kJoystickAxisIndexRY],
            half_ry);
    }

    const JoystickAxisPair look = ApplyRadialDeadzone(raw_nrz, raw_nry, cfg.deadzone);
    const float look_scale =
        std::clamp(SanitizeSensitivity(cfg.sensitivity) * kJoystickLookScalePerSens,
                   0.0f,
                   kJoystickMaxAxisOutput);
    device.out_rz =
        std::clamp(-look.x * look_scale, -kJoystickMaxAxisOutput, kJoystickMaxAxisOutput);
    device.out_ry =
        std::clamp(look.y * look_scale, -kJoystickMaxAxisOutput, kJoystickMaxAxisOutput);

    // Explicitly preserve device.out_pov0 (+0x48) untouched.
}

bool ExtractJoystickCvarPointers(const uint8_t* poll_code,
                                 size_t available_bytes,
                                 uintptr_t module_start,
                                 uintptr_t module_end,
                                 const float*& out_sensitivity_ptr,
                                 const int32_t*& out_invert_y_ptr) noexcept {
    out_sensitivity_ptr = nullptr;
    out_invert_y_ptr = nullptr;

    if (poll_code == nullptr || available_bytes < kJoystickPollInspectMinBytes ||
        module_start >= module_end) {
        return false;
    }

    // Verify +0x10B: D8 0D <uint32_t addr> (fmuls dword ptr [in_joystickSensitivity])
    if (poll_code[kJoystickPollSensOpcodeOffset] != 0xD8u ||
        poll_code[kJoystickPollSensOpcodeOffset + 1u] != 0x0Du) {
        return false;
    }

    // Verify +0x16B: A1 <uint32_t addr> (mov eax, dword ptr [in_joystickInvert])
    if (poll_code[kJoystickPollInvertOpcodeOffset] != 0xA1u) {
        return false;
    }

    uint32_t sens_addr = 0u;
    uint32_t inv_addr = 0u;
    std::memcpy(&sens_addr, poll_code + kJoystickPollSensOpcodeOffset + 2u, sizeof(sens_addr));
    std::memcpy(&inv_addr, poll_code + kJoystickPollInvertOpcodeOffset + 1u, sizeof(inv_addr));

    const uintptr_t sens_u = static_cast<uintptr_t>(sens_addr);
    const uintptr_t inv_u = static_cast<uintptr_t>(inv_addr);
    if (sens_u < module_start || sens_u >= module_end || (module_end - sens_u) < sizeof(float)) {
        return false;
    }
    if (inv_u < module_start || inv_u >= module_end || (module_end - inv_u) < sizeof(int32_t)) {
        return false;
    }

    out_sensitivity_ptr = reinterpret_cast<const float*>(sens_u);
    out_invert_y_ptr = reinterpret_cast<const int32_t*>(inv_u);
    return true;
}

void ResetJoystickModuleHookState(JoystickModuleHookState& state) noexcept {
    state.active.store(false, std::memory_order_release);
    state.orig_poll.store(nullptr, std::memory_order_release);
    state.orig_dispatch.store(nullptr, std::memory_order_release);
    state.sensitivity_ptr.store(nullptr, std::memory_order_release);
    state.invert_y_ptr.store(nullptr, std::memory_order_release);
    std::lock_guard<std::mutex> lock(state.range_cache_mutex);
    for (auto& entry : state.range_cache) {
        entry = {};
    }
    state.range_cache_next_slot = 0u;
}

void RunJoystickPollDetour(JoystickModuleHookState& state, JoystickDeviceAbi* self) {
    const JoystickPollFn orig_poll = state.orig_poll.load(std::memory_order_acquire);
    if (orig_poll == nullptr) {
        return;
    }
    if (!state.active.load(std::memory_order_acquire) || self == nullptr) {
        orig_poll(self);
        return;
    }

    const void* const di_device_snapshot = self->di_device;
    const JoystickAxisRangeSet cached_ranges = LookupOrQueryCachedRanges(state, self);

    ScopedJoystickPollContext poll_ctx(
        self,
        state.sensitivity_ptr.load(std::memory_order_acquire),
        state.invert_y_ptr.load(std::memory_order_acquire),
        &cached_ranges);
    orig_poll(self);

    if (HasRangeExceededChange(poll_ctx.Ranges(), cached_ranges)) {
        UpdateCachedRangeExceeded(state, self, di_device_snapshot, poll_ctx.Ranges());
    }
}

bool RunJoystickDispatchEventDetour(JoystickModuleHookState& state,
                                    void* input_system,
                                    int32_t event_type,
                                    uint32_t event_code,
                                    void* payload) {
    const InputDispatchEventFn orig_dispatch = state.orig_dispatch.load(std::memory_order_acquire);
    if (orig_dispatch == nullptr) {
        return false;
    }
    if (state.active.load(std::memory_order_acquire)) {
        (void)NormalizeActiveJoystickPayload(input_system, event_type, event_code, payload);
    }
    return orig_dispatch(input_system, event_type, event_code, payload);
}

ScopedJoystickPollContext::ScopedJoystickPollContext(
    JoystickDeviceAbi* device,
    const float* sensitivity_ptr,
    const int32_t* invert_y_ptr,
    const JoystickAxisRangeSet* initial_ranges) noexcept {
    frame_.device = device;
    frame_.sensitivity_ptr = sensitivity_ptr;
    frame_.invert_y_ptr = invert_y_ptr;
    if (initial_ranges != nullptr) {
        frame_.has_initial_ranges = true;
        frame_.ranges = *initial_ranges;
    }
    frame_.prev = static_cast<Frame*>(g_tls_joystick_poll_top);
    g_tls_joystick_poll_top = &frame_;
}

ScopedJoystickPollContext::~ScopedJoystickPollContext() noexcept {
    g_tls_joystick_poll_top = frame_.prev;
}

bool NormalizeActiveJoystickPayload(void* input_system,
                                    int32_t event_type,
                                    uint32_t event_code,
                                    void* payload) noexcept {
    if (event_type != kJoystickEventMove || event_code != 0u || payload == nullptr) {
        return false;
    }

    for (auto* frame = static_cast<ScopedJoystickPollContext::Frame*>(g_tls_joystick_poll_top);
         frame != nullptr;
         frame = frame->prev) {
        JoystickDeviceAbi* dev = frame->device;
        if (dev == nullptr) {
            continue;
        }
        if (dev->input_system == input_system && payload == static_cast<void*>(&dev->out_x)) {
            if (!frame->has_initial_ranges) {
                frame->ranges = QueryDirectInputAxisRanges(dev->di_device);
                frame->has_initial_ranges = true;
            }
            UpdatePerAxisRangeExceeded(*dev, frame->ranges);

            JoystickClampConfig cfg{};
            cfg.sensitivity = (frame->sensitivity_ptr != nullptr)
                                  ? *frame->sensitivity_ptr
                                  : kJoystickDefaultSensitivity;
            cfg.invert_y = (frame->invert_y_ptr != nullptr) && (*frame->invert_y_ptr != 0);
            cfg.deadzone = kJoystickRadialDeadzone;
            cfg.queried_ranges = frame->ranges;
            NormalizeJoystickDeviceAxes(*dev, cfg);
            return true;
        }
    }

    return false;
}

bool RegisterJoystickClampPatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
               "vf11_joystick_clamp_shooter",
               "TMShooter.dll",
               &InstallJoystickClampOnShooter,
               &UnloadJoystickClampOnShooter,
               /*required=*/true) &&
           hooks.RegisterModulePatch(
               "vf11_joystick_clamp_gui",
               "TMGui.dll",
               &InstallJoystickClampOnGui,
               &UnloadJoystickClampOnGui,
               /*required=*/true);
}

} // namespace bw
