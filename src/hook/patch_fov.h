#pragma once

#include "common/bw_settings.h"
#include "hook/hook_manager.h"

#include <cstddef>
#include <cstdint>

namespace bw {

// Exact Win32 x86 ABI offset of CameraParams::hFovDeg inside TMShooter.dll's
// camera projection function (EN 0x69062270 / RU 0x690621b0, verified via FLD [ESI+0x6C]).
inline constexpr size_t kCameraParamsHFovOffset = 0x6Cu;

// Stock Utopia City 4:3 horizontal FOV baseline (cl_fov = 72.0 deg) and reference aspect ratio.
inline constexpr float kStockDefaultHFovDeg = 72.0f;
inline constexpr float kBaseAspectRatio = 4.0f / 3.0f;
inline constexpr float kAspectRatioEpsilon = 0.001f;

// Safety bounds preventing tan(halfFov) singularity or sign inversion inside D3D9 projection.
inline constexpr float kMinSafeOutputFovDeg = 1.0f;
inline constexpr float kMaxSafeOutputFovDeg = 170.0f;

struct CameraFovConfig {
    bool auto_fov = true;
    float base_fov_deg = kStockDefaultHFovDeg;
};

// Clamps a 4:3 base FOV setting into [kMinBaseFov (60), kMaxBaseFov (110)].
// Non-finite inputs fall back to kStockDefaultHFovDeg (72.0).
float ClampBaseFov(float base_fov_deg) noexcept;

// Computes width / height in double precision; returns 4:3 if either dimension is <= 0.
float ComputeAspectRatio(int32_t width, int32_t height) noexcept;

// Pure Hor+ widescreen horizontal FOV calculation:
//   hFovWide = 2 * atan(tan(baseFov / 2) * (aspect / (4/3)))
// Applies Hor+ scaling when auto_fov is true and aspect > 4/3 + kAspectRatioEpsilon.
// Honors [60, 110] base_fov clamping and guards output against tan() singularities.
float ComputeHorPlusFov(float base_fov_deg, float aspect_ratio, bool auto_fov) noexcept;

// Computes the effective horizontal FOV for a rendered frame from the live camera's hFovDeg:
// - When auto_fov is false: returns camera_fov_deg completely untouched (original 4:3 Vert-).
// - When auto_fov is true:
//   * Honors base_fov (clamped to [60, 110]) relative to the stock 72 deg baseline in tangent
//     space so dynamic zooms (scopes, artifacts, a_AnimatePlayerFov) preserve optical zoom
//     magnification smoothly and unzoomed camera_fov_deg == 72 produces exact base_fov.
//   * Applies Hor+ scaling for aspect_ratio > 4/3 + kAspectRatioEpsilon, keeping vertical FOV
//     (projection M[1][1]) constant across 4:3, 16:10, 16:9, 21:9, and wider displays.
float ComputeEffectiveCameraFov(float camera_fov_deg,
                                float base_fov_deg,
                                float aspect_ratio,
                                bool auto_fov) noexcept;

// Resolves live render aspect ratio with deterministic fallback priority:
//   1. Live D3D9 render backbuffer size (Borderless / Windowed / Fullscreen)
//   2. Configured explicit launcher resolution (if both > 0)
//   3. Desktop fallback size (if both > 0)
//   4. Reference 4:3 aspect ratio
float ResolveLiveRenderAspectRatio(bool has_live_size,
                                   int32_t live_width,
                                   int32_t live_height,
                                   int32_t configured_width,
                                   int32_t configured_height,
                                   int32_t desktop_width,
                                   int32_t desktop_height) noexcept;

// Exception-safe, re-entrancy-safe RAII guard that temporarily replaces *fov_ptr with the
// computed Hor+ horizontal FOV before invoking TMShooter's projection builder and restores
// the exact original float value on scope exit (including C++ exception unwind).
class ScopedCameraFovOverride {
public:
    ScopedCameraFovOverride(float* fov_ptr,
                            const CameraFovConfig& config,
                            float aspect_ratio) noexcept;
    ~ScopedCameraFovOverride() noexcept;

    ScopedCameraFovOverride(const ScopedCameraFovOverride&) = delete;
    ScopedCameraFovOverride& operator=(const ScopedCameraFovOverride&) = delete;

    bool Applied() const noexcept { return applied_; }
    float OriginalFov() const noexcept { return original_fov_; }
    float EffectiveFov() const noexcept { return effective_fov_; }

private:
    float* fov_ptr_ = nullptr;
    const float* prev_active_ptr_ = nullptr;
    float original_fov_ = 0.0f;
    float effective_fov_ = 0.0f;
    bool applied_ = false;
    bool owns_active_ptr_ = false;
};

// Registers REQ-8 (VF-04 Auto Hor+ Widescreen FOV) on TMShooter.dll with HookManager.
bool RegisterFovPatch(HookManager& hooks);

} // namespace bw
