#include "hook/patch_fov.h"

#include "common/bw_logger.h"
#include "common/bw_signatures.h"
#include "hook/patch_display_mode.h"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <mutex>
#include <string_view>

namespace bw {

namespace {

constexpr double kPi = 3.14159265358979323846;
constexpr double kBaseAspectDouble = 4.0 / 3.0;
constexpr double kDegToHalfRad = kPi / 360.0;
constexpr double kHalfRadToDeg = 360.0 / kPi;

// Exact Win32 x86 __thiscall ABI of TMShooter.dll's camera projection builder
// (EN 0x69062270 / RU 0x690621b0, verified RET 0x04 in both Steam EN 2006 & Steam RU 2005).
using CameraProjectionFn = void(__thiscall*)(void* self, void* camera_params);

struct FovPatchState {
    std::atomic<bool> active{false};
    CameraProjectionFn orig_camera_projection = nullptr;

    // Written once during InstallFovOnTmShooter (before MH_ApplyQueued enables the hook)
    // and read lock-free in DetourCameraProjection.
    std::atomic<bool> auto_fov{true};
    std::atomic<float> base_fov_deg{kStockDefaultHFovDeg};
    std::atomic<int32_t> configured_width{0};
    std::atomic<int32_t> configured_height{0};

    // Change-triggered logging state so the hot render loop never spams UtopiaCityBW.log.
    std::mutex log_mutex;
    bool logged_initial = false;
    float last_logged_aspect = 0.0f;
};

FovPatchState g_fov_state{};

// Prevents double-scaling the exact same CameraParams* if a nested call ever re-enters
// CameraProjection while an outer override is still active on the current thread.
thread_local const float* g_active_fov_override_ptr = nullptr;

const HookSignature* FindStage1Signature(std::string_view name) noexcept {
    for (const auto& sig : kStage1Signatures) {
        if (name == sig.name) {
            return &sig;
        }
    }
    return nullptr;
}

float QueryCurrentRenderAspectRatio() noexcept {
    int32_t live_w = 0;
    int32_t live_h = 0;
    const bool has_live = TryGetEffectiveDisplaySize(live_w, live_h);

    const int32_t cfg_w = g_fov_state.configured_width.load(std::memory_order_relaxed);
    const int32_t cfg_h = g_fov_state.configured_height.load(std::memory_order_relaxed);

    int32_t desktop_w = 0;
    int32_t desktop_h = 0;
    if (!has_live && (cfg_w <= 0 || cfg_h <= 0)) {
        desktop_w = GetSystemMetrics(SM_CXSCREEN);
        desktop_h = GetSystemMetrics(SM_CYSCREEN);
    }

    return ResolveLiveRenderAspectRatio(
        has_live, live_w, live_h, cfg_w, cfg_h, desktop_w, desktop_h);
}

void LogFovChangeIfNeeded(float aspect,
                          float base_fov,
                          float original_fov,
                          float effective_fov) {
    bool should_log = false;
    {
        std::lock_guard<std::mutex> lock(g_fov_state.log_mutex);
        if (!g_fov_state.logged_initial ||
            std::fabs(aspect - g_fov_state.last_logged_aspect) > 0.01f) {
            g_fov_state.logged_initial = true;
            g_fov_state.last_logged_aspect = aspect;
            should_log = true;
        }
    }
    if (should_log) {
        Logger::Logf(LogLevel::Info, "fov",
                     "Auto Hor+ FOV active: aspect=%.4f base_fov=%.1f deg (cam %.2f -> %.2f deg)",
                     static_cast<double>(aspect),
                     static_cast<double>(base_fov),
                     static_cast<double>(original_fov),
                     static_cast<double>(effective_fov));
    }
}

void __fastcall DetourCameraProjection(void* self, void* /*edx*/, void* camera_params) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const CameraProjectionFn orig_fn = g_fov_state.orig_camera_projection;
    if (orig_fn == nullptr) {
        return;
    }
    if (!g_fov_state.active.load(std::memory_order_acquire) || camera_params == nullptr) {
        orig_fn(self, camera_params);
        return;
    }

    CameraFovConfig cfg{};
    cfg.auto_fov = g_fov_state.auto_fov.load(std::memory_order_relaxed);
    cfg.base_fov_deg = g_fov_state.base_fov_deg.load(std::memory_order_relaxed);

    if (!cfg.auto_fov) {
        orig_fn(self, camera_params);
        return;
    }

    auto* fov_ptr = reinterpret_cast<float*>(
        static_cast<uint8_t*>(camera_params) + kCameraParamsHFovOffset);
    const float aspect = QueryCurrentRenderAspectRatio();

    ScopedCameraFovOverride fov_guard(fov_ptr, cfg, aspect);
    if (fov_guard.Applied()) {
        LogFovChangeIfNeeded(
            aspect, cfg.base_fov_deg, fov_guard.OriginalFov(), fov_guard.EffectiveFov());
    }

    orig_fn(self, camera_params);
}

bool InstallFovOnTmShooter(HMODULE shooter_module, const PatchContext& ctx) {
    g_fov_state.active.store(false, std::memory_order_release);
    g_fov_state.orig_camera_projection = nullptr;

    const float clamped_base = ClampBaseFov(ctx.settings.base_fov);
    g_fov_state.auto_fov.store(ctx.settings.auto_fov, std::memory_order_relaxed);
    g_fov_state.base_fov_deg.store(clamped_base, std::memory_order_relaxed);
    g_fov_state.configured_width.store(ctx.settings.resolution_width, std::memory_order_relaxed);
    g_fov_state.configured_height.store(ctx.settings.resolution_height, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lock(g_fov_state.log_mutex);
        g_fov_state.logged_initial = false;
        g_fov_state.last_logged_aspect = 0.0f;
    }

    const HookSignature* sig_proj = FindStage1Signature("HorPlus_CameraProjection");
    if (sig_proj == nullptr) {
        Logger::Log(LogLevel::Error, "fov", "Missing HorPlus_CameraProjection signature definition");
        return false;
    }

    const bool ok = ctx.hooks->CreateSignatureHook(
        shooter_module,
        *sig_proj,
        reinterpret_cast<void*>(&DetourCameraProjection),
        reinterpret_cast<void**>(&g_fov_state.orig_camera_projection));
    if (!ok) {
        Logger::Log(LogLevel::Error, "fov",
                    "Failed to hook TMShooter.dll HorPlus_CameraProjection");
        return false;
    }

    g_fov_state.active.store(true, std::memory_order_release);
    Logger::Logf(LogLevel::Info, "fov",
                 "REQ-8/VF-04 TMShooter Hor+ FOV hook queued (auto_fov=%s, base_fov=%.1f deg)",
                 ctx.settings.auto_fov ? "on" : "off",
                 static_cast<double>(clamped_base));
    return true;
}

void UnloadFovOnTmShooter(HMODULE /*shooter_module*/) {
    g_fov_state.active.store(false, std::memory_order_release);
    g_fov_state.orig_camera_projection = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_fov_state.log_mutex);
        g_fov_state.logged_initial = false;
        g_fov_state.last_logged_aspect = 0.0f;
    }
}

} // namespace

float ClampBaseFov(float base_fov_deg) noexcept {
    if (!std::isfinite(base_fov_deg)) {
        return kStockDefaultHFovDeg;
    }
    return std::clamp(base_fov_deg, kMinBaseFov, kMaxBaseFov);
}

float ComputeAspectRatio(int32_t width, int32_t height) noexcept {
    if (width <= 0 || height <= 0) {
        return kBaseAspectRatio;
    }
    return static_cast<float>(static_cast<double>(width) / static_cast<double>(height));
}

float ComputeHorPlusFov(float base_fov_deg, float aspect_ratio, bool auto_fov) noexcept {
    const float clamped_base = ClampBaseFov(base_fov_deg);
    if (!auto_fov) {
        return clamped_base;
    }
    if (!std::isfinite(aspect_ratio) ||
        static_cast<double>(aspect_ratio) <= kBaseAspectDouble + static_cast<double>(kAspectRatioEpsilon)) {
        return clamped_base;
    }

    const double half_rad = static_cast<double>(clamped_base) * kDegToHalfRad;
    const double scale = static_cast<double>(aspect_ratio) / kBaseAspectDouble;
    const double wide_deg = std::atan(std::tan(half_rad) * scale) * kHalfRadToDeg;
    if (!std::isfinite(wide_deg)) {
        return clamped_base;
    }
    return std::clamp(static_cast<float>(wide_deg), kMinSafeOutputFovDeg, kMaxSafeOutputFovDeg);
}

float ComputeEffectiveCameraFov(float camera_fov_deg,
                                float base_fov_deg,
                                float aspect_ratio,
                                bool auto_fov) noexcept {
    if (!auto_fov) {
        return camera_fov_deg;
    }
    if (!std::isfinite(camera_fov_deg) || camera_fov_deg <= 0.0f || camera_fov_deg >= 179.0f) {
        return camera_fov_deg;
    }

    const float clamped_base = ClampBaseFov(base_fov_deg);
    const bool apply_base_scale = std::fabs(clamped_base - kStockDefaultHFovDeg) > 1e-4f;
    const bool apply_aspect_scale =
        std::isfinite(aspect_ratio) &&
        static_cast<double>(aspect_ratio) > kBaseAspectDouble + static_cast<double>(kAspectRatioEpsilon);

    if (!apply_base_scale && !apply_aspect_scale) {
        return camera_fov_deg;
    }

    double tan_half = std::tan(static_cast<double>(camera_fov_deg) * kDegToHalfRad);
    if (apply_base_scale) {
        const double base_tan = std::tan(static_cast<double>(clamped_base) * kDegToHalfRad);
        const double stock_tan = std::tan(static_cast<double>(kStockDefaultHFovDeg) * kDegToHalfRad);
        tan_half *= (base_tan / stock_tan);
    }
    if (apply_aspect_scale) {
        tan_half *= (static_cast<double>(aspect_ratio) / kBaseAspectDouble);
    }

    const double result_deg = std::atan(tan_half) * kHalfRadToDeg;
    if (!std::isfinite(result_deg)) {
        return camera_fov_deg;
    }
    return std::clamp(static_cast<float>(result_deg), kMinSafeOutputFovDeg, kMaxSafeOutputFovDeg);
}

float ResolveLiveRenderAspectRatio(bool has_live_size,
                                   int32_t live_width,
                                   int32_t live_height,
                                   int32_t configured_width,
                                   int32_t configured_height,
                                   int32_t desktop_width,
                                   int32_t desktop_height) noexcept {
    if (has_live_size && live_width > 0 && live_height > 0) {
        return ComputeAspectRatio(live_width, live_height);
    }
    if (configured_width > 0 && configured_height > 0) {
        return ComputeAspectRatio(configured_width, configured_height);
    }
    if (desktop_width > 0 && desktop_height > 0) {
        return ComputeAspectRatio(desktop_width, desktop_height);
    }
    return kBaseAspectRatio;
}

ScopedCameraFovOverride::ScopedCameraFovOverride(float* fov_ptr,
                                                 const CameraFovConfig& config,
                                                 float aspect_ratio) noexcept
    : fov_ptr_(fov_ptr) {
    if (fov_ptr_ == nullptr) {
        return;
    }

    original_fov_ = *fov_ptr_;
    effective_fov_ = original_fov_;

    if (!config.auto_fov || g_active_fov_override_ptr == fov_ptr_) {
        return;
    }

    const float next_fov = ComputeEffectiveCameraFov(
        original_fov_, config.base_fov_deg, aspect_ratio, config.auto_fov);
    if (std::isfinite(next_fov) && next_fov != original_fov_) {
        prev_active_ptr_ = g_active_fov_override_ptr;
        g_active_fov_override_ptr = fov_ptr_;
        owns_active_ptr_ = true;
        *fov_ptr_ = next_fov;
        effective_fov_ = next_fov;
        applied_ = true;
    }
}

ScopedCameraFovOverride::~ScopedCameraFovOverride() noexcept {
    if (applied_ && fov_ptr_ != nullptr) {
        *fov_ptr_ = original_fov_;
    }
    if (owns_active_ptr_) {
        g_active_fov_override_ptr = prev_active_ptr_;
    }
}

bool RegisterFovPatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
        "REQ8_HorPlusFov",
        "TMShooter.dll",
        &InstallFovOnTmShooter,
        &UnloadFovOnTmShooter,
        /*required=*/true);
}

} // namespace bw
