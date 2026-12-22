#include "test_harness.h"

#include "common/bw_aob.h"
#include "common/bw_settings.h"
#include "common/bw_signatures.h"
#include "hook/hook_manager.h"
#include "hook/patch_audio_focus.h"
#include "hook/patch_display_mode.h"
#include "hook/patch_fov.h"
#include "hook/patch_vfs_profile.h"
#include "hook/patch_video_enum.h"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

constexpr double kTestPi = 3.14159265358979323846;

bool ApproxEqual(double a, double b, double eps = 0.02) {
    return std::fabs(a - b) <= eps;
}

double TanHalfDeg(double deg) {
    return std::tan(deg * (kTestPi / 360.0));
}

std::string GetEnvTrimmed(const char* name) {
    const char* val = std::getenv(name);
    if (!val) {
        return {};
    }
    std::string s(val);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t')) {
        ++start;
    }
    return s.substr(start);
}

bool ReadFileBytes(const std::filesystem::path& p, std::vector<uint8_t>& out) {
    std::ifstream in(p, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return false;
    }
    const std::streamoff sz = in.tellg();
    if (sz <= 0) {
        return false;
    }
    out.resize(static_cast<size_t>(sz));
    in.seekg(0, std::ios::beg);
    return static_cast<bool>(in.read(reinterpret_cast<char*>(out.data()), sz));
}

bool ContainsByteSequence(const uint8_t* haystack,
                          size_t haystack_len,
                          const uint8_t* needle,
                          size_t needle_len) {
    if (haystack == nullptr || needle == nullptr || needle_len == 0 || needle_len > haystack_len) {
        return false;
    }
    for (size_t i = 0; i + needle_len <= haystack_len; ++i) {
        if (std::memcmp(haystack + i, needle, needle_len) == 0) {
            return true;
        }
    }
    return false;
}

const bw::HookSignature* FindStage1Sig(std::string_view name) {
    for (const auto& sig : bw::kStage1Signatures) {
        if (name == sig.name) {
            return &sig;
        }
    }
    return nullptr;
}

} // namespace

BW_TEST(HorPlusFovStandardAspectsAndVerticalInvariance) {
    const float a_5_4 = bw::ComputeAspectRatio(1280, 1024);
    const float a_4_3 = bw::ComputeAspectRatio(1024, 768);
    const float a_16_10 = bw::ComputeAspectRatio(1920, 1200);
    const float a_16_9 = bw::ComputeAspectRatio(1920, 1080);
    const float a_21_9_exact = 21.0f / 9.0f;
    const float a_2560_1080 = bw::ComputeAspectRatio(2560, 1080);
    const float a_3440_1440 = bw::ComputeAspectRatio(3440, 1440);
    const float a_32_9 = bw::ComputeAspectRatio(3840, 1080);

    // 5:4 and 4:3 stay untouched at base 72 deg (no Hor+ narrowing).
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(72.0f, a_5_4, true), 72.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(72.0f, a_4_3, true), 72.0, 0.001));

    // Exact Hor+ values for default 72 deg base FOV:
    //   16:10 -> 2*atan(tan(36)*1.2) = 82.168 deg
    //   16:9  -> 2*atan(tan(36)*4/3) = 88.179 deg
    //   21:9  -> 2*atan(tan(36)*1.75) = 103.631 deg
    //   3440x1440 -> 104.935 deg
    const float fov_16_10 = bw::ComputeHorPlusFov(72.0f, a_16_10, true);
    const float fov_16_9 = bw::ComputeHorPlusFov(72.0f, a_16_9, true);
    const float fov_21_9 = bw::ComputeHorPlusFov(72.0f, a_21_9_exact, true);
    const float fov_2560 = bw::ComputeHorPlusFov(72.0f, a_2560_1080, true);
    const float fov_3440 = bw::ComputeHorPlusFov(72.0f, a_3440_1440, true);
    const float fov_32_9 = bw::ComputeHorPlusFov(72.0f, a_32_9, true);

    BW_EXPECT(ApproxEqual(fov_16_10, 82.168, 0.02));
    BW_EXPECT(ApproxEqual(fov_16_9, 88.179, 0.02));
    BW_EXPECT(ApproxEqual(fov_21_9, 103.631, 0.02));
    BW_EXPECT(ApproxEqual(fov_2560, 104.506, 0.02));
    BW_EXPECT(ApproxEqual(fov_3440, 104.935, 0.02));
    BW_EXPECT(fov_32_9 > fov_3440 && fov_32_9 < bw::kMaxSafeOutputFovDeg);

    // Verify exact vertical FOV invariance: tan(vFov/2) = tan(hFov/2) / aspect == tan(36) / (4/3).
    const double expected_tan_v = TanHalfDeg(72.0) / (4.0 / 3.0);
    BW_EXPECT(ApproxEqual(TanHalfDeg(fov_16_10) / static_cast<double>(a_16_10), expected_tan_v, 1e-4));
    BW_EXPECT(ApproxEqual(TanHalfDeg(fov_16_9) / static_cast<double>(a_16_9), expected_tan_v, 1e-4));
    BW_EXPECT(ApproxEqual(TanHalfDeg(fov_21_9) / static_cast<double>(a_21_9_exact), expected_tan_v, 1e-4));
    BW_EXPECT(ApproxEqual(TanHalfDeg(fov_3440) / static_cast<double>(a_3440_1440), expected_tan_v, 1e-4));
    BW_EXPECT(ApproxEqual(TanHalfDeg(fov_32_9) / static_cast<double>(a_32_9), expected_tan_v, 1e-4));
}

BW_TEST(HorPlusFovDisabledAndClampEdges) {
    const float a_4_3 = bw::ComputeAspectRatio(1024, 768);
    const float a_16_10 = bw::ComputeAspectRatio(1680, 1050);
    const float a_16_9 = bw::ComputeAspectRatio(1920, 1080);
    const float a_21_9 = 21.0f / 9.0f;

    // Disabled auto_fov never expands horizontal FOV.
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(72.0f, a_16_9, false), 72.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(72.0f, a_21_9, false), 72.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(90.0f, a_16_10, false), 90.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ComputeEffectiveCameraFov(72.0f, 90.0f, a_16_9, false), 72.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ComputeEffectiveCameraFov(25.0f, 90.0f, a_21_9, false), 25.0, 0.001));

    // Exact base_fov clamp boundaries: 60 deg (min) and 110 deg (max).
    BW_EXPECT(ApproxEqual(bw::ClampBaseFov(60.0f), 60.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ClampBaseFov(110.0f), 110.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ClampBaseFov(59.9f), 60.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ClampBaseFov(10.0f), 60.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ClampBaseFov(-20.0f), 60.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ClampBaseFov(110.1f), 110.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ClampBaseFov(175.0f), 110.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ClampBaseFov(std::numeric_limits<float>::quiet_NaN()), 72.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ClampBaseFov(std::numeric_limits<float>::infinity()), 72.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ClampBaseFov(-std::numeric_limits<float>::infinity()), 72.0, 0.001));

    // Check exact Hor+ outputs at 60 deg and 110 deg across 4:3, 16:10, 16:9, 21:9.
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(60.0f, a_4_3, true), 60.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(60.0f, a_16_10, true), 69.430, 0.02));
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(60.0f, a_16_9, true), 75.178, 0.02));
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(60.0f, a_21_9, true), 90.588, 0.02));

    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(110.0f, a_4_3, true), 110.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(110.0f, a_16_10, true), 119.471, 0.02));
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(110.0f, a_16_9, true), 124.585, 0.02));
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(110.0f, a_21_9, true), 136.386, 0.02));

    // Out-of-range base_fov clamps identically to 60 and 110.
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(30.0f, a_16_9, true),
                          bw::ComputeHorPlusFov(60.0f, a_16_9, true), 0.001));
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(150.0f, a_16_9, true),
                          bw::ComputeHorPlusFov(110.0f, a_16_9, true), 0.001));

    // Degenerate/invalid aspects fall back safely to clamped base_fov.
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(72.0f, 0.0f, true), 72.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(72.0f, -1.77f, true), 72.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(72.0f, std::numeric_limits<float>::quiet_NaN(), true), 72.0, 0.001));
    BW_EXPECT(ApproxEqual(bw::ComputeHorPlusFov(72.0f, std::numeric_limits<float>::infinity(), true), 72.0, 0.001));

    // Extreme ultra-wide aspect stays safely below 180 deg singularity.
    const float extreme = bw::ComputeHorPlusFov(110.0f, 1000.0f, true);
    BW_EXPECT(std::isfinite(extreme));
    BW_EXPECT(extreme <= bw::kMaxSafeOutputFovDeg);
    BW_EXPECT(extreme >= bw::kMinSafeOutputFovDeg);
}

BW_TEST(EffectiveCameraFovPreservesDynamicZooms) {
    const float a_4_3 = bw::ComputeAspectRatio(1024, 768);
    const float a_16_10 = bw::ComputeAspectRatio(1920, 1200);
    const float a_16_9 = bw::ComputeAspectRatio(1920, 1080);
    const float a_21_9 = 21.0f / 9.0f;

    // Normal unzoomed gameplay (cam == 72 deg) matches ComputeHorPlusFov across all base_fov values.
    for (float base : {60.0f, 72.0f, 84.0f, 90.0f, 110.0f}) {
        for (float aspect : {a_4_3, a_16_10, a_16_9, a_21_9}) {
            const float eff = bw::ComputeEffectiveCameraFov(72.0f, base, aspect, true);
            const float direct = bw::ComputeHorPlusFov(base, aspect, true);
            BW_EXPECT(ApproxEqual(eff, direct, 0.01));
        }
    }

    // Dynamic scope zoom (25 deg) at default base_fov = 72 deg preserves exact vertical FOV at 16:9 & 21:9.
    const float scope_16_9 = bw::ComputeEffectiveCameraFov(25.0f, 72.0f, a_16_9, true);
    const float scope_21_9 = bw::ComputeEffectiveCameraFov(25.0f, 72.0f, a_21_9, true);
    const double expected_scope_tan_v = TanHalfDeg(25.0) / (4.0 / 3.0);
    BW_EXPECT(ApproxEqual(scope_16_9, 32.931, 0.02));
    BW_EXPECT(ApproxEqual(TanHalfDeg(scope_16_9) / static_cast<double>(a_16_9), expected_scope_tan_v, 1e-4));
    BW_EXPECT(ApproxEqual(TanHalfDeg(scope_21_9) / static_cast<double>(a_21_9), expected_scope_tan_v, 1e-4));

    // Dynamic zoom with custom base_fov = 84 deg preserves exact optical magnification ratio
    // relative to unzoomed 84 deg (no discontinuity during a_AnimatePlayerFov transitions).
    const float unzoomed_84 = bw::ComputeEffectiveCameraFov(72.0f, 84.0f, a_16_9, true);
    const float mid_anim_84 = bw::ComputeEffectiveCameraFov(48.0f, 84.0f, a_16_9, true);
    const float zoomed_84 = bw::ComputeEffectiveCameraFov(25.0f, 84.0f, a_16_9, true);
    const float boost_84 = bw::ComputeEffectiveCameraFov(95.0f, 84.0f, a_16_9, true);
    BW_EXPECT(zoomed_84 < mid_anim_84 && mid_anim_84 < unzoomed_84 && unzoomed_84 < boost_84);
    const double stock_mag = TanHalfDeg(72.0) / TanHalfDeg(25.0);
    const double custom_mag = TanHalfDeg(unzoomed_84) / TanHalfDeg(zoomed_84);
    BW_EXPECT(ApproxEqual(custom_mag, stock_mag, 1e-3));

    // High base_fov (110 deg) + artifact speed boost (95 deg) at 21:9 never overflows 170 deg.
    const float high_boost = bw::ComputeEffectiveCameraFov(95.0f, 110.0f, a_21_9, true);
    BW_EXPECT(std::isfinite(high_boost));
    BW_EXPECT(high_boost > bw::ComputeHorPlusFov(110.0f, a_21_9, true));
    BW_EXPECT(high_boost <= bw::kMaxSafeOutputFovDeg);

    // Degenerate camera FOV values pass through untouched.
    BW_EXPECT(bw::ComputeEffectiveCameraFov(0.0f, 72.0f, a_16_9, true) == 0.0f);
    BW_EXPECT(bw::ComputeEffectiveCameraFov(-5.0f, 72.0f, a_16_9, true) == -5.0f);
    BW_EXPECT(bw::ComputeEffectiveCameraFov(180.0f, 72.0f, a_16_9, true) == 180.0f);
    BW_EXPECT(std::isnan(bw::ComputeEffectiveCameraFov(
        std::numeric_limits<float>::quiet_NaN(), 72.0f, a_16_9, true)));
}

BW_TEST(ScopedCameraFovOverrideRestoresOnNormalThrowAndReentry) {
    const float a_16_9 = bw::ComputeAspectRatio(1920, 1080);

    // 1. Normal call: modifies cam->hFovDeg during call and restores exact original afterward.
    {
        float cam_fov = 72.0f;
        const bw::CameraFovConfig cfg{true, 72.0f};
        float observed_inside = 0.0f;
        {
            bw::ScopedCameraFovOverride guard(&cam_fov, cfg, a_16_9);
            BW_EXPECT(guard.Applied());
            BW_EXPECT(guard.OriginalFov() == 72.0f);
            observed_inside = cam_fov;
            BW_EXPECT(ApproxEqual(observed_inside, 88.179, 0.02));
        }
        BW_EXPECT(cam_fov == 72.0f);
    }

    // 2. Dynamic zoom (scope): scales inside call and restores exact original 25.0 deg.
    {
        float cam_fov = 25.0f;
        const bw::CameraFovConfig cfg{true, 72.0f};
        {
            bw::ScopedCameraFovOverride guard(&cam_fov, cfg, a_16_9);
            BW_EXPECT(guard.Applied());
            BW_EXPECT(ApproxEqual(cam_fov, 32.931, 0.02));
        }
        BW_EXPECT(cam_fov == 25.0f);
    }

    // 3. Exception safety: restores exact original cam->hFovDeg even if projection throws.
    {
        float cam_fov = 68.5f;
        const bw::CameraFovConfig cfg{true, 84.0f};
        bool caught = false;
        try {
            bw::ScopedCameraFovOverride guard(&cam_fov, cfg, a_16_9);
            BW_EXPECT(guard.Applied());
            BW_EXPECT(cam_fov > 68.5f);
            throw std::runtime_error("simulated projection failure");
        } catch (const std::runtime_error&) {
            caught = true;
        }
        BW_EXPECT(caught);
        BW_EXPECT(cam_fov == 68.5f);
    }

    // 4. Re-entrancy guard: nested call on SAME camera pointer must NOT double-scale;
    //    nested call on a DIFFERENT camera pointer scales independently and restores both.
    {
        float main_cam = 72.0f;
        float pip_cam = 72.0f;
        const bw::CameraFovConfig cfg{true, 72.0f};
        {
            bw::ScopedCameraFovOverride outer(&main_cam, cfg, a_16_9);
            const float after_outer = main_cam;
            BW_EXPECT(outer.Applied());
            {
                bw::ScopedCameraFovOverride nested_same(&main_cam, cfg, a_16_9);
                BW_EXPECT(!nested_same.Applied());
                BW_EXPECT(main_cam == after_outer);
            }
            BW_EXPECT(main_cam == after_outer);

            {
                bw::ScopedCameraFovOverride nested_other(&pip_cam, cfg, a_16_9);
                BW_EXPECT(nested_other.Applied());
                BW_EXPECT(ApproxEqual(pip_cam, 88.179, 0.02));
            }
            BW_EXPECT(pip_cam == 72.0f);
            BW_EXPECT(main_cam == after_outer);
        }
        BW_EXPECT(main_cam == 72.0f);
        BW_EXPECT(pip_cam == 72.0f);
    }

    // 5. Disabled auto_fov and nullptr camera are pure no-ops.
    {
        float cam_fov = 72.0f;
        const bw::CameraFovConfig disabled{false, 90.0f};
        bw::ScopedCameraFovOverride guard(&cam_fov, disabled, a_16_9);
        BW_EXPECT(!guard.Applied());
        BW_EXPECT(cam_fov == 72.0f);

        bw::ScopedCameraFovOverride null_guard(nullptr, bw::CameraFovConfig{true, 72.0f}, a_16_9);
        BW_EXPECT(!null_guard.Applied());
    }
}

BW_TEST(LiveRenderAspectRatioAndEffectiveDisplaySize) {
    // Before TMD3DGil display patch is active, TryGetEffectiveDisplaySize returns false.
    int32_t eff_w = -1;
    int32_t eff_h = -1;
    BW_EXPECT(!bw::TryGetEffectiveDisplaySize(eff_w, eff_h));
    BW_EXPECT(eff_w == 0 && eff_h == 0);

    // SelectEffectiveDisplaySize prefers confirmed applied dimensions over active SetMode dimensions.
    bw::DisplaySessionState st{};
    BW_EXPECT(!bw::SelectEffectiveDisplaySize(st, eff_w, eff_h));

    st.active_width = 2560;
    st.active_height = 1440;
    BW_EXPECT(bw::SelectEffectiveDisplaySize(st, eff_w, eff_h));
    BW_EXPECT(eff_w == 2560 && eff_h == 1440);

    // Confirmed applied dimensions (e.g. Windowed resize or 800x600 fallback) take precedence.
    st.applied_width = 1600;
    st.applied_height = 1000;
    BW_EXPECT(bw::SelectEffectiveDisplaySize(st, eff_w, eff_h));
    BW_EXPECT(eff_w == 1600 && eff_h == 1000);

    // ResolveLiveRenderAspectRatio priority: live D3D9 > configured > desktop > 4:3.
    BW_EXPECT(ApproxEqual(
        bw::ResolveLiveRenderAspectRatio(true, 3440, 1440, 1920, 1080, 1280, 1024),
        3440.0 / 1440.0, 1e-4));
    BW_EXPECT(ApproxEqual(
        bw::ResolveLiveRenderAspectRatio(false, 0, 0, 1920, 1200, 1920, 1080),
        1920.0 / 1200.0, 1e-4));
    BW_EXPECT(ApproxEqual(
        bw::ResolveLiveRenderAspectRatio(false, 0, 0, 0, 0, 1920, 1080),
        16.0 / 9.0, 1e-4));
    BW_EXPECT(ApproxEqual(
        bw::ResolveLiveRenderAspectRatio(false, 0, 0, 0, 0, 0, 0),
        4.0 / 3.0, 1e-4));
}

BW_TEST(HorPlusCameraProjectionDualDepotParity) {
    const bw::HookSignature* sig = FindStage1Sig("HorPlus_CameraProjection");
    BW_EXPECT(sig != nullptr);
    if (sig == nullptr) {
        return;
    }
    BW_EXPECT(std::string_view(sig->module_name) == "TMShooter.dll");
    BW_EXPECT(sig->expected_en_va == 0x69062270u);
    BW_EXPECT(sig->expected_ru_va == 0x690621b0u);

    const auto pat = bw::AoBPattern::Parse(sig->pattern);
    BW_EXPECT(pat.has_value());
    if (!pat.has_value()) {
        return;
    }

    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");
    if (en_bin.empty() && ru_bin.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping TMShooter depot parity check)\n");
        return;
    }

    // Verified x86 machine code invariants inside TMShooter.dll's camera projection function:
    // - FLD dword ptr [ESI + 0x6C] (D9 46 6C) loads CameraParams::hFovDeg
    // - FPTAN (D9 F2) computes tan(hFovDeg * pi / 360)
    // - RET 0x04 (C2 04 00) confirms __thiscall with 1 stack parameter
    static constexpr uint8_t kFldCameraFov[] = {0xD9, 0x46, 0x6C};
    static constexpr uint8_t kFpTan[] = {0xD9, 0xF2};
    static constexpr uint8_t kRet4[] = {0xC2, 0x04, 0x00};

    auto verify_depot = [&](const char* label, const std::string& bin_dir, uint32_t expected_va) {
        if (bin_dir.empty()) {
            return;
        }
        const std::filesystem::path dll_path = std::filesystem::path(bin_dir) / sig->module_name;
        std::vector<uint8_t> pe_bytes;
        BW_EXPECT_MSG(ReadFileBytes(dll_path, pe_bytes), std::string(label) + ": failed to read TMShooter.dll");
        if (pe_bytes.empty()) {
            return;
        }

        const auto scan = bw::ScanPeFileBytes(pe_bytes.data(), pe_bytes.size(), *pat);
        BW_EXPECT_MSG(scan.ok && scan.matches.size() == 1,
                      std::string(label) + ": HorPlus_CameraProjection must match uniquely");
        if (!scan.ok || scan.matches.size() != 1) {
            return;
        }

        BW_EXPECT_MSG(scan.matches[0].preferred_va == expected_va,
                      std::string(label) + ": unexpected VA for HorPlus_CameraProjection");

        const size_t fn_off = scan.matches[0].file_offset;
        constexpr size_t kFuncWindow = 0x5B0u;
        BW_EXPECT(fn_off + kFuncWindow <= pe_bytes.size());
        if (fn_off + kFuncWindow <= pe_bytes.size()) {
            const uint8_t* fn_bytes = pe_bytes.data() + fn_off;
            BW_EXPECT_MSG(ContainsByteSequence(fn_bytes, 0x200u, kFldCameraFov, sizeof(kFldCameraFov)),
                          std::string(label) + ": missing FLD [ESI+0x6C] (hFovDeg offset)");
            BW_EXPECT_MSG(ContainsByteSequence(fn_bytes, 0x200u, kFpTan, sizeof(kFpTan)),
                          std::string(label) + ": missing FPTAN in projection setup");
            BW_EXPECT_MSG(ContainsByteSequence(fn_bytes + 0x500u, 0xB0u, kRet4, sizeof(kRet4)),
                          std::string(label) + ": missing RET 0x04 (__thiscall 1-arg ABI)");
        }
    };

    verify_depot("EN", en_bin, sig->expected_en_va);
    verify_depot("RU", ru_bin, sig->expected_ru_va);
}

BW_TEST(FovCoRegistersWithStage1PatchesBeforeInitialize) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(bw::RegisterVfsProfilePatch(hooks));
    BW_EXPECT(bw::RegisterVideoEnumPatch(hooks));
    BW_EXPECT(bw::RegisterDisplayModePatch(hooks));
    BW_EXPECT(bw::RegisterAudioFocusPatch(hooks));
    BW_EXPECT(bw::RegisterFovPatch(hooks));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Edition;
    ctx.settings.display = bw::DisplayMode::Borderless;
    ctx.settings.resolution_width = 1920;
    ctx.settings.resolution_height = 1080;
    ctx.settings.auto_fov = true;
    ctx.settings.base_fov = 78.0f;

    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsInitialized());
    BW_EXPECT(!hooks.HasRequiredPatchFailed());
    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
}
