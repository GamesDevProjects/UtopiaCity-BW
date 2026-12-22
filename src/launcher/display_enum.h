#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace bw {

inline constexpr int kLauncherMinResWidth = 640;
inline constexpr int kLauncherMinResHeight = 480;
inline constexpr int kLauncherMaxResWidth = 8192;
inline constexpr int kLauncherMaxResHeight = 8192;
inline constexpr int kLauncherDefaultRefreshHz = 60;

struct RawResolutionEntry {
    int width = 0;
    int height = 0;
    int refresh_hz = 0;
    int bits_per_pel = 32;
};

struct ResolutionOption {
    int width = 0;  // 0x0 = Auto (native desktop resolution of selected monitor)
    int height = 0;
    int max_refresh_hz = 0;

    constexpr bool IsAuto() const noexcept { return width <= 0 || height <= 0; }
    constexpr bool operator==(const ResolutionOption&) const noexcept = default;
};

struct LauncherMonitorInfo {
    int index = 0; // 0-based index after deterministic primary-first ordering
    int left = 0;
    int top = 0;
    int width = 0;           // raw rcMonitor width (matches patch_display_mode.cpp directly)
    int height = 0;          // raw rcMonitor height (matches patch_display_mode.cpp directly)
    int work_width = 0;      // raw rcWork width (0 falls back to width)
    int work_height = 0;     // raw rcWork height (0 falls back to height)
    int window_chrome_w = 0; // WS_OVERLAPPEDWINDOW horizontal chrome delta
    int window_chrome_h = 0; // WS_OVERLAPPEDWINDOW vertical chrome delta
    int refresh_hz = kLauncherDefaultRefreshHz;
    bool is_primary = false;
    std::wstring device_name;
    std::string friendly_name;
    std::vector<ResolutionOption> resolutions;

    bool operator==(const LauncherMonitorInfo&) const = default;
};

struct MonitorRectMetrics {
    int left = 0;
    int top = 0;
    int right = 0;
    int bottom = 0;

    constexpr int Width() const noexcept { return right - left; }
    constexpr int Height() const noexcept { return bottom - top; }
};

// Measures OS non-client window frame deltas for WS_OVERLAPPEDWINDOW (matching patch_display_mode).
void MeasureLauncherWindowedChrome(int& out_chrome_w, int& out_chrome_h) noexcept;

// Builds LauncherMonitorInfo preserving raw rcMonitor and rcWork dimensions verbatim for Auto
// layout parity with patch_display_mode.cpp, while injecting physical_width x physical_height
// (from EnumDisplaySettingsW) only into the selectable explicit resolution list.
LauncherMonitorInfo BuildMonitorInfoFromMetrics(const MonitorRectMetrics& monitor_rect,
                                                const MonitorRectMetrics& work_rect,
                                                int physical_width,
                                                int physical_height,
                                                int refresh_hz,
                                                int chrome_w,
                                                int chrome_h,
                                                bool is_primary,
                                                std::wstring device_name,
                                                std::string friendly_name,
                                                const std::vector<RawResolutionEntry>& raw_modes);

// Strips control characters and em/en dashes from OS-provided monitor names.
std::string SanitizeMonitorName(std::string_view raw_name);

// Deterministically orders monitors primary-first, then by (left, top, device_name) ascending,
// matching patch_display_mode.cpp's OrderMonitorsPrimaryFirst 1-to-1, and assigns index 0..N-1.
std::vector<LauncherMonitorInfo> SortMonitorsPrimaryFirst(std::vector<LauncherMonitorInfo> monitors);

// Filters resolutions to [640..8192] x [480..8192], deduplicates on (width, height) keeping
// max refresh rate, prefers 32-bit modes when available, ensures native resolution is present
// if valid, sorts ascending by (width, height), and optionally prepends Auto (0x0) at index 0.
std::vector<ResolutionOption> DeduplicateAndSortResolutions(
    const std::vector<RawResolutionEntry>& raw_modes,
    int native_width = 0,
    int native_height = 0,
    int native_hz = kLauncherDefaultRefreshHz,
    bool include_auto = true);

// Finds the index of (width, height) in options (0x0 matches Auto). Returns -1 if not found.
int FindResolutionIndex(const std::vector<ResolutionOption>& options, int width, int height) noexcept;

// Builds a resolution option list that guarantees a valid custom INI resolution is selectable
// without clobbering user-configured dimensions.
std::vector<ResolutionOption> BuildSelectableResolutions(
    const std::vector<ResolutionOption>& base_options,
    int configured_width,
    int configured_height);

// Formats a player-facing resolution string (e.g. "Auto (2560 × 1440)" or "1920 × 1080").
std::string FormatResolutionLabel(const ResolutionOption& option,
                                  int native_width,
                                  int native_height,
                                  std::string_view auto_label);

// Formats a player-facing monitor string (e.g. "Display 1 (2560 × 1440)").
std::string FormatMonitorLabel(const LauncherMonitorInfo& monitor,
                               std::string_view display_prefix,
                               std::string_view primary_tag);

// Enumerates live Win32 monitors and deduplicated resolutions up to 8192px (primary first).
// Always returns at least one valid monitor entry (synthetic desktop fallback if headless).
std::vector<LauncherMonitorInfo> EnumerateSystemMonitors();

} // namespace bw
