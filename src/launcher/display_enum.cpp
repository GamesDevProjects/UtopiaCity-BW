#include "launcher/display_enum.h"

#include "common/bw_game_env.h"

#include <windows.h>

#include <algorithm>
#include <tuple>
#include <utility>

namespace bw {

namespace {

constexpr bool IsValidResDimensions(int w, int h) noexcept {
    return w >= kLauncherMinResWidth && w <= kLauncherMaxResWidth &&
           h >= kLauncherMinResHeight && h <= kLauncherMaxResHeight;
}

std::string TrimAscii(std::string_view sv) {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) {
        sv.remove_suffix(1);
    }
    return std::string(sv);
}

std::string QueryFriendlyMonitorName(const wchar_t* device_name) {
    if (device_name == nullptr || device_name[0] == L'\0') {
        return {};
    }
    DISPLAY_DEVICEW dd{};
    dd.cb = sizeof(dd);
    if (EnumDisplayDevicesW(device_name, 0, &dd, 0)) {
        const std::string utf8 = WideToUtf8(dd.DeviceString);
        const std::string cleaned = SanitizeMonitorName(utf8);
        if (!cleaned.empty() && cleaned != "Generic PnP Monitor") {
            return cleaned;
        }
    }
    return {};
}

std::vector<RawResolutionEntry> QueryWin32RawModes(const wchar_t* device_name) {
    std::vector<RawResolutionEntry> raw;
    if (device_name == nullptr || device_name[0] == L'\0') {
        return raw;
    }

    DEVMODEW dm{};
    dm.dmSize = sizeof(dm);
    for (DWORD mode_num = 0; EnumDisplaySettingsW(device_name, mode_num, &dm) != FALSE; ++mode_num) {
        RawResolutionEntry entry{};
        entry.width = static_cast<int>(dm.dmPelsWidth);
        entry.height = static_cast<int>(dm.dmPelsHeight);
        entry.refresh_hz = static_cast<int>(dm.dmDisplayFrequency);
        entry.bits_per_pel = static_cast<int>(dm.dmBitsPerPel);
        raw.push_back(entry);
        dm.dmSize = sizeof(dm);
    }
    return raw;
}

BOOL CALLBACK EnumMonitorsCallback(HMONITOR hmon,
                                   HDC /*hdc*/,
                                   LPRECT /*clip_rect*/,
                                   LPARAM lparam) {
    auto* out = reinterpret_cast<std::vector<LauncherMonitorInfo>*>(lparam);
    if (out == nullptr) {
        return FALSE;
    }

    MONITORINFOEXW mi{};
    mi.cbSize = sizeof(mi);
    if (!GetMonitorInfoW(hmon, &mi)) {
        return TRUE;
    }

    const MonitorRectMetrics mon_rect{
        static_cast<int>(mi.rcMonitor.left),
        static_cast<int>(mi.rcMonitor.top),
        static_cast<int>(mi.rcMonitor.right),
        static_cast<int>(mi.rcMonitor.bottom)
    };
    const MonitorRectMetrics work_rect{
        static_cast<int>(mi.rcWork.left),
        static_cast<int>(mi.rcWork.top),
        static_cast<int>(mi.rcWork.right),
        static_cast<int>(mi.rcWork.bottom)
    };

    int physical_w = 0;
    int physical_h = 0;
    int refresh_hz = kLauncherDefaultRefreshHz;
    DEVMODEW cur_dm{};
    cur_dm.dmSize = sizeof(cur_dm);
    if (EnumDisplaySettingsW(mi.szDevice, ENUM_CURRENT_SETTINGS, &cur_dm)) {
        if (cur_dm.dmPelsWidth > 0 && cur_dm.dmPelsHeight > 0) {
            physical_w = static_cast<int>(cur_dm.dmPelsWidth);
            physical_h = static_cast<int>(cur_dm.dmPelsHeight);
        }
        if (cur_dm.dmDisplayFrequency > 0) {
            refresh_hz = static_cast<int>(cur_dm.dmDisplayFrequency);
        }
    }

    int chrome_w = 0;
    int chrome_h = 0;
    MeasureLauncherWindowedChrome(chrome_w, chrome_h);

    const std::vector<RawResolutionEntry> raw_modes = QueryWin32RawModes(mi.szDevice);
    LauncherMonitorInfo info = BuildMonitorInfoFromMetrics(
        mon_rect,
        work_rect,
        physical_w,
        physical_h,
        refresh_hz,
        chrome_w,
        chrome_h,
        (mi.dwFlags & MONITORINFOF_PRIMARY) != 0,
        std::wstring(mi.szDevice),
        QueryFriendlyMonitorName(mi.szDevice),
        raw_modes);

    out->push_back(std::move(info));
    return TRUE;
}

// Temporarily switches the calling thread to DPI_AWARENESS_CONTEXT_UNAWARE when available
// (Win10 1607+) so GetMonitorInfoW / AdjustWindowRectEx inside a Per-Monitor DPI-aware GUI
// process return the exact same virtualized rcMonitor / rcWork / chrome metrics that the
// DPI-unaware game runner process (patch_display_mode.cpp) observes, preserving 1-to-1
// Auto resolution and Hor+ FOV parity while EnumDisplaySettingsW still exposes physical modes.
struct ScopedUnawareDpiContext {
    using SetThreadDpiAwarenessContextFn = DPI_AWARENESS_CONTEXT(WINAPI*)(DPI_AWARENESS_CONTEXT);

    SetThreadDpiAwarenessContextFn fn = nullptr;
    DPI_AWARENESS_CONTEXT prev = nullptr;

    ScopedUnawareDpiContext() noexcept {
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        if (user32 != nullptr) {
            fn = reinterpret_cast<SetThreadDpiAwarenessContextFn>(
                GetProcAddress(user32, "SetThreadDpiAwarenessContext"));
            if (fn != nullptr) {
                prev = fn(DPI_AWARENESS_CONTEXT_UNAWARE);
            }
        }
    }

    ~ScopedUnawareDpiContext() noexcept {
        if (fn != nullptr && prev != nullptr) {
            fn(prev);
        }
    }

    ScopedUnawareDpiContext(const ScopedUnawareDpiContext&) = delete;
    ScopedUnawareDpiContext& operator=(const ScopedUnawareDpiContext&) = delete;
};

} // namespace

void MeasureLauncherWindowedChrome(int& out_chrome_w, int& out_chrome_h) noexcept {
    RECT rc{0, 0, 800, 600};
    if (AdjustWindowRectEx(&rc, WS_OVERLAPPEDWINDOW, FALSE, 0)) {
        out_chrome_w = std::max(0, static_cast<int>((rc.right - rc.left) - 800));
        out_chrome_h = std::max(0, static_cast<int>((rc.bottom - rc.top) - 600));
        return;
    }
    out_chrome_w = 0;
    out_chrome_h = 0;
}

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
                                                const std::vector<RawResolutionEntry>& raw_modes) {
    LauncherMonitorInfo info{};
    info.left = monitor_rect.left;
    info.top = monitor_rect.top;
    // Preserve raw rcMonitor and rcWork dimensions directly without DPI rescaling, matching
    // patch_display_mode.cpp::EnumMonitorsCallback / ComputeWindowLayout verbatim.
    info.width = monitor_rect.Width();
    info.height = monitor_rect.Height();
    info.work_width = (work_rect.Width() > 0 && work_rect.Height() > 0) ? work_rect.Width() : info.width;
    info.work_height = (work_rect.Width() > 0 && work_rect.Height() > 0) ? work_rect.Height() : info.height;
    info.window_chrome_w = std::max(0, chrome_w);
    info.window_chrome_h = std::max(0, chrome_h);
    info.refresh_hz = (refresh_hz > 0) ? refresh_hz : kLauncherDefaultRefreshHz;
    info.is_primary = is_primary;
    info.device_name = std::move(device_name);
    info.friendly_name = SanitizeMonitorName(friendly_name);

    const int list_native_w = (physical_width > 0 && physical_height > 0) ? physical_width : info.width;
    const int list_native_h = (physical_width > 0 && physical_height > 0) ? physical_height : info.height;
    info.resolutions = DeduplicateAndSortResolutions(
        raw_modes, list_native_w, list_native_h, info.refresh_hz, /*include_auto=*/true);
    return info;
}

std::string SanitizeMonitorName(std::string_view raw_name) {
    std::string out;
    out.reserve(raw_name.size());
    for (size_t i = 0; i < raw_name.size(); ++i) {
        const unsigned char b = static_cast<unsigned char>(raw_name[i]);
        // Replace UTF-8 em dash (E2 80 94) or en dash (E2 80 93) with plain ASCII hyphen.
        if (b == 0xE2 && i + 2 < raw_name.size() &&
            static_cast<unsigned char>(raw_name[i + 1]) == 0x80 &&
            (static_cast<unsigned char>(raw_name[i + 2]) == 0x94 ||
             static_cast<unsigned char>(raw_name[i + 2]) == 0x93)) {
            out.push_back('-');
            i += 2;
            continue;
        }
        if (b < 0x20 || b == 0x7F) {
            continue;
        }
        out.push_back(static_cast<char>(b));
    }
    return TrimAscii(out);
}

std::vector<LauncherMonitorInfo> SortMonitorsPrimaryFirst(std::vector<LauncherMonitorInfo> monitors) {
    std::stable_sort(monitors.begin(), monitors.end(),
                     [](const LauncherMonitorInfo& a, const LauncherMonitorInfo& b) {
                         if (a.is_primary != b.is_primary) {
                             return a.is_primary && !b.is_primary;
                         }
                         return std::tie(a.left, a.top, a.device_name) <
                                std::tie(b.left, b.top, b.device_name);
                     });
    for (size_t i = 0; i < monitors.size(); ++i) {
        monitors[i].index = static_cast<int>(i);
    }
    return monitors;
}

std::vector<ResolutionOption> DeduplicateAndSortResolutions(
    const std::vector<RawResolutionEntry>& raw_modes,
    int native_width,
    int native_height,
    int native_hz,
    bool include_auto) {
    bool has_32bit_mode = false;
    for (const auto& entry : raw_modes) {
        if (IsValidResDimensions(entry.width, entry.height) &&
            (entry.bits_per_pel == 0 || entry.bits_per_pel >= 32)) {
            has_32bit_mode = true;
            break;
        }
    }

    std::vector<ResolutionOption> unique_modes;
    auto merge_mode = [&](int w, int h, int hz) {
        if (!IsValidResDimensions(w, h)) {
            return;
        }
        const int safe_hz = (hz > 0) ? hz : kLauncherDefaultRefreshHz;
        for (auto& existing : unique_modes) {
            if (existing.width == w && existing.height == h) {
                if (safe_hz > existing.max_refresh_hz) {
                    existing.max_refresh_hz = safe_hz;
                }
                return;
            }
        }
        unique_modes.push_back(ResolutionOption{w, h, safe_hz});
    };

    for (const auto& entry : raw_modes) {
        if (!IsValidResDimensions(entry.width, entry.height)) {
            continue;
        }
        if (has_32bit_mode && entry.bits_per_pel > 0 && entry.bits_per_pel < 32) {
            continue;
        }
        merge_mode(entry.width, entry.height, entry.refresh_hz);
    }

    if (IsValidResDimensions(native_width, native_height)) {
        merge_mode(native_width, native_height, native_hz);
    }

    std::sort(unique_modes.begin(), unique_modes.end(),
              [](const ResolutionOption& a, const ResolutionOption& b) {
                  if (a.width != b.width) {
                      return a.width < b.width;
                  }
                  return a.height < b.height;
              });

    if (include_auto) {
        const int auto_hz = (native_hz > 0) ? native_hz : kLauncherDefaultRefreshHz;
        unique_modes.insert(unique_modes.begin(), ResolutionOption{0, 0, auto_hz});
    }
    return unique_modes;
}

int FindResolutionIndex(const std::vector<ResolutionOption>& options,
                        int width,
                        int height) noexcept {
    const bool want_auto = (width <= 0 || height <= 0);
    for (size_t i = 0; i < options.size(); ++i) {
        if (want_auto && options[i].IsAuto()) {
            return static_cast<int>(i);
        }
        if (!want_auto && options[i].width == width && options[i].height == height) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

std::vector<ResolutionOption> BuildSelectableResolutions(
    const std::vector<ResolutionOption>& base_options,
    int configured_width,
    int configured_height) {
    std::vector<ResolutionOption> result = base_options;
    if (result.empty()) {
        result.push_back(ResolutionOption{0, 0, kLauncherDefaultRefreshHz});
    }
    if (IsValidResDimensions(configured_width, configured_height) &&
        FindResolutionIndex(result, configured_width, configured_height) < 0) {
        result.push_back(ResolutionOption{configured_width, configured_height, kLauncherDefaultRefreshHz});
        auto sort_begin = result.begin();
        if (!result.empty() && result.front().IsAuto()) {
            ++sort_begin;
        }
        std::sort(sort_begin, result.end(),
                  [](const ResolutionOption& a, const ResolutionOption& b) {
                      if (a.width != b.width) {
                          return a.width < b.width;
                      }
                      return a.height < b.height;
                  });
    }
    return result;
}

std::string FormatResolutionLabel(const ResolutionOption& option,
                                  int native_width,
                                  int native_height,
                                  std::string_view auto_label) {
    if (option.IsAuto()) {
        if (IsValidResDimensions(native_width, native_height)) {
            return std::string(auto_label) + " (" + std::to_string(native_width) +
                   " \xC3\x97 " + std::to_string(native_height) + ")";
        }
        return std::string(auto_label);
    }
    return std::to_string(option.width) + " \xC3\x97 " + std::to_string(option.height);
}

std::string FormatMonitorLabel(const LauncherMonitorInfo& monitor,
                               std::string_view display_prefix,
                               std::string_view primary_tag) {
    std::string label = std::string(display_prefix) + " " + std::to_string(monitor.index + 1);
    if (!monitor.friendly_name.empty()) {
        label += ": " + monitor.friendly_name;
    } else if (IsValidResDimensions(monitor.width, monitor.height)) {
        label += " (" + std::to_string(monitor.width) + " \xC3\x97 " +
                 std::to_string(monitor.height) + ")";
    }
    if (monitor.is_primary && !primary_tag.empty()) {
        label += " [" + std::string(primary_tag) + "]";
    }
    return label;
}

std::vector<LauncherMonitorInfo> EnumerateSystemMonitors() {
    ScopedUnawareDpiContext unaware_dpi_guard;
    std::vector<LauncherMonitorInfo> monitors;
    EnumDisplayMonitors(nullptr, nullptr, &EnumMonitorsCallback, reinterpret_cast<LPARAM>(&monitors));

    if (monitors.empty()) {
        int w = GetSystemMetrics(SM_CXSCREEN);
        int h = GetSystemMetrics(SM_CYSCREEN);
        if (!IsValidResDimensions(w, h)) {
            w = 1920;
            h = 1080;
        }
        LauncherMonitorInfo fallback{};
        fallback.index = 0;
        fallback.width = w;
        fallback.height = h;
        fallback.work_width = w;
        fallback.work_height = h;
        RECT work{};
        if (SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0) &&
            work.right > work.left && work.bottom > work.top) {
            fallback.work_width = static_cast<int>(work.right - work.left);
            fallback.work_height = static_cast<int>(work.bottom - work.top);
        }
        MeasureLauncherWindowedChrome(fallback.window_chrome_w, fallback.window_chrome_h);
        fallback.refresh_hz = kLauncherDefaultRefreshHz;
        fallback.is_primary = true;
        fallback.device_name = L"\\\\.\\DISPLAY1";
        fallback.resolutions = DeduplicateAndSortResolutions(
            {{1280, 720, 60, 32}, {1600, 900, 60, 32}, {1920, 1080, 60, 32}, {w, h, 60, 32}},
            w, h, kLauncherDefaultRefreshHz, /*include_auto=*/true);
        monitors.push_back(std::move(fallback));
    }

    return SortMonitorsPrimaryFirst(std::move(monitors));
}

} // namespace bw
