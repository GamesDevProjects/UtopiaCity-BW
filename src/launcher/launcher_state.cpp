#include "launcher/launcher_state.h"

#include <algorithm>
#include <cmath>
#include <cstdio>

namespace bw {

namespace {

constexpr double kPi = 3.14159265358979323846;
constexpr double kBaseAspect = 4.0 / 3.0;
constexpr double kAspectEpsilon = 0.001;
constexpr double kDegToHalfRad = kPi / 360.0;
constexpr double kHalfRadToDeg = 360.0 / kPi;
constexpr float kDefaultBaseFov = 72.0f;
constexpr float kMinSafePreviewFov = 1.0f;
constexpr float kMaxSafePreviewFov = 170.0f;

float ClampPreviewBaseFov(float base_fov_deg) noexcept {
    if (!std::isfinite(base_fov_deg)) {
        return kDefaultBaseFov;
    }
    return std::clamp(base_fov_deg, kMinBaseFov, kMaxBaseFov);
}

int WrapIndex(int value, int delta, int count) noexcept {
    if (count <= 0) {
        return 0;
    }
    return ((value + delta) % count + count) % count;
}

int StepFpsPreset(int current_fps, int dir) noexcept {
    const int n = static_cast<int>(kFpsLimitPresets.size());
    for (int i = 0; i < n; ++i) {
        if (kFpsLimitPresets[static_cast<size_t>(i)] == current_fps) {
            return kFpsLimitPresets[static_cast<size_t>(WrapIndex(i, dir, n))];
        }
    }
    if (dir > 0) {
        for (int preset : kFpsLimitPresets) {
            if (preset > current_fps) {
                return preset;
            }
        }
        return kFpsLimitPresets.front();
    }
    for (int i = n - 1; i >= 0; --i) {
        if (kFpsLimitPresets[static_cast<size_t>(i)] < current_fps) {
            return kFpsLimitPresets[static_cast<size_t>(i)];
        }
    }
    return kFpsLimitPresets.back();
}

LauncherMonitorInfo MakeFallbackMonitor() {
    LauncherMonitorInfo m{};
    m.index = 0;
    m.width = 1920;
    m.height = 1080;
    m.work_width = 1920;
    m.work_height = 1080;
    MeasureLauncherWindowedChrome(m.window_chrome_w, m.window_chrome_h);
    m.refresh_hz = kLauncherDefaultRefreshHz;
    m.is_primary = true;
    m.device_name = L"\\\\.\\DISPLAY1";
    m.resolutions = DeduplicateAndSortResolutions(
        {{1280, 720, 60, 32}, {1600, 900, 60, 32}, {1920, 1080, 60, 32}},
        1920, 1080, kLauncherDefaultRefreshHz, /*include_auto=*/true);
    return m;
}

} // namespace

float ComputePreviewHorPlusFov(float base_fov_deg, int width, int height, bool auto_fov) noexcept {
    const float clamped_base = ClampPreviewBaseFov(base_fov_deg);
    if (!auto_fov || width <= 0 || height <= 0) {
        return clamped_base;
    }

    const double aspect = static_cast<double>(width) / static_cast<double>(height);
    if (!std::isfinite(aspect) || aspect <= kBaseAspect + kAspectEpsilon) {
        return clamped_base;
    }

    const double half_rad = static_cast<double>(clamped_base) * kDegToHalfRad;
    const double scale = aspect / kBaseAspect;
    const double wide_deg = std::atan(std::tan(half_rad) * scale) * kHalfRadToDeg;
    if (!std::isfinite(wide_deg)) {
        return clamped_base;
    }
    return std::clamp(static_cast<float>(wide_deg), kMinSafePreviewFov, kMaxSafePreviewFov);
}

void ResolveEffectivePreviewResolution(const Settings& settings,
                                       const std::vector<LauncherMonitorInfo>& monitors,
                                       int& out_width,
                                       int& out_height) noexcept {
    if (settings.resolution_width > 0 && settings.resolution_height > 0) {
        out_width = std::clamp(settings.resolution_width, kLauncherMinResWidth, kLauncherMaxResWidth);
        out_height = std::clamp(settings.resolution_height, kLauncherMinResHeight, kLauncherMaxResHeight);
        return;
    }

    int mon_w = 1920;
    int mon_h = 1080;
    int work_w = 1920;
    int work_h = 1080;
    int chrome_w = 0;
    int chrome_h = 0;

    if (!monitors.empty()) {
        const size_t idx = (settings.monitor >= 0 &&
                            static_cast<size_t>(settings.monitor) < monitors.size())
                               ? static_cast<size_t>(settings.monitor)
                               : 0u;
        const auto& mon = monitors[idx];
        if (mon.width > 0 && mon.height > 0) {
            mon_w = mon.width;
            mon_h = mon.height;
        }
        work_w = (mon.work_width > 0) ? mon.work_width : mon_w;
        work_h = (mon.work_height > 0) ? mon.work_height : mon_h;
        chrome_w = std::max(0, mon.window_chrome_w);
        chrome_h = std::max(0, mon.window_chrome_h);
    }

    if (settings.display == DisplayMode::Windowed) {
        const int auto_w = std::max(kLauncherMinResWidth, work_w - chrome_w);
        const int auto_h = std::max(kLauncherMinResHeight, work_h - chrome_h);
        out_width = std::clamp(auto_w, kLauncherMinResWidth, kLauncherMaxResWidth);
        out_height = std::clamp(auto_h, kLauncherMinResHeight, kLauncherMaxResHeight);
        return;
    }

    out_width = std::clamp(mon_w, kLauncherMinResWidth, kLauncherMaxResWidth);
    out_height = std::clamp(mon_h, kLauncherMinResHeight, kLauncherMaxResHeight);
}

HorPlusPreview ComputeLauncherFovPreview(const Settings& settings,
                                         const std::vector<LauncherMonitorInfo>& monitors) noexcept {
    HorPlusPreview preview{};
    preview.base_fov_deg = ClampPreviewBaseFov(settings.base_fov);
    preview.auto_fov = settings.auto_fov;

    int target_w = 1920;
    int target_h = 1080;
    ResolveEffectivePreviewResolution(settings, monitors, target_w, target_h);

    preview.width = target_w;
    preview.height = target_h;
    const double aspect = static_cast<double>(target_w) / static_cast<double>(target_h);
    preview.is_widescreen = aspect > (kBaseAspect + kAspectEpsilon);
    preview.effective_fov_deg = ComputePreviewHorPlusFov(
        preview.base_fov_deg, target_w, target_h, preview.auto_fov);
    return preview;
}

std::string FormatFovReadout(const HorPlusPreview& preview) {
    const int base_rounded = static_cast<int>(std::lround(preview.base_fov_deg));
    const int eff_rounded = static_cast<int>(std::lround(preview.effective_fov_deg));
    if (preview.auto_fov && preview.is_widescreen && eff_rounded != base_rounded) {
        return std::to_string(base_rounded) + "\xC2\xB0 \xE2\x86\x92 " +
               std::to_string(eff_rounded) + "\xC2\xB0";
    }
    return std::to_string(base_rounded) + "\xC2\xB0";
}

NavAction MapVirtualKeyToNavAction(uint32_t vk, LauncherScreen screen) noexcept {
    switch (vk) {
        case VK_UP:
        case 'W':
            return NavAction::Up;
        case VK_DOWN:
        case 'S':
            return NavAction::Down;
        case VK_LEFT:
        case 'A':
            return NavAction::Left;
        case VK_RIGHT:
        case 'D':
            return NavAction::Right;
        case VK_RETURN:
        case VK_SPACE:
            return NavAction::Confirm;
        case VK_ESCAPE:
        case VK_BACK:
            return NavAction::Back;
        case 'R':
            if (screen == LauncherScreen::Settings || screen == LauncherScreen::News) {
                return NavAction::Reset;
            }
            return NavAction::None;
        case 'Y':
            if (screen == LauncherScreen::Hub) {
                return NavAction::News;
            }
            return NavAction::None;
        case 'Q':
        case VK_PRIOR:
            if (screen == LauncherScreen::Settings) {
                return NavAction::TabPrev;
            }
            return NavAction::None;
        case 'E':
        case VK_NEXT:
            if (screen == LauncherScreen::Settings) {
                return NavAction::TabNext;
            }
            return NavAction::None;
        default:
            return NavAction::None;
    }
}

// ---------------------------------------------------------------------------
// GamepadInputPoller
// ---------------------------------------------------------------------------

GamepadInputPoller::~GamepadInputPoller() {
    Unload();
}

bool GamepadInputPoller::EnsureLoaded() {
    if (get_state_fn_ != nullptr) {
        return true;
    }
    if (load_attempted_) {
        return false;
    }
    load_attempted_ = true;

    constexpr std::array<const wchar_t*, 3> kXInputDlls = {
        L"xinput1_4.dll",
        L"xinput1_3.dll",
        L"xinput9_1_0.dll"
    };
    for (const wchar_t* dll_name : kXInputDlls) {
        HMODULE mod = LoadLibraryW(dll_name);
        if (mod == nullptr) {
            continue;
        }
        const auto fn = reinterpret_cast<XInputGetStateFn>(GetProcAddress(mod, "XInputGetState"));
        if (fn != nullptr) {
            xinput_module_ = mod;
            get_state_fn_ = fn;
            return true;
        }
        FreeLibrary(mod);
    }
    return false;
}

void GamepadInputPoller::Unload() {
    get_state_fn_ = nullptr;
    load_attempted_ = false;
    if (xinput_module_ != nullptr) {
        FreeLibrary(xinput_module_);
        xinput_module_ = nullptr;
    }
    ResetInputState();
}

void GamepadInputPoller::ResetInputState() noexcept {
    prev_buttons_ = 0;
    held_dir_ = NavAction::None;
    next_repeat_ms_ = 0;
    repeat_count_ = 0;
}

std::vector<GamepadNavEvent> GamepadInputPoller::Poll(uint64_t now_ms) {
    if (!EnsureLoaded()) {
        return {};
    }

    GamepadSnapshot active{};
    for (DWORD idx = 0; idx < 4; ++idx) {
        XInputStateAbi state{};
        if (get_state_fn_(idx, &state) == ERROR_SUCCESS) {
            active.connected = true;
            active.buttons = state.Gamepad.wButtons;
            active.thumb_lx = state.Gamepad.sThumbLX;
            active.thumb_ly = state.Gamepad.sThumbLY;
            break;
        }
    }
    return ProcessSnapshot(active, now_ms);
}

std::vector<GamepadNavEvent> GamepadInputPoller::ProcessSnapshot(const GamepadSnapshot& snapshot,
                                                                 uint64_t now_ms) {
    std::vector<GamepadNavEvent> events;
    if (!snapshot.connected) {
        ResetInputState();
        return events;
    }

    NavAction dir = NavAction::None;
    if ((snapshot.buttons & kGamepadDpadUp) != 0 || snapshot.thumb_ly > kStickThreshold) {
        dir = NavAction::Up;
    } else if ((snapshot.buttons & kGamepadDpadDown) != 0 || snapshot.thumb_ly < -kStickThreshold) {
        dir = NavAction::Down;
    } else if ((snapshot.buttons & kGamepadDpadLeft) != 0 || snapshot.thumb_lx < -kStickThreshold) {
        dir = NavAction::Left;
    } else if ((snapshot.buttons & kGamepadDpadRight) != 0 || snapshot.thumb_lx > kStickThreshold) {
        dir = NavAction::Right;
    }

    if (dir != NavAction::None) {
        if (held_dir_ != dir) {
            held_dir_ = dir;
            repeat_count_ = 0;
            next_repeat_ms_ = now_ms + kRepeatInitialDelayMs;
            events.push_back(GamepadNavEvent{dir, 0});
        } else if (now_ms >= next_repeat_ms_) {
            ++repeat_count_;
            next_repeat_ms_ = now_ms + kRepeatIntervalMs;
            events.push_back(GamepadNavEvent{dir, repeat_count_});
        }
    } else {
        held_dir_ = NavAction::None;
        repeat_count_ = 0;
        next_repeat_ms_ = 0;
    }

    const uint16_t newly_pressed = static_cast<uint16_t>(snapshot.buttons & ~prev_buttons_);
    prev_buttons_ = snapshot.buttons;

    constexpr std::array<std::pair<uint16_t, NavAction>, 6> kButtonMap = {{
        {kGamepadButtonA, NavAction::Confirm},
        {kGamepadButtonB, NavAction::Back},
        {kGamepadButtonX, NavAction::Reset},
        {kGamepadButtonY, NavAction::News},
        {kGamepadLeftShoulder, NavAction::TabPrev},
        {kGamepadRightShoulder, NavAction::TabNext}
    }};

    for (const auto& [mask, action] : kButtonMap) {
        if ((newly_pressed & mask) != 0) {
            events.push_back(GamepadNavEvent{action, 0});
        }
    }

    return events;
}

// ---------------------------------------------------------------------------
// LauncherState
// ---------------------------------------------------------------------------

LauncherState::LauncherState(Settings initial_settings,
                             GameEdition edition,
                             std::vector<LauncherMonitorInfo> monitors)
    : settings_(initial_settings),
      edition_(edition),
      language_(DetectUiLanguage(edition)),
      monitors_(SortMonitorsPrimaryFirst(std::move(monitors))) {
    SanitizeSettings(settings_);
    if (monitors_.empty()) {
        monitors_.push_back(MakeFallbackMonitor());
    }
    ClampMonitorAndFocus();
}

void LauncherState::ClampMonitorAndFocus() noexcept {
    if (monitors_.empty()) {
        settings_.monitor = 0;
    } else if (settings_.monitor < 0 ||
               static_cast<size_t>(settings_.monitor) >= monitors_.size()) {
        settings_.monitor = 0;
    }

    const auto rows = GetRowsForTab(settings_tab_);
    if (rows.empty()) {
        settings_row_focus_ = 0;
    } else if (settings_row_focus_ < 0 ||
               static_cast<size_t>(settings_row_focus_) >= rows.size()) {
        settings_row_focus_ = 0;
    }
}

size_t LauncherState::TotalFeedItems(const FilteredFeed* feed) noexcept {
    if (feed == nullptr) {
        return 0;
    }
    return feed->news.size() + feed->releases.size();
}

const LauncherMonitorInfo& LauncherState::ActiveMonitor() const noexcept {
    const size_t idx = (settings_.monitor >= 0 &&
                        static_cast<size_t>(settings_.monitor) < monitors_.size())
                           ? static_cast<size_t>(settings_.monitor)
                           : 0u;
    return monitors_[idx];
}

std::vector<ResolutionOption> LauncherState::SelectableResolutions() const {
    return BuildSelectableResolutions(
        ActiveMonitor().resolutions,
        settings_.resolution_width,
        settings_.resolution_height);
}

std::vector<SettingsRowId> LauncherState::GetRowsForTab(SettingsTab tab) const {
    switch (tab) {
        case SettingsTab::Display: {
            std::vector<SettingsRowId> rows;
            rows.reserve(7);
            rows.push_back(SettingsRowId::DisplayMode);
            rows.push_back(SettingsRowId::Resolution);
            if (monitors_.size() > 1) {
                rows.push_back(SettingsRowId::Monitor);
            }
            rows.push_back(SettingsRowId::FpsLimit);
            rows.push_back(SettingsRowId::VSync);
            rows.push_back(SettingsRowId::AutoFov);
            rows.push_back(SettingsRowId::BaseFov);
            return rows;
        }
        case SettingsTab::Audio:
            return {
                SettingsRowId::AudioMode,
                SettingsRowId::SfxVolume,
                SettingsRowId::MusicVolume
            };
        case SettingsTab::Controls:
            return {
                SettingsRowId::MouseSensitivity,
                SettingsRowId::InvertY
            };
        case SettingsTab::Game:
            return {
                SettingsRowId::SkipIntro,
                SettingsRowId::PauseUnfocused
            };
        case SettingsTab::Count:
            break;
    }
    return {};
}

SettingsRowId LauncherState::FocusedSettingsRowId() const noexcept {
    const auto rows = GetRowsForTab(settings_tab_);
    if (rows.empty()) {
        return SettingsRowId::DisplayMode;
    }
    const size_t idx = (settings_row_focus_ >= 0 &&
                        static_cast<size_t>(settings_row_focus_) < rows.size())
                           ? static_cast<size_t>(settings_row_focus_)
                           : 0u;
    return rows[idx];
}

SettingsControlKind LauncherState::GetControlKind(SettingsRowId row) const noexcept {
    switch (row) {
        case SettingsRowId::DisplayMode:
        case SettingsRowId::Resolution:
        case SettingsRowId::Monitor:
        case SettingsRowId::FpsLimit:
        case SettingsRowId::AudioMode:
            return SettingsControlKind::Selector;
        case SettingsRowId::BaseFov:
        case SettingsRowId::SfxVolume:
        case SettingsRowId::MusicVolume:
        case SettingsRowId::MouseSensitivity:
            return SettingsControlKind::Slider;
        case SettingsRowId::VSync:
        case SettingsRowId::AutoFov:
        case SettingsRowId::InvertY:
        case SettingsRowId::SkipIntro:
        case SettingsRowId::PauseUnfocused:
            return SettingsControlKind::Toggle;
    }
    return SettingsControlKind::Selector;
}

std::string_view LauncherState::GetTabLabel(SettingsTab tab) const noexcept {
    const auto& s = Strings();
    switch (tab) {
        case SettingsTab::Display:  return s.tab_display;
        case SettingsTab::Audio:    return s.tab_audio;
        case SettingsTab::Controls: return s.tab_controls;
        case SettingsTab::Game:     return s.tab_game;
        case SettingsTab::Count:    break;
    }
    return s.tab_display;
}

std::string_view LauncherState::GetRowLabel(SettingsRowId row) const noexcept {
    const auto& s = Strings();
    switch (row) {
        case SettingsRowId::DisplayMode:      return s.row_display_mode;
        case SettingsRowId::Resolution:       return s.row_resolution;
        case SettingsRowId::Monitor:          return s.row_monitor;
        case SettingsRowId::FpsLimit:         return s.row_fps_limit;
        case SettingsRowId::VSync:            return s.row_vsync;
        case SettingsRowId::AutoFov:          return s.row_auto_fov;
        case SettingsRowId::BaseFov:          return s.row_base_fov;
        case SettingsRowId::AudioMode:        return s.row_audio_mode;
        case SettingsRowId::SfxVolume:        return s.row_sfx_volume;
        case SettingsRowId::MusicVolume:      return s.row_music_volume;
        case SettingsRowId::MouseSensitivity: return s.row_mouse_sens;
        case SettingsRowId::InvertY:          return s.row_invert_y;
        case SettingsRowId::SkipIntro:        return s.row_skip_intro;
        case SettingsRowId::PauseUnfocused:   return s.row_pause_unfocused;
    }
    return {};
}

std::string_view LauncherState::GetRowDescription(SettingsRowId row) const noexcept {
    const auto& s = Strings();
    switch (row) {
        case SettingsRowId::DisplayMode:      return s.desc_display_mode;
        case SettingsRowId::Resolution:       return s.desc_resolution;
        case SettingsRowId::Monitor:          return s.desc_monitor;
        case SettingsRowId::FpsLimit:         return s.desc_fps_limit;
        case SettingsRowId::VSync:            return s.desc_vsync;
        case SettingsRowId::AutoFov:          return s.desc_auto_fov;
        case SettingsRowId::BaseFov:          return s.desc_base_fov;
        case SettingsRowId::AudioMode:        return s.desc_audio_mode;
        case SettingsRowId::SfxVolume:        return s.desc_sfx_volume;
        case SettingsRowId::MusicVolume:      return s.desc_music_volume;
        case SettingsRowId::MouseSensitivity: return s.desc_mouse_sens;
        case SettingsRowId::InvertY:          return s.desc_invert_y;
        case SettingsRowId::SkipIntro:        return s.desc_skip_intro;
        case SettingsRowId::PauseUnfocused:   return s.desc_pause_unfocused;
    }
    return {};
}

std::string LauncherState::FormatRowValue(SettingsRowId row) const {
    const auto& s = Strings();
    switch (row) {
        case SettingsRowId::DisplayMode:
            switch (settings_.display) {
                case DisplayMode::Borderless: return s.val_borderless;
                case DisplayMode::Windowed:   return s.val_windowed;
                case DisplayMode::Fullscreen: return s.val_fullscreen;
            }
            return s.val_borderless;

        case SettingsRowId::Resolution: {
            const auto& mon = ActiveMonitor();
            const ResolutionOption cur{settings_.resolution_width, settings_.resolution_height, mon.refresh_hz};
            int auto_w = mon.width;
            int auto_h = mon.height;
            if (cur.IsAuto()) {
                ResolveEffectivePreviewResolution(settings_, monitors_, auto_w, auto_h);
            }
            return FormatResolutionLabel(cur, auto_w, auto_h, s.val_auto);
        }

        case SettingsRowId::Monitor:
            return FormatMonitorLabel(ActiveMonitor(), s.val_monitor_prefix, s.val_primary_tag);

        case SettingsRowId::FpsLimit:
            return std::to_string(settings_.fps_limit);

        case SettingsRowId::VSync:
            return settings_.vsync ? s.val_on : s.val_off;

        case SettingsRowId::AutoFov:
            return settings_.auto_fov ? s.val_on : s.val_off;

        case SettingsRowId::BaseFov:
            return FormatFovReadout(GetFovPreview());

        case SettingsRowId::AudioMode:
            switch (settings_.audio_mode) {
                case AudioMode::BackgroundMute: return s.val_audio_bg_mute;
                case AudioMode::Muted:          return s.val_audio_muted;
                case AudioMode::AlwaysOn:       return s.val_audio_always_on;
            }
            return s.val_audio_bg_mute;

        case SettingsRowId::SfxVolume:
            return std::to_string(settings_.sfx_volume) + "%";

        case SettingsRowId::MusicVolume:
            return std::to_string(settings_.music_volume) + "%";

        case SettingsRowId::MouseSensitivity: {
            char buf[32]{};
            std::snprintf(buf, sizeof(buf), "%.1f", static_cast<double>(settings_.mouse_sensitivity));
            return std::string(buf);
        }

        case SettingsRowId::InvertY:
            return settings_.invert_y ? s.val_on : s.val_off;

        case SettingsRowId::SkipIntro:
            return settings_.skip_intro ? s.val_intro_skip : s.val_intro_play;

        case SettingsRowId::PauseUnfocused:
            return settings_.pause_unfocused ? s.val_on : s.val_off;
    }
    return {};
}

std::string_view LauncherState::GetHubHint(int hub_index) const noexcept {
    const auto& s = Strings();
    switch (static_cast<HubItem>(hub_index)) {
        case HubItem::About:        return s.hint_about;
        case HubItem::PlayEdition:  return s.hint_edition;
        case HubItem::PlayOriginal: return s.hint_original;
        case HubItem::Settings:     return s.hint_settings;
        case HubItem::Exit:         return s.hint_exit;
        case HubItem::Count:        break;
    }
    return {};
}

HorPlusPreview LauncherState::GetFovPreview() const noexcept {
    return ComputeLauncherFovPreview(settings_, monitors_);
}

void LauncherState::SetHubFocus(int index) noexcept {
    const int count = static_cast<int>(HubItem::Count);
    if (index >= 0 && index < count) {
        hub_focus_ = index;
    }
}

void LauncherState::SetSettingsTab(SettingsTab tab) noexcept {
    const int raw = static_cast<int>(tab);
    if (raw >= 0 && raw < static_cast<int>(SettingsTab::Count)) {
        settings_tab_ = tab;
        settings_row_focus_ = 0;
        ClampMonitorAndFocus();
    }
}

void LauncherState::SetSettingsRowFocus(int row_index) noexcept {
    const auto rows = GetRowsForTab(settings_tab_);
    if (row_index >= 0 && static_cast<size_t>(row_index) < rows.size()) {
        settings_row_focus_ = row_index;
    }
}

void LauncherState::SetAboutLinkFocus(int index) noexcept {
    if (index >= 0 && static_cast<size_t>(index) < kCanonicalAboutLinks.size()) {
        about_link_focus_ = index;
    }
}

void LauncherState::SetNewsFocus(int index, const FilteredFeed* feed) noexcept {
    const size_t total = TotalFeedItems(feed);
    if (total == 0) {
        news_focus_ = 0;
        return;
    }
    if (index >= 0 && static_cast<size_t>(index) < total) {
        news_focus_ = index;
    }
}

void LauncherState::OpenNewsScreen(const FilteredFeed* feed) noexcept {
    if (feed != nullptr && feed->HasContent() && !news_card_dismissed_) {
        return_hub_focus_ = hub_focus_;
        news_focus_ = 0;
        screen_ = LauncherScreen::News;
    }
}

void LauncherState::GoBack() noexcept {
    if (screen_ != LauncherScreen::Hub) {
        screen_ = LauncherScreen::Hub;
        hub_focus_ = return_hub_focus_;
    }
}

LauncherCommand LauncherState::ResetSettings() noexcept {
    const LaunchMode preserved_mode = settings_.mode;
    settings_ = Settings{};
    settings_.mode = preserved_mode;
    SanitizeSettings(settings_);
    ClampMonitorAndFocus();
    settings_dirty_ = true;
    return LauncherCommand{LauncherCommandKind::SettingsReset, settings_.mode, {}};
}

LauncherCommand LauncherState::AdjustSettingRow(SettingsRowId row, int dir, int repeat_count) {
    if (dir == 0) {
        return {};
    }
    const int step_sign = (dir > 0) ? 1 : -1;
    const int accel = (repeat_count >= 6) ? 4 : ((repeat_count >= 3) ? 2 : 1);
    const Settings before = settings_;

    switch (row) {
        case SettingsRowId::DisplayMode: {
            constexpr std::array<DisplayMode, 3> kModes = {
                DisplayMode::Borderless, DisplayMode::Windowed, DisplayMode::Fullscreen
            };
            int cur = 0;
            for (int i = 0; i < 3; ++i) {
                if (kModes[static_cast<size_t>(i)] == settings_.display) {
                    cur = i;
                    break;
                }
            }
            settings_.display = kModes[static_cast<size_t>(WrapIndex(cur, step_sign, 3))];
            break;
        }

        case SettingsRowId::Resolution: {
            const auto options = SelectableResolutions();
            if (!options.empty()) {
                int idx = FindResolutionIndex(
                    options, settings_.resolution_width, settings_.resolution_height);
                if (idx < 0) {
                    idx = 0;
                }
                const int next = WrapIndex(idx, step_sign, static_cast<int>(options.size()));
                settings_.resolution_width = options[static_cast<size_t>(next)].width;
                settings_.resolution_height = options[static_cast<size_t>(next)].height;
            }
            break;
        }

        case SettingsRowId::Monitor: {
            if (monitors_.size() > 1) {
                settings_.monitor = WrapIndex(
                    settings_.monitor, step_sign, static_cast<int>(monitors_.size()));
                // If an explicit resolution is not supported on the newly selected monitor,
                // keep Auto (0x0) so the user never gets stuck with an out-of-range size.
                if (settings_.resolution_width > 0 && settings_.resolution_height > 0) {
                    const auto& mon = ActiveMonitor();
                    if (FindResolutionIndex(mon.resolutions,
                                            settings_.resolution_width,
                                            settings_.resolution_height) < 0) {
                        settings_.resolution_width = 0;
                        settings_.resolution_height = 0;
                    }
                }
            }
            break;
        }

        case SettingsRowId::FpsLimit:
            settings_.fps_limit = StepFpsPreset(settings_.fps_limit, step_sign);
            break;

        case SettingsRowId::VSync:
            settings_.vsync = !settings_.vsync;
            break;

        case SettingsRowId::AutoFov:
            settings_.auto_fov = !settings_.auto_fov;
            break;

        case SettingsRowId::BaseFov: {
            const float step = 1.0f * static_cast<float>(accel);
            settings_.base_fov = std::clamp(
                std::round(settings_.base_fov + static_cast<float>(step_sign) * step),
                kMinBaseFov, kMaxBaseFov);
            break;
        }

        case SettingsRowId::AudioMode: {
            constexpr std::array<AudioMode, 3> kAudioModes = {
                AudioMode::BackgroundMute, AudioMode::Muted, AudioMode::AlwaysOn
            };
            int cur = 0;
            for (int i = 0; i < 3; ++i) {
                if (kAudioModes[static_cast<size_t>(i)] == settings_.audio_mode) {
                    cur = i;
                    break;
                }
            }
            settings_.audio_mode = kAudioModes[static_cast<size_t>(WrapIndex(cur, step_sign, 3))];
            break;
        }

        case SettingsRowId::SfxVolume:
            settings_.sfx_volume = std::clamp(settings_.sfx_volume + step_sign * 5 * accel, 0, 100);
            break;

        case SettingsRowId::MusicVolume:
            settings_.music_volume = std::clamp(settings_.music_volume + step_sign * 5 * accel, 0, 100);
            break;

        case SettingsRowId::MouseSensitivity: {
            const int tenths = static_cast<int>(std::lround(settings_.mouse_sensitivity * 10.0f));
            const int next_tenths = std::clamp(tenths + step_sign * accel, 1, 30);
            settings_.mouse_sensitivity = static_cast<float>(next_tenths) * 0.1f;
            break;
        }

        case SettingsRowId::InvertY:
            settings_.invert_y = !settings_.invert_y;
            break;

        case SettingsRowId::SkipIntro:
            settings_.skip_intro = !settings_.skip_intro;
            break;

        case SettingsRowId::PauseUnfocused:
            settings_.pause_unfocused = !settings_.pause_unfocused;
            break;
    }

    SanitizeSettings(settings_);
    if (settings_ != before) {
        settings_dirty_ = true;
        return LauncherCommand{LauncherCommandKind::SettingsChanged, settings_.mode, {}};
    }
    return {};
}

LauncherCommand LauncherState::ApplyAction(NavAction action,
                                           const FilteredFeed* feed,
                                           int repeat_count) {
    if (action == NavAction::None) {
        return {};
    }

    if (screen_ == LauncherScreen::Hub) {
        const int count = static_cast<int>(HubItem::Count);
        switch (action) {
            case NavAction::Up:
                hub_focus_ = WrapIndex(hub_focus_, -1, count);
                return {};
            case NavAction::Down:
                hub_focus_ = WrapIndex(hub_focus_, 1, count);
                return {};
            case NavAction::Confirm: {
                const auto item = static_cast<HubItem>(hub_focus_);
                if (item == HubItem::About) {
                    return_hub_focus_ = hub_focus_;
                    about_link_focus_ = 0;
                    screen_ = LauncherScreen::About;
                    return {};
                }
                if (item == HubItem::PlayEdition) {
                    settings_.mode = LaunchMode::Edition;
                    settings_dirty_ = true;
                    return LauncherCommand{LauncherCommandKind::LaunchGame, LaunchMode::Edition, {}};
                }
                if (item == HubItem::PlayOriginal) {
                    settings_.mode = LaunchMode::Original;
                    settings_dirty_ = true;
                    return LauncherCommand{LauncherCommandKind::LaunchGame, LaunchMode::Original, {}};
                }
                if (item == HubItem::Settings) {
                    return_hub_focus_ = hub_focus_;
                    settings_row_focus_ = 0;
                    screen_ = LauncherScreen::Settings;
                    ClampMonitorAndFocus();
                    return {};
                }
                if (item == HubItem::Exit) {
                    return LauncherCommand{LauncherCommandKind::ExitLauncher, settings_.mode, {}};
                }
                return {};
            }
            case NavAction::News:
                OpenNewsScreen(feed);
                return {};
            case NavAction::Back:
                return LauncherCommand{LauncherCommandKind::ExitLauncher, settings_.mode, {}};
            default:
                return {};
        }
    }

    if (screen_ == LauncherScreen::About) {
        const int link_count = static_cast<int>(kCanonicalAboutLinks.size());
        switch (action) {
            case NavAction::Left:
            case NavAction::Up:
                about_link_focus_ = WrapIndex(about_link_focus_, -1, link_count);
                return {};
            case NavAction::Right:
            case NavAction::Down:
                about_link_focus_ = WrapIndex(about_link_focus_, 1, link_count);
                return {};
            case NavAction::Confirm: {
                const size_t idx = (about_link_focus_ >= 0 &&
                                    static_cast<size_t>(about_link_focus_) < kCanonicalAboutLinks.size())
                                       ? static_cast<size_t>(about_link_focus_)
                                       : 0u;
                return LauncherCommand{
                    LauncherCommandKind::OpenUrl,
                    settings_.mode,
                    std::string(kCanonicalAboutLinks[idx].url)};
            }
            case NavAction::Back:
                GoBack();
                return {};
            default:
                return {};
        }
    }

    if (screen_ == LauncherScreen::Settings) {
        const auto rows = GetRowsForTab(settings_tab_);
        const int row_count = static_cast<int>(rows.size());
        const int tab_count = static_cast<int>(SettingsTab::Count);

        switch (action) {
            case NavAction::Up:
                settings_row_focus_ = WrapIndex(settings_row_focus_, -1, row_count);
                return {};
            case NavAction::Down:
                settings_row_focus_ = WrapIndex(settings_row_focus_, 1, row_count);
                return {};
            case NavAction::TabPrev:
                SetSettingsTab(static_cast<SettingsTab>(
                    WrapIndex(static_cast<int>(settings_tab_), -1, tab_count)));
                return {};
            case NavAction::TabNext:
                SetSettingsTab(static_cast<SettingsTab>(
                    WrapIndex(static_cast<int>(settings_tab_), 1, tab_count)));
                return {};
            case NavAction::Left:
                return AdjustSettingRow(FocusedSettingsRowId(), -1, repeat_count);
            case NavAction::Right:
                return AdjustSettingRow(FocusedSettingsRowId(), 1, repeat_count);
            case NavAction::Confirm: {
                const SettingsRowId row = FocusedSettingsRowId();
                if (GetControlKind(row) != SettingsControlKind::Slider) {
                    return AdjustSettingRow(row, 1, 0);
                }
                return {};
            }
            case NavAction::Reset:
                return ResetSettings();
            case NavAction::Back:
                GoBack();
                return {};
            default:
                return {};
        }
    }

    if (screen_ == LauncherScreen::News) {
        const size_t total = TotalFeedItems(feed);
        switch (action) {
            case NavAction::Up:
                if (total > 0) {
                    news_focus_ = WrapIndex(news_focus_, -1, static_cast<int>(total));
                }
                return {};
            case NavAction::Down:
                if (total > 0) {
                    news_focus_ = WrapIndex(news_focus_, 1, static_cast<int>(total));
                }
                return {};
            case NavAction::Confirm:
                if (feed != nullptr && total > 0) {
                    const size_t idx = (news_focus_ >= 0 && static_cast<size_t>(news_focus_) < total)
                                           ? static_cast<size_t>(news_focus_)
                                           : 0u;
                    const std::string& url = (idx < feed->news.size())
                                                 ? feed->news[idx].url
                                                 : feed->releases[idx - feed->news.size()].url;
                    if (IsValidHttpsUrl(url)) {
                        return LauncherCommand{LauncherCommandKind::OpenUrl, settings_.mode, url};
                    }
                }
                return {};
            case NavAction::Reset:
                return LauncherCommand{LauncherCommandKind::RefreshNews, settings_.mode, {}};
            case NavAction::Back:
                GoBack();
                return {};
            default:
                return {};
        }
    }

    return {};
}

} // namespace bw
