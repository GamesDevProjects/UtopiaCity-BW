#pragma once

#include "common/bw_game_env.h"
#include "common/bw_settings.h"
#include "launcher/display_enum.h"
#include "launcher/launcher_i18n.h"
#include "launcher/news_feed.h"

#include <windows.h>

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace bw {

inline constexpr std::array<int, 6> kFpsLimitPresets = {60, 90, 120, 144, 165, 240};

enum class LauncherScreen {
    Hub,
    About,
    Settings,
    News
};

enum class HubItem {
    About = 0,
    PlayEdition = 1,
    PlayOriginal = 2,
    Settings = 3,
    Exit = 4,
    Count = 5
};

enum class SettingsTab {
    Display = 0,
    Audio = 1,
    Controls = 2,
    Game = 3,
    Count = 4
};

enum class SettingsRowId {
    // Display
    DisplayMode,
    Resolution,
    Monitor, // shown only when > 1 monitor is present
    FpsLimit,
    VSync,
    AutoFov,
    BaseFov,

    // Audio
    AudioMode,
    SfxVolume,
    MusicVolume,

    // Controls
    MouseSensitivity,
    InvertY,

    // Game
    SkipIntro,
    PauseUnfocused
};

enum class SettingsControlKind {
    Selector,
    Slider,
    Toggle
};

enum class NavAction {
    None,
    Up,
    Down,
    Left,
    Right,
    Confirm, // A / Enter / Space
    Back,    // B / Esc / Backspace
    Reset,   // X / R
    News,    // Y
    TabPrev, // LB / Q
    TabNext  // RB / E
};

enum class LauncherCommandKind {
    None,
    LaunchGame,
    ExitLauncher,
    OpenUrl,
    RefreshNews,
    SettingsChanged,
    SettingsReset
};

struct LauncherCommand {
    LauncherCommandKind kind = LauncherCommandKind::None;
    LaunchMode launch_mode = LaunchMode::Edition;
    std::string url;
};

struct HorPlusPreview {
    float base_fov_deg = 72.0f;
    float effective_fov_deg = 72.0f;
    int width = 1920;
    int height = 1080;
    bool auto_fov = true;
    bool is_widescreen = false;
};

// Pure Hor+ widescreen FOV preview calculation (matches REQ-8 without linking bw_hook_core/MinHook):
//   hFovWide = 2 * atan(tan(baseFov / 2) * (aspect / (4/3))) when auto_fov && aspect > 4/3 + 0.001.
float ComputePreviewHorPlusFov(float base_fov_deg, int width, int height, bool auto_fov) noexcept;

// Resolves the exact render client dimensions (width, height) that the runtime display patch
// will use for `settings` on `monitors` (matching patch_display_mode.cpp ComputeWindowLayout:
// Borderless/Fullscreen + Auto uses full monitor size; Windowed + Auto uses work area minus
// window chrome; explicit WxH uses the clamped requested resolution).
void ResolveEffectivePreviewResolution(const Settings& settings,
                                       const std::vector<LauncherMonitorInfo>& monitors,
                                       int& out_width,
                                       int& out_height) noexcept;

// Computes the live Hor+ preview for the active resolution (matching runtime ComputeWindowLayout).
HorPlusPreview ComputeLauncherFovPreview(const Settings& settings,
                                         const std::vector<LauncherMonitorInfo>& monitors) noexcept;

// Formats the live FOV readout (e.g. "72° → 88°" when Auto Hor+ widens the view, else "72°").
std::string FormatFovReadout(const HorPlusPreview& preview);

// Layout-independent Win32 virtual key -> NavAction mapping.
NavAction MapVirtualKeyToNavAction(uint32_t vk, LauncherScreen screen) noexcept;

// ---------------------------------------------------------------------------
// Dynamic XInput loader + edge/repeat gamepad input state machine
// ---------------------------------------------------------------------------

inline constexpr uint16_t kGamepadDpadUp = 0x0001u;
inline constexpr uint16_t kGamepadDpadDown = 0x0002u;
inline constexpr uint16_t kGamepadDpadLeft = 0x0004u;
inline constexpr uint16_t kGamepadDpadRight = 0x0008u;
inline constexpr uint16_t kGamepadLeftShoulder = 0x0100u;
inline constexpr uint16_t kGamepadRightShoulder = 0x0200u;
inline constexpr uint16_t kGamepadButtonA = 0x1000u;
inline constexpr uint16_t kGamepadButtonB = 0x2000u;
inline constexpr uint16_t kGamepadButtonX = 0x4000u;
inline constexpr uint16_t kGamepadButtonY = 0x8000u;

struct GamepadSnapshot {
    bool connected = false;
    uint16_t buttons = 0;
    int16_t thumb_lx = 0;
    int16_t thumb_ly = 0;
};

struct GamepadNavEvent {
    NavAction action = NavAction::None;
    int repeat_count = 0; // 0 on initial press; increments on directional hold repeats
};

class GamepadInputPoller {
public:
    static constexpr int16_t kStickThreshold = 16384; // 50% deflection
    static constexpr uint64_t kRepeatInitialDelayMs = 340;
    static constexpr uint64_t kRepeatIntervalMs = 140;

    GamepadInputPoller() = default;
    ~GamepadInputPoller();

    GamepadInputPoller(const GamepadInputPoller&) = delete;
    GamepadInputPoller& operator=(const GamepadInputPoller&) = delete;

    // Dynamically loads xinput1_4.dll / xinput1_3.dll / xinput9_1_0.dll on demand.
    // Returns false if no XInput DLL is available on this system (keyboard/mouse continue unaffected).
    bool EnsureLoaded();
    bool IsLoaded() const noexcept { return get_state_fn_ != nullptr; }
    void Unload();

    // Polls controllers 0..3 via XInputGetState and returns edge/repeat navigation events.
    std::vector<GamepadNavEvent> Poll(uint64_t now_ms);

    // Pure testable state machine driving directional hold-repeat and button edge triggers.
    std::vector<GamepadNavEvent> ProcessSnapshot(const GamepadSnapshot& snapshot, uint64_t now_ms);

    void ResetInputState() noexcept;

private:
    struct XInputGamepadAbi {
        WORD wButtons;
        BYTE bLeftTrigger;
        BYTE bRightTrigger;
        SHORT sThumbLX;
        SHORT sThumbLY;
        SHORT sThumbRX;
        SHORT sThumbRY;
    };
    struct XInputStateAbi {
        DWORD dwPacketNumber;
        XInputGamepadAbi Gamepad;
    };
    static_assert(sizeof(XInputGamepadAbi) == 12, "XINPUT_GAMEPAD must be 12 bytes");
    static_assert(sizeof(XInputStateAbi) == 16, "XINPUT_STATE must be 16 bytes");

    using XInputGetStateFn = DWORD(WINAPI*)(DWORD dwUserIndex, XInputStateAbi* pState);

    HMODULE xinput_module_ = nullptr;
    XInputGetStateFn get_state_fn_ = nullptr;
    bool load_attempted_ = false;

    uint16_t prev_buttons_ = 0;
    NavAction held_dir_ = NavAction::None;
    uint64_t next_repeat_ms_ = 0;
    int repeat_count_ = 0;
};

// ---------------------------------------------------------------------------
// 4-screen Launcher navigation & settings state machine
// ---------------------------------------------------------------------------

class LauncherState {
public:
    LauncherState(Settings initial_settings,
                  GameEdition edition,
                  std::vector<LauncherMonitorInfo> monitors);

    // Accessors
    LauncherScreen Screen() const noexcept { return screen_; }
    int HubFocus() const noexcept { return hub_focus_; }
    SettingsTab ActiveSettingsTab() const noexcept { return settings_tab_; }
    int SettingsRowFocus() const noexcept { return settings_row_focus_; }
    int AboutLinkFocus() const noexcept { return about_link_focus_; }
    int NewsFocus() const noexcept { return news_focus_; }

    GameEdition Edition() const noexcept { return edition_; }
    UiLanguage Language() const noexcept { return language_; }
    const UiStrings& Strings() const noexcept { return GetUiStrings(language_); }

    const Settings& CurrentSettings() const noexcept { return settings_; }
    Settings& MutableSettings() noexcept { return settings_; }
    bool IsSettingsDirty() const noexcept { return settings_dirty_; }
    void ClearSettingsDirty() noexcept { settings_dirty_ = false; }

    const std::vector<LauncherMonitorInfo>& Monitors() const noexcept { return monitors_; }
    const LauncherMonitorInfo& ActiveMonitor() const noexcept;
    std::vector<ResolutionOption> SelectableResolutions() const;

    bool IsNewsCardDismissed() const noexcept { return news_card_dismissed_; }
    void DismissNewsCard() noexcept { news_card_dismissed_ = true; }

    // Tab & row introspection for GUI rendering
    std::vector<SettingsRowId> GetRowsForTab(SettingsTab tab) const;
    SettingsRowId FocusedSettingsRowId() const noexcept;
    SettingsControlKind GetControlKind(SettingsRowId row) const noexcept;
    std::string_view GetTabLabel(SettingsTab tab) const noexcept;
    std::string_view GetRowLabel(SettingsRowId row) const noexcept;
    std::string_view GetRowDescription(SettingsRowId row) const noexcept;
    std::string FormatRowValue(SettingsRowId row) const;
    std::string_view GetHubHint(int hub_index) const noexcept;

    HorPlusPreview GetFovPreview() const noexcept;

    // Direct mouse/UI focus helpers
    void SetHubFocus(int index) noexcept;
    void SetSettingsTab(SettingsTab tab) noexcept;
    void SetSettingsRowFocus(int row_index) noexcept;
    void SetAboutLinkFocus(int index) noexcept;
    void SetNewsFocus(int index, const FilteredFeed* feed = nullptr) noexcept;
    void OpenNewsScreen(const FilteredFeed* feed) noexcept;
    void GoBack() noexcept;

    // Resets all settings to Stage 1 defaults (Auto Hor+ On, Base FOV 72, 120 FPS, Borderless, etc.).
    LauncherCommand ResetSettings() noexcept;

    // Adjusts a specific settings row in direction (-1 or +1, optionally accelerated on hold).
    LauncherCommand AdjustSettingRow(SettingsRowId row, int dir, int repeat_count = 0);

    // Main unified input dispatcher for Gamepad, Keyboard, and Mouse activations.
    LauncherCommand ApplyAction(NavAction action,
                                const FilteredFeed* feed = nullptr,
                                int repeat_count = 0);

private:
    void ClampMonitorAndFocus() noexcept;
    static size_t TotalFeedItems(const FilteredFeed* feed) noexcept;

    Settings settings_{};
    GameEdition edition_ = GameEdition::Unknown;
    UiLanguage language_ = UiLanguage::En;
    std::vector<LauncherMonitorInfo> monitors_;

    LauncherScreen screen_ = LauncherScreen::Hub;
    int hub_focus_ = static_cast<int>(HubItem::PlayEdition);
    int return_hub_focus_ = static_cast<int>(HubItem::PlayEdition);
    SettingsTab settings_tab_ = SettingsTab::Display;
    int settings_row_focus_ = 0;
    int about_link_focus_ = 0;
    int news_focus_ = 0;
    bool settings_dirty_ = false;
    bool news_card_dismissed_ = false;
};

} // namespace bw
