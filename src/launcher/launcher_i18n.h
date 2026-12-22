#pragma once

#include "common/bw_game_env.h"

#include <array>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace bw {

enum class UiLanguage {
    En,
    Ru
};

struct AboutLink {
    const char* label;
    const char* url;
};

inline constexpr std::array<AboutLink, 4> kCanonicalAboutLinks = {{
    {"github.com/GamesDevProjects/UtopiaCity-BW", "https://github.com/GamesDevProjects/UtopiaCity-BW"},
    {"youtube.com/@basovav", "https://www.youtube.com/@basovav"},
    {"boosty.to/gamesdev", "https://boosty.to/gamesdev"},
    {"basov.link", "https://basov.link"}
}};

// Complete auto-detected RU/EN UI string table for Utopia City: Basov Works.
// Hard constraints: ZERO U+2014 em dashes, ZERO technical jargon, zero manual language toggle.
struct UiStrings {
    // Window / Brand
    const char* window_title;
    const char* hero_title;
    const char* brand_name;

    // Screen 1: Main Hub
    const char* hub_about;
    const char* hub_play;
    const char* hub_badge_edition;
    const char* hub_badge_original;
    const char* hub_settings;
    const char* hub_exit;

    // Main Hub contextual hints
    const char* hint_about;
    const char* hint_edition;
    const char* hint_original;
    const char* hint_settings;
    const char* hint_exit;

    // Control bar prompts
    const char* prompt_select;
    const char* prompt_navigate;
    const char* prompt_exit;
    const char* prompt_back;
    const char* prompt_tab;
    const char* prompt_change;
    const char* prompt_reset;
    const char* prompt_open;
    const char* prompt_refresh;
    const char* prompt_news;

    // Screen 2: About (Basov Works)
    const char* about_title;
    const char* about_edition_en;
    const char* about_edition_ru;
    const char* about_edition_unknown;
    const char* about_copy_1;
    const char* about_copy_2;
    const char* about_footer_hint;

    // Screen 3: Settings (4 tabs)
    const char* settings_title;
    const char* settings_autosave_hint;
    const char* settings_reset_toast;

    const char* tab_display;
    const char* tab_audio;
    const char* tab_controls;
    const char* tab_game;

    // Settings row labels & contextual descriptions
    const char* row_display_mode;
    const char* desc_display_mode;
    const char* row_resolution;
    const char* desc_resolution;
    const char* row_monitor;
    const char* desc_monitor;
    const char* row_fps_limit;
    const char* desc_fps_limit;
    const char* row_vsync;
    const char* desc_vsync;
    const char* row_auto_fov;
    const char* desc_auto_fov;
    const char* row_base_fov;
    const char* desc_base_fov;

    const char* row_audio_mode;
    const char* desc_audio_mode;
    const char* row_sfx_volume;
    const char* desc_sfx_volume;
    const char* row_music_volume;
    const char* desc_music_volume;

    const char* row_mouse_sens;
    const char* desc_mouse_sens;
    const char* row_invert_y;
    const char* desc_invert_y;

    const char* row_skip_intro;
    const char* desc_skip_intro;
    const char* row_pause_unfocused;
    const char* desc_pause_unfocused;

    // Option value labels
    const char* val_borderless;
    const char* val_windowed;
    const char* val_fullscreen;
    const char* val_auto;
    const char* val_on;
    const char* val_off;
    const char* val_audio_bg_mute;
    const char* val_audio_muted;
    const char* val_audio_always_on;
    const char* val_intro_skip;
    const char* val_intro_play;
    const char* val_monitor_prefix;
    const char* val_primary_tag;

    // Screen 4: News & Releases
    const char* news_card_eyebrow;
    const char* news_title;
    const char* news_section_recent;
    const char* news_section_releases;
    const char* news_refreshing;
    const char* news_empty_hint;
};

// Auto-detects UI language strictly from the installed game edition (no manual switcher):
// Steam RU (2005) -> Ru; Steam EN (2006) or Unknown -> En.
UiLanguage DetectUiLanguage(GameEdition edition) noexcept;
UiLanguage DetectUiLanguageForBinDir(const std::filesystem::path& bin_dir);

// Returns "en" or "ru" (matches NewsFeedConfig::language).
std::string_view ToIsoCode(UiLanguage lang) noexcept;

// Returns the immutable localized UI string table for the given language.
const UiStrings& GetUiStrings(UiLanguage lang) noexcept;

// Returns the localized edition badge label (e.g. "Steam EN · 2006" / "Steam RU · 2005").
std::string_view GetEditionBadgeLabel(GameEdition edition, const UiStrings& strings) noexcept;

// Collects every single visible UI string in the given table (plus About link labels)
// for automated compliance tests (zero em dashes, zero technical jargon, valid UTF-8).
std::vector<std::string_view> CollectAllUiStrings(const UiStrings& strings);

// Returns true if the UTF-8 string contains an em dash (U+2014, bytes E2 80 94).
bool ContainsEmDash(std::string_view utf8) noexcept;

// Normalizes dynamic external display strings (e.g. news titles/subtitles/badges) for UI rendering:
// replaces U+2014 em dashes and U+2013 en dashes with plain ASCII '-', flattens CR/LF/TAB to spaces,
// strips control characters, and trims leading/trailing ASCII whitespace.
std::string SanitizeDisplayText(std::string_view utf8);

} // namespace bw
