#pragma once

#include <filesystem>
#include <string>
#include <string_view>

namespace bw {

enum class LaunchMode {
    Edition,
    Original
};

enum class DisplayMode {
    Borderless,
    Windowed,
    Fullscreen
};

enum class AudioMode {
    BackgroundMute,
    Muted,
    AlwaysOn
};

struct Settings {
    LaunchMode mode = LaunchMode::Edition;

    // Display
    DisplayMode display = DisplayMode::Borderless;
    int resolution_width = 0;   // 0 = auto (desktop native)
    int resolution_height = 0;  // 0 = auto (desktop native)
    int monitor = 0;            // 0-based monitor index
    int fps_limit = 120;        // clamped to [60, 240]
    bool vsync = true;
    bool auto_fov = true;
    float base_fov = 72.0f;     // 4:3 base horizontal FOV, clamped to [60.0, 110.0]

    // Audio
    AudioMode audio_mode = AudioMode::BackgroundMute;
    int sfx_volume = 100;       // [0, 100]
    int music_volume = 100;     // [0, 100]

    // Controls
    float mouse_sensitivity = 1.0f; // [0.1, 3.0]
    bool invert_y = false;

    // Game
    bool skip_intro = true;
    bool pause_unfocused = true;

    bool operator==(const Settings&) const = default;
};

constexpr int kMinFpsLimit = 60;
constexpr int kMaxFpsLimit = 240;
constexpr float kMinBaseFov = 60.0f;
constexpr float kMaxBaseFov = 110.0f;
constexpr float kMinMouseSensitivity = 0.1f;
constexpr float kMaxMouseSensitivity = 3.0f;

std::string_view ToString(LaunchMode mode);
std::string_view ToString(DisplayMode mode);
std::string_view ToString(AudioMode mode);

// Clamps numeric fields to safe Stage 1 bounds (prevents invalid/NaN values).
void SanitizeSettings(Settings& settings);

// Formats resolution as "WxH" or "auto" when width or height is 0.
std::string FormatResolution(int width, int height);

// Parses "WxH" (e.g. "1920x1080") or "auto". Returns false on malformed input.
bool ParseResolution(std::string_view text, int& out_width, int& out_height);

// Parses INI text into a Settings struct; missing/invalid keys retain defaults.
Settings ParseSettings(std::string_view ini_text);

// Serializes all Stage 1 fields into a clean bw_settings.ini document.
std::string SerializeSettings(const Settings& settings);

// Loads bw_settings.ini from disk; returns defaults if missing or unreadable.
Settings LoadSettings(const std::filesystem::path& path);

// Saves bw_settings.ini to disk; returns false on I/O failure.
bool SaveSettings(const std::filesystem::path& path, const Settings& settings);

} // namespace bw
