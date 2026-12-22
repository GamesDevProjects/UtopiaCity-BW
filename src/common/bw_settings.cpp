#include "common/bw_settings.h"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <charconv>
#include <cmath>
#include <fstream>
#include <sstream>

namespace bw {

namespace {

std::string_view Trim(std::string_view sv) {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
        sv.remove_suffix(1);
    }
    return sv;
}

std::string ToLowerAscii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

std::string_view StripInlineComment(std::string_view sv) {
    for (size_t i = 0; i < sv.size(); ++i) {
        if (sv[i] == '#' || sv[i] == ';') {
            return sv.substr(0, i);
        }
    }
    return sv;
}

bool ParseIntStrict(std::string_view sv, int& out) {
    sv = Trim(sv);
    if (sv.empty()) {
        return false;
    }
    int value = 0;
    const char* begin = sv.data();
    const char* end = sv.data() + sv.size();
    auto [ptr, ec] = std::from_chars(begin, end, value);
    if (ec != std::errc{} || ptr != end) {
        return false;
    }
    out = value;
    return true;
}

bool ParseFloatStrict(std::string_view sv, float& out) {
    sv = Trim(sv);
    if (sv.empty()) {
        return false;
    }
    float value = 0.0f;
    const char* begin = sv.data();
    const char* end = sv.data() + sv.size();
    auto [ptr, ec] = std::from_chars(begin, end, value);
    if (ec != std::errc{} || ptr != end || !std::isfinite(value)) {
        return false;
    }
    out = value;
    return true;
}

bool ParseBool(std::string_view sv, bool& out) {
    const std::string lower = ToLowerAscii(Trim(sv));
    if (lower == "true" || lower == "1" || lower == "yes" || lower == "on") {
        out = true;
        return true;
    }
    if (lower == "false" || lower == "0" || lower == "no" || lower == "off") {
        out = false;
        return true;
    }
    return false;
}

bool ParseLaunchMode(std::string_view sv, LaunchMode& out) {
    const std::string lower = ToLowerAscii(Trim(sv));
    if (lower == "edition" || lower == "bw_edition") {
        out = LaunchMode::Edition;
        return true;
    }
    if (lower == "original" || lower == "bw_original") {
        out = LaunchMode::Original;
        return true;
    }
    return false;
}

bool ParseDisplayMode(std::string_view sv, DisplayMode& out) {
    const std::string lower = ToLowerAscii(Trim(sv));
    if (lower == "borderless" || lower == "borderless_windowed") {
        out = DisplayMode::Borderless;
        return true;
    }
    if (lower == "windowed") {
        out = DisplayMode::Windowed;
        return true;
    }
    if (lower == "fullscreen") {
        out = DisplayMode::Fullscreen;
        return true;
    }
    return false;
}

bool ParseAudioMode(std::string_view sv, AudioMode& out) {
    const std::string lower = ToLowerAscii(Trim(sv));
    if (lower == "background_mute") {
        out = AudioMode::BackgroundMute;
        return true;
    }
    if (lower == "muted") {
        out = AudioMode::Muted;
        return true;
    }
    if (lower == "always_on") {
        out = AudioMode::AlwaysOn;
        return true;
    }
    return false;
}

std::string FormatFloatRoundTrip(float value) {
    char buf[64]{};
    auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), value);
    if (ec == std::errc{}) {
        return std::string(buf, ptr);
    }
    return "0";
}

} // namespace

std::string_view ToString(LaunchMode mode) {
    switch (mode) {
        case LaunchMode::Edition:  return "edition";
        case LaunchMode::Original: return "original";
    }
    return "edition";
}

std::string_view ToString(DisplayMode mode) {
    switch (mode) {
        case DisplayMode::Borderless: return "borderless";
        case DisplayMode::Windowed:   return "windowed";
        case DisplayMode::Fullscreen: return "fullscreen";
    }
    return "borderless";
}

std::string_view ToString(AudioMode mode) {
    switch (mode) {
        case AudioMode::BackgroundMute: return "background_mute";
        case AudioMode::Muted:          return "muted";
        case AudioMode::AlwaysOn:       return "always_on";
    }
    return "background_mute";
}

void SanitizeSettings(Settings& s) {
    if (s.resolution_width < 0 || s.resolution_height < 0) {
        s.resolution_width = 0;
        s.resolution_height = 0;
    }
    if (s.resolution_width == 0 || s.resolution_height == 0) {
        s.resolution_width = 0;
        s.resolution_height = 0;
    } else {
        s.resolution_width = std::clamp(s.resolution_width, 640, 8192);
        s.resolution_height = std::clamp(s.resolution_height, 480, 8192);
    }

    s.monitor = std::max(0, s.monitor);
    s.fps_limit = std::clamp(s.fps_limit, kMinFpsLimit, kMaxFpsLimit);

    if (!std::isfinite(s.base_fov)) {
        s.base_fov = 72.0f;
    }
    s.base_fov = std::clamp(s.base_fov, kMinBaseFov, kMaxBaseFov);

    s.sfx_volume = std::clamp(s.sfx_volume, 0, 100);
    s.music_volume = std::clamp(s.music_volume, 0, 100);

    if (!std::isfinite(s.mouse_sensitivity)) {
        s.mouse_sensitivity = 1.0f;
    }
    s.mouse_sensitivity = std::clamp(s.mouse_sensitivity, kMinMouseSensitivity, kMaxMouseSensitivity);
}

std::string FormatResolution(int width, int height) {
    if (width <= 0 || height <= 0) {
        return "auto";
    }
    return std::to_string(width) + "x" + std::to_string(height);
}

bool ParseResolution(std::string_view text, int& out_width, int& out_height) {
    const std::string lower = ToLowerAscii(Trim(text));
    if (lower.empty()) {
        return false;
    }
    if (lower == "auto" || lower == "0x0") {
        out_width = 0;
        out_height = 0;
        return true;
    }

    const size_t sep = lower.find('x');
    if (sep == std::string::npos || sep == 0 || sep + 1 >= lower.size()) {
        return false;
    }
    int w = 0;
    int h = 0;
    if (!ParseIntStrict(std::string_view(lower).substr(0, sep), w) ||
        !ParseIntStrict(std::string_view(lower).substr(sep + 1), h)) {
        return false;
    }
    if (w <= 0 || h <= 0) {
        return false;
    }
    out_width = w;
    out_height = h;
    return true;
}

Settings ParseSettings(std::string_view ini_text) {
    Settings s{};

    // Strip UTF-8 BOM if present.
    if (ini_text.size() >= 3 &&
        static_cast<unsigned char>(ini_text[0]) == 0xEF &&
        static_cast<unsigned char>(ini_text[1]) == 0xBB &&
        static_cast<unsigned char>(ini_text[2]) == 0xBF) {
        ini_text.remove_prefix(3);
    }

    size_t pos = 0;
    while (pos < ini_text.size()) {
        size_t eol = ini_text.find('\n', pos);
        if (eol == std::string_view::npos) {
            eol = ini_text.size();
        }
        std::string_view line = ini_text.substr(pos, eol - pos);
        pos = (eol < ini_text.size()) ? (eol + 1) : ini_text.size();

        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }

        line = Trim(StripInlineComment(line));
        if (line.empty()) {
            continue;
        }
        if (line.front() == '[' && line.back() == ']') {
            continue;
        }

        const size_t eq = line.find('=');
        if (eq == std::string_view::npos) {
            continue;
        }

        const std::string key = ToLowerAscii(Trim(line.substr(0, eq)));
        const std::string_view val = Trim(line.substr(eq + 1));

        if (key == "mode") {
            ParseLaunchMode(val, s.mode);
        } else if (key == "display") {
            ParseDisplayMode(val, s.display);
        } else if (key == "resolution") {
            int w = 0;
            int h = 0;
            if (ParseResolution(val, w, h)) {
                s.resolution_width = w;
                s.resolution_height = h;
            }
        } else if (key == "monitor") {
            int v = 0;
            if (ParseIntStrict(val, v)) {
                s.monitor = v;
            }
        } else if (key == "fps_limit") {
            int v = 0;
            if (ParseIntStrict(val, v)) {
                s.fps_limit = v;
            }
        } else if (key == "vsync") {
            ParseBool(val, s.vsync);
        } else if (key == "auto_fov") {
            ParseBool(val, s.auto_fov);
        } else if (key == "base_fov") {
            float v = 0.0f;
            if (ParseFloatStrict(val, v)) {
                s.base_fov = v;
            }
        } else if (key == "audio_mode") {
            ParseAudioMode(val, s.audio_mode);
        } else if (key == "sfx_volume") {
            int v = 0;
            if (ParseIntStrict(val, v)) {
                s.sfx_volume = v;
            }
        } else if (key == "music_volume") {
            int v = 0;
            if (ParseIntStrict(val, v)) {
                s.music_volume = v;
            }
        } else if (key == "mouse_sensitivity") {
            float v = 0.0f;
            if (ParseFloatStrict(val, v)) {
                s.mouse_sensitivity = v;
            }
        } else if (key == "invert_y") {
            ParseBool(val, s.invert_y);
        } else if (key == "skip_intro") {
            ParseBool(val, s.skip_intro);
        } else if (key == "pause_unfocused") {
            ParseBool(val, s.pause_unfocused);
        }
    }

    SanitizeSettings(s);
    return s;
}

std::string SerializeSettings(const Settings& input) {
    Settings s = input;
    SanitizeSettings(s);

    std::ostringstream out;
    out << "; Utopia City: Basov Works settings\n\n";

    out << "[Launch]\n";
    out << "mode = " << ToString(s.mode) << "\n\n";

    out << "[Display]\n";
    out << "display = " << ToString(s.display) << "\n";
    out << "resolution = " << FormatResolution(s.resolution_width, s.resolution_height) << "\n";
    out << "monitor = " << s.monitor << "\n";
    out << "fps_limit = " << s.fps_limit << "\n";
    out << "vsync = " << (s.vsync ? "true" : "false") << "\n";
    out << "auto_fov = " << (s.auto_fov ? "true" : "false") << "\n";
    out << "base_fov = " << FormatFloatRoundTrip(s.base_fov) << "\n\n";

    out << "[Audio]\n";
    out << "audio_mode = " << ToString(s.audio_mode) << "\n";
    out << "sfx_volume = " << s.sfx_volume << "\n";
    out << "music_volume = " << s.music_volume << "\n\n";

    out << "[Controls]\n";
    out << "mouse_sensitivity = " << FormatFloatRoundTrip(s.mouse_sensitivity) << "\n";
    out << "invert_y = " << (s.invert_y ? "true" : "false") << "\n\n";

    out << "[Game]\n";
    out << "skip_intro = " << (s.skip_intro ? "true" : "false") << "\n";
    out << "pause_unfocused = " << (s.pause_unfocused ? "true" : "false") << "\n";

    return out.str();
}

Settings LoadSettings(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        return Settings{};
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    return ParseSettings(ss.str());
}

bool SaveSettings(const std::filesystem::path& path, const Settings& settings) {
    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec) {
            return false;
        }
    }

    static std::atomic<uint64_t> g_tmp_seq{0};
    const uint64_t seq = g_tmp_seq.fetch_add(1, std::memory_order_relaxed);
    const DWORD pid = GetCurrentProcessId();
    const DWORD tid = GetCurrentThreadId();

    const std::string content = SerializeSettings(settings);
    const std::filesystem::path tmp_path =
        path.wstring() + L"." + std::to_wstring(pid) + L"." + std::to_wstring(tid) +
        L"." + std::to_wstring(seq) + L".tmp";

    {
        std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
            return false;
        }
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        out.flush();
        if (!out.good()) {
            out.close();
            std::error_code rm_ec;
            std::filesystem::remove(tmp_path, rm_ec);
            return false;
        }
    }

    // Replace atomically without ever deleting the existing destination file first.
    if (!MoveFileExW(tmp_path.c_str(), path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::error_code rm_ec;
        std::filesystem::remove(tmp_path, rm_ec);
        return false;
    }
    return true;
}

} // namespace bw
