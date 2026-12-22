#include "test_harness.h"

#include "common/bw_logger.h"
#include "common/bw_settings.h"

#include <windows.h>

#include <cmath>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

namespace {

bool NearlyEqual(float a, float b, float eps = 0.01f) {
    return std::fabs(a - b) <= eps;
}

} // namespace

BW_TEST(SettingsDefaults) {
    const bw::Settings s{};
    BW_EXPECT(s.mode == bw::LaunchMode::Edition);
    BW_EXPECT(s.display == bw::DisplayMode::Borderless);
    BW_EXPECT(s.resolution_width == 0);
    BW_EXPECT(s.resolution_height == 0);
    BW_EXPECT(s.monitor == 0);
    BW_EXPECT(s.fps_limit == 120);
    BW_EXPECT(s.vsync == true);
    BW_EXPECT(s.auto_fov == true);
    BW_EXPECT(NearlyEqual(s.base_fov, 72.0f));
    BW_EXPECT(s.audio_mode == bw::AudioMode::BackgroundMute);
    BW_EXPECT(s.sfx_volume == 100);
    BW_EXPECT(s.music_volume == 100);
    BW_EXPECT(NearlyEqual(s.mouse_sensitivity, 1.0f));
    BW_EXPECT(s.invert_y == false);
    BW_EXPECT(s.skip_intro == true);
    BW_EXPECT(s.pause_unfocused == true);
}

BW_TEST(SettingsRoundTripAllStage1Fields) {
    bw::Settings custom{};
    custom.mode = bw::LaunchMode::Original;
    custom.display = bw::DisplayMode::Windowed;
    custom.resolution_width = 2560;
    custom.resolution_height = 1440;
    custom.monitor = 2;
    custom.fps_limit = 165;
    custom.vsync = false;
    custom.auto_fov = false;
    custom.base_fov = 84.25f;
    custom.audio_mode = bw::AudioMode::Muted;
    custom.sfx_volume = 65;
    custom.music_volume = 35;
    custom.mouse_sensitivity = 1.234f;
    custom.invert_y = true;
    custom.skip_intro = false;
    custom.pause_unfocused = false;

    const std::string ini = bw::SerializeSettings(custom);
    const bw::Settings parsed = bw::ParseSettings(ini);

    BW_EXPECT(parsed == custom);
    BW_EXPECT(parsed.mode == custom.mode);
    BW_EXPECT(parsed.display == custom.display);
    BW_EXPECT(parsed.resolution_width == custom.resolution_width);
    BW_EXPECT(parsed.resolution_height == custom.resolution_height);
    BW_EXPECT(parsed.monitor == custom.monitor);
    BW_EXPECT(parsed.fps_limit == custom.fps_limit);
    BW_EXPECT(parsed.vsync == custom.vsync);
    BW_EXPECT(parsed.auto_fov == custom.auto_fov);
    BW_EXPECT(parsed.base_fov == custom.base_fov);
    BW_EXPECT(parsed.audio_mode == custom.audio_mode);
    BW_EXPECT(parsed.sfx_volume == custom.sfx_volume);
    BW_EXPECT(parsed.music_volume == custom.music_volume);
    BW_EXPECT(parsed.mouse_sensitivity == custom.mouse_sensitivity);
    BW_EXPECT(parsed.invert_y == custom.invert_y);
    BW_EXPECT(parsed.skip_intro == custom.skip_intro);
    BW_EXPECT(parsed.pause_unfocused == custom.pause_unfocused);
}

BW_TEST(SettingsRoundTripAlternateEnumsAndAutoResolution) {
    bw::Settings custom{};
    custom.mode = bw::LaunchMode::Edition;
    custom.display = bw::DisplayMode::Fullscreen;
    custom.resolution_width = 0;
    custom.resolution_height = 0;
    custom.audio_mode = bw::AudioMode::AlwaysOn;

    const std::string ini = bw::SerializeSettings(custom);
    BW_EXPECT(ini.find("resolution = auto") != std::string::npos);

    const bw::Settings parsed = bw::ParseSettings(ini);
    BW_EXPECT(parsed.mode == bw::LaunchMode::Edition);
    BW_EXPECT(parsed.display == bw::DisplayMode::Fullscreen);
    BW_EXPECT(parsed.resolution_width == 0);
    BW_EXPECT(parsed.resolution_height == 0);
    BW_EXPECT(parsed.audio_mode == bw::AudioMode::AlwaysOn);
}

BW_TEST(SettingsParseEdgeCasesAndClamping) {
    const std::string raw =
        "\xEF\xBB\xBF"
        "# leading comment\r\n"
        "MODE = original ; inline comment\r\n"
        "Display = FULLSCREEN\r\n"
        "Resolution = 3840X2160\r\n"
        "monitor = -4\r\n"
        "fps_limit = 999\r\n"
        "vsync = 0\r\n"
        "auto_fov = no\r\n"
        "base_fov = 250.0\r\n"
        "audio_mode = ALWAYS_ON\r\n"
        "sfx_volume = -10\r\n"
        "music_volume = 180\r\n"
        "mouse_sensitivity = 0.01\r\n"
        "invert_y = yes\r\n"
        "skip_intro = off\r\n"
        "pause_unfocused = 1\r\n"
        "unknown_key = ignored\r\n";

    const bw::Settings parsed = bw::ParseSettings(raw);
    BW_EXPECT(parsed.mode == bw::LaunchMode::Original);
    BW_EXPECT(parsed.display == bw::DisplayMode::Fullscreen);
    BW_EXPECT(parsed.resolution_width == 3840);
    BW_EXPECT(parsed.resolution_height == 2160);
    BW_EXPECT(parsed.monitor == 0);
    BW_EXPECT(parsed.fps_limit == bw::kMaxFpsLimit);
    BW_EXPECT(parsed.vsync == false);
    BW_EXPECT(parsed.auto_fov == false);
    BW_EXPECT(NearlyEqual(parsed.base_fov, bw::kMaxBaseFov));
    BW_EXPECT(parsed.audio_mode == bw::AudioMode::AlwaysOn);
    BW_EXPECT(parsed.sfx_volume == 0);
    BW_EXPECT(parsed.music_volume == 100);
    BW_EXPECT(NearlyEqual(parsed.mouse_sensitivity, bw::kMinMouseSensitivity));
    BW_EXPECT(parsed.invert_y == true);
    BW_EXPECT(parsed.skip_intro == false);
    BW_EXPECT(parsed.pause_unfocused == true);

    const bw::Settings low_fps = bw::ParseSettings("fps_limit = 15\n");
    BW_EXPECT(low_fps.fps_limit == bw::kMinFpsLimit);
    BW_EXPECT(bw::kMinFpsLimit == 60);
}

BW_TEST(SettingsFileDiskRoundTrip) {
    const std::filesystem::path tmp_ini =
        std::filesystem::temp_directory_path() / "utopia_city_bw_test_settings.ini";
    std::error_code ec;
    std::filesystem::remove(tmp_ini, ec);

    bw::Settings s{};
    s.mode = bw::LaunchMode::Original;
    s.display = bw::DisplayMode::Windowed;
    s.resolution_width = 1600;
    s.resolution_height = 900;
    s.fps_limit = 144;
    s.base_fov = 84.25f;
    s.sfx_volume = 80;
    s.music_volume = 40;
    s.mouse_sensitivity = 1.234f;
    s.invert_y = true;

    BW_EXPECT(bw::SaveSettings(tmp_ini, s));
    const bw::Settings loaded = bw::LoadSettings(tmp_ini);
    BW_EXPECT(loaded == s);

    std::filesystem::remove(tmp_ini, ec);
}

BW_TEST(SettingsSavePreservesExistingFileOnReplaceFailure) {
    const std::filesystem::path test_dir =
        std::filesystem::temp_directory_path() / "utopia_city_bw_test_replace_fail";
    std::error_code ec;
    std::filesystem::remove_all(test_dir, ec);
    std::filesystem::create_directories(test_dir, ec);

    const std::filesystem::path ini_path = test_dir / "bw_settings.ini";

    bw::Settings original{};
    original.mode = bw::LaunchMode::Original;
    original.resolution_width = 1920;
    original.resolution_height = 1080;
    original.fps_limit = 144;
    BW_EXPECT(bw::SaveSettings(ini_path, original));

    // Lock the existing file exclusively so MoveFileExW fails without deleting it.
    HANDLE lock_handle = CreateFileW(
        ini_path.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        0, // no sharing
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    BW_EXPECT(lock_handle != INVALID_HANDLE_VALUE);

    bw::Settings updated{};
    updated.mode = bw::LaunchMode::Edition;
    updated.resolution_width = 1280;
    updated.resolution_height = 720;
    updated.fps_limit = 60;

    if (lock_handle != INVALID_HANDLE_VALUE) {
        BW_EXPECT(!bw::SaveSettings(ini_path, updated));
        CloseHandle(lock_handle);
    }

    // Existing file must still be present and completely intact, with zero temp files left behind.
    BW_EXPECT(std::filesystem::exists(ini_path));
    const bw::Settings reloaded = bw::LoadSettings(ini_path);
    BW_EXPECT(reloaded == original);

    size_t file_count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(test_dir, ec)) {
        (void)entry;
        ++file_count;
    }
    BW_EXPECT(file_count == 1);

    std::filesystem::remove_all(test_dir, ec);
}

BW_TEST(LoggerWritesFormattedLinesAndLongTag) {
    const std::filesystem::path tmp_log =
        std::filesystem::temp_directory_path() / "utopia_city_bw_test.log";
    std::error_code ec;
    std::filesystem::remove(tmp_log, ec);

    const std::string long_tag(512, 'T');

    BW_EXPECT(bw::Logger::Init(tmp_log, true));
    BW_EXPECT(bw::Logger::IsInitialized());
    bw::Logger::Log(bw::LogLevel::Info, "test", "hello world");
    bw::Logger::Logf(bw::LogLevel::Warn, "test", "value=%d", 42);
    bw::Logger::Log(bw::LogLevel::Error, long_tag, "long-tag-ok");
    bw::Logger::Shutdown();
    BW_EXPECT(!bw::Logger::IsInitialized());

    std::ifstream in(tmp_log, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    const std::string content = ss.str();
    BW_EXPECT(content.find("[INFO ] [test] hello world") != std::string::npos);
    BW_EXPECT(content.find("[WARN ] [test] value=42") != std::string::npos);
    BW_EXPECT(content.find("[ERROR] [" + long_tag + "] long-tag-ok") != std::string::npos);

    std::filesystem::remove(tmp_log, ec);
}
