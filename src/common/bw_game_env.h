#pragma once

#include <windows.h>

#include <filesystem>
#include <string>
#include <string_view>

namespace bw {

// C-ABI launch mode override values for BW_Initialize().
inline constexpr int kLaunchModeFromIni = -1;
inline constexpr int kLaunchModeEdition = 0;
inline constexpr int kLaunchModeOriginal = 1;

enum class GameEdition {
    Unknown,
    SteamEn2006,
    SteamRu2005
};

std::string_view ToString(GameEdition edition);

struct ResolvedGamePaths {
    std::filesystem::path game_root;
    std::filesystem::path bin_dir;
};

// Resolves game root and Bin directory given the directory containing UtopiaCityBW.exe or
// UtopiaCityBW.dll (supports placement either inside Bin/ or in the game root directory).
ResolvedGamePaths ResolveGamePaths(const std::filesystem::path& module_dir);

// Detects Steam EN (2006) vs Steam RU (2005) by reading TMVideo.dll's PE32 export table on disk
// without loading or executing the binary:
//   ?HasPlayed@Video@tm_video@@QBE_NXZ (const)     -> SteamEn2006
//   ?HasPlayed@Video@tm_video@@QAE_NXZ (non-const) -> SteamRu2005
GameEdition DetectGameEdition(const std::filesystem::path& bin_dir);

// Returns the full path or parent directory of the given module (nullptr = current executable).
std::filesystem::path GetModuleFilePath(HMODULE module = nullptr);
std::filesystem::path GetModuleDirectory(HMODULE module = nullptr);

// UTF-8 <-> UTF-16 conversion helpers for Win32 API boundaries.
std::string WideToUtf8(std::wstring_view wide);
std::wstring Utf8ToWide(std::string_view utf8);

} // namespace bw
