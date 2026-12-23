#pragma once

#include "common/bw_game_env.h"
#include "common/bw_settings.h"

#include <windows.h>

#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace bw {

// Exported undecorated Win32 x86 __stdcall entry points in UtopiaCityBW.dll.
inline constexpr const char* kExportBwInitialize = "BW_Initialize";
inline constexpr const char* kExportBwHasRequiredPatchFailed = "BW_HasRequiredPatchFailed";
inline constexpr const char* kExportBwShutdownHooks = "BW_ShutdownHooks";

// Exact Win32 x86 ABI function pointer types for UtopiaCityBW.dll and TMKernel.dll.
using BwInitializeFn = bool(__stdcall*)(int launch_mode,
                                        const char* settings_path_utf8,
                                        const char* log_path_utf8);
using BwHasRequiredPatchFailedFn = bool(__stdcall*)();
using BwShutdownHooksFn = bool(__stdcall*)();
using KernelRunFn = bool(__cdecl*)(const char* cmd_line);

enum class RunnerCliAction {
    LaunchGui,
    RunEdition,
    RunOriginal
};

struct RunnerCliOptions {
    RunnerCliAction action = RunnerCliAction::LaunchGui;
    std::string passthrough_args;

    bool IsRunnerMode() const noexcept { return action != RunnerCliAction::LaunchGui; }
    LaunchMode ToLaunchMode() const noexcept {
        return (action == RunnerCliAction::RunOriginal) ? LaunchMode::Original : LaunchMode::Edition;
    }
    bool operator==(const RunnerCliOptions&) const = default;
};

enum class RunnerStatus {
    Ok,
    InvalidPaths,
    SetDirectoryFailed,
    HookDllLoadFailed,
    HookExportMissing,
    HookInitFailed,
    KernelDllLoadFailed,
    KernelExportMissing,
    KernelRunFailed,
    RequiredPatchFailed
};

std::string_view ToString(RunnerStatus status);

struct RunnerResult {
    RunnerStatus status = RunnerStatus::Ok;
    int exit_code = 0;
    DWORD win32_error = 0;
    bool shutdown_clean = true;
    std::string error_message;

    bool Succeeded() const noexcept { return status == RunnerStatus::Ok && exit_code == 0; }
};

struct RunnerLaunchContext {
    std::filesystem::path exe_dir;       // defaults to GetModuleDirectory(nullptr)
    std::filesystem::path settings_path; // defaults to <bin_dir>/bw_settings.ini
    std::filesystem::path log_path;      // defaults to <bin_dir>/UtopiaCityBW.log
    std::string passthrough_args;
};

// Injectable OS boundary for deterministic unit testing of RunGameInProcess without launching D3D9.
struct RunnerPlatformOps {
    std::function<bool(const std::filesystem::path&)> dir_exists;
    std::function<bool(const std::filesystem::path&)> file_exists;
    std::function<bool(const std::filesystem::path&)> set_current_directory;
    std::function<bool(const std::filesystem::path&)> set_dll_directory;
    std::function<HMODULE(const std::filesystem::path&)> load_library;
    std::function<FARPROC(HMODULE, const char*)> get_proc_address;
    std::function<bool(HMODULE)> pin_module;
    std::function<bool(HMODULE)> free_library;
    std::function<DWORD()> get_last_error;
};

RunnerPlatformOps MakeDefaultRunnerPlatformOps();

struct SpawnRunnerOptions {
    std::filesystem::path exe_path;    // defaults to GetModuleFilePath(nullptr)
    std::filesystem::path working_dir; // defaults to ResolveGamePaths(exe_dir).bin_dir
    std::wstring extra_args;
};

struct SpawnRunnerResult {
    bool launched = false;
    DWORD process_id = 0;
    DWORD win32_error = 0;
    std::wstring command_line;
    std::filesystem::path working_directory;
};

using SpawnProcessFn = std::function<bool(const std::filesystem::path& app_path,
                                          const std::wstring& cmd_line,
                                          const std::filesystem::path& working_dir,
                                          DWORD& out_pid,
                                          DWORD& out_error)>;

using SaveSettingsFn = std::function<bool(const std::filesystem::path& path,
                                          const Settings& settings)>;

struct SaveAndSpawnResult {
    bool saved = false;
    SpawnRunnerResult spawn{};

    bool Succeeded() const noexcept { return saved && spawn.launched; }
};

// Tokenizes a Win32 command-line string obeying standard quoting/backslash rules.
std::vector<std::wstring> TokenizeCommandLine(std::wstring_view cmd_line);

// Quotes a single Win32 command-line argument safely when it contains whitespace or quotes.
std::wstring QuoteCommandLineArg(std::wstring_view arg);

// Parses runner CLI arguments (tokens excluding argv[0]). Recognizes --run-edition and
// --run-original (case-insensitive) and preserves any extra game flags in passthrough_args.
RunnerCliOptions ParseRunnerArgs(const std::vector<std::wstring>& args);

// Parses a raw command-line string (set skip_first_token=true when passing GetCommandLineW()).
RunnerCliOptions ParseRunnerCommandLine(std::wstring_view cmd_line, bool skip_first_token = false);

// Returns L"--run-edition" or L"--run-original".
std::wstring_view GetRunnerFlagForMode(LaunchMode mode) noexcept;

// Builds the TMKernel::kernel::Run command line (default " -game TMUtopia").
std::string BuildKernelRunCommandLine(std::string_view passthrough_args = {});

// Builds the child process command line used by the GUI process to spawn the clean runner.
std::wstring BuildRunnerChildCommandLine(const std::filesystem::path& exe_path,
                                         LaunchMode mode,
                                         std::wstring_view extra_args = {});

// Executes the clean in-process game runner (REQ-3) BEFORE any DX11/ImGui/window init:
// sets Bin/ working directory, loads UtopiaCityBW.dll, calls BW_Initialize(), loads and pins
// TMKernel.dll (matching stock UtopiaLauncher.exe static-import lifetime through ExitProcess),
// invokes exported kernel::Run(" -game TMUtopia"), and calls BW_ShutdownHooks() on exit.
RunnerResult RunGameInProcess(LaunchMode mode,
                              const RunnerLaunchContext& ctx = {},
                              const RunnerPlatformOps* custom_ops = nullptr);

// Convenience CLI dispatcher for wWinMain: returns false if GUI should launch; otherwise runs
// the requested mode in-process, writes out_exit_code, and returns true.
bool TryDispatchRunnerCli(std::wstring_view cmd_line,
                          int& out_exit_code,
                          bool skip_first_token = false);

// Spawns a detached clean runner child process (UtopiaCityBW.exe --run-edition / --run-original)
// with working directory set to Bin/ so the GUI process can exit cleanly with zero DX11 leakage.
SpawnRunnerResult SpawnGameRunner(LaunchMode mode,
                                  const SpawnRunnerOptions& opts = {},
                                  const SpawnProcessFn& custom_spawn = nullptr);

// Atomically saves bw_settings.ini with `mode` applied and ONLY spawns the runner child
// if SaveSettings succeeds. If saving fails, SpawnGameRunner is never invoked.
SaveAndSpawnResult SaveSettingsAndSpawnRunner(LaunchMode mode,
                                              const Settings& current_settings,
                                              const std::filesystem::path& settings_path,
                                              const SpawnRunnerOptions& spawn_opts = {},
                                              const SaveSettingsFn& custom_save = nullptr,
                                              const SpawnProcessFn& custom_spawn = nullptr);

} // namespace bw
