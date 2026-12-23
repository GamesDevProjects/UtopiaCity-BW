#include "launcher/game_runner.h"

#include "common/bw_signatures.h"

#include <algorithm>
#include <cctype>
#include <cwctype>

namespace bw {

namespace {

std::wstring ToLowerAsciiWide(std::wstring_view ws) {
    std::wstring out;
    out.reserve(ws.size());
    for (wchar_t ch : ws) {
        if (ch >= L'A' && ch <= L'Z') {
            out.push_back(static_cast<wchar_t>(ch - L'A' + L'a'));
        } else {
            out.push_back(ch);
        }
    }
    return out;
}

std::string TrimNarrow(std::string_view sv) {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
        sv.remove_suffix(1);
    }
    return std::string(sv);
}

std::filesystem::path ResolveHookDllPath(const std::filesystem::path& exe_dir,
                                         const ResolvedGamePaths& paths,
                                         const RunnerPlatformOps& ops) {
    const std::filesystem::path next_to_exe = exe_dir / L"UtopiaCityBW.dll";
    if (!exe_dir.empty() && ops.file_exists(next_to_exe)) {
        return next_to_exe;
    }
    const std::filesystem::path in_bin = paths.bin_dir / L"UtopiaCityBW.dll";
    if (!paths.bin_dir.empty() && ops.file_exists(in_bin)) {
        return in_bin;
    }
    return !exe_dir.empty() ? next_to_exe : in_bin;
}

bool DefaultSpawnProcess(const std::filesystem::path& app_path,
                         const std::wstring& cmd_line,
                         const std::filesystem::path& working_dir,
                         DWORD& out_pid,
                         DWORD& out_error) {
    out_pid = 0;
    out_error = 0;

    std::wstring mutable_cmd = cmd_line;
    mutable_cmd.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    const BOOL ok = CreateProcessW(
        app_path.c_str(),
        mutable_cmd.data(),
        nullptr,
        nullptr,
        FALSE,
        0,
        nullptr,
        working_dir.empty() ? nullptr : working_dir.c_str(),
        &si,
        &pi);
    if (!ok) {
        out_error = GetLastError();
        return false;
    }

    out_pid = pi.dwProcessId;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

} // namespace

std::string_view ToString(RunnerStatus status) {
    switch (status) {
        case RunnerStatus::Ok:                  return "ok";
        case RunnerStatus::InvalidPaths:        return "invalid_paths";
        case RunnerStatus::SetDirectoryFailed:  return "set_directory_failed";
        case RunnerStatus::HookDllLoadFailed:   return "hook_dll_load_failed";
        case RunnerStatus::HookExportMissing:   return "hook_export_missing";
        case RunnerStatus::HookInitFailed:      return "hook_init_failed";
        case RunnerStatus::KernelDllLoadFailed: return "kernel_dll_load_failed";
        case RunnerStatus::KernelExportMissing: return "kernel_export_missing";
        case RunnerStatus::KernelRunFailed:     return "kernel_run_failed";
        case RunnerStatus::RequiredPatchFailed: return "required_patch_failed";
    }
    return "unknown";
}

RunnerPlatformOps MakeDefaultRunnerPlatformOps() {
    RunnerPlatformOps ops{};
    ops.dir_exists = [](const std::filesystem::path& p) {
        std::error_code ec;
        return !p.empty() && std::filesystem::is_directory(p, ec);
    };
    ops.file_exists = [](const std::filesystem::path& p) {
        std::error_code ec;
        return !p.empty() && std::filesystem::is_regular_file(p, ec);
    };
    ops.set_current_directory = [](const std::filesystem::path& p) {
        return SetCurrentDirectoryW(p.c_str()) != FALSE;
    };
    ops.set_dll_directory = [](const std::filesystem::path& p) {
        return SetDllDirectoryW(p.empty() ? nullptr : p.c_str()) != FALSE;
    };
    ops.load_library = [](const std::filesystem::path& p) {
        return LoadLibraryW(p.c_str());
    };
    ops.get_proc_address = [](HMODULE mod, const char* name) {
        return GetProcAddress(mod, name);
    };
    ops.pin_module = [](HMODULE mod) {
        if (mod == nullptr) {
            return false;
        }
        HMODULE pinned = nullptr;
        return GetModuleHandleExW(
                   GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                   reinterpret_cast<LPCWSTR>(mod),
                   &pinned) != FALSE;
    };
    ops.free_library = [](HMODULE mod) {
        return FreeLibrary(mod) != FALSE;
    };
    ops.get_last_error = []() {
        return GetLastError();
    };
    return ops;
}

std::vector<std::wstring> TokenizeCommandLine(std::wstring_view cmd_line) {
    std::vector<std::wstring> tokens;
    size_t i = 0;
    const size_t n = cmd_line.size();

    while (i < n) {
        while (i < n && (cmd_line[i] == L' ' || cmd_line[i] == L'\t' ||
                         cmd_line[i] == L'\r' || cmd_line[i] == L'\n')) {
            ++i;
        }
        if (i >= n) {
            break;
        }

        std::wstring token;
        bool in_quotes = false;

        while (i < n) {
            const wchar_t ch = cmd_line[i];
            if (!in_quotes && (ch == L' ' || ch == L'\t' || ch == L'\r' || ch == L'\n')) {
                break;
            }
            if (ch == L'\\') {
                size_t bs_count = 0;
                while (i < n && cmd_line[i] == L'\\') {
                    ++bs_count;
                    ++i;
                }
                if (i < n && cmd_line[i] == L'"') {
                    token.append(bs_count / 2, L'\\');
                    if (bs_count % 2 == 1) {
                        token.push_back(L'"');
                    } else {
                        in_quotes = !in_quotes;
                    }
                    ++i;
                } else {
                    token.append(bs_count, L'\\');
                }
            } else if (ch == L'"') {
                if (in_quotes && i + 1 < n && cmd_line[i + 1] == L'"') {
                    token.push_back(L'"');
                    i += 2;
                } else {
                    in_quotes = !in_quotes;
                    ++i;
                }
            } else {
                token.push_back(ch);
                ++i;
            }
        }

        tokens.push_back(std::move(token));
    }

    return tokens;
}

std::wstring QuoteCommandLineArg(std::wstring_view arg) {
    const bool needs_quotes =
        arg.empty() ||
        arg.find_first_of(L" \t\n\v\"") != std::wstring_view::npos;
    if (!needs_quotes) {
        return std::wstring(arg);
    }

    std::wstring out;
    out.reserve(arg.size() + 2);
    out.push_back(L'"');

    size_t pending_backslashes = 0;
    for (wchar_t ch : arg) {
        if (ch == L'\\') {
            ++pending_backslashes;
        } else if (ch == L'"') {
            out.append(pending_backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            pending_backslashes = 0;
        } else {
            out.append(pending_backslashes, L'\\');
            pending_backslashes = 0;
            out.push_back(ch);
        }
    }
    out.append(pending_backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

RunnerCliOptions ParseRunnerArgs(const std::vector<std::wstring>& args) {
    RunnerCliOptions opts{};
    std::wstring extra_wide;

    for (const std::wstring& token : args) {
        const std::wstring lower = ToLowerAsciiWide(token);
        if (lower == L"--run-edition") {
            opts.action = RunnerCliAction::RunEdition;
            continue;
        }
        if (lower == L"--run-original") {
            opts.action = RunnerCliAction::RunOriginal;
            continue;
        }
        if (!token.empty()) {
            if (!extra_wide.empty()) {
                extra_wide.push_back(L' ');
            }
            extra_wide.append(QuoteCommandLineArg(token));
        }
    }

    if (!extra_wide.empty()) {
        opts.passthrough_args = WideToUtf8(extra_wide);
    }
    return opts;
}

RunnerCliOptions ParseRunnerCommandLine(std::wstring_view cmd_line, bool skip_first_token) {
    std::vector<std::wstring> tokens = TokenizeCommandLine(cmd_line);
    if (skip_first_token && !tokens.empty()) {
        tokens.erase(tokens.begin());
    }
    return ParseRunnerArgs(tokens);
}

std::wstring_view GetRunnerFlagForMode(LaunchMode mode) noexcept {
    switch (mode) {
        case LaunchMode::Edition:  return L"--run-edition";
        case LaunchMode::Original: return L"--run-original";
    }
    return L"--run-edition";
}

std::string BuildKernelRunCommandLine(std::string_view passthrough_args) {
    const std::string trimmed = TrimNarrow(passthrough_args);
    if (trimmed.empty()) {
        return " -game TMUtopia";
    }
    // Always append " -game TMUtopia" last, matching stock UtopiaLauncher.exe behavior.
    return trimmed + " -game TMUtopia";
}

std::wstring BuildRunnerChildCommandLine(const std::filesystem::path& exe_path,
                                         LaunchMode mode,
                                         std::wstring_view extra_args) {
    std::wstring cmd = QuoteCommandLineArg(exe_path.wstring());
    cmd.push_back(L' ');
    cmd.append(GetRunnerFlagForMode(mode));

    std::wstring_view trimmed = extra_args;
    while (!trimmed.empty() && (trimmed.front() == L' ' || trimmed.front() == L'\t')) {
        trimmed.remove_prefix(1);
    }
    while (!trimmed.empty() && (trimmed.back() == L' ' || trimmed.back() == L'\t')) {
        trimmed.remove_suffix(1);
    }
    if (!trimmed.empty()) {
        cmd.push_back(L' ');
        cmd.append(trimmed);
    }
    return cmd;
}

RunnerResult RunGameInProcess(LaunchMode mode,
                              const RunnerLaunchContext& ctx,
                              const RunnerPlatformOps* custom_ops) {
    const RunnerPlatformOps ops = custom_ops != nullptr ? *custom_ops : MakeDefaultRunnerPlatformOps();
    RunnerResult res{};

    const std::filesystem::path exe_dir =
        ctx.exe_dir.empty() ? GetModuleDirectory(nullptr) : ctx.exe_dir;
    const ResolvedGamePaths paths = ResolveGamePaths(exe_dir);
    if (paths.bin_dir.empty() || !ops.dir_exists(paths.bin_dir)) {
        res.status = RunnerStatus::InvalidPaths;
        res.exit_code = 10;
        res.error_message = "Could not locate the game Bin folder.";
        return res;
    }

    if (!ops.set_current_directory(paths.bin_dir)) {
        res.status = RunnerStatus::SetDirectoryFailed;
        res.exit_code = 11;
        res.win32_error = ops.get_last_error();
        res.error_message = "Failed to switch working directory to the game Bin folder.";
        return res;
    }

    const bool dll_dir_set = ops.set_dll_directory && ops.set_dll_directory(paths.bin_dir);
    struct DllDirResetGuard {
        const RunnerPlatformOps* ops_ptr;
        bool active;
        ~DllDirResetGuard() {
            if (active && ops_ptr && ops_ptr->set_dll_directory) {
                ops_ptr->set_dll_directory(std::filesystem::path{});
            }
        }
    } dll_dir_guard{&ops, dll_dir_set};

    const std::filesystem::path hook_dll_path = ResolveHookDllPath(exe_dir, paths, ops);
    HMODULE hook_dll = ops.load_library(hook_dll_path);
    if (hook_dll == nullptr) {
        res.status = RunnerStatus::HookDllLoadFailed;
        res.exit_code = 12;
        res.win32_error = ops.get_last_error();
        res.error_message = "Could not load UtopiaCityBW.dll.";
        return res;
    }

    const auto bw_init = reinterpret_cast<BwInitializeFn>(
        ops.get_proc_address(hook_dll, kExportBwInitialize));
    const auto bw_shutdown = reinterpret_cast<BwShutdownHooksFn>(
        ops.get_proc_address(hook_dll, kExportBwShutdownHooks));
    const auto bw_has_failed = reinterpret_cast<BwHasRequiredPatchFailedFn>(
        ops.get_proc_address(hook_dll, kExportBwHasRequiredPatchFailed));

    if (bw_init == nullptr || bw_shutdown == nullptr || bw_has_failed == nullptr) {
        res.status = RunnerStatus::HookExportMissing;
        res.exit_code = 13;
        res.win32_error = ops.get_last_error();
        res.error_message = "UtopiaCityBW.dll is missing required entry points.";
        ops.free_library(hook_dll);
        return res;
    }

    const std::filesystem::path settings_path =
        ctx.settings_path.empty() ? (paths.bin_dir / L"bw_settings.ini") : ctx.settings_path;
    const std::filesystem::path log_path =
        ctx.log_path.empty() ? (paths.bin_dir / L"UtopiaCityBW.log") : ctx.log_path;
    const std::string settings_utf8 = WideToUtf8(settings_path.wstring());
    const std::string log_utf8 = WideToUtf8(log_path.wstring());
    const int mode_arg = (mode == LaunchMode::Original) ? kLaunchModeOriginal : kLaunchModeEdition;

    if (!bw_init(mode_arg, settings_utf8.c_str(), log_utf8.c_str())) {
        res.status = RunnerStatus::HookInitFailed;
        res.exit_code = 14;
        res.error_message = "Basov Works runtime initialization failed. Check UtopiaCityBW.log.";
        res.shutdown_clean = bw_shutdown();
        if (res.shutdown_clean) {
            ops.free_library(hook_dll);
        }
        return res;
    }

    HMODULE kernel_dll = ops.load_library(paths.bin_dir / L"TMKernel.dll");
    if (kernel_dll == nullptr) {
        res.status = RunnerStatus::KernelDllLoadFailed;
        res.exit_code = 15;
        res.win32_error = ops.get_last_error();
        res.error_message = "Could not load TMKernel.dll from the game Bin folder.";
        res.shutdown_clean = bw_shutdown();
        if (res.shutdown_clean) {
            ops.free_library(hook_dll);
        }
        return res;
    }

    // Pin TMKernel.dll until process exit (matching stock UtopiaLauncher.exe's static-import
    // lifetime). Steam RU TMKernel.dll skips its _CRT_INIT(DLL_PROCESS_DETACH) atexit destructor
    // loop, leaving a lua::Dispatcher entry in TMRtl.dll pointing into TMKernel.dll .data.
    // Keeping TMKernel.dll mapped prevents a post-FreeLibrary access violation during
    // ExitProcess -> LdrShutdownProcess -> TMRtl.dll ~SeniorVM.
    const bool kernel_pinned = ops.pin_module ? ops.pin_module(kernel_dll) : true;

    // TMKernel.dll statically imports TMRtl.dll (profile isolation & VFS overlay hooks).
    // If any required hook failed during LoadLibraryW(TMKernel.dll), abort BEFORE invoking
    // kernel::Run so the game can never boot into the stock unisolated profile.
    if (bw_has_failed()) {
        res.status = RunnerStatus::RequiredPatchFailed;
        res.exit_code = 17;
        res.error_message = "A required compatibility fix failed to activate. Check UtopiaCityBW.log.";
        res.shutdown_clean = bw_shutdown();
        if (kernel_pinned) {
            ops.free_library(kernel_dll);
        }
        if (res.shutdown_clean) {
            ops.free_library(hook_dll);
        }
        return res;
    }

    const auto kernel_run = reinterpret_cast<KernelRunFn>(
        ops.get_proc_address(kernel_dll, kExportKernelRun));
    if (kernel_run == nullptr) {
        res.status = RunnerStatus::KernelExportMissing;
        res.exit_code = 16;
        res.win32_error = ops.get_last_error();
        res.error_message = "TMKernel.dll is missing the game entry point.";
        res.shutdown_clean = bw_shutdown();
        if (kernel_pinned) {
            ops.free_library(kernel_dll);
        }
        if (res.shutdown_clean) {
            ops.free_library(hook_dll);
        }
        return res;
    }

    const std::string kernel_cmd = BuildKernelRunCommandLine(ctx.passthrough_args);
    const bool ran_ok = kernel_run(kernel_cmd.c_str());
    const bool required_patch_failed = bw_has_failed();

    // Always disable and quiesce hooks while TMKernel.dll and engine modules remain mapped.
    res.shutdown_clean = bw_shutdown();
    if (kernel_pinned) {
        ops.free_library(kernel_dll);
    }
    if (res.shutdown_clean) {
        ops.free_library(hook_dll);
    }

    if (required_patch_failed) {
        res.status = RunnerStatus::RequiredPatchFailed;
        res.exit_code = 17;
        res.error_message = "A required compatibility fix failed to activate. Check UtopiaCityBW.log.";
        return res;
    }

    if (!ran_ok) {
        res.status = RunnerStatus::KernelRunFailed;
        res.exit_code = 1;
        res.error_message = "The game could not start (another instance may already be running).";
        return res;
    }

    res.status = RunnerStatus::Ok;
    res.exit_code = 0;
    return res;
}

bool TryDispatchRunnerCli(std::wstring_view cmd_line,
                          int& out_exit_code,
                          bool skip_first_token) {
    const RunnerCliOptions opts = ParseRunnerCommandLine(cmd_line, skip_first_token);
    if (!opts.IsRunnerMode()) {
        return false;
    }

    RunnerLaunchContext ctx{};
    ctx.passthrough_args = opts.passthrough_args;
    const RunnerResult res = RunGameInProcess(opts.ToLaunchMode(), ctx);
    out_exit_code = res.exit_code;
    return true;
}

SpawnRunnerResult SpawnGameRunner(LaunchMode mode,
                                  const SpawnRunnerOptions& opts,
                                  const SpawnProcessFn& custom_spawn) {
    SpawnRunnerResult res{};

    const std::filesystem::path exe_path =
        opts.exe_path.empty() ? GetModuleFilePath(nullptr) : opts.exe_path;
    if (exe_path.empty()) {
        res.win32_error = ERROR_FILE_NOT_FOUND;
        return res;
    }

    std::filesystem::path working_dir = opts.working_dir;
    if (working_dir.empty()) {
        const ResolvedGamePaths paths = ResolveGamePaths(exe_path.parent_path());
        working_dir = paths.bin_dir.empty() ? exe_path.parent_path() : paths.bin_dir;
    }

    res.command_line = BuildRunnerChildCommandLine(exe_path, mode, opts.extra_args);
    res.working_directory = working_dir;

    const SpawnProcessFn spawn = custom_spawn ? custom_spawn : SpawnProcessFn(&DefaultSpawnProcess);
    res.launched = spawn(exe_path, res.command_line, working_dir, res.process_id, res.win32_error);
    return res;
}

SaveAndSpawnResult SaveSettingsAndSpawnRunner(LaunchMode mode,
                                              const Settings& current_settings,
                                              const std::filesystem::path& settings_path,
                                              const SpawnRunnerOptions& spawn_opts,
                                              const SaveSettingsFn& custom_save,
                                              const SpawnProcessFn& custom_spawn) {
    SaveAndSpawnResult out{};
    Settings to_save = current_settings;
    to_save.mode = mode;
    SanitizeSettings(to_save);

    const SaveSettingsFn save_fn = custom_save ? custom_save : SaveSettingsFn(&SaveSettings);
    out.saved = save_fn(settings_path, to_save);
    if (!out.saved) {
        return out;
    }

    out.spawn = SpawnGameRunner(mode, spawn_opts, custom_spawn);
    return out;
}

} // namespace bw
