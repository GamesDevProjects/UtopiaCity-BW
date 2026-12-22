#include "test_harness.h"

#include "common/bw_game_env.h"
#include "common/bw_settings.h"
#include "common/bw_signatures.h"
#include "hook/patch_display_mode.h"
#include "hook/patch_fov.h"
#include "launcher/display_enum.h"
#include "launcher/game_runner.h"
#include "launcher/launcher_i18n.h"
#include "launcher/launcher_state.h"
#include "launcher/news_feed.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace {

std::string GetEnvTrimmed(const char* name) {
    const char* val = std::getenv(name);
    if (!val) {
        return {};
    }
    std::string s(val);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t')) {
        ++start;
    }
    return s.substr(start);
}

std::string ToLowerAscii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

bool IsValidUtf8(std::string_view s) {
    size_t i = 0;
    while (i < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c <= 0x7F) {
            ++i;
        } else if ((c & 0xE0) == 0xC0) {
            if (i + 1 >= s.size() || (static_cast<unsigned char>(s[i + 1]) & 0xC0) != 0x80) {
                return false;
            }
            i += 2;
        } else if ((c & 0xF0) == 0xE0) {
            if (i + 2 >= s.size() ||
                (static_cast<unsigned char>(s[i + 1]) & 0xC0) != 0x80 ||
                (static_cast<unsigned char>(s[i + 2]) & 0xC0) != 0x80) {
                return false;
            }
            i += 3;
        } else if ((c & 0xF8) == 0xF0) {
            if (i + 3 >= s.size() ||
                (static_cast<unsigned char>(s[i + 1]) & 0xC0) != 0x80 ||
                (static_cast<unsigned char>(s[i + 2]) & 0xC0) != 0x80 ||
                (static_cast<unsigned char>(s[i + 3]) & 0xC0) != 0x80) {
                return false;
            }
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

bool ContainsEnDash(std::string_view utf8) {
    for (size_t i = 0; i + 2 < utf8.size(); ++i) {
        if (static_cast<unsigned char>(utf8[i]) == 0xE2 &&
            static_cast<unsigned char>(utf8[i + 1]) == 0x80 &&
            static_cast<unsigned char>(utf8[i + 2]) == 0x93) {
            return true;
        }
    }
    return false;
}

// Fake in-process Win32 runner harness to verify exact load/init/run/shutdown call order and error paths.
struct FakeRunnerEnv {
    static inline FakeRunnerEnv* current = nullptr;

    std::vector<std::string> call_log;
    std::filesystem::path last_cwd;
    std::filesystem::path last_dll_dir;
    std::filesystem::path loaded_hook_path;
    std::filesystem::path loaded_kernel_path;
    int init_mode_received = -999;
    std::string init_settings_received;
    std::string init_log_received;
    std::string kernel_cmd_received;

    bool bin_dir_exists = true;
    bool hook_next_to_exe = true;
    bool set_cwd_ok = true;
    bool load_hook_ok = true;
    bool expose_hook_exports = true;
    bool bw_init_returns = true;
    bool load_kernel_ok = true;
    bool expose_kernel_run = true;
    bool kernel_run_returns = true;
    bool fail_required_patch_on_kernel_load = false;
    bool fail_required_patch_during_run = false;
    bool required_patch_failed_state = false;
    bool bw_shutdown_returns = true;

    static inline HMODULE const kFakeHookHandle = reinterpret_cast<HMODULE>(static_cast<uintptr_t>(0x11110000u));
    static inline HMODULE const kFakeKernelHandle = reinterpret_cast<HMODULE>(static_cast<uintptr_t>(0x22220000u));

    static bool __stdcall FakeBwInit(int mode, const char* settings_utf8, const char* log_utf8) {
        auto* self = current;
        self->call_log.push_back("BW_Initialize");
        self->init_mode_received = mode;
        self->init_settings_received = settings_utf8 ? settings_utf8 : "";
        self->init_log_received = log_utf8 ? log_utf8 : "";
        return self->bw_init_returns;
    }

    static bool __stdcall FakeBwHasFailed() {
        auto* self = current;
        self->call_log.push_back("BW_HasRequiredPatchFailed");
        return self->required_patch_failed_state;
    }

    static bool __stdcall FakeBwShutdown() {
        auto* self = current;
        self->call_log.push_back("BW_ShutdownHooks");
        return self->bw_shutdown_returns;
    }

    static bool __cdecl FakeKernelRun(const char* cmd) {
        auto* self = current;
        self->call_log.push_back("kernel::Run");
        self->kernel_cmd_received = cmd ? cmd : "";
        if (self->fail_required_patch_during_run) {
            self->required_patch_failed_state = true;
        }
        return self->kernel_run_returns;
    }

    bw::RunnerPlatformOps MakeOps() {
        current = this;
        required_patch_failed_state = false;
        bw::RunnerPlatformOps ops{};
        ops.dir_exists = [this](const std::filesystem::path&) {
            return bin_dir_exists;
        };
        ops.file_exists = [this](const std::filesystem::path& p) {
            return hook_next_to_exe && p.filename() == L"UtopiaCityBW.dll";
        };
        ops.set_current_directory = [this](const std::filesystem::path& p) {
            call_log.push_back("SetCurrentDirectory");
            last_cwd = p;
            return set_cwd_ok;
        };
        ops.set_dll_directory = [this](const std::filesystem::path& p) {
            if (!p.empty()) {
                call_log.push_back("SetDllDirectory");
                last_dll_dir = p;
            }
            return true;
        };
        ops.load_library = [this](const std::filesystem::path& p) -> HMODULE {
            const std::wstring name = p.filename().wstring();
            if (name == L"UtopiaCityBW.dll") {
                call_log.push_back("LoadLibrary:UtopiaCityBW.dll");
                loaded_hook_path = p;
                return load_hook_ok ? kFakeHookHandle : nullptr;
            }
            if (name == L"TMKernel.dll") {
                call_log.push_back("LoadLibrary:TMKernel.dll");
                loaded_kernel_path = p;
                if (load_kernel_ok && fail_required_patch_on_kernel_load) {
                    // Simulates TMRtl.dll profile-isolation hook rollback while LoadLibrary still returns a handle.
                    required_patch_failed_state = true;
                }
                return load_kernel_ok ? kFakeKernelHandle : nullptr;
            }
            return nullptr;
        };
        ops.get_proc_address = [this](HMODULE mod, const char* sym) -> FARPROC {
            const std::string_view name(sym ? sym : "");
            if (mod == kFakeHookHandle) {
                if (!expose_hook_exports) {
                    return nullptr;
                }
                if (name == bw::kExportBwInitialize) {
                    return reinterpret_cast<FARPROC>(&FakeBwInit);
                }
                if (name == bw::kExportBwShutdownHooks) {
                    return reinterpret_cast<FARPROC>(&FakeBwShutdown);
                }
                if (name == bw::kExportBwHasRequiredPatchFailed) {
                    return reinterpret_cast<FARPROC>(&FakeBwHasFailed);
                }
            } else if (mod == kFakeKernelHandle) {
                if (expose_kernel_run && name == bw::kExportKernelRun) {
                    return reinterpret_cast<FARPROC>(&FakeKernelRun);
                }
            }
            return nullptr;
        };
        ops.free_library = [this](HMODULE mod) {
            if (mod == kFakeKernelHandle) {
                call_log.push_back("FreeLibrary:TMKernel.dll");
            } else if (mod == kFakeHookHandle) {
                call_log.push_back("FreeLibrary:UtopiaCityBW.dll");
            }
            return true;
        };
        ops.get_last_error = []() -> DWORD {
            return ERROR_MOD_NOT_FOUND;
        };
        return ops;
    }
};

std::vector<bw::LauncherMonitorInfo> MakeTestMonitors(bool dual_monitor) {
    bw::LauncherMonitorInfo primary{};
    primary.index = 0;
    primary.left = 0;
    primary.top = 0;
    primary.width = 2560;
    primary.height = 1440;
    primary.refresh_hz = 144;
    primary.is_primary = true;
    primary.device_name = L"\\\\.\\DISPLAY1";
    primary.friendly_name = "Main OLED";
    primary.resolutions = bw::DeduplicateAndSortResolutions(
        {
            {1280, 720, 60, 32},
            {1920, 1080, 144, 32},
            {2560, 1440, 144, 32}
        },
        2560, 1440, 144, /*include_auto=*/true);

    std::vector<bw::LauncherMonitorInfo> list;
    list.push_back(primary);

    if (dual_monitor) {
        bw::LauncherMonitorInfo secondary{};
        secondary.index = 1;
        secondary.left = 2560;
        secondary.top = 0;
        secondary.width = 1920;
        secondary.height = 1080;
        secondary.refresh_hz = 60;
        secondary.is_primary = false;
        secondary.device_name = L"\\\\.\\DISPLAY2";
        secondary.friendly_name = "Side Display";
        secondary.resolutions = bw::DeduplicateAndSortResolutions(
            {
                {1280, 720, 60, 32},
                {1920, 1080, 60, 32}
            },
            1920, 1080, 60, /*include_auto=*/true);
        list.push_back(secondary);
    }

    return list;
}

} // namespace

// ---------------------------------------------------------------------------
// 1. CLI Parsing & Two-Process Runner Tests (REQ-3)
// ---------------------------------------------------------------------------

BW_TEST(LauncherCliParsingAndKernelCommandLine) {
    {
        const auto opts = bw::ParseRunnerCommandLine(L"");
        BW_EXPECT(opts.action == bw::RunnerCliAction::LaunchGui);
        BW_EXPECT(!opts.IsRunnerMode());
        BW_EXPECT(opts.passthrough_args.empty());
    }
    {
        const auto opts = bw::ParseRunnerCommandLine(L"--run-edition");
        BW_EXPECT(opts.action == bw::RunnerCliAction::RunEdition);
        BW_EXPECT(opts.IsRunnerMode());
        BW_EXPECT(opts.ToLaunchMode() == bw::LaunchMode::Edition);
        BW_EXPECT(opts.passthrough_args.empty());
    }
    {
        const auto opts = bw::ParseRunnerCommandLine(L"  --RUN-ORIGINAL  ");
        BW_EXPECT(opts.action == bw::RunnerCliAction::RunOriginal);
        BW_EXPECT(opts.ToLaunchMode() == bw::LaunchMode::Original);
    }
    {
        // Full GetCommandLineW() style with quoted exe path containing spaces + extra game flags.
        const auto opts = bw::ParseRunnerCommandLine(
            L"\"D:\\Steam Library\\Utopia City\\Bin\\UtopiaCityBW.exe\" --run-edition -locale ru",
            /*skip_first_token=*/true);
        BW_EXPECT(opts.action == bw::RunnerCliAction::RunEdition);
        BW_EXPECT(opts.passthrough_args == "-locale ru");
    }
    {
        // Last runner flag wins when both are supplied.
        const auto opts = bw::ParseRunnerCommandLine(L"--run-edition --run-original");
        BW_EXPECT(opts.action == bw::RunnerCliAction::RunOriginal);
    }

    BW_EXPECT(bw::BuildKernelRunCommandLine("") == " -game TMUtopia");
    BW_EXPECT(bw::BuildKernelRunCommandLine("   ") == " -game TMUtopia");
    BW_EXPECT(bw::BuildKernelRunCommandLine("-locale ru") == "-locale ru -game TMUtopia");
    BW_EXPECT(bw::BuildKernelRunCommandLine("-game CustomMod") == "-game CustomMod -game TMUtopia");

    const std::wstring child_cmd = bw::BuildRunnerChildCommandLine(
        std::filesystem::path(L"D:\\Steam Library\\Utopia City\\Bin\\UtopiaCityBW.exe"),
        bw::LaunchMode::Edition);
    BW_EXPECT(child_cmd == L"\"D:\\Steam Library\\Utopia City\\Bin\\UtopiaCityBW.exe\" --run-edition");

    const std::wstring child_orig = bw::BuildRunnerChildCommandLine(
        std::filesystem::path(L"E:\\UtopiaCity\\Bin\\UtopiaCityBW.exe"),
        bw::LaunchMode::Original,
        L"-locale ru");
    BW_EXPECT(child_orig == L"E:\\UtopiaCity\\Bin\\UtopiaCityBW.exe --run-original -locale ru");
}

BW_TEST(RunnerInProcessLifecycleEditionAndOriginal) {
    // Edition run: exact order SetCwd -> LoadHook -> BW_Initialize -> LoadKernel -> kernel::Run -> Shutdown -> FreeKernel -> FreeHook.
    {
        FakeRunnerEnv env;
        auto ops = env.MakeOps();

        bw::RunnerLaunchContext ctx{};
        ctx.exe_dir = std::filesystem::path(L"E:\\Games\\Utopia City\\Bin");
        const bw::RunnerResult res = bw::RunGameInProcess(bw::LaunchMode::Edition, ctx, &ops);

        BW_EXPECT(res.Succeeded());
        BW_EXPECT(res.status == bw::RunnerStatus::Ok);
        BW_EXPECT(res.exit_code == 0);
        BW_EXPECT(res.shutdown_clean);
        BW_EXPECT(env.last_cwd == std::filesystem::path(L"E:\\Games\\Utopia City\\Bin"));
        BW_EXPECT(env.init_mode_received == bw::kLaunchModeEdition);
        BW_EXPECT(env.kernel_cmd_received == " -game TMUtopia");

        const std::vector<std::string> expected = {
            "SetCurrentDirectory",
            "SetDllDirectory",
            "LoadLibrary:UtopiaCityBW.dll",
            "BW_Initialize",
            "LoadLibrary:TMKernel.dll",
            "BW_HasRequiredPatchFailed",
            "kernel::Run",
            "BW_HasRequiredPatchFailed",
            "BW_ShutdownHooks",
            "FreeLibrary:TMKernel.dll",
            "FreeLibrary:UtopiaCityBW.dll"
        };
        BW_EXPECT(env.call_log == expected);
    }

    // Original run with passthrough args and incomplete teardown pin safety (must NOT FreeLibrary hook DLL).
    {
        FakeRunnerEnv env;
        env.bw_shutdown_returns = false;
        auto ops = env.MakeOps();

        bw::RunnerLaunchContext ctx{};
        ctx.exe_dir = std::filesystem::path(L"E:\\Games\\Utopia City\\Bin");
        ctx.passthrough_args = "-locale ru";
        const bw::RunnerResult res = bw::RunGameInProcess(bw::LaunchMode::Original, ctx, &ops);

        BW_EXPECT(res.Succeeded());
        BW_EXPECT(!res.shutdown_clean);
        BW_EXPECT(env.init_mode_received == bw::kLaunchModeOriginal);
        BW_EXPECT(env.kernel_cmd_received == "-locale ru -game TMUtopia");
        BW_EXPECT(std::find(env.call_log.begin(), env.call_log.end(), "FreeLibrary:TMKernel.dll") !=
                  env.call_log.end());
        BW_EXPECT(std::find(env.call_log.begin(), env.call_log.end(), "FreeLibrary:UtopiaCityBW.dll") ==
                  env.call_log.end());
    }

    // Failure path: BW_Initialize returns false -> never loads TMKernel.dll.
    {
        FakeRunnerEnv env;
        env.bw_init_returns = false;
        auto ops = env.MakeOps();

        bw::RunnerLaunchContext ctx{};
        ctx.exe_dir = std::filesystem::path(L"E:\\Games\\Utopia City\\Bin");
        const bw::RunnerResult res = bw::RunGameInProcess(bw::LaunchMode::Edition, ctx, &ops);

        BW_EXPECT(!res.Succeeded());
        BW_EXPECT(res.status == bw::RunnerStatus::HookInitFailed);
        BW_EXPECT(res.exit_code != 0);
        BW_EXPECT(std::find(env.call_log.begin(), env.call_log.end(), "LoadLibrary:TMKernel.dll") ==
                  env.call_log.end());
    }

    // Failure path: required patch fails during LoadLibrary(TMKernel.dll) (e.g. TMRtl profile hook)
    // -> MUST abort BEFORE kernel::Run is ever called, and tear down cleanly.
    {
        FakeRunnerEnv env;
        env.fail_required_patch_on_kernel_load = true;
        auto ops = env.MakeOps();

        bw::RunnerLaunchContext ctx{};
        ctx.exe_dir = std::filesystem::path(L"E:\\Games\\Utopia City\\Bin");
        const bw::RunnerResult res = bw::RunGameInProcess(bw::LaunchMode::Edition, ctx, &ops);

        BW_EXPECT(!res.Succeeded());
        BW_EXPECT(res.status == bw::RunnerStatus::RequiredPatchFailed);
        BW_EXPECT(res.exit_code != 0);
        BW_EXPECT(res.shutdown_clean);
        BW_EXPECT(std::find(env.call_log.begin(), env.call_log.end(), "kernel::Run") ==
                  env.call_log.end());

        const std::vector<std::string> expected = {
            "SetCurrentDirectory",
            "SetDllDirectory",
            "LoadLibrary:UtopiaCityBW.dll",
            "BW_Initialize",
            "LoadLibrary:TMKernel.dll",
            "BW_HasRequiredPatchFailed",
            "BW_ShutdownHooks",
            "FreeLibrary:TMKernel.dll",
            "FreeLibrary:UtopiaCityBW.dll"
        };
        BW_EXPECT(env.call_log == expected);
    }

    // Failure path: required patch failure reported later during kernel::Run -> non-zero exit code.
    {
        FakeRunnerEnv env;
        env.fail_required_patch_during_run = true;
        auto ops = env.MakeOps();

        bw::RunnerLaunchContext ctx{};
        ctx.exe_dir = std::filesystem::path(L"E:\\Games\\Utopia City\\Bin");
        const bw::RunnerResult res = bw::RunGameInProcess(bw::LaunchMode::Edition, ctx, &ops);

        BW_EXPECT(!res.Succeeded());
        BW_EXPECT(res.status == bw::RunnerStatus::RequiredPatchFailed);
        BW_EXPECT(res.exit_code != 0);
        BW_EXPECT(std::find(env.call_log.begin(), env.call_log.end(), "kernel::Run") !=
                  env.call_log.end());
    }
}

BW_TEST(SpawnGameRunnerBuildsDetachedChildWithBinWorkingDir) {
    std::filesystem::path captured_app;
    std::wstring captured_cmd;
    std::filesystem::path captured_cwd;

    bw::SpawnRunnerOptions opts{};
    opts.exe_path = std::filesystem::path(L"D:\\Steam Library\\Utopia City\\Bin\\UtopiaCityBW.exe");

    const bw::SpawnRunnerResult res = bw::SpawnGameRunner(
        bw::LaunchMode::Original,
        opts,
        [&](const std::filesystem::path& app,
            const std::wstring& cmd,
            const std::filesystem::path& cwd,
            DWORD& out_pid,
            DWORD& out_err) {
            captured_app = app;
            captured_cmd = cmd;
            captured_cwd = cwd;
            out_pid = 4242;
            out_err = 0;
            return true;
        });

    BW_EXPECT(res.launched);
    BW_EXPECT(res.process_id == 4242);
    BW_EXPECT(captured_app == opts.exe_path);
    BW_EXPECT(captured_cwd == std::filesystem::path(L"D:\\Steam Library\\Utopia City\\Bin"));
    BW_EXPECT(captured_cmd == L"\"D:\\Steam Library\\Utopia City\\Bin\\UtopiaCityBW.exe\" --run-original");
}

// ---------------------------------------------------------------------------
// 2. EN/RU Auto-Language Detection & Zero-Em-Dash / Zero-Jargon Copy Checks
// ---------------------------------------------------------------------------

BW_TEST(AutoLanguageDetectionFromEditionAndDualDepots) {
    BW_EXPECT(bw::DetectUiLanguage(bw::GameEdition::SteamEn2006) == bw::UiLanguage::En);
    BW_EXPECT(bw::DetectUiLanguage(bw::GameEdition::SteamRu2005) == bw::UiLanguage::Ru);
    BW_EXPECT(bw::DetectUiLanguage(bw::GameEdition::Unknown) == bw::UiLanguage::En);
    BW_EXPECT(bw::ToIsoCode(bw::UiLanguage::En) == "en");
    BW_EXPECT(bw::ToIsoCode(bw::UiLanguage::Ru) == "ru");

    const std::string en_dir = GetEnvTrimmed("BW_STEAM_EN_BIN");
    if (!en_dir.empty()) {
        BW_EXPECT(bw::DetectUiLanguageForBinDir(std::filesystem::path(en_dir)) == bw::UiLanguage::En);
    }
    const std::string ru_dir = GetEnvTrimmed("BW_STEAM_RU_BIN");
    if (!ru_dir.empty()) {
        BW_EXPECT(bw::DetectUiLanguageForBinDir(std::filesystem::path(ru_dir)) == bw::UiLanguage::Ru);
    }
}

BW_TEST(AllUiStringsZeroEmDashZeroJargonValidUtf8) {
    BW_EXPECT(bw::ContainsEmDash("hello \xE2\x80\x94 world"));
    BW_EXPECT(!bw::ContainsEmDash("hello - world"));

    constexpr std::array<std::string_view, 18> kForbiddenJargon = {
        "vf-01", "vf-02", "vf-04", "vf-05", "qa-03",
        "wasapi", "qpc", "directsound", "winmm", "minhook",
        "imgui", "dx11", "d3d9", "vfs", "cvar", "aob", "xinput", "hwnd"
    };

    for (bw::UiLanguage lang : {bw::UiLanguage::En, bw::UiLanguage::Ru}) {
        const auto& table = bw::GetUiStrings(lang);
        const auto all_strings = bw::CollectAllUiStrings(table);
        BW_EXPECT(all_strings.size() >= 80);

        for (std::string_view sv : all_strings) {
            BW_EXPECT_MSG(!sv.empty(), "Visible UI string must not be empty");
            BW_EXPECT_MSG(IsValidUtf8(sv), std::string("Invalid UTF-8 string: ") + std::string(sv));
            BW_EXPECT_MSG(!bw::ContainsEmDash(sv),
                          std::string("Forbidden U+2014 em dash in UI string: ") + std::string(sv));
            BW_EXPECT_MSG(!ContainsEnDash(sv),
                          std::string("Unexpected U+2013 en dash in UI string: ") + std::string(sv));

            const std::string lower = ToLowerAscii(sv);
            for (std::string_view jargon : kForbiddenJargon) {
                BW_EXPECT_MSG(lower.find(jargon) == std::string::npos,
                              std::string("Forbidden jargon '") + std::string(jargon) +
                                  "' in UI string: " + std::string(sv));
            }
        }
    }

    for (const auto& link : bw::kCanonicalAboutLinks) {
        BW_EXPECT_MSG(bw::IsValidHttpsUrl(link.url),
                      std::string("About link must be valid https:// URL: ") + link.url);
    }
}

// ---------------------------------------------------------------------------
// 3. Resolution Deduplication (up to 8192px) & Monitor Enumeration
// ---------------------------------------------------------------------------

BW_TEST(ResolutionDedupExact8KAndCustomPreservation) {
    const std::vector<bw::RawResolutionEntry> raw = {
        {320, 240, 60, 32},
        {640, 480, 60, 16},
        {1920, 1080, 60, 32},
        {1920, 1080, 144, 32},
        {1920, 1080, 120, 32},
        {2560, 1440, 165, 32},
        {3440, 1440, 144, 32},
        {7680, 4320, 60, 32},
        {8192, 8192, 60, 32},
        {8193, 4320, 60, 32},
        {1280, 720, 60, 32}
    };

    const auto opts = bw::DeduplicateAndSortResolutions(raw, 2560, 1440, 165, /*include_auto=*/true);
    BW_EXPECT(opts.size() == 7); // Auto + 1280x720, 1920x1080, 2560x1440, 3440x1440, 7680x4320, 8192x8192
    BW_EXPECT(opts[0].IsAuto());
    BW_EXPECT(opts[1] == (bw::ResolutionOption{1280, 720, 60}));
    BW_EXPECT(opts[2] == (bw::ResolutionOption{1920, 1080, 144}));
    BW_EXPECT(opts[3] == (bw::ResolutionOption{2560, 1440, 165}));
    BW_EXPECT(opts[4] == (bw::ResolutionOption{3440, 1440, 144}));
    BW_EXPECT(opts[5] == (bw::ResolutionOption{7680, 4320, 60}));
    BW_EXPECT(opts[6] == (bw::ResolutionOption{8192, 8192, 60}));

    // Custom INI resolution not in driver list is inserted cleanly in sorted order.
    const auto with_custom = bw::BuildSelectableResolutions(opts, 1680, 1050);
    BW_EXPECT(with_custom.size() == 8);
    BW_EXPECT(bw::FindResolutionIndex(with_custom, 1680, 1050) == 2);

    // Primary-first deterministic monitor ordering.
    bw::LauncherMonitorInfo m_right{};
    m_right.left = 1920;
    m_right.top = 0;
    m_right.is_primary = false;
    m_right.device_name = L"\\\\.\\DISPLAY2";

    bw::LauncherMonitorInfo m_left{};
    m_left.left = -1920;
    m_left.top = 0;
    m_left.is_primary = false;
    m_left.device_name = L"\\\\.\\DISPLAY3";

    bw::LauncherMonitorInfo m_primary{};
    m_primary.left = 0;
    m_primary.top = 0;
    m_primary.is_primary = true;
    m_primary.device_name = L"\\\\.\\DISPLAY1";

    const auto sorted = bw::SortMonitorsPrimaryFirst({m_right, m_left, m_primary});
    BW_EXPECT(sorted.size() == 3);
    BW_EXPECT(sorted[0].is_primary && sorted[0].index == 0);
    BW_EXPECT(sorted[1].left == -1920 && sorted[1].index == 1);
    BW_EXPECT(sorted[2].left == 1920 && sorted[2].index == 2);

    // Monitor name sanitization strips em dashes and control characters.
    const std::string sanitized = bw::SanitizeMonitorName("Dell \xE2\x80\x94 OLED\r\n");
    BW_EXPECT(!bw::ContainsEmDash(sanitized));
    BW_EXPECT(sanitized == "Dell - OLED");

    // Live system monitor enumeration always returns at least one valid monitor.
    const auto live_monitors = bw::EnumerateSystemMonitors();
    BW_EXPECT(!live_monitors.empty());
    BW_EXPECT(live_monitors[0].is_primary);
    BW_EXPECT(!live_monitors[0].resolutions.empty());
}

// ---------------------------------------------------------------------------
// 4. Live Hor+ FOV Preview Helper (REQ-8)
// ---------------------------------------------------------------------------

BW_TEST(LauncherHorPlusPreviewReadout) {
    // 4:3 stays at exact base FOV.
    const float fov_4_3 = bw::ComputePreviewHorPlusFov(72.0f, 1280, 960, true);
    BW_EXPECT(std::fabs(fov_4_3 - 72.0f) < 0.05f);

    // 16:9 widens 72 deg -> ~88.18 deg.
    const float fov_16_9 = bw::ComputePreviewHorPlusFov(72.0f, 1920, 1080, true);
    BW_EXPECT(std::fabs(fov_16_9 - 88.18f) < 0.05f);

    // 3440x1440 (43:18 ultrawide) widens 72 deg -> ~104.93 deg.
    const float fov_uw = bw::ComputePreviewHorPlusFov(72.0f, 3440, 1440, true);
    BW_EXPECT(std::fabs(fov_uw - 104.93f) < 0.05f);

    // Exact mathematical parity with runtime hook ComputeHorPlusFov across aspect ratios.
    const std::pair<int, int> kAspects[] = {
        {1280, 960}, {1680, 1050}, {1920, 1080}, {2560, 1440}, {3440, 1440}, {5120, 1440}
    };
    for (const auto& [w, h] : kAspects) {
        const float aspect = bw::ComputeAspectRatio(w, h);
        const float hook_fov = bw::ComputeHorPlusFov(72.0f, aspect, true);
        const float preview_fov = bw::ComputePreviewHorPlusFov(72.0f, w, h, true);
        BW_EXPECT(std::fabs(hook_fov - preview_fov) < 1e-4f);
    }

    // Auto FOV off preserves exact base angle without widescreen expansion.
    const float fov_off = bw::ComputePreviewHorPlusFov(72.0f, 1920, 1080, false);
    BW_EXPECT(std::fabs(fov_off - 72.0f) < 0.01f);

    // Clamping [60, 110].
    BW_EXPECT(std::fabs(bw::ComputePreviewHorPlusFov(40.0f, 1280, 960, true) - 60.0f) < 0.01f);
    BW_EXPECT(std::fabs(bw::ComputePreviewHorPlusFov(130.0f, 1280, 960, true) - 110.0f) < 0.01f);

    // Readout formatting matches REQ-8 & zero em dash rule.
    bw::Settings s{};
    BW_EXPECT(s.auto_fov == true);
    BW_EXPECT(std::fabs(s.base_fov - 72.0f) < 0.01f);
    const auto monitors = MakeTestMonitors(false); // 2560x1440 (16:9)
    const auto preview_on = bw::ComputeLauncherFovPreview(s, monitors);
    const std::string readout_on = bw::FormatFovReadout(preview_on);
    BW_EXPECT(readout_on == "72\xC2\xB0 \xE2\x86\x92 88\xC2\xB0");
    BW_EXPECT(!bw::ContainsEmDash(readout_on));

    s.auto_fov = false;
    const auto preview_off = bw::ComputeLauncherFovPreview(s, monitors);
    BW_EXPECT(bw::FormatFovReadout(preview_off) == "72\xC2\xB0");

    // Windowed + Auto resolution parity with patch_display_mode::ComputeWindowLayout:
    // 1920x1080 monitor with 1920x1040 work area and 16x39 window chrome -> 1904x1001 client area (~92 deg).
    {
        bw::LauncherMonitorInfo mon{};
        mon.index = 0;
        mon.width = 1920;
        mon.height = 1080;
        mon.work_width = 1920;
        mon.work_height = 1040;
        mon.window_chrome_w = 16;
        mon.window_chrome_h = 39;
        mon.is_primary = true;
        mon.resolutions = bw::DeduplicateAndSortResolutions(
            {{1920, 1080, 60, 32}}, 1920, 1080, 60, /*include_auto=*/true);

        bw::MonitorDescriptor runtime_mon{};
        runtime_mon.monitor_rect = bw::DisplayRect{0, 0, 1920, 1080};
        runtime_mon.work_rect = bw::DisplayRect{0, 0, 1920, 1040};
        runtime_mon.is_primary = true;

        bw::Settings windowed_auto{};
        windowed_auto.display = bw::DisplayMode::Windowed;
        windowed_auto.resolution_width = 0;
        windowed_auto.resolution_height = 0;
        windowed_auto.auto_fov = true;
        windowed_auto.base_fov = 72.0f;

        const bw::WindowLayout runtime_layout = bw::ComputeWindowLayout(
            bw::DisplayMode::Windowed, 0, 0, runtime_mon, 16, 39);
        const bw::HorPlusPreview preview_win = bw::ComputeLauncherFovPreview(windowed_auto, {mon});

        BW_EXPECT(preview_win.width == runtime_layout.client_width);
        BW_EXPECT(preview_win.height == runtime_layout.client_height);
        BW_EXPECT(preview_win.width == 1904);
        BW_EXPECT(preview_win.height == 1001);

        const float runtime_fov = bw::ComputeHorPlusFov(
            72.0f, bw::ComputeAspectRatio(runtime_layout.client_width, runtime_layout.client_height), true);
        BW_EXPECT(std::fabs(preview_win.effective_fov_deg - runtime_fov) < 1e-4f);
        BW_EXPECT(bw::FormatFovReadout(preview_win) == "72\xC2\xB0 \xE2\x86\x92 92\xC2\xB0");

        // Borderless + Auto on the same monitor still uses full 1920x1080 -> 88 deg.
        bw::Settings borderless_auto = windowed_auto;
        borderless_auto.display = bw::DisplayMode::Borderless;
        const bw::HorPlusPreview preview_bl = bw::ComputeLauncherFovPreview(borderless_auto, {mon});
        BW_EXPECT(preview_bl.width == 1920 && preview_bl.height == 1080);
        BW_EXPECT(bw::FormatFovReadout(preview_bl) == "72\xC2\xB0 \xE2\x86\x92 88\xC2\xB0");

        // Explicit 1920x1080 in Windowed mode uses exact requested client size -> 88 deg.
        bw::Settings windowed_explicit = windowed_auto;
        windowed_explicit.resolution_width = 1920;
        windowed_explicit.resolution_height = 1080;
        const bw::HorPlusPreview preview_exp = bw::ComputeLauncherFovPreview(windowed_explicit, {mon});
        BW_EXPECT(preview_exp.width == 1920 && preview_exp.height == 1080);
        BW_EXPECT(bw::FormatFovReadout(preview_exp) == "72\xC2\xB0 \xE2\x86\x92 88\xC2\xB0");

        // Resolution row label stays consistent with effective Windowed + Auto client dimensions.
        bw::LauncherState st(windowed_auto, bw::GameEdition::SteamEn2006, {mon});
        BW_EXPECT(st.FormatRowValue(bw::SettingsRowId::Resolution) == "Auto (1904 \xC3\x97 1001)");
    }

    // DPI virtualization parity (e.g. 200% Windows scaling on a 4K panel):
    // Physical EnumDisplaySettingsW = 3840x2160, logical rcMonitor = 1920x1080,
    // logical rcWork = 1920x1040, chrome = 16x39.
    // Auto Windowed MUST keep raw rcWork - chrome = 1904x1001 (~92 deg) matching patch_display_mode.cpp,
    // while 3840x2160 remains available in the explicit selectable resolution list.
    {
        const bw::MonitorRectMetrics rc_mon{0, 0, 1920, 1080};
        const bw::MonitorRectMetrics rc_work{0, 0, 1920, 1040};
        const bw::LauncherMonitorInfo dpi_mon = bw::BuildMonitorInfoFromMetrics(
            rc_mon,
            rc_work,
            /*physical_width=*/3840,
            /*physical_height=*/2160,
            /*refresh_hz=*/60,
            /*chrome_w=*/16,
            /*chrome_h=*/39,
            /*is_primary=*/true,
            L"\\\\.\\DISPLAY1",
            "4K Display",
            {{1920, 1080, 60, 32}, {3840, 2160, 60, 32}});

        BW_EXPECT(dpi_mon.width == 1920 && dpi_mon.height == 1080);
        BW_EXPECT(dpi_mon.work_width == 1920 && dpi_mon.work_height == 1040);
        BW_EXPECT(bw::FindResolutionIndex(dpi_mon.resolutions, 3840, 2160) > 0);

        bw::MonitorDescriptor runtime_mon{};
        runtime_mon.monitor_rect = bw::DisplayRect{0, 0, 1920, 1080};
        runtime_mon.work_rect = bw::DisplayRect{0, 0, 1920, 1040};
        runtime_mon.is_primary = true;

        bw::Settings win_auto{};
        win_auto.display = bw::DisplayMode::Windowed;
        win_auto.resolution_width = 0;
        win_auto.resolution_height = 0;
        win_auto.auto_fov = true;
        win_auto.base_fov = 72.0f;

        const bw::WindowLayout runtime_win = bw::ComputeWindowLayout(
            bw::DisplayMode::Windowed, 0, 0, runtime_mon, 16, 39);
        const bw::HorPlusPreview preview_win = bw::ComputeLauncherFovPreview(win_auto, {dpi_mon});
        BW_EXPECT(preview_win.width == runtime_win.client_width && preview_win.width == 1904);
        BW_EXPECT(preview_win.height == runtime_win.client_height && preview_win.height == 1001);
        BW_EXPECT(bw::FormatFovReadout(preview_win) == "72\xC2\xB0 \xE2\x86\x92 92\xC2\xB0");

        bw::Settings bl_auto = win_auto;
        bl_auto.display = bw::DisplayMode::Borderless;
        const bw::WindowLayout runtime_bl = bw::ComputeWindowLayout(
            bw::DisplayMode::Borderless, 0, 0, runtime_mon, 16, 39);
        const bw::HorPlusPreview preview_bl = bw::ComputeLauncherFovPreview(bl_auto, {dpi_mon});
        BW_EXPECT(preview_bl.width == runtime_bl.client_width && preview_bl.width == 1920);
        BW_EXPECT(preview_bl.height == runtime_bl.client_height && preview_bl.height == 1080);
        BW_EXPECT(bw::FormatFovReadout(preview_bl) == "72\xC2\xB0 \xE2\x86\x92 88\xC2\xB0");

        bw::LauncherState st(win_auto, bw::GameEdition::SteamEn2006, {dpi_mon});
        BW_EXPECT(st.FormatRowValue(bw::SettingsRowId::Resolution) == "Auto (1904 \xC3\x97 1001)");
    }
}

// ---------------------------------------------------------------------------
// 5. Gamepad + Keyboard Input & 4-Screen Launcher Navigation State Machine
// ---------------------------------------------------------------------------

BW_TEST(GamepadPollerDeadzoneRepeatAndEdgeButtons) {
    bw::GamepadInputPoller poller;

    // Inside deadzone -> no events.
    bw::GamepadSnapshot snap{};
    snap.connected = true;
    snap.thumb_ly = 10000;
    BW_EXPECT(poller.ProcessSnapshot(snap, 100).empty());

    // Push stick up -> fires immediately (repeat_count = 0).
    snap.thumb_ly = 25000;
    auto ev = poller.ProcessSnapshot(snap, 200);
    BW_EXPECT(ev.size() == 1);
    BW_EXPECT(ev[0].action == bw::NavAction::Up && ev[0].repeat_count == 0);

    // Before 340 ms initial repeat delay -> no repeat.
    BW_EXPECT(poller.ProcessSnapshot(snap, 500).empty());

    // At 540 ms (>= 200 + 340) -> repeat 1.
    ev = poller.ProcessSnapshot(snap, 540);
    BW_EXPECT(ev.size() == 1);
    BW_EXPECT(ev[0].action == bw::NavAction::Up && ev[0].repeat_count == 1);

    // At 680 ms (>= 540 + 140) -> repeat 2.
    ev = poller.ProcessSnapshot(snap, 680);
    BW_EXPECT(ev.size() == 1);
    BW_EXPECT(ev[0].action == bw::NavAction::Up && ev[0].repeat_count == 2);

    // Edge-triggered face & shoulder buttons: fire once on press, not while held.
    snap.thumb_ly = 0;
    snap.buttons = bw::kGamepadButtonA | bw::kGamepadRightShoulder;
    ev = poller.ProcessSnapshot(snap, 700);
    BW_EXPECT(ev.size() == 2);
    BW_EXPECT(ev[0].action == bw::NavAction::Confirm);
    BW_EXPECT(ev[1].action == bw::NavAction::TabNext);
    BW_EXPECT(poller.ProcessSnapshot(snap, 900).empty());

    // Release and disconnect resets cleanly.
    snap.connected = false;
    BW_EXPECT(poller.ProcessSnapshot(snap, 950).empty());
}

BW_TEST(KeyboardMappingAndLauncherNavigationStateMachine) {
    // Keyboard mapping checks.
    BW_EXPECT(bw::MapVirtualKeyToNavAction(VK_UP, bw::LauncherScreen::Hub) == bw::NavAction::Up);
    BW_EXPECT(bw::MapVirtualKeyToNavAction('Y', bw::LauncherScreen::Hub) == bw::NavAction::News);
    BW_EXPECT(bw::MapVirtualKeyToNavAction('Y', bw::LauncherScreen::Settings) == bw::NavAction::None);
    BW_EXPECT(bw::MapVirtualKeyToNavAction('Q', bw::LauncherScreen::Settings) == bw::NavAction::TabPrev);
    BW_EXPECT(bw::MapVirtualKeyToNavAction('E', bw::LauncherScreen::Settings) == bw::NavAction::TabNext);
    BW_EXPECT(bw::MapVirtualKeyToNavAction('R', bw::LauncherScreen::Settings) == bw::NavAction::Reset);
    BW_EXPECT(bw::MapVirtualKeyToNavAction('R', bw::LauncherScreen::News) == bw::NavAction::Reset);

    // Single-monitor state: Monitor row MUST be hidden.
    {
        bw::LauncherState single(bw::Settings{}, bw::GameEdition::SteamRu2005, MakeTestMonitors(false));
        BW_EXPECT(single.Language() == bw::UiLanguage::Ru);
        BW_EXPECT(single.Screen() == bw::LauncherScreen::Hub);
        BW_EXPECT(single.HubFocus() == static_cast<int>(bw::HubItem::PlayEdition));

        const auto disp_rows = single.GetRowsForTab(bw::SettingsTab::Display);
        BW_EXPECT(std::find(disp_rows.begin(), disp_rows.end(), bw::SettingsRowId::Monitor) ==
                  disp_rows.end());
        BW_EXPECT(disp_rows.size() == 6);
    }

    // Dual-monitor state: full 4-screen & 4-tab navigation verification.
    bw::LauncherState state(bw::Settings{}, bw::GameEdition::SteamEn2006, MakeTestMonitors(true));
    BW_EXPECT(state.Language() == bw::UiLanguage::En);
    BW_EXPECT(state.HubFocus() == static_cast<int>(bw::HubItem::PlayEdition));

    // Confirm default focus -> LaunchGame Edition.
    auto cmd = state.ApplyAction(bw::NavAction::Confirm);
    BW_EXPECT(cmd.kind == bw::LauncherCommandKind::LaunchGame);
    BW_EXPECT(cmd.launch_mode == bw::LaunchMode::Edition);

    // Down -> PlayOriginal -> Confirm -> LaunchGame Original.
    state.ApplyAction(bw::NavAction::Down);
    BW_EXPECT(state.HubFocus() == static_cast<int>(bw::HubItem::PlayOriginal));
    cmd = state.ApplyAction(bw::NavAction::Confirm);
    BW_EXPECT(cmd.kind == bw::LauncherCommandKind::LaunchGame);
    BW_EXPECT(cmd.launch_mode == bw::LaunchMode::Original);

    // Navigate to About (Up twice), enter About, cycle link, confirm opens valid https URL, Back restores focus.
    state.ApplyAction(bw::NavAction::Up);
    state.ApplyAction(bw::NavAction::Up);
    BW_EXPECT(state.HubFocus() == static_cast<int>(bw::HubItem::About));
    state.ApplyAction(bw::NavAction::Confirm);
    BW_EXPECT(state.Screen() == bw::LauncherScreen::About);
    state.ApplyAction(bw::NavAction::Right);
    BW_EXPECT(state.AboutLinkFocus() == 1);
    cmd = state.ApplyAction(bw::NavAction::Confirm);
    BW_EXPECT(cmd.kind == bw::LauncherCommandKind::OpenUrl);
    BW_EXPECT(cmd.url == bw::kCanonicalAboutLinks[1].url);
    state.ApplyAction(bw::NavAction::Back);
    BW_EXPECT(state.Screen() == bw::LauncherScreen::Hub);
    BW_EXPECT(state.HubFocus() == static_cast<int>(bw::HubItem::About));

    // Navigate to Settings (Up wraps to Exit, Up again -> Settings).
    state.ApplyAction(bw::NavAction::Up);
    BW_EXPECT(state.HubFocus() == static_cast<int>(bw::HubItem::Exit));
    state.ApplyAction(bw::NavAction::Up);
    BW_EXPECT(state.HubFocus() == static_cast<int>(bw::HubItem::Settings));
    state.ApplyAction(bw::NavAction::Confirm);
    BW_EXPECT(state.Screen() == bw::LauncherScreen::Settings);
    BW_EXPECT(state.ActiveSettingsTab() == bw::SettingsTab::Display);

    // Dual-monitor Display tab includes Monitor row (7 rows total).
    const auto dual_disp_rows = state.GetRowsForTab(bw::SettingsTab::Display);
    BW_EXPECT(dual_disp_rows.size() == 7);
    BW_EXPECT(dual_disp_rows[2] == bw::SettingsRowId::Monitor);

    // Cycle DisplayMode (Borderless -> Windowed -> Fullscreen -> Borderless).
    BW_EXPECT(state.CurrentSettings().display == bw::DisplayMode::Borderless);
    cmd = state.ApplyAction(bw::NavAction::Right);
    BW_EXPECT(cmd.kind == bw::LauncherCommandKind::SettingsChanged);
    BW_EXPECT(state.CurrentSettings().display == bw::DisplayMode::Windowed);
    state.ApplyAction(bw::NavAction::Right);
    BW_EXPECT(state.CurrentSettings().display == bw::DisplayMode::Fullscreen);

    // Move to BaseFov row (index 6) and adjust slider.
    state.SetSettingsRowFocus(6);
    BW_EXPECT(state.FocusedSettingsRowId() == bw::SettingsRowId::BaseFov);
    state.ApplyAction(bw::NavAction::Right);
    BW_EXPECT(std::fabs(state.CurrentSettings().base_fov - 73.0f) < 0.01f);

    // Switch tabs via TabNext: Display -> Audio -> Controls -> Game -> Display.
    state.ApplyAction(bw::NavAction::TabNext);
    BW_EXPECT(state.ActiveSettingsTab() == bw::SettingsTab::Audio);
    BW_EXPECT(state.SettingsRowFocus() == 0);
    state.ApplyAction(bw::NavAction::Right); // BackgroundMute -> Muted
    BW_EXPECT(state.CurrentSettings().audio_mode == bw::AudioMode::Muted);

    state.ApplyAction(bw::NavAction::TabNext);
    BW_EXPECT(state.ActiveSettingsTab() == bw::SettingsTab::Controls);
    state.ApplyAction(bw::NavAction::Right); // mouse_sensitivity 1.0 -> 1.1
    BW_EXPECT(std::fabs(state.CurrentSettings().mouse_sensitivity - 1.1f) < 0.01f);

    state.ApplyAction(bw::NavAction::TabNext);
    BW_EXPECT(state.ActiveSettingsTab() == bw::SettingsTab::Game);
    state.ApplyAction(bw::NavAction::Confirm); // skip_intro true -> false
    BW_EXPECT(!state.CurrentSettings().skip_intro);

    state.ApplyAction(bw::NavAction::TabNext);
    BW_EXPECT(state.ActiveSettingsTab() == bw::SettingsTab::Display);

    // Reset restores defaults cleanly (Auto Hor+ On, Base FOV 72, Borderless, 120 FPS, etc.).
    cmd = state.ApplyAction(bw::NavAction::Reset);
    BW_EXPECT(cmd.kind == bw::LauncherCommandKind::SettingsReset);
    BW_EXPECT(state.CurrentSettings().display == bw::DisplayMode::Borderless);
    BW_EXPECT(state.CurrentSettings().auto_fov == true);
    BW_EXPECT(std::fabs(state.CurrentSettings().base_fov - 72.0f) < 0.01f);
    BW_EXPECT(state.CurrentSettings().audio_mode == bw::AudioMode::BackgroundMute);
    BW_EXPECT(state.CurrentSettings().skip_intro == true);

    // Back returns to Hub on Settings item.
    state.ApplyAction(bw::NavAction::Back);
    BW_EXPECT(state.Screen() == bw::LauncherScreen::Hub);
    BW_EXPECT(state.HubFocus() == static_cast<int>(bw::HubItem::Settings));

    // News screen: empty feed does nothing on [Y]; populated feed opens and navigates both sections.
    bw::FilteredFeed empty_feed{};
    state.ApplyAction(bw::NavAction::News, &empty_feed);
    BW_EXPECT(state.Screen() == bw::LauncherScreen::Hub);

    bw::FilteredFeed feed{};
    feed.news.push_back(bw::NewsItem{
        "n1", "2026-12-22", "Update", "Notes", "https://basov.link/news1", "en", "New"
    });
    feed.releases.push_back(bw::ReleaseItem{
        "r1", "Utopia City: Basov Works", "Launcher", "https://github.com/GamesDevProjects/UtopiaCity-BW", "en", "Release"
    });

    state.ApplyAction(bw::NavAction::News, &feed);
    BW_EXPECT(state.Screen() == bw::LauncherScreen::News);
    BW_EXPECT(state.NewsFocus() == 0);

    cmd = state.ApplyAction(bw::NavAction::Confirm, &feed);
    BW_EXPECT(cmd.kind == bw::LauncherCommandKind::OpenUrl);
    BW_EXPECT(cmd.url == "https://basov.link/news1");

    state.ApplyAction(bw::NavAction::Down, &feed);
    BW_EXPECT(state.NewsFocus() == 1);
    cmd = state.ApplyAction(bw::NavAction::Confirm, &feed);
    BW_EXPECT(cmd.kind == bw::LauncherCommandKind::OpenUrl);
    BW_EXPECT(cmd.url == "https://github.com/GamesDevProjects/UtopiaCity-BW");

    cmd = state.ApplyAction(bw::NavAction::Reset, &feed);
    BW_EXPECT(cmd.kind == bw::LauncherCommandKind::RefreshNews);

    state.ApplyAction(bw::NavAction::Back, &feed);
    BW_EXPECT(state.Screen() == bw::LauncherScreen::Hub);
}
