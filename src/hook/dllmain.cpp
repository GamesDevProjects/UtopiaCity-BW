#include "common/bw_logger.h"
#include "common/bw_settings.h"
#include "hook/hook_manager.h"
#include "hook/patch_ai_los.h"
#include "hook/patch_audio_focus.h"
#include "hook/patch_audio_gain.h"
#include "hook/patch_boot_stability.h"
#include "hook/patch_briefing_protect.h"
#include "hook/patch_cafe_eggs.h"
#include "hook/patch_crouch_fix.h"
#include "hook/patch_display_mode.h"
#include "hook/patch_fov.h"
#include "hook/patch_frame_pacer.h"
#include "hook/patch_joystick_clamp.h"
#include "hook/patch_lua_hooks.h"
#include "hook/patch_save_safety.h"
#include "hook/patch_thorne_firerate.h"
#include "hook/patch_timefreeze_fix.h"
#include "hook/patch_tt_overlay.h"
#include "hook/patch_ui_fixes.h"
#include "hook/patch_vfs_profile.h"
#include "hook/patch_video_enum.h"
#include "hook/patch_winmm_exit.h"

#include <windows.h>

#include <filesystem>
#include <string>

namespace {

HMODULE g_self_module = nullptr;

std::filesystem::path GetModuleDirectory(HMODULE module) {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        const DWORD len = GetModuleFileNameW(module, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) {
            return {};
        }
        if (len < buf.size() - 1) {
            buf.resize(len);
            return std::filesystem::path(buf).parent_path();
        }
        if (buf.size() >= 32768) {
            return {};
        }
        buf.resize(buf.size() * 2);
    }
}

std::filesystem::path Utf8ToPath(const char* utf8) {
    if (utf8 == nullptr || utf8[0] == '\0') {
        return {};
    }
    const int needed = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, nullptr, 0);
    if (needed <= 1) {
        return {};
    }
    std::wstring wide(static_cast<size_t>(needed - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8, -1, wide.data(), needed);
    return std::filesystem::path(wide);
}

std::string PathToUtf8Lossy(const std::filesystem::path& p) {
    const std::wstring w = p.wstring();
    if (w.empty()) {
        return {};
    }
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

} // namespace

// Export clean undecorated Win32 x86 __stdcall names so callers can use
// GetProcAddress(dll, "BW_Initialize") without stdcall "@N" suffixes.
#pragma comment(linker, "/EXPORT:BW_Initialize=_BW_Initialize@12")
#pragma comment(linker, "/EXPORT:BW_InitializeHooks=_BW_InitializeHooks@0")
#pragma comment(linker, "/EXPORT:BW_HasRequiredPatchFailed=_BW_HasRequiredPatchFailed@0")
#pragma comment(linker, "/EXPORT:BW_ShutdownHooks=_BW_ShutdownHooks@0")

extern "C" {

bool __stdcall BW_Initialize(int launch_mode,
                             const char* settings_path_utf8,
                             const char* log_path_utf8) {
    auto& hooks = bw::HookManager::Instance();
    if (hooks.IsTeardownIncomplete()) {
        bw::Logger::Log(bw::LogLevel::Error, "core",
                        "Refusing BW_Initialize: previous shutdown was incomplete");
        return false;
    }
    if (hooks.IsInitialized()) {
        return true;
    }

    const std::filesystem::path dll_dir = GetModuleDirectory(g_self_module);
    const bw::ResolvedGamePaths paths = bw::ResolveGamePaths(dll_dir);

    std::filesystem::path settings_path = Utf8ToPath(settings_path_utf8);
    if (settings_path.empty()) {
        settings_path = (paths.bin_dir.empty() ? dll_dir : paths.bin_dir) / "bw_settings.ini";
    }

    std::filesystem::path log_path = Utf8ToPath(log_path_utf8);
    if (log_path.empty()) {
        log_path = (paths.bin_dir.empty() ? dll_dir : paths.bin_dir) / "UtopiaCityBW.log";
    }

    if (!bw::Logger::Init(log_path, /*truncate=*/true)) {
        std::error_code ec;
        const std::filesystem::path fallback_log =
            std::filesystem::temp_directory_path(ec) / "UtopiaCityBW.log";
        if (!ec && bw::Logger::Init(fallback_log, /*truncate=*/true)) {
            bw::Logger::Logf(bw::LogLevel::Warn, "core",
                             "Primary log path '%s' unwritable; fell back to '%s'",
                             PathToUtf8Lossy(log_path).c_str(),
                             PathToUtf8Lossy(fallback_log).c_str());
        } else {
            OutputDebugStringA(
                "[UtopiaCityBW] WARN: failed to open UtopiaCityBW.log at primary and fallback paths\n");
        }
    }

    bw::Settings settings = bw::LoadSettings(settings_path);
    if (launch_mode == bw::kLaunchModeEdition) {
        settings.mode = bw::LaunchMode::Edition;
    } else if (launch_mode == bw::kLaunchModeOriginal) {
        settings.mode = bw::LaunchMode::Original;
    }
    bw::SanitizeSettings(settings);

    const bw::GameEdition edition = bw::DetectGameEdition(paths.bin_dir);
    const std::string_view edition_str = bw::ToString(edition);
    const std::string_view mode_str = bw::ToString(settings.mode);

    bw::Logger::Log(bw::LogLevel::Info, "core", "Utopia City: Basov Works Hook DLL initializing");
    bw::Logger::Logf(bw::LogLevel::Info, "core", "Detected edition: %.*s",
                     static_cast<int>(edition_str.size()), edition_str.data());
    bw::Logger::Logf(bw::LogLevel::Info, "core", "Active BW mode:   %.*s",
                     static_cast<int>(mode_str.size()), mode_str.data());
    bw::Logger::Logf(bw::LogLevel::Info, "core", "Game root:        %s",
                     PathToUtf8Lossy(paths.game_root).c_str());
    bw::Logger::Logf(bw::LogLevel::Info, "core", "Bin directory:    %s",
                     PathToUtf8Lossy(paths.bin_dir).c_str());
    bw::Logger::Logf(bw::LogLevel::Info, "core", "Settings file:    %s",
                     PathToUtf8Lossy(settings_path).c_str());

    // Install QA-07 structured crash logger & dynamic DbgHelp minidump filter early so
    // any fault during engine startup, gameplay, or QuickSave produces actionable diagnostics.
    bw::CrashHandlerConfig crash_cfg{};
    crash_cfg.logs_dir = (paths.bin_dir.empty() ? dll_dir : paths.bin_dir) / "logs";
    crash_cfg.launch_mode = settings.mode;
    crash_cfg.edition = edition;
    crash_cfg.write_minidump = true;
    bw::InstallCrashHandler(crash_cfg);

    // Initialize process-level WASAPI mute controller BEFORE HookManager::Initialize() installs
    // LoadLibraryExW hooks or acquires lifecycle_mutex_, avoiding COM/loader-lock contention and
    // guaranteeing frame-0 silence before any engine DLL or audio backend loads.
    const bw::EarlyAudioInitResult audio_init = bw::InitializeAudioFocusEarly(settings);
    if (!audio_init.ok) {
        const std::string_view st_str = bw::ToString(audio_init.status);
        bw::Logger::Logf(bw::LogLevel::Error, "core",
                         "Refusing BW_Initialize: frame-0 mute could not be confirmed (status=%.*s)",
                         static_cast<int>(st_str.size()), st_str.data());
        bw::UninstallCrashHandler();
        bw::Logger::Shutdown();
        return false;
    }

    // Register Stage 1 & Stage 2 per-DLL patch modules before enabling LdrRegisterDllNotification.
    if (!bw::RegisterVfsProfilePatch(hooks) ||
        !bw::RegisterVideoEnumPatch(hooks) ||
        !bw::RegisterDisplayModePatch(hooks) ||
        !bw::RegisterAudioFocusPatch(hooks) ||
        !bw::RegisterFovPatch(hooks) ||
        !bw::RegisterFramePacerPatch(hooks) ||
        !bw::RegisterBootStabilityPatch(hooks) ||
        !bw::RegisterLuaHooksPatch(hooks) ||
        !bw::RegisterTtOverlayPatch(hooks) ||
        !bw::RegisterWinmmExitPatch(hooks) ||
        !bw::RegisterSaveSafetyPatch(hooks) ||
        !bw::RegisterJoystickClampPatch(hooks) ||
        !bw::RegisterCrouchFixPatch(hooks) ||
        !bw::RegisterAiLosPatch(hooks) ||
        !bw::RegisterTimeFreezeFixPatch(hooks) ||
        !bw::RegisterThorneFireRatePatch(hooks) ||
        !bw::RegisterBriefingProtectPatch(hooks) ||
        !bw::RegisterUiFixesPatch(hooks) ||
        !bw::RegisterAudioGainPatch(hooks) ||
        !bw::RegisterCafeEggsPatch(hooks)) {
        bw::Logger::Log(bw::LogLevel::Error, "core", "Failed to register hook patch modules");
        bw::ShutdownAudioFocusEarly();
        bw::UninstallCrashHandler();
        bw::Logger::Shutdown();
        return false;
    }

    bw::PatchContext ctx{};
    ctx.settings = settings;
    ctx.edition = edition;
    ctx.game_root = paths.game_root;
    ctx.bin_dir = paths.bin_dir;

    if (!hooks.Initialize(ctx)) {
        bw::Logger::Log(bw::LogLevel::Error, "core", "HookManager::Initialize failed");
        bw::ShutdownAudioFocusEarly();
        bw::UninstallCrashHandler();
        bw::Logger::Shutdown();
        return false;
    }

    bw::Logger::Log(bw::LogLevel::Info, "core", "UtopiaCityBW.dll ready");
    return true;
}

bool __stdcall BW_InitializeHooks() {
    return BW_Initialize(bw::kLaunchModeFromIni, nullptr, nullptr);
}

bool __stdcall BW_HasRequiredPatchFailed() {
    return bw::HookManager::Instance().HasRequiredPatchFailed();
}

bool __stdcall BW_ShutdownHooks() {
    auto& hooks = bw::HookManager::Instance();
    bool clean = true;
    if (hooks.HasActiveState()) {
        bw::Logger::Log(bw::LogLevel::Info, "core", "UtopiaCityBW.dll shutting down");
        clean = hooks.Shutdown();
    }
    if (!bw::ShutdownAudioFocusEarly() || hooks.IsTeardownIncomplete()) {
        clean = false;
    }
    if (clean) {
        bw::UninstallCrashHandler();
        bw::Logger::Shutdown();
    }
    return clean;
}

} // extern "C"

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID /*reserved*/) {
    // Do not call DisableThreadLibraryCalls: this DLL links the static CRT (/MT),
    // which requires DLL_THREAD_ATTACH / DLL_THREAD_DETACH notifications.
    // Do not perform hooking, LdrRegisterDllNotification, or I/O under the OS loader lock.
    if (reason == DLL_PROCESS_ATTACH) {
        g_self_module = hinst;
    }
    return TRUE;
}
