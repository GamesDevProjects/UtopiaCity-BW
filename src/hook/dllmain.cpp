#include "common/bw_logger.h"
#include "common/bw_settings.h"

#include <MinHook.h>
#include <windows.h>

extern "C" {

__declspec(dllexport) bool __stdcall BW_InitializeHooks() {
    const MH_STATUS status = MH_Initialize();
    if (status != MH_OK && status != MH_ERROR_ALREADY_INITIALIZED) {
        bw::Logger::Logf(bw::LogLevel::Error, "hook", "MH_Initialize failed (%d)", static_cast<int>(status));
        return false;
    }
    bw::Logger::Log(bw::LogLevel::Info, "hook", "UtopiaCityBW hook stub initialized");
    return true;
}

__declspec(dllexport) void __stdcall BW_ShutdownHooks() {
    MH_Uninitialize();
    bw::Logger::Log(bw::LogLevel::Info, "hook", "UtopiaCityBW hook stub shut down");
}

} // extern "C"

BOOL WINAPI DllMain(HINSTANCE /*hinst*/, DWORD /*reason*/, LPVOID /*reserved*/) {
    // Do not call DisableThreadLibraryCalls: this DLL links the static CRT (/MT),
    // which requires DLL_THREAD_ATTACH / DLL_THREAD_DETACH notifications.
    return TRUE;
}
