#include "launcher/game_runner.h"
#include "launcher/launcher_app.h"

#include <windows.h>

int WINAPI wWinMain(HINSTANCE hInstance,
                    HINSTANCE /*hPrevInstance*/,
                    PWSTR /*pCmdLine*/,
                    int /*nCmdShow*/) {
    // REQ-3: Dispatch --run-edition / --run-original FIRST, strictly before any
    // DPI, Win32 window, DX11, WIC, or Dear ImGui initialization.
    int runner_exit_code = 0;
    if (bw::TryDispatchRunnerCli(GetCommandLineW(), runner_exit_code, /*skip_first_token=*/true)) {
        return runner_exit_code;
    }

    // REQ-11: Flagship 800x500 DX11 + Dear ImGui + XInput Launcher UI.
    bw::LauncherApp app;
    return app.Run(hInstance);
}
