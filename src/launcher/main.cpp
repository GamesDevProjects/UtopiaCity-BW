#include "common/bw_logger.h"
#include "common/bw_settings.h"

#include <imgui.h>
#include <imgui_impl_dx11.h>
#include <imgui_impl_win32.h>

#include <d3d11.h>
#include <windows.h>

namespace {

// Keeps ImGui core + Win32 + DX11 backends linked and compile-verified in the REQ-1 stub.
void VerifyImGuiLinkage(HWND hwnd, ID3D11Device* device, ID3D11DeviceContext* context) {
    if (!hwnd || !device || !context) {
        return;
    }
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX11_Init(device, context);
    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
}

} // namespace

int WINAPI wWinMain(HINSTANCE /*hInstance*/, HINSTANCE /*hPrevInstance*/, PWSTR /*pCmdLine*/, int /*nCmdShow*/) {
    VerifyImGuiLinkage(nullptr, nullptr, nullptr);
    const bw::Settings defaults = bw::ParseSettings("");
    (void)defaults;
    return 0;
}
