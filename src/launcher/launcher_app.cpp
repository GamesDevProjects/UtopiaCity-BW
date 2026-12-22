#include "launcher/launcher_app.h"

#include "launcher/display_enum.h"
#include "launcher/game_runner.h"

#include <imgui.h>
#include <imgui_impl_dx11.h>
#include <imgui_impl_win32.h>

#include <dxgi.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <utility>

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(
    HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

namespace bw {

namespace {

#ifndef BW_LAUNCHER_VERSION_STR
#define BW_LAUNCHER_VERSION_STR "0.1.0"
#endif

constexpr wchar_t kLauncherWindowClass[] = L"UtopiaCityBW_LauncherWindow";
constexpr float kHeaderHeight = 54.0f;
constexpr float kControlBarHeight = 40.0f;
constexpr float kContextStripHeight = 34.0f;

// Palette matching E:\Projects\GamesDevMain\docs\launcher_standard.md & launcher_mockup.html
constexpr ImU32 ColRgba(uint8_t r, uint8_t g, uint8_t b, uint8_t a = 255) noexcept {
    return IM_COL32(r, g, b, a);
}

constexpr ImU32 kColBgBase = ColRgba(0x10, 0x13, 0x18, 255);
constexpr ImU32 kColBarBg = ColRgba(0x0B, 0x0E, 0x13, 238);
constexpr ImU32 kColTextPrimary = ColRgba(0xF0, 0xF3, 0xF7, 255);
constexpr ImU32 kColTextMuted = ColRgba(0x9A, 0xA4, 0xB4, 255);
constexpr ImU32 kColTextHint = ColRgba(0x8B, 0x95, 0xA5, 255);
constexpr ImU32 kColTextSubtle = ColRgba(0x66, 0x70, 0x82, 255);
constexpr ImU32 kColAccent = ColRgba(0xF0, 0x95, 0x36, 255);
constexpr ImU32 kColAccentHover = ColRgba(0xF7, 0xA8, 0x4F, 255);
constexpr ImU32 kColAccentSoft = ColRgba(0xF0, 0x95, 0x36, 36);
constexpr ImU32 kColAccentBorder = ColRgba(0xF0, 0x95, 0x36, 143);
constexpr ImU32 kColSteelFocus = ColRgba(0xC7, 0xD6, 0xEB, 255);
constexpr ImU32 kColHairline = ColRgba(255, 255, 255, 18);

inline ImTextureRef ToImTexRef(ID3D11ShaderResourceView* srv) noexcept {
    return ImTextureRef(static_cast<ImTextureID>(reinterpret_cast<uintptr_t>(srv)));
}

void TryEnableDarkTitleBar(HWND hwnd) noexcept {
    HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
    if (dwm == nullptr) {
        return;
    }
    using DwmSetWindowAttributeFn = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
    const auto fn = reinterpret_cast<DwmSetWindowAttributeFn>(
        GetProcAddress(dwm, "DwmSetWindowAttribute"));
    if (fn != nullptr) {
        const BOOL enabled = TRUE;
        constexpr DWORD kDwmwaUseImmersiveDarkMode = 20;
        constexpr DWORD kDwmwaUseImmersiveDarkModePre20H1 = 19;
        if (FAILED(fn(hwnd, kDwmwaUseImmersiveDarkMode, &enabled, sizeof(enabled)))) {
            fn(hwnd, kDwmwaUseImmersiveDarkModePre20H1, &enabled, sizeof(enabled));
        }
    }
    FreeLibrary(dwm);
}

std::filesystem::path GetWindowsFontsDir() {
    wchar_t win_dir[MAX_PATH]{};
    const UINT len = GetWindowsDirectoryW(win_dir, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return std::filesystem::path(L"C:\\Windows\\Fonts");
    }
    return std::filesystem::path(win_dir) / L"Fonts";
}

bool FileExists(const std::filesystem::path& p) noexcept {
    std::error_code ec;
    return !p.empty() && std::filesystem::is_regular_file(p, ec);
}

// Draws a rounded vertical gradient fill cleanly inside [p0, p1].
void AddRectFilledVerticalGradient(ImDrawList* dl,
                                   const ImVec2& p0,
                                   const ImVec2& p1,
                                   ImU32 col_top,
                                   ImU32 col_bot,
                                   float rounding) {
    if (rounding <= 0.5f) {
        dl->AddRectFilledMultiColor(p0, p1, col_top, col_top, col_bot, col_bot);
        return;
    }
    // Render rounded base with midpoint color, then crisp inset gradient band so corners stay smooth.
    const auto blend = [](ImU32 a, ImU32 b) -> ImU32 {
        const uint8_t r = static_cast<uint8_t>((((a >> IM_COL32_R_SHIFT) & 0xFFu) + ((b >> IM_COL32_R_SHIFT) & 0xFFu)) / 2u);
        const uint8_t g = static_cast<uint8_t>((((a >> IM_COL32_G_SHIFT) & 0xFFu) + ((b >> IM_COL32_G_SHIFT) & 0xFFu)) / 2u);
        const uint8_t bl = static_cast<uint8_t>((((a >> IM_COL32_B_SHIFT) & 0xFFu) + ((b >> IM_COL32_B_SHIFT) & 0xFFu)) / 2u);
        const uint8_t al = static_cast<uint8_t>((((a >> IM_COL32_A_SHIFT) & 0xFFu) + ((b >> IM_COL32_A_SHIFT) & 0xFFu)) / 2u);
        return IM_COL32(r, g, bl, al);
    };
    dl->AddRectFilled(p0, p1, blend(col_top, col_bot), rounding);
    const float inset = std::min(rounding * 0.45f, (p1.y - p0.y) * 0.25f);
    if (p1.x - p0.x > inset * 2.0f && p1.y - p0.y > inset * 2.0f) {
        dl->AddRectFilledMultiColor(
            ImVec2(p0.x + inset * 0.5f, p0.y + inset * 0.5f),
            ImVec2(p1.x - inset * 0.5f, p1.y - inset * 0.5f),
            col_top, col_top, col_bot, col_bot);
    }
}

void DrawPlayTriangleFilled(ImDrawList* dl, ImVec2 center, float size, ImU32 col) {
    const float h = size * 0.56f;
    const float w = size * 0.52f;
    dl->AddTriangleFilled(
        ImVec2(center.x - w * 0.7f, center.y - h),
        ImVec2(center.x - w * 0.7f, center.y + h),
        ImVec2(center.x + w, center.y),
        col);
}

void DrawPlayTriangleOutline(ImDrawList* dl, ImVec2 center, float size, ImU32 col, float thickness) {
    const float h = size * 0.56f;
    const float w = size * 0.52f;
    dl->AddTriangle(
        ImVec2(center.x - w * 0.7f, center.y - h),
        ImVec2(center.x - w * 0.7f, center.y + h),
        ImVec2(center.x + w, center.y),
        col,
        thickness);
}

void DrawLeftTriangle(ImDrawList* dl, ImVec2 center, float size, ImU32 col) {
    const float h = size * 0.52f;
    const float w = size * 0.48f;
    dl->AddTriangleFilled(
        ImVec2(center.x + w * 0.75f, center.y - h),
        ImVec2(center.x + w * 0.75f, center.y + h),
        ImVec2(center.x - w, center.y),
        col);
}

void DrawRightChevron(ImDrawList* dl, ImVec2 center, float size, ImU32 col, float thickness) {
    const float dx = size * 0.30f;
    const float dy = size * 0.50f;
    const ImVec2 pts[3] = {
        ImVec2(center.x - dx, center.y - dy),
        ImVec2(center.x + dx, center.y),
        ImVec2(center.x - dx, center.y + dy)
    };
    dl->AddPolyline(pts, 3, col, ImDrawFlags_None, thickness);
}

void DrawCloseCross(ImDrawList* dl, ImVec2 center, float radius, ImU32 col, float thickness) {
    dl->AddLine(ImVec2(center.x - radius, center.y - radius),
                ImVec2(center.x + radius, center.y + radius), col, thickness);
    dl->AddLine(ImVec2(center.x + radius, center.y - radius),
                ImVec2(center.x - radius, center.y + radius), col, thickness);
}

// Draws single-line UTF-8 text clipped cleanly with "..." if wider than max_width.
void DrawEllipsizedText(ImDrawList* dl,
                        ImFont* font,
                        float font_size,
                        const ImVec2& pos,
                        ImU32 col,
                        std::string_view text,
                        float max_width) {
    if (text.empty() || max_width <= 4.0f) {
        return;
    }
    const char* begin = text.data();
    const char* end = begin + text.size();
    const ImVec2 full = font->CalcTextSizeA(font_size, FLT_MAX, 0.0f, begin, end);
    if (full.x <= max_width) {
        dl->AddText(font, font_size, pos, col, begin, end);
        return;
    }

    constexpr std::string_view kDots = "...";
    const float dots_w = font->CalcTextSizeA(font_size, FLT_MAX, 0.0f, kDots.data(), kDots.data() + kDots.size()).x;
    const float avail = std::max(0.0f, max_width - dots_w);

    // Trim on UTF-8 codepoint boundaries.
    size_t best_len = 0;
    size_t i = 0;
    while (i < text.size()) {
        size_t next = i + 1;
        while (next < text.size() && (static_cast<unsigned char>(text[next]) & 0xC0u) == 0x80u) {
            ++next;
        }
        const float w = font->CalcTextSizeA(font_size, FLT_MAX, 0.0f, begin, begin + next).x;
        if (w > avail) {
            break;
        }
        best_len = next;
        i = next;
    }

    std::string truncated(text.substr(0, best_len));
    while (!truncated.empty() && truncated.back() == ' ') {
        truncated.pop_back();
    }
    truncated.append(kDots);
    dl->AddText(font, font_size, pos, col, truncated.c_str(), truncated.c_str() + truncated.size());
}

std::string StripUrlScheme(std::string_view url) {
    constexpr std::string_view kHttps = "https://";
    if (url.size() > kHttps.size() && url.substr(0, kHttps.size()) == kHttps) {
        url.remove_prefix(kHttps.size());
    }
    if (url.size() > 4 && url.substr(0, 4) == "www.") {
        url.remove_prefix(4);
    }
    return std::string(url);
}

} // namespace

LauncherApp::~LauncherApp() {
    if (news_client_) {
        news_client_->Shutdown();
        news_client_.reset();
    }
    medallion_tex_.Release();
    backdrop_tex_.Release();
    backdrop_blur_tex_.Release();
    ShutdownImGui();
    CleanupDeviceD3D();
    if (hwnd_ != nullptr) {
        DestroyWindow(hwnd_);
        hwnd_ = nullptr;
    }
    if (hinstance_ != nullptr) {
        UnregisterClassW(kLauncherWindowClass, hinstance_);
    }
}

bool LauncherApp::InitializePathsAndState() {
    exe_path_ = GetModuleFilePath(nullptr);
    const std::filesystem::path exe_dir = exe_path_.parent_path();
    paths_ = ResolveGamePaths(exe_dir);
    const std::filesystem::path config_dir = paths_.bin_dir.empty() ? exe_dir : paths_.bin_dir;

    settings_path_ = config_dir / L"bw_settings.ini";
    news_cache_path_ = config_dir / L"news_cache.json";

    const GameEdition edition = DetectGameEdition(paths_.bin_dir);
    const Settings loaded_settings = LoadSettings(settings_path_);

    // EnumerateSystemMonitors() temporarily runs under DPI_AWARENESS_CONTEXT_UNAWARE so Auto
    // dimensions and Hor+ FOV preview stay 1-to-1 with the DPI-unaware game runner process.
    std::vector<LauncherMonitorInfo> monitors = EnumerateSystemMonitors();

    state_ = std::make_unique<LauncherState>(loaded_settings, edition, std::move(monitors));

    NewsFeedConfig news_cfg{};
    news_cfg.url = std::string(kNewsFeedUrl);
    news_cfg.cache_path = news_cache_path_;
    news_cfg.language = std::string(ToIsoCode(state_->Language()));
    news_client_ = std::make_unique<NewsFeedClient>(std::move(news_cfg));
    return true;
}

bool LauncherApp::CreateAppWindow(HINSTANCE hinstance) {
    hinstance_ = hinstance;

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_CLASSDC;
    wc.lpfnWndProc = &LauncherApp::StaticWndProc;
    wc.hInstance = hinstance_;
    wc.hCursor = LoadCursorW(nullptr, reinterpret_cast<LPCWSTR>(IDC_ARROW));
    wc.hIcon = LoadIconW(nullptr, reinterpret_cast<LPCWSTR>(IDI_APPLICATION));
    wc.hIconSm = LoadIconW(nullptr, reinterpret_cast<LPCWSTR>(IDI_APPLICATION));
    wc.lpszClassName = kLauncherWindowClass;

    if (!RegisterClassExW(&wc)) {
        const DWORD err = GetLastError();
        if (err != ERROR_CLASS_ALREADY_EXISTS) {
            return false;
        }
    }

    // Determine primary monitor DPI scale and work area for crisp initial placement.
    POINT origin{0, 0};
    HMONITOR primary_mon = MonitorFromPoint(origin, MONITOR_DEFAULTTOPRIMARY);
    dpi_scale_ = std::clamp(ImGui_ImplWin32_GetDpiScaleForMonitor(primary_mon), 1.0f, 3.0f);

    const DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    const int client_w = static_cast<int>(std::lround(static_cast<float>(kLauncherLogicalWidth) * dpi_scale_));
    const int client_h = static_cast<int>(std::lround(static_cast<float>(kLauncherLogicalHeight) * dpi_scale_));

    RECT rc{0, 0, client_w, client_h};
    AdjustWindowRectEx(&rc, style, FALSE, 0);
    const int win_w = rc.right - rc.left;
    const int win_h = rc.bottom - rc.top;

    int pos_x = CW_USEDEFAULT;
    int pos_y = CW_USEDEFAULT;
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (GetMonitorInfoW(primary_mon, &mi)) {
        pos_x = mi.rcWork.left + ((mi.rcWork.right - mi.rcWork.left) - win_w) / 2;
        pos_y = mi.rcWork.top + ((mi.rcWork.bottom - mi.rcWork.top) - win_h) / 2;
    }

    const std::wstring title = Utf8ToWide(state_->Strings().window_title);
    hwnd_ = CreateWindowExW(
        0,
        kLauncherWindowClass,
        title.c_str(),
        style,
        pos_x,
        pos_y,
        win_w,
        win_h,
        nullptr,
        nullptr,
        hinstance_,
        this);

    if (hwnd_ == nullptr) {
        return false;
    }

    TryEnableDarkTitleBar(hwnd_);

    // Re-query exact HWND DPI scale in case Windows placed it on a monitor with different DPI.
    const float actual_scale = std::clamp(ImGui_ImplWin32_GetDpiScaleForHwnd(hwnd_), 1.0f, 3.0f);
    if (std::fabs(actual_scale - dpi_scale_) > 0.01f) {
        dpi_scale_ = actual_scale;
        RECT adj{0, 0,
                 static_cast<int>(std::lround(static_cast<float>(kLauncherLogicalWidth) * dpi_scale_)),
                 static_cast<int>(std::lround(static_cast<float>(kLauncherLogicalHeight) * dpi_scale_))};
        AdjustWindowRectEx(&adj, style, FALSE, 0);
        SetWindowPos(hwnd_, nullptr, 0, 0, adj.right - adj.left, adj.bottom - adj.top,
                     SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    }

    return true;
}

bool LauncherApp::CreateDeviceD3D() {
    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Width = 0;
    sd.BufferDesc.Height = 0;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hwnd_;
    sd.SampleDesc.Count = 1;
    sd.SampleDesc.Quality = 0;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    const D3D_FEATURE_LEVEL feature_levels[2] = {
        D3D_FEATURE_LEVEL_11_0,
        D3D_FEATURE_LEVEL_10_0
    };
    D3D_FEATURE_LEVEL created_level = D3D_FEATURE_LEVEL_11_0;

    HRESULT hr = D3D11CreateDeviceAndSwapChain(
        nullptr,
        D3D_DRIVER_TYPE_HARDWARE,
        nullptr,
        0,
        feature_levels,
        2,
        D3D11_SDK_VERSION,
        &sd,
        &swap_chain_,
        &device_,
        &created_level,
        &context_);

    if (hr == DXGI_ERROR_UNSUPPORTED || FAILED(hr)) {
        hr = D3D11CreateDeviceAndSwapChain(
            nullptr,
            D3D_DRIVER_TYPE_WARP,
            nullptr,
            0,
            feature_levels,
            2,
            D3D11_SDK_VERSION,
            &sd,
            &swap_chain_,
            &device_,
            &created_level,
            &context_);
    }

    if (FAILED(hr) || device_ == nullptr || context_ == nullptr || swap_chain_ == nullptr) {
        CleanupDeviceD3D();
        return false;
    }

    if (!CreateRenderTarget()) {
        CleanupDeviceD3D();
        return false;
    }
    return true;
}

void LauncherApp::CleanupDeviceD3D() {
    CleanupRenderTarget();
    if (swap_chain_ != nullptr) {
        swap_chain_->Release();
        swap_chain_ = nullptr;
    }
    if (context_ != nullptr) {
        context_->Release();
        context_ = nullptr;
    }
    if (device_ != nullptr) {
        device_->Release();
        device_ = nullptr;
    }
}

bool LauncherApp::CreateRenderTarget() {
    CleanupRenderTarget();
    if (swap_chain_ == nullptr || device_ == nullptr) {
        return false;
    }
    ID3D11Texture2D* back_buffer = nullptr;
    const HRESULT buf_hr = swap_chain_->GetBuffer(0, IID_PPV_ARGS(&back_buffer));
    if (FAILED(buf_hr) || back_buffer == nullptr) {
        return false;
    }
    const HRESULT rtv_hr = device_->CreateRenderTargetView(back_buffer, nullptr, &main_rtv_);
    back_buffer->Release();
    if (FAILED(rtv_hr) || main_rtv_ == nullptr) {
        main_rtv_ = nullptr;
        return false;
    }
    return true;
}

void LauncherApp::CleanupRenderTarget() {
    if (context_ != nullptr) {
        context_->OMSetRenderTargets(0, nullptr, nullptr);
    }
    if (main_rtv_ != nullptr) {
        main_rtv_->Release();
        main_rtv_ = nullptr;
    }
}

void LauncherApp::LoadTextures() {
    if (device_ == nullptr) {
        return;
    }
    LoadMedallionTexture(device_, hinstance_, medallion_tex_);
    LoadBackdropTexture(device_, paths_, backdrop_tex_, &backdrop_blur_tex_);
}

bool LauncherApp::RecreateDeviceAndResources() {
    medallion_tex_.Release();
    backdrop_tex_.Release();
    backdrop_blur_tex_.Release();

    if (imgui_dx11_initialized_) {
        ImGui_ImplDX11_Shutdown();
        imgui_dx11_initialized_ = false;
    }
    CleanupDeviceD3D();

    if (!CreateDeviceD3D()) {
        return false;
    }
    if (imgui_initialized_) {
        if (!ImGui_ImplDX11_Init(device_, context_)) {
            CleanupDeviceD3D();
            return false;
        }
        imgui_dx11_initialized_ = true;
    }

    LoadTextures();
    return main_rtv_ != nullptr;
}

bool LauncherApp::ResizeSwapChain(UINT width, UINT height) {
    if (swap_chain_ == nullptr || context_ == nullptr || width == 0 || height == 0) {
        return main_rtv_ != nullptr;
    }

    // DXGI ResizeBuffers requires releasing all outstanding swap-chain back-buffer references
    // (including unbinding RTVs from the pipeline and flushing deferred releases).
    CleanupRenderTarget();
    context_->Flush();

    const HRESULT resize_hr =
        swap_chain_->ResizeBuffers(0, width, height, DXGI_FORMAT_UNKNOWN, 0);
    if (FAILED(resize_hr) || !CreateRenderTarget()) {
        return RecreateDeviceAndResources();
    }
    return true;
}

bool LauncherApp::InitializeImGui() {
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();

    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.LogFilename = nullptr;

    ImGui::StyleColorsDark();
    ImGuiStyle& style = ImGui::GetStyle();
    style.WindowPadding = ImVec2(0.0f, 0.0f);
    style.WindowBorderSize = 0.0f;
    style.WindowRounding = 0.0f;
    style.ScrollbarSize = 8.0f;
    style.ScrollbarRounding = 4.0f;
    style.Colors[ImGuiCol_WindowBg] = ImVec4(0.063f, 0.075f, 0.094f, 1.0f);
    style.Colors[ImGuiCol_ScrollbarBg] = ImVec4(0.05f, 0.06f, 0.08f, 0.45f);
    style.Colors[ImGuiCol_ScrollbarGrab] = ImVec4(0.35f, 0.40f, 0.48f, 0.65f);
    style.Colors[ImGuiCol_ScrollbarGrabHovered] = ImVec4(0.94f, 0.58f, 0.21f, 0.78f);
    style.Colors[ImGuiCol_ScrollbarGrabActive] = ImVec4(0.94f, 0.58f, 0.21f, 0.95f);
    style.FontScaleDpi = dpi_scale_;

    if (!ImGui_ImplWin32_Init(hwnd_)) {
        ImGui::DestroyContext();
        return false;
    }
    imgui_win32_initialized_ = true;

    if (!ImGui_ImplDX11_Init(device_, context_)) {
        ImGui_ImplWin32_Shutdown();
        imgui_win32_initialized_ = false;
        ImGui::DestroyContext();
        return false;
    }
    imgui_dx11_initialized_ = true;

    LoadFonts();
    imgui_initialized_ = true;
    return true;
}

void LauncherApp::ShutdownImGui() {
    if (imgui_dx11_initialized_) {
        ImGui_ImplDX11_Shutdown();
        imgui_dx11_initialized_ = false;
    }
    if (imgui_win32_initialized_) {
        ImGui_ImplWin32_Shutdown();
        imgui_win32_initialized_ = false;
    }
    if (imgui_initialized_) {
        ImGui::DestroyContext();
        imgui_initialized_ = false;
    }
}

void LauncherApp::LoadFonts() {
    ImGuiIO& io = ImGui::GetIO();
    const std::filesystem::path fonts_dir = GetWindowsFontsDir();
    const std::filesystem::path segoe_reg = fonts_dir / L"segoeui.ttf";
    const std::filesystem::path segoe_semi = fonts_dir / L"seguisb.ttf";
    const std::filesystem::path segoe_bold = fonts_dir / L"segoeuib.ttf";
    const std::filesystem::path segoe_sym = fonts_dir / L"seguisym.ttf";
    const std::filesystem::path arial_reg = fonts_dir / L"arial.ttf";
    const std::filesystem::path arial_bold = fonts_dir / L"arialbd.ttf";

    const bool has_sym = FileExists(segoe_sym);
    const std::string sym_utf8 = has_sym ? WideToUtf8(segoe_sym.wstring()) : std::string();

    auto load_with_symbols = [&](const std::filesystem::path& primary,
                                 const std::filesystem::path& fallback,
                                 float base_size) -> ImFont* {
        const std::filesystem::path chosen = FileExists(primary) ? primary : fallback;
        if (!FileExists(chosen)) {
            return nullptr;
        }
        const std::string path_utf8 = WideToUtf8(chosen.wstring());
        ImFontConfig cfg{};
        cfg.OversampleH = 2;
        cfg.OversampleV = 2;
        ImFont* f = io.Fonts->AddFontFromFileTTF(path_utf8.c_str(), base_size, &cfg);
        if (f != nullptr && has_sym) {
            ImFontConfig sym_cfg{};
            sym_cfg.MergeMode = true;
            sym_cfg.OversampleH = 2;
            sym_cfg.OversampleV = 2;
            io.Fonts->AddFontFromFileTTF(sym_utf8.c_str(), base_size, &sym_cfg);
        }
        return f;
    };

    fonts_.regular = load_with_symbols(segoe_reg, arial_reg, 15.0f);
    if (fonts_.regular == nullptr) {
        fonts_.regular = io.Fonts->AddFontDefault();
    }
    fonts_.semibold = load_with_symbols(segoe_semi, segoe_reg, 15.0f);
    if (fonts_.semibold == nullptr) {
        fonts_.semibold = fonts_.regular;
    }
    fonts_.bold = load_with_symbols(segoe_bold, arial_bold, 15.0f);
    if (fonts_.bold == nullptr) {
        fonts_.bold = fonts_.semibold;
    }
    io.FontDefault = fonts_.regular;
}

void LauncherApp::ApplyDpiScale(float new_scale) {
    dpi_scale_ = std::clamp(new_scale, 1.0f, 3.0f);
    if (imgui_initialized_) {
        ImGui::GetStyle().FontScaleDpi = dpi_scale_;
    }
}

void LauncherApp::ShowToast(std::string message, uint64_t duration_ms) {
    toast_text_ = std::move(message);
    toast_until_ms_ = GetTickCount64() + duration_ms;
}

bool LauncherApp::PersistSettingsIfDirty(bool force) {
    if (!state_) {
        return false;
    }
    const bool dirty = state_->IsSettingsDirty() || slider_drag_dirty_;
    if (!force && !dirty) {
        return true;
    }
    if (SaveSettings(settings_path_, state_->CurrentSettings())) {
        state_->ClearSettingsDirty();
        slider_drag_dirty_ = false;
        return true;
    }
    ShowToast(state_->Language() == UiLanguage::Ru
                  ? "Не удалось сохранить настройки на диск"
                  : "Could not save settings to disk");
    return false;
}

void LauncherApp::HandleCommand(const LauncherCommand& cmd, const NewsFeedSnapshot& news_snap) {
    (void)news_snap;
    switch (cmd.kind) {
        case LauncherCommandKind::None:
            break;

        case LauncherCommandKind::SettingsChanged:
            PersistSettingsIfDirty();
            break;

        case LauncherCommandKind::SettingsReset:
            if (PersistSettingsIfDirty()) {
                ShowToast(state_->Strings().settings_reset_toast);
            }
            break;

        case LauncherCommandKind::OpenUrl:
            if (!cmd.url.empty()) {
                OpenValidatedNewsUrl(cmd.url);
            }
            break;

        case LauncherCommandKind::RefreshNews:
            if (news_client_ && news_client_->RequestManualRefresh()) {
                ShowToast(state_->Strings().news_refreshing, 1800);
            }
            break;

        case LauncherCommandKind::LaunchGame: {
            state_->MutableSettings().mode = cmd.launch_mode;

            SpawnRunnerOptions opts{};
            opts.exe_path = exe_path_;
            opts.working_dir = paths_.bin_dir;
            const SaveAndSpawnResult res = SaveSettingsAndSpawnRunner(
                cmd.launch_mode,
                state_->CurrentSettings(),
                settings_path_,
                opts);
            if (!res.saved) {
                ShowToast(state_->Language() == UiLanguage::Ru
                              ? "Не удалось сохранить настройки на диск"
                              : "Could not save settings to disk",
                          3500);
                break;
            }
            state_->ClearSettingsDirty();
            slider_drag_dirty_ = false;
            if (res.spawn.launched) {
                running_ = false;
            } else {
                ShowToast(state_->Language() == UiLanguage::Ru
                              ? "Не удалось запустить игру. Проверьте наличие файлов игры."
                              : "Could not start the game. Check that the game files are present.",
                          3500);
            }
            break;
        }

        case LauncherCommandKind::ExitLauncher:
            PersistSettingsIfDirty();
            running_ = false;
            break;
    }
}

void LauncherApp::ProcessInputs() {
    if (!state_) {
        return;
    }
    const NewsFeedSnapshot snap = news_client_ ? news_client_->GetSnapshot() : NewsFeedSnapshot{};
    const FilteredFeed* feed_ptr = &snap.feed;

    const auto apply_nav = [&](NavAction action, int repeat_count) {
        const LauncherScreen prev_screen = state_->Screen();
        const SettingsTab prev_tab = state_->ActiveSettingsTab();
        const int prev_news_focus = state_->NewsFocus();
        const LauncherCommand cmd = state_->ApplyAction(action, feed_ptr, repeat_count);
        if (state_->Screen() != prev_screen || state_->ActiveSettingsTab() != prev_tab) {
            if (dragging_slider_) {
                dragging_slider_ = false;
            }
            if (slider_drag_dirty_) {
                PersistSettingsIfDirty();
            }
        }
        if (state_->Screen() == LauncherScreen::News &&
            (prev_screen != LauncherScreen::News || state_->NewsFocus() != prev_news_focus)) {
            news_focus_scroll_pending_ = true;
        }
        HandleCommand(cmd, snap);
    };

    // 1. Drain keyboard navigation events queued in WndProc.
    if (!pending_nav_events_.empty()) {
        auto queued = std::move(pending_nav_events_);
        pending_nav_events_.clear();
        for (const auto& ev : queued) {
            if (!running_) {
                break;
            }
            apply_nav(ev.action, ev.repeat_count);
        }
    }

    // 2. Poll XInput gamepad only when launcher window is in the foreground.
    if (running_ && GetForegroundWindow() == hwnd_) {
        const auto gp_events = gamepad_.Poll(GetTickCount64());
        for (const auto& ev : gp_events) {
            if (!running_) {
                break;
            }
            apply_nav(ev.action, ev.repeat_count);
        }
    } else {
        gamepad_.ResetInputState();
    }
}

void LauncherApp::DrawBackdrop(ImDrawList* dl, float w, float h, bool overlay_open) const {
    dl->AddRectFilled(ImVec2(0.0f, 0.0f), ImVec2(w, h), kColBgBase);

    if (overlay_open && backdrop_blur_tex_.IsValid()) {
        // backdrop_blur_tex_ is already vertically cropped to [0.0, 0.78] before blurring,
        // so v_max = 1.0f prevents double-cropping and avoids any loading-strip color bleed.
        const BackdropUvCrop uv = ComputeCoverCropUv(
            backdrop_blur_tex_.width, backdrop_blur_tex_.height, w, h, 0.0f, 1.0f);
        dl->AddImage(ToImTexRef(backdrop_blur_tex_.srv),
                     ImVec2(0.0f, 0.0f),
                     ImVec2(w, h),
                     ImVec2(uv.u0, uv.v0),
                     ImVec2(uv.u1, uv.v1),
                     ColRgba(120, 127, 138, 255));
    } else if (backdrop_tex_.IsValid()) {
        const float v_max = backdrop_tex_.is_procedural_fallback ? 1.0f : kCityBackdropCropVMax;
        const BackdropUvCrop uv = ComputeCoverCropUv(
            backdrop_tex_.width, backdrop_tex_.height, w, h, 0.0f, v_max);
        const ImU32 tint = overlay_open ? ColRgba(125, 132, 144, 255) : ColRgba(236, 240, 246, 255);
        dl->AddImage(ToImTexRef(backdrop_tex_.srv),
                     ImVec2(0.0f, 0.0f),
                     ImVec2(w, h),
                     ImVec2(uv.u0, uv.v0),
                     ImVec2(uv.u1, uv.v1),
                     tint);
    }

    if (overlay_open) {
        dl->AddRectFilled(ImVec2(0.0f, 0.0f), ImVec2(w, h), ColRgba(13, 16, 21, 184));
        return;
    }

    // Multi-stop horizontal forged-iron scrim matching launcher_mockup.html:
    // 0% -> 0.94, 35% -> 0.89, 57% -> 0.55, 100% -> 0.22
    const float x0 = 0.0f;
    const float x1 = w * 0.35f;
    const float x2 = w * 0.57f;
    const float x3 = w;
    dl->AddRectFilledMultiColor(ImVec2(x0, 0.0f), ImVec2(x1, h),
                                ColRgba(15, 18, 23, 240), ColRgba(15, 18, 23, 227),
                                ColRgba(15, 18, 23, 227), ColRgba(15, 18, 23, 240));
    dl->AddRectFilledMultiColor(ImVec2(x1, 0.0f), ImVec2(x2, h),
                                ColRgba(15, 18, 23, 227), ColRgba(15, 18, 23, 140),
                                ColRgba(15, 18, 23, 140), ColRgba(15, 18, 23, 227));
    dl->AddRectFilledMultiColor(ImVec2(x2, 0.0f), ImVec2(x3, h),
                                ColRgba(15, 18, 23, 140), ColRgba(15, 18, 23, 56),
                                ColRgba(15, 18, 23, 56), ColRgba(15, 18, 23, 140));

    // Vertical top/bottom vignette matching launcher_mockup.html
    dl->AddRectFilledMultiColor(ImVec2(0.0f, 0.0f), ImVec2(w, h * 0.24f),
                                ColRgba(15, 18, 23, 72), ColRgba(15, 18, 23, 72),
                                ColRgba(15, 18, 23, 5), ColRgba(15, 18, 23, 5));
    dl->AddRectFilledMultiColor(ImVec2(0.0f, h * 0.72f), ImVec2(w, h),
                                ColRgba(13, 16, 21, 18), ColRgba(13, 16, 21, 18),
                                ColRgba(13, 16, 21, 214), ColRgba(13, 16, 21, 214));
}

void LauncherApp::DrawControlBar(
    ImDrawList* dl,
    float w,
    float h,
    std::string_view left_hint,
    const std::vector<std::pair<std::string_view, std::string_view>>& prompts) const {
    const float bar_h = S(kControlBarHeight);
    const float y0 = h - bar_h;
    const float pad_x = S(22.0f);

    dl->AddRectFilled(ImVec2(0.0f, y0), ImVec2(w, h), kColBarBg);
    dl->AddLine(ImVec2(0.0f, y0), ImVec2(w, y0), kColHairline, 1.0f);

    // Measure prompts from right to left so left hint never overlaps prompts.
    const float key_fs = S(10.5f);
    const float lbl_fs = S(11.5f);
    const float key_pad_x = S(6.0f);
    const float key_h = S(19.0f);
    const float gap_key_lbl = S(5.0f);
    const float gap_item = S(10.0f);
    const float sep_w = fonts_.regular->CalcTextSizeA(lbl_fs, FLT_MAX, 0.0f, "\xC2\xB7").x;

    float prompts_total_w = 0.0f;
    std::vector<float> key_ws;
    std::vector<float> lbl_ws;
    key_ws.reserve(prompts.size());
    lbl_ws.reserve(prompts.size());

    for (size_t i = 0; i < prompts.size(); ++i) {
        const auto& [key, label] = prompts[i];
        const float kw = fonts_.bold->CalcTextSizeA(key_fs, FLT_MAX, 0.0f,
                                                    key.data(), key.data() + key.size()).x +
                         key_pad_x * 2.0f;
        const float lw = fonts_.regular->CalcTextSizeA(lbl_fs, FLT_MAX, 0.0f,
                                                       label.data(), label.data() + label.size()).x;
        key_ws.push_back(kw);
        lbl_ws.push_back(lw);
        prompts_total_w += kw + gap_key_lbl + lw;
        if (i + 1 < prompts.size()) {
            prompts_total_w += gap_item * 2.0f + sep_w;
        }
    }

    float cur_x = w - pad_x - prompts_total_w;
    const float center_y = y0 + bar_h * 0.5f;

    // Left contextual 1-line hint
    const float max_hint_w = std::max(0.0f, cur_x - pad_x - S(16.0f));
    const float hint_fs = S(12.0f);
    DrawEllipsizedText(dl, fonts_.regular, hint_fs,
                       ImVec2(pad_x, center_y - hint_fs * 0.52f),
                       kColTextHint, left_hint, max_hint_w);

    // Right prompts
    for (size_t i = 0; i < prompts.size(); ++i) {
        const auto& [key, label] = prompts[i];
        const float kw = key_ws[i];
        const float lw = lbl_ws[i];

        const ImVec2 k0(cur_x, center_y - key_h * 0.5f);
        const ImVec2 k1(cur_x + kw, center_y + key_h * 0.5f);
        dl->AddRectFilled(k0, k1, ColRgba(255, 255, 255, 20), S(4.0f));
        dl->AddRect(k0, k1, ColRgba(255, 255, 255, 40), S(4.0f), 0, 1.0f);
        dl->AddText(fonts_.bold, key_fs,
                    ImVec2(k0.x + key_pad_x, center_y - key_fs * 0.52f),
                    kColTextPrimary, key.data(), key.data() + key.size());
        cur_x += kw + gap_key_lbl;

        dl->AddText(fonts_.regular, lbl_fs,
                    ImVec2(cur_x, center_y - lbl_fs * 0.52f),
                    kColTextMuted, label.data(), label.data() + label.size());
        cur_x += lw;

        if (i + 1 < prompts.size()) {
            cur_x += gap_item;
            dl->AddText(fonts_.regular, lbl_fs,
                        ImVec2(cur_x, center_y - lbl_fs * 0.52f),
                        ColRgba(0x3A, 0x43, 0x52, 255), "\xC2\xB7");
            cur_x += sep_w + gap_item;
        }
    }
}

void LauncherApp::DrawToast(ImDrawList* dl, float w, float h, uint64_t now_ms) const {
    if (toast_text_.empty() || now_ms >= toast_until_ms_) {
        return;
    }
    const float fs = S(12.5f);
    const ImVec2 ts = fonts_.semibold->CalcTextSizeA(fs, FLT_MAX, 0.0f,
                                                     toast_text_.c_str(),
                                                     toast_text_.c_str() + toast_text_.size());
    const float dot_r = S(3.2f);
    const float pad_x = S(15.0f);
    const float pill_h = S(30.0f);
    const float pill_w = ts.x + pad_x * 2.0f + dot_r * 2.0f + S(9.0f);

    const float x0 = (w - pill_w) * 0.5f;
    const float y1 = h - S(kControlBarHeight + 12.0f);
    const float y0 = y1 - pill_h;

    dl->AddRectFilled(ImVec2(x0, y0), ImVec2(x0 + pill_w, y1), ColRgba(20, 25, 33, 246), pill_h * 0.5f);
    dl->AddRect(ImVec2(x0, y0), ImVec2(x0 + pill_w, y1), ColRgba(0xF0, 0x95, 0x36, 140), pill_h * 0.5f, 0, 1.0f);
    dl->AddCircleFilled(ImVec2(x0 + pad_x + dot_r, (y0 + y1) * 0.5f), dot_r, kColAccent);
    dl->AddText(fonts_.semibold, fs,
                ImVec2(x0 + pad_x + dot_r * 2.0f + S(8.0f), (y0 + y1) * 0.5f - fs * 0.52f),
                kColTextPrimary, toast_text_.c_str(), toast_text_.c_str() + toast_text_.size());
}

void LauncherApp::DrawHubScreen(ImDrawList* dl, float w, float h, const NewsFeedSnapshot& news_snap) {
    const auto& s = state_->Strings();
    const float body_h = h - S(kControlBarHeight);

    // Left column (width = 360px, x = 44px, vertically centered in body_h).
    // Stack heights: title(38) + rule_top(11) + rule(3) + rule_bot(18) + about(36) + gap(14) +
    //                edition(52) + gap(8) + original(52) + gap(14) + settings(40) + gap(6) + exit(40) = 332px
    const float col_x = S(44.0f);
    const float col_w = S(360.0f);
    const float total_h = S(332.0f);
    float y = std::floor((body_h - total_h) * 0.5f);

    // 1. Hero title + ember accent rule
    const float title_fs = S(36.0f);
    dl->AddText(fonts_.bold, title_fs, ImVec2(col_x + S(1.0f), y + S(2.0f)),
                ColRgba(0, 0, 0, 175), s.hero_title);
    dl->AddText(fonts_.bold, title_fs, ImVec2(col_x, y), kColTextPrimary, s.hero_title);
    y += S(38.0f + 11.0f);

    // Ember glow halo + 48x3 rule
    dl->AddRectFilled(ImVec2(col_x - S(2.0f), y - S(2.0f)),
                      ImVec2(col_x + S(50.0f), y + S(5.0f)),
                      ColRgba(0xF0, 0x95, 0x36, 52), S(3.0f));
    dl->AddRectFilled(ImVec2(col_x, y), ImVec2(col_x + S(48.0f), y + S(3.0f)),
                      kColAccent, S(1.5f));
    y += S(3.0f + 18.0f);

    auto handle_hub_hitbox = [&](const char* id, ImVec2 p0, ImVec2 p1, int idx) -> bool {
        ImGui::SetCursorScreenPos(p0);
        const bool clicked = ImGui::InvisibleButton(id, ImVec2(p1.x - p0.x, p1.y - p0.y));
        if (ImGui::IsItemHovered()) {
            ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
            if (mouse_moved_this_frame_) {
                state_->SetHubFocus(idx);
            }
        }
        return clicked;
    };

    const int focus = state_->HubFocus();

    // Item 0: Basov Works compact button (36px)
    {
        const ImVec2 p0(col_x, y);
        const ImVec2 p1(col_x + col_w, y + S(36.0f));
        const bool focused = (focus == static_cast<int>(HubItem::About));
        if (handle_hub_hitbox("##hub_about", p0, p1, static_cast<int>(HubItem::About))) {
            state_->SetHubFocus(static_cast<int>(HubItem::About));
            HandleCommand(state_->ApplyAction(NavAction::Confirm, &news_snap.feed), news_snap);
        }

        const ImU32 bg = focused ? ColRgba(36, 43, 55, 242) : ColRgba(24, 29, 38, 176);
        const ImU32 border = focused ? ColRgba(0xF0, 0x95, 0x36, 130) : ColRgba(255, 255, 255, 26);
        dl->AddRectFilled(p0, p1, bg, S(7.0f));
        dl->AddRect(p0, p1, border, S(7.0f), 0, 1.0f);
        if (focused) {
            dl->AddRectFilled(ImVec2(p0.x, p0.y + S(6.0f)),
                              ImVec2(p0.x + S(3.0f), p1.y - S(6.0f)),
                              kColAccent, S(1.5f));
        }

        const float fs = S(13.5f);
        dl->AddText(fonts_.semibold, fs,
                    ImVec2(p0.x + S(14.0f), (p0.y + p1.y) * 0.5f - fs * 0.52f),
                    focused ? kColTextPrimary : ColRgba(0xC7, 0xD0, 0xDE, 255),
                    "BASOV WORKS");
        DrawRightChevron(dl, ImVec2(p1.x - S(16.0f), (p0.y + p1.y) * 0.5f),
                         S(9.0f), focused ? kColAccent : kColTextSubtle, S(1.7f));
        y += S(36.0f + 14.0f);
    }

    // Helper for equal-sized 52px launch plaques (BW EDITION & BW ORIGINAL)
    const float plaque_h = S(52.0f);
    const float badge_w = S(112.0f);
    const float badge_h = S(24.0f);

    // Item 1: PLAY + [ BW EDITION ] (forged-amber plaque, default focus)
    {
        const ImVec2 p0(col_x, y);
        const ImVec2 p1(col_x + col_w, y + plaque_h);
        const bool focused = (focus == static_cast<int>(HubItem::PlayEdition));
        if (handle_hub_hitbox("##hub_edition", p0, p1, static_cast<int>(HubItem::PlayEdition))) {
            state_->SetHubFocus(static_cast<int>(HubItem::PlayEdition));
            HandleCommand(state_->ApplyAction(NavAction::Confirm, &news_snap.feed), news_snap);
        }

        if (focused) {
            // Subtle warm ambient glow behind focused amber button
            dl->AddRectFilled(ImVec2(p0.x - S(2.0f), p0.y - S(2.0f)),
                              ImVec2(p1.x + S(2.0f), p1.y + S(3.0f)),
                              ColRgba(0xF0, 0x95, 0x36, 48), S(9.0f));
            AddRectFilledVerticalGradient(dl, p0, p1,
                                          ColRgba(0xF6, 0xA6, 0x49, 255),
                                          ColRgba(0xE2, 0x83, 0x24, 255),
                                          S(7.0f));
            dl->AddRect(p0, p1, ColRgba(0xFD, 0xD0, 0x95, 255), S(7.0f), 0, 1.0f);
        } else {
            AddRectFilledVerticalGradient(dl, p0, p1,
                                          ColRgba(0xF0, 0x95, 0x36, 48),
                                          ColRgba(0xC9, 0x73, 0x1C, 32),
                                          S(7.0f));
            dl->AddRect(p0, p1, ColRgba(0xF0, 0x95, 0x36, 112), S(7.0f), 0, 1.0f);
        }

        const float cy = (p0.y + p1.y) * 0.5f;
        const ImU32 fg = focused ? ColRgba(0x11, 0x14, 0x19, 255) : ColRgba(0xFC, 0xE6, 0xC9, 255);
        DrawPlayTriangleFilled(dl, ImVec2(p0.x + S(24.0f), cy), S(11.0f), fg);

        const float fs = S(16.0f);
        dl->AddText(fonts_.bold, fs, ImVec2(p0.x + S(42.0f), cy - fs * 0.52f), fg, s.hub_play);

        // Right-aligned [ BW EDITION ] badge (strictly 112 x 24 px)
        const ImVec2 b0(p1.x - S(16.0f) - badge_w, cy - badge_h * 0.5f);
        const ImVec2 b1(p1.x - S(16.0f), cy + badge_h * 0.5f);
        dl->AddRectFilled(b0, b1,
                          focused ? ColRgba(0x14, 0x17, 0x1D, 255) : ColRgba(0x11, 0x14, 0x19, 165),
                          S(4.0f));
        dl->AddRect(b0, b1,
                    focused ? ColRgba(0x11, 0x14, 0x19, 220) : ColRgba(0xF0, 0x95, 0x36, 145),
                    S(4.0f), 0, 1.0f);
        const float bfs = S(11.0f);
        const ImVec2 bts = fonts_.bold->CalcTextSizeA(bfs, FLT_MAX, 0.0f, s.hub_badge_edition);
        dl->AddText(fonts_.bold, bfs,
                    ImVec2((b0.x + b1.x - bts.x) * 0.5f, cy - bfs * 0.52f),
                    kColAccentHover, s.hub_badge_edition);

        y += plaque_h + S(8.0f);
    }

    // Item 2: PLAY + [ BW ORIGINAL ] (brushed-steel plaque, strictly identical size to BW EDITION)
    {
        const ImVec2 p0(col_x, y);
        const ImVec2 p1(col_x + col_w, y + plaque_h);
        const bool focused = (focus == static_cast<int>(HubItem::PlayOriginal));
        if (handle_hub_hitbox("##hub_original", p0, p1, static_cast<int>(HubItem::PlayOriginal))) {
            state_->SetHubFocus(static_cast<int>(HubItem::PlayOriginal));
            HandleCommand(state_->ApplyAction(NavAction::Confirm, &news_snap.feed), news_snap);
        }

        if (focused) {
            AddRectFilledVerticalGradient(dl, p0, p1,
                                          ColRgba(0x32, 0x3B, 0x4B, 255),
                                          ColRgba(0x25, 0x2D, 0x3A, 255),
                                          S(7.0f));
            dl->AddRect(p0, p1, ColRgba(0xC4, 0xD4, 0xEC, 162), S(7.0f), 0, 1.0f);
            dl->AddRectFilled(ImVec2(p0.x, p0.y + S(7.0f)),
                              ImVec2(p0.x + S(3.0f), p1.y - S(7.0f)),
                              kColSteelFocus, S(1.5f));
        } else {
            AddRectFilledVerticalGradient(dl, p0, p1,
                                          ColRgba(34, 41, 52, 192),
                                          ColRgba(23, 28, 36, 196),
                                          S(7.0f));
            dl->AddRect(p0, p1, ColRgba(182, 198, 222, 64), S(7.0f), 0, 1.0f);
        }

        const float cy = (p0.y + p1.y) * 0.5f;
        const ImU32 fg = focused ? ColRgba(0xF4, 0xF7, 0xFC, 255) : ColRgba(0xD2, 0xDC, 0xEB, 255);
        DrawPlayTriangleOutline(dl, ImVec2(p0.x + S(24.0f), cy), S(11.0f), fg, S(1.5f));

        const float fs = S(16.0f);
        dl->AddText(fonts_.bold, fs, ImVec2(p0.x + S(42.0f), cy - fs * 0.52f), fg, s.hub_play);

        // Right-aligned [ BW ORIGINAL ] badge (strictly 112 x 24 px)
        const ImVec2 b0(p1.x - S(16.0f) - badge_w, cy - badge_h * 0.5f);
        const ImVec2 b1(p1.x - S(16.0f), cy + badge_h * 0.5f);
        dl->AddRectFilled(b0, b1,
                          focused ? ColRgba(203, 218, 238, 42) : ColRgba(16, 20, 27, 170),
                          S(4.0f));
        dl->AddRect(b0, b1,
                    focused ? ColRgba(210, 224, 244, 148) : ColRgba(176, 194, 218, 90),
                    S(4.0f), 0, 1.0f);
        const float bfs = S(11.0f);
        const ImVec2 bts = fonts_.bold->CalcTextSizeA(bfs, FLT_MAX, 0.0f, s.hub_badge_original);
        dl->AddText(fonts_.bold, bfs,
                    ImVec2((b0.x + b1.x - bts.x) * 0.5f, cy - bfs * 0.52f),
                    focused ? ColRgba(0xED, 0xF2, 0xFA, 255) : ColRgba(0xB9, 0xC7, 0xDB, 255),
                    s.hub_badge_original);

        y += plaque_h + S(14.0f);
    }

    // Items 3 & 4: Settings & Exit (40px minimal forged buttons)
    auto draw_minimal_hub_btn = [&](const char* id, const char* label, HubItem item) {
        const ImVec2 p0(col_x, y);
        const ImVec2 p1(col_x + col_w, y + S(40.0f));
        const int idx = static_cast<int>(item);
        const bool focused = (focus == idx);
        if (handle_hub_hitbox(id, p0, p1, idx)) {
            state_->SetHubFocus(idx);
            HandleCommand(state_->ApplyAction(NavAction::Confirm, &news_snap.feed), news_snap);
        }

        const ImU32 bg = focused ? ColRgba(35, 41, 52, 242) : ColRgba(20, 24, 31, 162);
        const ImU32 border = focused ? ColRgba(0xF0, 0x95, 0x36, 118) : ColRgba(255, 255, 255, 22);
        dl->AddRectFilled(p0, p1, bg, S(7.0f));
        dl->AddRect(p0, p1, border, S(7.0f), 0, 1.0f);
        if (focused) {
            dl->AddRectFilled(ImVec2(p0.x, p0.y + S(7.0f)),
                              ImVec2(p0.x + S(3.0f), p1.y - S(7.0f)),
                              kColAccent, S(1.5f));
        }

        const float fs = S(14.5f);
        ImFont* font = focused ? fonts_.semibold : fonts_.regular;
        dl->AddText(font, fs, ImVec2(p0.x + S(16.0f), (p0.y + p1.y) * 0.5f - fs * 0.52f),
                    focused ? kColTextPrimary : ColRgba(0xB9, 0xC3, 0xD3, 255), label);
    };

    draw_minimal_hub_btn("##hub_settings", s.hub_settings, HubItem::Settings);
    y += S(40.0f + 6.0f);
    draw_minimal_hub_btn("##hub_exit", s.hub_exit, HubItem::Exit);

    // Bottom-right corner cluster: standalone 64x64 BW medallion hallmark (ZERO text) +
    // optional 274x64 News preview card rendered ONLY when feed has content and not dismissed.
    const float med_size = S(64.0f);
    const float med_x1 = w - S(28.0f);
    const float med_x0 = med_x1 - med_size;
    const float med_y1 = body_h - S(18.0f);
    const float med_y0 = med_y1 - med_size;

    if (medallion_tex_.IsValid()) {
        // Soft drop shadow halo behind circular medallion
        dl->AddCircleFilled(ImVec2((med_x0 + med_x1) * 0.5f, (med_y0 + med_y1) * 0.5f + S(3.0f)),
                            med_size * 0.49f, ColRgba(0, 0, 0, 130), 32);
        dl->AddImage(ToImTexRef(medallion_tex_.srv), ImVec2(med_x0, med_y0), ImVec2(med_x1, med_y1));
    }

    const bool show_news_card = news_snap.HasContent() && !state_->IsNewsCardDismissed();
    if (show_news_card) {
        const float card_w = S(274.0f);
        const float card_h = S(64.0f);
        const ImVec2 c1(med_x0 - S(12.0f), med_y1);
        const ImVec2 c0(c1.x - card_w, c1.y - card_h);

        // Close [x] button top-right inside card (submitted AFTER card with SetNextItemAllowOverlap
        // so the nested close button always takes click/hover priority over the card underneath).
        const float close_sz = S(18.0f);
        const ImVec2 x0(c1.x - S(5.0f) - close_sz, c0.y + S(5.0f));
        const ImVec2 x1(c1.x - S(5.0f), c0.y + S(5.0f) + close_sz);

        ImGui::SetCursorScreenPos(c0);
        ImGui::SetNextItemAllowOverlap();
        const bool card_clicked = ImGui::InvisibleButton("##news_card_open", ImVec2(card_w, card_h));
        const bool card_raw_hovered = ImGui::IsItemHovered();

        ImGui::SetCursorScreenPos(x0);
        const bool close_clicked = ImGui::InvisibleButton("##news_card_close", ImVec2(close_sz, close_sz));
        const bool close_hovered = ImGui::IsItemHovered();
        const bool card_hovered = card_raw_hovered && !close_hovered;

        if (close_hovered || card_hovered) {
            ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
        }
        if (close_clicked) {
            state_->DismissNewsCard();
        } else if (card_clicked && !close_hovered) {
            state_->OpenNewsScreen(&news_snap.feed);
            news_focus_scroll_pending_ = true;
        }

        const ImU32 card_bg = card_hovered ? ColRgba(24, 29, 39, 240) : ColRgba(19, 23, 31, 226);
        const ImU32 card_border = card_hovered ? ColRgba(0xF0, 0x95, 0x36, 130) : ColRgba(0x2A, 0x31, 0x3E, 255);
        dl->AddRectFilled(c0, c1, card_bg, S(7.0f));
        dl->AddRect(c0, c1, card_border, S(7.0f), 0, 1.0f);

        // Eyebrow row: amber dot + NEWS + [Y]
        float tx = c0.x + S(12.0f);
        const float ty0 = c0.y + S(9.0f);
        dl->AddCircleFilled(ImVec2(tx + S(2.5f), ty0 + S(5.0f)), S(2.6f), kColAccent);
        tx += S(10.0f);
        const float eye_fs = S(10.0f);
        dl->AddText(fonts_.bold, eye_fs, ImVec2(tx, ty0), kColAccent, s.news_card_eyebrow);
        tx += fonts_.bold->CalcTextSizeA(eye_fs, FLT_MAX, 0.0f, s.news_card_eyebrow).x + S(6.0f);

        const float yk_w = S(16.0f);
        const float yk_h = S(13.0f);
        dl->AddRectFilled(ImVec2(tx, ty0 - S(1.0f)), ImVec2(tx + yk_w, ty0 - S(1.0f) + yk_h),
                          ColRgba(255, 255, 255, 18), S(3.0f));
        dl->AddRect(ImVec2(tx, ty0 - S(1.0f)), ImVec2(tx + yk_w, ty0 - S(1.0f) + yk_h),
                    ColRgba(255, 255, 255, 38), S(3.0f), 0, 1.0f);
        const float yk_fs = S(9.5f);
        const float yw = fonts_.bold->CalcTextSizeA(yk_fs, FLT_MAX, 0.0f, "Y").x;
        dl->AddText(fonts_.bold, yk_fs, ImVec2(tx + (yk_w - yw) * 0.5f, ty0), kColTextMuted, "Y");

        // Headline + subtitle (prefer latest recent news item, else first release),
        // normalized to guarantee zero U+2014 em dashes or control chars reach visible UI.
        std::string headline;
        std::string subtitle;
        if (!news_snap.feed.news.empty()) {
            headline = SanitizeDisplayText(news_snap.feed.news.front().title);
            subtitle = SanitizeDisplayText(news_snap.feed.news.front().subtitle);
        } else if (!news_snap.feed.releases.empty()) {
            headline = SanitizeDisplayText(news_snap.feed.releases.front().title);
            subtitle = SanitizeDisplayText(news_snap.feed.releases.front().subtitle);
        }

        const float text_max_w = card_w - S(38.0f);
        DrawEllipsizedText(dl, fonts_.bold, S(12.5f),
                           ImVec2(c0.x + S(12.0f), c0.y + S(24.0f)),
                           kColTextPrimary, headline, text_max_w);
        DrawEllipsizedText(dl, fonts_.regular, S(11.5f),
                           ImVec2(c0.x + S(12.0f), c0.y + S(42.0f)),
                           kColTextHint, subtitle, text_max_w);

        // Close X icon
        if (close_hovered) {
            dl->AddRectFilled(x0, x1, ColRgba(255, 255, 255, 22), S(4.0f));
        }
        DrawCloseCross(dl, ImVec2((x0.x + x1.x) * 0.5f, (x0.y + x1.y) * 0.5f),
                       S(3.8f), close_hovered ? kColTextPrimary : kColTextSubtle, S(1.4f));
    }

    // Bottom 40px control bar
    std::vector<std::pair<std::string_view, std::string_view>> prompts = {
        {"A / Enter", s.prompt_select},
        {"\xE2\x86\x91\xE2\x86\x93", s.prompt_navigate},
        {"B / Esc", s.prompt_exit}
    };
    if (show_news_card) {
        prompts.insert(prompts.begin() + 2, {"Y", s.prompt_news});
    }
    DrawControlBar(dl, w, h, state_->GetHubHint(focus), prompts);
}

void LauncherApp::DrawOverlayHeader(ImDrawList* dl,
                                    float w,
                                    std::string_view title,
                                    bool show_tabs,
                                    bool is_news,
                                    const NewsFeedSnapshot* news_snap) {
    const float hdr_h = S(kHeaderHeight);
    dl->AddRectFilled(ImVec2(0.0f, 0.0f), ImVec2(w, hdr_h), ColRgba(13, 16, 21, 130));
    dl->AddLine(ImVec2(0.0f, hdr_h), ImVec2(w, hdr_h), kColHairline, 1.0f);

    // Left Back button: ◀ Title
    const float title_fs = S(17.0f);
    const float text_w = fonts_.bold->CalcTextSizeA(title_fs, FLT_MAX, 0.0f,
                                                    title.data(), title.data() + title.size()).x;
    const ImVec2 b0(S(24.0f), S(10.0f));
    const ImVec2 b1(b0.x + S(26.0f) + text_w + S(12.0f), hdr_h - S(10.0f));

    ImGui::SetCursorScreenPos(b0);
    const bool back_clicked = ImGui::InvisibleButton("##overlay_back", ImVec2(b1.x - b0.x, b1.y - b0.y));
    const bool back_hovered = ImGui::IsItemHovered();
    if (back_hovered) {
        ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    }
    if (back_clicked) {
        dragging_slider_ = false;
        PersistSettingsIfDirty();
        state_->GoBack();
    }

    if (back_hovered) {
        dl->AddRectFilled(b0, b1, ColRgba(255, 255, 255, 14), S(6.0f));
    }
    const float cy = (b0.y + b1.y) * 0.5f;
    DrawLeftTriangle(dl, ImVec2(b0.x + S(12.0f), cy), S(9.0f), kColAccent);
    dl->AddText(fonts_.bold, title_fs, ImVec2(b0.x + S(26.0f), cy - title_fs * 0.52f),
                back_hovered ? kColAccent : kColTextPrimary,
                title.data(), title.data() + title.size());

    if (show_tabs) {
        // Right-aligned 4 category tabs with [LB] and [RB] keycap indicators
        const float tab_fs = S(13.5f);
        const float pill_fs = S(10.0f);
        const float pad_tab_x = S(12.0f);
        const float tab_gap = S(6.0f);

        std::array<float, 4> tab_ws{};
        float tabs_total = 0.0f;
        for (int i = 0; i < 4; ++i) {
            const auto lbl = state_->GetTabLabel(static_cast<SettingsTab>(i));
            tab_ws[static_cast<size_t>(i)] =
                fonts_.semibold->CalcTextSizeA(tab_fs, FLT_MAX, 0.0f,
                                               lbl.data(), lbl.data() + lbl.size()).x +
                pad_tab_x * 2.0f;
            tabs_total += tab_ws[static_cast<size_t>(i)];
            if (i + 1 < 4) {
                tabs_total += tab_gap;
            }
        }

        const float cap_w = S(26.0f);
        const float cap_h = S(19.0f);
        const float group_w = cap_w + S(8.0f) + tabs_total + S(8.0f) + cap_w;
        float x = w - S(28.0f) - group_w;

        auto draw_cap = [&](const char* txt, float cx) {
            const ImVec2 k0(cx, hdr_h * 0.5f - cap_h * 0.5f);
            const ImVec2 k1(cx + cap_w, hdr_h * 0.5f + cap_h * 0.5f);
            dl->AddRectFilled(k0, k1, ColRgba(255, 255, 255, 18), S(4.0f));
            dl->AddRect(k0, k1, ColRgba(255, 255, 255, 38), S(4.0f), 0, 1.0f);
            const float tw = fonts_.bold->CalcTextSizeA(pill_fs, FLT_MAX, 0.0f, txt).x;
            dl->AddText(fonts_.bold, pill_fs,
                        ImVec2(k0.x + (cap_w - tw) * 0.5f, hdr_h * 0.5f - pill_fs * 0.52f),
                        kColTextMuted, txt);
        };

        draw_cap("LB", x);
        x += cap_w + S(8.0f);

        for (int i = 0; i < 4; ++i) {
            const auto tab = static_cast<SettingsTab>(i);
            const auto lbl = state_->GetTabLabel(tab);
            const float tw = tab_ws[static_cast<size_t>(i)];
            const ImVec2 t0(x, S(11.0f));
            const ImVec2 t1(x + tw, hdr_h - S(11.0f));

            char btn_id[32]{};
            std::snprintf(btn_id, sizeof(btn_id), "##settings_tab_%d", i);
            ImGui::SetCursorScreenPos(t0);
            const bool clicked = ImGui::InvisibleButton(btn_id, ImVec2(tw, t1.y - t0.y));
            const bool hovered = ImGui::IsItemHovered();
            if (hovered) {
                ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
            }
            if (clicked) {
                dragging_slider_ = false;
                PersistSettingsIfDirty();
                state_->SetSettingsTab(tab);
            }

            const bool active = (state_->ActiveSettingsTab() == tab);
            if (active) {
                dl->AddRectFilled(t0, t1, ColRgba(0xF0, 0x95, 0x36, 32), S(5.0f));
                dl->AddRect(t0, t1, ColRgba(0xF0, 0x95, 0x36, 115), S(5.0f), 0, 1.0f);
                dl->AddRectFilled(ImVec2(t0.x + S(8.0f), hdr_h - S(2.5f)),
                                  ImVec2(t1.x - S(8.0f), hdr_h),
                                  kColAccent, S(1.0f));
            } else if (hovered) {
                dl->AddRectFilled(t0, t1, ColRgba(255, 255, 255, 16), S(5.0f));
            }

            dl->AddText(active ? fonts_.semibold : fonts_.regular, tab_fs,
                        ImVec2(t0.x + pad_tab_x, (t0.y + t1.y) * 0.5f - tab_fs * 0.52f),
                        active ? kColAccentHover : (hovered ? kColTextPrimary : kColTextMuted),
                        lbl.data(), lbl.data() + lbl.size());
            x += tw + tab_gap;
        }

        x += S(2.0f);
        draw_cap("RB", x);
    } else if (is_news) {
        const bool fetching = (news_snap != nullptr && news_snap->is_fetching);
        const std::string_view badge = fetching
                                           ? std::string_view(state_->Strings().news_refreshing)
                                           : std::string_view("basov.link/bw-news.json");
        const float bfs = S(11.5f);
        const float bw = fonts_.semibold->CalcTextSizeA(bfs, FLT_MAX, 0.0f,
                                                        badge.data(), badge.data() + badge.size()).x +
                         S(18.0f);
        const float bh = S(24.0f);
        const ImVec2 p1(w - S(28.0f), hdr_h * 0.5f + bh * 0.5f);
        const ImVec2 p0(p1.x - bw, hdr_h * 0.5f - bh * 0.5f);

        dl->AddRectFilled(p0, p1, fetching ? kColAccentSoft : ColRgba(255, 255, 255, 12), S(5.0f));
        dl->AddRect(p0, p1, fetching ? kColAccentBorder : ColRgba(255, 255, 255, 22), S(5.0f), 0, 1.0f);
        dl->AddText(fonts_.semibold, bfs,
                    ImVec2(p0.x + S(9.0f), hdr_h * 0.5f - bfs * 0.52f),
                    fetching ? kColAccentHover : kColTextSubtle,
                    badge.data(), badge.data() + badge.size());
    }
}

void LauncherApp::DrawAboutScreen(ImDrawList* dl, float w, float h) {
    const auto& s = state_->Strings();
    DrawOverlayHeader(dl, w, s.brand_name, /*show_tabs=*/false, /*is_news=*/false, nullptr);

    const float top_y = S(kHeaderHeight);
    const float bot_y = h - S(kControlBarHeight);
    const float card_w = S(652.0f);
    const float card_h = S(322.0f);
    const ImVec2 c0((w - card_w) * 0.5f, top_y + (bot_y - top_y - card_h) * 0.5f);
    const ImVec2 c1(c0.x + card_w, c0.y + card_h);

    dl->AddRectFilled(c0, c1, ColRgba(20, 24, 32, 224), S(9.0f));
    dl->AddRect(c0, c1, ColRgba(255, 255, 255, 28), S(9.0f), 0, 1.0f);

    const float pad_x = S(26.0f);
    float y = c0.y + S(22.0f);

    // Header row: 68x68 medallion + title + version/edition pills
    const float med_sz = S(68.0f);
    if (medallion_tex_.IsValid()) {
        dl->AddCircleFilled(ImVec2(c0.x + pad_x + med_sz * 0.5f, y + med_sz * 0.5f + S(2.0f)),
                            med_sz * 0.48f, ColRgba(0, 0, 0, 120), 32);
        dl->AddImage(ToImTexRef(medallion_tex_.srv),
                     ImVec2(c0.x + pad_x, y),
                     ImVec2(c0.x + pad_x + med_sz, y + med_sz));
    }

    const float info_x = c0.x + pad_x + med_sz + S(18.0f);
    const float title_fs = S(21.5f);
    dl->AddText(fonts_.bold, title_fs, ImVec2(info_x, y + S(6.0f)), kColTextPrimary, s.about_title);

    // Meta pills: version (amber) + detected retail edition
    const std::string ver_label = std::string("v") + BW_LAUNCHER_VERSION_STR;
    const std::string_view edition_label = GetEditionBadgeLabel(state_->Edition(), s);
    const float pill_fs = S(11.5f);
    const float pill_h = S(22.0f);
    const float pill_y = y + S(36.0f);
    float px = info_x;

    auto draw_pill = [&](std::string_view text, bool amber) {
        const float pw = fonts_.bold->CalcTextSizeA(pill_fs, FLT_MAX, 0.0f,
                                                    text.data(), text.data() + text.size()).x +
                         S(18.0f);
        dl->AddRectFilled(ImVec2(px, pill_y), ImVec2(px + pw, pill_y + pill_h),
                          amber ? kColAccentSoft : ColRgba(255, 255, 255, 16), S(4.0f));
        dl->AddRect(ImVec2(px, pill_y), ImVec2(px + pw, pill_y + pill_h),
                    amber ? ColRgba(0xF0, 0x95, 0x36, 112) : ColRgba(255, 255, 255, 32),
                    S(4.0f), 0, 1.0f);
        dl->AddText(fonts_.bold, pill_fs,
                    ImVec2(px + S(9.0f), pill_y + pill_h * 0.5f - pill_fs * 0.52f),
                    amber ? kColAccentHover : ColRgba(0xCB, 0xD4, 0xE1, 255),
                    text.data(), text.data() + text.size());
        px += pw + S(8.0f);
    };

    draw_pill(ver_label, /*amber=*/true);
    draw_pill(edition_label, /*amber=*/false);

    y += med_sz + S(18.0f);

    // Clean-room copy paragraphs (wrapped cleanly inside card)
    const float copy_fs = S(13.0f);
    const float wrap_w = card_w - pad_x * 2.0f;
    const ImVec2 sz1 = fonts_.regular->CalcTextSizeA(copy_fs, FLT_MAX, wrap_w, s.about_copy_1);
    dl->AddText(fonts_.regular, copy_fs, ImVec2(c0.x + pad_x, y),
                ColRgba(0xC2, 0xCB, 0xDA, 255), s.about_copy_1, nullptr, wrap_w);
    y += sz1.y + S(10.0f);

    const ImVec2 sz2 = fonts_.regular->CalcTextSizeA(copy_fs, FLT_MAX, wrap_w, s.about_copy_2);
    dl->AddText(fonts_.regular, copy_fs, ImVec2(c0.x + pad_x, y),
                ColRgba(0xA7, 0xB2, 0xC4, 255), s.about_copy_2, nullptr, wrap_w);
    y += sz2.y + S(16.0f);

    // Divider
    const float div_y = std::min(y, c1.y - S(62.0f));
    dl->AddLine(ImVec2(c0.x + pad_x, div_y), ImVec2(c1.x - pad_x, div_y),
                ColRgba(255, 255, 255, 22), 1.0f);

    // Canonical links row (wrap cleanly if needed)
    float lx = c0.x + pad_x;
    float ly = div_y + S(15.0f);
    const float link_fs = S(12.0f);
    const float link_h = S(27.0f);
    const float link_gap = S(8.0f);
    const int link_focus = state_->AboutLinkFocus();

    for (size_t i = 0; i < kCanonicalAboutLinks.size(); ++i) {
        const auto& link = kCanonicalAboutLinks[i];
        const float lw = fonts_.semibold->CalcTextSizeA(link_fs, FLT_MAX, 0.0f, link.label).x + S(20.0f);
        if (lx + lw > c1.x - pad_x && lx > c0.x + pad_x) {
            lx = c0.x + pad_x;
            ly += link_h + S(6.0f);
        }

        const ImVec2 p0(lx, ly);
        const ImVec2 p1(lx + lw, ly + link_h);

        char id[32]{};
        std::snprintf(id, sizeof(id), "##about_link_%zu", i);
        ImGui::SetCursorScreenPos(p0);
        const bool clicked = ImGui::InvisibleButton(id, ImVec2(lw, link_h));
        if (ImGui::IsItemHovered()) {
            ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
            if (mouse_moved_this_frame_) {
                state_->SetAboutLinkFocus(static_cast<int>(i));
            }
        }
        if (clicked) {
            state_->SetAboutLinkFocus(static_cast<int>(i));
            OpenValidatedNewsUrl(link.url);
        }

        const bool focused = (link_focus == static_cast<int>(i));
        dl->AddRectFilled(p0, p1,
                          focused ? ColRgba(0xF0, 0x95, 0x36, 32) : ColRgba(255, 255, 255, 10),
                          S(5.0f));
        dl->AddRect(p0, p1,
                    focused ? ColRgba(0xF0, 0x95, 0x36, 125) : ColRgba(255, 255, 255, 24),
                    S(5.0f), 0, 1.0f);
        dl->AddText(fonts_.semibold, link_fs,
                    ImVec2(p0.x + S(10.0f), (p0.y + p1.y) * 0.5f - link_fs * 0.52f),
                    focused ? kColAccentHover : kColTextMuted,
                    link.label);

        lx += lw + link_gap;
    }

    const std::vector<std::pair<std::string_view, std::string_view>> prompts = {
        {"\xE2\x86\x90\xE2\x86\x92", s.prompt_navigate},
        {"A / Enter", s.prompt_open},
        {"B / Esc", s.prompt_back}
    };
    DrawControlBar(dl, w, h, s.about_footer_hint, prompts);
}

void LauncherApp::DrawSettingsScreen(ImDrawList* dl, float w, float h) {
    const auto& s = state_->Strings();
    DrawOverlayHeader(dl, w, s.settings_title, /*show_tabs=*/true, /*is_news=*/false, nullptr);

    const float body_top = S(kHeaderHeight);
    const float strip_y = h - S(kControlBarHeight + kContextStripHeight);
    const float body_h = strip_y - body_top;

    const auto rows = state_->GetRowsForTab(state_->ActiveSettingsTab());
    const int focused_idx = state_->SettingsRowFocus();

    const float row_x = S(36.0f);
    const float row_w = w - S(72.0f);
    const float row_h = (rows.size() >= 7) ? S(39.0f) : S(42.0f);
    const float row_gap = S(7.0f);
    const float total_rows_h =
        static_cast<float>(rows.size()) * row_h +
        static_cast<float>(rows.empty() ? 0u : rows.size() - 1u) * row_gap;

    float y = body_top + std::max(S(10.0f), std::floor((body_h - total_rows_h) * 0.5f));

    // Release active slider drag cleanly when mouse button is up.
    if (dragging_slider_ && !ImGui::IsMouseDown(ImGuiMouseButton_Left)) {
        dragging_slider_ = false;
        if (slider_drag_dirty_) {
            slider_drag_dirty_ = false;
            PersistSettingsIfDirty(/*force=*/true);
        }
    }

    const NewsFeedSnapshot empty_snap{};
    for (size_t i = 0; i < rows.size(); ++i) {
        const SettingsRowId row_id = rows[i];
        const SettingsControlKind kind = state_->GetControlKind(row_id);
        const bool focused = (focused_idx == static_cast<int>(i));

        const ImVec2 r0(row_x, y);
        const ImVec2 r1(row_x + row_w, y + row_h);
        const float cy = (r0.y + r1.y) * 0.5f;

        // Background & focus chrome
        dl->AddRectFilled(r0, r1, focused ? ColRgba(35, 41, 52, 244) : ColRgba(21, 25, 33, 192), S(6.0f));
        dl->AddRect(r0, r1, focused ? kColAccentBorder : ColRgba(255, 255, 255, 16), S(6.0f), 0, 1.0f);
        if (focused) {
            dl->AddRectFilled(ImVec2(r0.x, r0.y + S(7.0f)),
                              ImVec2(r0.x + S(3.0f), r1.y - S(7.0f)),
                              kColAccent, S(1.5f));
        }

        // Row hover focus (only on mouse motion)
        const ImVec2 mp = ImGui::GetIO().MousePos;
        const bool row_mouse_over =
            (mp.x >= r0.x && mp.x <= r1.x && mp.y >= r0.y && mp.y <= r1.y);
        if (row_mouse_over && mouse_moved_this_frame_ && !dragging_slider_) {
            state_->SetSettingsRowFocus(static_cast<int>(i));
        }

        // Left row label
        const std::string_view label = state_->GetRowLabel(row_id);
        const float lbl_fs = S(14.0f);
        dl->AddText(focused ? fonts_.semibold : fonts_.regular, lbl_fs,
                    ImVec2(r0.x + S(18.0f), cy - lbl_fs * 0.52f),
                    focused ? kColTextPrimary : ColRgba(0xCB, 0xD4, 0xE1, 255),
                    label.data(), label.data() + label.size());

        // Right control area (width = 286px)
        const float ctrl_w = S(286.0f);
        const float ctrl_x1 = r1.x - S(14.0f);
        const float ctrl_x0 = ctrl_x1 - ctrl_w;
        const std::string val_str = state_->FormatRowValue(row_id);

        if (kind == SettingsControlKind::Selector) {
            const float arrow_sz = S(26.0f);
            const ImVec2 l0(ctrl_x0, cy - arrow_sz * 0.5f);
            const ImVec2 l1(ctrl_x0 + arrow_sz, cy + arrow_sz * 0.5f);
            const ImVec2 rt0(ctrl_x1 - arrow_sz, cy - arrow_sz * 0.5f);
            const ImVec2 rt1(ctrl_x1, cy + arrow_sz * 0.5f);

            char id_l[32]{};
            char id_r[32]{};
            char id_c[32]{};
            std::snprintf(id_l, sizeof(id_l), "##sel_l_%zu", i);
            std::snprintf(id_r, sizeof(id_r), "##sel_r_%zu", i);
            std::snprintf(id_c, sizeof(id_c), "##sel_c_%zu", i);

            ImGui::SetCursorScreenPos(l0);
            const bool click_l = ImGui::InvisibleButton(id_l, ImVec2(arrow_sz, arrow_sz));
            const bool hov_l = ImGui::IsItemHovered();

            ImGui::SetCursorScreenPos(rt0);
            const bool click_r = ImGui::InvisibleButton(id_r, ImVec2(arrow_sz, arrow_sz));
            const bool hov_r = ImGui::IsItemHovered();

            ImGui::SetCursorScreenPos(ImVec2(l1.x, r0.y));
            const bool click_c = ImGui::InvisibleButton(id_c, ImVec2(rt0.x - l1.x, row_h));
            if (hov_l || hov_r || ImGui::IsItemHovered()) {
                ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
            }

            if (click_l) {
                state_->SetSettingsRowFocus(static_cast<int>(i));
                HandleCommand(state_->AdjustSettingRow(row_id, -1, 0), empty_snap);
            } else if (click_r || click_c) {
                state_->SetSettingsRowFocus(static_cast<int>(i));
                HandleCommand(state_->AdjustSettingRow(row_id, 1, 0), empty_snap);
            }

            auto draw_arrow_btn = [&](ImVec2 a0, ImVec2 a1, bool left, bool hovered) {
                if (hovered) {
                    dl->AddRectFilled(a0, a1, ColRgba(0xF0, 0x95, 0x36, 44), S(5.0f));
                    dl->AddRect(a0, a1, ColRgba(0xF0, 0x95, 0x36, 105), S(5.0f), 0, 1.0f);
                }
                const ImU32 col = hovered ? kColAccentHover : (focused ? kColAccent : kColTextSubtle);
                const ImVec2 c((a0.x + a1.x) * 0.5f, (a0.y + a1.y) * 0.5f);
                if (left) {
                    DrawLeftTriangle(dl, c, S(8.0f), col);
                } else {
                    DrawPlayTriangleFilled(dl, c, S(8.0f), col);
                }
            };

            draw_arrow_btn(l0, l1, /*left=*/true, hov_l);
            draw_arrow_btn(rt0, rt1, /*left=*/false, hov_r);

            const float vfs = S(13.5f);
            const float val_avail = (rt0.x - l1.x) - S(8.0f);
            const ImVec2 vts = fonts_.semibold->CalcTextSizeA(vfs, FLT_MAX, 0.0f,
                                                              val_str.c_str(),
                                                              val_str.c_str() + val_str.size());
            const float vx = l1.x + std::max(S(4.0f), ((rt0.x - l1.x) - vts.x) * 0.5f);
            DrawEllipsizedText(dl, fonts_.semibold, vfs, ImVec2(vx, cy - vfs * 0.52f),
                               focused ? ColRgba(255, 255, 255, 255) : kColTextPrimary,
                               val_str, val_avail);
        } else if (kind == SettingsControlKind::Slider) {
            // Compute normalized slider position [0..1]
            float norm = 0.0f;
            const auto& cur = state_->CurrentSettings();
            if (row_id == SettingsRowId::BaseFov) {
                norm = (cur.base_fov - kMinBaseFov) / (kMaxBaseFov - kMinBaseFov);
            } else if (row_id == SettingsRowId::SfxVolume) {
                norm = static_cast<float>(cur.sfx_volume) / 100.0f;
            } else if (row_id == SettingsRowId::MusicVolume) {
                norm = static_cast<float>(cur.music_volume) / 100.0f;
            } else if (row_id == SettingsRowId::MouseSensitivity) {
                norm = (cur.mouse_sensitivity - kMinMouseSensitivity) /
                       (kMaxMouseSensitivity - kMinMouseSensitivity);
            }
            norm = std::clamp(norm, 0.0f, 1.0f);

            const float readout_w = S(104.0f);
            const float track_x0 = ctrl_x0 + S(6.0f);
            const float track_x1 = ctrl_x1 - readout_w - S(12.0f);
            const float track_w = std::max(S(40.0f), track_x1 - track_x0);
            const float track_h = S(6.0f);
            const float hit_h = S(26.0f);

            char id_sl[32]{};
            std::snprintf(id_sl, sizeof(id_sl), "##slider_%zu", i);
            ImGui::SetCursorScreenPos(ImVec2(track_x0 - S(8.0f), cy - hit_h * 0.5f));
            ImGui::InvisibleButton(id_sl, ImVec2(track_w + S(16.0f), hit_h));
            const bool hovered = ImGui::IsItemHovered();
            if (hovered || (dragging_slider_ && active_slider_row_ == row_id)) {
                ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
            }

            if (hovered && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
                state_->SetSettingsRowFocus(static_cast<int>(i));
                dragging_slider_ = true;
                active_slider_row_ = row_id;
            }

            if (dragging_slider_ && active_slider_row_ == row_id) {
                const float t = std::clamp((mp.x - track_x0) / track_w, 0.0f, 1.0f);
                Settings& ms = state_->MutableSettings();
                const Settings before = ms;
                if (row_id == SettingsRowId::BaseFov) {
                    ms.base_fov = std::round(kMinBaseFov + t * (kMaxBaseFov - kMinBaseFov));
                } else if (row_id == SettingsRowId::SfxVolume) {
                    ms.sfx_volume = static_cast<int>(std::lround(t * 20.0f)) * 5;
                } else if (row_id == SettingsRowId::MusicVolume) {
                    ms.music_volume = static_cast<int>(std::lround(t * 20.0f)) * 5;
                } else if (row_id == SettingsRowId::MouseSensitivity) {
                    const int tenths = static_cast<int>(std::lround(1.0f + t * 29.0f));
                    ms.mouse_sensitivity = static_cast<float>(tenths) * 0.1f;
                }
                SanitizeSettings(ms);
                if (ms != before) {
                    slider_drag_dirty_ = true;
                }
                norm = t;
            }

            // Track background
            dl->AddRectFilled(ImVec2(track_x0, cy - track_h * 0.5f),
                              ImVec2(track_x1, cy + track_h * 0.5f),
                              ColRgba(255, 255, 255, 26), track_h * 0.5f);
            // Filled amber track
            const float fill_x = track_x0 + track_w * norm;
            if (fill_x > track_x0 + 1.0f) {
                dl->AddRectFilled(ImVec2(track_x0, cy - track_h * 0.5f),
                                  ImVec2(fill_x, cy + track_h * 0.5f),
                                  (focused || hovered) ? kColAccentHover : kColAccent,
                                  track_h * 0.5f);
            }
            // Knob
            const float knob_r = (focused || hovered || (dragging_slider_ && active_slider_row_ == row_id))
                                     ? S(7.0f)
                                     : S(5.8f);
            if (focused || hovered) {
                dl->AddCircleFilled(ImVec2(fill_x, cy), knob_r + S(3.0f), ColRgba(0xF0, 0x95, 0x36, 56), 20);
            }
            dl->AddCircleFilled(ImVec2(fill_x, cy), knob_r, kColTextPrimary, 20);
            dl->AddCircle(ImVec2(fill_x, cy), knob_r, kColAccent, 20, S(1.6f));

            // Right-aligned tabular readout (amber highlight when Hor+ widens Base FOV)
            const std::string live_val = state_->FormatRowValue(row_id);
            const bool is_horplus_widened =
                (row_id == SettingsRowId::BaseFov &&
                 state_->CurrentSettings().auto_fov &&
                 state_->GetFovPreview().is_widescreen);
            const float vfs = S(13.5f);
            const ImVec2 vts = fonts_.semibold->CalcTextSizeA(vfs, FLT_MAX, 0.0f,
                                                              live_val.c_str(),
                                                              live_val.c_str() + live_val.size());
            dl->AddText(is_horplus_widened ? fonts_.bold : fonts_.semibold, vfs,
                        ImVec2(ctrl_x1 - vts.x, cy - vfs * 0.52f),
                        is_horplus_widened ? kColAccentHover
                                           : (focused ? ColRgba(255, 255, 255, 255) : kColTextPrimary),
                        live_val.c_str(), live_val.c_str() + live_val.size());
        } else {
            // Toggle primitive (On/Off or Skip/Play)
            bool is_on = false;
            const auto& cur = state_->CurrentSettings();
            if (row_id == SettingsRowId::VSync) {
                is_on = cur.vsync;
            } else if (row_id == SettingsRowId::AutoFov) {
                is_on = cur.auto_fov;
            } else if (row_id == SettingsRowId::InvertY) {
                is_on = cur.invert_y;
            } else if (row_id == SettingsRowId::SkipIntro) {
                is_on = cur.skip_intro;
            } else if (row_id == SettingsRowId::PauseUnfocused) {
                is_on = cur.pause_unfocused;
            }

            char id_tg[32]{};
            std::snprintf(id_tg, sizeof(id_tg), "##toggle_%zu", i);
            ImGui::SetCursorScreenPos(ImVec2(ctrl_x0, r0.y));
            const bool clicked = ImGui::InvisibleButton(id_tg, ImVec2(ctrl_w, row_h));
            if (ImGui::IsItemHovered()) {
                ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
            }
            if (clicked) {
                state_->SetSettingsRowFocus(static_cast<int>(i));
                HandleCommand(state_->AdjustSettingRow(row_id, 1, 0), empty_snap);
            }

            const float pill_w = S(42.0f);
            const float pill_h = S(22.0f);
            const float vfs = S(13.5f);
            const ImVec2 vts = fonts_.semibold->CalcTextSizeA(vfs, FLT_MAX, 0.0f,
                                                              val_str.c_str(),
                                                              val_str.c_str() + val_str.size());

            const float txt_x = ctrl_x1 - vts.x;
            dl->AddText(fonts_.semibold, vfs, ImVec2(txt_x, cy - vfs * 0.52f),
                        is_on ? (focused ? kColAccentHover : kColAccent) : kColTextMuted,
                        val_str.c_str(), val_str.c_str() + val_str.size());

            const ImVec2 t1(txt_x - S(12.0f), cy + pill_h * 0.5f);
            const ImVec2 t0(t1.x - pill_w, cy - pill_h * 0.5f);
            dl->AddRectFilled(t0, t1,
                              is_on ? ColRgba(0xF0, 0x95, 0x36, 195) : ColRgba(52, 60, 74, 210),
                              pill_h * 0.5f);
            dl->AddRect(t0, t1,
                        is_on ? ColRgba(0xFD, 0xD0, 0x95, 165) : ColRgba(255, 255, 255, 36),
                        pill_h * 0.5f, 0, 1.0f);

            const float thumb_r = S(7.5f);
            const float thumb_x = is_on ? (t1.x - pill_h * 0.5f) : (t0.x + pill_h * 0.5f);
            dl->AddCircleFilled(ImVec2(thumb_x, cy), thumb_r,
                                is_on ? ColRgba(0x11, 0x14, 0x19, 255) : ColRgba(0xD8, 0xE0, 0xEC, 255),
                                20);
        }

        y += row_h + row_gap;
    }

    // Quiet single-line contextual description strip for ONLY the focused row
    dl->AddRectFilled(ImVec2(0.0f, strip_y), ImVec2(w, h - S(kControlBarHeight)), ColRgba(13, 16, 21, 118));
    dl->AddLine(ImVec2(0.0f, strip_y), ImVec2(w, strip_y), ColRgba(255, 255, 255, 14), 1.0f);
    const float scy = strip_y + S(kContextStripHeight) * 0.5f;
    dl->AddCircleFilled(ImVec2(S(38.0f), scy), S(2.8f), ColRgba(0xF0, 0x95, 0x36, 220));
    const std::string_view desc = state_->GetRowDescription(state_->FocusedSettingsRowId());
    const float desc_fs = S(12.5f);
    DrawEllipsizedText(dl, fonts_.regular, desc_fs,
                       ImVec2(S(49.0f), scy - desc_fs * 0.52f),
                       kColTextHint, desc, w - S(85.0f));

    const std::vector<std::pair<std::string_view, std::string_view>> prompts = {
        {"LB / RB", s.prompt_tab},
        {"\xE2\x86\x90\xE2\x86\x92", s.prompt_change},
        {"X / R", s.prompt_reset},
        {"B / Esc", s.prompt_back}
    };
    DrawControlBar(dl, w, h, s.settings_autosave_hint, prompts);
}

void LauncherApp::DrawNewsScreen(ImDrawList* dl, float w, float h, const NewsFeedSnapshot& news_snap) {
    const auto& s = state_->Strings();
    DrawOverlayHeader(dl, w, s.news_title, /*show_tabs=*/false, /*is_news=*/true, &news_snap);

    const float body_top = S(kHeaderHeight);
    const float body_bot = h - S(kControlBarHeight);
    const float pad_x = S(34.0f);
    const float body_w = w - pad_x * 2.0f;
    const float body_h = body_bot - body_top;

    const auto& news_list = news_snap.feed.news;
    const auto& rel_list = news_snap.feed.releases;
    const size_t total = news_list.size() + rel_list.size();

    if (total == 0) {
        const float fs = S(14.0f);
        const std::string_view msg = news_snap.is_fetching ? s.news_refreshing : s.news_empty_hint;
        const ImVec2 ts = fonts_.regular->CalcTextSizeA(fs, FLT_MAX, 0.0f,
                                                        msg.data(), msg.data() + msg.size());
        dl->AddText(fonts_.regular, fs,
                    ImVec2((w - ts.x) * 0.5f, body_top + (body_h - ts.y) * 0.5f),
                    kColTextHint, msg.data(), msg.data() + msg.size());
    } else {
        // Clamp focus if feed shrunk after refresh
        if (state_->NewsFocus() >= static_cast<int>(total)) {
            state_->SetNewsFocus(static_cast<int>(total) - 1, &news_snap.feed);
        }

        ImGui::SetCursorScreenPos(ImVec2(pad_x, body_top + S(12.0f)));
        ImGui::BeginChild("##news_scroll_region",
                          ImVec2(body_w, body_h - S(22.0f)),
                          ImGuiChildFlags_None,
                          ImGuiWindowFlags_NoBackground);
        ImDrawList* cdl = ImGui::GetWindowDrawList();
        const ImVec2 win_pos = ImGui::GetCursorScreenPos();
        const float avail_w = ImGui::GetContentRegionAvail().x;
        const float row_h = S(48.0f);
        const float row_gap = S(6.0f);
        const int focus = state_->NewsFocus();
        float cy_off = 0.0f;

        auto draw_section_heading = [&](const char* heading) {
            const float hfs = S(10.5f);
            cdl->AddText(fonts_.bold, hfs,
                         ImVec2(win_pos.x + S(4.0f), win_pos.y + cy_off),
                         kColAccent, heading);
            cy_off += S(18.0f);
        };

        auto draw_feed_row = [&](size_t flat_idx,
                                 std::string_view raw_date_prefix,
                                 std::string_view raw_title,
                                 std::string_view raw_subtitle,
                                 std::string_view raw_badge,
                                 std::string_view url,
                                 bool amber_badge) {
            const std::string date_prefix = SanitizeDisplayText(raw_date_prefix);
            const std::string title = SanitizeDisplayText(raw_title);
            const std::string subtitle = SanitizeDisplayText(raw_subtitle);
            const std::string badge = SanitizeDisplayText(raw_badge);
            const ImVec2 p0(win_pos.x, win_pos.y + cy_off);
            const ImVec2 p1(win_pos.x + avail_w, p0.y + row_h);
            const bool focused = (focus == static_cast<int>(flat_idx));

            char id[32]{};
            std::snprintf(id, sizeof(id), "##feed_row_%zu", flat_idx);
            ImGui::SetCursorScreenPos(p0);
            const bool clicked = ImGui::InvisibleButton(id, ImVec2(avail_w, row_h));
            if (ImGui::IsItemHovered()) {
                ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
                if (mouse_moved_this_frame_) {
                    state_->SetNewsFocus(static_cast<int>(flat_idx), &news_snap.feed);
                }
            }
            if (focused && news_focus_scroll_pending_) {
                ImGui::SetScrollHereY(0.5f);
                news_focus_scroll_pending_ = false;
            }
            if (clicked) {
                state_->SetNewsFocus(static_cast<int>(flat_idx), &news_snap.feed);
                OpenValidatedNewsUrl(url);
            }

            cdl->AddRectFilled(p0, p1,
                               focused ? ColRgba(35, 41, 52, 244) : ColRgba(21, 25, 33, 192),
                               S(6.0f));
            cdl->AddRect(p0, p1,
                         focused ? kColAccentBorder : ColRgba(255, 255, 255, 16),
                         S(6.0f), 0, 1.0f);
            if (focused) {
                cdl->AddRectFilled(ImVec2(p0.x, p0.y + S(7.0f)),
                                   ImVec2(p0.x + S(3.0f), p1.y - S(7.0f)),
                                   kColAccent, S(1.5f));
            }

            // Right side: optional badge pill + chevron
            float right_limit = p1.x - S(28.0f);
            DrawRightChevron(cdl, ImVec2(p1.x - S(15.0f), (p0.y + p1.y) * 0.5f),
                             S(8.5f), focused ? kColAccent : kColTextSubtle, S(1.7f));

            if (!badge.empty()) {
                const float bfs = S(10.5f);
                const float bw = fonts_.bold->CalcTextSizeA(bfs, FLT_MAX, 0.0f,
                                                            badge.data(), badge.data() + badge.size()).x +
                                 S(16.0f);
                const float bh = S(21.0f);
                const ImVec2 b1(right_limit, (p0.y + p1.y) * 0.5f + bh * 0.5f);
                const ImVec2 b0(b1.x - bw, (p0.y + p1.y) * 0.5f - bh * 0.5f);
                cdl->AddRectFilled(b0, b1,
                                   amber_badge ? kColAccentSoft : ColRgba(255, 255, 255, 16),
                                   S(4.0f));
                cdl->AddRect(b0, b1,
                             amber_badge ? ColRgba(0xF0, 0x95, 0x36, 110) : ColRgba(255, 255, 255, 30),
                             S(4.0f), 0, 1.0f);
                cdl->AddText(fonts_.bold, bfs,
                             ImVec2(b0.x + S(8.0f), (b0.y + b1.y) * 0.5f - bfs * 0.52f),
                             amber_badge ? kColAccentHover : ColRgba(0xCB, 0xD4, 0xE1, 255),
                             badge.data(), badge.data() + badge.size());
                right_limit = b0.x - S(12.0f);
            }

            // Left text column: optional date prefix + title, then subtitle
            float tx = p0.x + S(16.0f);
            const float title_y = p0.y + S(8.0f);
            const float title_fs = S(13.5f);
            if (!date_prefix.empty()) {
                const std::string pref = std::string(date_prefix) + "  \xC2\xB7  ";
                cdl->AddText(fonts_.bold, title_fs, ImVec2(tx, title_y),
                             kColAccentHover, pref.c_str(), pref.c_str() + pref.size());
                tx += fonts_.bold->CalcTextSizeA(title_fs, FLT_MAX, 0.0f,
                                                 pref.c_str(), pref.c_str() + pref.size()).x;
            }
            DrawEllipsizedText(cdl, fonts_.semibold, title_fs,
                               ImVec2(tx, title_y),
                               kColTextPrimary, title, std::max(0.0f, right_limit - tx));

            const float sub_fs = S(12.0f);
            DrawEllipsizedText(cdl, fonts_.regular, sub_fs,
                               ImVec2(p0.x + S(16.0f), p0.y + S(27.0f)),
                               kColTextHint, subtitle,
                               std::max(0.0f, right_limit - (p0.x + S(16.0f))));

            cy_off += row_h + row_gap;
        };

        size_t flat = 0;
        if (!news_list.empty()) {
            draw_section_heading(s.news_section_recent);
            for (const auto& item : news_list) {
                draw_feed_row(flat++, item.date, item.title, item.subtitle,
                              item.badge, item.url, /*amber_badge=*/true);
            }
            if (!rel_list.empty()) {
                cy_off += S(10.0f);
            }
        }
        if (!rel_list.empty()) {
            draw_section_heading(s.news_section_releases);
            for (const auto& item : rel_list) {
                draw_feed_row(flat++, {}, item.title, item.subtitle,
                              item.badge, item.url, /*amber_badge=*/false);
            }
        }

        // Reserve scroll height explicitly so ImGui child scrollbar works when feed is long.
        ImGui::SetCursorScreenPos(ImVec2(win_pos.x, win_pos.y + cy_off));
        ImGui::Dummy(ImVec2(1.0f, 1.0f));
        ImGui::EndChild();
    }

    // Bottom bar left hint shows clean selected URL host/path
    std::string bottom_hint;
    if (total > 0) {
        const size_t idx = std::min(static_cast<size_t>(std::max(0, state_->NewsFocus())), total - 1);
        const std::string& url = (idx < news_list.size())
                                     ? news_list[idx].url
                                     : rel_list[idx - news_list.size()].url;
        bottom_hint = StripUrlScheme(url);
    }

    const std::vector<std::pair<std::string_view, std::string_view>> prompts = {
        {"A / Enter", s.prompt_open},
        {"R", s.prompt_refresh},
        {"B / Esc", s.prompt_back}
    };
    DrawControlBar(dl, w, h, bottom_hint, prompts);
}

bool LauncherApp::RenderFrame(const NewsFeedSnapshot& news_snap) {
    if (!imgui_initialized_ || !imgui_dx11_initialized_ ||
        device_ == nullptr || context_ == nullptr || main_rtv_ == nullptr) {
        return false;
    }

    ImGui_ImplDX11_NewFrame();
    ImGui_ImplWin32_NewFrame();
    ImGui::NewFrame();

    const ImGuiIO& io = ImGui::GetIO();
    const float w = io.DisplaySize.x;
    const float h = io.DisplaySize.y;

    // Detect actual mouse movement so stationary cursor never fights gamepad/keyboard focus.
    if (last_mouse_x_ < 0.0f) {
        last_mouse_x_ = io.MousePos.x;
        last_mouse_y_ = io.MousePos.y;
        mouse_moved_this_frame_ = false;
    } else {
        const float dx = io.MousePos.x - last_mouse_x_;
        const float dy = io.MousePos.y - last_mouse_y_;
        mouse_moved_this_frame_ = (dx * dx + dy * dy) > 0.25f;
        if (mouse_moved_this_frame_) {
            last_mouse_x_ = io.MousePos.x;
            last_mouse_y_ = io.MousePos.y;
        }
    }

    ImGui::SetNextWindowPos(ImVec2(0.0f, 0.0f));
    ImGui::SetNextWindowSize(ImVec2(w, h));
    constexpr ImGuiWindowFlags kRootFlags =
        ImGuiWindowFlags_NoDecoration |
        ImGuiWindowFlags_NoMove |
        ImGuiWindowFlags_NoResize |
        ImGuiWindowFlags_NoSavedSettings |
        ImGuiWindowFlags_NoBringToFrontOnFocus |
        ImGuiWindowFlags_NoScrollbar |
        ImGuiWindowFlags_NoScrollWithMouse;

    if (ImGui::Begin("##UtopiaCityBWRoot", nullptr, kRootFlags)) {
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const LauncherScreen scr = state_->Screen();
        DrawBackdrop(dl, w, h, /*overlay_open=*/scr != LauncherScreen::Hub);

        switch (scr) {
            case LauncherScreen::Hub:
                DrawHubScreen(dl, w, h, news_snap);
                break;
            case LauncherScreen::About:
                DrawAboutScreen(dl, w, h);
                break;
            case LauncherScreen::Settings:
                DrawSettingsScreen(dl, w, h);
                break;
            case LauncherScreen::News:
                DrawNewsScreen(dl, w, h, news_snap);
                break;
        }

        DrawToast(dl, w, h, GetTickCount64());
    }
    ImGui::End();

    ImGui::Render();

    const float clear_col[4] = {0.063f, 0.075f, 0.094f, 1.0f};
    context_->OMSetRenderTargets(1, &main_rtv_, nullptr);
    context_->ClearRenderTargetView(main_rtv_, clear_col);
    ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
    return true;
}

LRESULT CALLBACK LauncherApp::StaticWndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    LauncherApp* self = nullptr;
    if (msg == WM_NCCREATE) {
        const auto* cs = reinterpret_cast<const CREATESTRUCTW*>(lparam);
        self = static_cast<LauncherApp*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    } else {
        self = reinterpret_cast<LauncherApp*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }

    if (self != nullptr) {
        return self->HandleWndProc(hwnd, msg, wparam, lparam);
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

LRESULT LauncherApp::HandleWndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    if (ImGui_ImplWin32_WndProcHandler(hwnd, msg, wparam, lparam)) {
        return TRUE;
    }

    switch (msg) {
        case WM_SIZE:
            if (wparam != SIZE_MINIMIZED) {
                pending_resize_w_ = LOWORD(lparam);
                pending_resize_h_ = HIWORD(lparam);
            }
            return 0;

        case WM_DPICHANGED: {
            const UINT new_dpi = HIWORD(wparam);
            if (new_dpi >= 96) {
                ApplyDpiScale(static_cast<float>(new_dpi) / 96.0f);
            }
            const auto* suggested = reinterpret_cast<const RECT*>(lparam);
            if (suggested != nullptr) {
                SetWindowPos(hwnd,
                             nullptr,
                             suggested->left,
                             suggested->top,
                             suggested->right - suggested->left,
                             suggested->bottom - suggested->top,
                             SWP_NOZORDER | SWP_NOACTIVATE);
            }
            return 0;
        }

        case WM_KEYDOWN: {
            if (state_) {
                const uint32_t vk = static_cast<uint32_t>(wparam);
                const NavAction action = MapVirtualKeyToNavAction(vk, state_->Screen());
                if (action != NavAction::None) {
                    const bool is_repeat = ((lparam & (1 << 30)) != 0);
                    if (is_repeat && vk == last_key_vk_) {
                        ++key_repeat_count_;
                    } else {
                        last_key_vk_ = vk;
                        key_repeat_count_ = 0;
                    }
                    // Face/action buttons only trigger on initial press (not auto-repeat).
                    const bool is_directional =
                        (action == NavAction::Up || action == NavAction::Down ||
                         action == NavAction::Left || action == NavAction::Right);
                    if (!is_repeat || is_directional) {
                        pending_nav_events_.push_back(PendingNavEvent{action, key_repeat_count_});
                    }
                    return 0;
                }
            }
            break;
        }

        case WM_KEYUP:
            if (static_cast<uint32_t>(wparam) == last_key_vk_) {
                last_key_vk_ = 0;
                key_repeat_count_ = 0;
            }
            break;

        case WM_SYSCOMMAND:
            if ((wparam & 0xFFF0u) == SC_KEYMENU) {
                return 0; // Suppress Alt menu beep
            }
            break;

        case WM_CLOSE:
            running_ = false;
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            running_ = false;
            PostQuitMessage(0);
            return 0;
    }

    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

int LauncherApp::Run(HINSTANCE hinstance) {
    // Enable Per-Monitor DPI awareness ONLY for the GUI process (never called in runner mode).
    ImGui_ImplWin32_EnableDpiAwareness();

    if (!InitializePathsAndState()) {
        return 1;
    }
    if (!CreateAppWindow(hinstance)) {
        return 2;
    }
    if (!CreateDeviceD3D()) {
        return 3;
    }
    if (!InitializeImGui()) {
        return 4;
    }

    // Load embedded Basov Works medallion PNG (RCDATA) and dynamic runtime city.bmp backdrop (WIC).
    LoadTextures();

    ShowWindow(hwnd_, SW_SHOWDEFAULT);
    UpdateWindow(hwnd_);

    running_ = true;
    bool fatal_render_error = false;
    MSG msg{};

    while (running_) {
        while (PeekMessageW(&msg, nullptr, 0U, 0U, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if (msg.message == WM_QUIT) {
                running_ = false;
            }
        }
        if (!running_) {
            break;
        }

        // Sleep gently when minimized or occluded to keep idle CPU near zero.
        if (IsIconic(hwnd_)) {
            Sleep(25);
            continue;
        }
        if (swap_chain_occluded_ && swap_chain_ != nullptr) {
            const HRESULT test_hr = swap_chain_->Present(0, DXGI_PRESENT_TEST);
            if (test_hr == DXGI_STATUS_OCCLUDED) {
                Sleep(25);
                continue;
            }
            if (test_hr == DXGI_ERROR_DEVICE_REMOVED || test_hr == DXGI_ERROR_DEVICE_RESET) {
                if (!RecreateDeviceAndResources()) {
                    fatal_render_error = true;
                    running_ = false;
                    break;
                }
            }
        }
        swap_chain_occluded_ = false;

        if (pending_resize_w_ != 0 && pending_resize_h_ != 0) {
            const UINT rw = pending_resize_w_;
            const UINT rh = pending_resize_h_;
            pending_resize_w_ = 0;
            pending_resize_h_ = 0;
            if (!ResizeSwapChain(rw, rh)) {
                fatal_render_error = true;
                running_ = false;
                break;
            }
        }

        if (main_rtv_ == nullptr) {
            if (!RecreateDeviceAndResources()) {
                fatal_render_error = true;
                running_ = false;
                break;
            }
        }

        ProcessInputs();
        if (!running_) {
            break;
        }

        const NewsFeedSnapshot news_snap =
            news_client_ ? news_client_->GetSnapshot() : NewsFeedSnapshot{};
        if (!RenderFrame(news_snap)) {
            if (!RecreateDeviceAndResources()) {
                fatal_render_error = true;
                running_ = false;
                break;
            }
            continue;
        }

        const HRESULT present_hr = swap_chain_->Present(1, 0);
        if (present_hr == DXGI_ERROR_DEVICE_REMOVED || present_hr == DXGI_ERROR_DEVICE_RESET) {
            if (!RecreateDeviceAndResources()) {
                fatal_render_error = true;
                running_ = false;
                break;
            }
            continue;
        }
        swap_chain_occluded_ = (present_hr == DXGI_STATUS_OCCLUDED);

        // Strictly trigger lazy background news fetch AFTER a successful visible Present.
        if (!first_frame_presented_ && SUCCEEDED(present_hr) && present_hr != DXGI_STATUS_OCCLUDED) {
            first_frame_presented_ = true;
            if (news_client_) {
                news_client_->NotifyFirstFrameRendered();
            }
        }
    }

    PersistSettingsIfDirty();
    if (news_client_) {
        news_client_->Shutdown();
    }
    return fatal_render_error ? 5 : 0;
}

} // namespace bw
