#pragma once

#include "common/bw_game_env.h"
#include "launcher/dx11_textures.h"
#include "launcher/launcher_state.h"
#include "launcher/news_feed.h"

#include <d3d11.h>
#include <windows.h>

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

struct ImFont;
struct ImDrawList;
struct ImVec2;

namespace bw {

// Logical canvas dimensions per Basov Works Universal Game Launcher Standard (800 x 500).
inline constexpr int kLauncherLogicalWidth = 800;
inline constexpr int kLauncherLogicalHeight = 500;

class LauncherApp {
public:
    LauncherApp() = default;
    ~LauncherApp();

    LauncherApp(const LauncherApp&) = delete;
    LauncherApp& operator=(const LauncherApp&) = delete;

    // Runs the full DPI-aware DX11 + Dear ImGui + XInput launcher window until exit or Play.
    // Must ONLY be called when TryDispatchRunnerCli() returned false (never in runner mode).
    int Run(HINSTANCE hinstance);

private:
    struct PendingNavEvent {
        NavAction action = NavAction::None;
        int repeat_count = 0;
    };

    struct Fonts {
        ImFont* regular = nullptr;
        ImFont* semibold = nullptr;
        ImFont* bold = nullptr;
    };

    bool InitializePathsAndState();
    bool CreateAppWindow(HINSTANCE hinstance);
    bool CreateDeviceD3D();
    void CleanupDeviceD3D();
    bool CreateRenderTarget();
    void CleanupRenderTarget();
    bool ResizeSwapChain(UINT width, UINT height);
    bool RecreateDeviceAndResources();
    void LoadTextures();
    bool InitializeImGui();
    void ShutdownImGui();
    void LoadFonts();
    void ApplyDpiScale(float new_scale);

    void ProcessInputs();
    void HandleCommand(const LauncherCommand& cmd, const NewsFeedSnapshot& news_snap);
    bool PersistSettingsIfDirty(bool force = false);
    void ShowToast(std::string message, uint64_t duration_ms = 2400);

    bool RenderFrame(const NewsFeedSnapshot& news_snap);
    void DrawBackdrop(ImDrawList* dl, float w, float h, bool overlay_open) const;
    void DrawHubScreen(ImDrawList* dl, float w, float h, const NewsFeedSnapshot& news_snap);
    void DrawAboutScreen(ImDrawList* dl, float w, float h);
    void DrawSettingsScreen(ImDrawList* dl, float w, float h);
    void DrawNewsScreen(ImDrawList* dl, float w, float h, const NewsFeedSnapshot& news_snap);

    void DrawOverlayHeader(ImDrawList* dl, float w, std::string_view title, bool show_tabs,
                           bool is_news, const NewsFeedSnapshot* news_snap);
    void DrawControlBar(ImDrawList* dl, float w, float h, std::string_view left_hint,
                        const std::vector<std::pair<std::string_view, std::string_view>>& prompts) const;
    void DrawToast(ImDrawList* dl, float w, float h, uint64_t now_ms) const;

    // Scaled coordinate helper (logical px -> physical framebuffer px).
    float S(float v) const noexcept { return v * dpi_scale_; }

    static LRESULT CALLBACK StaticWndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);
    LRESULT HandleWndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);

    HINSTANCE hinstance_ = nullptr;
    HWND hwnd_ = nullptr;
    float dpi_scale_ = 1.0f;
    bool running_ = false;
    bool swap_chain_occluded_ = false;
    bool first_frame_presented_ = false;
    UINT pending_resize_w_ = 0;
    UINT pending_resize_h_ = 0;

    ID3D11Device* device_ = nullptr;
    ID3D11DeviceContext* context_ = nullptr;
    IDXGISwapChain* swap_chain_ = nullptr;
    ID3D11RenderTargetView* main_rtv_ = nullptr;

    Dx11Texture medallion_tex_;
    Dx11Texture backdrop_tex_;
    Dx11Texture backdrop_blur_tex_;
    Fonts fonts_{};
    bool imgui_initialized_ = false;
    bool imgui_win32_initialized_ = false;
    bool imgui_dx11_initialized_ = false;

    std::filesystem::path exe_path_;
    ResolvedGamePaths paths_{};
    std::filesystem::path settings_path_;
    std::filesystem::path news_cache_path_;

    std::unique_ptr<LauncherState> state_;
    std::unique_ptr<NewsFeedClient> news_client_;
    GamepadInputPoller gamepad_;

    std::vector<PendingNavEvent> pending_nav_events_;
    uint32_t last_key_vk_ = 0;
    int key_repeat_count_ = 0;

    float last_mouse_x_ = -1.0f;
    float last_mouse_y_ = -1.0f;
    bool mouse_moved_this_frame_ = false;
    bool dragging_slider_ = false;
    SettingsRowId active_slider_row_ = SettingsRowId::BaseFov;
    bool slider_drag_dirty_ = false;
    bool news_focus_scroll_pending_ = false;

    std::string toast_text_;
    uint64_t toast_until_ms_ = 0;
};

} // namespace bw
