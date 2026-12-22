#pragma once

#include "common/bw_settings.h"
#include "common/bw_signatures.h"
#include "hook/hook_manager.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace bw {

// Exact TMD3DGil.dll window styles (verified in Steam EN 2006 & Steam RU 2005).
inline constexpr uint32_t kWindowedWindowStyle = 0x10CF0000u;   // WS_VISIBLE | WS_OVERLAPPEDWINDOW
inline constexpr uint32_t kBorderlessWindowStyle = 0x90000000u; // WS_POPUP | WS_VISIBLE
inline constexpr uint32_t kFullscreenWindowStyle = 0x90080000u; // WS_POPUP | WS_VISIBLE | WS_SYSMENU

// Exact D3D9 PresentationInterval constants (no DirectX SDK header required).
inline constexpr uint32_t kD3dPresentIntervalOne = 0x00000001u;
inline constexpr uint32_t kD3dPresentIntervalImmediate = 0x80000000u;

inline constexpr int32_t kMinDisplayWidth = 640;
inline constexpr int32_t kMinDisplayHeight = 480;
inline constexpr int32_t kMaxDisplayWidth = 8192;
inline constexpr int32_t kMaxDisplayHeight = 8192;
inline constexpr uint32_t kDisplayFallbackRefreshRate = 60u;

// Exact offsets inside TMD3DGil's device object (identical in EN 2006 & RU 2005).
inline constexpr size_t kGilDeviceD3d9Offset = 0x3504u;
inline constexpr size_t kGilDevicePresentParamsOffset = 0x350Cu;
inline constexpr size_t kGilDeviceWidthOffset = 0x3544u;
inline constexpr size_t kGilDeviceHeightOffset = 0x3548u;

// ASLR-safe AoB for TMD3DGil.dll's CreateDevice wrapper (EN 0x610b24f0 / RU 0x610b3080,
// __thiscall void(GilDevice*, D3dPresentParametersAbi*, uint32_t devType), RET 0x08).
inline constexpr HookSignature kSigD3d9CreateDeviceWrapper = {
    "D3D9_CreateDeviceWrapper",
    "TMD3DGil.dll",
    "6A FF 64 A1 00 00 00 00 68 ?? ?? ?? ?? 50 8B 44 "
    "24 10 64 89 25 00 00 00 00 83 EC 20 53 8B D9 55 "
    "56 57 8D AB 0C 35 00 00",
    0x610b24f0u,
    0x610b3080u
};

// ASLR-safe AoB for TMD3DGil.dll's Restore/Device-Lost Reset wrapper
// (EN 0x610b1ed0 / RU 0x610b2a60, __thiscall void(GilDevice*), RET 0).
inline constexpr HookSignature kSigD3d9RestoreReset = {
    "D3D9_RestoreReset",
    "TMD3DGil.dll",
    "64 A1 00 00 00 00 6A FF 68 ?? ?? ?? ?? 50 64 89 "
    "25 00 00 00 00 83 EC 28 53 56 8B F1 33 DB 89 9E "
    "70 34 00 00 89 9E 74 34 00 00 A1 ?? ?? ?? ?? 8B "
    "08 50 FF 51 0C",
    0x610b1ed0u,
    0x610b2a60u
};

// Exact 28-byte (7-dword) request passed to TMD3DGil::SetMode_PresentParams
// (EN 0x6100ecd0 / RU 0x6100eb30).
struct GilSetModeRequest {
    uint32_t width;           // +0x00
    uint32_t height;          // +0x04
    uint32_t windowed;        // +0x08 (0 = fullscreen, nonzero = windowed)
    uint32_t refresh_rate_hz; // +0x0C (used when windowed == 0)
    uint32_t flags;           // +0x10 (bit 0 = vsync)
    uint32_t color_mode;      // +0x14 (2 = 16-bit R5G6B5, otherwise 32-bit A8R8G8B8)
    uint32_t swap_count;      // +0x18 (backbuffer count, engine clamps 0 -> 1)
};
static_assert(sizeof(GilSetModeRequest) == 28, "GilSetModeRequest must be 28 bytes");
static_assert(offsetof(GilSetModeRequest, windowed) == 0x08);
static_assert(offsetof(GilSetModeRequest, flags) == 0x10);
static_assert(offsetof(GilSetModeRequest, color_mode) == 0x14);

// Exact 56-byte (14-dword) Win32 x86 D3DPRESENT_PARAMETERS ABI layout.
struct D3dPresentParametersAbi {
    uint32_t back_buffer_width;          // +0x00
    uint32_t back_buffer_height;         // +0x04
    uint32_t back_buffer_format;         // +0x08
    uint32_t back_buffer_count;          // +0x0C
    uint32_t multi_sample_type;          // +0x10
    uint32_t multi_sample_quality;       // +0x14
    uint32_t swap_effect;                // +0x18
    uint32_t device_window;              // +0x1C (HWND)
    int32_t windowed;                    // +0x20 (BOOL)
    int32_t enable_auto_depth_stencil;   // +0x24 (BOOL)
    uint32_t auto_depth_stencil_format;  // +0x28
    uint32_t flags;                      // +0x2C
    uint32_t fullscreen_refresh_rate_hz; // +0x30
    uint32_t presentation_interval;      // +0x34
};
static_assert(sizeof(D3dPresentParametersAbi) == 56, "D3DPRESENT_PARAMETERS must be 56 bytes on Win32 x86");
static_assert(offsetof(D3dPresentParametersAbi, windowed) == 0x20);
static_assert(offsetof(D3dPresentParametersAbi, fullscreen_refresh_rate_hz) == 0x30);
static_assert(offsetof(D3dPresentParametersAbi, presentation_interval) == 0x34);

struct DisplayRect {
    int32_t left = 0;
    int32_t top = 0;
    int32_t right = 0;
    int32_t bottom = 0;

    constexpr int32_t Width() const noexcept { return right - left; }
    constexpr int32_t Height() const noexcept { return bottom - top; }
    constexpr bool IsValid() const noexcept { return Width() > 0 && Height() > 0; }
    constexpr bool operator==(const DisplayRect&) const noexcept = default;
};

struct MonitorDescriptor {
    DisplayRect monitor_rect{};
    DisplayRect work_rect{};
    bool is_primary = false;
    uint32_t current_refresh_hz = kDisplayFallbackRefreshRate;
    uintptr_t hmonitor_handle = 0; // Optional HMONITOR cast to uintptr_t for exact D3D9 adapter matching
    std::wstring device_name;
};

struct D3d9AdapterInfo {
    uint32_t adapter_ordinal = 0;
    uintptr_t hmonitor_handle = 0;
    std::wstring device_name;
    DisplayRect monitor_rect{};
};

// Separates OS window bounds (x, y, outer_width, outer_height) from D3D9 render backbuffer
// resolution (client_width, client_height):
// - Borderless: window always covers exact rcMonitor (x=mon.left, y=mon.top, outer=mon.W x mon.H,
//   border_w=border_h=0, HWND_NOTOPMOST), while client_width x client_height is the requested
//   render resolution (auto = monitor native; explicit = arbitrary WxH scaled to fill rcMonitor).
// - Windowed: window is centered on work_rect with outer = client + chrome borders.
// - Fullscreen: window covers selected monitor origin with client_width x client_height backbuffer.
struct WindowLayout {
    DisplayMode mode = DisplayMode::Borderless;
    int32_t x = 0;
    int32_t y = 0;
    int32_t client_width = 0;
    int32_t client_height = 0;
    int32_t outer_width = 0;
    int32_t outer_height = 0;
    int32_t border_w = 0;
    int32_t border_h = 0;
    uint32_t window_style = kBorderlessWindowStyle;
    bool topmost = false;
};

// Runtime display session state. `configured_settings` is an immutable snapshot of
// bw_settings.ini from boot and is never modified by engine fallbacks (VF-02).
// `applied_width` / `applied_height` record the last render backbuffer dimensions that
// actually succeeded in ResetDevice (including 800x600 fallback), kept separate from
// `configured_settings` so RestoreReset never retries a rejected resolution outside SetMode's catch.
struct DisplaySessionState {
    Settings configured_settings{};
    DisplayMode active_mode = DisplayMode::Borderless;
    int32_t active_width = 0;
    int32_t active_height = 0;
    int32_t applied_width = 0;
    int32_t applied_height = 0;
    bool using_fallback_resolution = false;
    int32_t active_monitor = 0;
    uint32_t active_d3d9_adapter = 0;
    std::wstring bound_adapter_device_name;
    bool active_vsync = true;
    bool boot_enforced = false;
    uint32_t fallback_reset_count = 0;
};

// Lightweight COM vtable proxy for IDirect3D9 that redirects adapter 0 -> target_adapter on
// GetDeviceCaps, GetAdapterMonitor, and CreateDevice during TMD3DGil's device creation.
// Strictly stack-scoped via ScopedD3D9AdapterSlotGuard so real_d3d9 is always restored.
struct AdapterRedirectD3D9Proxy {
    const void* const* vtbl = nullptr;
    void* real_d3d9 = nullptr;
    uint32_t target_adapter = 0;

    static AdapterRedirectD3D9Proxy Create(void* real_d3d9_ptr, uint32_t adapter_ordinal) noexcept;
};

class ScopedD3D9AdapterSlotGuard {
public:
    ScopedD3D9AdapterSlotGuard(void** d3d9_slot, void* replacement) noexcept
        : slot_(d3d9_slot), original_(d3d9_slot != nullptr ? *d3d9_slot : nullptr) {
        if (slot_ != nullptr) {
            *slot_ = replacement;
        }
    }

    ~ScopedD3D9AdapterSlotGuard() noexcept {
        if (slot_ != nullptr) {
            *slot_ = original_;
        }
    }

    ScopedD3D9AdapterSlotGuard(const ScopedD3D9AdapterSlotGuard&) = delete;
    ScopedD3D9AdapterSlotGuard& operator=(const ScopedD3D9AdapterSlotGuard&) = delete;

private:
    void** slot_ = nullptr;
    void* original_ = nullptr;
};

// Initializes DisplaySessionState from launcher Settings without mutating bw_settings.ini.
DisplaySessionState MakeDisplaySessionState(const Settings& settings) noexcept;

// Deterministically orders monitors so index 0 is always the primary display, followed by
// secondary monitors sorted by (left, top, device_name).
std::vector<MonitorDescriptor> OrderMonitorsPrimaryFirst(std::vector<MonitorDescriptor> monitors);

// Selects a monitor by 0-based index, falling back to index 0 (primary) or `fallback`.
MonitorDescriptor SelectMonitorDescriptor(const std::vector<MonitorDescriptor>& monitors,
                                          int requested_index,
                                          const MonitorDescriptor& fallback);

// Resolves the D3D9 adapter ordinal matching `target_monitor` (by HMONITOR handle, then
// device_name, then monitor_rect), falling back to adapter 0 (D3DADAPTER_DEFAULT).
uint32_t ResolveD3D9AdapterForMonitor(const std::vector<D3d9AdapterInfo>& adapters,
                                      const MonitorDescriptor& target_monitor) noexcept;

// Decodes TMD3DGil's internal CreateDirect3D9() CALL rel32 target inside CreateDeviceWrapper
// (EN 0x610b0fc0 / RU 0x610b1b50) for ASLR-safe initialization before adapter redirection.
std::optional<uintptr_t> DecodeCreateDirect3D9Target(const uint8_t* func_bytes,
                                                     size_t func_size,
                                                     uintptr_t func_va) noexcept;

// Maps VSync boolean to D3DPRESENT_INTERVAL_ONE or D3DPRESENT_INTERVAL_IMMEDIATE (VF-05).
uint32_t ComputePresentationInterval(bool vsync) noexcept;

// Returns true when a Borderless window's rcMonitor bounds differ from the D3D9 render
// backbuffer size, requiring a post-Reset SetWindowPos to restore exact rcMonitor coverage.
bool NeedsBorderlessWindowRectFixup(const WindowLayout& layout) noexcept;

// Returns true when post-Reset SetWindowPos is needed after exiting exclusive Fullscreen or
// whenever the post-Reset live rcMonitor differs from the pre-Reset layout / backbuffer size.
bool NeedsPostResetBorderlessSync(const WindowLayout& pre_reset_layout,
                                  const WindowLayout& post_reset_layout,
                                  bool exited_fullscreen) noexcept;

// Computes exact window bounds, render backbuffer resolution, border deltas, style, and
// topmost flag for Borderless, Windowed, and Fullscreen modes on the selected monitor.
WindowLayout ComputeWindowLayout(DisplayMode mode,
                                 int32_t requested_width,
                                 int32_t requested_height,
                                 const MonitorDescriptor& monitor,
                                 int32_t chrome_w,
                                 int32_t chrome_h) noexcept;

// Builds the effective GilSetModeRequest for TMD3DGil::SetMode_PresentParams.
// - On boot (!state.boot_enforced): deterministically enforces launcher display mode,
//   resolution, monitor, and VSync regardless of variables.cfg 800x600 defaults (VF-02).
// - Post-boot: preserves launcher VSync and borderless/windowed preference while allowing
//   in-game resolution or fullscreen toggles without mutating configured_settings.
GilSetModeRequest BuildEffectiveSetModeRequest(const GilSetModeRequest& incoming,
                                               DisplaySessionState& state,
                                               const MonitorDescriptor& monitor,
                                               int32_t chrome_w,
                                               int32_t chrome_h,
                                               uint32_t resolved_fullscreen_hz) noexcept;

// Builds the adjusted D3DPRESENT_PARAMETERS and matching r_window layout for
// TMD3DGil::ResetDevice:
// - Enforces PresentationInterval for VSync in Windowed, Borderless, and Fullscreen (VF-05).
// - Sets FullScreen_RefreshRateInHz = 0 in Windowed and Borderless modes.
// - In Borderless mode, passes exact render resolution (client_width x client_height) with
//   border_w = border_h = 0, while out_layout holds the exact selected rcMonitor bounds.
// - In Windowed mode, compensates BackBufferWidth/Height by +border_w/+border_h so stock
//   ResetDevice sets the outer window size cleanly and subtracts border_w/border_h back to
//   the exact requested client resolution.
// - During an engine 800x600 catch-block fallback reset, lets the fallback dimensions
//   succeed while preserving monitor/VSync/style and leaving configured_settings untouched.
D3dPresentParametersAbi BuildResetPresentParams(const D3dPresentParametersAbi& incoming,
                                                const DisplaySessionState& state,
                                                const MonitorDescriptor& monitor,
                                                int32_t chrome_w,
                                                int32_t chrome_h,
                                                bool is_engine_fallback_reset,
                                                uint32_t resolved_fullscreen_hz,
                                                WindowLayout& out_layout) noexcept;

// Records the render dimensions that actually succeeded in ResetDevice (normal or fallback)
// separately from immutable configured_settings so subsequent RestoreReset calls reuse proven
// working dimensions instead of re-throwing on a previously rejected resolution.
void RecordAppliedResetOutcome(DisplaySessionState& state,
                               const WindowLayout& applied_layout,
                               bool was_fallback_reset) noexcept;

// Builds D3DPRESENT_PARAMETERS for TMD3DGil's Restore/Device-Lost Reset path
// (EN 0x610b1ed0 / RU 0x610b2a60) so Borderless preserves the last applied render backbuffer
// resolution instead of letting GetClientRect overwrite it with full rcMonitor dimensions,
// and always honors VSync (VF-05).
D3dPresentParametersAbi BuildRestoreResetPresentParams(const D3dPresentParametersAbi& current_pp,
                                                       const DisplaySessionState& state) noexcept;

// Selects the best known live render backbuffer dimensions from DisplaySessionState
// (confirmed applied_width/height first, else active_width/height from SetMode).
// Returns false if no positive render dimensions are known yet.
bool SelectEffectiveDisplaySize(const DisplaySessionState& state,
                                int32_t& out_width,
                                int32_t& out_height) noexcept;

// Narrow lock-free read-only getter returning the current live D3D9 render backbuffer size
// across Borderless, Windowed, and Fullscreen modes. Returns false before display init or
// after TMD3DGil patch unload.
bool TryGetEffectiveDisplaySize(int32_t& out_width, int32_t& out_height) noexcept;

// Registers REQ-6 / VF-05 / VF-02 display hooks on TMD3DGil.dll with HookManager.
bool RegisterDisplayModePatch(HookManager& hooks);

} // namespace bw
