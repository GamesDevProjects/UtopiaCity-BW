#include "hook/patch_display_mode.h"

#include "common/bw_aob.h"
#include "common/bw_logger.h"
#include "common/bw_signatures.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <tuple>
#include <vector>

namespace bw {

namespace {

// Exact Win32 x86 ABI layout of TMD3DGil's r_window object (embedded at GilDevice + 0x08).
// Verified byte-for-byte against Steam EN 2006 and Steam RU 2005 disassemblies.
struct GilWindowAbi {
    void* vtable;               // +0x00
    uint32_t windowed_style;    // +0x04 (default 0x10CF0000 = WS_VISIBLE | WS_OVERLAPPEDWINDOW)
    RECT win_rect;              // +0x08 .. +0x17 (device +0x10..+0x1F; left/top passed to SetWindowPos)
    RECT client_rect;           // +0x18 .. +0x27 (device +0x20..+0x2F)
    uint32_t field_28;          // +0x28
    HWND hwnd;                  // +0x2C (device +0x34)
    HINSTANCE hinst;            // +0x30 (device +0x38)
    int32_t client_w;           // +0x34 (device +0x3C)
    int32_t client_h;           // +0x38 (device +0x40)
    uint32_t is_minimized;      // +0x3C (device +0x44)
    uint32_t is_maximized;      // +0x40 (device +0x48)
    uint32_t field_44;          // +0x44 (device +0x4C)
    uint32_t class_name_tmstr;  // +0x48 (device +0x50)
    int32_t border_h;           // +0x4C (device +0x54; subtracted from BackBufferHeight in ResetDevice)
    int32_t border_w;           // +0x50 (device +0x58; subtracted from BackBufferWidth in ResetDevice)
};
static_assert(offsetof(GilWindowAbi, windowed_style) == 0x04);
static_assert(offsetof(GilWindowAbi, win_rect) == 0x08);
static_assert(offsetof(GilWindowAbi, client_rect) == 0x18);
static_assert(offsetof(GilWindowAbi, hwnd) == 0x2C);
static_assert(offsetof(GilWindowAbi, client_w) == 0x34);
static_assert(offsetof(GilWindowAbi, client_h) == 0x38);
static_assert(offsetof(GilWindowAbi, border_h) == 0x4C);
static_assert(offsetof(GilWindowAbi, border_w) == 0x50);

constexpr size_t kGilDeviceWindowOffset = 0x08u;
constexpr size_t kCreateDeviceDecodeWindow = 0x90u;

using CreateGameWindowFn = void*(__thiscall*)(void* self,
                                              HINSTANCE hinst,
                                              void* class_name_tmstr,
                                              void* window_name_tmstr,
                                              int width,
                                              int height);
using SwitchWindowStyleFn = void(__thiscall*)(void* self, int windowed);
using SetModePresentParamsFn = uint32_t(__thiscall*)(void* self, GilSetModeRequest* req);
using ResetDeviceFn = void(__thiscall*)(void* self, D3dPresentParametersAbi* pp, uint32_t swp_flags);
using RestoreResetFn = void(__thiscall*)(void* self);
using CreateDeviceWrapperFn = void(__thiscall*)(void* self,
                                                D3dPresentParametersAbi* pp,
                                                uint32_t dev_type);
using CreateDirect3D9Fn = void(__thiscall*)(void* self);

// Standard Win32 x86 IDirect3D9 COM vtable function types (slots 0..16).
using D3d9QueryInterfaceFn = HRESULT(__stdcall*)(void* self, const GUID* riid, void** ppv);
using D3d9AddRefFn = ULONG(__stdcall*)(void* self);
using D3d9ReleaseFn = ULONG(__stdcall*)(void* self);
using D3d9RegisterSoftwareDeviceFn = HRESULT(__stdcall*)(void* self, void* init_fn);
using D3d9GetAdapterCountFn = UINT(__stdcall*)(void* self);
using D3d9GetAdapterIdentifierFn = HRESULT(__stdcall*)(void* self, UINT adapter, DWORD flags, void* out_id);
using D3d9GetAdapterModeCountFn = UINT(__stdcall*)(void* self, UINT adapter, UINT fmt);
using D3d9EnumAdapterModesFn = HRESULT(__stdcall*)(void* self, UINT adapter, UINT fmt, UINT mode, void* out_mode);
using D3d9GetAdapterDisplayModeFn = HRESULT(__stdcall*)(void* self, UINT adapter, void* out_mode);
using D3d9CheckDeviceTypeFn = HRESULT(__stdcall*)(void* self, UINT adapter, UINT dev_type, UINT adapter_fmt, UINT bb_fmt, BOOL windowed);
using D3d9CheckDeviceFormatFn = HRESULT(__stdcall*)(void* self, UINT adapter, UINT dev_type, UINT adapter_fmt, DWORD usage, UINT rtype, UINT check_fmt);
using D3d9CheckDeviceMsTypeFn = HRESULT(__stdcall*)(void* self, UINT adapter, UINT dev_type, UINT surf_fmt, BOOL windowed, UINT ms_type, DWORD* quality_levels);
using D3d9CheckDepthStencilMatchFn = HRESULT(__stdcall*)(void* self, UINT adapter, UINT dev_type, UINT adapter_fmt, UINT rt_fmt, UINT ds_fmt);
using D3d9CheckDeviceFormatConvFn = HRESULT(__stdcall*)(void* self, UINT adapter, UINT dev_type, UINT src_fmt, UINT dst_fmt);
using D3d9GetDeviceCapsFn = HRESULT(__stdcall*)(void* self, UINT adapter, UINT dev_type, void* out_caps);
using D3d9GetAdapterMonitorFn = HMONITOR(__stdcall*)(void* self, UINT adapter);
using D3d9CreateDeviceFn = HRESULT(__stdcall*)(void* self,
                                               UINT adapter,
                                               UINT dev_type,
                                               HWND focus_wnd,
                                               DWORD behavior_flags,
                                               void* pp,
                                               void** out_device);

template <typename Fn>
Fn RealD3d9Slot(void* real_d3d9, size_t slot) noexcept {
    void** vtbl = *reinterpret_cast<void***>(real_d3d9);
    return reinterpret_cast<Fn>(vtbl[slot]);
}

UINT RedirectAdapterArg(const AdapterRedirectD3D9Proxy* proxy, UINT adapter) noexcept {
    return (adapter == 0u) ? proxy->target_adapter : adapter;
}

HRESULT __stdcall ProxyQueryInterface(void* self, const GUID* riid, void** ppv) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9QueryInterfaceFn>(p->real_d3d9, 0)(p->real_d3d9, riid, ppv);
}

ULONG __stdcall ProxyAddRef(void* self) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9AddRefFn>(p->real_d3d9, 1)(p->real_d3d9);
}

ULONG __stdcall ProxyRelease(void* self) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9ReleaseFn>(p->real_d3d9, 2)(p->real_d3d9);
}

HRESULT __stdcall ProxyRegisterSoftwareDevice(void* self, void* init_fn) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9RegisterSoftwareDeviceFn>(p->real_d3d9, 3)(p->real_d3d9, init_fn);
}

UINT __stdcall ProxyGetAdapterCount(void* self) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9GetAdapterCountFn>(p->real_d3d9, 4)(p->real_d3d9);
}

HRESULT __stdcall ProxyGetAdapterIdentifier(void* self, UINT adapter, DWORD flags, void* out_id) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9GetAdapterIdentifierFn>(p->real_d3d9, 5)(
        p->real_d3d9, RedirectAdapterArg(p, adapter), flags, out_id);
}

UINT __stdcall ProxyGetAdapterModeCount(void* self, UINT adapter, UINT fmt) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9GetAdapterModeCountFn>(p->real_d3d9, 6)(
        p->real_d3d9, RedirectAdapterArg(p, adapter), fmt);
}

HRESULT __stdcall ProxyEnumAdapterModes(void* self, UINT adapter, UINT fmt, UINT mode, void* out_mode) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9EnumAdapterModesFn>(p->real_d3d9, 7)(
        p->real_d3d9, RedirectAdapterArg(p, adapter), fmt, mode, out_mode);
}

HRESULT __stdcall ProxyGetAdapterDisplayMode(void* self, UINT adapter, void* out_mode) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9GetAdapterDisplayModeFn>(p->real_d3d9, 8)(
        p->real_d3d9, RedirectAdapterArg(p, adapter), out_mode);
}

HRESULT __stdcall ProxyCheckDeviceType(void* self,
                                       UINT adapter,
                                       UINT dev_type,
                                       UINT adapter_fmt,
                                       UINT bb_fmt,
                                       BOOL windowed) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9CheckDeviceTypeFn>(p->real_d3d9, 9)(
        p->real_d3d9, RedirectAdapterArg(p, adapter), dev_type, adapter_fmt, bb_fmt, windowed);
}

HRESULT __stdcall ProxyCheckDeviceFormat(void* self,
                                         UINT adapter,
                                         UINT dev_type,
                                         UINT adapter_fmt,
                                         DWORD usage,
                                         UINT rtype,
                                         UINT check_fmt) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9CheckDeviceFormatFn>(p->real_d3d9, 10)(
        p->real_d3d9, RedirectAdapterArg(p, adapter), dev_type, adapter_fmt, usage, rtype, check_fmt);
}

HRESULT __stdcall ProxyCheckDeviceMsType(void* self,
                                         UINT adapter,
                                         UINT dev_type,
                                         UINT surf_fmt,
                                         BOOL windowed,
                                         UINT ms_type,
                                         DWORD* quality_levels) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9CheckDeviceMsTypeFn>(p->real_d3d9, 11)(
        p->real_d3d9, RedirectAdapterArg(p, adapter), dev_type, surf_fmt, windowed, ms_type, quality_levels);
}

HRESULT __stdcall ProxyCheckDepthStencilMatch(void* self,
                                              UINT adapter,
                                              UINT dev_type,
                                              UINT adapter_fmt,
                                              UINT rt_fmt,
                                              UINT ds_fmt) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9CheckDepthStencilMatchFn>(p->real_d3d9, 12)(
        p->real_d3d9, RedirectAdapterArg(p, adapter), dev_type, adapter_fmt, rt_fmt, ds_fmt);
}

HRESULT __stdcall ProxyCheckDeviceFormatConv(void* self,
                                             UINT adapter,
                                             UINT dev_type,
                                             UINT src_fmt,
                                             UINT dst_fmt) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9CheckDeviceFormatConvFn>(p->real_d3d9, 13)(
        p->real_d3d9, RedirectAdapterArg(p, adapter), dev_type, src_fmt, dst_fmt);
}

HRESULT __stdcall ProxyGetDeviceCaps(void* self, UINT adapter, UINT dev_type, void* out_caps) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9GetDeviceCapsFn>(p->real_d3d9, 14)(
        p->real_d3d9, RedirectAdapterArg(p, adapter), dev_type, out_caps);
}

HMONITOR __stdcall ProxyGetAdapterMonitor(void* self, UINT adapter) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9GetAdapterMonitorFn>(p->real_d3d9, 15)(
        p->real_d3d9, RedirectAdapterArg(p, adapter));
}

HRESULT __stdcall ProxyCreateDevice(void* self,
                                    UINT adapter,
                                    UINT dev_type,
                                    HWND focus_wnd,
                                    DWORD behavior_flags,
                                    void* pp,
                                    void** out_device) {
    auto* p = static_cast<AdapterRedirectD3D9Proxy*>(self);
    return RealD3d9Slot<D3d9CreateDeviceFn>(p->real_d3d9, 16)(
        p->real_d3d9, RedirectAdapterArg(p, adapter), dev_type, focus_wnd, behavior_flags, pp, out_device);
}

const std::array<const void*, 17> kAdapterRedirectD3d9Vtbl = {{
    reinterpret_cast<const void*>(&ProxyQueryInterface),
    reinterpret_cast<const void*>(&ProxyAddRef),
    reinterpret_cast<const void*>(&ProxyRelease),
    reinterpret_cast<const void*>(&ProxyRegisterSoftwareDevice),
    reinterpret_cast<const void*>(&ProxyGetAdapterCount),
    reinterpret_cast<const void*>(&ProxyGetAdapterIdentifier),
    reinterpret_cast<const void*>(&ProxyGetAdapterModeCount),
    reinterpret_cast<const void*>(&ProxyEnumAdapterModes),
    reinterpret_cast<const void*>(&ProxyGetAdapterDisplayMode),
    reinterpret_cast<const void*>(&ProxyCheckDeviceType),
    reinterpret_cast<const void*>(&ProxyCheckDeviceFormat),
    reinterpret_cast<const void*>(&ProxyCheckDeviceMsType),
    reinterpret_cast<const void*>(&ProxyCheckDepthStencilMatch),
    reinterpret_cast<const void*>(&ProxyCheckDeviceFormatConv),
    reinterpret_cast<const void*>(&ProxyGetDeviceCaps),
    reinterpret_cast<const void*>(&ProxyGetAdapterMonitor),
    reinterpret_cast<const void*>(&ProxyCreateDevice),
}};

struct DisplayModePatchState {
    std::atomic<bool> active{false};
    std::atomic<uint64_t> effective_display_size_packed{0u};
    CreateGameWindowFn orig_create_game_window = nullptr;
    SwitchWindowStyleFn orig_switch_window_style = nullptr;
    SetModePresentParamsFn orig_set_mode_present_params = nullptr;
    ResetDeviceFn orig_reset_device = nullptr;
    RestoreResetFn orig_restore_reset = nullptr;
    CreateDeviceWrapperFn orig_create_device_wrapper = nullptr;
    CreateDirect3D9Fn create_direct3d9 = nullptr;

    std::mutex mutex;
    DisplaySessionState session{};
};

DisplayModePatchState g_display_state{};

void PublishEffectiveDisplaySize(int32_t width, int32_t height) noexcept {
    if (width > 0 && height > 0) {
        const uint64_t packed =
            (static_cast<uint64_t>(static_cast<uint32_t>(width)) << 32) |
            static_cast<uint64_t>(static_cast<uint32_t>(height));
        g_display_state.effective_display_size_packed.store(packed, std::memory_order_release);
    } else {
        g_display_state.effective_display_size_packed.store(0u, std::memory_order_release);
    }
}

// Per-thread SetMode nesting & ResetDevice attempt counters to detect TMD3DGil's
// Catch@6100eed2 / Catch@6100ef3d 800x600 fallback retries safely across C++ exception unwinds.
thread_local uint32_t g_set_mode_depth = 0;
thread_local uint32_t g_set_mode_reset_attempts = 0;

struct ScopedSetModeScope {
    bool is_outermost = false;
    ScopedSetModeScope() noexcept {
        is_outermost = (g_set_mode_depth == 0);
        if (is_outermost) {
            g_set_mode_reset_attempts = 0;
        }
        ++g_set_mode_depth;
    }
    ~ScopedSetModeScope() noexcept {
        if (g_set_mode_depth > 0) {
            --g_set_mode_depth;
        }
        if (g_set_mode_depth == 0) {
            g_set_mode_reset_attempts = 0;
        }
    }
    ScopedSetModeScope(const ScopedSetModeScope&) = delete;
    ScopedSetModeScope& operator=(const ScopedSetModeScope&) = delete;
};

const HookSignature* FindStage1Signature(std::string_view name) noexcept {
    for (const auto& sig : kStage1Signatures) {
        if (name == sig.name) {
            return &sig;
        }
    }
    return nullptr;
}

bool IsInRange(uintptr_t addr, uintptr_t start, uintptr_t end) noexcept {
    return addr >= start && addr < end;
}

int32_t ClampDisplayDim(int32_t value, int32_t min_v, int32_t max_v) noexcept {
    return std::clamp(value, min_v, max_v);
}

bool WideEqualsIgnoreCaseAscii(const std::wstring& a, const std::wstring& b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        wchar_t ca = a[i];
        wchar_t cb = b[i];
        if (ca >= L'A' && ca <= L'Z') {
            ca = static_cast<wchar_t>(ca - L'A' + L'a');
        }
        if (cb >= L'A' && cb <= L'Z') {
            cb = static_cast<wchar_t>(cb - L'A' + L'a');
        }
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

BOOL CALLBACK EnumMonitorsCallback(HMONITOR hmon,
                                   HDC /*hdc*/,
                                   LPRECT /*clip*/,
                                   LPARAM lparam) {
    auto* out = reinterpret_cast<std::vector<MonitorDescriptor>*>(lparam);
    if (out == nullptr) {
        return FALSE;
    }

    MONITORINFOEXW mi{};
    mi.cbSize = sizeof(mi);
    if (!GetMonitorInfoW(hmon, &mi)) {
        return TRUE;
    }

    MonitorDescriptor desc{};
    desc.monitor_rect = DisplayRect{
        static_cast<int32_t>(mi.rcMonitor.left),
        static_cast<int32_t>(mi.rcMonitor.top),
        static_cast<int32_t>(mi.rcMonitor.right),
        static_cast<int32_t>(mi.rcMonitor.bottom)
    };
    desc.work_rect = DisplayRect{
        static_cast<int32_t>(mi.rcWork.left),
        static_cast<int32_t>(mi.rcWork.top),
        static_cast<int32_t>(mi.rcWork.right),
        static_cast<int32_t>(mi.rcWork.bottom)
    };
    desc.is_primary = (mi.dwFlags & MONITORINFOF_PRIMARY) != 0;
    desc.hmonitor_handle = reinterpret_cast<uintptr_t>(hmon);
    desc.device_name = mi.szDevice;
    desc.current_refresh_hz = kDisplayFallbackRefreshRate;

    DEVMODEW dm{};
    dm.dmSize = sizeof(dm);
    if (EnumDisplaySettingsExW(mi.szDevice, ENUM_CURRENT_SETTINGS, &dm, 0) &&
        dm.dmDisplayFrequency >= 24u && dm.dmDisplayFrequency <= 1000u) {
        desc.current_refresh_hz = dm.dmDisplayFrequency;
    }

    if (desc.monitor_rect.IsValid()) {
        if (!desc.work_rect.IsValid()) {
            desc.work_rect = desc.monitor_rect;
        }
        out->push_back(std::move(desc));
    }
    return TRUE;
}

MonitorDescriptor BuildSystemMetricsFallbackMonitor() noexcept {
    const int32_t cx = std::max<int32_t>(kMinDisplayWidth, GetSystemMetrics(SM_CXSCREEN));
    const int32_t cy = std::max<int32_t>(kMinDisplayHeight, GetSystemMetrics(SM_CYSCREEN));
    MonitorDescriptor desc{};
    desc.monitor_rect = DisplayRect{0, 0, cx, cy};
    RECT work{};
    if (SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0) &&
        work.right > work.left && work.bottom > work.top) {
        desc.work_rect = DisplayRect{
            static_cast<int32_t>(work.left),
            static_cast<int32_t>(work.top),
            static_cast<int32_t>(work.right),
            static_cast<int32_t>(work.bottom)
        };
    } else {
        desc.work_rect = desc.monitor_rect;
    }
    desc.is_primary = true;
    desc.current_refresh_hz = kDisplayFallbackRefreshRate;
    return desc;
}

std::vector<MonitorDescriptor> EnumerateOrderedMonitors() {
    std::vector<MonitorDescriptor> monitors;
    EnumDisplayMonitors(nullptr, nullptr, &EnumMonitorsCallback, reinterpret_cast<LPARAM>(&monitors));
    return OrderMonitorsPrimaryFirst(std::move(monitors));
}

MonitorDescriptor QuerySelectedMonitor(int requested_index) {
    const auto monitors = EnumerateOrderedMonitors();
    const MonitorDescriptor fallback = BuildSystemMetricsFallbackMonitor();
    return SelectMonitorDescriptor(monitors, requested_index, fallback);
}

MonitorDescriptor QueryMonitorByDeviceOrIndex(const std::wstring& device_name, int fallback_index) {
    const auto monitors = EnumerateOrderedMonitors();
    if (!device_name.empty()) {
        for (const auto& mon : monitors) {
            if (!mon.device_name.empty() && WideEqualsIgnoreCaseAscii(mon.device_name, device_name)) {
                return mon;
            }
        }
    }
    const MonitorDescriptor fallback = BuildSystemMetricsFallbackMonitor();
    return SelectMonitorDescriptor(monitors, fallback_index, fallback);
}

std::vector<D3d9AdapterInfo> QueryD3D9Adapters(void* real_d3d9) {
    std::vector<D3d9AdapterInfo> adapters;
    if (real_d3d9 == nullptr) {
        return adapters;
    }
    void** vtbl = *reinterpret_cast<void***>(real_d3d9);
    if (vtbl == nullptr || vtbl[4] == nullptr || vtbl[15] == nullptr) {
        return adapters;
    }

    const auto get_count = reinterpret_cast<D3d9GetAdapterCountFn>(vtbl[4]);
    const auto get_monitor = reinterpret_cast<D3d9GetAdapterMonitorFn>(vtbl[15]);

    constexpr UINT kSanityMaxAdapters = 32u;
    const UINT count = std::min<UINT>(get_count(real_d3d9), kSanityMaxAdapters);
    adapters.reserve(count);

    for (UINT i = 0; i < count; ++i) {
        D3d9AdapterInfo info{};
        info.adapter_ordinal = i;
        const HMONITOR hmon = get_monitor(real_d3d9, i);
        info.hmonitor_handle = reinterpret_cast<uintptr_t>(hmon);
        if (hmon != nullptr) {
            MONITORINFOEXW mi{};
            mi.cbSize = sizeof(mi);
            if (GetMonitorInfoW(hmon, &mi)) {
                info.device_name = mi.szDevice;
                info.monitor_rect = DisplayRect{
                    static_cast<int32_t>(mi.rcMonitor.left),
                    static_cast<int32_t>(mi.rcMonitor.top),
                    static_cast<int32_t>(mi.rcMonitor.right),
                    static_cast<int32_t>(mi.rcMonitor.bottom)
                };
            }
        }
        adapters.push_back(std::move(info));
    }
    return adapters;
}

void MeasureWindowedChrome(int32_t fallback_w,
                           int32_t fallback_h,
                           int32_t& out_chrome_w,
                           int32_t& out_chrome_h) noexcept {
    RECT rc{0, 0, 800, 600};
    if (AdjustWindowRectEx(&rc, static_cast<DWORD>(kWindowedWindowStyle & ~WS_VISIBLE), FALSE, 0)) {
        out_chrome_w = std::max<int32_t>(0, static_cast<int32_t>((rc.right - rc.left) - 800));
        out_chrome_h = std::max<int32_t>(0, static_cast<int32_t>((rc.bottom - rc.top) - 600));
        return;
    }
    out_chrome_w = std::max<int32_t>(0, fallback_w);
    out_chrome_h = std::max<int32_t>(0, fallback_h);
}

// Queries a valid 32-bit fullscreen refresh rate for (width, height) on `monitor` so
// D3D9 Fullscreen Reset does not fail with D3DERR_INVALIDCALL and trigger an 800x600 rollback.
uint32_t QueryBestFullscreenRefreshHz(const MonitorDescriptor& monitor,
                                      uint32_t width,
                                      uint32_t height,
                                      uint32_t preferred_hz) noexcept {
    const wchar_t* dev_name = monitor.device_name.empty() ? nullptr : monitor.device_name.c_str();
    uint32_t best_hz = 0;
    bool exact_preferred = false;
    bool matches_current = false;

    DEVMODEW dm{};
    dm.dmSize = sizeof(dm);
    for (DWORD idx = 0; EnumDisplaySettingsExW(dev_name, idx, &dm, 0); ++idx) {
        if (dm.dmPelsWidth == width && dm.dmPelsHeight == height &&
            (dm.dmBitsPerPel == 32u || dm.dmBitsPerPel == 0u) &&
            dm.dmDisplayFrequency >= 24u && dm.dmDisplayFrequency <= 1000u) {
            if (preferred_hz != 0u && dm.dmDisplayFrequency == preferred_hz) {
                exact_preferred = true;
                break;
            }
            if (monitor.current_refresh_hz != 0u &&
                dm.dmDisplayFrequency == monitor.current_refresh_hz) {
                matches_current = true;
            }
            if (dm.dmDisplayFrequency > best_hz) {
                best_hz = dm.dmDisplayFrequency;
            }
        }
        dm.dmSize = sizeof(dm);
    }

    if (exact_preferred) {
        return preferred_hz;
    }
    if (matches_current) {
        return monitor.current_refresh_hz;
    }
    if (best_hz > 0u) {
        return best_hz;
    }
    if (preferred_hz > 0u) {
        return preferred_hz;
    }
    return monitor.current_refresh_hz > 0u ? monitor.current_refresh_hz : kDisplayFallbackRefreshRate;
}

void ApplyLayoutToGilWindow(GilWindowAbi* win, const WindowLayout& layout) noexcept {
    if (win == nullptr) {
        return;
    }
    // r_window::windowed_style (+0x04) is only used by SwitchWindowStyle(windowed=1);
    // keep kWindowedWindowStyle stored there when currently Fullscreen so switching back
    // to Windowed never inherits the fullscreen WS_POPUP|WS_SYSMENU style.
    win->windowed_style = (layout.mode == DisplayMode::Fullscreen)
                              ? kWindowedWindowStyle
                              : layout.window_style;
    win->border_w = layout.border_w;
    win->border_h = layout.border_h;
    win->win_rect.left = layout.x;
    win->win_rect.top = layout.y;
    win->win_rect.right = layout.x + layout.outer_width;
    win->win_rect.bottom = layout.y + layout.outer_height;
    win->client_rect.left = 0;
    win->client_rect.top = 0;
    win->client_rect.right = layout.client_width;
    win->client_rect.bottom = layout.client_height;
    win->client_w = layout.client_width;
    win->client_h = layout.client_height;
}

void StripBorderlessFrameExStyles(HWND hwnd) noexcept {
    if (hwnd == nullptr) {
        return;
    }
    constexpr LONG kBorderlessStripExMask =
        WS_EX_TOPMOST | WS_EX_DLGMODALFRAME | WS_EX_CLIENTEDGE |
        WS_EX_STATICEDGE | WS_EX_WINDOWEDGE;
    const LONG ex = GetWindowLongA(hwnd, GWL_EXSTYLE);
    const LONG cleaned = ex & ~kBorderlessStripExMask;
    if (cleaned != ex) {
        SetWindowLongA(hwnd, GWL_EXSTYLE, cleaned);
    }
}

void ExecuteManagedResetDevice(void* self,
                               D3dPresentParametersAbi* pp,
                               uint32_t swp_flags,
                               bool is_fallback_reset,
                               const DisplaySessionState& session_snapshot) {
    const ResetDeviceFn orig_fn = g_display_state.orig_reset_device;
    if (self == nullptr || pp == nullptr || orig_fn == nullptr) {
        if (orig_fn != nullptr) {
            orig_fn(self, pp, swp_flags);
        }
        return;
    }

    auto* win = reinterpret_cast<GilWindowAbi*>(static_cast<uint8_t*>(self) + kGilDeviceWindowOffset);
    auto* dev_pp = reinterpret_cast<D3dPresentParametersAbi*>(
        static_cast<uint8_t*>(self) + kGilDevicePresentParamsOffset);
    const bool was_fullscreen = (dev_pp->windowed == 0);

    const MonitorDescriptor monitor =
        (pp->windowed == 0 && !session_snapshot.bound_adapter_device_name.empty())
            ? QueryMonitorByDeviceOrIndex(session_snapshot.bound_adapter_device_name,
                                          session_snapshot.active_monitor)
            : QuerySelectedMonitor(session_snapshot.active_monitor);

    int32_t chrome_w = 0;
    int32_t chrome_h = 0;
    MeasureWindowedChrome(win->border_w, win->border_h, chrome_w, chrome_h);

    const uint32_t fs_hz =
        (pp->windowed == 0)
            ? QueryBestFullscreenRefreshHz(
                  monitor, pp->back_buffer_width, pp->back_buffer_height, pp->fullscreen_refresh_rate_hz)
            : 0u;

    WindowLayout layout{};
    D3dPresentParametersAbi adjusted_pp = BuildResetPresentParams(
        *pp, session_snapshot, monitor, chrome_w, chrome_h, is_fallback_reset, fs_hz, layout);

    ApplyLayoutToGilWindow(win, layout);

    // Stock TMD3DGil::ResetDevice skips SetWindowPos when Windowed == 0; position the window
    // onto the selected monitor's rcMonitor before exclusive Fullscreen Reset.
    if (layout.mode == DisplayMode::Fullscreen && win->hwnd != nullptr) {
        const UINT fs_swp =
            static_cast<UINT>(swp_flags & (SWP_SHOWWINDOW | SWP_HIDEWINDOW)) |
            SWP_FRAMECHANGED | SWP_NOOWNERZORDER;
        SetWindowPos(win->hwnd,
                     HWND_TOPMOST,
                     layout.x,
                     layout.y,
                     layout.outer_width,
                     layout.outer_height,
                     fs_swp);
    }

    // Hold SWP_SHOWWINDOW until after Reset when Borderless needs post-Reset rcMonitor snap
    // (either explicit render resolution != rcMonitor, or exiting exclusive Fullscreen where
    // Windows restores the desktop display mode only during IDirect3DDevice9::Reset).
    const bool defer_borderless_show =
        (layout.mode == DisplayMode::Borderless) &&
        (NeedsBorderlessWindowRectFixup(layout) || was_fullscreen);
    const uint32_t inner_swp_flags =
        defer_borderless_show ? (swp_flags & ~static_cast<uint32_t>(SWP_SHOWWINDOW)) : swp_flags;

    if (is_fallback_reset) {
        Logger::Logf(LogLevel::Warn, "display",
                     "Engine 800x600 fallback ResetDevice detected (attempt=%u, req=%ux%u); "
                     "preserving monitor=%d adapter=%u vsync=%s without modifying bw_settings.ini",
                     g_set_mode_reset_attempts,
                     pp->back_buffer_width, pp->back_buffer_height,
                     session_snapshot.active_monitor,
                     session_snapshot.active_d3d9_adapter,
                     session_snapshot.active_vsync ? "on" : "off");
    } else {
        const std::string_view mode_str = ToString(layout.mode);
        Logger::Logf(LogLevel::Info, "display",
                     "ResetDevice: mode=%.*s render=%dx%d window=(%d,%d %dx%d) "
                     "border=%dx%d adapter=%u interval=0x%08X hz=%u",
                     static_cast<int>(mode_str.size()), mode_str.data(),
                     layout.client_width, layout.client_height,
                     layout.x, layout.y, layout.outer_width, layout.outer_height,
                     layout.border_w, layout.border_h,
                     session_snapshot.active_d3d9_adapter,
                     adjusted_pp.presentation_interval,
                     adjusted_pp.fullscreen_refresh_rate_hz);
    }

    orig_fn(self, &adjusted_pp, inner_swp_flags);

    // Record the actually-applied render backbuffer dimensions strictly AFTER orig_fn returns
    // without throwing (and only when ResetDevice updated live width/height rather than returning
    // early on D3DERR_DEVICELOST). Keeps configured_settings immutable while ensuring subsequent
    // RestoreReset calls reuse working fallback dimensions instead of retrying a rejected mode.
    const auto live_w = *reinterpret_cast<const int32_t*>(
        static_cast<const uint8_t*>(self) + kGilDeviceWidthOffset);
    const auto live_h = *reinterpret_cast<const int32_t*>(
        static_cast<const uint8_t*>(self) + kGilDeviceHeightOffset);
    if (live_w == layout.client_width && live_h == layout.client_height) {
        std::lock_guard<std::mutex> lock(g_display_state.mutex);
        RecordAppliedResetOutcome(g_display_state.session, layout, is_fallback_reset);
    }
    if (live_w > 0 && live_h > 0) {
        PublishEffectiveDisplaySize(live_w, live_h);
    }

    if (win->hwnd == nullptr || IsIconic(win->hwnd)) {
        return;
    }

    // Re-query live monitor geometry AFTER Reset succeeds so transitions out of exclusive
    // Fullscreen observe the restored desktop rcMonitor / work_rect instead of the stale
    // fullscreen display mode dimensions.
    if (layout.mode == DisplayMode::Borderless) {
        const MonitorDescriptor post_monitor = QuerySelectedMonitor(session_snapshot.active_monitor);
        const WindowLayout post_layout = ComputeWindowLayout(
            DisplayMode::Borderless, layout.client_width, layout.client_height, post_monitor, 0, 0);
        if (NeedsPostResetBorderlessSync(layout, post_layout, was_fullscreen)) {
            const UINT post_swp =
                static_cast<UINT>(swp_flags | SWP_FRAMECHANGED | SWP_NOOWNERZORDER);
            SetWindowPos(win->hwnd,
                         HWND_NOTOPMOST,
                         post_layout.x,
                         post_layout.y,
                         post_layout.outer_width,
                         post_layout.outer_height,
                         post_swp);
            win->win_rect.left = post_layout.x;
            win->win_rect.top = post_layout.y;
            win->win_rect.right = post_layout.x + post_layout.outer_width;
            win->win_rect.bottom = post_layout.y + post_layout.outer_height;
            GetClientRect(win->hwnd, &win->client_rect);
        }
    } else if (layout.mode == DisplayMode::Windowed && was_fullscreen) {
        const MonitorDescriptor post_monitor = QuerySelectedMonitor(session_snapshot.active_monitor);
        const WindowLayout post_layout = ComputeWindowLayout(
            DisplayMode::Windowed,
            layout.client_width,
            layout.client_height,
            post_monitor,
            chrome_w,
            chrome_h);
        if (post_layout.x != layout.x || post_layout.y != layout.y ||
            post_layout.outer_width != layout.outer_width ||
            post_layout.outer_height != layout.outer_height) {
            const UINT post_swp =
                static_cast<UINT>(swp_flags | SWP_FRAMECHANGED | SWP_NOOWNERZORDER);
            SetWindowPos(win->hwnd,
                         HWND_NOTOPMOST,
                         post_layout.x,
                         post_layout.y,
                         post_layout.outer_width,
                         post_layout.outer_height,
                         post_swp);
            win->win_rect.left = post_layout.x;
            win->win_rect.top = post_layout.y;
            win->win_rect.right = post_layout.x + post_layout.outer_width;
            win->win_rect.bottom = post_layout.y + post_layout.outer_height;
        }
    }
}

void* __fastcall DetourCreateGameWindow(void* self,
                                        void* /*edx*/,
                                        HINSTANCE hinst,
                                        void* class_name_tmstr,
                                        void* window_name_tmstr,
                                        int width,
                                        int height) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const CreateGameWindowFn orig_fn = g_display_state.orig_create_game_window;
    void* const result = (orig_fn != nullptr)
                             ? orig_fn(self, hinst, class_name_tmstr, window_name_tmstr, width, height)
                             : self;

    if (!g_display_state.active.load(std::memory_order_acquire) || self == nullptr) {
        return result;
    }

    auto* win = static_cast<GilWindowAbi*>(self);

    DisplayMode mode = DisplayMode::Borderless;
    int32_t cfg_w = 0;
    int32_t cfg_h = 0;
    int32_t monitor_idx = 0;
    {
        std::lock_guard<std::mutex> lock(g_display_state.mutex);
        mode = g_display_state.session.active_mode;
        cfg_w = g_display_state.session.configured_settings.resolution_width;
        cfg_h = g_display_state.session.configured_settings.resolution_height;
        monitor_idx = g_display_state.session.active_monitor;
    }

    const MonitorDescriptor monitor = QuerySelectedMonitor(monitor_idx);
    int32_t chrome_w = 0;
    int32_t chrome_h = 0;
    MeasureWindowedChrome(win->border_w, win->border_h, chrome_w, chrome_h);

    const WindowLayout layout = ComputeWindowLayout(mode, cfg_w, cfg_h, monitor, chrome_w, chrome_h);
    ApplyLayoutToGilWindow(win, layout);

    if (win->hwnd != nullptr) {
        const LONG cur_style = GetWindowLongA(win->hwnd, GWL_STYLE);
        const DWORD visible_bit = static_cast<DWORD>(cur_style) & WS_VISIBLE;
        if (mode == DisplayMode::Borderless) {
            SetWindowLongA(win->hwnd, GWL_STYLE,
                           static_cast<LONG>((kBorderlessWindowStyle & ~WS_VISIBLE) | visible_bit));
            StripBorderlessFrameExStyles(win->hwnd);
        } else if (mode == DisplayMode::Windowed) {
            SetWindowLongA(win->hwnd, GWL_STYLE,
                           static_cast<LONG>((kWindowedWindowStyle & ~WS_VISIBLE) | visible_bit));
            const LONG ex = GetWindowLongA(win->hwnd, GWL_EXSTYLE);
            SetWindowLongA(win->hwnd, GWL_EXSTYLE, ex & ~WS_EX_TOPMOST);
        }
        // Position the window on the selected monitor before D3D9 CreateDevice runs.
        SetWindowPos(win->hwnd,
                     HWND_NOTOPMOST,
                     layout.x,
                     layout.y,
                     layout.outer_width,
                     layout.outer_height,
                     SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    }

    const std::string_view mode_str = ToString(mode);
    Logger::Logf(LogLevel::Info, "display",
                 "CreateGameWindow configured: mode=%.*s monitor=%d rect=(%d,%d %dx%d) "
                 "render=%dx%d border=%dx%d style=0x%08X",
                 static_cast<int>(mode_str.size()), mode_str.data(),
                 monitor_idx,
                 layout.x, layout.y, layout.outer_width, layout.outer_height,
                 layout.client_width, layout.client_height,
                 layout.border_w, layout.border_h,
                 layout.window_style);

    return result;
}

void __fastcall DetourCreateDeviceWrapper(void* self,
                                          void* /*edx*/,
                                          D3dPresentParametersAbi* pp,
                                          uint32_t dev_type) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const CreateDeviceWrapperFn orig_fn = g_display_state.orig_create_device_wrapper;
    if (!g_display_state.active.load(std::memory_order_acquire) || self == nullptr ||
        orig_fn == nullptr) {
        if (orig_fn != nullptr) {
            orig_fn(self, pp, dev_type);
        }
        return;
    }

    int32_t monitor_idx = 0;
    {
        std::lock_guard<std::mutex> lock(g_display_state.mutex);
        monitor_idx = g_display_state.session.active_monitor;
    }

    auto** d3d9_slot = reinterpret_cast<void**>(static_cast<uint8_t*>(self) + kGilDeviceD3d9Offset);
    if (*d3d9_slot == nullptr && g_display_state.create_direct3d9 != nullptr) {
        g_display_state.create_direct3d9(self);
    }

    void* const real_d3d9 = *d3d9_slot;
    const MonitorDescriptor selected_monitor = QuerySelectedMonitor(monitor_idx);
    const std::vector<D3d9AdapterInfo> adapters = QueryD3D9Adapters(real_d3d9);
    const uint32_t selected_adapter = ResolveD3D9AdapterForMonitor(adapters, selected_monitor);

    std::wstring bound_device_name;
    for (const auto& a : adapters) {
        if (a.adapter_ordinal == selected_adapter) {
            bound_device_name = a.device_name;
            break;
        }
    }

    {
        std::lock_guard<std::mutex> lock(g_display_state.mutex);
        g_display_state.session.active_d3d9_adapter = selected_adapter;
        g_display_state.session.bound_adapter_device_name = bound_device_name;
    }

    if (real_d3d9 != nullptr && selected_adapter != 0u) {
        Logger::Logf(LogLevel::Info, "display",
                     "CreateDevice redirecting D3D9 adapter 0 -> %u for monitor=%d (adapters=%zu)",
                     selected_adapter, monitor_idx, adapters.size());
        AdapterRedirectD3D9Proxy proxy =
            AdapterRedirectD3D9Proxy::Create(real_d3d9, selected_adapter);
        ScopedD3D9AdapterSlotGuard slot_guard(d3d9_slot, &proxy);
        orig_fn(self, pp, dev_type);
    } else {
        Logger::Logf(LogLevel::Info, "display",
                     "CreateDevice using D3D9 adapter %u for monitor=%d (adapters=%zu)",
                     selected_adapter, monitor_idx, adapters.size());
        orig_fn(self, pp, dev_type);
    }

    const auto live_w = *reinterpret_cast<const int32_t*>(
        static_cast<const uint8_t*>(self) + kGilDeviceWidthOffset);
    const auto live_h = *reinterpret_cast<const int32_t*>(
        static_cast<const uint8_t*>(self) + kGilDeviceHeightOffset);
    if (live_w > 0 && live_h > 0) {
        PublishEffectiveDisplaySize(live_w, live_h);
        std::lock_guard<std::mutex> lock(g_display_state.mutex);
        if (g_display_state.session.applied_width == 0 &&
            g_display_state.session.applied_height == 0 &&
            live_w >= kMinDisplayWidth && live_h >= kMinDisplayHeight) {
            g_display_state.session.applied_width = live_w;
            g_display_state.session.applied_height = live_h;
        }
    }
}

void __fastcall DetourSwitchWindowStyle(void* self, void* /*edx*/, int windowed) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const SwitchWindowStyleFn orig_fn = g_display_state.orig_switch_window_style;
    if (!g_display_state.active.load(std::memory_order_acquire) || self == nullptr) {
        if (orig_fn != nullptr) {
            orig_fn(self, windowed);
        }
        return;
    }

    auto* win = static_cast<GilWindowAbi*>(self);

    DisplayMode active_mode = DisplayMode::Borderless;
    {
        std::lock_guard<std::mutex> lock(g_display_state.mutex);
        active_mode = g_display_state.session.active_mode;
    }

    if (windowed != 0) {
        if (active_mode == DisplayMode::Borderless) {
            win->windowed_style = kBorderlessWindowStyle;
            win->border_w = 0;
            win->border_h = 0;
        } else {
            win->windowed_style = kWindowedWindowStyle;
            int32_t chrome_w = 0;
            int32_t chrome_h = 0;
            MeasureWindowedChrome(win->border_w, win->border_h, chrome_w, chrome_h);
            win->border_w = chrome_w;
            win->border_h = chrome_h;
        }
    }

    if (orig_fn != nullptr) {
        orig_fn(self, windowed);
    }

    if (windowed != 0 && active_mode == DisplayMode::Borderless && win->hwnd != nullptr) {
        StripBorderlessFrameExStyles(win->hwnd);
    }
}

uint32_t __fastcall DetourSetModePresentParams(void* self, void* /*edx*/, GilSetModeRequest* req) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const SetModePresentParamsFn orig_fn = g_display_state.orig_set_mode_present_params;
    if (!g_display_state.active.load(std::memory_order_acquire) || req == nullptr) {
        return orig_fn != nullptr ? orig_fn(self, req) : 0u;
    }

    int32_t monitor_idx = 0;
    std::wstring bound_adapter_dev;
    DisplayMode target_mode_hint = DisplayMode::Borderless;
    int32_t cfg_w = 0;
    int32_t cfg_h = 0;
    bool boot_enforced = false;
    {
        std::lock_guard<std::mutex> lock(g_display_state.mutex);
        monitor_idx = g_display_state.session.active_monitor;
        bound_adapter_dev = g_display_state.session.bound_adapter_device_name;
        target_mode_hint = g_display_state.session.boot_enforced
                               ? g_display_state.session.active_mode
                               : g_display_state.session.configured_settings.display;
        cfg_w = g_display_state.session.configured_settings.resolution_width;
        cfg_h = g_display_state.session.configured_settings.resolution_height;
        boot_enforced = g_display_state.session.boot_enforced;
    }

    const bool will_be_fullscreen =
        (!boot_enforced && target_mode_hint == DisplayMode::Fullscreen) ||
        (boot_enforced && req->windowed == 0u);

    // For Fullscreen, query the exact monitor bound to the created D3D9 adapter so refresh
    // rate selection always matches the device's actual output head.
    const MonitorDescriptor monitor =
        will_be_fullscreen && !bound_adapter_dev.empty()
            ? QueryMonitorByDeviceOrIndex(bound_adapter_dev, monitor_idx)
            : QuerySelectedMonitor(monitor_idx);

    int32_t chrome_w = 0;
    int32_t chrome_h = 0;
    MeasureWindowedChrome(0, 0, chrome_w, chrome_h);

    uint32_t fs_hz = 0u;
    if (will_be_fullscreen) {
        const uint32_t fs_w = (!boot_enforced && cfg_w > 0)
                                  ? static_cast<uint32_t>(ClampDisplayDim(cfg_w, kMinDisplayWidth, kMaxDisplayWidth))
                                  : (!boot_enforced
                                         ? static_cast<uint32_t>(std::max<int32_t>(kMinDisplayWidth, monitor.monitor_rect.Width()))
                                         : req->width);
        const uint32_t fs_h = (!boot_enforced && cfg_h > 0)
                                  ? static_cast<uint32_t>(ClampDisplayDim(cfg_h, kMinDisplayHeight, kMaxDisplayHeight))
                                  : (!boot_enforced
                                         ? static_cast<uint32_t>(std::max<int32_t>(kMinDisplayHeight, monitor.monitor_rect.Height()))
                                         : req->height);
        const uint32_t preferred_hz = boot_enforced ? req->refresh_rate_hz : 0u;
        fs_hz = QueryBestFullscreenRefreshHz(monitor, fs_w, fs_h, preferred_hz);
    }

    GilSetModeRequest effective_req{};
    DisplayMode active_mode = DisplayMode::Borderless;
    bool active_vsync = true;
    uint32_t active_adapter = 0;
    {
        std::lock_guard<std::mutex> lock(g_display_state.mutex);
        effective_req = BuildEffectiveSetModeRequest(
            *req, g_display_state.session, monitor, chrome_w, chrome_h, fs_hz);
        active_mode = g_display_state.session.active_mode;
        active_vsync = g_display_state.session.active_vsync;
        active_adapter = g_display_state.session.active_d3d9_adapter;
        int32_t eff_w = 0;
        int32_t eff_h = 0;
        if (SelectEffectiveDisplaySize(g_display_state.session, eff_w, eff_h)) {
            PublishEffectiveDisplaySize(eff_w, eff_h);
        }
    }

    const std::string_view mode_str = ToString(active_mode);
    Logger::Logf(LogLevel::Info, "display",
                 "SetMode (%s): incoming=%ux%u(win=%u,hz=%u) -> effective=%ux%u "
                 "mode=%.*s monitor=%d adapter=%u vsync=%s hz=%u",
                 boot_enforced ? "runtime" : "boot-enforced",
                 req->width, req->height, req->windowed, req->refresh_rate_hz,
                 effective_req.width, effective_req.height,
                 static_cast<int>(mode_str.size()), mode_str.data(),
                 monitor_idx,
                 active_adapter,
                 active_vsync ? "on" : "off",
                 effective_req.refresh_rate_hz);

    ScopedSetModeScope set_mode_scope;
    return orig_fn != nullptr ? orig_fn(self, &effective_req) : 0u;
}

void __fastcall DetourResetDevice(void* self,
                                  void* /*edx*/,
                                  D3dPresentParametersAbi* pp,
                                  uint32_t swp_flags) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const ResetDeviceFn orig_fn = g_display_state.orig_reset_device;
    if (!g_display_state.active.load(std::memory_order_acquire) || self == nullptr || pp == nullptr) {
        if (orig_fn != nullptr) {
            orig_fn(self, pp, swp_flags);
        }
        return;
    }

    bool is_fallback_reset = false;
    if (g_set_mode_depth > 0) {
        ++g_set_mode_reset_attempts;
        is_fallback_reset = (g_set_mode_reset_attempts > 1u);
    }

    DisplaySessionState session_snapshot{};
    {
        std::lock_guard<std::mutex> lock(g_display_state.mutex);
        if (is_fallback_reset) {
            ++g_display_state.session.fallback_reset_count;
        }
        session_snapshot = g_display_state.session;
    }

    ExecuteManagedResetDevice(self, pp, swp_flags, is_fallback_reset, session_snapshot);
}

void __fastcall DetourRestoreReset(void* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const RestoreResetFn orig_fn = g_display_state.orig_restore_reset;
    if (!g_display_state.active.load(std::memory_order_acquire) || self == nullptr) {
        if (orig_fn != nullptr) {
            orig_fn(self);
        }
        return;
    }

    DisplaySessionState session_snapshot{};
    {
        std::lock_guard<std::mutex> lock(g_display_state.mutex);
        session_snapshot = g_display_state.session;
    }

    auto* win = reinterpret_cast<GilWindowAbi*>(static_cast<uint8_t*>(self) + kGilDeviceWindowOffset);
    auto* dev_pp = reinterpret_cast<D3dPresentParametersAbi*>(
        static_cast<uint8_t*>(self) + kGilDevicePresentParamsOffset);

    D3dPresentParametersAbi restore_pp = BuildRestoreResetPresentParams(*dev_pp, session_snapshot);

    if (session_snapshot.active_mode == DisplayMode::Borderless && dev_pp->windowed != 0) {
        // When iconic (minimized), let stock RestoreReset preserve backbuffer dimensions without
        // moving/unminimizing the window; once visible/restored, route through managed ResetDevice
        // so GetClientRect (rcMonitor) never clobbers the chosen render backbuffer resolution.
        if (win->hwnd != nullptr && IsIconic(win->hwnd)) {
            *dev_pp = restore_pp;
            if (orig_fn != nullptr) {
                orig_fn(self);
            }
            return;
        }

        if (g_display_state.orig_reset_device != nullptr) {
            Logger::Logf(LogLevel::Info, "display",
                         "RestoreReset (Borderless): preserving render=%ux%u interval=0x%08X",
                         restore_pp.back_buffer_width,
                         restore_pp.back_buffer_height,
                         restore_pp.presentation_interval);
            ExecuteManagedResetDevice(
                self, &restore_pp, static_cast<uint32_t>(SWP_NOACTIVATE), false, session_snapshot);
            return;
        }
    }

    // Windowed & Fullscreen restore path: preserve VSync interval (VF-05) and call original.
    dev_pp->presentation_interval = restore_pp.presentation_interval;
    if (dev_pp->windowed != 0) {
        dev_pp->fullscreen_refresh_rate_hz = 0u;
    }
    if (orig_fn != nullptr) {
        orig_fn(self);
    }

    if (win->hwnd == nullptr || !IsIconic(win->hwnd)) {
        const auto live_w = *reinterpret_cast<const int32_t*>(
            static_cast<const uint8_t*>(self) + kGilDeviceWidthOffset);
        const auto live_h = *reinterpret_cast<const int32_t*>(
            static_cast<const uint8_t*>(self) + kGilDeviceHeightOffset);
        if (live_w > 0 && live_h > 0) {
            PublishEffectiveDisplaySize(live_w, live_h);
            if (live_w >= kMinDisplayWidth && live_h >= kMinDisplayHeight) {
                std::lock_guard<std::mutex> lock(g_display_state.mutex);
                g_display_state.session.applied_width = live_w;
                g_display_state.session.applied_height = live_h;
                g_display_state.session.active_width = live_w;
                g_display_state.session.active_height = live_h;
            }
        }
    }
}

bool InstallDisplayModeOnTmD3DGil(HMODULE gil_module, const PatchContext& ctx) {
    g_display_state.active.store(false, std::memory_order_release);
    PublishEffectiveDisplaySize(0, 0);
    g_display_state.orig_create_game_window = nullptr;
    g_display_state.orig_switch_window_style = nullptr;
    g_display_state.orig_set_mode_present_params = nullptr;
    g_display_state.orig_reset_device = nullptr;
    g_display_state.orig_restore_reset = nullptr;
    g_display_state.orig_create_device_wrapper = nullptr;
    g_display_state.create_direct3d9 = nullptr;

    {
        std::lock_guard<std::mutex> lock(g_display_state.mutex);
        g_display_state.session = MakeDisplaySessionState(ctx.settings);
    }

    uintptr_t mod_start = 0;
    uintptr_t mod_end = 0;
    if (!HookManager::GetModuleImageRangeForAddress(gil_module, mod_start, mod_end)) {
        Logger::Log(LogLevel::Error, "display", "Failed to determine TMD3DGil.dll image bounds");
        return false;
    }

    const HookSignature* sig_create = FindStage1Signature("Borderless_CreateWindow");
    const HookSignature* sig_style = FindStage1Signature("Borderless_StyleSwitch");
    const HookSignature* sig_setmode = FindStage1Signature("VF05_PresentParams");
    const HookSignature* sig_reset = FindStage1Signature("D3D9_ResetWrapper");
    if (sig_create == nullptr || sig_style == nullptr ||
        sig_setmode == nullptr || sig_reset == nullptr) {
        Logger::Log(LogLevel::Error, "display", "Missing REQ-6/VF-05 signature definitions");
        return false;
    }

    const auto pat_create_dev = AoBPattern::Parse(kSigD3d9CreateDeviceWrapper.pattern);
    if (!pat_create_dev.has_value()) {
        Logger::Log(LogLevel::Error, "display", "Invalid D3D9_CreateDeviceWrapper AoB pattern");
        return false;
    }
    const auto addr_create_dev = FindUniqueInModule(gil_module, *pat_create_dev);
    if (!addr_create_dev.has_value()) {
        Logger::Log(LogLevel::Error, "display",
                    "D3D9_CreateDeviceWrapper AoB did not match uniquely in TMD3DGil.dll");
        return false;
    }

    // Decode CreateDirect3D9 target BEFORE MinHook modifies the prologue.
    const size_t create_dev_avail =
        (*addr_create_dev < mod_end)
            ? std::min<size_t>(kCreateDeviceDecodeWindow, mod_end - *addr_create_dev)
            : 0u;
    const auto create_d3d9_va = DecodeCreateDirect3D9Target(
        reinterpret_cast<const uint8_t*>(*addr_create_dev), create_dev_avail, *addr_create_dev);
    if (!create_d3d9_va.has_value() || !IsInRange(*create_d3d9_va, mod_start, mod_end)) {
        Logger::Log(LogLevel::Error, "display",
                    "Failed to resolve CreateDirect3D9 call target inside CreateDeviceWrapper");
        return false;
    }
    g_display_state.create_direct3d9 = reinterpret_cast<CreateDirect3D9Fn>(*create_d3d9_va);

    const bool ok_create = ctx.hooks->CreateSignatureHook(
        gil_module,
        *sig_create,
        reinterpret_cast<void*>(&DetourCreateGameWindow),
        reinterpret_cast<void**>(&g_display_state.orig_create_game_window));

    const bool ok_style = ctx.hooks->CreateSignatureHook(
        gil_module,
        *sig_style,
        reinterpret_cast<void*>(&DetourSwitchWindowStyle),
        reinterpret_cast<void**>(&g_display_state.orig_switch_window_style));

    const bool ok_setmode = ctx.hooks->CreateSignatureHook(
        gil_module,
        *sig_setmode,
        reinterpret_cast<void*>(&DetourSetModePresentParams),
        reinterpret_cast<void**>(&g_display_state.orig_set_mode_present_params));

    const bool ok_reset = ctx.hooks->CreateSignatureHook(
        gil_module,
        *sig_reset,
        reinterpret_cast<void*>(&DetourResetDevice),
        reinterpret_cast<void**>(&g_display_state.orig_reset_device));

    const bool ok_restore = ctx.hooks->CreateSignatureHook(
        gil_module,
        kSigD3d9RestoreReset,
        reinterpret_cast<void*>(&DetourRestoreReset),
        reinterpret_cast<void**>(&g_display_state.orig_restore_reset));

    const bool ok_create_dev = ctx.hooks->CreateAddressHook(
        gil_module,
        reinterpret_cast<void*>(*addr_create_dev),
        reinterpret_cast<void*>(&DetourCreateDeviceWrapper),
        reinterpret_cast<void**>(&g_display_state.orig_create_device_wrapper),
        kSigD3d9CreateDeviceWrapper.name);

    if (ok_create && ok_style && ok_setmode && ok_reset && ok_restore && ok_create_dev) {
        g_display_state.active.store(true, std::memory_order_release);
        const std::string_view mode_str = ToString(ctx.settings.display);
        const std::string res_str =
            FormatResolution(ctx.settings.resolution_width, ctx.settings.resolution_height);
        Logger::Logf(LogLevel::Info, "display",
                     "REQ-6/VF-05 TMD3DGil display hooks queued "
                     "(mode=%.*s, res=%s, monitor=%d, vsync=%s, CreateDevice=0x%p, CreateD3D9=0x%p)",
                     static_cast<int>(mode_str.size()), mode_str.data(),
                     res_str.c_str(),
                     ctx.settings.monitor,
                     ctx.settings.vsync ? "on" : "off",
                     reinterpret_cast<void*>(*addr_create_dev),
                     reinterpret_cast<void*>(*create_d3d9_va));
        return true;
    }
    return false;
}

void UnloadDisplayModeOnTmD3DGil(HMODULE /*gil_module*/) {
    g_display_state.active.store(false, std::memory_order_release);
    PublishEffectiveDisplaySize(0, 0);
    g_display_state.orig_create_game_window = nullptr;
    g_display_state.orig_switch_window_style = nullptr;
    g_display_state.orig_set_mode_present_params = nullptr;
    g_display_state.orig_reset_device = nullptr;
    g_display_state.orig_restore_reset = nullptr;
    g_display_state.orig_create_device_wrapper = nullptr;
    g_display_state.create_direct3d9 = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_display_state.mutex);
        g_display_state.session = DisplaySessionState{};
    }
}

} // namespace

AdapterRedirectD3D9Proxy AdapterRedirectD3D9Proxy::Create(void* real_d3d9_ptr,
                                                          uint32_t adapter_ordinal) noexcept {
    AdapterRedirectD3D9Proxy proxy{};
    proxy.vtbl = kAdapterRedirectD3d9Vtbl.data();
    proxy.real_d3d9 = real_d3d9_ptr;
    proxy.target_adapter = adapter_ordinal;
    return proxy;
}

DisplaySessionState MakeDisplaySessionState(const Settings& settings) noexcept {
    DisplaySessionState st{};
    st.configured_settings = settings;
    SanitizeSettings(st.configured_settings);
    st.active_mode = st.configured_settings.display;
    st.active_width = st.configured_settings.resolution_width;
    st.active_height = st.configured_settings.resolution_height;
    st.applied_width = 0;
    st.applied_height = 0;
    st.using_fallback_resolution = false;
    st.active_monitor = st.configured_settings.monitor;
    st.active_d3d9_adapter = 0;
    st.active_vsync = st.configured_settings.vsync;
    st.boot_enforced = false;
    st.fallback_reset_count = 0;
    return st;
}

std::vector<MonitorDescriptor> OrderMonitorsPrimaryFirst(std::vector<MonitorDescriptor> monitors) {
    std::stable_sort(monitors.begin(), monitors.end(),
                     [](const MonitorDescriptor& a, const MonitorDescriptor& b) {
                         if (a.is_primary != b.is_primary) {
                             return a.is_primary && !b.is_primary;
                         }
                         return std::tie(a.monitor_rect.left, a.monitor_rect.top, a.device_name) <
                                std::tie(b.monitor_rect.left, b.monitor_rect.top, b.device_name);
                     });
    return monitors;
}

MonitorDescriptor SelectMonitorDescriptor(const std::vector<MonitorDescriptor>& monitors,
                                          int requested_index,
                                          const MonitorDescriptor& fallback) {
    if (monitors.empty()) {
        return fallback;
    }
    if (requested_index >= 0 && static_cast<size_t>(requested_index) < monitors.size()) {
        return monitors[static_cast<size_t>(requested_index)];
    }
    return monitors[0];
}

uint32_t ResolveD3D9AdapterForMonitor(const std::vector<D3d9AdapterInfo>& adapters,
                                      const MonitorDescriptor& target_monitor) noexcept {
    if (adapters.empty()) {
        return 0u;
    }

    if (target_monitor.hmonitor_handle != 0u) {
        for (const auto& a : adapters) {
            if (a.hmonitor_handle == target_monitor.hmonitor_handle) {
                return a.adapter_ordinal;
            }
        }
    }

    if (!target_monitor.device_name.empty()) {
        for (const auto& a : adapters) {
            if (!a.device_name.empty() &&
                WideEqualsIgnoreCaseAscii(a.device_name, target_monitor.device_name)) {
                return a.adapter_ordinal;
            }
        }
    }

    if (target_monitor.monitor_rect.IsValid()) {
        for (const auto& a : adapters) {
            if (a.monitor_rect == target_monitor.monitor_rect) {
                return a.adapter_ordinal;
            }
        }
    }

    return 0u;
}

std::optional<uintptr_t> DecodeCreateDirect3D9Target(const uint8_t* func_bytes,
                                                     size_t func_size,
                                                     uintptr_t func_va) noexcept {
    // Exact EN (0x610b254d) & RU (0x610b30dd) sequence:
    //   85 C0                    test eax, eax
    //   89 8B 4C 35 00 00        mov [ebx+0x354C], ecx
    //   75 07                    jne +7
    //   8B CB                    mov ecx, ebx
    //   E8 <rel32>               call CreateDirect3D9
    static constexpr uint8_t kAnchor[] = {
        0x85, 0xC0, 0x89, 0x8B, 0x4C, 0x35, 0x00, 0x00, 0x75, 0x07, 0x8B, 0xCB, 0xE8
    };
    if (func_bytes == nullptr || func_size < sizeof(kAnchor) + sizeof(int32_t)) {
        return std::nullopt;
    }

    for (size_t i = 0; i + sizeof(kAnchor) + sizeof(int32_t) <= func_size; ++i) {
        if (std::memcmp(func_bytes + i, kAnchor, sizeof(kAnchor)) == 0) {
            int32_t rel = 0;
            std::memcpy(&rel, func_bytes + i + sizeof(kAnchor), sizeof(rel));
            const uintptr_t next_ip = func_va + i + sizeof(kAnchor) + sizeof(int32_t);
            return static_cast<uintptr_t>(static_cast<intptr_t>(next_ip) + static_cast<intptr_t>(rel));
        }
    }
    return std::nullopt;
}

uint32_t ComputePresentationInterval(bool vsync) noexcept {
    return vsync ? kD3dPresentIntervalOne : kD3dPresentIntervalImmediate;
}

bool NeedsBorderlessWindowRectFixup(const WindowLayout& layout) noexcept {
    return layout.mode == DisplayMode::Borderless &&
           (layout.outer_width != layout.client_width ||
            layout.outer_height != layout.client_height);
}

bool NeedsPostResetBorderlessSync(const WindowLayout& pre_reset_layout,
                                  const WindowLayout& post_reset_layout,
                                  bool exited_fullscreen) noexcept {
    if (post_reset_layout.mode != DisplayMode::Borderless) {
        return false;
    }
    return exited_fullscreen ||
           NeedsBorderlessWindowRectFixup(post_reset_layout) ||
           post_reset_layout.x != pre_reset_layout.x ||
           post_reset_layout.y != pre_reset_layout.y ||
           post_reset_layout.outer_width != pre_reset_layout.outer_width ||
           post_reset_layout.outer_height != pre_reset_layout.outer_height;
}

WindowLayout ComputeWindowLayout(DisplayMode mode,
                                 int32_t requested_width,
                                 int32_t requested_height,
                                 const MonitorDescriptor& monitor,
                                 int32_t chrome_w,
                                 int32_t chrome_h) noexcept {
    const DisplayRect mon = monitor.monitor_rect.IsValid()
                                ? monitor.monitor_rect
                                : DisplayRect{0, 0, 1920, 1080};
    const DisplayRect work = monitor.work_rect.IsValid() ? monitor.work_rect : mon;

    const int32_t mon_w = ClampDisplayDim(mon.Width(), kMinDisplayWidth, kMaxDisplayWidth);
    const int32_t mon_h = ClampDisplayDim(mon.Height(), kMinDisplayHeight, kMaxDisplayHeight);
    const int32_t work_w = std::max<int32_t>(1, work.Width());
    const int32_t work_h = std::max<int32_t>(1, work.Height());

    const int32_t safe_chrome_w = std::max<int32_t>(0, chrome_w);
    const int32_t safe_chrome_h = std::max<int32_t>(0, chrome_h);
    const bool has_explicit = (requested_width > 0 && requested_height > 0);

    WindowLayout out{};
    out.mode = mode;

    if (mode == DisplayMode::Borderless) {
        // REQ-6: Borderless window MUST always cover the exact selected rcMonitor
        // (zero exposed desktop margins, zero overflow past monitor edges), while
        // client_width x client_height holds the requested D3D9 render backbuffer size.
        out.client_width = has_explicit
                               ? ClampDisplayDim(requested_width, kMinDisplayWidth, kMaxDisplayWidth)
                               : mon_w;
        out.client_height = has_explicit
                                ? ClampDisplayDim(requested_height, kMinDisplayHeight, kMaxDisplayHeight)
                                : mon_h;
        out.border_w = 0;
        out.border_h = 0;
        out.x = mon.left;
        out.y = mon.top;
        out.outer_width = mon.Width();
        out.outer_height = mon.Height();
        out.window_style = kBorderlessWindowStyle;
        out.topmost = false;
        return out;
    }

    if (mode == DisplayMode::Windowed) {
        if (has_explicit) {
            out.client_width = ClampDisplayDim(requested_width, kMinDisplayWidth, kMaxDisplayWidth);
            out.client_height = ClampDisplayDim(requested_height, kMinDisplayHeight, kMaxDisplayHeight);
        } else {
            const int32_t auto_w = std::max<int32_t>(kMinDisplayWidth, work_w - safe_chrome_w);
            const int32_t auto_h = std::max<int32_t>(kMinDisplayHeight, work_h - safe_chrome_h);
            out.client_width = ClampDisplayDim(auto_w, kMinDisplayWidth, kMaxDisplayWidth);
            out.client_height = ClampDisplayDim(auto_h, kMinDisplayHeight, kMaxDisplayHeight);
        }
        out.border_w = safe_chrome_w;
        out.border_h = safe_chrome_h;
        out.outer_width = out.client_width + out.border_w;
        out.outer_height = out.client_height + out.border_h;
        out.x = (out.outer_width < work_w)
                    ? (work.left + (work_w - out.outer_width) / 2)
                    : work.left;
        out.y = (out.outer_height < work_h)
                    ? (work.top + (work_h - out.outer_height) / 2)
                    : work.top;
        out.window_style = kWindowedWindowStyle;
        out.topmost = false;
        return out;
    }

    // DisplayMode::Fullscreen
    out.client_width = has_explicit
                           ? ClampDisplayDim(requested_width, kMinDisplayWidth, kMaxDisplayWidth)
                           : mon_w;
    out.client_height = has_explicit
                            ? ClampDisplayDim(requested_height, kMinDisplayHeight, kMaxDisplayHeight)
                            : mon_h;
    out.border_w = 0;
    out.border_h = 0;
    out.x = mon.left;
    out.y = mon.top;
    out.outer_width = out.client_width;
    out.outer_height = out.client_height;
    out.window_style = kFullscreenWindowStyle;
    out.topmost = true;
    return out;
}

GilSetModeRequest BuildEffectiveSetModeRequest(const GilSetModeRequest& incoming,
                                               DisplaySessionState& state,
                                               const MonitorDescriptor& monitor,
                                               int32_t chrome_w,
                                               int32_t chrome_h,
                                               uint32_t resolved_fullscreen_hz) noexcept {
    GilSetModeRequest req = incoming;
    if (req.swap_count == 0u) {
        req.swap_count = 1u;
    }

    if (!state.boot_enforced) {
        // VF-02 boot enforcement: deterministically apply launcher settings regardless of
        // variables.cfg 800x600 / fullscreen defaults, without mutating configured_settings.
        const Settings& cfg = state.configured_settings;
        const WindowLayout layout = ComputeWindowLayout(
            cfg.display, cfg.resolution_width, cfg.resolution_height, monitor, chrome_w, chrome_h);

        req.width = static_cast<uint32_t>(layout.client_width);
        req.height = static_cast<uint32_t>(layout.client_height);
        req.windowed = (cfg.display == DisplayMode::Fullscreen) ? 0u : 1u;
        req.refresh_rate_hz =
            (cfg.display == DisplayMode::Fullscreen)
                ? (resolved_fullscreen_hz > 0u ? resolved_fullscreen_hz
                                               : (monitor.current_refresh_hz > 0u
                                                      ? monitor.current_refresh_hz
                                                      : kDisplayFallbackRefreshRate))
                : 0u;
        req.flags = cfg.vsync ? (req.flags | 1u) : (req.flags & ~1u);
        // Upgrade stale 16-bit variables.cfg (color_mode == 2) to 32-bit for Windows 10/11 stability.
        if (req.color_mode == 2u) {
            req.color_mode = 1u;
        }

        state.active_mode = cfg.display;
        state.active_width = layout.client_width;
        state.active_height = layout.client_height;
        state.active_monitor = cfg.monitor;
        state.active_vsync = cfg.vsync;
        state.boot_enforced = true;
        return req;
    }

    // Post-boot SetMode (e.g., Options -> Video or Alt+Enter):
    // Keep borderless preference whenever staying windowed; honor fullscreen toggle.
    const DisplayMode next_mode =
        (incoming.windowed == 0u)
            ? DisplayMode::Fullscreen
            : (state.configured_settings.display == DisplayMode::Borderless
                   ? DisplayMode::Borderless
                   : DisplayMode::Windowed);

    const int32_t req_w = (incoming.width >= static_cast<uint32_t>(kMinDisplayWidth))
                              ? static_cast<int32_t>(incoming.width)
                              : state.active_width;
    const int32_t req_h = (incoming.height >= static_cast<uint32_t>(kMinDisplayHeight))
                              ? static_cast<int32_t>(incoming.height)
                              : state.active_height;

    const WindowLayout layout =
        ComputeWindowLayout(next_mode, req_w, req_h, monitor, chrome_w, chrome_h);

    req.width = static_cast<uint32_t>(layout.client_width);
    req.height = static_cast<uint32_t>(layout.client_height);
    req.windowed = (next_mode == DisplayMode::Fullscreen) ? 0u : 1u;
    req.refresh_rate_hz =
        (next_mode == DisplayMode::Fullscreen)
            ? (resolved_fullscreen_hz > 0u ? resolved_fullscreen_hz
                                           : (incoming.refresh_rate_hz > 0u
                                                  ? incoming.refresh_rate_hz
                                                  : kDisplayFallbackRefreshRate))
            : 0u;
    req.flags = state.active_vsync ? (req.flags | 1u) : (req.flags & ~1u);

    state.active_mode = next_mode;
    state.active_width = layout.client_width;
    state.active_height = layout.client_height;
    return req;
}

D3dPresentParametersAbi BuildResetPresentParams(const D3dPresentParametersAbi& incoming,
                                                const DisplaySessionState& state,
                                                const MonitorDescriptor& monitor,
                                                int32_t chrome_w,
                                                int32_t chrome_h,
                                                bool is_engine_fallback_reset,
                                                uint32_t resolved_fullscreen_hz,
                                                WindowLayout& out_layout) noexcept {
    D3dPresentParametersAbi pp = incoming;

    const DisplayMode effective_mode =
        (incoming.windowed == 0)
            ? DisplayMode::Fullscreen
            : (state.active_mode == DisplayMode::Borderless ? DisplayMode::Borderless
                                                            : DisplayMode::Windowed);

    int32_t desired_w = 0;
    int32_t desired_h = 0;
    if (is_engine_fallback_reset) {
        // Let TMD3DGil's catch-block fallback (e.g., 800x600) succeed cleanly without
        // looping or mutating bw_settings.ini.
        desired_w = (incoming.back_buffer_width > 0u)
                        ? static_cast<int32_t>(incoming.back_buffer_width)
                        : 800;
        desired_h = (incoming.back_buffer_height > 0u)
                        ? static_cast<int32_t>(incoming.back_buffer_height)
                        : 600;
    } else if (incoming.back_buffer_width >= static_cast<uint32_t>(kMinDisplayWidth) &&
               incoming.back_buffer_height >= static_cast<uint32_t>(kMinDisplayHeight)) {
        desired_w = static_cast<int32_t>(incoming.back_buffer_width);
        desired_h = static_cast<int32_t>(incoming.back_buffer_height);
    } else {
        desired_w = state.active_width;
        desired_h = state.active_height;
    }

    out_layout = ComputeWindowLayout(
        effective_mode, desired_w, desired_h, monitor, chrome_w, chrome_h);

    // VF-05: Always honor VSync setting in Windowed, Borderless, and Fullscreen.
    pp.presentation_interval = ComputePresentationInterval(state.active_vsync);

    if (effective_mode == DisplayMode::Borderless) {
        pp.windowed = 1;
        pp.fullscreen_refresh_rate_hz = 0u;
        // Borderless separates render backbuffer size (client_width x client_height) from
        // OS window bounds (out_layout.x/y/outer_width/outer_height = exact rcMonitor).
        // With border_w = border_h = 0, stock ResetDevice creates the exact render backbuffer,
        // and DetourResetDevice snaps the window rect to live post-Reset rcMonitor.
        pp.back_buffer_width = static_cast<uint32_t>(out_layout.client_width);
        pp.back_buffer_height = static_cast<uint32_t>(out_layout.client_height);
    } else if (effective_mode == DisplayMode::Windowed) {
        pp.windowed = 1;
        pp.fullscreen_refresh_rate_hz = 0u;
        // Stock TMD3DGil::ResetDevice passes BackBufferWidth/Height to SetWindowPos and then
        // subtracts border_w/border_h from BackBufferWidth/Height before IDirect3DDevice9::Reset.
        // Passing outer_width (= client_width + border_w) guarantees the outer window fits the
        // exact client area and post-subtraction backbuffer equals client_width x client_height.
        pp.back_buffer_width = static_cast<uint32_t>(out_layout.outer_width);
        pp.back_buffer_height = static_cast<uint32_t>(out_layout.outer_height);
    } else {
        pp.windowed = 0;
        pp.back_buffer_width = static_cast<uint32_t>(out_layout.client_width);
        pp.back_buffer_height = static_cast<uint32_t>(out_layout.client_height);
        if (pp.fullscreen_refresh_rate_hz == 0u && !is_engine_fallback_reset) {
            pp.fullscreen_refresh_rate_hz =
                (resolved_fullscreen_hz > 0u) ? resolved_fullscreen_hz
                                              : monitor.current_refresh_hz;
        }
    }

    return pp;
}

void RecordAppliedResetOutcome(DisplaySessionState& state,
                               const WindowLayout& applied_layout,
                               bool was_fallback_reset) noexcept {
    if (applied_layout.client_width >= kMinDisplayWidth &&
        applied_layout.client_height >= kMinDisplayHeight) {
        state.applied_width = applied_layout.client_width;
        state.applied_height = applied_layout.client_height;
        state.active_mode = applied_layout.mode;
        state.active_width = applied_layout.client_width;
        state.active_height = applied_layout.client_height;
    }
    state.using_fallback_resolution = was_fallback_reset;
    // Never modifies state.configured_settings (bw_settings.ini remains untouched).
}

D3dPresentParametersAbi BuildRestoreResetPresentParams(const D3dPresentParametersAbi& current_pp,
                                                       const DisplaySessionState& state) noexcept {
    D3dPresentParametersAbi pp = current_pp;
    pp.presentation_interval = ComputePresentationInterval(state.active_vsync);

    if (pp.windowed != 0) {
        pp.fullscreen_refresh_rate_hz = 0u;
        if (state.active_mode == DisplayMode::Borderless) {
            int32_t target_w = 0;
            int32_t target_h = 0;
            if (state.applied_width >= kMinDisplayWidth &&
                state.applied_height >= kMinDisplayHeight) {
                target_w = state.applied_width;
                target_h = state.applied_height;
            } else if (state.active_width >= kMinDisplayWidth &&
                       state.active_height >= kMinDisplayHeight) {
                target_w = state.active_width;
                target_h = state.active_height;
            }
            if (target_w >= kMinDisplayWidth && target_h >= kMinDisplayHeight) {
                pp.back_buffer_width = static_cast<uint32_t>(
                    ClampDisplayDim(target_w, kMinDisplayWidth, kMaxDisplayWidth));
                pp.back_buffer_height = static_cast<uint32_t>(
                    ClampDisplayDim(target_h, kMinDisplayHeight, kMaxDisplayHeight));
            }
        }
    }
    return pp;
}

bool SelectEffectiveDisplaySize(const DisplaySessionState& state,
                                int32_t& out_width,
                                int32_t& out_height) noexcept {
    if (state.applied_width > 0 && state.applied_height > 0) {
        out_width = state.applied_width;
        out_height = state.applied_height;
        return true;
    }
    if (state.active_width > 0 && state.active_height > 0) {
        out_width = state.active_width;
        out_height = state.active_height;
        return true;
    }
    out_width = 0;
    out_height = 0;
    return false;
}

bool TryGetEffectiveDisplaySize(int32_t& out_width, int32_t& out_height) noexcept {
    if (!g_display_state.active.load(std::memory_order_acquire)) {
        out_width = 0;
        out_height = 0;
        return false;
    }
    const uint64_t packed =
        g_display_state.effective_display_size_packed.load(std::memory_order_acquire);
    const auto w = static_cast<int32_t>(static_cast<uint32_t>(packed >> 32));
    const auto h = static_cast<int32_t>(static_cast<uint32_t>(packed & 0xFFFFFFFFull));
    if (w > 0 && h > 0) {
        out_width = w;
        out_height = h;
        return true;
    }
    out_width = 0;
    out_height = 0;
    return false;
}

bool RegisterDisplayModePatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
        "REQ6_DisplayMode",
        "TMD3DGil.dll",
        &InstallDisplayModeOnTmD3DGil,
        &UnloadDisplayModeOnTmD3DGil,
        /*required=*/true);
}

} // namespace bw
