#include "hook/patch_video_enum.h"

#include "common/bw_aob.h"
#include "common/bw_logger.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <tuple>
#include <vector>

namespace bw {

namespace {

// Exact Win32 x86 MSVC 7.1 ABI layout of std::vector<uint32_t> inside TMD3DGil.dll / TMUtopia.dll.
// VC++ 7.1 stores a 4-byte allocator base (_Alval + padding) at +0x00 before (_Myfirst, _Mylast, _Myend).
struct Vc71VectorU32 {
    uint32_t allocator_pad; // +0x00
    uint32_t* first;        // +0x04 (_Myfirst)
    uint32_t* last;         // +0x08 (_Mylast)
    uint32_t* end;          // +0x0C (_Myend)
};
static_assert(sizeof(Vc71VectorU32) == 0x10, "VC++ 7.1 std::vector<uint32_t> must be 16 bytes");

// Exact 32-byte mode entry inside TMD3DGil.dll's mode enumerator (this+0x08 + i*0x20)
// and inside GIL_ENUMERATIONINFO (enum_info+0x14 + i*0x20, where format slot holds bpp).
struct GilRawModeEntry {
    uint32_t width;            // +0x00
    uint32_t height;           // +0x04
    uint32_t format_or_bpp;    // +0x08 (D3DFORMAT in enumerator, 16/32 bpp in GIL_ENUMERATIONINFO)
    uint32_t max_refresh_rate; // +0x0C
    Vc71VectorU32 rates;       // +0x10
};
static_assert(sizeof(GilRawModeEntry) == 0x20, "GilRawModeEntry must be 32 bytes");

// Exact layout of TMD3DGil.dll's 0x12D0-byte mode enumerator object (EN 0x610b5c00 / RU 0x610b67a0).
struct GilModeEnumerator {
    uint32_t reserved0;                              // +0x0000
    uint32_t mode_count;                             // +0x0004
    GilRawModeEntry modes[kMaxEnumeratedVideoModes]; // +0x0008 .. +0x12C8
    void* d3d9;                                      // +0x12C8 (IDirect3D9*)
    HMODULE d3d9_dll;                                // +0x12CC
};
static_assert(offsetof(GilModeEnumerator, mode_count) == 0x04);
static_assert(offsetof(GilModeEnumerator, modes) == 0x08);
static_assert(offsetof(GilModeEnumerator, d3d9) == 0x12C8);
static_assert(offsetof(GilModeEnumerator, d3d9_dll) == 0x12CC);
static_assert(sizeof(GilModeEnumerator) == 0x12D0);

// Exact Win32 x86 D3DDISPLAYMODE layout (no DirectX SDK header required).
struct D3dDisplayModeAbi {
    uint32_t width;        // +0x00
    uint32_t height;       // +0x04
    uint32_t refresh_rate; // +0x08
    uint32_t format;       // +0x0C
};
static_assert(sizeof(D3dDisplayModeAbi) == 16);

using D3d9GetAdapterModeCountFn = uint32_t(__stdcall*)(void* d3d9, uint32_t adapter, uint32_t format);
using D3d9EnumAdapterModesFn = int32_t(__stdcall*)(void* d3d9,
                                                   uint32_t adapter,
                                                   uint32_t format,
                                                   uint32_t mode_index,
                                                   D3dDisplayModeAbi* out_mode);
using D3d9GetAdapterDisplayModeFn = int32_t(__stdcall*)(void* d3d9,
                                                        uint32_t adapter,
                                                        D3dDisplayModeAbi* out_mode);

using ModeEnumFn = uint32_t(__thiscall*)(void* self);
using ModeLimitFn = void(__thiscall*)(void* self, void* enum_info);
using VecInsertNFn = void(__thiscall*)(Vc71VectorU32* self,
                                       uint32_t* where,
                                       uint32_t count,
                                       const uint32_t* val);
using TmBBVarSetIntFn = void(__thiscall*)(void* bbvar, int value);

// Exact TMUtopia.dll mode entry returned by modeList->GetMode(idx) (vtable +0x04).
struct UtopiaGuiModeEntry {
    uint32_t width;        // +0x00
    uint32_t height;       // +0x04
    uint32_t allocator_pad;// +0x08 (VC++ 7.1 std::vector<uint32_t> +0x00)
    uint32_t* hz_begin;    // +0x0C (_Myfirst)
    uint32_t* hz_end;      // +0x10 (_Mylast)
    uint32_t* hz_cap_end;  // +0x14 (_Myend)
};
static_assert(offsetof(UtopiaGuiModeEntry, hz_begin) == 0x0C);
static_assert(offsetof(UtopiaGuiModeEntry, hz_end) == 0x10);

using SetCurrentResolutionFn = uint32_t(__thiscall*)(void* self);
using GetRendererRefFn = void**(__cdecl*)(void** out_renderer);
using RendererReleaseDestroyFn = void(__thiscall*)(void* renderer, int delete_flag);
using RendererGetModeListFn = void*(__thiscall*)(void* renderer);
using ModeListGetCountFn = uint32_t(__thiscall*)(void* mode_list);
using ModeListGetModeFn = const UtopiaGuiModeEntry*(__thiscall*)(void* mode_list, uint32_t idx);
using DisplaySettingsGetU32Fn = uint32_t(__thiscall*)(void* display_settings);

constexpr size_t kModeEnumScanWindow = 0x160;
constexpr size_t kModeLimitScanWindow = 0x320;
constexpr size_t kSetCurrentResolutionDisplaySettingsOffset = 0x10; // Offset of ?? ?? ?? ?? in kSigSetCurrentResolutionBody

constexpr size_t kUtopiaGuiResIdxOffset = 0x504;
constexpr size_t kUtopiaGuiBppIdxOffset = 0x508;
constexpr size_t kUtopiaGuiHzIdxOffset = 0x50C;
constexpr size_t kUtopiaGuiAaOffset = 0x518;
constexpr size_t kUtopiaGuiInitializedOffset = 0x5FC;

struct VideoEnumGilState {
    std::atomic<bool> active{false};
    ModeEnumFn orig_mode_enum = nullptr;
    ModeLimitFn orig_mode_limit = nullptr;
    VecInsertNFn vec_insert_n = nullptr;
    void* width_limit_cvar = nullptr;
    void* height_limit_cvar = nullptr;
};

struct VideoEnumUtopiaState {
    std::atomic<bool> active{false};
    SetCurrentResolutionFn orig_set_current_resolution = nullptr;
    GetRendererRefFn get_renderer_ref = nullptr;
    void*** display_settings_slot = nullptr;
};

VideoEnumGilState g_gil_state{};
VideoEnumUtopiaState g_utopia_state{};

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

void PushBackVc71Vector(Vc71VectorU32* vec, uint32_t value, VecInsertNFn insert_n) {
    if (vec == nullptr) {
        return;
    }
    if (vec->first != nullptr && vec->last != nullptr && vec->end != nullptr && vec->last < vec->end) {
        *vec->last = value;
        ++vec->last;
        return;
    }
    if (insert_n != nullptr) {
        insert_n(vec, vec->last, 1u, &value);
    }
}

void RaiseSingleLimitCVar(void* cvar, const char* label, TmBBVarSetIntFn set_int_fn) {
    if (cvar == nullptr) {
        return;
    }
    auto* value_ptr = reinterpret_cast<uint32_t*>(cvar);
    const uint32_t prev = *value_ptr;
    if (prev >= kRaisedVideoModeLimit) {
        return;
    }

    if (set_int_fn != nullptr) {
        set_int_fn(cvar, static_cast<int>(kRaisedVideoModeLimit));
    }
    if (*value_ptr < kRaisedVideoModeLimit) {
        *value_ptr = kRaisedVideoModeLimit;
    }
    Logger::Logf(LogLevel::Info, "vf01",
                 "Raised %s from %u to %u",
                 label, prev, *value_ptr);
}

void RaiseModeLimitCVars() {
    TmBBVarSetIntFn set_int_fn = nullptr;
    const HMODULE tmrtl = GetModuleHandleW(L"TMRtl.dll");
    if (tmrtl != nullptr) {
        set_int_fn = reinterpret_cast<TmBBVarSetIntFn>(
            GetProcAddress(tmrtl, kExportTmBBVarSetInt));
    }

    RaiseSingleLimitCVar(g_gil_state.width_limit_cvar, "gil_settingsWidthLimit", set_int_fn);
    RaiseSingleLimitCVar(g_gil_state.height_limit_cvar, "gil_settingsHeightLimit", set_int_fn);
}

bool FormatIs32Bit(uint32_t format) noexcept {
    return format == kD3dFmtX8R8G8B8;
}

bool FormatIs16Bit(uint32_t format) noexcept {
    return format == kD3dFmtR5G6B5;
}

bool MatchesDesktopHint(const DeduplicatedDisplayMode& m, const DesktopModeHint& hint) noexcept {
    return hint.width > 0 && hint.height > 0 &&
           m.width == hint.width && m.height == hint.height && m.format == hint.format;
}

bool IsEngineFallbackMode(const DeduplicatedDisplayMode& m) noexcept {
    return m.width == 800u && m.height == 600u && FormatIs32Bit(m.format);
}

int ModeKeepPriorityTier(const DeduplicatedDisplayMode& m, const DesktopModeHint& hint) noexcept {
    if (MatchesDesktopHint(m, hint)) {
        return 0;
    }
    if (IsEngineFallbackMode(m)) {
        return 1;
    }
    if (FormatIs32Bit(m.format)) {
        return 2;
    }
    if (FormatIs16Bit(m.format)) {
        return 3;
    }
    return 4;
}

// Exact match to TMD3DGil.dll's qsort comparator (EN 0x610b5b40 / RU 0x610b66e0):
// format descending (signed int32: 0x17 16-bit before 0x16 32-bit), width ascending, height ascending.
bool EngineModeSortLess(const DeduplicatedDisplayMode& a,
                        const DeduplicatedDisplayMode& b) noexcept {
    const auto fmt_a = static_cast<int32_t>(a.format);
    const auto fmt_b = static_cast<int32_t>(b.format);
    if (fmt_a != fmt_b) {
        return fmt_a > fmt_b;
    }
    if (a.width != b.width) {
        return a.width < b.width;
    }
    return a.height < b.height;
}

DesktopModeHint QueryLiveDesktopMode(void* d3d9) noexcept {
    DesktopModeHint hint{};
    hint.format = kD3dFmtX8R8G8B8;

    if (d3d9 != nullptr) {
        void** vtbl = *reinterpret_cast<void***>(d3d9);
        if (vtbl != nullptr && vtbl[0x20 / sizeof(void*)] != nullptr) {
            const auto get_display_mode =
                reinterpret_cast<D3d9GetAdapterDisplayModeFn>(vtbl[0x20 / sizeof(void*)]);
            D3dDisplayModeAbi dm{};
            if (get_display_mode(d3d9, 0u, &dm) >= 0 &&
                dm.width >= kMinVideoModeWidth && dm.height >= kMinVideoModeHeight) {
                hint.width = dm.width;
                hint.height = dm.height;
                hint.refresh_rate = dm.refresh_rate;
                // Keep 32-bit X8R8G8B8 when D3D9 reports an unsupported desktop format so
                // TMD3DGil's format-to-bpp switch (0x15..0x18) accepts it cleanly.
                hint.format = FormatIs16Bit(dm.format) ? kD3dFmtR5G6B5 : kD3dFmtX8R8G8B8;
                return hint;
            }
        }
    }

    const int cx = GetSystemMetrics(SM_CXSCREEN);
    const int cy = GetSystemMetrics(SM_CYSCREEN);
    if (cx >= static_cast<int>(kMinVideoModeWidth) &&
        cy >= static_cast<int>(kMinVideoModeHeight)) {
        hint.width = static_cast<uint32_t>(cx);
        hint.height = static_cast<uint32_t>(cy);
        hint.refresh_rate = kDefaultFallbackRefreshRate;
        hint.format = kD3dFmtX8R8G8B8;
    }
    return hint;
}

uint32_t __fastcall DetourModeEnum(void* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const bool is_active = g_gil_state.active.load(std::memory_order_acquire);
    const ModeEnumFn orig_fn = g_gil_state.orig_mode_enum;
    const VecInsertNFn vec_insert_n = g_gil_state.vec_insert_n;
    if (!is_active || vec_insert_n == nullptr) {
        return orig_fn != nullptr ? orig_fn(self) : 0u;
    }

    if (self == nullptr) {
        return 0u;
    }

    auto* enumerator = static_cast<GilModeEnumerator*>(self);
    void* const d3d9 = enumerator->d3d9;
    if (d3d9 == nullptr) {
        enumerator->mode_count = 0;
        Logger::Log(LogLevel::Warn, "vf01", "ModeEnum called with null IDirect3D9*");
        return 0u;
    }

    // Reset mode_count and logical vector lengths without freeing TMD3DGil-owned heap buffers.
    enumerator->mode_count = 0;
    for (size_t i = 0; i < kMaxEnumeratedVideoModes; ++i) {
        auto& rates = enumerator->modes[i].rates;
        if (rates.first != nullptr) {
            rates.last = rates.first;
        }
    }

    void** const vtbl = *reinterpret_cast<void***>(d3d9);
    if (vtbl == nullptr ||
        vtbl[0x18 / sizeof(void*)] == nullptr ||
        vtbl[0x1C / sizeof(void*)] == nullptr) {
        Logger::Log(LogLevel::Warn, "vf01", "ModeEnum called with invalid IDirect3D9 vtable");
        return 0u;
    }
    const auto get_mode_count =
        reinterpret_cast<D3d9GetAdapterModeCountFn>(vtbl[0x18 / sizeof(void*)]);
    const auto enum_adapter_modes =
        reinterpret_cast<D3d9EnumAdapterModesFn>(vtbl[0x1C / sizeof(void*)]);

    constexpr uint32_t kSanityMaxRawModesPerFormat = 16384u;
    std::vector<RawDisplayMode> raw_modes;
    constexpr std::array<uint32_t, 2> kFormats = {kD3dFmtX8R8G8B8, kD3dFmtR5G6B5};
    for (uint32_t fmt : kFormats) {
        const uint32_t raw_count = get_mode_count(d3d9, 0u, fmt);
        const uint32_t count = std::min<uint32_t>(raw_count, kSanityMaxRawModesPerFormat);
        raw_modes.reserve(raw_modes.size() + count);
        for (uint32_t idx = 0; idx < count; ++idx) {
            D3dDisplayModeAbi dm{};
            if (enum_adapter_modes(d3d9, 0u, fmt, idx, &dm) >= 0) {
                raw_modes.push_back(RawDisplayMode{dm.width, dm.height, dm.refresh_rate, dm.format});
            }
        }
    }

    ModeEnumFilterOptions opts{};
    opts.max_entries = kMaxEnumeratedVideoModes;
    opts.min_width = kMinVideoModeWidth;
    opts.min_height = kMinVideoModeHeight;
    opts.max_width = kRaisedVideoModeLimit;
    opts.max_height = kRaisedVideoModeLimit;
    opts.desktop_hint = QueryLiveDesktopMode(d3d9);
    opts.inject_desktop_if_missing = true;

    std::vector<DeduplicatedDisplayMode> modes = DeduplicateAndCapDisplayModes(raw_modes, opts);

    // Guarantee at least one fallback mode even on a degenerate/headless D3D9 driver.
    if (modes.empty()) {
        DeduplicatedDisplayMode fallback{};
        fallback.width = 800u;
        fallback.height = 600u;
        fallback.format = kD3dFmtX8R8G8B8;
        fallback.max_refresh_rate = kDefaultFallbackRefreshRate;
        fallback.refresh_rates.push_back(kDefaultFallbackRefreshRate);
        modes.push_back(std::move(fallback));
    }

    const size_t write_count = std::min<size_t>(modes.size(), kMaxEnumeratedVideoModes);
    for (size_t i = 0; i < write_count; ++i) {
        const auto& src = modes[i];
        GilRawModeEntry& dst = enumerator->modes[i];
        dst.width = src.width;
        dst.height = src.height;
        dst.format_or_bpp = src.format;
        dst.max_refresh_rate = src.max_refresh_rate;
        if (dst.rates.first != nullptr) {
            dst.rates.last = dst.rates.first;
        }
        for (uint32_t hz : src.refresh_rates) {
            PushBackVc71Vector(&dst.rates, hz, vec_insert_n);
        }
    }
    enumerator->mode_count = static_cast<uint32_t>(write_count);

    Logger::Logf(LogLevel::Info, "vf01",
                 "ModeEnum sanitized: raw=%zu -> kept=%zu (cap=%zu, desktop=%ux%u@%uHz)",
                 raw_modes.size(),
                 write_count,
                 kMaxEnumeratedVideoModes,
                 opts.desktop_hint.width,
                 opts.desktop_hint.height,
                 opts.desktop_hint.refresh_rate);
    return 0u;
}

void __fastcall DetourModeLimit(void* self, void* /*edx*/, void* enum_info) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const bool is_active = g_gil_state.active.load(std::memory_order_acquire);
    const ModeLimitFn orig_fn = g_gil_state.orig_mode_limit;
    if (!is_active) {
        if (orig_fn != nullptr) {
            orig_fn(self, enum_info);
        }
        return;
    }

    // Ensure width/height caps are >= 8192 before FUN_61014840/FUN_61015130 filters modes.
    RaiseModeLimitCVars();

    if (orig_fn != nullptr) {
        orig_fn(self, enum_info);
    }

    // Defense-in-depth: validate GIL_ENUMERATIONINFO returned from disk cache or fresh enum
    // so every mode has at least one valid non-zero Hz entry.
    if (enum_info == nullptr || g_gil_state.vec_insert_n == nullptr) {
        return;
    }

    auto* base = static_cast<uint8_t*>(enum_info);
    auto* count_ptr = reinterpret_cast<uint32_t*>(base + 0x10);
    if (*count_ptr > kMaxEnumeratedVideoModes) {
        Logger::Logf(LogLevel::Warn, "vf01",
                     "Clamping GIL_ENUMERATIONINFO mode count from %u to %zu",
                     *count_ptr, kMaxEnumeratedVideoModes);
        *count_ptr = static_cast<uint32_t>(kMaxEnumeratedVideoModes);
    }

    const uint32_t count = *count_ptr;
    uint32_t patched_zero_hz = 0;
    auto* entries = reinterpret_cast<GilRawModeEntry*>(base + 0x14);
    for (uint32_t i = 0; i < count; ++i) {
        GilRawModeEntry& entry = entries[i];
        const SafeRefreshSelection sel =
            SelectSafeRefreshRate(entry.rates.first, entry.rates.last, 0u, 0u,
                                  entry.max_refresh_rate > 0u ? entry.max_refresh_rate
                                                              : kDefaultFallbackRefreshRate);
        if (!sel.valid) {
            const uint32_t hz = (entry.max_refresh_rate > 0u)
                                    ? entry.max_refresh_rate
                                    : kDefaultFallbackRefreshRate;
            entry.max_refresh_rate = hz;
            PushBackVc71Vector(&entry.rates, hz, g_gil_state.vec_insert_n);
            ++patched_zero_hz;
        }
    }

    if (patched_zero_hz > 0) {
        Logger::Logf(LogLevel::Warn, "vf01",
                     "Injected fallback Hz into %u mode(s) with empty refresh-rate lists",
                     patched_zero_hz);
    }
}

void* ResolveDisplaySettings(void*** slot) noexcept {
    if (slot == nullptr || *slot == nullptr) {
        return nullptr;
    }
    return **slot;
}

uint32_t CallDisplaySettingsU32(void* display_settings, size_t vtbl_byte_offset) noexcept {
    if (display_settings == nullptr) {
        return 0u;
    }
    void** vtbl = *reinterpret_cast<void***>(display_settings);
    if (vtbl == nullptr) {
        return 0u;
    }
    const auto fn =
        reinterpret_cast<DisplaySettingsGetU32Fn>(vtbl[vtbl_byte_offset / sizeof(void*)]);
    return fn != nullptr ? fn(display_settings) : 0u;
}

uint32_t __fastcall DetourSetCurrentResolution(void* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const bool is_active = g_utopia_state.active.load(std::memory_order_acquire);
    const SetCurrentResolutionFn orig_fn = g_utopia_state.orig_set_current_resolution;
    if (!is_active || g_utopia_state.get_renderer_ref == nullptr) {
        return orig_fn != nullptr ? orig_fn(self) : 0u;
    }

    if (self == nullptr) {
        return 0u;
    }

    auto* gui_bytes = static_cast<uint8_t*>(self);
    if (gui_bytes[kUtopiaGuiInitializedOffset] == 0) {
        return 0u;
    }

    void* renderer = nullptr;
    g_utopia_state.get_renderer_ref(&renderer);
    void* mode_list = nullptr;
    if (renderer != nullptr) {
        void** r_vtbl = *reinterpret_cast<void***>(renderer);
        if (r_vtbl != nullptr) {
            const auto get_mode_list =
                reinterpret_cast<RendererGetModeListFn>(r_vtbl[0x20 / sizeof(void*)]);
            if (get_mode_list != nullptr) {
                mode_list = get_mode_list(renderer);
            }
        }

        // Release smart-pointer reference acquired by get_renderer_ref (exact engine ABI).
        auto* ref_ptr = reinterpret_cast<int32_t*>(static_cast<uint8_t*>(renderer) + 0x04);
        if (--(*ref_ptr) == 0 && r_vtbl != nullptr) {
            const auto destroy_fn = reinterpret_cast<RendererReleaseDestroyFn>(r_vtbl[0]);
            if (destroy_fn != nullptr) {
                destroy_fn(renderer, 1);
            }
        }
    }

    void* const ds = ResolveDisplaySettings(g_utopia_state.display_settings_slot);
    const uint32_t cur_w = CallDisplaySettingsU32(ds, 0x10);
    const uint32_t cur_h = CallDisplaySettingsU32(ds, 0x14);
    const uint32_t cur_bpp = CallDisplaySettingsU32(ds, 0x18);
    const uint32_t cur_hz = CallDisplaySettingsU32(ds, 0x1C);
    const uint32_t cur_aa = CallDisplaySettingsU32(ds, 0x20);
    const uint32_t fallback_hz = (cur_hz > 0u) ? cur_hz : kDefaultFallbackRefreshRate;

    uint32_t mode_count = 0;
    uint32_t target_idx = 0;
    const UtopiaGuiModeEntry* target_mode = nullptr;

    if (mode_list != nullptr) {
        void** ml_vtbl = *reinterpret_cast<void***>(mode_list);
        if (ml_vtbl != nullptr && ml_vtbl[0] != nullptr && ml_vtbl[1] != nullptr) {
            const auto get_count = reinterpret_cast<ModeListGetCountFn>(ml_vtbl[0]);
            const auto get_mode = reinterpret_cast<ModeListGetModeFn>(ml_vtbl[1]);
            mode_count = get_count(mode_list);
            if (mode_count > 0) {
                for (uint32_t i = 0; i < mode_count; ++i) {
                    const UtopiaGuiModeEntry* entry = get_mode(mode_list, i);
                    if (entry != nullptr && entry->width == cur_w && entry->height == cur_h) {
                        target_idx = i;
                        break;
                    }
                }
                target_mode = get_mode(mode_list, target_idx);
            }
        }
    }

    const SafeRefreshSelection sel = SelectSafeRefreshRate(
        target_mode != nullptr ? target_mode->hz_begin : nullptr,
        target_mode != nullptr ? target_mode->hz_end : nullptr,
        0u,
        cur_hz,
        fallback_hz);

    if (mode_count == 0 || target_mode == nullptr || !sel.valid) {
        Logger::Logf(LogLevel::Warn, "vf01",
                     "SetCurrentResolution zero-Hz guard triggered (mode_count=%u, target_idx=%u); "
                     "returning %u Hz without unsigned underflow",
                     mode_count, target_idx, sel.refresh_rate);
        *reinterpret_cast<uint32_t*>(gui_bytes + kUtopiaGuiResIdxOffset) = target_idx;
        *reinterpret_cast<uint32_t*>(gui_bytes + kUtopiaGuiBppIdxOffset) =
            (cur_bpp == 32u) ? 1u : 0u;
        *reinterpret_cast<uint32_t*>(gui_bytes + kUtopiaGuiHzIdxOffset) = 0u;
        if (ds != nullptr) {
            *reinterpret_cast<uint32_t*>(gui_bytes + kUtopiaGuiAaOffset) = cur_aa;
        }
        return sel.refresh_rate;
    }

    return orig_fn != nullptr ? orig_fn(self) : sel.refresh_rate;
}

bool InstallVideoEnumOnTmD3DGil(HMODULE gil_module, const PatchContext& ctx) {
    g_gil_state.active.store(false, std::memory_order_release);
    g_gil_state.orig_mode_enum = nullptr;
    g_gil_state.orig_mode_limit = nullptr;
    g_gil_state.vec_insert_n = nullptr;
    g_gil_state.width_limit_cvar = nullptr;
    g_gil_state.height_limit_cvar = nullptr;

    uintptr_t mod_start = 0;
    uintptr_t mod_end = 0;
    if (!HookManager::GetModuleImageRangeForAddress(gil_module, mod_start, mod_end)) {
        Logger::Log(LogLevel::Error, "vf01", "Failed to determine TMD3DGil.dll image bounds");
        return false;
    }

    const HookSignature* sig_enum = FindStage1Signature("VF01_ModeEnum");
    const HookSignature* sig_limit = FindStage1Signature("VF01_ModeLimit");
    if (sig_enum == nullptr || sig_limit == nullptr) {
        Logger::Log(LogLevel::Error, "vf01", "Missing VF01 signature definitions");
        return false;
    }

    const auto pat_enum = AoBPattern::Parse(sig_enum->pattern);
    const auto pat_limit = AoBPattern::Parse(sig_limit->pattern);
    if (!pat_enum.has_value() || !pat_limit.has_value()) {
        Logger::Log(LogLevel::Error, "vf01", "Failed to parse VF01 AoB patterns");
        return false;
    }

    const auto addr_enum = FindUniqueInModule(gil_module, *pat_enum);
    const auto addr_limit = FindUniqueInModule(gil_module, *pat_limit);
    if (!addr_enum.has_value() || !addr_limit.has_value()) {
        Logger::Logf(LogLevel::Error, "vf01",
                     "VF01 AoB scan failed in TMD3DGil.dll (ModeEnum=%s, ModeLimit=%s)",
                     addr_enum.has_value() ? "ok" : "miss",
                     addr_limit.has_value() ? "ok" : "miss");
        return false;
    }

    // Decode TMD3DGil's own std::vector<uint32_t>::_Insert_n BEFORE MinHook modifies the prologue.
    const size_t enum_avail =
        (*addr_enum < mod_end) ? std::min<size_t>(kModeEnumScanWindow, mod_end - *addr_enum) : 0u;
    const auto insert_va = DecodeModeEnumVectorInsertTarget(
        reinterpret_cast<const uint8_t*>(*addr_enum), enum_avail, *addr_enum);
    if (!insert_va.has_value() || !IsInRange(*insert_va, mod_start, mod_end)) {
        Logger::Log(LogLevel::Error, "vf01",
                    "Failed to resolve TMD3DGil std::vector<uint32_t>::_Insert_n call target");
        return false;
    }

    // Decode gil_settingsWidthLimit and gil_settingsHeightLimit CVar addresses from ModeLimit.
    const size_t limit_avail =
        (*addr_limit < mod_end) ? std::min<size_t>(kModeLimitScanWindow, mod_end - *addr_limit) : 0u;
    uintptr_t width_cvar_va = 0;
    uintptr_t height_cvar_va = 0;
    if (!DecodeModeLimitCVarAddresses(
            reinterpret_cast<const uint8_t*>(*addr_limit), limit_avail, width_cvar_va, height_cvar_va) ||
        !IsInRange(width_cvar_va, mod_start, mod_end) ||
        !IsInRange(height_cvar_va, mod_start, mod_end)) {
        Logger::Log(LogLevel::Error, "vf01",
                    "Failed to resolve gil_settingsWidthLimit / gil_settingsHeightLimit addresses");
        return false;
    }

    g_gil_state.vec_insert_n = reinterpret_cast<VecInsertNFn>(*insert_va);
    g_gil_state.width_limit_cvar = reinterpret_cast<void*>(width_cvar_va);
    g_gil_state.height_limit_cvar = reinterpret_cast<void*>(height_cvar_va);

    const bool ok_enum = ctx.hooks->CreateAddressHook(
        gil_module,
        reinterpret_cast<void*>(*addr_enum),
        reinterpret_cast<void*>(&DetourModeEnum),
        reinterpret_cast<void**>(&g_gil_state.orig_mode_enum),
        sig_enum->name);

    const bool ok_limit = ctx.hooks->CreateAddressHook(
        gil_module,
        reinterpret_cast<void*>(*addr_limit),
        reinterpret_cast<void*>(&DetourModeLimit),
        reinterpret_cast<void**>(&g_gil_state.orig_mode_limit),
        sig_limit->name);

    if (ok_enum && ok_limit) {
        // Raise width/height CVars immediately so any early reader sees 8192 even before ModeLimit runs.
        RaiseModeLimitCVars();
        g_gil_state.active.store(true, std::memory_order_release);
        Logger::Logf(LogLevel::Info, "vf01",
                     "VF-01 TMD3DGil hooks queued (ModeEnum=0x%p, ModeLimit=0x%p, _Insert_n=0x%p)",
                     reinterpret_cast<void*>(*addr_enum),
                     reinterpret_cast<void*>(*addr_limit),
                     reinterpret_cast<void*>(*insert_va));
        return true;
    }
    return false;
}

void UnloadVideoEnumOnTmD3DGil(HMODULE /*gil_module*/) {
    g_gil_state.active.store(false, std::memory_order_release);
    g_gil_state.orig_mode_enum = nullptr;
    g_gil_state.orig_mode_limit = nullptr;
    g_gil_state.vec_insert_n = nullptr;
    g_gil_state.width_limit_cvar = nullptr;
    g_gil_state.height_limit_cvar = nullptr;
}

bool InstallVideoEnumOnTmUtopia(HMODULE utopia_module, const PatchContext& ctx) {
    g_utopia_state.active.store(false, std::memory_order_release);
    g_utopia_state.orig_set_current_resolution = nullptr;
    g_utopia_state.get_renderer_ref = nullptr;
    g_utopia_state.display_settings_slot = nullptr;

    uintptr_t mod_start = 0;
    uintptr_t mod_end = 0;
    if (!HookManager::GetModuleImageRangeForAddress(utopia_module, mod_start, mod_end)) {
        Logger::Log(LogLevel::Error, "vf01", "Failed to determine TMUtopia.dll image bounds");
        return false;
    }

    const auto pat_body = AoBPattern::Parse(kSigSetCurrentResolutionBody.pattern);
    if (!pat_body.has_value()) {
        return false;
    }

    const auto body_addr = FindUniqueInModule(utopia_module, *pat_body);
    if (!body_addr.has_value()) {
        Logger::Log(LogLevel::Error, "vf01",
                    "VF01_SetCurrentResolutionBody AoB did not match uniquely in TMUtopia.dll");
        return false;
    }

    if (*body_addr < mod_start + kSetCurrentResolutionBodyOffset) {
        Logger::Log(LogLevel::Error, "vf01",
                    "SetCurrentResolution body match too close to module start");
        return false;
    }

    const uintptr_t entry_addr = *body_addr - kSetCurrentResolutionBodyOffset;
    const auto* entry_bytes = reinterpret_cast<const uint8_t*>(entry_addr);
    // Both EN (0x6885d590) and RU (0x6885d560) begin with `6A FF 68 <seh_handler>` (push -1; push imm32).
    if (entry_bytes[0] != 0x6Au || entry_bytes[1] != 0xFFu || entry_bytes[2] != 0x68u) {
        Logger::Logf(LogLevel::Error, "vf01",
                     "Unexpected SetCurrentResolution prologue at 0x%p (%02X %02X %02X)",
                     reinterpret_cast<void*>(entry_addr),
                     entry_bytes[0], entry_bytes[1], entry_bytes[2]);
        return false;
    }

    const auto get_renderer_va = DecodeSetCurrentResolutionGetRenderer(
        entry_bytes, kSetCurrentResolutionBodyOffset, entry_addr);
    if (!get_renderer_va.has_value() || !IsInRange(*get_renderer_va, mod_start, mod_end)) {
        Logger::Log(LogLevel::Error, "vf01",
                    "Failed to resolve GetRenderer helper inside SetCurrentResolution");
        return false;
    }

    uintptr_t ds_slot_va = 0;
    std::memcpy(&ds_slot_va,
                reinterpret_cast<const uint8_t*>(*body_addr + kSetCurrentResolutionDisplaySettingsOffset),
                sizeof(uint32_t));
    if (!IsInRange(ds_slot_va, mod_start, mod_end)) {
        Logger::Log(LogLevel::Error, "vf01",
                    "Failed to validate g_pDisplaySettings slot inside SetCurrentResolution");
        return false;
    }

    g_utopia_state.get_renderer_ref = reinterpret_cast<GetRendererRefFn>(*get_renderer_va);
    g_utopia_state.display_settings_slot = reinterpret_cast<void***>(ds_slot_va);

    const bool ok = ctx.hooks->CreateAddressHook(
        utopia_module,
        reinterpret_cast<void*>(entry_addr),
        reinterpret_cast<void*>(&DetourSetCurrentResolution),
        reinterpret_cast<void**>(&g_utopia_state.orig_set_current_resolution),
        "TMUtopia::UtopiaGUIManager::SetCurrentResolution");
    if (ok) {
        g_utopia_state.active.store(true, std::memory_order_release);
        Logger::Logf(LogLevel::Info, "vf01",
                     "VF-01 TMUtopia SetCurrentResolution guard queued at 0x%p",
                     reinterpret_cast<void*>(entry_addr));
        return true;
    }
    return false;
}

void UnloadVideoEnumOnTmUtopia(HMODULE /*utopia_module*/) {
    g_utopia_state.active.store(false, std::memory_order_release);
    g_utopia_state.orig_set_current_resolution = nullptr;
    g_utopia_state.get_renderer_ref = nullptr;
    g_utopia_state.display_settings_slot = nullptr;
}

} // namespace

std::vector<DeduplicatedDisplayMode> DeduplicateAndCapDisplayModes(
    const std::vector<RawDisplayMode>& raw_modes,
    const ModeEnumFilterOptions& options) {
    if (options.max_entries == 0) {
        return {};
    }

    using ModeKey = std::tuple<uint32_t, uint32_t, uint32_t>; // (width, height, format)
    struct Accumulator {
        std::vector<uint32_t> nonzero_rates;
    };

    std::map<ModeKey, Accumulator> grouped;

    auto accept_dims = [&](uint32_t w, uint32_t h) noexcept -> bool {
        return w >= options.min_width && h >= options.min_height &&
               w <= options.max_width && h <= options.max_height;
    };

    for (const RawDisplayMode& m : raw_modes) {
        if (!accept_dims(m.width, m.height)) {
            continue;
        }
        auto& acc = grouped[ModeKey{m.width, m.height, m.format}];
        if (m.refresh_rate > 0u) {
            acc.nonzero_rates.push_back(m.refresh_rate);
        }
    }

    if (options.inject_desktop_if_missing &&
        accept_dims(options.desktop_hint.width, options.desktop_hint.height)) {
        const ModeKey desktop_key{
            options.desktop_hint.width,
            options.desktop_hint.height,
            options.desktop_hint.format
        };
        auto& acc = grouped[desktop_key];
        if (acc.nonzero_rates.empty()) {
            const uint32_t hz = (options.desktop_hint.refresh_rate > 0u)
                                    ? options.desktop_hint.refresh_rate
                                    : kDefaultFallbackRefreshRate;
            acc.nonzero_rates.push_back(hz);
        }
    }

    std::vector<DeduplicatedDisplayMode> modes;
    modes.reserve(grouped.size());

    for (auto& [key, acc] : grouped) {
        DeduplicatedDisplayMode out{};
        out.width = std::get<0>(key);
        out.height = std::get<1>(key);
        out.format = std::get<2>(key);

        if (acc.nonzero_rates.empty()) {
            out.refresh_rates.push_back(kDefaultFallbackRefreshRate);
            out.max_refresh_rate = kDefaultFallbackRefreshRate;
        } else {
            std::sort(acc.nonzero_rates.begin(), acc.nonzero_rates.end());
            acc.nonzero_rates.erase(
                std::unique(acc.nonzero_rates.begin(), acc.nonzero_rates.end()),
                acc.nonzero_rates.end());
            out.refresh_rates = std::move(acc.nonzero_rates);
            out.max_refresh_rate = out.refresh_rates.back();
        }
        modes.push_back(std::move(out));
    }

    if (modes.size() > options.max_entries) {
        std::sort(modes.begin(), modes.end(),
                  [&](const DeduplicatedDisplayMode& a, const DeduplicatedDisplayMode& b) {
                      const int tier_a = ModeKeepPriorityTier(a, options.desktop_hint);
                      const int tier_b = ModeKeepPriorityTier(b, options.desktop_hint);
                      if (tier_a != tier_b) {
                          return tier_a < tier_b;
                      }
                      // Prefer higher resolutions within the same format tier so 4K/ultrawide/1440p/1080p
                      // survive extreme mode counts.
                      if (a.width != b.width) {
                          return a.width > b.width;
                      }
                      if (a.height != b.height) {
                          return a.height > b.height;
                      }
                      return a.format < b.format;
                  });
        modes.resize(options.max_entries);
    }

    std::sort(modes.begin(), modes.end(), EngineModeSortLess);
    return modes;
}

SafeRefreshSelection SelectSafeRefreshRate(const uint32_t* hz_begin,
                                           const uint32_t* hz_end,
                                           uint32_t requested_index,
                                           uint32_t preferred_hz,
                                           uint32_t fallback_hz) noexcept {
    SafeRefreshSelection out{};
    out.valid = false;
    out.clamped_index = 0;
    out.refresh_rate = (fallback_hz > 0u) ? fallback_hz : kDefaultFallbackRefreshRate;

    if (hz_begin == nullptr || hz_end == nullptr) {
        return out;
    }

    const auto begin_addr = reinterpret_cast<uintptr_t>(hz_begin);
    const auto end_addr = reinterpret_cast<uintptr_t>(hz_end);
    if (end_addr <= begin_addr) {
        return out;
    }

    const size_t count = (end_addr - begin_addr) / sizeof(uint32_t);
    if (count == 0) {
        return out;
    }

    uint32_t idx = requested_index;
    if (preferred_hz > 0u) {
        for (size_t i = 0; i < count; ++i) {
            if (hz_begin[i] == preferred_hz) {
                idx = static_cast<uint32_t>(i);
                break;
            }
        }
    }

    const uint32_t max_idx = static_cast<uint32_t>(count - 1u);
    if (idx > max_idx) {
        idx = max_idx;
    }

    out.valid = true;
    out.clamped_index = idx;
    out.refresh_rate = (hz_begin[idx] > 0u) ? hz_begin[idx] : out.refresh_rate;
    return out;
}

std::optional<uintptr_t> DecodeModeEnumVectorInsertTarget(const uint8_t* func_bytes,
                                                          size_t func_size,
                                                          uintptr_t func_va) noexcept {
    // Matches TMD3DGil.dll's inline push_back overflow path inside FUN_610b5c00 (EN) / FUN_610b67a0 (RU):
    //   mov eax, [ecx+8]; lea edx, [esp+0x1c]; push edx; push 1; push eax; call _Insert_n
    static constexpr std::array<uint8_t, 12> kNeedle = {
        0x8Bu, 0x41u, 0x08u, 0x8Du, 0x54u, 0x24u, 0x1Cu, 0x52u, 0x6Au, 0x01u, 0x50u, 0xE8u
    };
    if (func_bytes == nullptr || func_size < kNeedle.size() + sizeof(int32_t)) {
        return std::nullopt;
    }

    const size_t limit = func_size - (kNeedle.size() + sizeof(int32_t));
    for (size_t i = 0; i <= limit; ++i) {
        if (std::memcmp(func_bytes + i, kNeedle.data(), kNeedle.size()) == 0) {
            int32_t rel32 = 0;
            std::memcpy(&rel32, func_bytes + i + kNeedle.size(), sizeof(rel32));
            const uintptr_t e8_va = func_va + i + (kNeedle.size() - 1u);
            return static_cast<uintptr_t>(
                static_cast<intptr_t>(e8_va + 5u) + static_cast<intptr_t>(rel32));
        }
    }
    return std::nullopt;
}

bool DecodeModeLimitCVarAddresses(const uint8_t* func_bytes,
                                  size_t func_size,
                                  uintptr_t& out_width_cvar_va,
                                  uintptr_t& out_height_cvar_va) noexcept {
    // Matches TMD3DGil.dll's width/height limit check in FUN_61014840 (EN) / FUN_61015130 (RU):
    //   3B 0D <widthLimit> 77 10 8B 57 0C 3B 15 <heightLimit> 77 05
    constexpr size_t kPatternLen = 19;
    out_width_cvar_va = 0;
    out_height_cvar_va = 0;

    if (func_bytes == nullptr || func_size < kPatternLen) {
        return false;
    }

    const size_t limit = func_size - kPatternLen;
    for (size_t i = 0; i <= limit; ++i) {
        if (func_bytes[i] == 0x3Bu && func_bytes[i + 1] == 0x0Du &&
            func_bytes[i + 6] == 0x77u && func_bytes[i + 7] == 0x10u &&
            func_bytes[i + 8] == 0x8Bu && func_bytes[i + 9] == 0x57u &&
            func_bytes[i + 10] == 0x0Cu && func_bytes[i + 11] == 0x3Bu &&
            func_bytes[i + 12] == 0x15u && func_bytes[i + 17] == 0x77u &&
            func_bytes[i + 18] == 0x05u) {
            uint32_t w_addr = 0;
            uint32_t h_addr = 0;
            std::memcpy(&w_addr, func_bytes + i + 2, sizeof(w_addr));
            std::memcpy(&h_addr, func_bytes + i + 13, sizeof(h_addr));
            out_width_cvar_va = static_cast<uintptr_t>(w_addr);
            out_height_cvar_va = static_cast<uintptr_t>(h_addr);
            return true;
        }
    }
    return false;
}

std::optional<uintptr_t> DecodeSetCurrentResolutionGetRenderer(const uint8_t* func_bytes,
                                                               size_t func_size,
                                                               uintptr_t func_va) noexcept {
    // Matches UtopiaGUIManager::SetCurrentResolution (EN 0x6885d590 / RU 0x6885d560):
    //   mov [ebx+0x504], ebp; mov [ebx+0x508], ebp; call GetRendererRef
    static constexpr std::array<uint8_t, 13> kNeedle = {
        0x89u, 0xABu, 0x04u, 0x05u, 0x00u, 0x00u,
        0x89u, 0xABu, 0x08u, 0x05u, 0x00u, 0x00u,
        0xE8u
    };
    if (func_bytes == nullptr || func_size < kNeedle.size() + sizeof(int32_t)) {
        return std::nullopt;
    }

    const size_t limit = func_size - (kNeedle.size() + sizeof(int32_t));
    for (size_t i = 0; i <= limit; ++i) {
        if (std::memcmp(func_bytes + i, kNeedle.data(), kNeedle.size()) == 0) {
            int32_t rel32 = 0;
            std::memcpy(&rel32, func_bytes + i + kNeedle.size(), sizeof(rel32));
            const uintptr_t e8_va = func_va + i + (kNeedle.size() - 1u);
            return static_cast<uintptr_t>(
                static_cast<intptr_t>(e8_va + 5u) + static_cast<intptr_t>(rel32));
        }
    }
    return std::nullopt;
}

bool RegisterVideoEnumPatch(HookManager& hooks) {
    const bool ok_gil = hooks.RegisterModulePatch(
        "vf01_video_enum_gil",
        "TMD3DGil.dll",
        &InstallVideoEnumOnTmD3DGil,
        &UnloadVideoEnumOnTmD3DGil,
        /*required=*/true);
    const bool ok_utopia = hooks.RegisterModulePatch(
        "vf01_video_enum_utopia",
        "TMUtopia.dll",
        &InstallVideoEnumOnTmUtopia,
        &UnloadVideoEnumOnTmUtopia,
        /*required=*/true);
    return ok_gil && ok_utopia;
}

} // namespace bw
