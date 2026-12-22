#pragma once

#include "common/bw_signatures.h"
#include "hook/hook_manager.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace bw {

// Hardcoded 150-entry mode array capacity in TMD3DGil.dll's mode enumerator
// (modes[0..149] occupy [this+0x08 .. this+0x12C8), immediately followed by IDirect3D9* at this+0x12C8)
// and in GIL_ENUMERATIONINFO ([+0x14 .. +0x12D4)).
inline constexpr size_t kMaxEnumeratedVideoModes = 150;
inline constexpr uint32_t kMinVideoModeWidth = 640;
inline constexpr uint32_t kMinVideoModeHeight = 480;
inline constexpr uint32_t kRaisedVideoModeLimit = 8192;
inline constexpr uint32_t kDefaultFallbackRefreshRate = 60;
inline constexpr uint32_t kD3dFmtX8R8G8B8 = 0x16u; // D3DFMT_X8R8G8B8 (32-bit)
inline constexpr uint32_t kD3dFmtR5G6B5 = 0x17u;   // D3DFMT_R5G6B5 (16-bit)

// Exported TMRtl.dll symbol for rtl::TMBBVar::Set(int) (identical in Steam EN 2006 & Steam RU 2005).
inline constexpr const char* kExportTmBBVarSetInt = "?Set@TMBBVar@rtl@@QAEXH@Z";

// ASLR-safe AoB for TMUtopia.dll::UtopiaGUIManager::SetCurrentResolution body (+0xD1 from entry
// in both Steam EN 2006 [0x6885d590] and Steam RU 2005 [0x6885d560]).
inline constexpr HookSignature kSigSetCurrentResolutionBody = {
    "VF01_SetCurrentResolutionBody",
    "TMUtopia.dll",
    "8B 83 04 05 00 00 8B 16 50 8B CE FF 52 04 8B 0D "
    "?? ?? ?? ?? 8B 09 8B 11 8B F0 FF 52 18 83 F8 20",
    0x6885d661u,
    0x6885d631u
};
inline constexpr size_t kSetCurrentResolutionBodyOffset = 0xD1u;

struct RawDisplayMode {
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t refresh_rate = 0;
    uint32_t format = 0;
};

struct DeduplicatedDisplayMode {
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t format = 0;
    uint32_t max_refresh_rate = 0;
    // Always contains at least one non-zero Hz entry, deduplicated and sorted ascending.
    std::vector<uint32_t> refresh_rates;
};

struct DesktopModeHint {
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t refresh_rate = 0;
    uint32_t format = kD3dFmtX8R8G8B8;
};

struct ModeEnumFilterOptions {
    size_t max_entries = kMaxEnumeratedVideoModes;
    uint32_t min_width = kMinVideoModeWidth;
    uint32_t min_height = kMinVideoModeHeight;
    uint32_t max_width = kRaisedVideoModeLimit;
    uint32_t max_height = kRaisedVideoModeLimit;
    DesktopModeHint desktop_hint{};
    bool inject_desktop_if_missing = true;
};

struct SafeRefreshSelection {
    bool valid = false;
    uint32_t clamped_index = 0;
    uint32_t refresh_rate = kDefaultFallbackRefreshRate;
};

// Pure VF-01 display mode deduplication, refresh-rate aggregation, capacity capping, and sorting.
// - Discards modes outside [min_width..max_width] x [min_height..max_height].
// - Deduplicates on (width, height, format), keeping max_refresh_rate = max(Hz) and collecting
//   unique non-zero refresh rates sorted ascending (falling back to 60 Hz if only 0 Hz was reported).
// - Optionally injects desktop_hint if missing from raw_modes.
// - Strictly caps output to options.max_entries (default 150), prioritizing desktop_hint,
//   800x600 32-bit engine fallback, 32-bit (D3DFMT_X8R8G8B8) modes over 16-bit (D3DFMT_R5G6B5),
//   and higher resolutions before sorting in TMD3DGil's exact qsort order (format desc, width asc, height asc).
std::vector<DeduplicatedDisplayMode> DeduplicateAndCapDisplayModes(
    const std::vector<RawDisplayMode>& raw_modes,
    const ModeEnumFilterOptions& options = {});

// Pure zero-Hz underflow guard matching UtopiaGUIManager::SetCurrentResolution's clamping logic.
// Returns valid=false and safe fallback_hz when hz_begin/hz_end are null or empty (hz_count == 0).
SafeRefreshSelection SelectSafeRefreshRate(const uint32_t* hz_begin,
                                           const uint32_t* hz_end,
                                           uint32_t requested_index,
                                           uint32_t preferred_hz = 0,
                                           uint32_t fallback_hz = kDefaultFallbackRefreshRate) noexcept;

// Instruction decoders for ASLR-safe internal symbol extraction (unit-tested against EN & RU).
std::optional<uintptr_t> DecodeModeEnumVectorInsertTarget(const uint8_t* func_bytes,
                                                          size_t func_size,
                                                          uintptr_t func_va) noexcept;

bool DecodeModeLimitCVarAddresses(const uint8_t* func_bytes,
                                  size_t func_size,
                                  uintptr_t& out_width_cvar_va,
                                  uintptr_t& out_height_cvar_va) noexcept;

std::optional<uintptr_t> DecodeSetCurrentResolutionGetRenderer(const uint8_t* func_bytes,
                                                               size_t func_size,
                                                               uintptr_t func_va) noexcept;

// Registers VF-01 patches on TMD3DGil.dll (ModeEnum + ModeLimit) and TMUtopia.dll
// (SetCurrentResolution zero-Hz guard) with HookManager.
bool RegisterVideoEnumPatch(HookManager& hooks);

} // namespace bw
