#pragma once

#include <array>
#include <cstdint>

namespace bw {

// Exported C++ symbols resolved via GetProcAddress (identical in Steam EN 2006 & Steam RU 2005).
inline constexpr const char* kExportAddResourceFolder =
    "?AddResourceFolder@TMPackFileManager@@QAEXABVtmstring@com@@_N@Z";
inline constexpr const char* kExportSetConfigFolderName =
    "?SetConfigFolderName@ApplicationData@rtl@@QAEXABVtmstring@com@@@Z";
inline constexpr const char* kExportKernelRun =
    "?Run@kernel@@YA_NPBD@Z";
inline constexpr const char* kExportCreateGil =
    "CreateGIL";

struct HookSignature {
    const char* name;
    const char* module_name;
    const char* pattern; // ASLR-safe: all 4 bytes of every relocated address masked with ?? ?? ?? ??
    uint32_t expected_en_va;
    uint32_t expected_ru_va;
};

// Core dual-depot AoB signatures verified across Steam EN (2006) and Steam RU (2005) binaries,
// with full 4-byte wildcarding on every relocated absolute address for ASLR/rebase safety.
inline constexpr std::array<HookSignature, 8> kStage1Signatures = {{
    {
        "VF01_ModeEnum",
        "TMD3DGil.dll",
        "83 EC 24 53 55 56 8B F1 57 C7 46 04 00 00 00 00 "
        "C7 44 24 10 16 00 00 00 C7 44 24 18 02 00 00 00",
        0x610b5c00u,
        0x610b67a0u
    },
    {
        "VF01_ModeLimit",
        "TMD3DGil.dll",
        "55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 "
        "50 64 89 25 00 00 00 00 83 EC 44 53 56 57 89 4D",
        0x61014840u,
        0x61015130u
    },
    {
        "Borderless_CreateWindow",
        "TMD3DGil.dll",
        "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 "
        "25 00 00 00 00 83 EC 3C 53 56 8B F1 C7 06 ?? ?? "
        "?? ?? A1 ?? ?? ?? ?? 57 FF 00",
        0x610b7160u,
        0x610b7c90u
    },
    {
        "Borderless_StyleSwitch",
        "TMD3DGil.dll",
        "8B 44 24 04 85 C0 56 8B F1 8B 4E 2C 57 8B 3D ?? "
        "?? ?? ?? 74 26 8B 46 04 50 6A F0 51 FF D7 8B 56",
        0x610b5fe0u,
        0x610b6b80u
    },
    {
        "VF05_PresentParams",
        "TMD3DGil.dll",
        "55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 "
        "50 64 89 25 00 00 00 00 83 EC 6C 53 56 8B 75 08",
        0x6100ecd0u,
        0x6100eb30u
    },
    {
        "D3D9_ResetWrapper",
        "TMD3DGil.dll",
        "6A FF 64 A1 00 00 00 00 68 ?? ?? ?? ?? 50 64 89 "
        "25 00 00 00 00 83 EC 10 53 8B D9 55 56 8B 74 24",
        0x610b2340u,
        0x610b2ed0u
    },
    {
        "HorPlus_CameraProjection",
        "TMShooter.dll",
        "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 "
        "25 00 00 00 00 81 EC E0 00 00 00",
        0x69062270u,
        0x690621b0u
    },
    {
        "QPC_FrameLimiter",
        "TMShooter.dll",
        "83 EC 20 8A 44 24 28 84 C0 53 55 56 8B D9 57 89",
        0x69040580u,
        0x69040580u
    }
}};

} // namespace bw
