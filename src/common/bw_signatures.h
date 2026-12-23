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

// Stage 2 clean-room Lua 5.0 & .tt bridge signatures verified 1:1 across Steam EN (2006)
// and Steam RU (2005) binaries, with full 4-byte wildcarding on all relocated addresses
// and call/jump displacements for ASLR/rebase safety.
inline constexpr HookSignature kSigLuaExecuteFileInternal = {
    "Bridge_LuaExecuteFileInternal",
    "TMRtl.dll",
    "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 "
    "25 00 00 00 00 81 EC 9C 01 00 00 55 8B AC 24 B4",
    0x6048b380u,
    0x6048b340u
};

inline constexpr HookSignature kSigLuaGetTop = {
    "Bridge_LuaGetTop",
    "TMRtl.dll",
    "8B 4C 24 04 8B 41 08 2B 41 0C C1 F8 04 C3 CC CC",
    0x604a6a60u,
    0x604a6a20u
};

inline constexpr HookSignature kSigLuaType = {
    "Bridge_LuaType",
    "TMRtl.dll",
    "8B 44 24 08 85 C0 8B 4C 24 04 7E 11 8B 51 0C C1 "
    "E0 04 8D 44 02 F0 3B 41 08 73 0B EB 05 E8 ?? ?? "
    "?? ?? 85 C0 75 04 83 C8",
    0x604a6c20u,
    0x604a6be0u
};

inline constexpr HookSignature kSigLuaToString = {
    "Bridge_LuaToString",
    "TMRtl.dll",
    "8B 44 24 08 85 C0 56 57 8B 7C 24 0C 7E 11 8B 4F",
    0x604a6eb0u,
    0x604a6e70u
};

inline constexpr HookSignature kSigLuaLoadBuffer = {
    "Bridge_LuaLoadBuffer",
    "TMRtl.dll",
    "83 EC 08 8B 44 24 10 8B 54 24 18 8B 4C 24 14 52 "
    "89 44 24 04 8D 44 24 04 50 89 4C 24 0C 8B 4C 24 "
    "14 68 ?? ?? ?? ?? 51 E8 ?? ?? ?? ?? 83 C4 18 C3",
    0x604a9480u,
    0x604a9440u
};

inline constexpr HookSignature kSigLuaPCall = {
    "Bridge_LuaPCall",
    "TMRtl.dll",
    "8B 44 24 10 83 EC 08 85 C0 56 8B 74 24 10 75 04",
    0x604a76b0u,
    0x604a7670u
};

inline constexpr HookSignature kSigTranslatorAddTable = {
    "Bridge_TranslatorAddTable",
    "TMKernel.dll",
    "55 8B EC 83 E4 F8 6A FF 68 ?? ?? ?? ?? 64 A1 00 "
    "00 00 00 50 64 89 25 00 00 00 00 81 EC C8 00 00",
    0x68022730u,
    0x68022930u
};

inline constexpr HookSignature kSigTranslatorReloadTables = {
    "Bridge_TranslatorReloadTables",
    "TMKernel.dll",
    "51 56 57 8B F9 8B 87 9C 04 00 00 8B 48 04 8D B7",
    0x680225b0u,
    0x680227b0u
};

inline constexpr std::array<HookSignature, 8> kStage2BridgeSignatures = {{
    kSigLuaExecuteFileInternal,
    kSigLuaGetTop,
    kSigLuaType,
    kSigLuaToString,
    kSigLuaLoadBuffer,
    kSigLuaPCall,
    kSigTranslatorAddTable,
    kSigTranslatorReloadTables
}};

// Stage 2 VF-03 WinMM music exit deadlock/UAF signatures verified 1:1 across Steam EN (2006)
// and Steam RU (2005) TMSound.dll, with full 4-byte wildcarding on all relocated addresses.
inline constexpr HookSignature kSigMusicChannelStop = {
    "VF03_MusicChannelStop",
    "TMSound.dll",
    "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 "
    "25 00 00 00 00 51 56 8B F1 89 74 24 04 8B 86 60",
    0x61409ba0u,
    0x61409ba0u
};

inline constexpr HookSignature kSigMusicChannelWaveOutCallback = {
    "VF03_MusicChannelWaveOutCallback",
    "TMSound.dll",
    "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 "
    "25 00 00 00 00 83 EC 10 53 55 56 8B F1 8B AE 20",
    0x61409dc0u,
    0x61409dc0u
};

inline constexpr std::array<HookSignature, 2> kStage2WinmmExitSignatures = {{
    kSigMusicChannelStop,
    kSigMusicChannelWaveOutCallback
}};

// Stage 2 VF-11 analog joystick normalization & clamping signatures verified 1:1 across
// Steam EN (2006) and Steam RU (2005) TMShooter.dll and TMGui.dll (zero relocated bytes).
inline constexpr HookSignature kSigShooterJoystickPoll = {
    "VF11_ShooterJoystickPoll",
    "TMShooter.dll",
    "81 EC 48 01 00 00 53 56 8B F1 8B 46 0C 33 DB 3B",
    0x691718b0u,
    0x691717c0u
};

inline constexpr HookSignature kSigShooterInputDispatchEvent = {
    "VF11_ShooterInputDispatchEvent",
    "TMShooter.dll",
    "53 8B 5C 24 0C 55 8B 6C 24 0C 56 8B F1 8B 86 B4 "
    "04 00 00 85 C0 57 8B 7C",
    0x69170ca0u,
    0x69170bb0u
};

inline constexpr HookSignature kSigGuiJoystickPoll = {
    "VF11_GuiJoystickPoll",
    "TMGui.dll",
    "81 EC 48 01 00 00 53 56 8B F1 8B 46 0C 33 DB 3B",
    0x62c39710u,
    0x62c39710u
};

inline constexpr HookSignature kSigGuiInputDispatchEvent = {
    "VF11_GuiInputDispatchEvent",
    "TMGui.dll",
    "53 8B 5C 24 0C 55 8B 6C 24 0C 56 8B F1 8B 86 B4 "
    "04 00 00 85 C0 57 8B 7C",
    0x62c38af0u,
    0x62c38af0u
};

inline constexpr std::array<HookSignature, 4> kStage2JoystickClampSignatures = {{
    kSigShooterJoystickPoll,
    kSigShooterInputDispatchEvent,
    kSigGuiJoystickPoll,
    kSigGuiInputDispatchEvent
}};

// Stage 2 VF-12 stuck crouch & Shift+Crouch modifier-swallow signatures verified 1:1 across
// Steam EN (2006) and Steam RU (2005) TMShooter.dll, with full 4-byte wildcarding on all
// relocated addresses and relative call displacements for ASLR/rebase safety.
inline constexpr HookSignature kSigShooterInputDispatcherOnEvent = {
    "VF12_InputDispatcherOnEvent",
    "TMShooter.dll",
    "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 "
    "25 00 00 00 00 81 EC D4 00 00 00 53 55 56 57 8B "
    "F9 33 DB 8D 4C 24 24 89 5C 24 20 E8 ?? ?? ?? ??",
    0x6906eb00u,
    0x6906ea40u
};

inline constexpr HookSignature kSigCreatureBodyUpdateCrouch = {
    "VF12_CreatureBodyUpdateCrouch",
    "TMShooter.dll",
    "51 56 8B F1 8B 4E 34 8B 01 FF 50 7C 84 C0 0F 85",
    0x691670b0u,
    0x69166fc0u
};

inline constexpr std::array<HookSignature, 2> kStage2CrouchFixSignatures = {{
    kSigShooterInputDispatcherOnEvent,
    kSigCreatureBodyUpdateCrouch
}};

// Stage 2 VF-27 AI wall-shooting & post-QuickLoad clairvoyance exports and 1:1 EN+RU
// ASLR-safe AoB signatures (TMKernel.dll & TMAI.dll).
inline constexpr const char* kExportTestTracerTraceShotPropability =
    "?TraceShotPropability@TestTracer@eg@@QAEMABVVector3@mt@@0V?$ObjectReference@VEntity@eg@@@2@1W4BULLET_TYPE@12@@Z";
inline constexpr const char* kExportBotObjectSerialize =
    "?Serialize@IBotObject@ai@@QAEXVArchive@rtl@@@Z";

inline constexpr HookSignature kSigLogMissingPhysMaterial = {
    "VF27_LogMissingPhysMaterial",
    "TMKernel.dll",
    "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 "
    "25 00 00 00 00 51 8B 44 24 14 8B 40 54 53 55 33 "
    "DB 3B C3 56 57 74 04",
    0x68005320u,
    0x680053c0u
};

inline constexpr HookSignature kSigEnemyRelationUpdateCanShootEnemy = {
    "VF27_EnemyRelationUpdateCanShootEnemy",
    "TMAI.dll",
    "83 EC 18 56 8B F1 8B 4E 08 8B 01 57 8B 3D ?? ?? ?? ??",
    0x10023f90u,
    0x10023eb0u
};

inline constexpr HookSignature kSigEnemyRelationUpdateVisible = {
    "VF27_EnemyRelationUpdateVisible",
    "TMAI.dll",
    "83 EC 20 56 8B F1 8B 46 10 3B 46 2C 0F 87 ?? ?? ?? ?? 8B 4E 04 8B 11 53",
    0x10024740u,
    0x10024660u
};

inline constexpr std::array<HookSignature, 3> kStage2AiLosSignatures = {{
    kSigLogMissingPhysMaterial,
    kSigEnemyRelationUpdateCanShootEnemy,
    kSigEnemyRelationUpdateVisible
}};

// Stage 2 VF-26 Time Freeze physics divide-by-zero & Creature::TimeTick bot cooldown scaling
// exports and 1:1 EN+RU ASLR-safe AoB signatures (TMPhysics.dll & TMShooter.dll).
inline constexpr const char* kExportCreatureTimeTick =
    "?TimeTick@Creature@eg@@UAEXXZ";
inline constexpr const char* kExportRigidEngineDo =
    "?Do@DRigidEngine@ph@@UAEXXZ";

inline constexpr HookSignature kSigRigidEngineStep = {
    "VF26_RigidEngineStep",
    "TMPhysics.dll",
    "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 "
    "25 00 00 00 00 83 EC 08 56 8D 44 24 04 57 50 8B",
    0x61c36bc0u,
    0x61c36c30u
};

inline constexpr std::array<HookSignature, 1> kStage2TimeFreezeFixSignatures = {{
    kSigRigidEngineStep
}};

// Stage 2 VF-36 C++ UI bugfix signatures verified 1:1 across Steam EN (2006) and Steam RU (2005)
// TMUtopia.dll, with full 4-byte wildcarding on all relocated addresses for ASLR/rebase safety.
inline constexpr HookSignature kSigPagerAddMessage = {
    "VF36_PagerAddMessage",
    "TMUtopia.dll",
    "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 "
    "25 00 00 00 00 81 EC 24",
    0x6886f780u,
    0x6886f750u
};

inline constexpr HookSignature kSigPagerClear = {
    "VF36_PagerClear",
    "TMUtopia.dll",
    "56 8B F1 8A 86 A1 04 00 00 84 C0 74 78 8B 86 BC",
    0x6886fe60u,
    0x6886fe30u
};

inline constexpr HookSignature kSigUtopiaGuiCmdGuiPrepare = {
    "VF36_UtopiaGuiCmdGuiPrepare",
    "TMUtopia.dll",
    "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 "
    "25 00 00 00 00 81 EC 9C 02 00 00 A1",
    0x68866a90u,
    0x68866a60u
};

inline constexpr std::array<HookSignature, 3> kStage2UiFixesSignatures = {{
    kSigPagerAddMessage,
    kSigPagerClear,
    kSigUtopiaGuiCmdGuiPrepare
}};

// Stage 2 VF-35 audio gain balance signature verified 1:1 across Steam EN (2006)
// and Steam RU (2005) TMSound.dll (zero relocated bytes).
inline constexpr HookSignature kSigSoundInstanceCalcEffectiveGain = {
    "VF35_SoundInstanceCalcEffectiveGain",
    "TMSound.dll",
    "83 EC 08 53 56 8B F1 8A 46 5C 84 C0 8B 4E 38 8B",
    0x614120b0u,
    0x614120b0u
};

inline constexpr std::array<HookSignature, 1> kStage2AudioGainSignatures = {{
    kSigSoundInstanceCalcEffectiveGain
}};

} // namespace bw
