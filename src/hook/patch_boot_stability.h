#pragma once

#include "common/bw_settings.h"
#include "common/bw_signatures.h"
#include "hook/hook_manager.h"
#include "hook/tmrtl_api.h"

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string_view>
#include <unordered_map>

namespace bw {

// Exported C++ symbols in TMVideo.dll (verified across Steam EN 2006 & Steam RU 2005).
inline constexpr const char* kExportVideoCtor =
    "??0Video@tm_video@@QAE@ABVtmstring@com@@PAVTMFileManager@@AAUFrameFormat@1@@Z";
inline constexpr const char* kExportVideoDtor =
    "??1Video@tm_video@@QAE@XZ";
inline constexpr const char* kExportVideoGetCurrentFrame =
    "?GetCurrentFrame@Video@tm_video@@QAEXPAEM@Z";
inline constexpr const char* kExportVideoHasPlayedEn =
    "?HasPlayed@Video@tm_video@@QBE_NXZ"; // Steam EN 2006 (Ogg Theora, const method)
inline constexpr const char* kExportVideoHasPlayedRu =
    "?HasPlayed@Video@tm_video@@QAE_NXZ"; // Steam RU 2005 (AVI, non-const method)

// Exported C++ symbols in TMRtl.dll & TMKernel.dll for safe exit settings flush and
// mouse sensitivity chunk/CVar synchronization. Deliberately disjoint from patch_audio_focus
// (which owns KernelSystem::LoadState and eg::InitializeShooterEngine).
inline constexpr const char* kExportSetBBArchiveName =
    "?SetBBArchiveName@rtl@@YAXABVtmstring@com@@@Z";
inline constexpr const char* kExportSaveBBArchive =
    "?SaveBBArchive@rtl@@YAJXZ";
inline constexpr const char* kExportGameInstanceDtor =
    "??1GameInstance@kernel@@QAE@XZ";
inline constexpr const char* kExportKernelSystemDtor =
    "??1KernelSystem@kernel@@QAE@XZ";
inline constexpr const char* kExportChunkNodeFindNode =
    "?findNode@TMChunkNode@@AAEPAV1@PBD@Z";
inline constexpr const char* kExportChunkNodeFindItem =
    "?findItem@TMChunkNode@@AAEPAVTMChunkItem@@PBD@Z";
inline constexpr const char* kExportChunkItemGetInt32 =
    "?GetInt32@TMChunkItem@@QBEHXZ";
inline constexpr const char* kExportChunkItemGetFullPath =
    "?GetFullPath@TMChunkItem@@QBE?AVtmstring@com@@XZ";

// Verified ASLR-safe dual-depot AoB signatures in TMUtopia.dll (1 exact hit in both
// Steam EN 2006 and Steam RU 2005, zero unmasked PE32 relocations, disjoint from
// patch_video_enum's SetCurrentResolution hook).
//
// UtopiaGUIManager::OnChunkChanged (TMChunkListener subobject at +0x04; RET 0x0C):
//   int32_t __thiscall(void* self, void* chunk_item, uint32_t event_type, void* extra)
inline constexpr HookSignature kSigUtopiaOnChunkChanged = {
    "BootStability_UtopiaOnChunkChanged",
    "TMUtopia.dll",
    "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 "
    "25 00 00 00 00 83 EC 14 57 33 FF 89 7C 24 04 8A "
    "81 F8 05 00 00 84 C0 89 4C 24 08 75 17 B8 05 40",
    0x6885b6a0u,
    0x6885b670u
};

// UtopiaGUIManager::OnGuiUp ("gui_up mousesensitivity"; RET 0x04):
//   void __thiscall(void* self, const char* cmd_line)
inline constexpr HookSignature kSigUtopiaGuiUp = {
    "BootStability_UtopiaGuiUp",
    "TMUtopia.dll",
    "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 "
    "25 00 00 00 00 81 EC 68 02 00 00 A1 ?? ?? ?? ?? "
    "55 8B E9 89 84 24 68 02 00 00 8A 85 FC 05 00 00",
    0x68864380u,
    0x68864350u
};

// UtopiaGUIManager::OnGuiDown ("gui_down mousesensitivity"; RET 0x04):
//   void __thiscall(void* self, const char* cmd_line)
inline constexpr HookSignature kSigUtopiaGuiDown = {
    "BootStability_UtopiaGuiDown",
    "TMUtopia.dll",
    "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 "
    "25 00 00 00 00 81 EC 64 02 00 00 A1 ?? ?? ?? ?? "
    "55 8B E9 89 84 24 64 02 00 00 8A 85 FC 05 00 00",
    0x688654c0u,
    0x68865490u
};

// Fine-grained mouse sensitivity slider mapping shared between TMUtopia.dll C++ writebacks
// and bw_data_original/gui/lua/prepare_input.lua:
//   sensitivity = 0.5 + pos * 0.25   (pos in [0, 100] -> [0.50, 25.50], step 0.25)
//   pos         = clamp(floor((sensitivity - 0.5) * 4 + 0.5), 0, 100)
// Exact IEEE-754 bijection across all 101 slider ticks: covers stock default 8.0 (pos=30),
// launcher min 0.8 (pos=1), launcher max 24.0 (pos=94), with zero duplicate adjacent values.
inline constexpr int32_t kMouseSliderMinPos = 0;
inline constexpr int32_t kMouseSliderMaxPos = 100;
inline constexpr float kMouseSliderMinSensitivity = 0.5f;
inline constexpr float kMouseSliderStep = 0.25f;
inline constexpr float kMouseSliderDefaultSensitivity = 8.0f;

// Exact Win32 x86 ABI layout of tm_video::FrameFormat (16 bytes, identical in EN & RU).
struct TmVideoFrameFormatAbi {
    uint32_t width;            // +0x00
    uint32_t height;           // +0x04
    uint32_t bits_per_pixel;   // +0x08 (32 = 0x20 or 16 = 0x10)
    uint32_t frame_size_bytes; // +0x0C (width * height * (bits_per_pixel / 8))
};

static_assert(sizeof(TmVideoFrameFormatAbi) == 16,
              "tm_video::FrameFormat must be 16 bytes on Win32 x86");
static_assert(offsetof(TmVideoFrameFormatAbi, width) == 0x00);
static_assert(offsetof(TmVideoFrameFormatAbi, height) == 0x04);
static_assert(offsetof(TmVideoFrameFormatAbi, bits_per_pixel) == 0x08);
static_assert(offsetof(TmVideoFrameFormatAbi, frame_size_bytes) == 0x0C);

// Safe synthetic frame format returned to TMD3DGil when an intro video is skipped
// without invoking disk/codec/waveOut initialization (power-of-two, 32-bit, 1 KB).
inline constexpr uint32_t kSkippedVideoWidth = 16u;
inline constexpr uint32_t kSkippedVideoHeight = 16u;
inline constexpr uint32_t kSkippedVideoBpp = 32u;
inline constexpr uint32_t kSkippedVideoFrameBytes =
    kSkippedVideoWidth * kSkippedVideoHeight * (kSkippedVideoBpp / 8u);

enum class TmVideoHasPlayedVariant {
    None,
    EnConst,   // ?HasPlayed@Video@tm_video@@QBE_NXZ (Steam EN 2006)
    RuNonConst // ?HasPlayed@Video@tm_video@@QAE_NXZ (Steam RU 2005)
};

std::string_view ToString(TmVideoHasPlayedVariant variant) noexcept;

struct ResolvedTmVideoExports {
    void* ctor = nullptr;
    void* dtor = nullptr;
    void* get_current_frame = nullptr;
    void* has_played = nullptr;
    const char* has_played_export_name = nullptr;
    TmVideoHasPlayedVariant has_played_variant = TmVideoHasPlayedVariant::None;

    bool IsComplete() const noexcept {
        return ctor != nullptr &&
               dtor != nullptr &&
               get_current_frame != nullptr &&
               has_played != nullptr &&
               has_played_export_name != nullptr &&
               has_played_variant != TmVideoHasPlayedVariant::None;
    }
};

// Pure selector choosing the appropriate HasPlayed export name and variant from availability flags.
TmVideoHasPlayedVariant SelectTmVideoHasPlayedVariant(bool has_en_const,
                                                      bool has_ru_nonconst,
                                                      const char*& out_export_name) noexcept;

// Resolves all 4 tm_video::Video exports from a loaded TMVideo.dll module (EN or RU).
ResolvedTmVideoExports ResolveTmVideoExports(HMODULE video_module) noexcept;

// Returns the valid power-of-two 32-bit FrameFormat returned for a skipped intro video.
TmVideoFrameFormatAbi BuildSkippedVideoFrameFormat() noexcept;

// Pure decision function determining whether a tm_video::Video path should be bypassed.
// When skip_intro is true, matches startup logo (avi/logo.avi|.ogg) and new-game intro
// (avi/intro.avi|.ogg) case-insensitively with normalized slashes, while NEVER skipping
// ending movies (avi/final.avi|.ogg), in-world animated textures (*.flc, *.avm), or audio files.
bool ShouldSkipIntroVideo(std::string_view video_path, bool skip_intro) noexcept;

// Converts a mouse/smooth slider position [0, 100] into fine-grained float in_mouseSensitivity.
float MouseSliderPosToSensitivity(int32_t slider_pos) noexcept;

// Converts float in_mouseSensitivity into a rounded, clamped mouse/smooth slider position [0, 100].
int32_t MouseSensitivityToSliderPos(float sensitivity) noexcept;

// Returns true when a gui_up / gui_down console command line targets "mousesensitivity".
bool IsMouseSensitivityGuiCommand(std::string_view cmd_line) noexcept;

// Returns true when a TMChunkItem full path refers to "mouse/smooth".
bool IsMouseSmoothChunkPath(std::string_view full_path) noexcept;

// Applies fine-grained slider writeback from a mouse/smooth chunk position using an injectable
// float setter (used by TMUtopia.dll detours and behavioral unit tests).
float ApplyMouseSliderWriteback(int32_t slider_pos,
                                const std::function<void(float)>& set_sensitivity_float);

// Thread-safe tracker of active tm_video::Video instances created as synthetic skipped stubs.
class SkippedVideoTracker {
public:
    void MarkSkipped(const void* video_ptr, uint32_t frame_size_bytes);
    void ClearPointer(const void* video_ptr);
    bool IsSkipped(const void* video_ptr) const;
    bool TryGetFrameBytes(const void* video_ptr, uint32_t& out_frame_bytes) const;
    bool ConsumeSkipped(const void* video_ptr);
    size_t Count() const;
    void Reset();

private:
    mutable std::mutex mutex_;
    std::unordered_map<const void*, uint32_t> entries_;
};

// Coordinates proactive, exception-safe settings flushing (rtl::SaveBBArchive) across
// GameInstance and KernelSystem teardown without colliding with patch_audio_focus hooks:
// - Blocks SaveBBArchive when SetBBArchiveName has not configured a non-empty path (prevents
//   startup-abort exceptions in ~KernelSystem).
// - Flushes proactively before GameInstance::~GameInstance tears down/unloads TMUtopia.dll
//   so user settings survive any exit teardown issue.
// - Flushes again immediately after GameInstance::~GameInstance succeeds cleanly so any final
//   CVars written by ~DisplaySettings are captured, and suppresses the redundant back-to-back
//   SaveBBArchive call inside ~KernelSystem.
// - Blocks any SaveBBArchive attempt after KernelSystem::~KernelSystem invokes rtl::Release().
class SafeSettingsFlushController {
public:
    using FlushFn = std::function<long()>;

    void Reset() noexcept;

    void OnArchiveNameSet(std::string_view archive_name) noexcept;
    bool OnBeforeGameInstanceDestroy(const FlushFn& flush_fn) noexcept;
    bool OnAfterGameInstanceDestroy(const FlushFn& flush_fn) noexcept;
    bool TryBeginEngineSave() noexcept;
    void EndEngineSave(bool succeeded) noexcept;
    void OnAfterKernelSystemDestroy() noexcept;

    bool IsArchiveNameConfigured() const noexcept;
    bool IsKernelReleased() const noexcept;
    bool WasPostGameInstanceFlushed() const noexcept;
    uint32_t SuccessfulFlushCount() const noexcept;
    uint32_t SuppressedEngineSaveCount() const noexcept;

private:
    bool TryFlushLocked(const FlushFn& flush_fn, std::unique_lock<std::mutex>& lock) noexcept;

    mutable std::mutex mutex_;
    bool archive_name_configured_ = false;
    bool kernel_released_ = false;
    bool flushing_ = false;
    bool post_game_instance_flushed_ = false;
    uint32_t successful_flush_count_ = 0;
    uint32_t suppressed_engine_save_count_ = 0;
};

// Dead hardcoded startup settle sleep (ms) inside TMShooter.dll::eg::InitializeShooterEngine (VF-08).
inline constexpr uint32_t kStartupSettleSleepMs = 1000u;

// Exception-safe thread-local RAII scope guard enabling bypass of the dead hardcoded
// TMRtl.dll::Sys_Sleep(1000) call during TMShooter.dll::eg::InitializeShooterEngine.
// Used inside patch_audio_focus's existing InitializeShooterEngine detour to avoid
// creating a duplicate MinHook on InitializeShooterEngine.
class ScopedSkipStartupSleep {
public:
    explicit ScopedSkipStartupSleep(bool enabled = true) noexcept;
    ~ScopedSkipStartupSleep() noexcept;

    ScopedSkipStartupSleep(const ScopedSkipStartupSleep&) = delete;
    ScopedSkipStartupSleep& operator=(const ScopedSkipStartupSleep&) = delete;

private:
    bool active_ = false;
    bool previous_ = false;
};

// Returns true when the current thread is inside an active ScopedSkipStartupSleep scope.
bool IsSkipStartupSleepActive() noexcept;

// Pure decision predicate: returns true only when skip_active is true and ms == 1000.
bool ShouldSkipStartupSleep(uint32_t ms, bool skip_active) noexcept;

// Dispatches a TMRtl.dll::Sys_Sleep(ms) call: skips only when patch_active is true, the
// current thread is inside ScopedSkipStartupSleep, and ms == 1000; otherwise forwards
// untouched to orig_sleep(ms). Returns true when the sleep was skipped.
bool DispatchSysSleep(uint32_t ms,
                      bool patch_active,
                      const std::function<void(uint32_t)>& orig_sleep);

// Registers REQ-10 / QA-10 / VF-08 boot stability patches (skip-intro videos on TMVideo.dll
// EN+RU, startup settle sleep bypass and safe settings flush on TMRtl.dll + TMKernel.dll,
// and fine-grained mouse sensitivity slider writeback on TMUtopia.dll EN+RU) with HookManager.
bool RegisterBootStabilityPatch(HookManager& hooks);

} // namespace bw
