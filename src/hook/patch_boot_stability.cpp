#include "hook/patch_boot_stability.h"

#include "common/bw_logger.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstring>
#include <string>

namespace bw {

namespace {

constexpr size_t kChunkNodeSentinelSelfOffset = 0x18u;   // TMChunkNode not-found sentinel self ptr
constexpr size_t kChunkItemSentinelSelfOffset = 0x1Cu;   // TMChunkItem not-found sentinel self ptr
constexpr size_t kUtopiaGuiReadyFlagOffset = 0x5FCu;     // UtopiaGUIManager initialized flag
constexpr size_t kUtopiaChunkListenerReadyOffset = 0x5F8u; // Subobject (+0x04) initialized flag
constexpr size_t kUtopiaGetChunkRootVtblIndex = 9u;      // vtable +0x24 -> TMChunkNode*

// Exact Win32 x86 calling conventions verified in Steam EN 2006 & Steam RU 2005 binaries.
using VideoCtorFn = void*(__thiscall*)(void* self,
                                       const TmString* path,
                                       void* file_mgr,
                                       TmVideoFrameFormatAbi* out_fmt);
using VideoDtorFn = void(__thiscall*)(void* self);
using VideoGetCurrentFrameFn = void(__thiscall*)(void* self, uint8_t* dst_buf, float time_sec);
using VideoHasPlayedFn = bool(__thiscall*)(const void* self);

using SetBBArchiveNameFn = void(__cdecl*)(const TmString* archive_name);
using SaveBBArchiveFn = long(__cdecl*)();
using GameInstanceDtorFn = void(__thiscall*)(void* self);
using KernelSystemDtorFn = void(__thiscall*)(void* self);

using ChunkNodeFindNodeFn = void*(__thiscall*)(void* node, const char* name);
using ChunkNodeFindItemFn = void*(__thiscall*)(void* node, const char* name);
using ChunkItemGetInt32Fn = int32_t(__thiscall*)(const void* item);
using ChunkItemGetFullPathFn = TmString*(__thiscall*)(const void* item, TmString* sret_out);
using UtopiaGetChunkRootFn = void*(__thiscall*)(void* utopia_gui_mgr);

using UtopiaOnChunkChangedFn = int32_t(__thiscall*)(void* self,
                                                    void* chunk_item,
                                                    uint32_t event_type,
                                                    void* extra_arg);
using UtopiaGuiCommandFn = void(__thiscall*)(void* self, const char* cmd_line);

struct TmRtlChunkApi {
    ChunkNodeFindNodeFn find_node = nullptr;
    ChunkNodeFindItemFn find_item = nullptr;
    ChunkItemGetInt32Fn get_int32 = nullptr;
    ChunkItemGetFullPathFn get_full_path = nullptr;

    bool IsReady() const noexcept {
        return find_node != nullptr && find_item != nullptr &&
               get_int32 != nullptr && get_full_path != nullptr;
    }
};

struct BootStabilityState {
    // Skip-intro state (TMVideo.dll)
    std::atomic<bool> video_active{false};
    std::atomic<bool> skip_intro{true};
    VideoCtorFn orig_video_ctor = nullptr;
    VideoDtorFn orig_video_dtor = nullptr;
    VideoGetCurrentFrameFn orig_video_get_current_frame = nullptr;
    VideoHasPlayedFn orig_video_has_played = nullptr;
    TmVideoHasPlayedVariant has_played_variant = TmVideoHasPlayedVariant::None;
    SkippedVideoTracker skipped_videos{};

    // Safe settings flush + startup sleep bypass + TMRtl CVar/Chunk APIs (TMRtl.dll + TMKernel.dll)
    std::atomic<bool> rtl_active{false};
    std::atomic<bool> kernel_active{false};
    SetBBArchiveNameFn orig_set_bb_archive_name = nullptr;
    SaveBBArchiveFn orig_save_bb_archive = nullptr;
    SysSleepFn orig_sys_sleep = nullptr;
    std::atomic<bool> startup_sleep_logged{false};
    GameInstanceDtorFn orig_game_instance_dtor = nullptr;
    KernelSystemDtorFn orig_kernel_system_dtor = nullptr;
    TmRtlApi rtl_api{};
    TmRtlChunkApi chunk_api{};
    SafeSettingsFlushController flush_controller{};

    // Fine-grained mouse sensitivity writeback (TMUtopia.dll)
    std::atomic<bool> utopia_active{false};
    UtopiaOnChunkChangedFn orig_utopia_on_chunk_changed = nullptr;
    UtopiaGuiCommandFn orig_utopia_gui_up = nullptr;
    UtopiaGuiCommandFn orig_utopia_gui_down = nullptr;
};

BootStabilityState g_boot{};
thread_local bool g_skip_startup_sleep_1000 = false;

char ToLowerAscii(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

bool IsAsciiWhitespace(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool IsIntroFilename(std::string_view filename) noexcept {
    return filename == "logo.avi" ||
           filename == "logo.ogg" ||
           filename == "intro.avi" ||
           filename == "intro.ogg";
}

bool IsValidChunkNode(const void* node) noexcept {
    if (node == nullptr) {
        return false;
    }
    const void* sentinel_self =
        *reinterpret_cast<void* const*>(static_cast<const uint8_t*>(node) + kChunkNodeSentinelSelfOffset);
    return sentinel_self != node;
}

bool IsValidChunkItem(const void* item) noexcept {
    if (item == nullptr) {
        return false;
    }
    const void* sentinel_self =
        *reinterpret_cast<void* const*>(static_cast<const uint8_t*>(item) + kChunkItemSentinelSelfOffset);
    return sentinel_self != item;
}

void SyncFineGrainedMouseSensitivityFromPos(int32_t slider_pos) {
    if (!g_boot.rtl_active.load(std::memory_order_acquire)) {
        return;
    }
    const TmRtlApi& api = g_boot.rtl_api;
    if (!api.HasCVarFloatApi()) {
        return;
    }
    ApplyMouseSliderWriteback(slider_pos, [&](float sens) {
        SetEngineFloatCVar(api, "in_mouseSensitivity", sens);
    });
}

void SyncFineGrainedMouseSensitivityFromGuiManager(void* utopia_gui_mgr) {
    if (utopia_gui_mgr == nullptr || !g_boot.rtl_active.load(std::memory_order_acquire)) {
        return;
    }
    const auto ready =
        *reinterpret_cast<const uint8_t*>(static_cast<const uint8_t*>(utopia_gui_mgr) + kUtopiaGuiReadyFlagOffset);
    if (ready == 0u) {
        return;
    }

    const TmRtlApi& rtl = g_boot.rtl_api;
    const TmRtlChunkApi& chunk = g_boot.chunk_api;
    if (!chunk.IsReady() || !rtl.HasCVarFloatApi()) {
        return;
    }

    auto* const* vtbl = *reinterpret_cast<void* const* const*>(utopia_gui_mgr);
    if (vtbl == nullptr || vtbl[kUtopiaGetChunkRootVtblIndex] == nullptr) {
        return;
    }
    const auto get_root =
        reinterpret_cast<UtopiaGetChunkRootFn>(vtbl[kUtopiaGetChunkRootVtblIndex]);
    void* root = get_root(utopia_gui_mgr);
    if (!IsValidChunkNode(root)) {
        return;
    }

    void* mouse_node = chunk.find_node(root, "mouse");
    if (!IsValidChunkNode(mouse_node)) {
        return;
    }

    void* smooth_item = chunk.find_item(mouse_node, "smooth");
    if (!IsValidChunkItem(smooth_item)) {
        return;
    }

    const int32_t slider_pos = chunk.get_int32(smooth_item);
    SyncFineGrainedMouseSensitivityFromPos(slider_pos);
}

// ---------------------------------------------------------------------------
// TMVideo.dll detours (EN 2006 Ogg Theora & RU 2005 AVI parity)
// ---------------------------------------------------------------------------

void* __fastcall DetourVideoCtor(void* self,
                                  void* /*edx*/,
                                  const TmString* path,
                                  void* file_mgr,
                                  TmVideoFrameFormatAbi* out_fmt) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const VideoCtorFn orig_fn = g_boot.orig_video_ctor;
    const bool active = g_boot.video_active.load(std::memory_order_acquire);
    const bool skip_enabled = g_boot.skip_intro.load(std::memory_order_relaxed);
    const std::string_view path_sv = ReadTmString(path);

    if (active && self != nullptr && ShouldSkipIntroVideo(path_sv, skip_enabled)) {
        // Initialize PIMPL slot to nullptr (both EN and RU ~Video() check for nullptr)
        // and return a valid small power-of-two 32-bit FrameFormat so TMD3DGil never
        // opens disk/codec/waveOut streams and MoviePlayer transitions cleanly on frame 1.
        *reinterpret_cast<void**>(self) = nullptr;
        const TmVideoFrameFormatAbi fmt = BuildSkippedVideoFrameFormat();
        if (out_fmt != nullptr) {
            *out_fmt = fmt;
        }
        g_boot.skipped_videos.MarkSkipped(self, fmt.frame_size_bytes);
        const std::string_view var_str = ToString(g_boot.has_played_variant);
        Logger::Logf(LogLevel::Info, "boot",
                     "Skipped intro video '%.*s' (TMVideo HasPlayed=%.*s)",
                     static_cast<int>(path_sv.size()), path_sv.data(),
                     static_cast<int>(var_str.size()), var_str.data());
        return self;
    }

    if (self != nullptr) {
        // Clear any stale entry if the allocator reused the address of a previously skipped Video.
        g_boot.skipped_videos.ClearPointer(self);
    }

    if (orig_fn == nullptr) {
        return self;
    }
    return orig_fn(self, path, file_mgr, out_fmt);
}

void __fastcall DetourVideoDtor(void* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    if (self != nullptr && g_boot.skipped_videos.ConsumeSkipped(self)) {
        *reinterpret_cast<void**>(self) = nullptr;
        return;
    }

    const VideoDtorFn orig_fn = g_boot.orig_video_dtor;
    if (orig_fn != nullptr) {
        orig_fn(self);
    }
}

void __fastcall DetourVideoGetCurrentFrame(void* self,
                                           void* /*edx*/,
                                           uint8_t* dst_buf,
                                           float time_sec) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    if (self != nullptr) {
        uint32_t frame_bytes = 0u;
        if (g_boot.skipped_videos.TryGetFrameBytes(self, frame_bytes)) {
            if (dst_buf != nullptr && frame_bytes > 0u) {
                std::memset(dst_buf, 0, frame_bytes);
            }
            return;
        }
    }

    const VideoGetCurrentFrameFn orig_fn = g_boot.orig_video_get_current_frame;
    if (orig_fn != nullptr) {
        orig_fn(self, dst_buf, time_sec);
    }
}

bool __fastcall DetourVideoHasPlayed(const void* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    if (self != nullptr && g_boot.skipped_videos.IsSkipped(self)) {
        return true;
    }

    const VideoHasPlayedFn orig_fn = g_boot.orig_video_has_played;
    if (orig_fn == nullptr) {
        return true;
    }
    return orig_fn(self);
}

// ---------------------------------------------------------------------------
// TMRtl.dll & TMKernel.dll detours (safe settings flush on clean exit)
// ---------------------------------------------------------------------------

void __cdecl DetourSetBBArchiveName(const TmString* archive_name) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const SetBBArchiveNameFn orig_fn = g_boot.orig_set_bb_archive_name;
    if (orig_fn != nullptr) {
        orig_fn(archive_name);
    }

    if (!g_boot.rtl_active.load(std::memory_order_acquire)) {
        return;
    }

    const std::string_view name_sv = ReadTmString(archive_name);
    g_boot.flush_controller.OnArchiveNameSet(name_sv);
    Logger::Logf(LogLevel::Debug, "boot",
                 "BB archive configured: '%.*s'",
                 static_cast<int>(name_sv.size()), name_sv.data());
}

long __cdecl DetourSaveBBArchive() {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const SaveBBArchiveFn orig_fn = g_boot.orig_save_bb_archive;
    if (orig_fn == nullptr) {
        return 0;
    }
    if (!g_boot.rtl_active.load(std::memory_order_acquire)) {
        return orig_fn();
    }

    if (!g_boot.flush_controller.TryBeginEngineSave()) {
        Logger::Log(LogLevel::Debug, "boot",
                    "Suppressed redundant or uninitialized engine rtl::SaveBBArchive()");
        return 0;
    }

    long rc = 0;
    bool ok = false;
    try {
        rc = orig_fn();
        ok = (rc == 0);
    } catch (...) {
        Logger::Log(LogLevel::Warn, "boot",
                    "Caught C++ exception during engine rtl::SaveBBArchive(); continuing safely");
        rc = 0;
        ok = false;
    }
    g_boot.flush_controller.EndEngineSave(ok);
    return rc;
}

long InvokeOrigSaveBBArchive() {
    const SaveBBArchiveFn save_fn = g_boot.orig_save_bb_archive;
    if (save_fn == nullptr) {
        return -1;
    }
    return save_fn();
}

void __cdecl DetourSysSleep(uint32_t ms) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const bool active = g_boot.rtl_active.load(std::memory_order_acquire);
    if (active && ShouldSkipStartupSleep(ms, IsSkipStartupSleepActive())) {
        if (!g_boot.startup_sleep_logged.exchange(true, std::memory_order_acq_rel)) {
            Logger::Logf(LogLevel::Info, "boot",
                         "Skipped dead %u ms startup settle sleep in InitializeShooterEngine (VF-08)",
                         ms);
        }
        return;
    }

    const SysSleepFn orig_fn = g_boot.orig_sys_sleep;
    if (orig_fn != nullptr) {
        orig_fn(ms);
    }
}

void __fastcall DetourGameInstanceDtor(void* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const bool active =
        g_boot.kernel_active.load(std::memory_order_acquire) &&
        g_boot.rtl_active.load(std::memory_order_acquire);

    if (active && g_boot.orig_save_bb_archive != nullptr) {
        if (g_boot.flush_controller.OnBeforeGameInstanceDestroy(&InvokeOrigSaveBBArchive)) {
            Logger::Log(LogLevel::Info, "boot",
                        "Flushed variables.cfg safely before GameInstance teardown");
        }
    }

    const GameInstanceDtorFn orig_fn = g_boot.orig_game_instance_dtor;
    if (orig_fn != nullptr) {
        orig_fn(self);
    }

    if (active && g_boot.orig_save_bb_archive != nullptr) {
        if (g_boot.flush_controller.OnAfterGameInstanceDestroy(&InvokeOrigSaveBBArchive)) {
            Logger::Log(LogLevel::Info, "boot",
                        "Flushed final variables.cfg safely after GameInstance teardown");
        }
    }
}

void __fastcall DetourKernelSystemDtor(void* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const KernelSystemDtorFn orig_fn = g_boot.orig_kernel_system_dtor;
    if (orig_fn != nullptr) {
        orig_fn(self);
    }

    if (g_boot.kernel_active.load(std::memory_order_acquire)) {
        g_boot.flush_controller.OnAfterKernelSystemDestroy();
    }
}

// ---------------------------------------------------------------------------
// TMUtopia.dll detours (fine-grained fractional mouse sensitivity writeback)
// ---------------------------------------------------------------------------

int32_t __fastcall DetourUtopiaOnChunkChanged(void* self,
                                              void* /*edx*/,
                                              void* chunk_item,
                                              uint32_t event_type,
                                              void* extra_arg) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const UtopiaOnChunkChangedFn orig_fn = g_boot.orig_utopia_on_chunk_changed;
    const int32_t hr = (orig_fn != nullptr) ? orig_fn(self, chunk_item, event_type, extra_arg) : 0;

    if (!g_boot.utopia_active.load(std::memory_order_acquire) ||
        !g_boot.rtl_active.load(std::memory_order_acquire) ||
        self == nullptr || chunk_item == nullptr || event_type != 1u) {
        return hr;
    }

    const auto ready = *reinterpret_cast<const uint8_t*>(
        static_cast<const uint8_t*>(self) + kUtopiaChunkListenerReadyOffset);
    if (ready == 0u) {
        return hr;
    }

    const TmRtlApi& rtl = g_boot.rtl_api;
    const TmRtlChunkApi& chunk = g_boot.chunk_api;
    if (!chunk.IsReady() || !rtl.HasCVarFloatApi() || !IsValidChunkItem(chunk_item)) {
        return hr;
    }

    TmString full_path{nullptr};
    chunk.get_full_path(chunk_item, &full_path);
    const bool is_mouse_smooth = IsMouseSmoothChunkPath(ReadTmString(&full_path));
    ReleaseTmString(rtl, full_path);

    if (is_mouse_smooth) {
        const int32_t slider_pos = chunk.get_int32(chunk_item);
        SyncFineGrainedMouseSensitivityFromPos(slider_pos);
    }
    return hr;
}

void __fastcall DetourUtopiaGuiUp(void* self, void* /*edx*/, const char* cmd_line) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const UtopiaGuiCommandFn orig_fn = g_boot.orig_utopia_gui_up;
    if (orig_fn != nullptr) {
        orig_fn(self, cmd_line);
    }

    if (g_boot.utopia_active.load(std::memory_order_acquire) &&
        cmd_line != nullptr &&
        IsMouseSensitivityGuiCommand(cmd_line)) {
        SyncFineGrainedMouseSensitivityFromGuiManager(self);
    }
}

void __fastcall DetourUtopiaGuiDown(void* self, void* /*edx*/, const char* cmd_line) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const UtopiaGuiCommandFn orig_fn = g_boot.orig_utopia_gui_down;
    if (orig_fn != nullptr) {
        orig_fn(self, cmd_line);
    }

    if (g_boot.utopia_active.load(std::memory_order_acquire) &&
        cmd_line != nullptr &&
        IsMouseSensitivityGuiCommand(cmd_line)) {
        SyncFineGrainedMouseSensitivityFromGuiManager(self);
    }
}

// ---------------------------------------------------------------------------
// Module patch installers & unloaders
// ---------------------------------------------------------------------------

bool InstallBootStabilityOnTmRtl(HMODULE rtl_mod, const PatchContext& ctx) {
    g_boot.rtl_active.store(false, std::memory_order_release);
    g_boot.orig_set_bb_archive_name = nullptr;
    g_boot.orig_save_bb_archive = nullptr;
    g_boot.orig_sys_sleep = nullptr;
    g_boot.startup_sleep_logged.store(false, std::memory_order_release);
    g_boot.rtl_api = ResolveTmRtlApi(rtl_mod);
    g_boot.chunk_api = TmRtlChunkApi{};
    g_boot.flush_controller.Reset();

    g_boot.chunk_api.find_node = reinterpret_cast<ChunkNodeFindNodeFn>(
        GetProcAddress(rtl_mod, kExportChunkNodeFindNode));
    g_boot.chunk_api.find_item = reinterpret_cast<ChunkNodeFindItemFn>(
        GetProcAddress(rtl_mod, kExportChunkNodeFindItem));
    g_boot.chunk_api.get_int32 = reinterpret_cast<ChunkItemGetInt32Fn>(
        GetProcAddress(rtl_mod, kExportChunkItemGetInt32));
    g_boot.chunk_api.get_full_path = reinterpret_cast<ChunkItemGetFullPathFn>(
        GetProcAddress(rtl_mod, kExportChunkItemGetFullPath));

    if (!g_boot.rtl_api.HasCVarFloatApi() || !g_boot.chunk_api.IsReady()) {
        Logger::Log(LogLevel::Error, "boot",
                    "Failed to resolve TMRtl.dll TMBBVar/TMChunk exports for mouse sensitivity sync");
        return false;
    }

    const bool ok_set = ctx.hooks->CreateExportHook(
        rtl_mod,
        kExportSetBBArchiveName,
        reinterpret_cast<void*>(&DetourSetBBArchiveName),
        reinterpret_cast<void**>(&g_boot.orig_set_bb_archive_name),
        "TMRtl::rtl::SetBBArchiveName");

    const bool ok_save = ctx.hooks->CreateExportHook(
        rtl_mod,
        kExportSaveBBArchive,
        reinterpret_cast<void*>(&DetourSaveBBArchive),
        reinterpret_cast<void**>(&g_boot.orig_save_bb_archive),
        "TMRtl::rtl::SaveBBArchive");

    const bool ok_sleep = ctx.hooks->CreateExportHook(
        rtl_mod,
        kExportSysSleep,
        reinterpret_cast<void*>(&DetourSysSleep),
        reinterpret_cast<void**>(&g_boot.orig_sys_sleep),
        "TMRtl::Sys_Sleep");

    if (!ok_set || !ok_save || !ok_sleep) {
        Logger::Log(LogLevel::Error, "boot",
                    "Failed to hook TMRtl.dll BBArchive/Sys_Sleep exports");
        return false;
    }

    g_boot.rtl_active.store(true, std::memory_order_release);
    Logger::Log(LogLevel::Info, "boot",
                "REQ-10/QA-10/VF-08 TMRtl BBArchive safe-flush, Sys_Sleep bypass & mouse CVar APIs ready");
    return true;
}

void UnloadBootStabilityOnTmRtl(HMODULE /*rtl_mod*/) {
    g_boot.rtl_active.store(false, std::memory_order_release);
    g_boot.orig_set_bb_archive_name = nullptr;
    g_boot.orig_save_bb_archive = nullptr;
    g_boot.orig_sys_sleep = nullptr;
    g_boot.startup_sleep_logged.store(false, std::memory_order_release);
    g_boot.rtl_api = TmRtlApi{};
    g_boot.chunk_api = TmRtlChunkApi{};
    g_boot.flush_controller.Reset();
}

bool InstallBootStabilityOnTmKernel(HMODULE kernel_mod, const PatchContext& ctx) {
    g_boot.kernel_active.store(false, std::memory_order_release);
    g_boot.orig_game_instance_dtor = nullptr;
    g_boot.orig_kernel_system_dtor = nullptr;

    const bool ok_gi = ctx.hooks->CreateExportHook(
        kernel_mod,
        kExportGameInstanceDtor,
        reinterpret_cast<void*>(&DetourGameInstanceDtor),
        reinterpret_cast<void**>(&g_boot.orig_game_instance_dtor),
        "TMKernel::kernel::GameInstance::~GameInstance");

    const bool ok_ks = ctx.hooks->CreateExportHook(
        kernel_mod,
        kExportKernelSystemDtor,
        reinterpret_cast<void*>(&DetourKernelSystemDtor),
        reinterpret_cast<void**>(&g_boot.orig_kernel_system_dtor),
        "TMKernel::kernel::KernelSystem::~KernelSystem");

    if (!ok_gi || !ok_ks) {
        Logger::Log(LogLevel::Error, "boot",
                    "Failed to hook TMKernel.dll teardown exports for safe settings flush");
        return false;
    }

    g_boot.kernel_active.store(true, std::memory_order_release);
    Logger::Log(LogLevel::Info, "boot",
                "REQ-10/QA-10 TMKernel exit settings flush hooks queued");
    return true;
}

void UnloadBootStabilityOnTmKernel(HMODULE /*kernel_mod*/) {
    g_boot.kernel_active.store(false, std::memory_order_release);
    g_boot.orig_game_instance_dtor = nullptr;
    g_boot.orig_kernel_system_dtor = nullptr;
}

bool InstallBootStabilityOnTmVideo(HMODULE video_mod, const PatchContext& ctx) {
    g_boot.video_active.store(false, std::memory_order_release);
    g_boot.skip_intro.store(ctx.settings.skip_intro, std::memory_order_relaxed);
    g_boot.orig_video_ctor = nullptr;
    g_boot.orig_video_dtor = nullptr;
    g_boot.orig_video_get_current_frame = nullptr;
    g_boot.orig_video_has_played = nullptr;
    g_boot.has_played_variant = TmVideoHasPlayedVariant::None;
    g_boot.skipped_videos.Reset();

    const ResolvedTmVideoExports exports = ResolveTmVideoExports(video_mod);
    if (!exports.IsComplete()) {
        Logger::Log(LogLevel::Error, "boot",
                    "Failed to resolve required TMVideo.dll exports (EN QBE_NXZ / RU QAE_NXZ)");
        return false;
    }

    const bool ok_ctor = ctx.hooks->CreateAddressHook(
        video_mod,
        exports.ctor,
        reinterpret_cast<void*>(&DetourVideoCtor),
        reinterpret_cast<void**>(&g_boot.orig_video_ctor),
        "TMVideo::tm_video::Video::Video");

    const bool ok_dtor = ctx.hooks->CreateAddressHook(
        video_mod,
        exports.dtor,
        reinterpret_cast<void*>(&DetourVideoDtor),
        reinterpret_cast<void**>(&g_boot.orig_video_dtor),
        "TMVideo::tm_video::Video::~Video");

    const bool ok_frame = ctx.hooks->CreateAddressHook(
        video_mod,
        exports.get_current_frame,
        reinterpret_cast<void*>(&DetourVideoGetCurrentFrame),
        reinterpret_cast<void**>(&g_boot.orig_video_get_current_frame),
        "TMVideo::tm_video::Video::GetCurrentFrame");

    const bool ok_has_played = ctx.hooks->CreateAddressHook(
        video_mod,
        exports.has_played,
        reinterpret_cast<void*>(&DetourVideoHasPlayed),
        reinterpret_cast<void**>(&g_boot.orig_video_has_played),
        exports.has_played_export_name);

    if (!ok_ctor || !ok_dtor || !ok_frame || !ok_has_played) {
        Logger::Log(LogLevel::Error, "boot",
                    "Failed to queue TMVideo.dll skip-intro hooks");
        return false;
    }

    g_boot.has_played_variant = exports.has_played_variant;
    g_boot.video_active.store(true, std::memory_order_release);

    const std::string_view var_str = ToString(exports.has_played_variant);
    Logger::Logf(LogLevel::Info, "boot",
                 "REQ-10/QA-10 TMVideo hooks queued (skip_intro=%s, HasPlayed=%.*s)",
                 ctx.settings.skip_intro ? "on" : "off",
                 static_cast<int>(var_str.size()), var_str.data());
    return true;
}

void UnloadBootStabilityOnTmVideo(HMODULE /*video_mod*/) {
    g_boot.video_active.store(false, std::memory_order_release);
    g_boot.orig_video_ctor = nullptr;
    g_boot.orig_video_dtor = nullptr;
    g_boot.orig_video_get_current_frame = nullptr;
    g_boot.orig_video_has_played = nullptr;
    g_boot.has_played_variant = TmVideoHasPlayedVariant::None;
    g_boot.skipped_videos.Reset();
}

bool InstallBootStabilityOnTmUtopia(HMODULE utopia_mod, const PatchContext& ctx) {
    g_boot.utopia_active.store(false, std::memory_order_release);
    g_boot.orig_utopia_on_chunk_changed = nullptr;
    g_boot.orig_utopia_gui_up = nullptr;
    g_boot.orig_utopia_gui_down = nullptr;

    const bool ok_chunk = ctx.hooks->CreateSignatureHook(
        utopia_mod,
        kSigUtopiaOnChunkChanged,
        reinterpret_cast<void*>(&DetourUtopiaOnChunkChanged),
        reinterpret_cast<void**>(&g_boot.orig_utopia_on_chunk_changed));

    const bool ok_up = ctx.hooks->CreateSignatureHook(
        utopia_mod,
        kSigUtopiaGuiUp,
        reinterpret_cast<void*>(&DetourUtopiaGuiUp),
        reinterpret_cast<void**>(&g_boot.orig_utopia_gui_up));

    const bool ok_down = ctx.hooks->CreateSignatureHook(
        utopia_mod,
        kSigUtopiaGuiDown,
        reinterpret_cast<void*>(&DetourUtopiaGuiDown),
        reinterpret_cast<void**>(&g_boot.orig_utopia_gui_down));

    if (!ok_chunk || !ok_up || !ok_down) {
        Logger::Log(LogLevel::Error, "boot",
                    "Failed to hook TMUtopia.dll mouse sensitivity slider writeback handlers");
        return false;
    }

    g_boot.utopia_active.store(true, std::memory_order_release);
    Logger::Log(LogLevel::Info, "boot",
                "REQ-10/QA-10 TMUtopia fine-grained mouse sensitivity hooks queued (0.50..25.50, step 0.25)");
    return true;
}

void UnloadBootStabilityOnTmUtopia(HMODULE /*utopia_mod*/) {
    g_boot.utopia_active.store(false, std::memory_order_release);
    g_boot.orig_utopia_on_chunk_changed = nullptr;
    g_boot.orig_utopia_gui_up = nullptr;
    g_boot.orig_utopia_gui_down = nullptr;
}

} // namespace

std::string_view ToString(TmVideoHasPlayedVariant variant) noexcept {
    switch (variant) {
        case TmVideoHasPlayedVariant::EnConst:    return "EN const (QBE_NXZ)";
        case TmVideoHasPlayedVariant::RuNonConst: return "RU non-const (QAE_NXZ)";
        case TmVideoHasPlayedVariant::None:       return "None";
    }
    return "None";
}

TmVideoHasPlayedVariant SelectTmVideoHasPlayedVariant(bool has_en_const,
                                                      bool has_ru_nonconst,
                                                      const char*& out_export_name) noexcept {
    if (has_en_const) {
        out_export_name = kExportVideoHasPlayedEn;
        return TmVideoHasPlayedVariant::EnConst;
    }
    if (has_ru_nonconst) {
        out_export_name = kExportVideoHasPlayedRu;
        return TmVideoHasPlayedVariant::RuNonConst;
    }
    out_export_name = nullptr;
    return TmVideoHasPlayedVariant::None;
}

ResolvedTmVideoExports ResolveTmVideoExports(HMODULE video_module) noexcept {
    ResolvedTmVideoExports out{};
    if (video_module == nullptr) {
        return out;
    }

    out.ctor = reinterpret_cast<void*>(GetProcAddress(video_module, kExportVideoCtor));
    out.dtor = reinterpret_cast<void*>(GetProcAddress(video_module, kExportVideoDtor));
    out.get_current_frame =
        reinterpret_cast<void*>(GetProcAddress(video_module, kExportVideoGetCurrentFrame));

    FARPROC en_proc = GetProcAddress(video_module, kExportVideoHasPlayedEn);
    FARPROC ru_proc = GetProcAddress(video_module, kExportVideoHasPlayedRu);

    const char* export_name = nullptr;
    out.has_played_variant = SelectTmVideoHasPlayedVariant(
        en_proc != nullptr, ru_proc != nullptr, export_name);
    out.has_played_export_name = export_name;
    if (out.has_played_variant == TmVideoHasPlayedVariant::EnConst) {
        out.has_played = reinterpret_cast<void*>(en_proc);
    } else if (out.has_played_variant == TmVideoHasPlayedVariant::RuNonConst) {
        out.has_played = reinterpret_cast<void*>(ru_proc);
    }
    return out;
}

TmVideoFrameFormatAbi BuildSkippedVideoFrameFormat() noexcept {
    TmVideoFrameFormatAbi fmt{};
    fmt.width = kSkippedVideoWidth;
    fmt.height = kSkippedVideoHeight;
    fmt.bits_per_pixel = kSkippedVideoBpp;
    fmt.frame_size_bytes = kSkippedVideoFrameBytes;
    return fmt;
}

bool ShouldSkipIntroVideo(std::string_view video_path, bool skip_intro) noexcept {
    if (!skip_intro || video_path.empty()) {
        return false;
    }

    while (!video_path.empty() && IsAsciiWhitespace(video_path.front())) {
        video_path.remove_prefix(1);
    }
    while (!video_path.empty() && IsAsciiWhitespace(video_path.back())) {
        video_path.remove_suffix(1);
    }
    if (video_path.empty()) {
        return false;
    }

    std::string norm;
    norm.reserve(video_path.size());
    for (char c : video_path) {
        const char ch = (c == '\\') ? '/' : ToLowerAscii(c);
        if (ch == '/' && !norm.empty() && norm.back() == '/') {
            continue;
        }
        norm.push_back(ch);
    }

    std::string_view view(norm);
    while (view.size() >= 2 && view[0] == '.' && view[1] == '/') {
        view.remove_prefix(2);
    }
    while (!view.empty() && view.front() == '/') {
        view.remove_prefix(1);
    }
    if (view.empty()) {
        return false;
    }

    const size_t last_slash = view.rfind('/');
    if (last_slash == std::string_view::npos) {
        return IsIntroFilename(view);
    }

    const std::string_view filename = view.substr(last_slash + 1);
    if (!IsIntroFilename(filename)) {
        return false;
    }

    // Require the immediate parent folder to be "avi" so non-cutscene files like
    // sounds/mp3/intro.ogg can never match.
    const std::string_view parent_path = view.substr(0, last_slash);
    const size_t prev_slash = parent_path.rfind('/');
    const std::string_view parent_dir =
        (prev_slash == std::string_view::npos) ? parent_path : parent_path.substr(prev_slash + 1);
    return parent_dir == "avi";
}

float MouseSliderPosToSensitivity(int32_t slider_pos) noexcept {
    const int32_t clamped = std::clamp(slider_pos, kMouseSliderMinPos, kMouseSliderMaxPos);
    return kMouseSliderMinSensitivity + static_cast<float>(clamped) * kMouseSliderStep;
}

int32_t MouseSensitivityToSliderPos(float sensitivity) noexcept {
    const float effective =
        std::isfinite(sensitivity) ? sensitivity : kMouseSliderDefaultSensitivity;
    const double scaled =
        (static_cast<double>(effective) - static_cast<double>(kMouseSliderMinSensitivity)) /
        static_cast<double>(kMouseSliderStep);
    const double rounded = std::floor(scaled + 0.5);
    if (rounded <= static_cast<double>(kMouseSliderMinPos)) {
        return kMouseSliderMinPos;
    }
    if (rounded >= static_cast<double>(kMouseSliderMaxPos)) {
        return kMouseSliderMaxPos;
    }
    return static_cast<int32_t>(rounded);
}

bool IsMouseSensitivityGuiCommand(std::string_view cmd_line) noexcept {
    size_t pos = 0;
    const size_t len = cmd_line.size();

    // Skip leading whitespace and first token (e.g. "gui_up" / "gui_down").
    while (pos < len && IsAsciiWhitespace(cmd_line[pos])) {
        ++pos;
    }
    const size_t tok0_start = pos;
    while (pos < len && !IsAsciiWhitespace(cmd_line[pos])) {
        ++pos;
    }
    if (pos == tok0_start) {
        return false;
    }

    // Skip whitespace before second token.
    while (pos < len && IsAsciiWhitespace(cmd_line[pos])) {
        ++pos;
    }
    const size_t tok1_start = pos;
    while (pos < len && !IsAsciiWhitespace(cmd_line[pos])) {
        ++pos;
    }
    const std::string_view tok1 = cmd_line.substr(tok1_start, pos - tok1_start);
    constexpr std::string_view kTarget = "mousesensitivity";
    if (tok1.size() != kTarget.size()) {
        return false;
    }
    for (size_t i = 0; i < kTarget.size(); ++i) {
        if (ToLowerAscii(tok1[i]) != kTarget[i]) {
            return false;
        }
    }
    return true;
}

bool IsMouseSmoothChunkPath(std::string_view full_path) noexcept {
    while (!full_path.empty() &&
           (full_path.front() == '/' || full_path.front() == '\\' || IsAsciiWhitespace(full_path.front()))) {
        full_path.remove_prefix(1);
    }
    while (!full_path.empty() && IsAsciiWhitespace(full_path.back())) {
        full_path.remove_suffix(1);
    }

    constexpr std::string_view kExpected = "mouse/smooth";
    if (full_path.size() != kExpected.size()) {
        return false;
    }
    for (size_t i = 0; i < kExpected.size(); ++i) {
        const char ch = (full_path[i] == '\\') ? '/' : ToLowerAscii(full_path[i]);
        if (ch != kExpected[i]) {
            return false;
        }
    }
    return true;
}

float ApplyMouseSliderWriteback(int32_t slider_pos,
                                const std::function<void(float)>& set_sensitivity_float) {
    const float sensitivity = MouseSliderPosToSensitivity(slider_pos);
    if (set_sensitivity_float) {
        set_sensitivity_float(sensitivity);
    }
    return sensitivity;
}

void SkippedVideoTracker::MarkSkipped(const void* video_ptr, uint32_t frame_size_bytes) {
    if (video_ptr == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    entries_[video_ptr] = frame_size_bytes;
}

void SkippedVideoTracker::ClearPointer(const void* video_ptr) {
    if (video_ptr == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    entries_.erase(video_ptr);
}

bool SkippedVideoTracker::IsSkipped(const void* video_ptr) const {
    if (video_ptr == nullptr) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    return entries_.find(video_ptr) != entries_.end();
}

bool SkippedVideoTracker::TryGetFrameBytes(const void* video_ptr,
                                           uint32_t& out_frame_bytes) const {
    if (video_ptr == nullptr) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = entries_.find(video_ptr);
    if (it == entries_.end()) {
        return false;
    }
    out_frame_bytes = it->second;
    return true;
}

bool SkippedVideoTracker::ConsumeSkipped(const void* video_ptr) {
    if (video_ptr == nullptr) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    return entries_.erase(video_ptr) > 0u;
}

size_t SkippedVideoTracker::Count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return entries_.size();
}

void SkippedVideoTracker::Reset() {
    std::lock_guard<std::mutex> lock(mutex_);
    entries_.clear();
}

void SafeSettingsFlushController::Reset() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    archive_name_configured_ = false;
    kernel_released_ = false;
    flushing_ = false;
    post_game_instance_flushed_ = false;
    successful_flush_count_ = 0u;
    suppressed_engine_save_count_ = 0u;
}

void SafeSettingsFlushController::OnArchiveNameSet(std::string_view archive_name) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    archive_name_configured_ = !archive_name.empty();
    post_game_instance_flushed_ = false;
}

bool SafeSettingsFlushController::TryFlushLocked(const FlushFn& flush_fn,
                                                 std::unique_lock<std::mutex>& lock) noexcept {
    if (!archive_name_configured_ || kernel_released_ || flushing_ || !flush_fn) {
        return false;
    }

    flushing_ = true;
    lock.unlock();

    bool ok = false;
    try {
        ok = (flush_fn() == 0);
    } catch (...) {
        ok = false;
    }

    lock.lock();
    flushing_ = false;
    if (ok) {
        ++successful_flush_count_;
    }
    return ok;
}

bool SafeSettingsFlushController::OnBeforeGameInstanceDestroy(const FlushFn& flush_fn) noexcept {
    std::unique_lock<std::mutex> lock(mutex_);
    return TryFlushLocked(flush_fn, lock);
}

bool SafeSettingsFlushController::OnAfterGameInstanceDestroy(const FlushFn& flush_fn) noexcept {
    std::unique_lock<std::mutex> lock(mutex_);
    const bool ok = TryFlushLocked(flush_fn, lock);
    if (ok) {
        post_game_instance_flushed_ = true;
    }
    return ok;
}

bool SafeSettingsFlushController::TryBeginEngineSave() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!archive_name_configured_ || kernel_released_ || flushing_ || post_game_instance_flushed_) {
        ++suppressed_engine_save_count_;
        return false;
    }
    flushing_ = true;
    return true;
}

void SafeSettingsFlushController::EndEngineSave(bool succeeded) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    flushing_ = false;
    if (succeeded) {
        ++successful_flush_count_;
    }
}

void SafeSettingsFlushController::OnAfterKernelSystemDestroy() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    kernel_released_ = true;
    archive_name_configured_ = false;
}

bool SafeSettingsFlushController::IsArchiveNameConfigured() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return archive_name_configured_;
}

bool SafeSettingsFlushController::IsKernelReleased() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return kernel_released_;
}

bool SafeSettingsFlushController::WasPostGameInstanceFlushed() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return post_game_instance_flushed_;
}

uint32_t SafeSettingsFlushController::SuccessfulFlushCount() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return successful_flush_count_;
}

uint32_t SafeSettingsFlushController::SuppressedEngineSaveCount() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return suppressed_engine_save_count_;
}

ScopedSkipStartupSleep::ScopedSkipStartupSleep(bool enabled) noexcept {
    if (enabled) {
        active_ = true;
        previous_ = g_skip_startup_sleep_1000;
        g_skip_startup_sleep_1000 = true;
    }
}

ScopedSkipStartupSleep::~ScopedSkipStartupSleep() noexcept {
    if (active_) {
        g_skip_startup_sleep_1000 = previous_;
    }
}

bool IsSkipStartupSleepActive() noexcept {
    return g_skip_startup_sleep_1000;
}

bool ShouldSkipStartupSleep(uint32_t ms, bool skip_active) noexcept {
    return skip_active && ms == kStartupSettleSleepMs;
}

bool DispatchSysSleep(uint32_t ms,
                      bool patch_active,
                      const std::function<void(uint32_t)>& orig_sleep) {
    if (patch_active && ShouldSkipStartupSleep(ms, IsSkipStartupSleepActive())) {
        return true;
    }
    if (orig_sleep) {
        orig_sleep(ms);
    }
    return false;
}

bool RegisterBootStabilityPatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
               "REQ10_BootStability_TmRtl",
               "TMRtl.dll",
               &InstallBootStabilityOnTmRtl,
               &UnloadBootStabilityOnTmRtl,
               /*required=*/true) &&
           hooks.RegisterModulePatch(
               "REQ10_BootStability_TmKernel",
               "TMKernel.dll",
               &InstallBootStabilityOnTmKernel,
               &UnloadBootStabilityOnTmKernel,
               /*required=*/true) &&
           hooks.RegisterModulePatch(
               "REQ10_BootStability_TmVideo",
               "TMVideo.dll",
               &InstallBootStabilityOnTmVideo,
               &UnloadBootStabilityOnTmVideo,
               /*required=*/true) &&
           hooks.RegisterModulePatch(
               "REQ10_BootStability_TmUtopia",
               "TMUtopia.dll",
               &InstallBootStabilityOnTmUtopia,
               &UnloadBootStabilityOnTmUtopia,
               /*required=*/true);
}

} // namespace bw
