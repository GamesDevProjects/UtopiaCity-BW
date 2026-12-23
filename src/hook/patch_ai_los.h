#pragma once

#include "hook/hook_manager.h"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <type_traits>
#include <unordered_set>

namespace bw {

// VF-27 wall-shooting & shotable-cache tuning constants.
// Solid cover micro-penetration (< 0.5) is treated as opaque (0.0f) while transparent
// glass/fences (>= 0.5) remain shootable.
inline constexpr float kAiLosSolidCoverThreshold = 0.5f;
inline constexpr int32_t kAiLosMaxShotCheckIntervalMs = 150;

// Verified TMAI.dll EnemyRelation::flags (+0x28) bit definitions (EN & RU identical).
inline constexpr uint32_t kEnemyRelationFlagVisible = 0x01u;
inline constexpr uint32_t kEnemyRelationFlagDetected = 0x02u;
inline constexpr uint32_t kEnemyRelationFlagShotable = 0x40u;
inline constexpr uint32_t kEnemyRelationQuickLoadClearMask =
    kEnemyRelationFlagVisible | kEnemyRelationFlagDetected | kEnemyRelationFlagShotable;

// Bounded tracker capacities (TMAI's relation matrix is 50x50 + 1 fallback = 2501 entries).
inline constexpr size_t kAiLosMaxTrackedRelations = 4096u;
inline constexpr size_t kAiLosMaxTrackedLoadedBots = 512u;

// Exact 16-byte Win32 x86 MSVC 7.1 by-value layout of rtl::Archive passed to
// TMAI.dll ai::IBotObject::Serialize (?Serialize@IBotObject@ai@@QAEXVArchive@rtl@@@Z, ret 0x10).
// Trivially copyable and trivially destructible so our detour passes ownership straight through
// to orig(self, archive) without double-destructing Archive's internal tmstring/chunk handles.
struct AiBotArchiveByValueAbi {
    void* root_chunk;     // +0x00
    void* file_name_rep;  // +0x04 (raw com::tmstring rep pointer; never touched by detour)
    void* cur_chunk;      // +0x08
    uint8_t is_saving;    // +0x0c (0 = LOAD, non-zero = SAVE)
    uint8_t pad_0d[3];    // +0x0d
};

static_assert(std::is_trivially_copyable_v<AiBotArchiveByValueAbi>);
static_assert(std::is_trivially_destructible_v<AiBotArchiveByValueAbi>);
static_assert(offsetof(AiBotArchiveByValueAbi, root_chunk) == 0x00u);
static_assert(offsetof(AiBotArchiveByValueAbi, file_name_rep) == 0x04u);
static_assert(offsetof(AiBotArchiveByValueAbi, cur_chunk) == 0x08u);
static_assert(offsetof(AiBotArchiveByValueAbi, is_saving) == 0x0cu);
static_assert(sizeof(AiBotArchiveByValueAbi) == 0x10u);

// Exact Win32 x86 MSVC 7.1 layout of TMAI.dll EnemyRelation (0x68 bytes per matrix slot;
// ECX in UpdateCanShootEnemy EN 0x10023f90 / RU 0x10023eb0 and
// UpdateVisible EN 0x10024740 / RU 0x10024660).
struct EnemyRelationAbi {
    void* vtable;                     // +0x00
    void* debug_vis_visible;          // +0x04
    void* debug_vis_shotable;         // +0x08
    uint32_t vis_check_interval_ms;   // +0x0c
    uint32_t next_vis_check_time_ms;  // +0x10
    uint32_t dist_check_interval_ms;  // +0x14
    uint32_t next_dist_check_time_ms; // +0x18
    int32_t shot_check_interval_ms;   // +0x1c
    uint32_t next_shot_check_time_ms; // +0x20
    uint32_t last_near_time_ms;       // +0x24
    uint32_t flags;                   // +0x28 (0x01 visible, 0x02 detected, 0x40 shotable)
    uint32_t cur_time_ms;             // +0x2c
    uint32_t reserved_30;             // +0x30
    void* self_bot;                   // +0x34 (IBotObject*)
    void* target_bot;                 // +0x38 (IBotObject*)
    uint8_t pad_3c[0x2c];             // +0x3c..+0x67 (distance, last known position +0x5c, etc.)
};

static_assert(offsetof(EnemyRelationAbi, vis_check_interval_ms) == 0x0cu);
static_assert(offsetof(EnemyRelationAbi, next_vis_check_time_ms) == 0x10u);
static_assert(offsetof(EnemyRelationAbi, next_dist_check_time_ms) == 0x18u);
static_assert(offsetof(EnemyRelationAbi, shot_check_interval_ms) == 0x1cu);
static_assert(offsetof(EnemyRelationAbi, next_shot_check_time_ms) == 0x20u);
static_assert(offsetof(EnemyRelationAbi, flags) == 0x28u);
static_assert(offsetof(EnemyRelationAbi, cur_time_ms) == 0x2cu);
static_assert(offsetof(EnemyRelationAbi, self_bot) == 0x34u);
static_assert(offsetof(EnemyRelationAbi, target_bot) == 0x38u);
static_assert(sizeof(EnemyRelationAbi) == 0x68u);

// Exact Win32 x86 function pointer types for hooked TMKernel.dll & TMAI.dll routines.
// NOTE: TraceShotPropability takes both 4-byte ObjectReference<Entity> handles by value
// and decrements/frees them before returning (ret 0x14, float in ST(0)). Pass raw uint32_t
// handles untouched to orig without modifying refcounts.
using TraceShotPropabilityFn = float(__thiscall*)(void* self,
                                                  const void* start_vec3,
                                                  const void* end_vec3,
                                                  uint32_t ignore_ent_ref,
                                                  uint32_t target_ent_ref,
                                                  int32_t bullet_type);
using LogMissingPhysMaterialFn = void(__cdecl*)(const void* hit_payload,
                                                const void* msg_tmstring);
using EnemyRelationUpdateFn = bool(__thiscall*)(EnemyRelationAbi* self);
using BotObjectSerializeFn = void(__thiscall*)(void* self, AiBotArchiveByValueAbi archive);

// Hook state for TMKernel.dll VF-27 detours (wall-shooting / missing PHMaterial).
struct AiLosKernelHookState {
    std::atomic<bool> active{false};
    std::atomic<TraceShotPropabilityFn> orig_trace_shot_propability{nullptr};
    std::atomic<LogMissingPhysMaterialFn> orig_log_missing_phys_material{nullptr};
};

// Hook state for TMAI.dll VF-27 detours (shotable-cache clamp & QuickLoad clairvoyance reset).
struct AiLosTmaiHookState {
    std::atomic<bool> active{false};
    std::atomic<EnemyRelationUpdateFn> orig_update_can_shoot{nullptr};
    std::atomic<EnemyRelationUpdateFn> orig_update_visible{nullptr};
    std::atomic<BotObjectSerializeFn> orig_bot_serialize{nullptr};
    std::atomic<uint64_t> quickload_epoch{0u};

    mutable std::mutex tracker_mutex;
    uint64_t relation_table_epoch = 0u;
    std::unordered_set<const void*> reset_relations;
    std::deque<const void*> reset_relations_fifo;
    std::array<const void*, kAiLosMaxTrackedLoadedBots> recent_loaded_bots{};
    size_t recent_loaded_bots_next = 0u;
    size_t recent_loaded_bots_count = 0u;
};

struct EnemyRelationPrepareResult {
    bool quickload_reset_applied = false;
    bool interval_clamped = false;
    bool next_shot_time_capped = false;
};

// Resets hook pointers and tracking state cleanly.
void ResetAiLosKernelHookState(AiLosKernelHookState& state) noexcept;
void ResetAiLosTmaiHookState(AiLosTmaiHookState& state) noexcept;

// Pure probability filter for TraceShotPropability overload 1:
// returns 0.0f if any hit lacked PHMaterial, if raw_probability is non-finite, or if
// raw_probability < solid_cover_threshold (default 0.5f); preserves >= threshold.
float EvaluateTraceShotProbability(float raw_probability,
                                   bool saw_missing_phys_material,
                                   float solid_cover_threshold = kAiLosSolidCoverThreshold) noexcept;

// Clamps EnemyRelation::shot_check_interval_ms (+0x1c) to [0, max_interval_ms] and caps
// next_shot_check_time_ms (+0x20) to <= cur_time_ms + max_interval_ms (overflow-safe).
void ClampEnemyRelationShotCache(EnemyRelationAbi& relation,
                                 int32_t max_interval_ms,
                                 bool& out_interval_clamped,
                                 bool& out_next_shot_time_capped) noexcept;

// Records a completed QuickLoad bot deserialization (isSaving == 0): stores bot_ptr in the
// bounded ring buffer and increments quickload_epoch.
void RecordQuickLoadBotSerialized(AiLosTmaiHookState& state, const void* bot_ptr);

// Returns true exactly once per EnemyRelation* for each QuickLoad epoch (> 0).
// Automatically clears obsolete entries whenever quickload_epoch advances and enforces
// strict bounded capacity (<= kAiLosMaxTrackedRelations).
bool ConsumePendingQuickLoadReset(AiLosTmaiHookState& state, const void* relation);

// Applies one-time post-QuickLoad invalidation (clears flags 0x01|0x02|0x40 and resets
// nextVisCheckTimeMs +0x10 and nextShotCheckTimeMs +0x20 to 0) followed by shotable-cache
// interval/deadline clamping prior to calling vanilla UpdateVisible / UpdateCanShootEnemy.
EnemyRelationPrepareResult PrepareEnemyRelationEvaluation(AiLosTmaiHookState& state,
                                                          EnemyRelationAbi& relation);

// Diagnostic helpers for unit tests verifying bounded memory tracking.
size_t GetTrackedResetRelationCount(const AiLosTmaiHookState& state);
size_t GetTrackedLoadedBotCount(const AiLosTmaiHookState& state);

// Production detour entry points invoked by the MinHook trampolines and unit tests.
float RunTraceShotPropabilityDetour(AiLosKernelHookState& state,
                                    void* self,
                                    const void* start_vec3,
                                    const void* end_vec3,
                                    uint32_t ignore_ent_ref,
                                    uint32_t target_ent_ref,
                                    int32_t bullet_type);

void RunLogMissingPhysMaterialDetour(AiLosKernelHookState& state,
                                     const void* hit_payload,
                                     const void* msg_tmstring);

bool RunEnemyRelationUpdateCanShootDetour(AiLosTmaiHookState& state, EnemyRelationAbi* self);
bool RunEnemyRelationUpdateVisibleDetour(AiLosTmaiHookState& state, EnemyRelationAbi* self);
void RunBotObjectSerializeDetour(AiLosTmaiHookState& state,
                                 void* self,
                                 AiBotArchiveByValueAbi archive);

// Registers the Stage 2 VF-27 AI wall-shooting & QuickLoad clairvoyance patches on
// TMKernel.dll and TMAI.dll.
bool RegisterAiLosPatch(HookManager& hooks);

} // namespace bw
