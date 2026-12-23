#include "hook/patch_ai_los.h"

#include "common/bw_logger.h"
#include "common/bw_signatures.h"

#include <cmath>
#include <limits>

namespace bw {

namespace {

AiLosKernelHookState g_ai_los_kernel{};
AiLosTmaiHookState g_ai_los_tmai{};

// Stack-linked thread-local scope for TraceShotPropability overload 1 calls.
// Nesting-safe and exception-unwind-safe so LogMissingPhysMaterial marks only the
// innermost active trace on the current thread.
struct ActiveTraceFrame {
    bool saw_missing_material = false;
    ActiveTraceFrame* prev = nullptr;
};

thread_local ActiveTraceFrame* g_tls_active_trace_top = nullptr;

class ScopedActiveTraceFrame {
public:
    ScopedActiveTraceFrame() noexcept {
        frame_.prev = g_tls_active_trace_top;
        g_tls_active_trace_top = &frame_;
    }

    ~ScopedActiveTraceFrame() noexcept {
        g_tls_active_trace_top = frame_.prev;
    }

    ScopedActiveTraceFrame(const ScopedActiveTraceFrame&) = delete;
    ScopedActiveTraceFrame& operator=(const ScopedActiveTraceFrame&) = delete;

    bool SawMissingMaterial() const noexcept { return frame_.saw_missing_material; }

private:
    ActiveTraceFrame frame_{};
};

// ---------------------------------------------------------------------------
// TMKernel.dll detours
// ---------------------------------------------------------------------------

float __fastcall DetourTraceShotPropability(void* self,
                                            void* /*edx*/,
                                            const void* start_vec3,
                                            const void* end_vec3,
                                            uint32_t ignore_ent_ref,
                                            uint32_t target_ent_ref,
                                            int32_t bullet_type) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    return RunTraceShotPropabilityDetour(
        g_ai_los_kernel, self, start_vec3, end_vec3, ignore_ent_ref, target_ent_ref, bullet_type);
}

void __cdecl DetourLogMissingPhysMaterial(const void* hit_payload, const void* msg_tmstring) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    RunLogMissingPhysMaterialDetour(g_ai_los_kernel, hit_payload, msg_tmstring);
}

bool InstallAiLosOnKernel(HMODULE kernel_mod, const PatchContext& ctx) {
    ResetAiLosKernelHookState(g_ai_los_kernel);

    TraceShotPropabilityFn orig_trace = nullptr;
    LogMissingPhysMaterialFn orig_log_missing = nullptr;

    // Phase-1 hook: TraceShotPropability drains before LogMissingPhysMaterial is unhooked.
    const bool ok_trace = ctx.hooks->CreateExportHook(
        kernel_mod,
        kExportTestTracerTraceShotPropability,
        reinterpret_cast<void*>(&DetourTraceShotPropability),
        reinterpret_cast<void**>(&orig_trace),
        "VF27_TestTracerTraceShotPropability");

    // Phase-2 (deferred-disable) hook: stays active until all in-flight TraceShotPropability
    // calls have quiesced during Shutdown/rollback.
    const bool ok_log_missing = ctx.hooks->CreateSignatureHook(
        kernel_mod,
        kSigLogMissingPhysMaterial,
        reinterpret_cast<void*>(&DetourLogMissingPhysMaterial),
        reinterpret_cast<void**>(&orig_log_missing),
        /*defer_disable=*/true);

    if (!ok_trace || !ok_log_missing) {
        Logger::Log(LogLevel::Error,
                    "ai_los",
                    "TMKernel.dll: failed to install VF-27 TraceShotPropability / "
                    "LogMissingPhysMaterial hooks");
        return false;
    }

    g_ai_los_kernel.orig_trace_shot_propability.store(orig_trace, std::memory_order_release);
    g_ai_los_kernel.orig_log_missing_phys_material.store(orig_log_missing,
                                                         std::memory_order_release);
    g_ai_los_kernel.active.store(true, std::memory_order_release);

    Logger::Log(LogLevel::Info,
                "ai_los",
                "TMKernel.dll: VF-27 missing-PHMaterial and solid-cover LOS filter active");
    return true;
}

void UnloadAiLosOnKernel(HMODULE /*kernel_mod*/) {
    ResetAiLosKernelHookState(g_ai_los_kernel);
}

// ---------------------------------------------------------------------------
// TMAI.dll detours
// ---------------------------------------------------------------------------

bool __fastcall DetourEnemyRelationUpdateCanShootEnemy(EnemyRelationAbi* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    return RunEnemyRelationUpdateCanShootDetour(g_ai_los_tmai, self);
}

bool __fastcall DetourEnemyRelationUpdateVisible(EnemyRelationAbi* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    return RunEnemyRelationUpdateVisibleDetour(g_ai_los_tmai, self);
}

void __fastcall DetourBotObjectSerialize(void* self,
                                         void* /*edx*/,
                                         AiBotArchiveByValueAbi archive) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    RunBotObjectSerializeDetour(g_ai_los_tmai, self, archive);
}

bool InstallAiLosOnTmai(HMODULE tmai_mod, const PatchContext& ctx) {
    ResetAiLosTmaiHookState(g_ai_los_tmai);

    EnemyRelationUpdateFn orig_can_shoot = nullptr;
    EnemyRelationUpdateFn orig_visible = nullptr;
    BotObjectSerializeFn orig_serialize = nullptr;

    const bool ok_can_shoot = ctx.hooks->CreateSignatureHook(
        tmai_mod,
        kSigEnemyRelationUpdateCanShootEnemy,
        reinterpret_cast<void*>(&DetourEnemyRelationUpdateCanShootEnemy),
        reinterpret_cast<void**>(&orig_can_shoot));

    const bool ok_visible = ctx.hooks->CreateSignatureHook(
        tmai_mod,
        kSigEnemyRelationUpdateVisible,
        reinterpret_cast<void*>(&DetourEnemyRelationUpdateVisible),
        reinterpret_cast<void**>(&orig_visible));

    const bool ok_serialize = ctx.hooks->CreateExportHook(
        tmai_mod,
        kExportBotObjectSerialize,
        reinterpret_cast<void*>(&DetourBotObjectSerialize),
        reinterpret_cast<void**>(&orig_serialize),
        "VF27_BotObjectSerialize");

    if (!ok_can_shoot || !ok_visible || !ok_serialize) {
        Logger::Log(LogLevel::Error,
                    "ai_los",
                    "TMAI.dll: failed to install VF-27 EnemyRelation / IBotObject::Serialize hooks");
        return false;
    }

    g_ai_los_tmai.orig_update_can_shoot.store(orig_can_shoot, std::memory_order_release);
    g_ai_los_tmai.orig_update_visible.store(orig_visible, std::memory_order_release);
    g_ai_los_tmai.orig_bot_serialize.store(orig_serialize, std::memory_order_release);
    g_ai_los_tmai.active.store(true, std::memory_order_release);

    Logger::Log(LogLevel::Info,
                "ai_los",
                "TMAI.dll: VF-27 shotable-cache cap (<=150ms) and QuickLoad clairvoyance reset active");
    return true;
}

void UnloadAiLosOnTmai(HMODULE /*tmai_mod*/) {
    ResetAiLosTmaiHookState(g_ai_los_tmai);
}

} // namespace

void ResetAiLosKernelHookState(AiLosKernelHookState& state) noexcept {
    state.active.store(false, std::memory_order_release);
    state.orig_trace_shot_propability.store(nullptr, std::memory_order_release);
    state.orig_log_missing_phys_material.store(nullptr, std::memory_order_release);
}

void ResetAiLosTmaiHookState(AiLosTmaiHookState& state) noexcept {
    state.active.store(false, std::memory_order_release);
    state.orig_update_can_shoot.store(nullptr, std::memory_order_release);
    state.orig_update_visible.store(nullptr, std::memory_order_release);
    state.orig_bot_serialize.store(nullptr, std::memory_order_release);
    state.quickload_epoch.store(0u, std::memory_order_release);

    std::lock_guard<std::mutex> lock(state.tracker_mutex);
    state.relation_table_epoch = 0u;
    state.reset_relations.clear();
    state.reset_relations_fifo.clear();
    state.recent_loaded_bots.fill(nullptr);
    state.recent_loaded_bots_next = 0u;
    state.recent_loaded_bots_count = 0u;
}

float EvaluateTraceShotProbability(float raw_probability,
                                   bool saw_missing_phys_material,
                                   float solid_cover_threshold) noexcept {
    if (saw_missing_phys_material || !std::isfinite(raw_probability)) {
        return 0.0f;
    }
    const float threshold =
        std::isfinite(solid_cover_threshold) ? solid_cover_threshold : kAiLosSolidCoverThreshold;
    if (raw_probability < threshold) {
        return 0.0f;
    }
    return raw_probability;
}

void ClampEnemyRelationShotCache(EnemyRelationAbi& relation,
                                 int32_t max_interval_ms,
                                 bool& out_interval_clamped,
                                 bool& out_next_shot_time_capped) noexcept {
    out_interval_clamped = false;
    out_next_shot_time_capped = false;

    const int32_t effective_max = (max_interval_ms > 0) ? max_interval_ms : 0;
    if (relation.shot_check_interval_ms > effective_max) {
        relation.shot_check_interval_ms = effective_max;
        out_interval_clamped = true;
    } else if (relation.shot_check_interval_ms < 0) {
        relation.shot_check_interval_ms = 0;
        out_interval_clamped = true;
    }

    const uint64_t max_next_64 =
        static_cast<uint64_t>(relation.cur_time_ms) + static_cast<uint64_t>(effective_max);
    const uint32_t max_next =
        (max_next_64 > static_cast<uint64_t>(std::numeric_limits<uint32_t>::max()))
            ? std::numeric_limits<uint32_t>::max()
            : static_cast<uint32_t>(max_next_64);
    if (relation.next_shot_check_time_ms > max_next) {
        relation.next_shot_check_time_ms = max_next;
        out_next_shot_time_capped = true;
    }
}

void RecordQuickLoadBotSerialized(AiLosTmaiHookState& state, const void* bot_ptr) {
    std::lock_guard<std::mutex> lock(state.tracker_mutex);
    if (bot_ptr != nullptr) {
        const size_t idx = state.recent_loaded_bots_next % state.recent_loaded_bots.size();
        state.recent_loaded_bots[idx] = bot_ptr;
        state.recent_loaded_bots_next = (idx + 1u) % state.recent_loaded_bots.size();
        if (state.recent_loaded_bots_count < state.recent_loaded_bots.size()) {
            ++state.recent_loaded_bots_count;
        }
    }
    state.quickload_epoch.fetch_add(1u, std::memory_order_acq_rel);
}

bool ConsumePendingQuickLoadReset(AiLosTmaiHookState& state, const void* relation) {
    if (relation == nullptr) {
        return false;
    }
    if (state.quickload_epoch.load(std::memory_order_acquire) == 0u) {
        return false;
    }

    std::lock_guard<std::mutex> lock(state.tracker_mutex);
    const uint64_t current_epoch = state.quickload_epoch.load(std::memory_order_acquire);
    if (current_epoch == 0u) {
        return false;
    }

    if (state.relation_table_epoch != current_epoch) {
        state.reset_relations.clear();
        state.reset_relations_fifo.clear();
        state.relation_table_epoch = current_epoch;
    }

    if (state.reset_relations.find(relation) != state.reset_relations.end()) {
        return false;
    }

    while (state.reset_relations.size() >= kAiLosMaxTrackedRelations &&
           !state.reset_relations_fifo.empty()) {
        const void* oldest = state.reset_relations_fifo.front();
        state.reset_relations_fifo.pop_front();
        state.reset_relations.erase(oldest);
    }

    state.reset_relations.insert(relation);
    state.reset_relations_fifo.push_back(relation);
    return true;
}

EnemyRelationPrepareResult PrepareEnemyRelationEvaluation(AiLosTmaiHookState& state,
                                                          EnemyRelationAbi& relation) {
    EnemyRelationPrepareResult result{};
    if (ConsumePendingQuickLoadReset(state, &relation)) {
        relation.flags &= ~kEnemyRelationQuickLoadClearMask;
        relation.next_vis_check_time_ms = 0u;
        relation.next_shot_check_time_ms = 0u;
        result.quickload_reset_applied = true;
    }

    ClampEnemyRelationShotCache(relation,
                                kAiLosMaxShotCheckIntervalMs,
                                result.interval_clamped,
                                result.next_shot_time_capped);
    return result;
}

size_t GetTrackedResetRelationCount(const AiLosTmaiHookState& state) {
    std::lock_guard<std::mutex> lock(state.tracker_mutex);
    return state.reset_relations.size();
}

size_t GetTrackedLoadedBotCount(const AiLosTmaiHookState& state) {
    std::lock_guard<std::mutex> lock(state.tracker_mutex);
    return state.recent_loaded_bots_count;
}

float RunTraceShotPropabilityDetour(AiLosKernelHookState& state,
                                    void* self,
                                    const void* start_vec3,
                                    const void* end_vec3,
                                    uint32_t ignore_ent_ref,
                                    uint32_t target_ent_ref,
                                    int32_t bullet_type) {
    const TraceShotPropabilityFn orig =
        state.orig_trace_shot_propability.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return 0.0f;
    }
    if (!state.active.load(std::memory_order_acquire)) {
        return orig(self, start_vec3, end_vec3, ignore_ent_ref, target_ent_ref, bullet_type);
    }

    ScopedActiveTraceFrame trace_frame;
    const float raw_prob =
        orig(self, start_vec3, end_vec3, ignore_ent_ref, target_ent_ref, bullet_type);
    return EvaluateTraceShotProbability(raw_prob, trace_frame.SawMissingMaterial());
}

void RunLogMissingPhysMaterialDetour(AiLosKernelHookState& state,
                                     const void* hit_payload,
                                     const void* msg_tmstring) {
    if (state.active.load(std::memory_order_acquire) && g_tls_active_trace_top != nullptr) {
        g_tls_active_trace_top->saw_missing_material = true;
    }
    const LogMissingPhysMaterialFn orig =
        state.orig_log_missing_phys_material.load(std::memory_order_acquire);
    if (orig != nullptr) {
        orig(hit_payload, msg_tmstring);
    }
}

bool RunEnemyRelationUpdateCanShootDetour(AiLosTmaiHookState& state, EnemyRelationAbi* self) {
    const EnemyRelationUpdateFn orig =
        state.orig_update_can_shoot.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return false;
    }
    if (state.active.load(std::memory_order_acquire) && self != nullptr) {
        (void)PrepareEnemyRelationEvaluation(state, *self);
    }
    return orig(self);
}

bool RunEnemyRelationUpdateVisibleDetour(AiLosTmaiHookState& state, EnemyRelationAbi* self) {
    const EnemyRelationUpdateFn orig =
        state.orig_update_visible.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return false;
    }
    if (state.active.load(std::memory_order_acquire) && self != nullptr) {
        (void)PrepareEnemyRelationEvaluation(state, *self);
    }
    return orig(self);
}

void RunBotObjectSerializeDetour(AiLosTmaiHookState& state,
                                 void* self,
                                 AiBotArchiveByValueAbi archive) {
    const BotObjectSerializeFn orig = state.orig_bot_serialize.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return;
    }

    // Read is_saving BEFORE calling orig: TMAI.dll IBotObject::Serialize takes rtl::Archive
    // by value and destroys it internally before returning (ret 0x10).
    const bool is_active = state.active.load(std::memory_order_acquire);
    const bool is_loading = (archive.is_saving == 0u);

    orig(self, archive);

    if (is_active && is_loading) {
        RecordQuickLoadBotSerialized(state, self);
    }
}

bool RegisterAiLosPatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
               "vf27_ai_los_kernel",
               "TMKernel.dll",
               &InstallAiLosOnKernel,
               &UnloadAiLosOnKernel,
               /*required=*/true) &&
           hooks.RegisterModulePatch(
               "vf27_ai_los_tmai",
               "TMAI.dll",
               &InstallAiLosOnTmai,
               &UnloadAiLosOnTmai,
               /*required=*/true);
}

} // namespace bw
