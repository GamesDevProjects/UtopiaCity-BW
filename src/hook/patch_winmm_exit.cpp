#include "hook/patch_winmm_exit.h"

#include "common/bw_logger.h"
#include "common/bw_signatures.h"

#include <chrono>
#include <cstring>

namespace bw {

namespace {

using MusicChannelStopFn = void(__thiscall*)(void* music_channel);
using WaveOutCallbackFn = void(__thiscall*)(void* music_buffer);

thread_local uint32_t g_tls_winmm_callback_depth = 0u;
thread_local uint32_t g_tls_winmm_stop_depth = 0u;

struct WinmmExitHookState {
    MusicChannelStopFn orig_stop = nullptr;
    WaveOutCallbackFn orig_wave_out_callback = nullptr;
    WinmmMusicWorker worker{};
};

WinmmExitHookState g_winmm_state{};

void InvokeOriginalWaveOutCallback(void* music_buffer) {
    // Track the worker's execution inside the MinHook trampoline/original refill in
    // HookManager::active_patch_detours_ as an additional guard alongside on_pre_disable.
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    const WaveOutCallbackFn orig_fn = g_winmm_state.orig_wave_out_callback;
    if (orig_fn != nullptr && music_buffer != nullptr) {
        orig_fn(music_buffer);
    }
}

// Detour for TMSound.dll MusicBuffer::OnWaveOutDone / WaveOutCallback (0x61409dc0 EN & RU).
// Called from TMSound.dll's waveOutProc on WOM_DONE with ECX = MusicBuffer* (pwh->dwUser).
// Increments active_callbacks_ FIRST (before ScopedPatchDetourGuard) so any concurrent Stop
// waits for this detour to exit before removing stopping_channels_ or allowing channel free.
// Strictly non-blocking: never calls WaitForSingleObject or any waveOut* API on this thread.
void __fastcall DetourWaveOutCallback(void* music_buffer, void* /*edx*/) {
    WinmmMusicWorker::ScopedCallbackGuard cb_guard(g_winmm_state.worker);
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    g_winmm_state.worker.OnWaveOutDone(music_buffer);
}

// Detour for TMSound.dll MusicChannel::Stop (0x61409ba0 EN & RU).
// Increments active_stops_ FIRST (before ScopedPatchDetourGuard), synchronizes against the
// persistent refill worker, lets vanilla Stop execute waveOutReset/waveOutUnprepareHeader/
// waveOutClose/decoder deletion/CloseHandle(hMutex) while WOM_DONE callbacks are dropped
// non-blockingly, drains active callbacks, and returns cleanly so the caller frees MusicChannel.
void __fastcall DetourMusicChannelStop(void* music_channel, void* /*edx*/) {
    WinmmMusicWorker::ScopedStopGuard stop_guard(g_winmm_state.worker);
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const MusicChannelStopFn orig_fn = g_winmm_state.orig_stop;
    if (orig_fn == nullptr) {
        return;
    }

    g_winmm_state.worker.OnMusicChannelStop(music_channel, [orig_fn](void* ch) {
        orig_fn(ch);
    });
}

bool InstallWinmmExitOnTmSound(HMODULE sound_mod, const PatchContext& ctx) {
    g_winmm_state.orig_stop = nullptr;
    g_winmm_state.orig_wave_out_callback = nullptr;

    // Phase-1 hook: disabled and quiesced BEFORE WaveOutCallback is disabled in Shutdown/rollback.
    const bool ok_stop = ctx.hooks->CreateSignatureHook(
        sound_mod,
        kSigMusicChannelStop,
        reinterpret_cast<void*>(&DetourMusicChannelStop),
        reinterpret_cast<void**>(&g_winmm_state.orig_stop),
        /*defer_disable=*/false);

    // Phase-2 (deferred-disable) hook: stays active until MusicChannel::Stop is disabled AND
    // fully quiesced so waveOutReset inside any in-flight Stop never reaches vanilla WOM_DONE.
    const bool ok_cb = ctx.hooks->CreateSignatureHook(
        sound_mod,
        kSigMusicChannelWaveOutCallback,
        reinterpret_cast<void*>(&DetourWaveOutCallback),
        reinterpret_cast<void**>(&g_winmm_state.orig_wave_out_callback),
        /*defer_disable=*/true);

    if (!ok_stop || !ok_cb) {
        Logger::Log(LogLevel::Error, "winmm",
                    "Failed to hook TMSound.dll MusicChannel::Stop / WaveOutCallback");
        return false;
    }

    if (!g_winmm_state.worker.Initialize(&InvokeOriginalWaveOutCallback)) {
        Logger::Log(LogLevel::Error, "winmm",
                    "Failed to initialize persistent WinMM music refill worker thread");
        g_winmm_state.orig_stop = nullptr;
        g_winmm_state.orig_wave_out_callback = nullptr;
        return false;
    }

    Logger::Log(LogLevel::Info, "winmm",
                "WinMM music persistent worker and clean Stop teardown active on TMSound.dll");
    return true;
}

// Invoked BEFORE MH_DisableHook and WaitForDetoursQuiescent so the persistent worker thread
// stops and joins and any already-entered MusicChannel::Stop completes while detours remain
// active. If join/drain fails, ReportIncompleteTeardown aborts hook disable and removal.
void PreDisableWinmmExitOnTmSound(HMODULE /*sound_mod*/) {
    if (!g_winmm_state.worker.Shutdown(5000u)) {
        Logger::Log(LogLevel::Error, "winmm",
                    "WinMM persistent worker or active Stop failed to drain before hook disable");
        HookManager::Instance().ReportIncompleteTeardown(
            "winmm_exit worker or active Stop did not drain within 5000 ms");
    }
}

void UnloadWinmmExitOnTmSound(HMODULE /*sound_mod*/) {
    if (!g_winmm_state.worker.Shutdown(5000u)) {
        Logger::Log(LogLevel::Error, "winmm",
                    "WinMM persistent worker thread failed to join during unload");
        HookManager::Instance().ReportIncompleteTeardown(
            "winmm_exit worker thread did not join within 5000 ms");
        return;
    }

    g_winmm_state.orig_stop = nullptr;
    g_winmm_state.orig_wave_out_callback = nullptr;
    Logger::Logf(
        LogLevel::Info, "winmm",
        "WinMM music worker shut down cleanly (enqueued=%llu, processed=%llu, dropped=%llu, purged=%llu)",
        static_cast<unsigned long long>(g_winmm_state.worker.EnqueuedCount()),
        static_cast<unsigned long long>(g_winmm_state.worker.ProcessedCount()),
        static_cast<unsigned long long>(g_winmm_state.worker.DroppedCount()),
        static_cast<unsigned long long>(g_winmm_state.worker.PurgedCount()));
}

} // namespace

void* ReadMusicBufferParent(const void* music_buffer) noexcept {
    if (music_buffer == nullptr) {
        return nullptr;
    }
    const auto* bytes = static_cast<const uint8_t*>(music_buffer);
    void* parent = nullptr;
    std::memcpy(&parent, bytes + kMusicBufferParentOffset, sizeof(parent));
    return parent;
}

uint8_t ReadMusicChannelStopping(const void* music_channel) noexcept {
    if (music_channel == nullptr) {
        return 1u;
    }
    const auto* ptr =
        static_cast<const volatile uint8_t*>(music_channel) + kMusicChannelStoppingOffset;
    const uint8_t val = *ptr;
    std::atomic_thread_fence(std::memory_order_acquire);
    return val;
}

void WriteMusicChannelStopping(void* music_channel, uint8_t value) noexcept {
    if (music_channel == nullptr) {
        return;
    }
    std::atomic_thread_fence(std::memory_order_release);
    auto* ptr = static_cast<volatile uint8_t*>(music_channel) + kMusicChannelStoppingOffset;
    *ptr = value;
    std::atomic_thread_fence(std::memory_order_seq_cst);
}

WinmmMusicWorker::ScopedCallbackGuard::ScopedCallbackGuard(WinmmMusicWorker& worker) noexcept
    : worker_(worker) {
    worker_.active_callbacks_.fetch_add(1u, std::memory_order_acq_rel);
    ++g_tls_winmm_callback_depth;
}

WinmmMusicWorker::ScopedCallbackGuard::~ScopedCallbackGuard() noexcept {
    --g_tls_winmm_callback_depth;
    worker_.active_callbacks_.fetch_sub(1u, std::memory_order_acq_rel);
}

WinmmMusicWorker::ScopedStopGuard::ScopedStopGuard(WinmmMusicWorker& worker) noexcept
    : worker_(worker) {
    if (g_tls_winmm_stop_depth++ == 0u) {
        worker_.active_stops_.fetch_add(1u, std::memory_order_acq_rel);
    }
}

WinmmMusicWorker::ScopedStopGuard::~ScopedStopGuard() noexcept {
    if (--g_tls_winmm_stop_depth == 0u) {
        {
            std::lock_guard<std::mutex> idle_lock(worker_.idle_mutex_);
            worker_.active_stops_.fetch_sub(1u, std::memory_order_acq_rel);
        }
        worker_.idle_cv_.notify_all();
    }
}

WinmmMusicWorker::~WinmmMusicWorker() noexcept {
    Shutdown(5000u);
}

bool WinmmMusicWorker::Initialize(RefillFn refill_fn) noexcept {
    if (refill_fn == nullptr) {
        return false;
    }

    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    {
        ScopedSpinLock lock(state_lock_);
        if (active_ || wake_event_ != nullptr || stop_event_ != nullptr ||
            worker_thread_ != nullptr) {
            return false;
        }
    }

    HANDLE wake = CreateEventW(nullptr, FALSE, FALSE, nullptr); // auto-reset
    if (wake == nullptr) {
        return false;
    }

    HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, nullptr); // manual-reset
    if (stop == nullptr) {
        CloseHandle(wake);
        return false;
    }

    {
        ScopedSpinLock lock(state_lock_);
        queue_.fill(nullptr);
        queue_head_ = 0u;
        queue_count_ = 0u;
        stopping_channels_.fill(StoppingEntry{});
        stopping_overflow_count_ = 0u;
        in_flight_channel_ = nullptr;
        refill_fn_ = refill_fn;
        active_ = true;
        wake_event_ = wake;
        stop_event_ = stop;
    }

    enqueued_callbacks_.store(0u, std::memory_order_relaxed);
    processed_callbacks_.store(0u, std::memory_order_relaxed);
    dropped_callbacks_.store(0u, std::memory_order_relaxed);
    purged_buffers_.store(0u, std::memory_order_relaxed);

    worker_running_.store(true, std::memory_order_release);
    DWORD tid = 0u;
    HANDLE thread = CreateThread(nullptr, 0u, &WinmmMusicWorker::WorkerThreadEntry, this, 0u, &tid);
    if (thread == nullptr) {
        worker_running_.store(false, std::memory_order_release);
        worker_tid_.store(0u, std::memory_order_release);
        {
            ScopedSpinLock lock(state_lock_);
            active_ = false;
            refill_fn_ = nullptr;
            wake_event_ = nullptr;
            stop_event_ = nullptr;
        }
        CloseHandle(stop);
        CloseHandle(wake);
        return false;
    }

    worker_thread_ = thread;
    worker_tid_.store(tid, std::memory_order_release);
    return true;
}

bool WinmmMusicWorker::Shutdown(DWORD join_timeout_ms) noexcept {
    if (GetCurrentThreadId() == worker_tid_.load(std::memory_order_acquire)) {
        return false;
    }

    const bool infinite = (join_timeout_ms == INFINITE);
    const ULONGLONG deadline_ms =
        infinite ? UINT64_MAX : (GetTickCount64() + static_cast<ULONGLONG>(join_timeout_ms));

    auto remaining_ms = [&]() -> DWORD {
        if (infinite) {
            return INFINITE;
        }
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline_ms) {
            return 0u;
        }
        const ULONGLONG diff = deadline_ms - now;
        return (diff > static_cast<ULONGLONG>(INFINITE - 1u))
                   ? (INFINITE - 1u)
                   : static_cast<DWORD>(diff);
    };

    HANDLE wake_to_close = nullptr;
    HANDLE stop_to_close = nullptr;

    {
        std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);

        HANDLE stop_to_signal = nullptr;
        {
            ScopedSpinLock lock(state_lock_);
            if (!active_ && wake_event_ == nullptr && stop_event_ == nullptr &&
                worker_thread_ == nullptr &&
                active_stops_.load(std::memory_order_acquire) == 0u) {
                return true;
            }
            active_ = false;
            queue_.fill(nullptr);
            queue_head_ = 0u;
            queue_count_ = 0u;
            stop_to_signal = stop_event_;
            wake_to_close = wake_event_;
            stop_to_close = stop_event_;
        }

        if (stop_to_signal != nullptr) {
            SetEvent(stop_to_signal);
        }

        // 1. Join the persistent worker thread first so any Stop waiting on
        //    in_flight_channel_ wakes up and completes orig_stop.
        if (worker_thread_ != nullptr) {
            const DWORD wait_rc = WaitForSingleObject(worker_thread_, remaining_ms());
            if (wait_rc != WAIT_OBJECT_0) {
                // Worker thread is still alive: preserve event handles and refill_fn_ to avoid UAF.
                return false;
            }
            CloseHandle(worker_thread_);
            worker_thread_ = nullptr;
            worker_tid_.store(0u, std::memory_order_release);
            worker_running_.store(false, std::memory_order_release);
        }

        // 2. Wait for all already-entered MusicChannel::Stop calls to finish while
        //    DetourWaveOutCallback is still active, so waveOutReset inside orig_stop
        //    never invokes the unhooked blocking WinMM callback.
        {
            std::unique_lock<std::mutex> idle_lock(idle_mutex_);
            if (infinite) {
                idle_cv_.wait(idle_lock, [&]() {
                    return active_stops_.load(std::memory_order_acquire) == 0u;
                });
            } else {
                const DWORD rem = remaining_ms();
                const bool stops_drained = idle_cv_.wait_for(
                    idle_lock, std::chrono::milliseconds(rem), [&]() {
                        return active_stops_.load(std::memory_order_acquire) == 0u;
                    });
                if (!stops_drained) {
                    return false;
                }
            }
        }

        // 3. Wait for any in-flight OnWaveOutDone callback (including any thread paused
        //    before state_lock_ or before SetEvent) to exit before closing event handles.
        if (!DrainOtherThreadCallbacksBounded(deadline_ms, infinite)) {
            return false;
        }

        {
            std::lock_guard<std::mutex> idle_lock(idle_mutex_);
            ScopedSpinLock lock(state_lock_);
            in_flight_channel_ = nullptr;
            stopping_channels_.fill(StoppingEntry{});
            stopping_overflow_count_ = 0u;
            refill_fn_ = nullptr;
            wake_event_ = nullptr;
            stop_event_ = nullptr;
        }
        idle_cv_.notify_all();
    }

    if (stop_to_close != nullptr) {
        CloseHandle(stop_to_close);
    }
    if (wake_to_close != nullptr) {
        CloseHandle(wake_to_close);
    }
    return true;
}

bool WinmmMusicWorker::OnWaveOutDone(void* music_buffer) noexcept {
    // Re-entrant entry tracking (DetourWaveOutCallback also installs ScopedCallbackGuard
    // before ScopedPatchDetourGuard so the entire detour lifetime is covered).
    ScopedCallbackGuard cb_guard(*this);

    if (music_buffer == nullptr) {
        dropped_callbacks_.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    // Optional test hook fires BEFORE any dereference of music_buffer and BEFORE state_lock_.
    const PreLockCallbackHookFn pre_lock_hook =
        test_pre_lock_hook_.load(std::memory_order_acquire);
    if (pre_lock_hook != nullptr) {
        pre_lock_hook(music_buffer);
    }

    HANDLE wake_to_signal = nullptr;
    {
        ScopedSpinLock lock(state_lock_);
        // Check active_, wake_event_, and stopping channel address ranges BEFORE reading
        // music_buffer->parent (+0x8020) or parent->stopping (+0x1005c), so a callback for
        // a stopping channel or shutting-down worker never dereferences buffer memory.
        if (!active_ ||
            wake_event_ == nullptr ||
            IsBufferStoppingLocked(music_buffer)) {
            dropped_callbacks_.fetch_add(1u, std::memory_order_relaxed);
            return false;
        }

        void* parent_channel = ReadMusicBufferParent(music_buffer);
        if (parent_channel == nullptr ||
            IsStoppingLocked(parent_channel) ||
            ReadMusicChannelStopping(parent_channel) != 0u) {
            dropped_callbacks_.fetch_add(1u, std::memory_order_relaxed);
            return false;
        }

        if (queue_count_ >= kQueueCapacity) {
            dropped_callbacks_.fetch_add(1u, std::memory_order_relaxed);
            return false;
        }

        const size_t tail = (queue_head_ + queue_count_) % kQueueCapacity;
        queue_[tail] = music_buffer;
        ++queue_count_;
        wake_to_signal = wake_event_;
    }

    enqueued_callbacks_.fetch_add(1u, std::memory_order_relaxed);
    // SetEvent is permitted inside WinMM waveOutProc callbacks (unlike waveOut* / waits).
    SetEvent(wake_to_signal);
    return true;
}

void WinmmMusicWorker::OnMusicChannelStop(void* music_channel, const StopFn& orig_stop) {
    // Track active Stop calls across the entire teardown so Shutdown() keeps WOM_DONE
    // interception active until every already-entered Stop completes orig_stop and drain.
    ScopedStopGuard stop_active_guard(*this);

    if (music_channel == nullptr) {
        if (orig_stop) {
            orig_stop(nullptr);
        }
        return;
    }

    // 1. Mark channel stopping, register in stopping_channels_, and purge queued buffers for ch.
    {
        ScopedSpinLock lock(state_lock_);
        WriteMusicChannelStopping(music_channel, 1u);
        InsertStoppingLocked(music_channel);
        const size_t purged = PurgeChannelBuffersLocked(music_channel);
        if (purged > 0u) {
            purged_buffers_.fetch_add(static_cast<uint64_t>(purged), std::memory_order_relaxed);
        }
    }

    // RAII cleanup guarantees active callbacks are drained and ch is removed from
    // stopping_channels_ before returning to the caller's normal operator delete(ch).
    struct ScopedStoppingGuard {
        WinmmMusicWorker* self;
        void* ch;
        ~ScopedStoppingGuard() noexcept {
            self->DrainOtherThreadCallbacks();
            ScopedSpinLock lock(self->state_lock_);
            self->RemoveStoppingLocked(ch);
        }
    } stopping_guard{this, music_channel};

    // 2. Wait for any in-flight refill of this channel on the persistent worker thread to finish.
    //    If Stop was invoked re-entrantly from the worker thread itself, skip waiting cleanly.
    const DWORD self_tid = GetCurrentThreadId();
    if (self_tid != worker_tid_.load(std::memory_order_acquire)) {
        std::unique_lock<std::mutex> idle_lock(idle_mutex_);
        idle_cv_.wait(idle_lock, [&]() {
            ScopedSpinLock lock(state_lock_);
            return in_flight_channel_ != music_channel;
        });
    }

    // Optional test hook right before orig_stop to test concurrent Shutdown() ordering.
    const PreOrigStopHookFn pre_orig_stop_hook =
        test_pre_orig_stop_hook_.load(std::memory_order_acquire);
    if (pre_orig_stop_hook != nullptr) {
        pre_orig_stop_hook(music_channel);
    }

    // 3. Run original MusicChannel::Stop while OnWaveOutDone non-blockingly drops any WOM_DONE
    //    triggered by waveOutReset.
    if (orig_stop) {
        orig_stop(music_channel);
    }
}

void WinmmMusicWorker::SetTestPreLockCallbackHook(PreLockCallbackHookFn fn) noexcept {
    test_pre_lock_hook_.store(fn, std::memory_order_release);
}

void WinmmMusicWorker::SetTestPreOrigStopHook(PreOrigStopHookFn fn) noexcept {
    test_pre_orig_stop_hook_.store(fn, std::memory_order_release);
}

bool WinmmMusicWorker::IsInitialized() const noexcept {
    ScopedSpinLock lock(state_lock_);
    return active_ && wake_event_ != nullptr && stop_event_ != nullptr;
}

bool WinmmMusicWorker::IsWorkerRunning() const noexcept {
    return worker_running_.load(std::memory_order_acquire);
}

DWORD WinmmMusicWorker::WorkerThreadId() const noexcept {
    return worker_tid_.load(std::memory_order_acquire);
}

bool WinmmMusicWorker::IsChannelStopping(const void* music_channel) const noexcept {
    if (music_channel == nullptr) {
        return false;
    }
    ScopedSpinLock lock(state_lock_);
    return IsStoppingLocked(music_channel);
}

size_t WinmmMusicWorker::QueuedCount() const noexcept {
    ScopedSpinLock lock(state_lock_);
    return queue_count_;
}

uint32_t WinmmMusicWorker::ActiveStopCount() const noexcept {
    return active_stops_.load(std::memory_order_acquire);
}

uint64_t WinmmMusicWorker::EnqueuedCount() const noexcept {
    return enqueued_callbacks_.load(std::memory_order_relaxed);
}

uint64_t WinmmMusicWorker::ProcessedCount() const noexcept {
    return processed_callbacks_.load(std::memory_order_relaxed);
}

uint64_t WinmmMusicWorker::DroppedCount() const noexcept {
    return dropped_callbacks_.load(std::memory_order_relaxed);
}

uint64_t WinmmMusicWorker::PurgedCount() const noexcept {
    return purged_buffers_.load(std::memory_order_relaxed);
}

DWORD WINAPI WinmmMusicWorker::WorkerThreadEntry(LPVOID param) noexcept {
    auto* self = static_cast<WinmmMusicWorker*>(param);
    return self != nullptr ? self->WorkerLoop() : 0u;
}

DWORD WinmmMusicWorker::WorkerLoop() noexcept {
    worker_tid_.store(GetCurrentThreadId(), std::memory_order_release);

    for (;;) {
        void* buf = nullptr;
        RefillFn refill = nullptr;
        HANDLE stop_h = nullptr;
        HANDLE wake_h = nullptr;

        {
            ScopedSpinLock lock(state_lock_);
            stop_h = stop_event_;
            wake_h = wake_event_;

            while (queue_count_ > 0u) {
                void* candidate = queue_[queue_head_];
                queue_[queue_head_] = nullptr;
                queue_head_ = (queue_head_ + 1u) % kQueueCapacity;
                --queue_count_;

                if (!active_ || IsBufferStoppingLocked(candidate)) {
                    dropped_callbacks_.fetch_add(1u, std::memory_order_relaxed);
                    continue;
                }

                void* parent = ReadMusicBufferParent(candidate);
                if (parent == nullptr ||
                    IsStoppingLocked(parent) ||
                    ReadMusicChannelStopping(parent) != 0u) {
                    dropped_callbacks_.fetch_add(1u, std::memory_order_relaxed);
                    continue;
                }

                buf = candidate;
                refill = refill_fn_;
                in_flight_channel_ = parent;
                break;
            }

            if (buf == nullptr && !active_) {
                break;
            }
        }

        if (buf != nullptr) {
            if (refill != nullptr) {
                refill(buf);
                processed_callbacks_.fetch_add(1u, std::memory_order_relaxed);
            }

            // Clear in_flight_channel_ under idle_mutex_ -> state_lock_ so waiting Stop
            // callers on idle_cv_ can never miss a wakeup.
            {
                std::lock_guard<std::mutex> idle_lock(idle_mutex_);
                ScopedSpinLock lock(state_lock_);
                in_flight_channel_ = nullptr;
            }
            idle_cv_.notify_all();
            continue;
        }

        if (stop_h == nullptr || wake_h == nullptr) {
            break;
        }

        HANDLE handles[2] = {stop_h, wake_h};
        const DWORD wait_rc = WaitForMultipleObjects(2u, handles, FALSE, INFINITE);
        if (wait_rc == WAIT_OBJECT_0) {
            break;
        }
        if (wait_rc != WAIT_OBJECT_0 + 1u) {
            break;
        }
    }

    {
        std::lock_guard<std::mutex> idle_lock(idle_mutex_);
        ScopedSpinLock lock(state_lock_);
        in_flight_channel_ = nullptr;
    }
    idle_cv_.notify_all();
    worker_running_.store(false, std::memory_order_release);
    return 0u;
}

bool WinmmMusicWorker::IsStoppingLocked(const void* music_channel) const noexcept {
    if (stopping_overflow_count_ > 0u) {
        return true;
    }
    for (const auto& entry : stopping_channels_) {
        if (entry.ref_count > 0u && entry.channel == music_channel) {
            return true;
        }
    }
    return false;
}

bool WinmmMusicWorker::IsBufferStoppingLocked(const void* music_buffer) const noexcept {
    if (stopping_overflow_count_ > 0u) {
        return true;
    }
    const uintptr_t buf_addr = reinterpret_cast<uintptr_t>(music_buffer);
    for (const auto& entry : stopping_channels_) {
        if (entry.ref_count > 0u && entry.channel != nullptr) {
            const uintptr_t ch_addr = reinterpret_cast<uintptr_t>(entry.channel);
            if (buf_addr >= ch_addr && (buf_addr - ch_addr) < kMusicChannelSize) {
                return true;
            }
        }
    }
    return false;
}

void WinmmMusicWorker::InsertStoppingLocked(void* music_channel) noexcept {
    for (auto& entry : stopping_channels_) {
        if (entry.ref_count > 0u && entry.channel == music_channel) {
            ++entry.ref_count;
            return;
        }
    }
    for (auto& entry : stopping_channels_) {
        if (entry.ref_count == 0u) {
            entry.channel = music_channel;
            entry.ref_count = 1u;
            return;
        }
    }
    ++stopping_overflow_count_;
}

void WinmmMusicWorker::RemoveStoppingLocked(void* music_channel) noexcept {
    for (auto& entry : stopping_channels_) {
        if (entry.ref_count > 0u && entry.channel == music_channel) {
            --entry.ref_count;
            if (entry.ref_count == 0u) {
                entry.channel = nullptr;
            }
            return;
        }
    }
    if (stopping_overflow_count_ > 0u) {
        --stopping_overflow_count_;
    }
}

size_t WinmmMusicWorker::PurgeChannelBuffersLocked(const void* music_channel) noexcept {
    if (queue_count_ == 0u || music_channel == nullptr) {
        return 0u;
    }

    const uintptr_t ch_addr = reinterpret_cast<uintptr_t>(music_channel);
    std::array<void*, kQueueCapacity> kept{};
    size_t kept_count = 0u;
    size_t purged = 0u;

    for (size_t i = 0u; i < queue_count_; ++i) {
        const size_t idx = (queue_head_ + i) % kQueueCapacity;
        void* item = queue_[idx];
        queue_[idx] = nullptr;
        if (item == nullptr) {
            continue;
        }
        const uintptr_t item_addr = reinterpret_cast<uintptr_t>(item);
        const bool embedded_match =
            (item_addr >= ch_addr && (item_addr - ch_addr) < kMusicChannelSize);
        if (embedded_match || ReadMusicBufferParent(item) == music_channel) {
            ++purged;
        } else {
            kept[kept_count++] = item;
        }
    }

    for (size_t i = 0u; i < kept_count; ++i) {
        queue_[i] = kept[i];
    }
    queue_head_ = 0u;
    queue_count_ = kept_count;
    return purged;
}

void WinmmMusicWorker::DrainOtherThreadCallbacks() const noexcept {
    (void)DrainOtherThreadCallbacksBounded(UINT64_MAX, /*infinite=*/true);
}

bool WinmmMusicWorker::DrainOtherThreadCallbacksBounded(ULONGLONG deadline_ms,
                                                        bool infinite) const noexcept {
    const uint32_t self_depth = g_tls_winmm_callback_depth;
    for (uint32_t iter = 0u;
         active_callbacks_.load(std::memory_order_acquire) > self_depth;
         ++iter) {
        if (!infinite && GetTickCount64() >= deadline_ms) {
            return false;
        }
        if (iter < 64u) {
            YieldProcessor();
        } else if (iter < 256u) {
            SwitchToThread();
        } else {
            Sleep(1u);
        }
    }
    return true;
}

bool RegisterWinmmExitPatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
        "vf03_winmm_exit",
        "TMSound.dll",
        &InstallWinmmExitOnTmSound,
        &UnloadWinmmExitOnTmSound,
        /*required=*/true,
        &PreDisableWinmmExitOnTmSound);
}

} // namespace bw
