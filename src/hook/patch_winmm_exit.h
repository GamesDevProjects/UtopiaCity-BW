#pragma once

#include "hook/hook_manager.h"

#include <windows.h>
#include <mmsystem.h>

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>

namespace bw {

// Verified Win32 x86 MSVC 7.1 ABI layout of TMSound.dll music streaming structures
// (byte-identical across Steam EN 2006 and Steam RU 2005 depots):
//   - waveOutProc receives WOM_DONE (0x3BD), reads pwh->dwUser (MusicBuffer*), and calls
//     void __thiscall MusicBuffer::OnWaveOutDone(MusicBuffer* this) (0x61409dc0).
//   - MusicChannel teardown calls void __thiscall MusicChannel::Stop(MusicChannel* this)
//     (0x61409ba0) to stop WinMM streaming, delete the decoder, and close h_mutex, after which
//     the caller frees the MusicChannel object normally.
inline constexpr size_t kMusicBufferWaveHdrOffset = 0x0000u;
inline constexpr size_t kMusicBufferPcmOffset = 0x0020u;
inline constexpr size_t kMusicBufferPcmSize = 0x8000u;
inline constexpr size_t kMusicBufferParentOffset = 0x8020u;
inline constexpr size_t kMusicBufferFinishedOffset = 0x8024u;
inline constexpr size_t kMusicBufferSize = 0x8028u;

inline constexpr size_t kMusicChannelDecoderOffset = 0x00000u;
inline constexpr size_t kMusicChannelListenerOffset = 0x00004u;
inline constexpr size_t kMusicChannelWaveOutOffset = 0x00008u;
inline constexpr size_t kMusicChannelBuf0Offset = 0x0000cu;
inline constexpr size_t kMusicChannelBuf1Offset = 0x08034u;
inline constexpr size_t kMusicChannelStoppingOffset = 0x1005cu;
inline constexpr size_t kMusicChannelMutexOffset = 0x10060u;
inline constexpr size_t kMusicChannelFadeStateOffset = 0x10064u;
inline constexpr size_t kMusicChannelFadeSamplesOffset = 0x10068u;
inline constexpr size_t kMusicChannelStartCountdownOffset = 0x1006cu;
inline constexpr size_t kMusicChannelVolumeOffset = 0x10070u;
inline constexpr size_t kMusicChannelFadeOutDurationOffset = 0x10074u;
inline constexpr size_t kMusicChannelFadeInDurationOffset = 0x10078u;
inline constexpr size_t kMusicChannelSize = 0x1007cu;

struct MusicChannelAbi;

struct MusicBufferAbi {
    WAVEHDR hdr;
    uint8_t pcm[kMusicBufferPcmSize];
    MusicChannelAbi* parent;
    uint8_t finished;
    uint8_t pad_8025[3];
};

struct MusicChannelAbi {
    void* decoder;
    void* listener;
    HWAVEOUT h_wave_out;
    MusicBufferAbi buf0;
    MusicBufferAbi buf1;
    uint8_t stopping;
    uint8_t pad_1005d[3];
    HANDLE h_mutex;
    uint32_t fade_state;
    uint32_t fade_samples;
    uint32_t start_countdown;
    uint32_t volume;
    uint32_t fade_out_duration;
    uint32_t fade_in_duration;
};

static_assert(sizeof(WAVEHDR) == 0x20u, "Win32 x86 WAVEHDR must be 32 bytes");
static_assert(offsetof(MusicBufferAbi, hdr) == kMusicBufferWaveHdrOffset);
static_assert(offsetof(MusicBufferAbi, pcm) == kMusicBufferPcmOffset);
static_assert(offsetof(MusicBufferAbi, parent) == kMusicBufferParentOffset);
static_assert(offsetof(MusicBufferAbi, finished) == kMusicBufferFinishedOffset);
static_assert(sizeof(MusicBufferAbi) == kMusicBufferSize);

static_assert(offsetof(MusicChannelAbi, decoder) == kMusicChannelDecoderOffset);
static_assert(offsetof(MusicChannelAbi, listener) == kMusicChannelListenerOffset);
static_assert(offsetof(MusicChannelAbi, h_wave_out) == kMusicChannelWaveOutOffset);
static_assert(offsetof(MusicChannelAbi, buf0) == kMusicChannelBuf0Offset);
static_assert(offsetof(MusicChannelAbi, buf1) == kMusicChannelBuf1Offset);
static_assert(offsetof(MusicChannelAbi, stopping) == kMusicChannelStoppingOffset);
static_assert(offsetof(MusicChannelAbi, h_mutex) == kMusicChannelMutexOffset);
static_assert(offsetof(MusicChannelAbi, fade_state) == kMusicChannelFadeStateOffset);
static_assert(offsetof(MusicChannelAbi, fade_samples) == kMusicChannelFadeSamplesOffset);
static_assert(offsetof(MusicChannelAbi, start_countdown) == kMusicChannelStartCountdownOffset);
static_assert(offsetof(MusicChannelAbi, volume) == kMusicChannelVolumeOffset);
static_assert(offsetof(MusicChannelAbi, fade_out_duration) == kMusicChannelFadeOutDurationOffset);
static_assert(offsetof(MusicChannelAbi, fade_in_duration) == kMusicChannelFadeInDurationOffset);
static_assert(sizeof(MusicChannelAbi) == kMusicChannelSize);

// Safe offset readers/writers matching TMSound.dll's exact MusicBuffer/MusicChannel layout.
void* ReadMusicBufferParent(const void* music_buffer) noexcept;
uint8_t ReadMusicChannelStopping(const void* music_channel) noexcept;
void WriteMusicChannelStopping(void* music_channel, uint8_t value) noexcept;

// Single persistent event-signaled worker for the lifetime of the loaded TMSound.dll patch.
// Moves forbidden WinMM WOM_DONE work (WaitForSingleObject + waveOutUnprepareHeader/
// PrepareHeader/Write) completely off the WinMM audio callback thread, synchronizes
// MusicChannel::Stop against in-flight refills and active callbacks without destroying or
// recreating the worker thread per Stop, and joins cleanly in on_pre_disable (including
// waiting for any already-entered MusicChannel::Stop calls) before hooks are disabled.
class WinmmMusicWorker {
public:
    using RefillFn = void (*)(void* music_buffer);
    using StopFn = std::function<void(void* music_channel)>;
    using PreLockCallbackHookFn = void (*)(void* music_buffer);
    using PreOrigStopHookFn = void (*)(void* music_channel);

    static constexpr size_t kQueueCapacity = 256u;
    static constexpr size_t kMaxStoppingChannels = 16u;

    // Re-entrant RAII guard placed at the VERY TOP of DetourWaveOutCallback (before
    // ScopedPatchDetourGuard) and OnWaveOutDone so active_callbacks_ is incremented
    // immediately on detour entry before any guard or memory read.
    class ScopedCallbackGuard {
    public:
        explicit ScopedCallbackGuard(WinmmMusicWorker& worker) noexcept;
        ~ScopedCallbackGuard() noexcept;

        ScopedCallbackGuard(const ScopedCallbackGuard&) = delete;
        ScopedCallbackGuard& operator=(const ScopedCallbackGuard&) = delete;

    private:
        WinmmMusicWorker& worker_;
    };

    // Re-entrant RAII guard placed at the VERY TOP of DetourMusicChannelStop (before
    // ScopedPatchDetourGuard) and OnMusicChannelStop so active_stops_ is incremented
    // immediately on detour entry.
    class ScopedStopGuard {
    public:
        explicit ScopedStopGuard(WinmmMusicWorker& worker) noexcept;
        ~ScopedStopGuard() noexcept;

        ScopedStopGuard(const ScopedStopGuard&) = delete;
        ScopedStopGuard& operator=(const ScopedStopGuard&) = delete;

    private:
        WinmmMusicWorker& worker_;
    };

    WinmmMusicWorker() noexcept = default;
    ~WinmmMusicWorker() noexcept;

    WinmmMusicWorker(const WinmmMusicWorker&) = delete;
    WinmmMusicWorker& operator=(const WinmmMusicWorker&) = delete;

    // Creates wake/stop events and starts the single persistent worker thread.
    bool Initialize(RefillFn refill_fn) noexcept;

    // Sets active=false, signals stop_event, joins the persistent worker thread, waits for
    // any already-entered OnMusicChannelStop calls to complete (keeping WOM_DONE interception
    // intact while waveOutReset executes), drains active callbacks, and closes OS handles.
    // Idempotent; returns false if worker join, active Stop drain, or callback drain times out.
    bool Shutdown(DWORD join_timeout_ms = 5000u) noexcept;

    // Invoked on the WinMM WOM_DONE callback thread.
    // Strictly non-blocking: increments active_callbacks_ first, never dereferences
    // music_buffer before checking active_ and stopping channel address ranges under the leaf
    // spinlock, and never calls WaitForSingleObject, waveOut*, or heap allocation.
    // Returns true if enqueued to the ring buffer, false if dropped.
    bool OnWaveOutDone(void* music_buffer) noexcept;

    // Invoked on MusicChannel::Stop:
    // 1. Tracks active_stops_ for Shutdown() synchronization.
    // 2. Under leaf spinlock, sets *(uint8_t*)(ch + 0x1005c) = 1, inserts ch into
    //    stopping_channels_, and purges any queued buffers belonging to ch.
    // 3. If GetCurrentThreadId() != worker_tid_, waits on idle_cv_ until in_flight_channel_ != ch
    //    (a re-entrant Stop from the worker thread skips waiting cleanly).
    // 4. Calls orig_stop(ch) while OnWaveOutDone non-blockingly drops any WOM_DONE triggered
    //    by waveOutReset.
    // 5. Drains active_callbacks_ (excluding self if re-entrant), removes ch from
    //    stopping_channels_, decrements active_stops_, and returns cleanly to the caller's
    //    normal operator delete(ch).
    void OnMusicChannelStop(void* music_channel, const StopFn& orig_stop);

    // Optional test hooks for deterministic concurrency tests:
    // - PreLockCallbackHook runs AFTER incrementing active_callbacks_ and BEFORE dereferencing
    //   music_buffer or acquiring state_lock_.
    // - PreOrigStopHook runs AFTER waiting for in_flight_channel_ and right BEFORE orig_stop.
    void SetTestPreLockCallbackHook(PreLockCallbackHookFn fn) noexcept;
    void SetTestPreOrigStopHook(PreOrigStopHookFn fn) noexcept;

    bool IsInitialized() const noexcept;
    bool IsWorkerRunning() const noexcept;
    DWORD WorkerThreadId() const noexcept;
    bool IsChannelStopping(const void* music_channel) const noexcept;
    size_t QueuedCount() const noexcept;
    uint32_t ActiveStopCount() const noexcept;

    uint64_t EnqueuedCount() const noexcept;
    uint64_t ProcessedCount() const noexcept;
    uint64_t DroppedCount() const noexcept;
    uint64_t PurgedCount() const noexcept;

private:
    struct StoppingEntry {
        void* channel = nullptr;
        uint32_t ref_count = 0u;
    };

    class ScopedSpinLock {
    public:
        explicit ScopedSpinLock(std::atomic_flag& flag) noexcept : flag_(flag) {
            while (flag_.test_and_set(std::memory_order_acquire)) {
                YieldProcessor();
            }
        }
        ~ScopedSpinLock() noexcept {
            flag_.clear(std::memory_order_release);
        }
        ScopedSpinLock(const ScopedSpinLock&) = delete;
        ScopedSpinLock& operator=(const ScopedSpinLock&) = delete;

    private:
        std::atomic_flag& flag_;
    };

    static DWORD WINAPI WorkerThreadEntry(LPVOID param) noexcept;
    DWORD WorkerLoop() noexcept;

    bool IsStoppingLocked(const void* music_channel) const noexcept;
    bool IsBufferStoppingLocked(const void* music_buffer) const noexcept;
    void InsertStoppingLocked(void* music_channel) noexcept;
    void RemoveStoppingLocked(void* music_channel) noexcept;
    size_t PurgeChannelBuffersLocked(const void* music_channel) noexcept;
    void DrainOtherThreadCallbacks() const noexcept;
    bool DrainOtherThreadCallbacksBounded(ULONGLONG deadline_ms, bool infinite) const noexcept;

    // Strict lock hierarchy: lifecycle_mutex_ -> idle_mutex_ -> state_lock_.
    // Leaf spinlock guarding ONLY fixed-size arrays and flags; NEVER held across blocking OS
    // calls, SetEvent, orig_stop, or refill_fn_.
    mutable std::atomic_flag state_lock_ = ATOMIC_FLAG_INIT;
    std::array<void*, kQueueCapacity> queue_{};
    size_t queue_head_ = 0u;
    size_t queue_count_ = 0u;

    std::array<StoppingEntry, kMaxStoppingChannels> stopping_channels_{};
    uint32_t stopping_overflow_count_ = 0u;
    void* in_flight_channel_ = nullptr;

    RefillFn refill_fn_ = nullptr;
    bool active_ = false;
    HANDLE wake_event_ = nullptr; // auto-reset event signaled from WOM_DONE
    HANDLE stop_event_ = nullptr; // manual-reset event signaled to stop persistent worker

    // Coordinates waiting for in_flight_channel_ != ch in OnMusicChannelStop and
    // waiting for active_stops_ == 0 in Shutdown(). NEVER acquired inside OnWaveOutDone.
    mutable std::mutex idle_mutex_;
    std::condition_variable idle_cv_;

    // Serializes Initialize() and Shutdown() only (never acquired inside Stop/OnWaveOutDone/Worker).
    mutable std::mutex lifecycle_mutex_;
    HANDLE worker_thread_ = nullptr;
    std::atomic<DWORD> worker_tid_{0u};
    std::atomic<bool> worker_running_{false};

    std::atomic<PreLockCallbackHookFn> test_pre_lock_hook_{nullptr};
    std::atomic<PreOrigStopHookFn> test_pre_orig_stop_hook_{nullptr};
    std::atomic<uint32_t> active_callbacks_{0u};
    std::atomic<uint32_t> active_stops_{0u};
    std::atomic<uint64_t> enqueued_callbacks_{0u};
    std::atomic<uint64_t> processed_callbacks_{0u};
    std::atomic<uint64_t> dropped_callbacks_{0u};
    std::atomic<uint64_t> purged_buffers_{0u};
};

// Registers the Stage 2 VF-03 WinMM music exit deadlock/UAF patch on TMSound.dll.
bool RegisterWinmmExitPatch(HookManager& hooks);

} // namespace bw
