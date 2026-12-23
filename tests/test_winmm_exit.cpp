#include "test_harness.h"

#include "common/bw_aob.h"
#include "common/bw_signatures.h"
#include "hook/hook_manager.h"
#include "hook/patch_winmm_exit.h"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

std::string GetEnvTrimmed(const char* name) {
    const char* val = std::getenv(name);
    if (!val) {
        return {};
    }
    std::string s(val);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    size_t start = 0u;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t')) {
        ++start;
    }
    return s.substr(start);
}

std::string CurrentExeBaseNameAscii() {
    char buf[MAX_PATH]{};
    const DWORD len = GetModuleFileNameA(nullptr, buf, MAX_PATH);
    if (len == 0u || len >= MAX_PATH) {
        return {};
    }
    const std::string_view full(buf, len);
    const size_t sep = full.find_last_of("\\/");
    return std::string(sep == std::string_view::npos ? full : full.substr(sep + 1u));
}

bool RunIsolatedSelfTest(const wchar_t* test_name, DWORD timeout_ms = 10000u) {
    wchar_t exe_path[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(nullptr, exe_path, MAX_PATH);
    if (len == 0u || len >= MAX_PATH) {
        return false;
    }

    std::wstring cmd = L"\"";
    cmd += exe_path;
    cmd += L"\" --isolated ";
    cmd += test_name;

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe_path, cmd.data(), nullptr, nullptr, FALSE, 0u, nullptr, nullptr, &si, &pi)) {
        return false;
    }

    const DWORD wait_rc = WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD exit_code = 1u;
    if (wait_rc == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &exit_code);
    } else {
        TerminateProcess(pi.hProcess, 1u);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return wait_rc == WAIT_OBJECT_0 && exit_code == 0u;
}

// Extracts all 4-byte IMAGE_REL_BASED_HIGHLOW relocation RVAs from a PE32 file.
bool ExtractPe32RelocationRvas(const std::filesystem::path& pe_path,
                               std::vector<uint32_t>& out_rvas) {
    out_rvas.clear();

    std::ifstream in(pe_path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return false;
    }
    const std::streamoff end_pos = in.tellg();
    if (end_pos <= static_cast<std::streamoff>(sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    std::vector<uint8_t> data(static_cast<size_t>(end_pos));
    in.seekg(0, std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(data.data()), end_pos)) {
        return false;
    }

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, data.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        static_cast<size_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS32) > data.size()) {
        return false;
    }

    const size_t nt_off = static_cast<size_t>(dos.e_lfanew);
    IMAGE_NT_HEADERS32 nt{};
    std::memcpy(&nt, data.data() + nt_off, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return false;
    }

    const IMAGE_DATA_DIRECTORY reloc_dir =
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (reloc_dir.VirtualAddress == 0u || reloc_dir.Size == 0u) {
        return true;
    }

    const size_t sec_off =
        nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    const size_t num_sec = nt.FileHeader.NumberOfSections;
    if (sec_off + num_sec * sizeof(IMAGE_SECTION_HEADER) > data.size()) {
        return false;
    }

    size_t reloc_file_off = 0u;
    bool found_sec = false;
    for (size_t i = 0u; i < num_sec; ++i) {
        IMAGE_SECTION_HEADER sec{};
        std::memcpy(&sec, data.data() + sec_off + i * sizeof(IMAGE_SECTION_HEADER), sizeof(sec));
        const uint32_t span = std::max(sec.Misc.VirtualSize, sec.SizeOfRawData);
        if (reloc_dir.VirtualAddress >= sec.VirtualAddress &&
            reloc_dir.VirtualAddress < sec.VirtualAddress + span) {
            reloc_file_off = sec.PointerToRawData + (reloc_dir.VirtualAddress - sec.VirtualAddress);
            found_sec = true;
            break;
        }
    }
    if (!found_sec || reloc_file_off >= data.size()) {
        return false;
    }

    const size_t reloc_end =
        std::min<size_t>(data.size(), reloc_file_off + static_cast<size_t>(reloc_dir.Size));
    size_t pos = reloc_file_off;
    while (pos + sizeof(IMAGE_BASE_RELOCATION) <= reloc_end) {
        IMAGE_BASE_RELOCATION block{};
        std::memcpy(&block, data.data() + pos, sizeof(block));
        if (block.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
            pos + block.SizeOfBlock > reloc_end) {
            break;
        }
        const size_t count =
            (block.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
        for (size_t k = 0u; k < count; ++k) {
            uint16_t entry = 0u;
            std::memcpy(&entry,
                        data.data() + pos + sizeof(IMAGE_BASE_RELOCATION) + k * sizeof(uint16_t),
                        sizeof(entry));
            const uint16_t type = entry >> 12;
            const uint16_t offset = entry & 0x0FFFu;
            if (type == IMAGE_REL_BASED_HIGHLOW) {
                out_rvas.push_back(block.VirtualAddress + offset);
            }
        }
        pos += block.SizeOfBlock;
    }
    return true;
}

void InitMockMusicChannel(bw::MusicChannelAbi& ch, HANDLE h_mutex = nullptr) {
    std::memset(&ch, 0, sizeof(ch));
    ch.buf0.hdr.lpData = reinterpret_cast<LPSTR>(ch.buf0.pcm);
    ch.buf0.hdr.dwUser = reinterpret_cast<DWORD_PTR>(&ch.buf0);
    ch.buf0.parent = &ch;
    ch.buf0.finished = 0u;

    ch.buf1.hdr.lpData = reinterpret_cast<LPSTR>(ch.buf1.pcm);
    ch.buf1.hdr.dwUser = reinterpret_cast<DWORD_PTR>(&ch.buf1);
    ch.buf1.parent = &ch;
    ch.buf1.finished = 0u;

    ch.stopping = 0u;
    ch.h_mutex = h_mutex;
    ch.volume = 100u;
    ch.fade_out_duration = 0x2b110u;
    ch.fade_in_duration = 0x2b110u;
}

template <typename Pred>
bool WaitUntil(Pred&& pred, int timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (!pred()) {
        if (std::chrono::steady_clock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return true;
}

struct RefillTestHarness {
    std::mutex mutex;
    std::vector<void*> received_buffers;
    std::vector<DWORD> received_tids;
    std::atomic<uint32_t> total_calls{0u};
    std::atomic<uint32_t> uaf_violations{0u};
    std::atomic<uint32_t> mutex_errors{0u};

    HANDLE entered_refill_event = nullptr;
    HANDLE release_refill_event = nullptr;
    void* block_on_channel = nullptr;
    std::atomic<bool> acquire_channel_mutex{false};
    std::atomic<bool>* channel_alive_flag = nullptr;

    // Optional re-entrant Stop triggered from inside MockRefillFn (on the worker thread).
    bw::WinmmMusicWorker* reentrant_worker = nullptr;
    void* reentrant_channel = nullptr;
    std::atomic<uint32_t> reentrant_orig_stop_calls{0u};
    std::atomic<bool> reentrant_wom_done_dropped{false};
    std::atomic<bool> reentrant_channel_deleted{false};

    void Reset() {
        std::lock_guard<std::mutex> lock(mutex);
        received_buffers.clear();
        received_tids.clear();
        total_calls.store(0u, std::memory_order_relaxed);
        uaf_violations.store(0u, std::memory_order_relaxed);
        mutex_errors.store(0u, std::memory_order_relaxed);
        entered_refill_event = nullptr;
        release_refill_event = nullptr;
        block_on_channel = nullptr;
        acquire_channel_mutex.store(false, std::memory_order_relaxed);
        channel_alive_flag = nullptr;
        reentrant_worker = nullptr;
        reentrant_channel = nullptr;
        reentrant_orig_stop_calls.store(0u, std::memory_order_relaxed);
        reentrant_wom_done_dropped.store(false, std::memory_order_relaxed);
        reentrant_channel_deleted.store(false, std::memory_order_relaxed);
    }
};

RefillTestHarness g_refill_harness{};

void MockRefillFn(void* music_buffer) {
    auto* buf = static_cast<bw::MusicBufferAbi*>(music_buffer);
    auto* ch = buf != nullptr ? buf->parent : nullptr;

    if (g_refill_harness.channel_alive_flag != nullptr &&
        !g_refill_harness.channel_alive_flag->load(std::memory_order_acquire)) {
        g_refill_harness.uaf_violations.fetch_add(1u, std::memory_order_acq_rel);
        return;
    }

    HANDLE h_mutex = nullptr;
    if (g_refill_harness.acquire_channel_mutex.load(std::memory_order_acquire) && ch != nullptr) {
        h_mutex = ch->h_mutex;
        if (h_mutex == nullptr || WaitForSingleObject(h_mutex, 2000u) != WAIT_OBJECT_0) {
            g_refill_harness.mutex_errors.fetch_add(1u, std::memory_order_acq_rel);
            return;
        }
    }

    const bool should_gate =
        (g_refill_harness.block_on_channel == nullptr || g_refill_harness.block_on_channel == ch);
    if (should_gate && g_refill_harness.entered_refill_event != nullptr) {
        SetEvent(g_refill_harness.entered_refill_event);
    }
    if (should_gate && g_refill_harness.release_refill_event != nullptr) {
        WaitForSingleObject(g_refill_harness.release_refill_event, 5000u);
    }

    // Re-entrant Stop test: verifies WinmmMusicWorker itself skips waiting on worker_tid_
    // and never dereferences in_flight_channel_ after returning to WorkerLoop.
    // Note: stock TMSound listener callbacks do not invoke MusicChannel::Stop mid-refill
    // (the original refill body continues accessing buffer/channel fields after listener calls);
    // this harness specifically exercises the wrapper's own re-entrancy contract.
    if (g_refill_harness.reentrant_worker != nullptr && ch != nullptr &&
        ch == g_refill_harness.reentrant_channel) {
        bw::WinmmMusicWorker* w = g_refill_harness.reentrant_worker;
        g_refill_harness.reentrant_worker = nullptr;
        g_refill_harness.reentrant_channel = nullptr;

        if (h_mutex != nullptr) {
            ReleaseMutex(h_mutex);
            h_mutex = nullptr;
        }

        w->OnMusicChannelStop(ch, [&](void* stopping_ch) {
            auto* c = static_cast<bw::MusicChannelAbi*>(stopping_ch);
            g_refill_harness.reentrant_orig_stop_calls.fetch_add(1u, std::memory_order_acq_rel);
            const bool sync0 = w->OnWaveOutDone(&c->buf0);
            const bool sync1 = w->OnWaveOutDone(&c->buf1);
            g_refill_harness.reentrant_wom_done_dropped.store(!sync0 && !sync1,
                                                              std::memory_order_release);
            if (c->h_mutex != nullptr) {
                CloseHandle(c->h_mutex);
                c->h_mutex = nullptr;
            }
        });

        std::memset(ch, 0xDD, sizeof(*ch));
        delete ch;
        g_refill_harness.reentrant_channel_deleted.store(true, std::memory_order_release);

        {
            std::lock_guard<std::mutex> lock(g_refill_harness.mutex);
            g_refill_harness.received_buffers.push_back(music_buffer);
            g_refill_harness.received_tids.push_back(GetCurrentThreadId());
        }
        g_refill_harness.total_calls.fetch_add(1u, std::memory_order_acq_rel);
        return;
    }

    if (g_refill_harness.channel_alive_flag != nullptr &&
        !g_refill_harness.channel_alive_flag->load(std::memory_order_acquire)) {
        g_refill_harness.uaf_violations.fetch_add(1u, std::memory_order_acq_rel);
    }
    if (ch != nullptr && ch->volume != 100u) {
        g_refill_harness.uaf_violations.fetch_add(1u, std::memory_order_acq_rel);
    }

    {
        std::lock_guard<std::mutex> lock(g_refill_harness.mutex);
        g_refill_harness.received_buffers.push_back(music_buffer);
        g_refill_harness.received_tids.push_back(GetCurrentThreadId());
    }
    g_refill_harness.total_calls.fetch_add(1u, std::memory_order_acq_rel);

    if (h_mutex != nullptr) {
        if (!ReleaseMutex(h_mutex)) {
            g_refill_harness.mutex_errors.fetch_add(1u, std::memory_order_acq_rel);
        }
    }
}

struct PreLockPauseHarness {
    HANDLE paused_event = nullptr;
    HANDLE resume_event = nullptr;
    void* target_buffer = nullptr;
    std::atomic<uint32_t> hits{0u};
};

PreLockPauseHarness g_pre_lock_pause{};

void PreLockPauseHook(void* music_buffer) {
    if (music_buffer == g_pre_lock_pause.target_buffer &&
        g_pre_lock_pause.hits.fetch_add(1u, std::memory_order_acq_rel) == 0u) {
        if (g_pre_lock_pause.paused_event != nullptr) {
            SetEvent(g_pre_lock_pause.paused_event);
        }
        if (g_pre_lock_pause.resume_event != nullptr) {
            WaitForSingleObject(g_pre_lock_pause.resume_event, 5000u);
        }
    }
}

// Local non-inlined target functions for HookManager lifecycle/concurrency tests.
using WinmmPreDisableTargetFn = int(__cdecl*)(int);
WinmmPreDisableTargetFn g_orig_pre_disable_target = nullptr;
std::atomic<int> g_pre_disable_detour_calls{0};

__declspec(noinline) int __cdecl WinmmPreDisableTarget(int x) {
    volatile int acc = x * 3 + 7;
    return acc;
}

int __cdecl WinmmPreDisableDetour(int x) {
    bw::ScopedPatchDetourGuard guard(bw::HookManager::Instance());
    g_pre_disable_detour_calls.fetch_add(1, std::memory_order_acq_rel);
    return g_orig_pre_disable_target(x) + 100;
}

// Mock pair mirroring MusicChannel::Stop + WaveOutCallback detours for concurrent Shutdown test.
using MockCbTargetFn = void(__cdecl*)(void*);
using MockStopTargetFn = void(__cdecl*)(void*);

struct ConcurrentShutdownHarness {
    bw::WinmmMusicWorker worker{};
    MockCbTargetFn orig_cb = nullptr;
    MockStopTargetFn orig_stop = nullptr;
    std::atomic<uint32_t> orig_cb_calls{0u};
    std::atomic<uint32_t> detour_cb_calls{0u};
    std::atomic<uint32_t> orig_stop_calls{0u};
    HANDLE stop_paused_event = nullptr;
    HANDLE stop_resume_event = nullptr;
    // Optional pause AFTER ScopedPatchDetourGuard and BEFORE OnMusicChannelStop / OnWaveOutDone.
    HANDLE stop_post_patch_guard_paused_event = nullptr;
    HANDLE stop_post_patch_guard_resume_event = nullptr;
    HANDLE cb_post_patch_guard_paused_event = nullptr;
    HANDLE cb_post_patch_guard_resume_event = nullptr;
    std::atomic<bool> stop_skip_outer_stop_guard{false};
};

ConcurrentShutdownHarness g_conc_shutdown{};

__declspec(noinline) void __cdecl MockWaveOutCbTarget(void* /*buf*/) {
    g_conc_shutdown.orig_cb_calls.fetch_add(1u, std::memory_order_acq_rel);
}

__declspec(noinline) void __cdecl MockMusicStopTarget(void* ch) {
    g_conc_shutdown.orig_stop_calls.fetch_add(1u, std::memory_order_acq_rel);
    auto* c = static_cast<bw::MusicChannelAbi*>(ch);
    if (c != nullptr) {
        // Simulate waveOutReset invoking WaveOutCallback while Stop is executing.
        MockWaveOutCbTarget(&c->buf0);
        MockWaveOutCbTarget(&c->buf1);
    }
}

void __cdecl MockWaveOutCbDetour(void* buf) {
    bw::WinmmMusicWorker::ScopedCallbackGuard cb_guard(g_conc_shutdown.worker);
    bw::ScopedPatchDetourGuard guard(bw::HookManager::Instance());
    if (g_conc_shutdown.cb_post_patch_guard_paused_event != nullptr) {
        SetEvent(g_conc_shutdown.cb_post_patch_guard_paused_event);
    }
    if (g_conc_shutdown.cb_post_patch_guard_resume_event != nullptr) {
        WaitForSingleObject(g_conc_shutdown.cb_post_patch_guard_resume_event, 5000u);
    }
    g_conc_shutdown.detour_cb_calls.fetch_add(1u, std::memory_order_acq_rel);
    g_conc_shutdown.worker.OnWaveOutDone(buf);
}

void __cdecl MockMusicStopDetour(void* ch) {
    const bool use_outer_guard =
        !g_conc_shutdown.stop_skip_outer_stop_guard.load(std::memory_order_acquire);
    std::unique_ptr<bw::WinmmMusicWorker::ScopedStopGuard> outer_stop_guard;
    if (use_outer_guard) {
        outer_stop_guard =
            std::make_unique<bw::WinmmMusicWorker::ScopedStopGuard>(g_conc_shutdown.worker);
    }
    bw::ScopedPatchDetourGuard guard(bw::HookManager::Instance());
    if (g_conc_shutdown.stop_post_patch_guard_paused_event != nullptr) {
        SetEvent(g_conc_shutdown.stop_post_patch_guard_paused_event);
    }
    if (g_conc_shutdown.stop_post_patch_guard_resume_event != nullptr) {
        WaitForSingleObject(g_conc_shutdown.stop_post_patch_guard_resume_event, 5000u);
    }
    const MockStopTargetFn orig = g_conc_shutdown.orig_stop;
    if (orig == nullptr) {
        return;
    }
    g_conc_shutdown.worker.OnMusicChannelStop(ch, [orig](void* c) {
        orig(c);
    });
}

void ConcurrentPreOrigStopHook(void* /*ch*/) {
    if (g_conc_shutdown.stop_paused_event != nullptr) {
        SetEvent(g_conc_shutdown.stop_paused_event);
    }
    if (g_conc_shutdown.stop_resume_event != nullptr) {
        WaitForSingleObject(g_conc_shutdown.stop_resume_event, 5000u);
    }
}

void VerifyWinmmDepotSignatures(const char* depot_label,
                                const std::filesystem::path& bin_dir,
                                bool is_en) {
    const std::filesystem::path dll_path = bin_dir / "TMSound.dll";
    std::vector<uint32_t> reloc_rvas;
    BW_EXPECT_MSG(ExtractPe32RelocationRvas(dll_path, reloc_rvas),
                  std::string(depot_label) + " TMSound.dll: failed to parse .reloc");

    for (const auto& sig : bw::kStage2WinmmExitSignatures) {
        const auto pat = bw::AoBPattern::Parse(sig.pattern);
        BW_EXPECT_MSG(pat.has_value(), std::string(sig.name) + ": pattern failed to parse");
        if (!pat.has_value()) {
            continue;
        }

        const bw::PeFileScanResult scan = bw::ScanPeFile(dll_path, *pat);
        BW_EXPECT_MSG(scan.ok, std::string(depot_label) + " " + sig.name + ": " + scan.error);
        if (!scan.ok) {
            continue;
        }

        const uint32_t expected_va = is_en ? sig.expected_en_va : sig.expected_ru_va;
        char detail[256]{};
        std::snprintf(detail, sizeof(detail), "%s %s (%s): hits=%zu expected=0x%08X",
                      depot_label, sig.name, sig.module_name, scan.matches.size(), expected_va);
        BW_EXPECT_MSG(scan.matches.size() == 1u, detail);

        if (scan.matches.size() == 1u) {
            char va_detail[256]{};
            std::snprintf(va_detail, sizeof(va_detail),
                          "%s %s: got VA 0x%08X, expected 0x%08X",
                          depot_label, sig.name, scan.matches[0].preferred_va, expected_va);
            BW_EXPECT_MSG(scan.matches[0].preferred_va == expected_va, va_detail);

            const uint32_t match_start = scan.matches[0].rva;
            const uint32_t match_end = match_start + static_cast<uint32_t>(pat->Size());
            for (uint32_t reloc_rva : reloc_rvas) {
                const uint32_t reloc_end = reloc_rva + 4u;
                if (reloc_end <= match_start || reloc_rva >= match_end) {
                    continue;
                }
                const uint32_t ov_start = std::max(match_start, reloc_rva);
                const uint32_t ov_end = std::min(match_end, reloc_end);
                for (uint32_t r = ov_start; r < ov_end; ++r) {
                    const size_t pat_idx = static_cast<size_t>(r - match_start);
                    char reloc_msg[256]{};
                    std::snprintf(
                        reloc_msg, sizeof(reloc_msg),
                        "%s %s: unmasked PE relocation byte at pattern index %zu (RVA 0x%08X)",
                        depot_label, sig.name, pat_idx, r);
                    BW_EXPECT_MSG(pat->mask[pat_idx] == 0u, reloc_msg);
                }
            }
        }
    }
}

} // namespace

BW_TEST(WinmmMusicChannelAbiLayoutMatchesEnAndRu) {
    auto ch = std::make_unique<bw::MusicChannelAbi>();
    InitMockMusicChannel(*ch);

    BW_EXPECT(sizeof(bw::MusicBufferAbi) == 0x8028u);
    BW_EXPECT(sizeof(bw::MusicChannelAbi) == 0x1007cu);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&ch->buf0.parent) - reinterpret_cast<uintptr_t>(ch.get()) == 0x802cu);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&ch->buf0.finished) - reinterpret_cast<uintptr_t>(ch.get()) == 0x8030u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&ch->buf1.parent) - reinterpret_cast<uintptr_t>(ch.get()) == 0x10054u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&ch->buf1.finished) - reinterpret_cast<uintptr_t>(ch.get()) == 0x10058u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&ch->stopping) - reinterpret_cast<uintptr_t>(ch.get()) == 0x1005cu);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&ch->h_mutex) - reinterpret_cast<uintptr_t>(ch.get()) == 0x10060u);

    BW_EXPECT(bw::ReadMusicBufferParent(&ch->buf0) == ch.get());
    BW_EXPECT(bw::ReadMusicBufferParent(&ch->buf1) == ch.get());
    BW_EXPECT(bw::ReadMusicBufferParent(nullptr) == nullptr);

    BW_EXPECT(bw::ReadMusicChannelStopping(ch.get()) == 0u);
    bw::WriteMusicChannelStopping(ch.get(), 1u);
    BW_EXPECT(ch->stopping == 1u);
    BW_EXPECT(bw::ReadMusicChannelStopping(ch.get()) == 1u);
    BW_EXPECT(bw::ReadMusicChannelStopping(nullptr) == 1u);
}

BW_TEST(WinmmPersistentWorkerOffloadsRefillAndSurvivesStops) {
    g_refill_harness.Reset();
    auto ch1 = std::make_unique<bw::MusicChannelAbi>();
    auto ch2 = std::make_unique<bw::MusicChannelAbi>();
    InitMockMusicChannel(*ch1);
    InitMockMusicChannel(*ch2);

    bw::WinmmMusicWorker worker;
    BW_EXPECT(!worker.Initialize(nullptr));
    BW_EXPECT(worker.Initialize(&MockRefillFn));
    BW_EXPECT(worker.IsInitialized());
    BW_EXPECT(worker.IsWorkerRunning());

    const DWORD caller_tid = GetCurrentThreadId();
    const DWORD initial_worker_tid = worker.WorkerThreadId();
    BW_EXPECT(initial_worker_tid != 0u && initial_worker_tid != caller_tid);
    BW_EXPECT(!worker.OnWaveOutDone(nullptr));

    BW_EXPECT(worker.OnWaveOutDone(&ch1->buf0));
    BW_EXPECT(worker.OnWaveOutDone(&ch1->buf1));
    BW_EXPECT(WaitUntil([&]() { return worker.ProcessedCount() == 2u; }, 2000));

    // Stop ch1: persistent worker thread MUST NOT be destroyed or recreated.
    worker.OnMusicChannelStop(ch1.get(), [](void*) {});
    BW_EXPECT(worker.IsWorkerRunning());
    BW_EXPECT(worker.WorkerThreadId() == initial_worker_tid);

    // Stream ch2 on the exact same persistent worker thread.
    BW_EXPECT(worker.OnWaveOutDone(&ch2->buf0));
    BW_EXPECT(WaitUntil([&]() { return worker.ProcessedCount() == 3u; }, 2000));

    {
        std::lock_guard<std::mutex> lock(g_refill_harness.mutex);
        BW_EXPECT(g_refill_harness.received_buffers.size() == 3u);
        if (g_refill_harness.received_buffers.size() == 3u) {
            BW_EXPECT(g_refill_harness.received_buffers[0] == &ch1->buf0);
            BW_EXPECT(g_refill_harness.received_buffers[1] == &ch1->buf1);
            BW_EXPECT(g_refill_harness.received_buffers[2] == &ch2->buf0);
        }
        for (DWORD tid : g_refill_harness.received_tids) {
            BW_EXPECT(tid == initial_worker_tid);
            BW_EXPECT(tid != caller_tid);
        }
    }

    BW_EXPECT(worker.Shutdown(2000u));
    BW_EXPECT(!worker.IsInitialized());
    BW_EXPECT(!worker.IsWorkerRunning());
}

BW_TEST(WinmmStopDuringWaveOutResetWaitsForInFlightAndDrainsActiveCallbacks) {
    g_refill_harness.Reset();

    HANDLE h_mutex = CreateMutexW(nullptr, FALSE, nullptr);
    HANDLE entered_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE release_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE paused_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE resume_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    BW_EXPECT(h_mutex != nullptr && entered_ev != nullptr && release_ev != nullptr &&
              paused_ev != nullptr && resume_ev != nullptr);

    std::atomic<bool> channel_alive{true};
    g_refill_harness.entered_refill_event = entered_ev;
    g_refill_harness.release_refill_event = release_ev;
    g_refill_harness.acquire_channel_mutex.store(true, std::memory_order_release);
    g_refill_harness.channel_alive_flag = &channel_alive;

    auto* ch = new bw::MusicChannelAbi();
    InitMockMusicChannel(*ch, h_mutex);

    bw::WinmmMusicWorker worker;
    BW_EXPECT(worker.Initialize(&MockRefillFn));
    const DWORD worker_tid = worker.WorkerThreadId();

    // Start an in-flight refill for buf0 and queue buf1 behind it.
    BW_EXPECT(worker.OnWaveOutDone(&ch->buf0));
    BW_EXPECT(WaitForSingleObject(entered_ev, 2000u) == WAIT_OBJECT_0);
    BW_EXPECT(worker.OnWaveOutDone(&ch->buf1));

    // Park an asynchronous WinMM callback BEFORE reading music_buffer and BEFORE state_lock_.
    g_pre_lock_pause.paused_event = paused_ev;
    g_pre_lock_pause.resume_event = resume_ev;
    g_pre_lock_pause.target_buffer = &ch->buf0;
    g_pre_lock_pause.hits.store(0u, std::memory_order_release);
    worker.SetTestPreLockCallbackHook(&PreLockPauseHook);

    std::atomic<bool> paused_cb_result{true};
    std::thread paused_cb_thread([&]() {
        paused_cb_result.store(worker.OnWaveOutDone(&ch->buf0), std::memory_order_release);
    });
    BW_EXPECT(WaitForSingleObject(paused_ev, 2000u) == WAIT_OBJECT_0);

    std::atomic<bool> stop_entered_orig{false};
    std::atomic<bool> stop_returned{false};
    std::atomic<bool> mutex_acquired_immediately{false};
    std::atomic<bool> sync_wom_done_dropped{false};
    std::atomic<bool> async_wom_done_dropped{false};

    std::thread stop_thread([&]() {
        worker.OnMusicChannelStop(ch, [&](void* stopping_ch) {
            auto* c = static_cast<bw::MusicChannelAbi*>(stopping_ch);
            stop_entered_orig.store(true, std::memory_order_release);

            // In-flight refill already completed and released h_mutex before orig_stop runs.
            const DWORD m_rc = WaitForSingleObject(c->h_mutex, 0u);
            if (m_rc == WAIT_OBJECT_0) {
                mutex_acquired_immediately.store(true, std::memory_order_release);
                ReleaseMutex(c->h_mutex);
            }

            // Simulate waveOutReset firing WOM_DONE both synchronously and asynchronously.
            const bool sync0 = worker.OnWaveOutDone(&c->buf0);
            const bool sync1 = worker.OnWaveOutDone(&c->buf1);
            sync_wom_done_dropped.store(!sync0 && !sync1, std::memory_order_release);

            std::thread async_winmm([&]() {
                const bool async0 = worker.OnWaveOutDone(&c->buf0);
                const bool async1 = worker.OnWaveOutDone(&c->buf1);
                async_wom_done_dropped.store(!async0 && !async1, std::memory_order_release);
            });
            async_winmm.join();

            channel_alive.store(false, std::memory_order_release);
            CloseHandle(c->h_mutex);
            c->h_mutex = nullptr;
        });

        stop_returned.store(true, std::memory_order_release);
        std::memset(ch, 0xDD, sizeof(*ch));
        delete ch;
    });

    // While refill is blocked, Stop must wait and NOT enter orig_stop.
    BW_EXPECT(WaitUntil([&]() { return worker.IsChannelStopping(ch); }, 2000));
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    BW_EXPECT(!stop_entered_orig.load(std::memory_order_acquire));

    // Release the in-flight refill -> Stop runs orig_stop, then waits for paused_cb_thread
    // before returning to caller delete(ch).
    SetEvent(release_ev);
    BW_EXPECT(WaitUntil([&]() { return stop_entered_orig.load(std::memory_order_acquire); }, 2000));
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    BW_EXPECT(!stop_returned.load(std::memory_order_acquire));

    // Release paused async callback -> it drops cleanly and Stop returns to delete(ch).
    SetEvent(resume_ev);
    paused_cb_thread.join();
    stop_thread.join();

    BW_EXPECT(stop_returned.load());
    BW_EXPECT(mutex_acquired_immediately.load());
    BW_EXPECT(sync_wom_done_dropped.load());
    BW_EXPECT(async_wom_done_dropped.load());
    BW_EXPECT(!paused_cb_result.load());
    BW_EXPECT(g_refill_harness.uaf_violations.load() == 0u);
    BW_EXPECT(g_refill_harness.mutex_errors.load() == 0u);
    BW_EXPECT(g_refill_harness.total_calls.load() == 1u);
    BW_EXPECT(worker.PurgedCount() == 1u);
    BW_EXPECT(worker.IsWorkerRunning());
    BW_EXPECT(worker.WorkerThreadId() == worker_tid);

    worker.SetTestPreLockCallbackHook(nullptr);
    BW_EXPECT(worker.Shutdown(2000u));

    CloseHandle(entered_ev);
    CloseHandle(release_ev);
    CloseHandle(paused_ev);
    CloseHandle(resume_ev);
}

BW_TEST(WinmmCallbackPausedBeforeReadingBufferNeverDereferencesStoppingChannel) {
    // Regression test: a callback paused BEFORE reading music_buffer->parent (+0x8020)
    // and BEFORE state_lock_ must (a) block Stop from returning while active, and
    // (b) upon resuming, drop via stopping-channel address range check WITHOUT reading
    // a single byte of music_buffer or MusicChannel memory (hardware-enforced via PAGE_NOACCESS).
    g_refill_harness.Reset();

    HANDLE paused_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE resume_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    BW_EXPECT(paused_ev != nullptr && resume_ev != nullptr);

    void* mem = VirtualAlloc(nullptr, sizeof(bw::MusicChannelAbi), MEM_COMMIT | MEM_RESERVE,
                             PAGE_READWRITE);
    BW_EXPECT(mem != nullptr);
    auto* ch = static_cast<bw::MusicChannelAbi*>(mem);
    InitMockMusicChannel(*ch);

    bw::WinmmMusicWorker worker;
    BW_EXPECT(worker.Initialize(&MockRefillFn));

    g_pre_lock_pause.paused_event = paused_ev;
    g_pre_lock_pause.resume_event = resume_ev;
    g_pre_lock_pause.target_buffer = &ch->buf0;
    g_pre_lock_pause.hits.store(0u, std::memory_order_release);
    worker.SetTestPreLockCallbackHook(&PreLockPauseHook);

    std::atomic<bool> cb_result{true};
    std::thread cb_thread([&]() {
        cb_result.store(worker.OnWaveOutDone(&ch->buf0), std::memory_order_release);
    });
    BW_EXPECT(WaitForSingleObject(paused_ev, 2000u) == WAIT_OBJECT_0);

    std::atomic<bool> protected_noaccess{false};
    std::atomic<bool> stop_returned{false};

    std::thread stop_thread([&]() {
        worker.OnMusicChannelStop(ch, [&](void* stopping_ch) {
            DWORD old_prot = 0u;
            const BOOL ok = VirtualProtect(stopping_ch, sizeof(bw::MusicChannelAbi),
                                           PAGE_NOACCESS, &old_prot);
            protected_noaccess.store(ok != FALSE, std::memory_order_release);
        });
        stop_returned.store(true, std::memory_order_release);
    });

    BW_EXPECT(WaitUntil([&]() { return protected_noaccess.load(std::memory_order_acquire); }, 2000));
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    // Stop MUST wait for the paused callback before returning to caller delete(ch).
    BW_EXPECT(!stop_returned.load(std::memory_order_acquire));

    // Resume callback while the entire MusicChannel/MusicBuffer page range is PAGE_NOACCESS.
    // Any dereference of music_buffer->parent (+0x8020) or ch->stopping (+0x1005c) would fault.
    SetEvent(resume_ev);
    cb_thread.join();
    stop_thread.join();

    BW_EXPECT(stop_returned.load());
    BW_EXPECT(!cb_result.load());
    BW_EXPECT(worker.EnqueuedCount() == 0u);
    BW_EXPECT(worker.DroppedCount() >= 1u);

    worker.SetTestPreLockCallbackHook(nullptr);
    BW_EXPECT(worker.Shutdown(2000u));

    // Restores PAGE_READWRITE and frees VirtualAlloc memory.
    DWORD old_prot = 0u;
    VirtualProtect(mem, sizeof(bw::MusicChannelAbi), PAGE_READWRITE, &old_prot);
    VirtualFree(mem, 0u, MEM_RELEASE);
    CloseHandle(paused_ev);
    CloseHandle(resume_ev);
}

BW_TEST(WinmmDetourCallbackPausedAfterPatchGuardBlocksStopAndNeverReadsBuffer) {
    // Regression test for the exact DetourWaveOutCallback entry window:
    // Thread W enters the hooked WaveOutCallback detour, runs ScopedCallbackGuard +
    // ScopedPatchDetourGuard, and is paused AFTER ScopedPatchDetourGuard and BEFORE
    // entering OnWaveOutDone(). Meanwhile Thread S runs OnMusicChannelStop(ch) and marks
    // the channel pages PAGE_NOACCESS. Because ScopedCallbackGuard registered active_callbacks_
    // at detour entry, Stop MUST wait (keeping ch in stopping_channels_), and when Thread W
    // resumes into OnWaveOutDone() it drops via pointer range check with ZERO memory read.
    g_refill_harness.Reset();
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());

    const std::string exe_name = CurrentExeBaseNameAscii();
    BW_EXPECT(!exe_name.empty());

    HANDLE cb_paused_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE cb_resume_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    BW_EXPECT(cb_paused_ev != nullptr && cb_resume_ev != nullptr);

    g_conc_shutdown.orig_cb = nullptr;
    g_conc_shutdown.orig_stop = nullptr;
    g_conc_shutdown.orig_cb_calls.store(0u, std::memory_order_release);
    g_conc_shutdown.detour_cb_calls.store(0u, std::memory_order_release);
    g_conc_shutdown.orig_stop_calls.store(0u, std::memory_order_release);
    g_conc_shutdown.stop_paused_event = nullptr;
    g_conc_shutdown.stop_resume_event = nullptr;
    g_conc_shutdown.stop_post_patch_guard_paused_event = nullptr;
    g_conc_shutdown.stop_post_patch_guard_resume_event = nullptr;
    g_conc_shutdown.cb_post_patch_guard_paused_event = cb_paused_ev;
    g_conc_shutdown.cb_post_patch_guard_resume_event = cb_resume_ev;
    g_conc_shutdown.stop_skip_outer_stop_guard.store(false, std::memory_order_release);

    BW_EXPECT(hooks.RegisterModulePatch(
        "test_winmm_detour_cb_entry_lifetime",
        exe_name,
        [](HMODULE mod, const bw::PatchContext& ctx) -> bool {
            return ctx.hooks->CreateAddressHook(
                       mod,
                       reinterpret_cast<void*>(&MockWaveOutCbTarget),
                       reinterpret_cast<void*>(&MockWaveOutCbDetour),
                       reinterpret_cast<void**>(&g_conc_shutdown.orig_cb),
                       "MockWaveOutCbTarget",
                       /*defer_disable=*/true) &&
                   g_conc_shutdown.worker.Initialize(&MockRefillFn);
        },
        [](HMODULE) {
            g_conc_shutdown.orig_cb = nullptr;
        },
        /*required=*/true,
        [](HMODULE) {
            (void)g_conc_shutdown.worker.Shutdown(5000u);
        }));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(hooks.Initialize(ctx));

    void* mem = VirtualAlloc(nullptr, sizeof(bw::MusicChannelAbi), MEM_COMMIT | MEM_RESERVE,
                             PAGE_READWRITE);
    BW_EXPECT(mem != nullptr);
    auto* ch = static_cast<bw::MusicChannelAbi*>(mem);
    InitMockMusicChannel(*ch);

    // Thread W enters hooked MockWaveOutCbDetour and pauses AFTER ScopedPatchDetourGuard,
    // BEFORE OnWaveOutDone() is even called.
    std::thread cb_thread([&]() {
        MockWaveOutCbTarget(&ch->buf0);
    });
    BW_EXPECT(WaitForSingleObject(cb_paused_ev, 2000u) == WAIT_OBJECT_0);

    std::atomic<bool> protected_noaccess{false};
    std::atomic<bool> stop_returned{false};
    std::thread stop_thread([&]() {
        g_conc_shutdown.worker.OnMusicChannelStop(ch, [&](void* stopping_ch) {
            DWORD old_prot = 0u;
            const BOOL ok = VirtualProtect(stopping_ch, sizeof(bw::MusicChannelAbi),
                                           PAGE_NOACCESS, &old_prot);
            protected_noaccess.store(ok != FALSE, std::memory_order_release);
        });
        stop_returned.store(true, std::memory_order_release);
    });

    BW_EXPECT(WaitUntil([&]() { return protected_noaccess.load(std::memory_order_acquire); }, 2000));
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    // Stop MUST still be blocked waiting for Thread W before removing stopping_channels_ or returning!
    BW_EXPECT(!stop_returned.load(std::memory_order_acquire));
    BW_EXPECT(g_conc_shutdown.worker.IsChannelStopping(ch));

    // Resume Thread W into OnWaveOutDone while ch is PAGE_NOACCESS: must drop without reading ch!
    SetEvent(cb_resume_ev);
    cb_thread.join();
    stop_thread.join();

    BW_EXPECT(stop_returned.load());
    BW_EXPECT(g_conc_shutdown.detour_cb_calls.load() == 1u);
    BW_EXPECT(g_conc_shutdown.orig_cb_calls.load() == 0u);
    BW_EXPECT(g_conc_shutdown.worker.EnqueuedCount() == 0u);
    BW_EXPECT(g_conc_shutdown.worker.DroppedCount() >= 1u);

    g_conc_shutdown.cb_post_patch_guard_paused_event = nullptr;
    g_conc_shutdown.cb_post_patch_guard_resume_event = nullptr;
    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsTeardownIncomplete());

    DWORD old_prot = 0u;
    VirtualProtect(mem, sizeof(bw::MusicChannelAbi), PAGE_READWRITE, &old_prot);
    VirtualFree(mem, 0u, MEM_RELEASE);
    CloseHandle(cb_paused_ev);
    CloseHandle(cb_resume_ev);
}

BW_TEST(WinmmReentrantStopOnWorkerThreadSkipsWaitAndAvoidsUaf) {
    g_refill_harness.Reset();

    HANDLE h_mutex = CreateMutexW(nullptr, FALSE, nullptr);
    BW_EXPECT(h_mutex != nullptr);

    auto* ch1 = new bw::MusicChannelAbi();
    InitMockMusicChannel(*ch1, h_mutex);

    bw::WinmmMusicWorker worker;
    BW_EXPECT(worker.Initialize(&MockRefillFn));
    const DWORD worker_tid = worker.WorkerThreadId();

    g_refill_harness.acquire_channel_mutex.store(true, std::memory_order_release);
    g_refill_harness.reentrant_worker = &worker;
    g_refill_harness.reentrant_channel = ch1;

    BW_EXPECT(worker.OnWaveOutDone(&ch1->buf0));
    BW_EXPECT(WaitUntil([&]() { return worker.ProcessedCount() == 1u; }, 2000));

    BW_EXPECT(g_refill_harness.reentrant_orig_stop_calls.load() == 1u);
    BW_EXPECT(g_refill_harness.reentrant_wom_done_dropped.load());
    BW_EXPECT(g_refill_harness.reentrant_channel_deleted.load());
    BW_EXPECT(!worker.IsChannelStopping(ch1));
    BW_EXPECT(worker.IsWorkerRunning());
    BW_EXPECT(worker.WorkerThreadId() == worker_tid);

    auto ch2 = std::make_unique<bw::MusicChannelAbi>();
    InitMockMusicChannel(*ch2);
    g_refill_harness.acquire_channel_mutex.store(false, std::memory_order_release);
    BW_EXPECT(worker.OnWaveOutDone(&ch2->buf0));
    BW_EXPECT(WaitUntil([&]() { return worker.ProcessedCount() == 2u; }, 2000));

    BW_EXPECT(g_refill_harness.uaf_violations.load() == 0u);
    BW_EXPECT(worker.Shutdown(2000u));
}

BW_TEST(WinmmConcurrentStopOnTwoChannelsIsIndependentAndRaceFree) {
    g_refill_harness.Reset();

    HANDLE entered_a = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE release_a = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    BW_EXPECT(entered_a != nullptr && release_a != nullptr);

    auto* ch_a = new bw::MusicChannelAbi();
    auto* ch_b = new bw::MusicChannelAbi();
    InitMockMusicChannel(*ch_a);
    InitMockMusicChannel(*ch_b);

    g_refill_harness.block_on_channel = ch_a;
    g_refill_harness.entered_refill_event = entered_a;
    g_refill_harness.release_refill_event = release_a;

    bw::WinmmMusicWorker worker;
    BW_EXPECT(worker.Initialize(&MockRefillFn));
    const DWORD worker_tid = worker.WorkerThreadId();

    BW_EXPECT(worker.OnWaveOutDone(&ch_a->buf0));
    BW_EXPECT(WaitForSingleObject(entered_a, 2000u) == WAIT_OBJECT_0);
    BW_EXPECT(worker.OnWaveOutDone(&ch_b->buf0));

    std::atomic<bool> stop_a_entered_orig{false};
    std::atomic<bool> stop_b_completed{false};
    std::atomic<bool> stop_b_dropped_wom_done{false};

    std::thread thread_a([&]() {
        worker.OnMusicChannelStop(ch_a, [&](void*) {
            stop_a_entered_orig.store(true, std::memory_order_release);
        });
        std::memset(ch_a, 0xDD, sizeof(*ch_a));
        delete ch_a;
    });

    BW_EXPECT(WaitUntil([&]() { return worker.IsChannelStopping(ch_a); }, 2000));

    std::thread thread_b([&]() {
        worker.OnMusicChannelStop(ch_b, [&](void* p) {
            auto* c = static_cast<bw::MusicChannelAbi*>(p);
            stop_b_dropped_wom_done.store(!worker.OnWaveOutDone(&c->buf0),
                                          std::memory_order_release);
        });
        std::memset(ch_b, 0xDD, sizeof(*ch_b));
        delete ch_b;
        stop_b_completed.store(true, std::memory_order_release);
    });

    thread_b.join();
    BW_EXPECT(stop_b_completed.load());
    BW_EXPECT(stop_b_dropped_wom_done.load());
    BW_EXPECT(!stop_a_entered_orig.load(std::memory_order_acquire));
    BW_EXPECT(worker.PurgedCount() == 1u);

    SetEvent(release_a);
    thread_a.join();

    BW_EXPECT(stop_a_entered_orig.load());
    BW_EXPECT(g_refill_harness.total_calls.load() == 1u);
    BW_EXPECT(g_refill_harness.uaf_violations.load() == 0u);
    BW_EXPECT(worker.IsWorkerRunning());
    BW_EXPECT(worker.WorkerThreadId() == worker_tid);
    BW_EXPECT(worker.Shutdown(2000u));

    CloseHandle(entered_a);
    CloseHandle(release_a);
}

BW_TEST(HookManagerOnPreDisableJoinsWorkerBeforeHookDisable) {
    g_refill_harness.Reset();
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());

    const std::string exe_name = CurrentExeBaseNameAscii();
    BW_EXPECT(!exe_name.empty());

    static bw::WinmmMusicWorker s_worker{};
    static std::atomic<int> s_step{0};
    static int s_pre_disable_order = 0;
    static int s_unload_order = 0;
    static bool s_hook_active_during_pre_disable = false;
    static bool s_worker_running_at_pre_disable_entry = false;
    static bool s_worker_stopped_after_pre_disable = false;
    static bool s_hook_disabled_during_unload = false;
    static bool s_worker_already_stopped_in_unload = false;

    s_step.store(0, std::memory_order_release);
    s_pre_disable_order = 0;
    s_unload_order = 0;
    s_hook_active_during_pre_disable = false;
    s_worker_running_at_pre_disable_entry = false;
    s_worker_stopped_after_pre_disable = false;
    s_hook_disabled_during_unload = false;
    s_worker_already_stopped_in_unload = false;
    g_orig_pre_disable_target = nullptr;
    g_pre_disable_detour_calls.store(0, std::memory_order_release);

    BW_EXPECT(hooks.RegisterModulePatch(
        "test_winmm_pre_disable_order",
        exe_name,
        [](HMODULE mod, const bw::PatchContext& ctx) -> bool {
            if (!ctx.hooks->CreateAddressHook(
                    mod,
                    reinterpret_cast<void*>(&WinmmPreDisableTarget),
                    reinterpret_cast<void*>(&WinmmPreDisableDetour),
                    reinterpret_cast<void**>(&g_orig_pre_disable_target),
                    "WinmmPreDisableTarget")) {
                return false;
            }
            return s_worker.Initialize(&MockRefillFn);
        },
        [](HMODULE) {
            s_unload_order = s_step.fetch_add(1, std::memory_order_acq_rel) + 1;
            s_worker_already_stopped_in_unload = !s_worker.IsWorkerRunning();
            const int before = g_pre_disable_detour_calls.load(std::memory_order_acquire);
            const int val = WinmmPreDisableTarget(5);
            s_hook_disabled_during_unload =
                (val == 22 && g_pre_disable_detour_calls.load(std::memory_order_acquire) == before);
            g_orig_pre_disable_target = nullptr;
        },
        /*required=*/true,
        [](HMODULE) {
            s_pre_disable_order = s_step.fetch_add(1, std::memory_order_acq_rel) + 1;
            s_worker_running_at_pre_disable_entry = s_worker.IsWorkerRunning();
            const int before = g_pre_disable_detour_calls.load(std::memory_order_acquire);
            const int val = WinmmPreDisableTarget(5);
            s_hook_active_during_pre_disable =
                (val == 122 && g_pre_disable_detour_calls.load(std::memory_order_acquire) == before + 1);
            s_worker_stopped_after_pre_disable =
                s_worker.Shutdown(2000u) && !s_worker.IsWorkerRunning();
        }));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(WinmmPreDisableTarget(5) == 122);
    BW_EXPECT(s_worker.IsWorkerRunning());

    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
    BW_EXPECT(s_pre_disable_order == 1);
    BW_EXPECT(s_unload_order == 2);
    BW_EXPECT(s_worker_running_at_pre_disable_entry);
    BW_EXPECT(s_hook_active_during_pre_disable);
    BW_EXPECT(s_worker_stopped_after_pre_disable);
    BW_EXPECT(s_worker_already_stopped_in_unload);
    BW_EXPECT(s_hook_disabled_during_unload);
    BW_EXPECT(WinmmPreDisableTarget(5) == 22);
}

BW_TEST(HookManagerShutdownKeepsWaveOutCallbackHookedUntilActiveStopCompletes) {
    // Regression test: an already-entered MusicChannel::Stop paused right before orig_stop
    // must keep WaveOutCallback hooked throughout orig_stop (waveOutReset -> WOM_DONE) even
    // when HookManager::Shutdown() runs concurrently on another thread.
    g_refill_harness.Reset();
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());

    const std::string exe_name = CurrentExeBaseNameAscii();
    BW_EXPECT(!exe_name.empty());

    HANDLE stop_paused_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE stop_resume_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    BW_EXPECT(stop_paused_ev != nullptr && stop_resume_ev != nullptr);

    g_conc_shutdown.orig_cb = nullptr;
    g_conc_shutdown.orig_stop = nullptr;
    g_conc_shutdown.orig_cb_calls.store(0u, std::memory_order_release);
    g_conc_shutdown.detour_cb_calls.store(0u, std::memory_order_release);
    g_conc_shutdown.orig_stop_calls.store(0u, std::memory_order_release);
    g_conc_shutdown.stop_paused_event = stop_paused_ev;
    g_conc_shutdown.stop_resume_event = stop_resume_ev;
    g_conc_shutdown.stop_post_patch_guard_paused_event = nullptr;
    g_conc_shutdown.stop_post_patch_guard_resume_event = nullptr;
    g_conc_shutdown.cb_post_patch_guard_paused_event = nullptr;
    g_conc_shutdown.cb_post_patch_guard_resume_event = nullptr;
    g_conc_shutdown.stop_skip_outer_stop_guard.store(false, std::memory_order_release);

    BW_EXPECT(hooks.RegisterModulePatch(
        "test_winmm_concurrent_stop_shutdown",
        exe_name,
        [](HMODULE mod, const bw::PatchContext& ctx) -> bool {
            const bool ok1 = ctx.hooks->CreateAddressHook(
                mod,
                reinterpret_cast<void*>(&MockMusicStopTarget),
                reinterpret_cast<void*>(&MockMusicStopDetour),
                reinterpret_cast<void**>(&g_conc_shutdown.orig_stop),
                "MockMusicStopTarget",
                /*defer_disable=*/false);
            const bool ok2 = ctx.hooks->CreateAddressHook(
                mod,
                reinterpret_cast<void*>(&MockWaveOutCbTarget),
                reinterpret_cast<void*>(&MockWaveOutCbDetour),
                reinterpret_cast<void**>(&g_conc_shutdown.orig_cb),
                "MockWaveOutCbTarget",
                /*defer_disable=*/true);
            return ok1 && ok2 && g_conc_shutdown.worker.Initialize(&MockRefillFn);
        },
        [](HMODULE) {
            g_conc_shutdown.orig_stop = nullptr;
            g_conc_shutdown.orig_cb = nullptr;
        },
        /*required=*/true,
        [](HMODULE) {
            if (!g_conc_shutdown.worker.Shutdown(5000u)) {
                bw::HookManager::Instance().ReportIncompleteTeardown(
                    "concurrent stop shutdown failed");
            }
        }));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(hooks.Initialize(ctx));

    auto ch = std::make_unique<bw::MusicChannelAbi>();
    InitMockMusicChannel(*ch);
    g_conc_shutdown.worker.SetTestPreOrigStopHook(&ConcurrentPreOrigStopHook);

    // Thread S enters hooked Stop and pauses right before orig_stop.
    std::thread stop_thread([&]() {
        MockMusicStopTarget(ch.get());
    });
    BW_EXPECT(WaitForSingleObject(stop_paused_ev, 2000u) == WAIT_OBJECT_0);
    BW_EXPECT(g_conc_shutdown.worker.ActiveStopCount() == 1u);

    // Thread M starts HookManager::Shutdown() concurrently while Thread S is paused.
    std::atomic<bool> shutdown_finished{false};
    std::atomic<bool> shutdown_result{false};
    std::thread shutdown_thread([&]() {
        shutdown_result.store(hooks.Shutdown(), std::memory_order_release);
        shutdown_finished.store(true, std::memory_order_release);
    });

    // Wait for persistent worker thread to exit in on_pre_disable, then verify Shutdown()
    // is STILL holding inside on_pre_disable waiting for Thread S, with WaveOutCallback
    // STILL intercepted!
    BW_EXPECT(WaitUntil([&]() { return !g_conc_shutdown.worker.IsWorkerRunning(); }, 2000));
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    BW_EXPECT(!shutdown_finished.load(std::memory_order_acquire));

    // Release Thread S: orig_stop triggers MockWaveOutCbTarget (simulating waveOutReset),
    // which MUST still hit MockWaveOutCbDetour and NEVER execute the original blocking handler!
    SetEvent(stop_resume_ev);
    stop_thread.join();
    shutdown_thread.join();

    BW_EXPECT(shutdown_finished.load());
    BW_EXPECT(shutdown_result.load());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
    BW_EXPECT(g_conc_shutdown.orig_stop_calls.load() == 1u);
    BW_EXPECT(g_conc_shutdown.detour_cb_calls.load() == 2u);
    BW_EXPECT(g_conc_shutdown.orig_cb_calls.load() == 0u);

    g_conc_shutdown.worker.SetTestPreOrigStopHook(nullptr);
    CloseHandle(stop_paused_ev);
    CloseHandle(stop_resume_ev);
}

BW_TEST(HookManagerTwoPhaseDisableQuiescesStopDetourBeforeDisablingWaveOutCallback) {
    // Regression test for the exact Stop-entry-to-WaveOutCallback-disable barrier:
    // Thread S enters MockMusicStopDetour, runs ScopedPatchDetourGuard, and pauses BEFORE
    // registering in active_stops_ (active_stops_ == 0!). HookManager::Shutdown() finishes
    // on_pre_disable, disables MockMusicStopTarget (Phase 1), and MUST wait at the Phase-1
    // quiesce barrier while keeping MockWaveOutCbTarget (defer_disable=true) STILL HOOKED
    // until Thread S runs orig_stop (triggering WaveOutCallback -> detour) and exits!
    g_refill_harness.Reset();
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());

    const std::string exe_name = CurrentExeBaseNameAscii();
    BW_EXPECT(!exe_name.empty());

    HANDLE stop_paused_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE stop_resume_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    BW_EXPECT(stop_paused_ev != nullptr && stop_resume_ev != nullptr);

    static std::atomic<bool> s_pre_disable_completed{false};
    s_pre_disable_completed.store(false, std::memory_order_release);

    g_conc_shutdown.orig_cb = nullptr;
    g_conc_shutdown.orig_stop = nullptr;
    g_conc_shutdown.orig_cb_calls.store(0u, std::memory_order_release);
    g_conc_shutdown.detour_cb_calls.store(0u, std::memory_order_release);
    g_conc_shutdown.orig_stop_calls.store(0u, std::memory_order_release);
    g_conc_shutdown.stop_paused_event = nullptr;
    g_conc_shutdown.stop_resume_event = nullptr;
    g_conc_shutdown.stop_post_patch_guard_paused_event = stop_paused_ev;
    g_conc_shutdown.stop_post_patch_guard_resume_event = stop_resume_ev;
    g_conc_shutdown.cb_post_patch_guard_paused_event = nullptr;
    g_conc_shutdown.cb_post_patch_guard_resume_event = nullptr;
    // Deliberately skip outer ScopedStopGuard so active_stops_ is STILL 0 while Thread S is
    // paused right after ScopedPatchDetourGuard, proving the HookManager 2-phase barrier alone
    // closes the Stop-entry -> WaveOutCallback-disable window!
    g_conc_shutdown.stop_skip_outer_stop_guard.store(true, std::memory_order_release);

    BW_EXPECT(hooks.RegisterModulePatch(
        "test_winmm_two_phase_disable_barrier",
        exe_name,
        [](HMODULE mod, const bw::PatchContext& ctx) -> bool {
            const bool ok1 = ctx.hooks->CreateAddressHook(
                mod,
                reinterpret_cast<void*>(&MockMusicStopTarget),
                reinterpret_cast<void*>(&MockMusicStopDetour),
                reinterpret_cast<void**>(&g_conc_shutdown.orig_stop),
                "MockMusicStopTarget",
                /*defer_disable=*/false);
            const bool ok2 = ctx.hooks->CreateAddressHook(
                mod,
                reinterpret_cast<void*>(&MockWaveOutCbTarget),
                reinterpret_cast<void*>(&MockWaveOutCbDetour),
                reinterpret_cast<void**>(&g_conc_shutdown.orig_cb),
                "MockWaveOutCbTarget",
                /*defer_disable=*/true);
            return ok1 && ok2 && g_conc_shutdown.worker.Initialize(&MockRefillFn);
        },
        [](HMODULE) {
            g_conc_shutdown.orig_stop = nullptr;
            g_conc_shutdown.orig_cb = nullptr;
        },
        /*required=*/true,
        [](HMODULE) {
            if (!g_conc_shutdown.worker.Shutdown(5000u)) {
                bw::HookManager::Instance().ReportIncompleteTeardown(
                    "two-phase barrier pre-disable failed");
            }
            s_pre_disable_completed.store(true, std::memory_order_release);
        }));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(hooks.Initialize(ctx));

    auto ch = std::make_unique<bw::MusicChannelAbi>();
    InitMockMusicChannel(*ch);

    std::thread stop_thread([&]() {
        MockMusicStopTarget(ch.get());
    });
    BW_EXPECT(WaitForSingleObject(stop_paused_ev, 2000u) == WAIT_OBJECT_0);
    // Confirm active_stops_ == 0 (Thread S is paused BEFORE OnMusicChannelStop).
    BW_EXPECT(g_conc_shutdown.worker.ActiveStopCount() == 0u);

    std::atomic<bool> shutdown_finished{false};
    std::atomic<bool> shutdown_result{false};
    std::thread shutdown_thread([&]() {
        shutdown_result.store(hooks.Shutdown(), std::memory_order_release);
        shutdown_finished.store(true, std::memory_order_release);
    });

    // Wait until on_pre_disable has ALREADY completed (worker joined, active_stops_ was 0),
    // then verify Shutdown() is STILL blocked at the Phase-1 barrier BEFORE disabling
    // WaveOutCallback!
    BW_EXPECT(WaitUntil([&]() { return s_pre_disable_completed.load(std::memory_order_acquire); }, 2000));
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    BW_EXPECT(!shutdown_finished.load(std::memory_order_acquire));

    // Resume Thread S: it enters OnMusicChannelStop -> orig_stop -> waveOutReset invokes
    // MockWaveOutCbTarget(&ch->buf0/&ch->buf1), which MUST STILL hit MockWaveOutCbDetour
    // (dropped non-blockingly, ZERO calls to unhooked MockWaveOutCbTarget)!
    SetEvent(stop_resume_ev);
    stop_thread.join();
    shutdown_thread.join();

    BW_EXPECT(shutdown_finished.load());
    BW_EXPECT(shutdown_result.load());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
    BW_EXPECT(g_conc_shutdown.orig_stop_calls.load() == 1u);
    BW_EXPECT(g_conc_shutdown.detour_cb_calls.load() == 2u);
    BW_EXPECT(g_conc_shutdown.orig_cb_calls.load() == 0u);

    // After Shutdown(), MockWaveOutCbTarget is unhooked cleanly.
    MockWaveOutCbTarget(&ch->buf0);
    BW_EXPECT(g_conc_shutdown.orig_cb_calls.load() == 1u);

    g_conc_shutdown.stop_post_patch_guard_paused_event = nullptr;
    g_conc_shutdown.stop_post_patch_guard_resume_event = nullptr;
    g_conc_shutdown.stop_skip_outer_stop_guard.store(false, std::memory_order_release);
    CloseHandle(stop_paused_ev);
    CloseHandle(stop_resume_ev);
}

BW_TEST(HookManagerRollbackInvokesOnPreDisableBeforeOnUnload) {
    g_refill_harness.Reset();
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());

    const std::string exe_name = CurrentExeBaseNameAscii();
    BW_EXPECT(!exe_name.empty());

    static bw::WinmmMusicWorker s_rb_worker{};
    static std::atomic<int> s_rb_step{0};
    static int s_rb_pre_disable_order = 0;
    static int s_rb_unload_order = 0;
    static bool s_rb_worker_joined = false;

    s_rb_step.store(0, std::memory_order_release);
    s_rb_pre_disable_order = 0;
    s_rb_unload_order = 0;
    s_rb_worker_joined = false;
    g_orig_pre_disable_target = nullptr;

    BW_EXPECT(hooks.RegisterModulePatch(
        "test_rollback_worker_patch",
        exe_name,
        [](HMODULE mod, const bw::PatchContext& ctx) -> bool {
            if (!ctx.hooks->CreateAddressHook(
                    mod,
                    reinterpret_cast<void*>(&WinmmPreDisableTarget),
                    reinterpret_cast<void*>(&WinmmPreDisableDetour),
                    reinterpret_cast<void**>(&g_orig_pre_disable_target),
                    "WinmmRollbackTarget")) {
                return false;
            }
            return s_rb_worker.Initialize(&MockRefillFn);
        },
        [](HMODULE) {
            s_rb_unload_order = s_rb_step.fetch_add(1, std::memory_order_acq_rel) + 1;
            g_orig_pre_disable_target = nullptr;
        },
        /*required=*/true,
        [](HMODULE) {
            s_rb_pre_disable_order = s_rb_step.fetch_add(1, std::memory_order_acq_rel) + 1;
            s_rb_worker_joined = s_rb_worker.Shutdown(2000u) && !s_rb_worker.IsWorkerRunning();
        }));

    BW_EXPECT(hooks.RegisterModulePatch(
        "test_rollback_failing_required_patch",
        exe_name,
        [](HMODULE, const bw::PatchContext&) -> bool { return false; },
        nullptr,
        /*required=*/true));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(!hooks.Initialize(ctx));
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
    BW_EXPECT(s_rb_pre_disable_order == 1);
    BW_EXPECT(s_rb_unload_order == 2);
    BW_EXPECT(s_rb_worker_joined);
    BW_EXPECT(WinmmPreDisableTarget(5) == 22);
}

// Isolated child tests verifying that a failed worker join in on_pre_disable aborts
// hook disabling, on_unload, and trampoline removal in BOTH Shutdown() and rollback,
// without tainting the parent test runner's HookManager singleton.
BW_TEST_ISOLATED(WinmmPreDisableTimeoutAbortsShutdownTeardown) {
    g_refill_harness.Reset();
    auto& hooks = bw::HookManager::Instance();

    const std::string exe_name = CurrentExeBaseNameAscii();
    BW_EXPECT(!exe_name.empty());

    HANDLE entered_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE release_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    BW_EXPECT(entered_ev != nullptr && release_ev != nullptr);
    g_refill_harness.entered_refill_event = entered_ev;
    g_refill_harness.release_refill_event = release_ev;

    static bw::WinmmMusicWorker s_hung_worker{};
    static std::atomic<int> s_pre_disable_calls{0};
    static std::atomic<int> s_unload_calls{0};
    s_pre_disable_calls.store(0, std::memory_order_release);
    s_unload_calls.store(0, std::memory_order_release);
    g_orig_pre_disable_target = nullptr;
    g_pre_disable_detour_calls.store(0, std::memory_order_release);

    BW_EXPECT(hooks.RegisterModulePatch(
        "test_hung_worker_shutdown",
        exe_name,
        [](HMODULE mod, const bw::PatchContext& ctx) -> bool {
            return ctx.hooks->CreateAddressHook(
                       mod,
                       reinterpret_cast<void*>(&WinmmPreDisableTarget),
                       reinterpret_cast<void*>(&WinmmPreDisableDetour),
                       reinterpret_cast<void**>(&g_orig_pre_disable_target),
                       "WinmmHungShutdownTarget") &&
                   s_hung_worker.Initialize(&MockRefillFn);
        },
        [](HMODULE) {
            s_unload_calls.fetch_add(1, std::memory_order_acq_rel);
            g_orig_pre_disable_target = nullptr;
        },
        /*required=*/true,
        [](HMODULE) {
            s_pre_disable_calls.fetch_add(1, std::memory_order_acq_rel);
            if (!s_hung_worker.Shutdown(50u)) {
                bw::HookManager::Instance().ReportIncompleteTeardown(
                    "hung worker timed out in on_pre_disable");
            }
        }));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(hooks.Initialize(ctx));

    auto ch = std::make_unique<bw::MusicChannelAbi>();
    InitMockMusicChannel(*ch);
    BW_EXPECT(s_hung_worker.OnWaveOutDone(&ch->buf0));
    BW_EXPECT(WaitForSingleObject(entered_ev, 2000u) == WAIT_OBJECT_0);

    // Shutdown MUST fail, abort hook disable/removal, skip on_unload, and keep the detour
    // + trampoline intact while the worker thread is still alive.
    BW_EXPECT(!hooks.Shutdown());
    BW_EXPECT(hooks.IsTeardownIncomplete());
    BW_EXPECT(s_pre_disable_calls.load() == 1);
    BW_EXPECT(s_unload_calls.load() == 0);
    BW_EXPECT(s_hung_worker.IsWorkerRunning());
    BW_EXPECT(WinmmPreDisableTarget(5) == 122);

    // Release hung refill so the child process exits cleanly with zero live worker threads.
    SetEvent(release_ev);
    BW_EXPECT(s_hung_worker.Shutdown(2000u));
    CloseHandle(entered_ev);
    CloseHandle(release_ev);
}

BW_TEST_ISOLATED(WinmmPreDisableTimeoutAbortsRollbackTeardown) {
    g_refill_harness.Reset();
    auto& hooks = bw::HookManager::Instance();

    const std::string exe_name = CurrentExeBaseNameAscii();
    BW_EXPECT(!exe_name.empty());

    HANDLE entered_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE release_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    BW_EXPECT(entered_ev != nullptr && release_ev != nullptr);
    g_refill_harness.entered_refill_event = entered_ev;
    g_refill_harness.release_refill_event = release_ev;

    static bw::WinmmMusicWorker s_rb_hung_worker{};
    static std::unique_ptr<bw::MusicChannelAbi> s_rb_ch{};
    static std::atomic<int> s_rb_pre_disable_calls{0};
    static std::atomic<int> s_rb_unload_calls{0};
    s_rb_pre_disable_calls.store(0, std::memory_order_release);
    s_rb_unload_calls.store(0, std::memory_order_release);
    g_orig_pre_disable_target = nullptr;

    s_rb_ch = std::make_unique<bw::MusicChannelAbi>();
    InitMockMusicChannel(*s_rb_ch);

    BW_EXPECT(hooks.RegisterModulePatch(
        "test_hung_worker_rollback",
        exe_name,
        [](HMODULE mod, const bw::PatchContext& ctx) -> bool {
            if (!ctx.hooks->CreateAddressHook(
                    mod,
                    reinterpret_cast<void*>(&WinmmPreDisableTarget),
                    reinterpret_cast<void*>(&WinmmPreDisableDetour),
                    reinterpret_cast<void**>(&g_orig_pre_disable_target),
                    "WinmmHungRollbackTarget")) {
                return false;
            }
            if (!s_rb_hung_worker.Initialize(&MockRefillFn)) {
                return false;
            }
            if (!s_rb_hung_worker.OnWaveOutDone(&s_rb_ch->buf0)) {
                return false;
            }
            return WaitForSingleObject(g_refill_harness.entered_refill_event, 2000u) ==
                   WAIT_OBJECT_0;
        },
        [](HMODULE) {
            s_rb_unload_calls.fetch_add(1, std::memory_order_acq_rel);
            g_orig_pre_disable_target = nullptr;
        },
        /*required=*/true,
        [](HMODULE) {
            s_rb_pre_disable_calls.fetch_add(1, std::memory_order_acq_rel);
            if (!s_rb_hung_worker.Shutdown(50u)) {
                bw::HookManager::Instance().ReportIncompleteTeardown(
                    "hung worker timed out in rollback on_pre_disable");
            }
        }));

    BW_EXPECT(hooks.RegisterModulePatch(
        "test_hung_worker_rollback_trigger",
        exe_name,
        [](HMODULE, const bw::PatchContext&) -> bool { return false; },
        nullptr,
        /*required=*/true));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(!hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsTeardownIncomplete());
    // on_pre_disable ran exactly once (never repeated in Initialize's follow-up Shutdown),
    // and on_unload was skipped while preserving patch state/trampoline for the live worker.
    BW_EXPECT(s_rb_pre_disable_calls.load() == 1);
    BW_EXPECT(s_rb_unload_calls.load() == 0);
    BW_EXPECT(s_rb_hung_worker.IsWorkerRunning());
    BW_EXPECT(g_orig_pre_disable_target != nullptr);

    SetEvent(release_ev);
    BW_EXPECT(s_rb_hung_worker.Shutdown(2000u));
    s_rb_ch.reset();
    CloseHandle(entered_ev);
    CloseHandle(release_ev);
}

BW_TEST(HookManagerPreDisableJoinTimeoutAbortsShutdownAndRollbackTeardown) {
    BW_EXPECT(RunIsolatedSelfTest(L"WinmmPreDisableTimeoutAbortsShutdownTeardown"));
    BW_EXPECT(RunIsolatedSelfTest(L"WinmmPreDisableTimeoutAbortsRollbackTeardown"));
}

BW_TEST(Stage2WinmmExitSignaturesAreAslrSafe) {
    BW_EXPECT(bw::kStage2WinmmExitSignatures.size() == 2u);
    for (const auto& sig : bw::kStage2WinmmExitSignatures) {
        BW_EXPECT_MSG(std::strcmp(sig.module_name, "TMSound.dll") == 0, sig.name);
        const auto pat = bw::AoBPattern::Parse(sig.pattern);
        BW_EXPECT_MSG(pat.has_value(), sig.name);
        if (!pat.has_value()) {
            continue;
        }
        size_t i = 0u;
        while (i < pat->Size()) {
            if (pat->mask[i] == 0u) {
                size_t run = 0u;
                while (i < pat->Size() && pat->mask[i] == 0u) {
                    ++run;
                    ++i;
                }
                BW_EXPECT_MSG(run >= 4u && (run % 4u) == 0u,
                              std::string(sig.name) + ": wildcard run must mask full 4-byte addresses");
            } else {
                ++i;
            }
        }
    }
}

BW_TEST(Stage2WinmmExitSignaturesVerifySteamEnAndRuDepots) {
    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");

    if (en_bin.empty() && ru_bin.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping live TMSound.dll depot scan)\n");
        return;
    }

    if (!en_bin.empty()) {
        std::printf("    Scanning Steam EN TMSound.dll: %s\n", en_bin.c_str());
        VerifyWinmmDepotSignatures("EN", en_bin, true);
    }
    if (!ru_bin.empty()) {
        std::printf("    Scanning Steam RU TMSound.dll: %s\n", ru_bin.c_str());
        VerifyWinmmDepotSignatures("RU", ru_bin, false);
    }
}
