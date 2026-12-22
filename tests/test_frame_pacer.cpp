#include "test_harness.h"

#include "common/bw_aob.h"
#include "common/bw_settings.h"
#include "common/bw_signatures.h"
#include "hook/hook_manager.h"
#include "hook/patch_audio_focus.h"
#include "hook/patch_display_mode.h"
#include "hook/patch_fov.h"
#include "hook/patch_frame_pacer.h"
#include "hook/patch_vfs_profile.h"
#include "hook/patch_video_enum.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace {

bool ApproxEqual(double a, double b, double eps = 0.01) {
    return std::fabs(a - b) <= eps;
}

std::string GetEnvTrimmed(const char* name) {
    const char* val = std::getenv(name);
    if (!val) {
        return {};
    }
    std::string s(val);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t')) {
        ++start;
    }
    return s.substr(start);
}

bool ReadFileBytes(const std::filesystem::path& p, std::vector<uint8_t>& out) {
    std::ifstream in(p, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return false;
    }
    const std::streamoff sz = in.tellg();
    if (sz <= 0) {
        return false;
    }
    out.resize(static_cast<size_t>(sz));
    in.seekg(0, std::ios::beg);
    return static_cast<bool>(in.read(reinterpret_cast<char*>(out.data()), sz));
}

bool ContainsByteSequence(const uint8_t* haystack,
                          size_t haystack_len,
                          const uint8_t* needle,
                          size_t needle_len) {
    if (haystack == nullptr || needle == nullptr || needle_len == 0 || needle_len > haystack_len) {
        return false;
    }
    for (size_t i = 0; i + needle_len <= haystack_len; ++i) {
        if (std::memcmp(haystack + i, needle, needle_len) == 0) {
            return true;
        }
    }
    return false;
}

bool ExtractPe32RelocationRvas(const std::vector<uint8_t>& data, std::vector<uint32_t>& out_rvas) {
    out_rvas.clear();
    if (data.size() <= sizeof(IMAGE_DOS_HEADER)) {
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
    if (reloc_dir.VirtualAddress == 0 || reloc_dir.Size == 0) {
        return true;
    }
    const size_t sec_off =
        nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    const size_t num_sec = nt.FileHeader.NumberOfSections;
    if (sec_off + num_sec * sizeof(IMAGE_SECTION_HEADER) > data.size()) {
        return false;
    }
    size_t reloc_file_off = 0;
    bool found_sec = false;
    for (size_t i = 0; i < num_sec; ++i) {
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
        if (block.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || pos + block.SizeOfBlock > reloc_end) {
            break;
        }
        const size_t count = (block.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
        for (size_t k = 0; k < count; ++k) {
            uint16_t entry = 0;
            std::memcpy(&entry, data.data() + pos + sizeof(IMAGE_BASE_RELOCATION) + k * sizeof(uint16_t),
                        sizeof(entry));
            if ((entry >> 12) == IMAGE_REL_BASED_HIGHLOW) {
                out_rvas.push_back(block.VirtualAddress + (entry & 0x0FFFu));
            }
        }
        pos += block.SizeOfBlock;
    }
    return true;
}

bool Pe32ExportsSymbol(const std::vector<uint8_t>& buf, std::string_view symbol) {
    if (buf.size() <= sizeof(IMAGE_DOS_HEADER)) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
        return false;
    }
    const size_t nt_off = static_cast<size_t>(dos->e_lfanew);
    if (nt_off > buf.size() || sizeof(IMAGE_NT_HEADERS32) > buf.size() - nt_off) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf.data() + nt_off);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return false;
    }
    const size_t sec_off = nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) +
                           nt->FileHeader.SizeOfOptionalHeader;
    const uint16_t num_sec = nt->FileHeader.NumberOfSections;
    if (sec_off > buf.size() || num_sec > (buf.size() - sec_off) / sizeof(IMAGE_SECTION_HEADER)) {
        return false;
    }
    const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(buf.data() + sec_off);

    auto rva_to_off = [&](uint32_t rva, size_t& out_off) -> bool {
        if (rva < nt->OptionalHeader.SizeOfHeaders && rva < buf.size()) {
            out_off = rva;
            return true;
        }
        for (uint16_t i = 0; i < num_sec; ++i) {
            const uint32_t span = std::max(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
            if (span == 0) {
                continue;
            }
            if (rva >= secs[i].VirtualAddress && (rva - secs[i].VirtualAddress) < span) {
                const uint32_t delta = rva - secs[i].VirtualAddress;
                if (delta >= secs[i].SizeOfRawData) {
                    return false;
                }
                const size_t off = static_cast<size_t>(secs[i].PointerToRawData) + delta;
                if (off >= buf.size()) {
                    return false;
                }
                out_off = off;
                return true;
            }
        }
        return false;
    };

    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
        return false;
    }
    const auto& exp_entry = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_entry.VirtualAddress == 0 || exp_entry.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) {
        return false;
    }
    size_t exp_off = 0;
    if (!rva_to_off(exp_entry.VirtualAddress, exp_off) ||
        sizeof(IMAGE_EXPORT_DIRECTORY) > buf.size() - exp_off) {
        return false;
    }
    const auto* exp_dir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(buf.data() + exp_off);
    size_t names_off = 0;
    if (exp_dir->NumberOfNames == 0 || !rva_to_off(exp_dir->AddressOfNames, names_off)) {
        return false;
    }
    if (exp_dir->NumberOfNames > (buf.size() - names_off) / sizeof(uint32_t)) {
        return false;
    }
    const auto* name_rvas = reinterpret_cast<const uint32_t*>(buf.data() + names_off);
    for (uint32_t i = 0; i < exp_dir->NumberOfNames; ++i) {
        size_t str_off = 0;
        if (!rva_to_off(name_rvas[i], str_off)) {
            continue;
        }
        const char* start = reinterpret_cast<const char*>(buf.data() + str_off);
        const void* nul = std::memchr(start, '\0', buf.size() - str_off);
        if (!nul) {
            continue;
        }
        const size_t len = static_cast<size_t>(static_cast<const char*>(nul) - start);
        if (std::string_view(start, len) == symbol) {
            return true;
        }
    }
    return false;
}

const bw::HookSignature* FindStage1Sig(std::string_view name) {
    for (const auto& sig : bw::kStage1Signatures) {
        if (name == sig.name) {
            return &sig;
        }
    }
    return nullptr;
}

struct FakePacerEnv {
    int64_t qpc_freq = 10000000; // 10 MHz (10 ticks per microsecond)
    int64_t qpc_now = 100000000;
    int64_t sleep_overshoot_ticks = 0;
    int64_t spin_step_ticks = 100; // 10 us per spin iteration
    bool qpc_frozen = false;

    // Decoupled Sys_GetTime mode for testing delayed ticks & stalls independently of QPC.
    bool decoupled_sys_time = false;
    uint32_t sys_time_ms = 1000u;
    uint32_t sys_time_base_ms = 1000u;
    int64_t qpc_origin = 100000000;
    uint32_t sys_time_tick_after_polls = 0u;
    int64_t sys_time_tick_at_qpc = 0;
    uint32_t sys_time_tick_delta_ms = 1u;
    uint32_t sys_time_polls = 0u;
    bool sys_time_frozen = false;

    uint32_t quit_calls = 0u;

    static int64_t ReadQpc(void* user) noexcept {
        return static_cast<FakePacerEnv*>(user)->qpc_now;
    }

    static uint32_t ReadSysTimeMs(void* user) noexcept {
        auto* self = static_cast<FakePacerEnv*>(user);
        ++self->sys_time_polls;
        if (self->decoupled_sys_time) {
            if (!self->sys_time_frozen) {
                if (self->sys_time_tick_at_qpc > 0 && self->qpc_now >= self->sys_time_tick_at_qpc) {
                    self->sys_time_ms += self->sys_time_tick_delta_ms;
                    self->sys_time_tick_at_qpc = 0;
                } else if (self->sys_time_tick_after_polls > 0u &&
                           self->sys_time_polls >= self->sys_time_tick_after_polls) {
                    self->sys_time_ms += self->sys_time_tick_delta_ms;
                    self->sys_time_tick_after_polls = 0u;
                }
            }
            return self->sys_time_ms;
        }
        const int64_t elapsed_ticks = std::max<int64_t>(0, self->qpc_now - self->qpc_origin);
        const int64_t ticks_per_ms = std::max<int64_t>(1, self->qpc_freq / 1000);
        return self->sys_time_base_ms + static_cast<uint32_t>(elapsed_ticks / ticks_per_ms);
    }

    static void SleepMs(uint32_t ms, void* user) noexcept {
        auto* self = static_cast<FakePacerEnv*>(user);
        if (self->qpc_frozen) {
            return;
        }
        const int64_t ticks_per_ms = self->qpc_freq / 1000;
        self->qpc_now += static_cast<int64_t>(ms) * ticks_per_ms + self->sleep_overshoot_ticks;
    }

    static void SpinYield(void* user) noexcept {
        auto* self = static_cast<FakePacerEnv*>(user);
        if (self->qpc_frozen) {
            return;
        }
        self->qpc_now += self->spin_step_ticks;
    }

    static void RequestQuit(void* user) noexcept {
        auto* self = static_cast<FakePacerEnv*>(user);
        ++self->quit_calls;
    }

    bw::FramePacerClock MakeClock() noexcept {
        bw::FramePacerClock clk{};
        clk.qpc_freq = qpc_freq;
        clk.read_qpc = &ReadQpc;
        clk.read_sys_time_ms = &ReadSysTimeMs;
        clk.sleep_ms = &SleepMs;
        clk.spin_yield = &SpinYield;
        clk.request_quit = &RequestQuit;
        clk.user = this;
        return clk;
    }
};

} // namespace

BW_TEST(FramePacerFpsClampingAndIntervals) {
    // Clamping strictly honors [60, 240] matching bw::Settings.
    BW_EXPECT(bw::ClampFpsLimit(-100) == 60);
    BW_EXPECT(bw::ClampFpsLimit(0) == 60);
    BW_EXPECT(bw::ClampFpsLimit(30) == 60);
    BW_EXPECT(bw::ClampFpsLimit(59) == 60);
    BW_EXPECT(bw::ClampFpsLimit(60) == 60);
    BW_EXPECT(bw::ClampFpsLimit(90) == 90);
    BW_EXPECT(bw::ClampFpsLimit(120) == 120);
    BW_EXPECT(bw::ClampFpsLimit(144) == 144);
    BW_EXPECT(bw::ClampFpsLimit(165) == 165);
    BW_EXPECT(bw::ClampFpsLimit(240) == 240);
    BW_EXPECT(bw::ClampFpsLimit(241) == 240);
    BW_EXPECT(bw::ClampFpsLimit(9999) == 240);

    // Exact microsecond intervals for all 6 Stage 1 presets (60/90/120/144/165/240).
    BW_EXPECT(ApproxEqual(bw::ComputeFrameIntervalUs(60), 16666.667, 0.01));
    BW_EXPECT(ApproxEqual(bw::ComputeFrameIntervalUs(90), 11111.111, 0.01));
    BW_EXPECT(ApproxEqual(bw::ComputeFrameIntervalUs(120), 8333.333, 0.01));
    BW_EXPECT(ApproxEqual(bw::ComputeFrameIntervalUs(144), 6944.444, 0.01));
    BW_EXPECT(ApproxEqual(bw::ComputeFrameIntervalUs(165), 6060.606, 0.01));
    BW_EXPECT(ApproxEqual(bw::ComputeFrameIntervalUs(240), 4166.667, 0.01));

    // Exact QPC tick intervals at 10 MHz (modern Windows QPC).
    constexpr int64_t kFreq10MHz = 10000000;
    BW_EXPECT(bw::ComputeMinFloorTicks(kFreq10MHz) == 10000);
    BW_EXPECT(bw::ComputeMinFloorTicksMs(5u, kFreq10MHz) == 50000);
    BW_EXPECT(bw::ComputeFrameIntervalTicks(60, kFreq10MHz) == 166667);
    BW_EXPECT(bw::ComputeFrameIntervalTicks(90, kFreq10MHz) == 111111);
    BW_EXPECT(bw::ComputeFrameIntervalTicks(120, kFreq10MHz) == 83333);
    BW_EXPECT(bw::ComputeFrameIntervalTicks(144, kFreq10MHz) == 69444);
    BW_EXPECT(bw::ComputeFrameIntervalTicks(165, kFreq10MHz) == 60606);
    BW_EXPECT(bw::ComputeFrameIntervalTicks(240, kFreq10MHz) == 41667);

    // Verify QPC accuracy at ACPI 3.579545 MHz and high 1 GHz (no 64-bit overflow).
    constexpr int64_t kFreqAcpi = 3579545;
    constexpr int64_t kFreq1GHz = 1000000000;
    const std::array<int, 6> presets = {60, 90, 120, 144, 165, 240};
    for (int fps : presets) {
        const int64_t ticks_acpi = bw::ComputeFrameIntervalTicks(fps, kFreqAcpi);
        const double actual_fps_acpi = static_cast<double>(kFreqAcpi) / static_cast<double>(ticks_acpi);
        BW_EXPECT(ApproxEqual(actual_fps_acpi, static_cast<double>(fps), 0.05));
        BW_EXPECT(ticks_acpi >= bw::ComputeMinFloorTicks(kFreqAcpi));

        const int64_t ticks_1ghz = bw::ComputeFrameIntervalTicks(fps, kFreq1GHz);
        const double actual_fps_1ghz = static_cast<double>(kFreq1GHz) / static_cast<double>(ticks_1ghz);
        BW_EXPECT(ApproxEqual(actual_fps_1ghz, static_cast<double>(fps), 0.001));
        BW_EXPECT(ticks_1ghz >= bw::ComputeMinFloorTicks(kFreq1GHz));
    }

    // Invalid frequencies return 0 safely.
    BW_EXPECT(bw::ComputeMinFloorTicks(0) == 0);
    BW_EXPECT(bw::ComputeMinFloorTicks(-10) == 0);
    BW_EXPECT(bw::ComputeMinFloorTicksMs(0u, kFreq10MHz) == 0);
    BW_EXPECT(bw::ComputeFrameIntervalTicks(120, 0) == 0);
    BW_EXPECT(bw::ComputeFrameIntervalTicks(120, -1) == 0);
    BW_EXPECT(bw::MicrosecondsToQpcTicks(2000, 0) == 0);
    BW_EXPECT(bw::MicrosecondsToQpcTicks(-5, kFreq10MHz) == 0);
}

BW_TEST(FramePacerCoarseSleepAndSpinThreshold) {
    constexpr int64_t kFreq10MHz = 10000000;
    const int64_t spin_2ms = bw::ComputeSpinThresholdTicks(kFreq10MHz, 2000);
    BW_EXPECT(spin_2ms == 20000);
    BW_EXPECT(bw::ComputeSpinThresholdTicks(kFreq10MHz, 0) == 0);
    BW_EXPECT(bw::ComputeSpinThresholdTicks(kFreq10MHz, -500) == 0);
    BW_EXPECT(bw::ComputeSpinThresholdTicks(0, 2000) == 0);

    // Remaining <= spin_threshold (2.0 ms) must NEVER call Sleep() -> returns 0.
    BW_EXPECT(bw::ComputeCoarseSleepMs(0, kFreq10MHz, spin_2ms) == 0u);
    BW_EXPECT(bw::ComputeCoarseSleepMs(-5000, kFreq10MHz, spin_2ms) == 0u);
    BW_EXPECT(bw::ComputeCoarseSleepMs(10000, kFreq10MHz, spin_2ms) == 0u);
    BW_EXPECT(bw::ComputeCoarseSleepMs(20000, kFreq10MHz, spin_2ms) == 0u);

    // Remaining between 2.0 ms and 2.9999 ms has < 1 full ms of coarse budget -> returns 0.
    BW_EXPECT(bw::ComputeCoarseSleepMs(25000, kFreq10MHz, spin_2ms) == 0u);
    BW_EXPECT(bw::ComputeCoarseSleepMs(29999, kFreq10MHz, spin_2ms) == 0u);

    // Exactly 3.0 ms remaining (1.0 ms above 2.0 ms spin threshold) sleeps 1 ms.
    BW_EXPECT(bw::ComputeCoarseSleepMs(30000, kFreq10MHz, spin_2ms) == 1u);

    // Check coarse sleep values across all 6 FPS preset full-frame budgets (0 ms work):
    BW_EXPECT(bw::ComputeCoarseSleepMs(bw::ComputeFrameIntervalTicks(60, kFreq10MHz), kFreq10MHz, spin_2ms) == 14u);
    BW_EXPECT(bw::ComputeCoarseSleepMs(bw::ComputeFrameIntervalTicks(90, kFreq10MHz), kFreq10MHz, spin_2ms) == 9u);
    BW_EXPECT(bw::ComputeCoarseSleepMs(bw::ComputeFrameIntervalTicks(120, kFreq10MHz), kFreq10MHz, spin_2ms) == 6u);
    BW_EXPECT(bw::ComputeCoarseSleepMs(bw::ComputeFrameIntervalTicks(144, kFreq10MHz), kFreq10MHz, spin_2ms) == 4u);
    BW_EXPECT(bw::ComputeCoarseSleepMs(bw::ComputeFrameIntervalTicks(165, kFreq10MHz), kFreq10MHz, spin_2ms) == 4u);
    BW_EXPECT(bw::ComputeCoarseSleepMs(bw::ComputeFrameIntervalTicks(240, kFreq10MHz), kFreq10MHz, spin_2ms) == 2u);
}

BW_TEST(FramePacerHybridSleepThenSpinAccuracyAcrossPresets) {
    const std::array<int, 6> presets = {60, 90, 120, 144, 165, 240};
    for (int fps : presets) {
        FakePacerEnv env{};
        env.qpc_freq = 10000000;
        env.qpc_origin = 100000000;
        env.qpc_now = 100000000;
        env.sleep_overshoot_ticks = 5000; // Realistic +0.5 ms OS Sleep wakeup jitter
        env.spin_step_ticks = 100;        // 10 us spin granularity

        bw::HybridFramePacer pacer;
        bw::FramePacerConfig cfg{};
        cfg.fps_limit = fps;
        cfg.spin_threshold_us = 2000;
        pacer.Configure(cfg);

        const bw::FramePacerClock clk = env.MakeClock();

        const uint32_t frame0_start_ms = FakePacerEnv::ReadSysTimeMs(&env);
        env.qpc_now += 15000; // 1.5 ms render work
        const bw::FramePaceResult r0 = pacer.PaceFrame(clk, true, frame0_start_ms, 1.0f, false);
        BW_EXPECT(r0.anchor_reset);
        BW_EXPECT(!r0.paced_qpc);
        BW_EXPECT(!r0.clock_failed);
        BW_EXPECT(bw::HasSysTimeAdvancedAtLeast1Ms(r0.end_sys_time_ms, frame0_start_ms));

        const int64_t paced_start_qpc = r0.end_qpc;
        constexpr int kNumFrames = 60;
        uint32_t total_sleeps = 0u;
        uint32_t total_spins = 0u;

        for (int i = 0; i < kNumFrames; ++i) {
            const uint32_t engine_start_ms = FakePacerEnv::ReadSysTimeMs(&env);
            env.qpc_now += 10000; // 1.0 ms render work
            const bw::FramePaceResult r = pacer.PaceFrame(clk, true, engine_start_ms, 1.0f, false);
            BW_EXPECT(r.paced_qpc);
            BW_EXPECT(!r.anchor_reset);
            BW_EXPECT(!r.clock_failed);
            BW_EXPECT(!r.aborted);
            BW_EXPECT(r.end_qpc >= r.target_qpc);
            BW_EXPECT(bw::HasSysTimeAdvancedAtLeast1Ms(r.end_sys_time_ms, engine_start_ms));
            total_sleeps += r.sleep_calls;
            total_spins += r.qpc_spin_iters;
        }

        BW_EXPECT(total_sleeps >= static_cast<uint32_t>(kNumFrames));
        BW_EXPECT(total_spins > 0u);
        BW_EXPECT(env.quit_calls == 0u);

        const int64_t total_ticks = env.qpc_now - paced_start_qpc;
        const double measured_fps =
            (static_cast<double>(kNumFrames) * static_cast<double>(env.qpc_freq)) /
            static_cast<double>(total_ticks);
        BW_EXPECT(ApproxEqual(measured_fps, static_cast<double>(fps), static_cast<double>(fps) * 0.005));
    }
}

BW_TEST(FramePacerHitchRecoveryAvoidsBurstCatchUp) {
    FakePacerEnv env{};
    env.qpc_freq = 10000000;
    env.qpc_origin = 100000000;
    env.qpc_now = 100000000;
    env.spin_step_ticks = 100;

    bw::HybridFramePacer pacer;
    bw::FramePacerConfig cfg{};
    cfg.fps_limit = 120; // 8.333 ms
    pacer.Configure(cfg);
    const bw::FramePacerClock clk = env.MakeClock();

    uint32_t start_ms = FakePacerEnv::ReadSysTimeMs(&env);
    env.qpc_now += 20000;
    pacer.PaceFrame(clk, true, start_ms);

    // Frame 1: 40 ms stall -> resets anchor with 0 pacing wait.
    start_ms = FakePacerEnv::ReadSysTimeMs(&env);
    env.qpc_now += 400000;
    const bw::FramePaceResult r_hitch = pacer.PaceFrame(clk, true, start_ms);
    BW_EXPECT(r_hitch.anchor_reset);
    BW_EXPECT(!r_hitch.paced_qpc);
    BW_EXPECT(!r_hitch.clock_failed);
    BW_EXPECT(r_hitch.sleep_calls == 0u);
    BW_EXPECT(r_hitch.qpc_spin_iters == 0u);

    // Frame 2: fast 1 ms frame must still pace to full 8.333 ms (no burst catch-up).
    start_ms = FakePacerEnv::ReadSysTimeMs(&env);
    const int64_t before_f2 = env.qpc_now;
    env.qpc_now += 10000;
    const bw::FramePaceResult r_after = pacer.PaceFrame(clk, true, start_ms);
    BW_EXPECT(r_after.paced_qpc);
    BW_EXPECT(!r_after.anchor_reset);
    BW_EXPECT(!r_after.clock_failed);
    BW_EXPECT(r_after.end_qpc - before_f2 >= bw::ComputeFrameIntervalTicks(120, env.qpc_freq));
}

BW_TEST(FramePacerTimeFreezeSlowMoGuaranteesNonZeroGameDeltaAt240Fps) {
    // 1. Pure time-scale -> minimum real_dt_ms math matching TMShooter.dll 0x69040ed2 (_ftol truncation).
    BW_EXPECT(bw::ComputeMinRealDtMsForTimeScale(1.0f) == 1u);
    BW_EXPECT(bw::ComputeMinRealDtMsForTimeScale(2.0f) == 1u);
    BW_EXPECT(bw::ComputeMinRealDtMsForTimeScale(0.5f) == 2u);
    BW_EXPECT(bw::ComputeMinRealDtMsForTimeScale(0.2f) == 5u);
    BW_EXPECT(bw::ComputeMinRealDtMsForTimeScale(std::nextafter(0.2f, 0.0f)) == 6u);
    BW_EXPECT(bw::ComputeMinRealDtMsForTimeScale(0.1f) == 10u);
    BW_EXPECT(bw::ComputeMinRealDtMsForTimeScale(0.05f) == 20u);
    BW_EXPECT(bw::ComputeMinRealDtMsForTimeScale(0.01f) == bw::kMaxTimeScaleFloorMs);
    BW_EXPECT(bw::ComputeMinRealDtMsForTimeScale(0.0f) == 1u);
    BW_EXPECT(bw::ComputeMinRealDtMsForTimeScale(-0.5f) == 1u);
    BW_EXPECT(bw::ComputeMinRealDtMsForTimeScale(std::numeric_limits<float>::quiet_NaN()) == 1u);

    BW_EXPECT(bw::ComputeMinRealDtMsForTimeScale(0.8f, /*time_freeze_active=*/true) == 5u);
    BW_EXPECT(bw::ComputeMinRealDtMsForTimeScale(0.1f, /*time_freeze_active=*/true) == 10u);

    // 2. Regression test: 240 FPS (4.167 ms) + stock eg_timeFreezeScale = 0.2f.
    {
        FakePacerEnv env{};
        env.qpc_freq = 10000000;
        env.qpc_origin = 100000000;
        env.qpc_now = 100000000;
        env.sleep_overshoot_ticks = 3000;
        env.spin_step_ticks = 100;

        bw::HybridFramePacer pacer;
        bw::FramePacerConfig cfg{};
        cfg.fps_limit = 240;
        pacer.Configure(cfg);
        const bw::FramePacerClock clk = env.MakeClock();

        uint32_t engine_prev_ms = FakePacerEnv::ReadSysTimeMs(&env);
        env.qpc_now += 10000;
        const bw::FramePaceResult r0 = pacer.PaceFrame(clk, true, engine_prev_ms, 0.2f, true);
        BW_EXPECT(r0.required_sys_advance_ms == 5u);
        BW_EXPECT(!r0.clock_failed);
        const uint32_t dt0 = r0.end_sys_time_ms - engine_prev_ms;
        BW_EXPECT(dt0 >= 5u);
        BW_EXPECT(static_cast<uint32_t>(static_cast<float>(dt0) * 0.2f) >= 1u);

        for (int i = 0; i < 60; ++i) {
            engine_prev_ms = FakePacerEnv::ReadSysTimeMs(&env);
            env.qpc_now += 10000;
            const bw::FramePaceResult r = pacer.PaceFrame(clk, true, engine_prev_ms, 0.2f, true);
            BW_EXPECT(r.required_sys_advance_ms == 5u);
            BW_EXPECT(!r.clock_failed);
            const uint32_t real_dt_ms = r.end_sys_time_ms - engine_prev_ms;
            const uint32_t game_dt_ms = static_cast<uint32_t>(static_cast<float>(real_dt_ms) * 0.2f);
            BW_EXPECT(real_dt_ms >= 5u);
            BW_EXPECT(game_dt_ms >= 1u);
        }
    }

    // 3. TimeManager::Update post-hook invariant guard (EnforceNonZeroTimeManagerDeltas).
    {
        bw::TimeManagerTimeFieldsAbi fields{};
        fields.prev_game_ms = 12345u;
        fields.cur_game_ms = 12345u; // simulated 4 ms * 0.2f -> 0 truncation
        fields.game_dt_ms = 0u;
        fields.game_dt_sec = 0.0f;
        fields.prev_real_ms = 50000u;
        fields.cur_real_ms = 50004u;
        fields.real_dt_ms = 4u;
        fields.real_dt_sec = 0.004f;

        BW_EXPECT(bw::EnforceNonZeroTimeManagerDeltas(&fields));
        BW_EXPECT(fields.game_dt_ms == 1u);
        BW_EXPECT(fields.cur_game_ms == 12346u);
        BW_EXPECT(fields.cur_game_ms - fields.prev_game_ms == 1u);
        BW_EXPECT(ApproxEqual(fields.game_dt_sec, 0.001, 1e-6));
        BW_EXPECT(fields.real_dt_ms == 4u);
        BW_EXPECT(fields.cur_real_ms == 50004u);

        BW_EXPECT(!bw::EnforceNonZeroTimeManagerDeltas(&fields));

        bw::TimeManagerTimeFieldsAbi zero_both{};
        zero_both.prev_game_ms = 0xFFFFFFFFu;
        zero_both.cur_game_ms = 0xFFFFFFFFu;
        zero_both.prev_real_ms = 0xFFFFFFFFu;
        zero_both.cur_real_ms = 0xFFFFFFFFu;
        BW_EXPECT(bw::EnforceNonZeroTimeManagerDeltas(&zero_both));
        BW_EXPECT(zero_both.game_dt_ms == 1u);
        BW_EXPECT(zero_both.cur_game_ms == 0x00000000u);
        BW_EXPECT(zero_both.real_dt_ms == 1u);
        BW_EXPECT(zero_both.cur_real_ms == 0x00000000u);
        BW_EXPECT(!bw::EnforceNonZeroTimeManagerDeltas(nullptr));
    }
}

BW_TEST(FramePacerSysTimeFloorWaitsForDelayedTickAndFailsControlledOnDeadClocks) {
    // 1. Direct wrap-safe helper checks (including uint32 rollover).
    BW_EXPECT(!bw::HasSysTimeAdvancedAtLeast1Ms(100u, 100u));
    BW_EXPECT(bw::HasSysTimeAdvancedAtLeast1Ms(101u, 100u));
    BW_EXPECT(bw::HasSysTimeAdvancedAtLeast1Ms(116u, 100u));
    BW_EXPECT(!bw::HasSysTimeAdvancedAtLeast1Ms(0xFFFFFFFFu, 0xFFFFFFFFu));
    BW_EXPECT(bw::HasSysTimeAdvancedAtLeast1Ms(0x00000000u, 0xFFFFFFFFu));
    BW_EXPECT(bw::HasSysTimeAdvancedAtLeastMs(0x00000002u, 0xFFFFFFFDu, 5u));
    BW_EXPECT(!bw::HasSysTimeAdvancedAtLeastMs(0x00000001u, 0xFFFFFFFDu, 5u));
    BW_EXPECT(!bw::HasSysTimeAdvancedAtLeast1Ms(99u, 100u));

    // 2. Fail-closed TMRtl!Sys_GetTime resolver (never substitutes timeGetTime).
    BW_EXPECT(bw::ResolveEngineSysGetTime(nullptr) == nullptr);
    BW_EXPECT(bw::ResolveEngineSysGetTime(GetModuleHandleW(L"kernel32.dll")) == nullptr);

    // 3. Delayed tick regression test (27 ms delay — exceeds spin threshold & old 26 ms timeout!):
    //    Sys_GetTime() does NOT tick until 27 ms of QPC time has elapsed.
    //    PaceFrame MUST wait cleanly (spin -> Sleep(1)) until the ACTUAL tick occurs,
    //    NEVER completing normally with unchanged end_sys_time_ms!
    {
        FakePacerEnv env{};
        env.qpc_freq = 10000000;
        env.qpc_now = 100000000;
        env.spin_step_ticks = 1000; // 0.1 ms per spin
        env.decoupled_sys_time = true;
        env.sys_time_ms = 5000u;
        env.sys_time_tick_at_qpc = env.qpc_now + 270000; // 27.0 ms delayed tick!
        env.sys_time_tick_delta_ms = 1u;

        bw::HybridFramePacer pacer;
        bw::FramePacerConfig cfg{};
        cfg.fps_limit = 240;
        pacer.Configure(cfg);
        const bw::FramePacerClock clk = env.MakeClock();

        const bw::FramePaceResult r0 = pacer.PaceFrame(clk, true, 5000u);
        BW_EXPECT(r0.floor_enforced);
        BW_EXPECT(!r0.clock_failed);
        BW_EXPECT(!r0.aborted);
        BW_EXPECT(r0.floor_spin_iters > 0u);
        BW_EXPECT(r0.floor_sleep_calls >= 24u); // Yielded via Sleep(1) after 2 ms spin window
        BW_EXPECT(r0.end_sys_time_ms == 5001u);
        BW_EXPECT(bw::HasSysTimeAdvancedAtLeast1Ms(r0.end_sys_time_ms, 5000u));
        BW_EXPECT(env.quit_calls == 0u);

        // Consecutive frame with a 40 ms delayed tick: MUST still wait until Sys_GetTime() reaches 5002!
        env.qpc_now += 50000; // QPC already past 240 FPS interval
        env.sys_time_tick_at_qpc = env.qpc_now + 400000; // +40.0 ms delay
        const bw::FramePaceResult r1 = pacer.PaceFrame(clk, true, 5001u);
        BW_EXPECT(r1.floor_enforced);
        BW_EXPECT(!r1.clock_failed);
        BW_EXPECT(!r1.aborted);
        BW_EXPECT(r1.floor_sleep_calls >= 37u);
        BW_EXPECT(r1.end_sys_time_ms == 5002u);
        BW_EXPECT(r1.end_sys_time_ms != r0.end_sys_time_ms);
        BW_EXPECT(env.quit_calls == 0u);
    }

    // 4. Fallback floor when has_engine_last_ms == false + uint32 rollover 0xFFFFFFFF -> 0.
    {
        FakePacerEnv env{};
        env.qpc_freq = 10000000;
        env.qpc_now = 100000000;
        env.spin_step_ticks = 1000;
        env.decoupled_sys_time = true;
        env.sys_time_ms = 0xFFFFFFFFu;
        env.sys_time_tick_delta_ms = 1u;

        bw::HybridFramePacer pacer;
        pacer.Configure(bw::FramePacerConfig{});
        const bw::FramePacerClock clk = env.MakeClock();

        const bw::FramePaceResult r0 = pacer.PaceFrame(clk, false, 0u);
        BW_EXPECT(!r0.floor_enforced);
        BW_EXPECT(!r0.clock_failed);
        BW_EXPECT(r0.end_sys_time_ms == 0xFFFFFFFFu);

        env.qpc_now += 100000;
        env.sys_time_polls = 0u;
        env.sys_time_tick_after_polls = 3u;
        const bw::FramePaceResult r1 = pacer.PaceFrame(clk, false, 0u);
        BW_EXPECT(r1.floor_enforced);
        BW_EXPECT(!r1.clock_failed);
        BW_EXPECT(r1.end_sys_time_ms == 0x00000000u);
        BW_EXPECT(bw::HasSysTimeAdvancedAtLeast1Ms(r1.end_sys_time_ms, 0xFFFFFFFFu));
    }

    // 5. Catastrophic failure A: BOTH QPC AND Sys_GetTime() completely frozen (exact non-blocking case!).
    //    Must NOT hang in Phase 2 QPC spin or Phase 3 floor wait; MUST fail with clock_failed == true
    //    and invoke controlled Quit (request_quit), never completing as a normal frame!
    {
        FakePacerEnv env{};
        env.qpc_freq = 10000000;
        env.qpc_origin = 100000000;
        env.qpc_now = 100000000;
        env.spin_step_ticks = 1000;

        bw::HybridFramePacer pacer;
        bw::FramePacerConfig cfg{};
        cfg.fps_limit = 120;
        cfg.max_frozen_qpc_spin_polls = 20u;
        cfg.max_frozen_clock_sleep_polls = 5u;
        pacer.Configure(cfg);
        const bw::FramePacerClock clk = env.MakeClock();

        // Anchor frame 0 normally so Frame 1 enters Phase 2 (QPC spin)!
        env.qpc_now += 20000;
        const bw::FramePaceResult r0 = pacer.PaceFrame(clk, true, 1000u);
        BW_EXPECT(!r0.clock_failed);

        // Now freeze BOTH QPC and Sys_GetTime() mid-run!
        env.qpc_frozen = true;
        env.decoupled_sys_time = true;
        env.sys_time_ms = r0.end_sys_time_ms;
        env.sys_time_frozen = true;

        const bw::FramePaceResult r_dead = pacer.PaceFrame(clk, true, r0.end_sys_time_ms);
        BW_EXPECT(r_dead.clock_failed);
        BW_EXPECT(env.quit_calls == 1u);
    }

    // 6. Catastrophic failure B: QPC advances, Sys_GetTime() permanently frozen past catastrophic_stall_ms.
    //    Must NOT complete as a normal frame: sets clock_failed == true, invokes controlled Quit,
    //    and ApplyStalledSysTimeGuard keeps any final teardown frame safe against dt == 0.
    {
        FakePacerEnv env{};
        env.qpc_freq = 10000000;
        env.qpc_now = 100000000;
        env.spin_step_ticks = 10000; // 1 ms per spin
        env.decoupled_sys_time = true;
        env.sys_time_ms = 777u;
        env.sys_time_frozen = true;

        std::vector<uint8_t> fake_tm(0x500u, 0u);
        *reinterpret_cast<uint32_t*>(fake_tm.data() + bw::kTimeManagerLastFrameMsOffset) = 777u;
        *reinterpret_cast<uint32_t*>(fake_tm.data() + bw::kTimeManagerPrevSysTimeMsOffset) = 777u;
        *reinterpret_cast<float*>(fake_tm.data() + bw::kTimeManagerTimeScaleOffset) = 0.2f;

        bw::HybridFramePacer pacer;
        bw::FramePacerConfig cfg{};
        cfg.fps_limit = 240;
        cfg.catastrophic_stall_ms = 120; // Fast test bound
        pacer.Configure(cfg);
        const bw::FramePacerClock clk = env.MakeClock();

        const bw::FramePaceResult r = pacer.PaceFrame(clk, true, 777u, 0.2f, true);
        BW_EXPECT(r.floor_enforced);
        BW_EXPECT(r.clock_failed);
        BW_EXPECT(env.quit_calls == 1u);
        BW_EXPECT(r.required_sys_advance_ms == 5u);

        // Apply teardown safety guard so final exit tick still produces non-zero physics delta:
        BW_EXPECT(bw::ApplyStalledSysTimeGuard(fake_tm.data(), r.end_sys_time_ms, r.required_sys_advance_ms));
        const uint32_t patched_prev =
            *reinterpret_cast<const uint32_t*>(fake_tm.data() + bw::kTimeManagerPrevSysTimeMsOffset);
        BW_EXPECT(patched_prev == 772u);
        const uint32_t next_real_dt = env.sys_time_ms - patched_prev;
        const uint32_t next_game_dt = static_cast<uint32_t>(static_cast<float>(next_real_dt) * 0.2f);
        BW_EXPECT(next_real_dt == 5u);
        BW_EXPECT(next_game_dt == 1u);

        BW_EXPECT(!bw::ApplyStalledSysTimeGuard(fake_tm.data(), env.sys_time_ms, r.required_sys_advance_ms));
        BW_EXPECT(!bw::ApplyStalledSysTimeGuard(nullptr, 777u, 1u));
    }
}

BW_TEST(FramePacerDualDepotSignatureAndAbiParity) {
    const bw::HookSignature* sig_limiter = FindStage1Sig("QPC_FrameLimiter");
    BW_EXPECT(sig_limiter != nullptr);
    if (sig_limiter == nullptr) {
        return;
    }
    BW_EXPECT(std::string_view(sig_limiter->module_name) == "TMShooter.dll");
    BW_EXPECT(sig_limiter->expected_en_va == 0x69040580u);
    BW_EXPECT(sig_limiter->expected_ru_va == 0x69040580u);

    const auto pat_limiter = bw::AoBPattern::Parse(sig_limiter->pattern);
    const auto pat_update = bw::AoBPattern::Parse(bw::kSigTimeManagerUpdate.pattern);
    BW_EXPECT(pat_limiter.has_value());
    BW_EXPECT(pat_update.has_value());
    if (!pat_limiter.has_value() || !pat_update.has_value()) {
        return;
    }

    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");
    if (en_bin.empty() && ru_bin.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping TMShooter/TMRtl depot parity check)\n");
        return;
    }

    static constexpr uint8_t kMaxFpsZeroSkip[] = {0x85, 0xC0, 0x74, 0x65};
    static constexpr uint8_t kSubLastFrameMs[] = {0x2B, 0x83, 0xD0, 0x04, 0x00, 0x00};
    static constexpr uint8_t kRet8[] = {0xC2, 0x08, 0x00};

    static constexpr uint8_t kMovPrevSysMs[] = {0x8B, 0x96, 0xD4, 0x04, 0x00, 0x00};
    static constexpr uint8_t kCallIsPaused[] = {0xFF, 0x52, 0x10};
    static constexpr uint8_t kFmulTimeScale[] = {0xD8, 0x8E, 0xDC, 0x04, 0x00, 0x00};

    auto verify_no_unmasked_relocs = [](const char* label,
                                        const char* sig_name,
                                        const bw::AoBPattern& pat,
                                        uint32_t match_rva,
                                        const std::vector<uint32_t>& reloc_rvas) {
        const uint32_t match_end = match_rva + static_cast<uint32_t>(pat.Size());
        for (uint32_t reloc_rva : reloc_rvas) {
            const uint32_t reloc_end = reloc_rva + 4u;
            if (reloc_end <= match_rva || reloc_rva >= match_end) {
                continue;
            }
            const uint32_t ov_start = std::max(match_rva, reloc_rva);
            const uint32_t ov_end = std::min(match_end, reloc_end);
            for (uint32_t r = ov_start; r < ov_end; ++r) {
                const size_t idx = static_cast<size_t>(r - match_rva);
                BW_EXPECT_MSG(pat.mask[idx] == 0,
                              std::string(label) + " " + sig_name + ": unmasked PE relocation byte");
            }
        }
    };

    auto verify_depot = [&](const char* label,
                            const std::string& bin_dir,
                            uint32_t expected_limiter_va,
                            uint32_t expected_update_va) {
        if (bin_dir.empty()) {
            return;
        }
        const std::filesystem::path shooter_path = std::filesystem::path(bin_dir) / sig_limiter->module_name;
        std::vector<uint8_t> shooter_bytes;
        BW_EXPECT_MSG(ReadFileBytes(shooter_path, shooter_bytes),
                      std::string(label) + ": failed to read TMShooter.dll");
        if (!shooter_bytes.empty()) {
            std::vector<uint32_t> relocs;
            BW_EXPECT_MSG(ExtractPe32RelocationRvas(shooter_bytes, relocs),
                          std::string(label) + ": failed to extract TMShooter.dll .reloc");

            // 1. QPC_FrameLimiter (0x69040580)
            const auto scan_lim = bw::ScanPeFileBytes(shooter_bytes.data(), shooter_bytes.size(), *pat_limiter);
            BW_EXPECT_MSG(scan_lim.ok && scan_lim.matches.size() == 1,
                          std::string(label) + ": QPC_FrameLimiter must match uniquely");
            if (scan_lim.ok && scan_lim.matches.size() == 1) {
                BW_EXPECT_MSG(scan_lim.matches[0].preferred_va == expected_limiter_va,
                              std::string(label) + ": unexpected VA for QPC_FrameLimiter");
                verify_no_unmasked_relocs(label, "QPC_FrameLimiter", *pat_limiter, scan_lim.matches[0].rva, relocs);

                const size_t fn_off = scan_lim.matches[0].file_offset;
                constexpr size_t kFuncWindow = 0x150u;
                BW_EXPECT(fn_off + kFuncWindow <= shooter_bytes.size());
                if (fn_off + kFuncWindow <= shooter_bytes.size()) {
                    const uint8_t* fn_bytes = shooter_bytes.data() + fn_off;
                    BW_EXPECT_MSG(ContainsByteSequence(fn_bytes, kFuncWindow, kMaxFpsZeroSkip, sizeof(kMaxFpsZeroSkip)),
                                  std::string(label) + ": missing max_fps == 0 bypass branch");
                    BW_EXPECT_MSG(ContainsByteSequence(fn_bytes, kFuncWindow, kSubLastFrameMs, sizeof(kSubLastFrameMs)),
                                  std::string(label) + ": missing SUB EAX, [EBX+0x4D0] offset invariant");
                    BW_EXPECT_MSG(ContainsByteSequence(fn_bytes + 0x130u, 0x20u, kRet8, sizeof(kRet8)),
                                  std::string(label) + ": missing RET 0x08 (__thiscall 2-arg ABI)");
                }
            }

            // 2. QPC_TimeManagerUpdate (0x69040e40)
            const auto scan_upd = bw::ScanPeFileBytes(shooter_bytes.data(), shooter_bytes.size(), *pat_update);
            BW_EXPECT_MSG(scan_upd.ok && scan_upd.matches.size() == 1,
                          std::string(label) + ": QPC_TimeManagerUpdate must match uniquely");
            if (scan_upd.ok && scan_upd.matches.size() == 1) {
                BW_EXPECT_MSG(scan_upd.matches[0].preferred_va == expected_update_va,
                              std::string(label) + ": unexpected VA for QPC_TimeManagerUpdate");
                verify_no_unmasked_relocs(label, "QPC_TimeManagerUpdate", *pat_update, scan_upd.matches[0].rva, relocs);

                const size_t fn_off = scan_upd.matches[0].file_offset;
                constexpr size_t kUpdateWindow = 0x100u;
                BW_EXPECT(fn_off + kUpdateWindow <= shooter_bytes.size());
                if (fn_off + kUpdateWindow <= shooter_bytes.size()) {
                    const uint8_t* fn_bytes = shooter_bytes.data() + fn_off;
                    BW_EXPECT_MSG(ContainsByteSequence(fn_bytes, kUpdateWindow, kMovPrevSysMs, sizeof(kMovPrevSysMs)),
                                  std::string(label) + ": missing MOV EDX, [ESI+0x4D4] offset invariant");
                    BW_EXPECT_MSG(ContainsByteSequence(fn_bytes, kUpdateWindow, kCallIsPaused, sizeof(kCallIsPaused)),
                                  std::string(label) + ": missing CALL [EDX+0x10] (IsPaused) invariant");
                    BW_EXPECT_MSG(ContainsByteSequence(fn_bytes, kUpdateWindow, kFmulTimeScale, sizeof(kFmulTimeScale)),
                                  std::string(label) + ": missing FMUL [ESI+0x4DC] (m_timeScale) invariant");
                    BW_EXPECT_MSG(fn_bytes[0xFAu] == 0xC3u,
                                  std::string(label) + ": missing RET (__thiscall 0-arg ABI) at Update+0xFA");
                }
            }
        }

        // Verify TMRtl.dll exports Sys_GetTime and ApplicationData Quit controls identically on EN and RU.
        const std::filesystem::path rtl_path = std::filesystem::path(bin_dir) / "TMRtl.dll";
        std::vector<uint8_t> rtl_bytes;
        BW_EXPECT_MSG(ReadFileBytes(rtl_path, rtl_bytes),
                      std::string(label) + ": failed to read TMRtl.dll");
        if (!rtl_bytes.empty()) {
            BW_EXPECT_MSG(Pe32ExportsSymbol(rtl_bytes, bw::kExportSysGetTime),
                          std::string(label) + ": TMRtl.dll missing Sys_GetTime export");
            BW_EXPECT_MSG(Pe32ExportsSymbol(rtl_bytes, bw::kExportAppDataGetInstance),
                          std::string(label) + ": TMRtl.dll missing ApplicationData::GetInstance export");
            BW_EXPECT_MSG(Pe32ExportsSymbol(rtl_bytes, bw::kExportAppDataQuit),
                          std::string(label) + ": TMRtl.dll missing ApplicationData::Quit export");
            BW_EXPECT_MSG(Pe32ExportsSymbol(rtl_bytes, bw::kExportAppDataIsQuitSignaled),
                          std::string(label) + ": TMRtl.dll missing ApplicationData::IsQuitSignaled export");
        }
    };

    verify_depot("EN", en_bin, sig_limiter->expected_en_va, bw::kSigTimeManagerUpdate.expected_en_va);
    verify_depot("RU", ru_bin, sig_limiter->expected_ru_va, bw::kSigTimeManagerUpdate.expected_ru_va);
}

BW_TEST(FramePacerCoRegistersWithStage1PatchesBeforeInitialize) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(bw::RegisterVfsProfilePatch(hooks));
    BW_EXPECT(bw::RegisterVideoEnumPatch(hooks));
    BW_EXPECT(bw::RegisterDisplayModePatch(hooks));
    BW_EXPECT(bw::RegisterAudioFocusPatch(hooks));
    BW_EXPECT(bw::RegisterFovPatch(hooks));
    BW_EXPECT(bw::RegisterFramePacerPatch(hooks));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Edition;
    ctx.settings.display = bw::DisplayMode::Borderless;
    ctx.settings.resolution_width = 1920;
    ctx.settings.resolution_height = 1080;
    ctx.settings.fps_limit = 144;

    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsInitialized());
    BW_EXPECT(!hooks.HasRequiredPatchFailed());
    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
}
