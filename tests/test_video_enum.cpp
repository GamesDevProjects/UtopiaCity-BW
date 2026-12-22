#include "test_harness.h"

#include "common/bw_aob.h"
#include "common/bw_signatures.h"
#include "hook/hook_manager.h"
#include "hook/patch_video_enum.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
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

bool PeFileExportsSymbol(const std::filesystem::path& pe_path, std::string_view symbol_name) {
    std::vector<uint8_t> buf;
    if (!ReadFileBytes(pe_path, buf) || buf.size() < sizeof(IMAGE_DOS_HEADER)) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) {
        return false;
    }
    const size_t nt_off = static_cast<size_t>(dos->e_lfanew);
    if (nt_off + sizeof(IMAGE_NT_HEADERS32) > buf.size()) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf.data() + nt_off);
    const size_t sec_off = nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) +
                           nt->FileHeader.SizeOfOptionalHeader;
    const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(buf.data() + sec_off);

    auto rva_to_off = [&](uint32_t rva, size_t& out) -> bool {
        if (rva < nt->OptionalHeader.SizeOfHeaders && rva < buf.size()) {
            out = rva;
            return true;
        }
        for (uint16_t i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            const uint32_t span = std::max(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
            if (rva >= secs[i].VirtualAddress && (rva - secs[i].VirtualAddress) < span) {
                const uint32_t delta = rva - secs[i].VirtualAddress;
                if (delta < secs[i].SizeOfRawData &&
                    static_cast<size_t>(secs[i].PointerToRawData) + delta < buf.size()) {
                    out = static_cast<size_t>(secs[i].PointerToRawData) + delta;
                    return true;
                }
            }
        }
        return false;
    };

    const auto& exp_entry = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    size_t exp_off = 0;
    if (exp_entry.VirtualAddress == 0 || !rva_to_off(exp_entry.VirtualAddress, exp_off)) {
        return false;
    }
    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(buf.data() + exp_off);
    size_t names_off = 0;
    if (!rva_to_off(exp->AddressOfNames, names_off)) {
        return false;
    }
    const auto* name_rvas = reinterpret_cast<const uint32_t*>(buf.data() + names_off);
    for (uint32_t i = 0; i < exp->NumberOfNames; ++i) {
        size_t s_off = 0;
        if (!rva_to_off(name_rvas[i], s_off)) {
            continue;
        }
        const char* s = reinterpret_cast<const char*>(buf.data() + s_off);
        const void* nul = std::memchr(s, '\0', buf.size() - s_off);
        if (nul && std::string_view(s, static_cast<size_t>(static_cast<const char*>(nul) - s)) ==
                       symbol_name) {
            return true;
        }
    }
    return false;
}

const bw::HookSignature* FindSig(std::string_view name) {
    for (const auto& s : bw::kStage1Signatures) {
        if (name == s.name) {
            return &s;
        }
    }
    return nullptr;
}

void VerifyDepotVideoEnumBinaries(const char* label,
                                  const std::filesystem::path& bin_dir,
                                  bool is_en) {
    // 1. TMRtl.dll exports TMBBVar::Set(int) used to raise gil_settingsWidthLimit/HeightLimit.
    BW_EXPECT_MSG(PeFileExportsSymbol(bin_dir / "TMRtl.dll", bw::kExportTmBBVarSetInt),
                  std::string(label) + ": missing TMRtl TMBBVar::Set(int)");

    // 2. TMD3DGil.dll: verify VF01_ModeEnum and VF01_ModeLimit unique hits + internal decoders.
    const std::filesystem::path gil_path = bin_dir / "TMD3DGil.dll";
    std::vector<uint8_t> gil_bytes;
    BW_EXPECT_MSG(ReadFileBytes(gil_path, gil_bytes), std::string(label) + ": failed to read TMD3DGil.dll");
    if (!gil_bytes.empty()) {
        const auto* sig_enum = FindSig("VF01_ModeEnum");
        const auto* sig_limit = FindSig("VF01_ModeLimit");
        BW_EXPECT(sig_enum != nullptr && sig_limit != nullptr);

        if (sig_enum != nullptr) {
            const auto pat = bw::AoBPattern::Parse(sig_enum->pattern);
            BW_EXPECT(pat.has_value());
            if (pat.has_value()) {
                const auto res = bw::ScanPeFileBytes(gil_bytes.data(), gil_bytes.size(), *pat);
                BW_EXPECT_MSG(res.ok && res.matches.size() == 1,
                              std::string(label) + ": VF01_ModeEnum must match once");
                if (res.ok && res.matches.size() == 1) {
                    const uint32_t expected_va = is_en ? sig_enum->expected_en_va : sig_enum->expected_ru_va;
                    BW_EXPECT(res.matches[0].preferred_va == expected_va);

                    const size_t foff = res.matches[0].file_offset;
                    const size_t avail = std::min<size_t>(0x160u, gil_bytes.size() - foff);
                    const auto insert_va = bw::DecodeModeEnumVectorInsertTarget(
                        gil_bytes.data() + foff, avail, res.matches[0].preferred_va);
                    const uintptr_t expected_insert = is_en ? 0x61007b20u : 0x61095610u;
                    BW_EXPECT(insert_va.has_value() && *insert_va == expected_insert);
                }
            }
        }

        if (sig_limit != nullptr) {
            const auto pat = bw::AoBPattern::Parse(sig_limit->pattern);
            BW_EXPECT(pat.has_value());
            if (pat.has_value()) {
                const auto res = bw::ScanPeFileBytes(gil_bytes.data(), gil_bytes.size(), *pat);
                BW_EXPECT_MSG(res.ok && res.matches.size() == 1,
                              std::string(label) + ": VF01_ModeLimit must match once");
                if (res.ok && res.matches.size() == 1) {
                    const uint32_t expected_va = is_en ? sig_limit->expected_en_va : sig_limit->expected_ru_va;
                    BW_EXPECT(res.matches[0].preferred_va == expected_va);

                    const size_t foff = res.matches[0].file_offset;
                    const size_t avail = std::min<size_t>(0x320u, gil_bytes.size() - foff);
                    uintptr_t w_va = 0;
                    uintptr_t h_va = 0;
                    const bool ok = bw::DecodeModeLimitCVarAddresses(
                        gil_bytes.data() + foff, avail, w_va, h_va);
                    BW_EXPECT(ok);
                    const uintptr_t expected_w = is_en ? 0x6126f870u : 0x61270930u;
                    const uintptr_t expected_h = is_en ? 0x6126f884u : 0x61270944u;
                    BW_EXPECT(w_va == expected_w);
                    BW_EXPECT(h_va == expected_h);
                }
            }
        }
    }

    // 3. TMUtopia.dll: verify SetCurrentResolution body AoB, entry prologue, and GetRenderer decoder.
    const std::filesystem::path utopia_path = bin_dir / "TMUtopia.dll";
    std::vector<uint8_t> utopia_bytes;
    BW_EXPECT_MSG(ReadFileBytes(utopia_path, utopia_bytes),
                  std::string(label) + ": failed to read TMUtopia.dll");
    if (!utopia_bytes.empty()) {
        const auto pat = bw::AoBPattern::Parse(bw::kSigSetCurrentResolutionBody.pattern);
        BW_EXPECT(pat.has_value());
        if (pat.has_value()) {
            const auto res = bw::ScanPeFileBytes(utopia_bytes.data(), utopia_bytes.size(), *pat);
            BW_EXPECT_MSG(res.ok && res.matches.size() == 1,
                          std::string(label) + ": VF01_SetCurrentResolutionBody must match once");
            if (res.ok && res.matches.size() == 1) {
                const uint32_t expected_body = is_en ? bw::kSigSetCurrentResolutionBody.expected_en_va
                                                     : bw::kSigSetCurrentResolutionBody.expected_ru_va;
                BW_EXPECT(res.matches[0].preferred_va == expected_body);

                const size_t body_foff = res.matches[0].file_offset;
                BW_EXPECT(body_foff >= bw::kSetCurrentResolutionBodyOffset);
                if (body_foff >= bw::kSetCurrentResolutionBodyOffset) {
                    const size_t entry_foff = body_foff - bw::kSetCurrentResolutionBodyOffset;
                    const uint32_t entry_va =
                        res.matches[0].preferred_va - static_cast<uint32_t>(bw::kSetCurrentResolutionBodyOffset);
                    const uint32_t expected_entry = is_en ? 0x6885d590u : 0x6885d560u;
                    BW_EXPECT(entry_va == expected_entry);
                    BW_EXPECT(utopia_bytes[entry_foff] == 0x6Au &&
                              utopia_bytes[entry_foff + 1] == 0xFFu &&
                              utopia_bytes[entry_foff + 2] == 0x68u);

                    const auto get_renderer = bw::DecodeSetCurrentResolutionGetRenderer(
                        utopia_bytes.data() + entry_foff,
                        bw::kSetCurrentResolutionBodyOffset,
                        entry_va);
                    const uintptr_t expected_get_renderer = is_en ? 0x688048d6u : 0x6882f260u;
                    BW_EXPECT(get_renderer.has_value() && *get_renderer == expected_get_renderer);
                }
            }
        }
    }
}

} // namespace

BW_TEST(VideoEnumDeduplicatesAndKeepsMaxRefreshRate) {
    // Reproduces the exact Windows 10/11 bug in FUN_610b5c00: duplicate and descending
    // refresh rates for the same (width, height, format) previously caused duplicate entries.
    const std::vector<bw::RawDisplayMode> raw = {
        {1920, 1080, 144, bw::kD3dFmtX8R8G8B8},
        {1920, 1080, 120, bw::kD3dFmtX8R8G8B8},
        {1920, 1080, 60,  bw::kD3dFmtX8R8G8B8},
        {1920, 1080, 60,  bw::kD3dFmtX8R8G8B8},
        {1920, 1080, 59,  bw::kD3dFmtX8R8G8B8},
        {1920, 1080, 165, bw::kD3dFmtX8R8G8B8},
        {1920, 1080, 144, bw::kD3dFmtX8R8G8B8},
        {1920, 1080, 0,   bw::kD3dFmtX8R8G8B8},
        // Same resolution in 16-bit is a distinct (width, height, format) tuple.
        {1920, 1080, 75,  bw::kD3dFmtR5G6B5},
        {1920, 1080, 60,  bw::kD3dFmtR5G6B5},
        // Sub-640x480 modes must be filtered out just like stock TMD3DGil.
        {320,  240,  60,  bw::kD3dFmtX8R8G8B8},
        {640,  400,  60,  bw::kD3dFmtX8R8G8B8},
        // Zero-Hz-only mode must still receive a valid fallback Hz entry.
        {1280, 720,  0,   bw::kD3dFmtX8R8G8B8},
    };

    bw::ModeEnumFilterOptions opts{};
    opts.inject_desktop_if_missing = false;

    const auto res = bw::DeduplicateAndCapDisplayModes(raw, opts);
    BW_EXPECT(res.size() == 3);
    if (res.size() == 3) {
        // Engine sort order: format desc (0x17 16-bit before 0x16 32-bit), then width asc, height asc.
        BW_EXPECT(res[0].format == bw::kD3dFmtR5G6B5);
        BW_EXPECT(res[0].width == 1920 && res[0].height == 1080);
        BW_EXPECT(res[0].max_refresh_rate == 75);
        BW_EXPECT(res[0].refresh_rates.size() == 2);
        BW_EXPECT(res[0].refresh_rates[0] == 60 && res[0].refresh_rates[1] == 75);

        BW_EXPECT(res[1].format == bw::kD3dFmtX8R8G8B8);
        BW_EXPECT(res[1].width == 1280 && res[1].height == 720);
        BW_EXPECT(res[1].max_refresh_rate == bw::kDefaultFallbackRefreshRate);
        BW_EXPECT(res[1].refresh_rates.size() == 1);
        BW_EXPECT(res[1].refresh_rates[0] == bw::kDefaultFallbackRefreshRate);

        BW_EXPECT(res[2].format == bw::kD3dFmtX8R8G8B8);
        BW_EXPECT(res[2].width == 1920 && res[2].height == 1080);
        BW_EXPECT(res[2].max_refresh_rate == 165);
        const std::vector<uint32_t> expected_hz = {59, 60, 120, 144, 165};
        BW_EXPECT(res[2].refresh_rates == expected_hz);
    }
}

BW_TEST(VideoEnumHandlesOver200Windows11ModesAndPreservesHighRes) {
    // Simulates a modern Windows 11 high-refresh monitor exposing >250 raw D3D9 modes
    // across 32-bit and 16-bit formats, including 1440p, 3440x1440 ultrawide, and 4K (>2048px).
    std::vector<bw::RawDisplayMode> raw;
    const std::vector<uint32_t> rates = {240, 165, 144, 120, 75, 60, 60, 59};
    const std::vector<std::pair<uint32_t, uint32_t>> common_res = {
        {640, 480}, {800, 600}, {1024, 768}, {1280, 720}, {1280, 800},
        {1366, 768}, {1600, 900}, {1920, 1080}, {2560, 1080}, {2560, 1440},
        {3440, 1440}, {3840, 2160}, {5120, 1440}, {7680, 4320}
    };

    for (const auto& [w, h] : common_res) {
        for (uint32_t hz : rates) {
            raw.push_back({w, h, hz, bw::kD3dFmtX8R8G8B8});
            raw.push_back({w, h, hz, bw::kD3dFmtR5G6B5});
        }
    }
    // Over 220 raw entries before deduplication (stock TMD3DGil overflows at 150!).
    BW_EXPECT(raw.size() > 200);

    bw::ModeEnumFilterOptions opts{};
    opts.desktop_hint = {3840, 2160, 144, bw::kD3dFmtX8R8G8B8};
    opts.inject_desktop_if_missing = true;

    const auto res = bw::DeduplicateAndCapDisplayModes(raw, opts);
    BW_EXPECT(res.size() == common_res.size() * 2);
    BW_EXPECT(res.size() <= bw::kMaxEnumeratedVideoModes);

    auto find_mode = [&](uint32_t w, uint32_t h, uint32_t fmt) -> const bw::DeduplicatedDisplayMode* {
        for (const auto& m : res) {
            if (m.width == w && m.height == h && m.format == fmt) {
                return &m;
            }
        }
        return nullptr;
    };

    // Verify >2048px modes (1440p, ultrawide, 4K, super-ultrawide, 8K) all survive.
    for (const auto& [w, h] : std::vector<std::pair<uint32_t, uint32_t>>{
             {2560, 1440}, {3440, 1440}, {3840, 2160}, {5120, 1440}, {7680, 4320}}) {
        const auto* m = find_mode(w, h, bw::kD3dFmtX8R8G8B8);
        BW_EXPECT(m != nullptr);
        if (m != nullptr) {
            BW_EXPECT(m->max_refresh_rate == 240);
            BW_EXPECT(!m->refresh_rates.empty());
        }
    }

    // Modes exceeding 8192px cap are still rejected cleanly.
    raw.push_back({10000, 4320, 60, bw::kD3dFmtX8R8G8B8});
    const auto res2 = bw::DeduplicateAndCapDisplayModes(raw, opts);
    BW_EXPECT(res2.size() == res.size());
}

BW_TEST(VideoEnumEnforcesStrict150EntryCapWithoutOverflow) {
    // Stress test: 220 UNIQUE (width, height, format) entries (120 32-bit + 100 16-bit).
    // Even after deduplication, count > 150, so the hard 150-entry cap MUST fire so
    // IDirect3D9* at enumerator+0x12C8 is never overwritten.
    std::vector<bw::RawDisplayMode> raw;
    for (uint32_t i = 0; i < 120; ++i) {
        raw.push_back({640u + i * 16u, 480u + (i % 20u) * 16u, 60u + (i % 4u) * 30u, bw::kD3dFmtX8R8G8B8});
        raw.push_back({640u + i * 16u, 480u + (i % 20u) * 16u, 144u, bw::kD3dFmtX8R8G8B8});
    }
    for (uint32_t i = 0; i < 100; ++i) {
        raw.push_back({640u + i * 16u, 480u + (i % 20u) * 16u, 60u, bw::kD3dFmtR5G6B5});
    }
    // Also add 800x600 32-bit fallback and a 3440x1440 desktop resolution not in the raw list.
    raw.push_back({800, 600, 60, bw::kD3dFmtX8R8G8B8});
    BW_EXPECT(raw.size() > 300);

    bw::ModeEnumFilterOptions opts{};
    opts.desktop_hint = {3440, 1440, 165, bw::kD3dFmtX8R8G8B8};
    opts.inject_desktop_if_missing = true;

    const auto res = bw::DeduplicateAndCapDisplayModes(raw, opts);
    BW_EXPECT(res.size() == bw::kMaxEnumeratedVideoModes);

    // Simulate TMD3DGil's exact 0x12D0-byte enumerator layout and verify sentinel at +0x12C8 survives.
    struct SentinelLayout {
        uint32_t reserved0;
        uint32_t count;
        std::array<uint8_t, bw::kMaxEnumeratedVideoModes * 0x20u> slots;
        uintptr_t d3d9_sentinel;
        uintptr_t dll_sentinel;
    };
    static_assert(offsetof(SentinelLayout, d3d9_sentinel) == 0x12C8u);

    SentinelLayout sim{};
    sim.d3d9_sentinel = 0xDEADBEEFu;
    sim.dll_sentinel = 0xCAFEBABEu;
    sim.count = static_cast<uint32_t>(res.size());
    for (size_t i = 0; i < res.size(); ++i) {
        auto* slot = reinterpret_cast<uint32_t*>(sim.slots.data() + i * 0x20u);
        slot[0] = res[i].width;
        slot[1] = res[i].height;
        slot[2] = res[i].format;
        slot[3] = res[i].max_refresh_rate;
    }
    BW_EXPECT(sim.d3d9_sentinel == 0xDEADBEEFu);
    BW_EXPECT(sim.dll_sentinel == 0xCAFEBABEu);

    // Desktop mode, 800x600 fallback, and all 32-bit modes must survive ahead of evicted 16-bit modes.
    size_t count_32 = 0;
    size_t count_16 = 0;
    bool has_desktop = false;
    bool has_800x600 = false;
    for (const auto& m : res) {
        BW_EXPECT(!m.refresh_rates.empty());
        if (m.format == bw::kD3dFmtX8R8G8B8) {
            ++count_32;
        } else if (m.format == bw::kD3dFmtR5G6B5) {
            ++count_16;
        }
        if (m.width == 3440 && m.height == 1440 && m.format == bw::kD3dFmtX8R8G8B8) {
            has_desktop = true;
            BW_EXPECT(m.max_refresh_rate == 165);
        }
        if (m.width == 800 && m.height == 600 && m.format == bw::kD3dFmtX8R8G8B8) {
            has_800x600 = true;
        }
    }
    BW_EXPECT(has_desktop);
    BW_EXPECT(has_800x600);
    // All 120 + 1 (800x600? 800=640+10*16, 480+10*16=640 != 600 so distinct!) + 1 (desktop) = 122 32-bit modes kept.
    BW_EXPECT(count_32 == 122);
    BW_EXPECT(count_16 == 28);

    // Verify final ordering matches TMD3DGil's qsort comparator (format desc, width asc, height asc).
    for (size_t i = 1; i < res.size(); ++i) {
        const auto& prev = res[i - 1];
        const auto& cur = res[i];
        const bool ok_order =
            (static_cast<int32_t>(prev.format) > static_cast<int32_t>(cur.format)) ||
            (prev.format == cur.format && prev.width < cur.width) ||
            (prev.format == cur.format && prev.width == cur.width && prev.height <= cur.height);
        BW_EXPECT(ok_order);
    }
}

BW_TEST(VideoEnumSelectSafeRefreshRateGuardsZeroHzUnderflow) {
    // Case 1: null pointers (hzCount == 0) -> no unsigned underflow, safe fallback 60 Hz.
    {
        const auto sel = bw::SelectSafeRefreshRate(nullptr, nullptr, 0, 0, 60);
        BW_EXPECT(!sel.valid);
        BW_EXPECT(sel.clamped_index == 0);
        BW_EXPECT(sel.refresh_rate == 60);
    }

    // Case 2: non-null empty vector (hz_begin == hz_end, hzCount == 0) -> guarded!
    {
        const uint32_t dummy = 75;
        const auto sel = bw::SelectSafeRefreshRate(&dummy, &dummy, 5, 75, 120);
        BW_EXPECT(!sel.valid);
        BW_EXPECT(sel.clamped_index == 0);
        BW_EXPECT(sel.refresh_rate == 120);
    }

    // Case 3: inverted pointers (hz_end < hz_begin) -> guarded!
    {
        const std::array<uint32_t, 2> arr = {60, 144};
        const auto sel = bw::SelectSafeRefreshRate(arr.data() + 1, arr.data(), 0, 0, 60);
        BW_EXPECT(!sel.valid);
        BW_EXPECT(sel.clamped_index == 0);
        BW_EXPECT(sel.refresh_rate == 60);
    }

    // Case 4: valid vector with preferred Hz match.
    {
        const std::array<uint32_t, 4> arr = {59, 60, 120, 144};
        const auto sel = bw::SelectSafeRefreshRate(arr.data(), arr.data() + arr.size(), 0, 120, 60);
        BW_EXPECT(sel.valid);
        BW_EXPECT(sel.clamped_index == 2);
        BW_EXPECT(sel.refresh_rate == 120);
    }

    // Case 5: out-of-range requested_index clamped cleanly to last element.
    {
        const std::array<uint32_t, 3> arr = {60, 75, 144};
        const auto sel = bw::SelectSafeRefreshRate(arr.data(), arr.data() + arr.size(), 99, 0, 60);
        BW_EXPECT(sel.valid);
        BW_EXPECT(sel.clamped_index == 2);
        BW_EXPECT(sel.refresh_rate == 144);
    }
}

BW_TEST(VideoEnumInstructionDecodersSynthetic) {
    // Synthetic ModeEnum _Insert_n CALL rel32 decode.
    {
        std::vector<uint8_t> code(32, 0x90);
        const uint8_t seq[] = {0x8B, 0x41, 0x08, 0x8D, 0x54, 0x24, 0x1C, 0x52, 0x6A, 0x01, 0x50, 0xE8};
        std::memcpy(code.data() + 4, seq, sizeof(seq));
        const int32_t rel = 0x00001234;
        std::memcpy(code.data() + 4 + sizeof(seq), &rel, sizeof(rel));
        // e8 is at offset 15 (4 + 11), next instruction is base + 20.
        const auto target = bw::DecodeModeEnumVectorInsertTarget(code.data(), code.size(), 0x610B0000u);
        BW_EXPECT(target.has_value());
        if (target.has_value()) {
            BW_EXPECT(*target == 0x610B0000u + 20u + 0x1234u);
        }
    }

    // Synthetic ModeLimit CVar address decode.
    {
        std::vector<uint8_t> code(32, 0x90);
        const uint8_t seq[] = {
            0x3B, 0x0D, 0x70, 0xF8, 0x26, 0x61,
            0x77, 0x10, 0x8B, 0x57, 0x0C,
            0x3B, 0x15, 0x84, 0xF8, 0x26, 0x61,
            0x77, 0x05
        };
        std::memcpy(code.data() + 5, seq, sizeof(seq));
        uintptr_t w = 0;
        uintptr_t h = 0;
        BW_EXPECT(bw::DecodeModeLimitCVarAddresses(code.data(), code.size(), w, h));
        BW_EXPECT(w == 0x6126F870u);
        BW_EXPECT(h == 0x6126F884u);
    }

    // Synthetic SetCurrentResolution GetRenderer CALL rel32 decode.
    {
        std::vector<uint8_t> code(32, 0x90);
        const uint8_t seq[] = {
            0x89, 0xAB, 0x04, 0x05, 0x00, 0x00,
            0x89, 0xAB, 0x08, 0x05, 0x00, 0x00,
            0xE8
        };
        std::memcpy(code.data() + 2, seq, sizeof(seq));
        const int32_t rel = -0x100;
        std::memcpy(code.data() + 2 + sizeof(seq), &rel, sizeof(rel));
        // e8 is at offset 14 (2 + 12), next instruction is base + 19.
        const auto target =
            bw::DecodeSetCurrentResolutionGetRenderer(code.data(), code.size(), 0x6885D590u);
        BW_EXPECT(target.has_value());
        if (target.has_value()) {
            BW_EXPECT(*target == 0x6885D590u + 19u - 0x100u);
        }
    }
}

BW_TEST(VideoEnumRegisterPatchBeforeInitialize) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(bw::RegisterVideoEnumPatch(hooks));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Edition;
    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsInitialized());
    BW_EXPECT(!hooks.HasRequiredPatchFailed());
    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
}

BW_TEST(VideoEnumVerifySteamEnAndRuDepots) {
    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");

    if (en_bin.empty() && ru_bin.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping VF-01 depot scan)\n");
        return;
    }

    if (!en_bin.empty()) {
        VerifyDepotVideoEnumBinaries("EN", en_bin, true);
    }
    if (!ru_bin.empty()) {
        VerifyDepotVideoEnumBinaries("RU", ru_bin, false);
    }
}
