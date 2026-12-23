#include "test_harness.h"

#include "common/bw_aob.h"
#include "hook/hook_manager.h"
#include "hook/patch_audio_focus.h"
#include "hook/patch_boot_stability.h"
#include "hook/patch_vfs_profile.h"

#include <windows.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <regex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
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

struct PeExportLookup {
    bool file_ok = false;
    bool found = false;
    uint32_t rva = 0;
    std::vector<uint8_t> prologue;
};

// Reads a PE32 export table from raw bytes without loading the binary, strictly validating
// full array bounds (NumberOfFunctions / NumberOfNames) before any table indexing.
PeExportLookup InspectPe32ExportBytes(const uint8_t* buf,
                                      size_t file_size,
                                      std::string_view symbol_name) {
    PeExportLookup res{};
    if (buf == nullptr || file_size <= sizeof(IMAGE_DOS_HEADER)) {
        return res;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) {
        return res;
    }
    const size_t nt_off = static_cast<size_t>(dos->e_lfanew);
    if (nt_off > file_size || sizeof(IMAGE_NT_HEADERS32) > file_size - nt_off) {
        return res;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf + nt_off);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return res;
    }
    res.file_ok = true;

    const size_t sec_off = nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) +
                           nt->FileHeader.SizeOfOptionalHeader;
    if (sec_off > file_size ||
        static_cast<size_t>(nt->FileHeader.NumberOfSections) >
            (file_size - sec_off) / sizeof(IMAGE_SECTION_HEADER)) {
        return res;
    }
    const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(buf + sec_off);

    auto rva_to_off = [&](uint32_t rva, size_t& out) -> bool {
        if (rva < nt->OptionalHeader.SizeOfHeaders && rva < file_size) {
            out = rva;
            return true;
        }
        for (uint16_t i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            const uint32_t span = std::max(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
            if (rva >= secs[i].VirtualAddress && (rva - secs[i].VirtualAddress) < span) {
                const uint32_t delta = rva - secs[i].VirtualAddress;
                if (delta < secs[i].SizeOfRawData &&
                    static_cast<size_t>(secs[i].PointerToRawData) + delta < file_size) {
                    out = static_cast<size_t>(secs[i].PointerToRawData) + delta;
                    return true;
                }
            }
        }
        return false;
    };

    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
        return res;
    }
    const auto& exp_entry = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    size_t exp_off = 0;
    if (exp_entry.VirtualAddress == 0 || !rva_to_off(exp_entry.VirtualAddress, exp_off) ||
        sizeof(IMAGE_EXPORT_DIRECTORY) > file_size - exp_off) {
        return res;
    }
    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(buf + exp_off);

    size_t funcs_off = 0;
    size_t names_off = 0;
    size_t ords_off = 0;
    if (!rva_to_off(exp->AddressOfFunctions, funcs_off) ||
        !rva_to_off(exp->AddressOfNames, names_off) ||
        !rva_to_off(exp->AddressOfNameOrdinals, ords_off)) {
        return res;
    }

    // Overflow-safe full bounds validation for AddressOfFunctions, AddressOfNames, and AddressOfNameOrdinals.
    if (exp->NumberOfFunctions > (file_size - funcs_off) / sizeof(uint32_t) ||
        exp->NumberOfNames > (file_size - names_off) / sizeof(uint32_t) ||
        exp->NumberOfNames > (file_size - ords_off) / sizeof(uint16_t)) {
        return res;
    }

    const auto* funcs = reinterpret_cast<const uint32_t*>(buf + funcs_off);
    const auto* name_rvas = reinterpret_cast<const uint32_t*>(buf + names_off);
    const auto* ords = reinterpret_cast<const uint16_t*>(buf + ords_off);

    for (uint32_t i = 0; i < exp->NumberOfNames; ++i) {
        size_t s_off = 0;
        if (!rva_to_off(name_rvas[i], s_off)) {
            continue;
        }
        const char* s = reinterpret_cast<const char*>(buf + s_off);
        const void* nul = std::memchr(s, '\0', file_size - s_off);
        if (!nul) {
            continue;
        }
        const std::string_view candidate(s, static_cast<size_t>(static_cast<const char*>(nul) - s));
        if (candidate != symbol_name) {
            continue;
        }

        const uint16_t ord = ords[i];
        if (ord >= exp->NumberOfFunctions) {
            return res;
        }
        res.found = true;
        res.rva = funcs[ord];
        size_t code_off = 0;
        if (rva_to_off(res.rva, code_off)) {
            const size_t avail = std::min<size_t>(16u, file_size - code_off);
            res.prologue.assign(buf + code_off, buf + code_off + avail);
        }
        return res;
    }
    return res;
}

PeExportLookup InspectPe32Export(const std::filesystem::path& pe_path,
                                 std::string_view symbol_name) {
    std::ifstream in(pe_path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return {};
    }
    const std::streamoff end_pos = in.tellg();
    if (end_pos <= static_cast<std::streamoff>(sizeof(IMAGE_DOS_HEADER))) {
        return {};
    }
    std::vector<uint8_t> buf(static_cast<size_t>(end_pos));
    in.seekg(0, std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(buf.data()), end_pos)) {
        return {};
    }
    return InspectPe32ExportBytes(buf.data(), buf.size(), symbol_name);
}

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
    if (reloc_dir.VirtualAddress == 0 || reloc_dir.Size == 0) {
        return true;
    }

    const size_t sec_off =
        nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    const size_t num_sec = nt.FileHeader.NumberOfSections;
    if (sec_off > data.size() || num_sec > (data.size() - sec_off) / sizeof(IMAGE_SECTION_HEADER)) {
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

void VerifyDualDepotSignature(const char* depot_label,
                              const std::filesystem::path& bin_dir,
                              const bw::HookSignature& sig,
                              bool is_en) {
    const auto pat = bw::AoBPattern::Parse(sig.pattern);
    BW_EXPECT_MSG(pat.has_value(), std::string(sig.name) + ": pattern failed to parse");
    if (!pat.has_value()) {
        return;
    }

    const std::filesystem::path dll_path = bin_dir / sig.module_name;
    const bw::PeFileScanResult scan = bw::ScanPeFile(dll_path, *pat);
    BW_EXPECT_MSG(scan.ok, std::string(depot_label) + " " + sig.name + ": " + scan.error);
    if (!scan.ok) {
        return;
    }

    const uint32_t expected_va = is_en ? sig.expected_en_va : sig.expected_ru_va;
    char msg[256]{};
    std::snprintf(msg, sizeof(msg), "%s %s: hits=%zu expected=0x%08X",
                  depot_label, sig.name, scan.matches.size(), expected_va);
    BW_EXPECT_MSG(scan.matches.size() == 1, msg);
    if (scan.matches.size() != 1) {
        return;
    }

    std::snprintf(msg, sizeof(msg), "%s %s: got VA=0x%08X expected=0x%08X",
                  depot_label, sig.name, scan.matches[0].preferred_va, expected_va);
    BW_EXPECT_MSG(scan.matches[0].preferred_va == expected_va, msg);

    std::vector<uint32_t> reloc_rvas;
    BW_EXPECT_MSG(ExtractPe32RelocationRvas(dll_path, reloc_rvas),
                  std::string(depot_label) + " " + sig.module_name + ": failed to parse .reloc");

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
            const size_t idx = static_cast<size_t>(r - match_start);
            std::snprintf(msg, sizeof(msg),
                          "%s %s: unmasked relocation byte at pattern index %zu (RVA 0x%08X)",
                          depot_label, sig.name, idx, r);
            BW_EXPECT_MSG(pat->mask[idx] == 0, msg);
        }
    }
}

std::vector<std::string> ReadFileLines(const std::filesystem::path& path, bool& out_ok) {
    out_ok = false;
    std::ifstream in(path);
    if (!in.is_open()) {
        return {};
    }
    out_ok = true;
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        lines.push_back(line);
    }
    return lines;
}

} // namespace

BW_TEST(BootStabilityIntroSkipDecisionLogic) {
    // Startup logo and new-game intro movies skipped when skip_intro == true.
    BW_EXPECT(bw::ShouldSkipIntroVideo("avi/logo.avi", true));
    BW_EXPECT(bw::ShouldSkipIntroVideo("avi\\logo.avi", true));
    BW_EXPECT(bw::ShouldSkipIntroVideo("AVI/LOGO.OGG", true));
    BW_EXPECT(bw::ShouldSkipIntroVideo("avi/intro.avi", true));
    BW_EXPECT(bw::ShouldSkipIntroVideo("avi\\INTRO.AVI", true));
    BW_EXPECT(bw::ShouldSkipIntroVideo("./avi/intro.ogg", true));
    BW_EXPECT(bw::ShouldSkipIntroVideo("/data/avi/logo.avi", true));
    BW_EXPECT(bw::ShouldSkipIntroVideo("E:\\Games\\UtopiaCity\\data\\avi\\intro.avi", true));
    BW_EXPECT(bw::ShouldSkipIntroVideo("logo.avi", true));
    BW_EXPECT(bw::ShouldSkipIntroVideo("intro.ogg", true));
    BW_EXPECT(bw::ShouldSkipIntroVideo("  avi//intro.avi  ", true));

    // Ending cutscene, world video textures, music tracks, and unknown files are NEVER skipped.
    BW_EXPECT(!bw::ShouldSkipIntroVideo("avi/final.avi", true));
    BW_EXPECT(!bw::ShouldSkipIntroVideo("avi/final.ogg", true));
    BW_EXPECT(!bw::ShouldSkipIntroVideo("final.avi", true));
    BW_EXPECT(!bw::ShouldSkipIntroVideo("video/flc/screen01.flc", true));
    BW_EXPECT(!bw::ShouldSkipIntroVideo("textures/tv_loop.avm", true));
    BW_EXPECT(!bw::ShouldSkipIntroVideo("sounds/mp3/intro.ogg", true));
    BW_EXPECT(!bw::ShouldSkipIntroVideo("avi/custom_cutscene.avi", true));
    BW_EXPECT(!bw::ShouldSkipIntroVideo("", true));
    BW_EXPECT(!bw::ShouldSkipIntroVideo("   ", true));
    BW_EXPECT(!bw::ShouldSkipIntroVideo("avi/", true));

    // When skip_intro == false, nothing is skipped.
    BW_EXPECT(!bw::ShouldSkipIntroVideo("avi/logo.avi", false));
    BW_EXPECT(!bw::ShouldSkipIntroVideo("avi/intro.avi", false));
    BW_EXPECT(!bw::ShouldSkipIntroVideo("avi/logo.ogg", false));
    BW_EXPECT(!bw::ShouldSkipIntroVideo("avi/intro.ogg", false));
    BW_EXPECT(!bw::ShouldSkipIntroVideo("avi/final.avi", false));
}

BW_TEST(BootStabilityHasPlayedVariantSelectionAndFormat) {
    const char* name = nullptr;
    BW_EXPECT(bw::SelectTmVideoHasPlayedVariant(true, false, name) ==
              bw::TmVideoHasPlayedVariant::EnConst);
    BW_EXPECT(name != nullptr && std::string_view(name) == bw::kExportVideoHasPlayedEn);

    name = nullptr;
    BW_EXPECT(bw::SelectTmVideoHasPlayedVariant(false, true, name) ==
              bw::TmVideoHasPlayedVariant::RuNonConst);
    BW_EXPECT(name != nullptr && std::string_view(name) == bw::kExportVideoHasPlayedRu);

    name = nullptr;
    BW_EXPECT(bw::SelectTmVideoHasPlayedVariant(false, false, name) ==
              bw::TmVideoHasPlayedVariant::None);
    BW_EXPECT(name == nullptr);

    // Null module fails closed.
    BW_EXPECT(!bw::ResolveTmVideoExports(nullptr).IsComplete());

    // Synthetic skipped video frame format satisfies TMD3DGil power-of-two + 32-bit constraints.
    const bw::TmVideoFrameFormatAbi fmt = bw::BuildSkippedVideoFrameFormat();
    BW_EXPECT(fmt.width > 0u && (fmt.width & (fmt.width - 1u)) == 0u);
    BW_EXPECT(fmt.height > 0u && (fmt.height & (fmt.height - 1u)) == 0u);
    BW_EXPECT(fmt.bits_per_pixel == 32u);
    BW_EXPECT(fmt.frame_size_bytes == fmt.width * fmt.height * 4u);
}

BW_TEST(BootStabilitySkippedVideoTrackerLifecycle) {
    bw::SkippedVideoTracker tracker;
    int dummy_a = 0;
    int dummy_b = 0;

    BW_EXPECT(tracker.Count() == 0u);
    BW_EXPECT(!tracker.IsSkipped(&dummy_a));
    BW_EXPECT(!tracker.IsSkipped(nullptr));

    tracker.MarkSkipped(&dummy_a, 1024u);
    BW_EXPECT(tracker.Count() == 1u);
    BW_EXPECT(tracker.IsSkipped(&dummy_a));
    BW_EXPECT(!tracker.IsSkipped(&dummy_b));

    uint32_t bytes = 0u;
    BW_EXPECT(tracker.TryGetFrameBytes(&dummy_a, bytes) && bytes == 1024u);
    BW_EXPECT(!tracker.TryGetFrameBytes(&dummy_b, bytes));

    // Non-skipped ctor reusing an address clears stale skipped state cleanly.
    tracker.ClearPointer(&dummy_a);
    BW_EXPECT(!tracker.IsSkipped(&dummy_a));
    BW_EXPECT(tracker.Count() == 0u);

    // Normal skip -> dtor consume lifecycle.
    tracker.MarkSkipped(&dummy_b, 2048u);
    BW_EXPECT(tracker.ConsumeSkipped(&dummy_b));
    BW_EXPECT(!tracker.ConsumeSkipped(&dummy_b));
    BW_EXPECT(tracker.Count() == 0u);
}

BW_TEST(BootStabilityFineGrainedMouseSliderBehaviorAndRoundTrip) {
    // Every single slider position [0..100] must map strictly monotonically to a distinct
    // fractional float sensitivity (fixing stock integer floor(pos/2)+1 aliasing where e.g.
    // pos=14 and pos=15 both wrote 8), and round-trip identically back to the same position.
    float prev = 0.0f;
    for (int32_t pos = bw::kMouseSliderMinPos; pos <= bw::kMouseSliderMaxPos; ++pos) {
        const float sens = bw::MouseSliderPosToSensitivity(pos);
        BW_EXPECT(sens > prev);
        BW_EXPECT(bw::MouseSensitivityToSliderPos(sens) == pos);
        prev = sens;
    }

    // Specific regression check from code review: adjacent positions 14 and 15 must produce
    // distinct fractional values (4.00 and 4.25), NOT the same integer 8.
    BW_EXPECT(std::fabs(bw::MouseSliderPosToSensitivity(14) - 4.00f) < 1e-6f);
    BW_EXPECT(std::fabs(bw::MouseSliderPosToSensitivity(15) - 4.25f) < 1e-6f);
    BW_EXPECT(bw::MouseSliderPosToSensitivity(14) != bw::MouseSliderPosToSensitivity(15));

    // Stock default 8.0 and full Launcher range [0.8, 24.0] stay cleanly inside [0, 100].
    BW_EXPECT(bw::MouseSensitivityToSliderPos(8.0f) == 30);
    BW_EXPECT(std::fabs(bw::MouseSliderPosToSensitivity(30) - 8.0f) < 1e-6f);
    BW_EXPECT(bw::MouseSensitivityToSliderPos(24.0f) == 94);
    BW_EXPECT(std::fabs(bw::MouseSliderPosToSensitivity(94) - 24.0f) < 1e-6f);
    BW_EXPECT(bw::MouseSensitivityToSliderPos(0.8f) == 1);
    BW_EXPECT(std::fabs(bw::MouseSliderPosToSensitivity(1) - 0.75f) < 1e-6f);
    BW_EXPECT(std::fabs(bw::MouseSliderPosToSensitivity(0) - 0.50f) < 1e-6f);
    BW_EXPECT(std::fabs(bw::MouseSliderPosToSensitivity(100) - 25.50f) < 1e-6f);

    // Out-of-bounds and non-finite inputs clamp / fall back safely.
    BW_EXPECT(bw::MouseSensitivityToSliderPos(-5.0f) == 0);
    BW_EXPECT(bw::MouseSensitivityToSliderPos(0.0f) == 0);
    BW_EXPECT(bw::MouseSensitivityToSliderPos(99.0f) == 100);
    BW_EXPECT(bw::MouseSensitivityToSliderPos(std::numeric_limits<float>::quiet_NaN()) == 30);
    BW_EXPECT(bw::MouseSensitivityToSliderPos(std::numeric_limits<float>::infinity()) == 30);
    BW_EXPECT(std::fabs(bw::MouseSliderPosToSensitivity(-10) - 0.50f) < 1e-6f);
    BW_EXPECT(std::fabs(bw::MouseSliderPosToSensitivity(999) - 25.50f) < 1e-6f);

    // Behavioral simulation of the full UI loop:
    //   prepare_input -> gui_up (+1) -> OnChunkChanged writeback -> reopen prepare_input
    float engine_cvar_sens = 8.0f;
    int32_t ui_slider_pos = bw::MouseSensitivityToSliderPos(engine_cvar_sens);
    BW_EXPECT(ui_slider_pos == 30);

    // Clicking '+' once (gui_up mousesensitivity) advances pos 30 -> 31 and writes 8.25f.
    BW_EXPECT(bw::IsMouseSensitivityGuiCommand("gui_up mousesensitivity"));
    BW_EXPECT(bw::IsMouseSensitivityGuiCommand("gui_down mousesensitivity"));
    BW_EXPECT(bw::IsMouseSensitivityGuiCommand("  gui_up   MouseSensitivity  "));
    BW_EXPECT(!bw::IsMouseSensitivityGuiCommand("gui_up resolution"));
    BW_EXPECT(!bw::IsMouseSensitivityGuiCommand("gui_up"));
    BW_EXPECT(!bw::IsMouseSensitivityGuiCommand(""));

    BW_EXPECT(bw::IsMouseSmoothChunkPath("mouse/smooth"));
    BW_EXPECT(bw::IsMouseSmoothChunkPath("/mouse/smooth"));
    BW_EXPECT(bw::IsMouseSmoothChunkPath("Mouse\\Smooth"));
    BW_EXPECT(!bw::IsMouseSmoothChunkPath("video/quality"));
    BW_EXPECT(!bw::IsMouseSmoothChunkPath("mouse/invert"));

    ++ui_slider_pos; // 31
    bw::ApplyMouseSliderWriteback(ui_slider_pos, [&](float v) { engine_cvar_sens = v; });
    BW_EXPECT(std::fabs(engine_cvar_sens - 8.25f) < 1e-6f);
    // Reopening Options -> Input restores the exact fractional position (31 -> 8.25f).
    BW_EXPECT(bw::MouseSensitivityToSliderPos(engine_cvar_sens) == 31);

    // Clicking '-' twice (gui_down mousesensitivity) moves 31 -> 29 and writes 7.75f.
    ui_slider_pos -= 2; // 29
    bw::ApplyMouseSliderWriteback(ui_slider_pos, [&](float v) { engine_cvar_sens = v; });
    BW_EXPECT(std::fabs(engine_cvar_sens - 7.75f) < 1e-6f);
    BW_EXPECT(bw::MouseSensitivityToSliderPos(engine_cvar_sens) == 29);
}

BW_TEST(BootStabilitySafeSettingsFlushStateMachine) {
    bw::SafeSettingsFlushController ctrl;
    int flush_calls = 0;
    auto ok_flush = [&]() -> long {
        ++flush_calls;
        return 0;
    };

    // Early startup abort before SetBBArchiveName: never flush or let engine SaveBBArchive crash.
    BW_EXPECT(!ctrl.IsArchiveNameConfigured());
    BW_EXPECT(!ctrl.OnBeforeGameInstanceDestroy(ok_flush));
    BW_EXPECT(!ctrl.OnAfterGameInstanceDestroy(ok_flush));
    BW_EXPECT(!ctrl.TryBeginEngineSave());
    BW_EXPECT(flush_calls == 0);
    BW_EXPECT(ctrl.SuppressedEngineSaveCount() == 1u);

    // Empty archive name remains unconfigured.
    ctrl.OnArchiveNameSet("");
    BW_EXPECT(!ctrl.IsArchiveNameConfigured());

    // Normal session: LoadState configures "/variables.cfg".
    ctrl.OnArchiveNameSet("/variables.cfg");
    BW_EXPECT(ctrl.IsArchiveNameConfigured());

    // Mid-session explicit SaveBBArchive() is permitted.
    BW_EXPECT(ctrl.TryBeginEngineSave());
    // Reentrant SaveBBArchive() while a flush is already active is suppressed.
    BW_EXPECT(!ctrl.TryBeginEngineSave());
    ctrl.EndEngineSave(true);
    BW_EXPECT(ctrl.SuccessfulFlushCount() == 1u);

    // Clean exit: proactive flush before GameInstance::~GameInstance and final flush after.
    BW_EXPECT(ctrl.OnBeforeGameInstanceDestroy(ok_flush));
    BW_EXPECT(ctrl.OnAfterGameInstanceDestroy(ok_flush));
    BW_EXPECT(flush_calls == 2);
    BW_EXPECT(ctrl.WasPostGameInstanceFlushed());
    BW_EXPECT(ctrl.SuccessfulFlushCount() == 3u);

    // Immediate back-to-back ~KernelSystem SaveBBArchive() is deduplicated cleanly.
    BW_EXPECT(!ctrl.TryBeginEngineSave());

    // After ~KernelSystem (rtl::Release()), no further flushes are permitted.
    ctrl.OnAfterKernelSystemDestroy();
    BW_EXPECT(ctrl.IsKernelReleased());
    BW_EXPECT(!ctrl.IsArchiveNameConfigured());
    BW_EXPECT(!ctrl.OnBeforeGameInstanceDestroy(ok_flush));
    BW_EXPECT(!ctrl.TryBeginEngineSave());

    // Exception thrown inside SaveBBArchive() (e.g. TMFileException on read-only path)
    // is caught cleanly without propagating or wedging the flushing_ guard.
    ctrl.Reset();
    ctrl.OnArchiveNameSet("/variables.cfg");
    auto throwing_flush = []() -> long {
        throw std::runtime_error("simulated TMFileException");
    };
    BW_EXPECT(!ctrl.OnBeforeGameInstanceDestroy(throwing_flush));
    BW_EXPECT(ctrl.SuccessfulFlushCount() == 0u);
    BW_EXPECT(ctrl.OnAfterGameInstanceDestroy(ok_flush));
    BW_EXPECT(ctrl.SuccessfulFlushCount() == 1u);
}

BW_TEST(BootStabilityNoDuplicateHooksWithAudioFocus) {
    // Verify disjoint export ownership between patch_boot_stability and patch_audio_focus.
    const std::string_view audio_owned[] = {
        bw::kExportKernelLoadState,
        bw::kExportInitializeShooterEngine
    };
    const std::string_view boot_owned[] = {
        bw::kExportSetBBArchiveName,
        bw::kExportSaveBBArchive,
        bw::kExportSysSleep,
        bw::kExportGameInstanceDtor,
        bw::kExportKernelSystemDtor,
        bw::kExportVideoCtor,
        bw::kExportVideoDtor,
        bw::kExportVideoGetCurrentFrame,
        bw::kExportVideoHasPlayedEn,
        bw::kExportVideoHasPlayedRu
    };
    for (const auto a : audio_owned) {
        for (const auto b : boot_owned) {
            BW_EXPECT(a != b);
        }
    }

    // Both patch suites must register cleanly together on HookManager.
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(bw::RegisterAudioFocusPatch(hooks));
    BW_EXPECT(bw::RegisterBootStabilityPatch(hooks));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    ctx.settings.audio_mode = bw::AudioMode::AlwaysOn;
    ctx.settings.skip_intro = true;
    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsInitialized());
    BW_EXPECT(!hooks.HasRequiredPatchFailed());
    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
}

BW_TEST(BootStabilityPeExportInspectorRejectsCorruptTableCounts) {
    // Regression test: oversized NumberOfNames / NumberOfFunctions in a corrupt PE32 export
    // directory must be rejected cleanly without out-of-bounds reads.
    std::vector<uint8_t> pe(0x400, 0u);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(pe.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(pe.data() + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x1000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = sizeof(IMAGE_EXPORT_DIRECTORY);

    auto* sec = IMAGE_FIRST_SECTION(nt);
    std::memcpy(sec->Name, ".rdata", 6);
    sec->Misc.VirtualSize = 0x200;
    sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = 0x200;
    sec->PointerToRawData = 0x200;

    auto* exp = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(pe.data() + 0x200);
    exp->NumberOfFunctions = 0x100000u; // Exceeds file size
    exp->NumberOfNames = 0x100000u;     // Exceeds file size
    exp->AddressOfFunctions = 0x1040;
    exp->AddressOfNames = 0x1044;
    exp->AddressOfNameOrdinals = 0x1048;

    const auto lookup = InspectPe32ExportBytes(pe.data(), pe.size(), "AnySymbol");
    BW_EXPECT(lookup.file_ok);
    BW_EXPECT(!lookup.found);
}

BW_TEST(BootStabilityDualDepotTmVideoAndFlushExportParity) {
    const std::string en_dir = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_dir = GetEnvTrimmed("BW_STEAM_RU_BIN");

    if (en_dir.empty() && ru_dir.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping live depot check)\n");
        return;
    }

    auto verify_common_exports = [](const char* label, const std::filesystem::path& bin_dir) {
        const std::filesystem::path video_dll = bin_dir / "TMVideo.dll";
        const std::filesystem::path rtl_dll = bin_dir / "TMRtl.dll";
        const std::filesystem::path kernel_dll = bin_dir / "TMKernel.dll";

        for (const char* sym : {
                 bw::kExportVideoCtor,
                 bw::kExportVideoDtor,
                 bw::kExportVideoGetCurrentFrame}) {
            const auto info = InspectPe32Export(video_dll, sym);
            BW_EXPECT_MSG(info.file_ok && info.found && info.prologue.size() >= 7u,
                          std::string(label) + " missing TMVideo export: " + sym);
        }

        for (const char* sym : {
                 bw::kExportSetBBArchiveName,
                 bw::kExportSaveBBArchive,
                 bw::kExportSysSleep,
                 bw::kExportTmStringNilrep,
                 bw::kExportTmStringAlloc,
                 bw::kExportTmStringReplace,
                 bw::kExportTmStringDeallocate,
                 bw::kExportTmBBVarCtorName,
                 bw::kExportTmBBVarDtor,
                 bw::kExportTmBBVarSetFloat,
                 bw::kExportChunkNodeFindNode,
                 bw::kExportChunkNodeFindItem,
                 bw::kExportChunkItemGetInt32,
                 bw::kExportChunkItemGetFullPath}) {
            const auto info = InspectPe32Export(rtl_dll, sym);
            BW_EXPECT_MSG(info.file_ok && info.found,
                          std::string(label) + " missing TMRtl export: " + sym);
        }

        for (const char* sym : {
                 bw::kExportGameInstanceDtor,
                 bw::kExportKernelSystemDtor}) {
            const auto info = InspectPe32Export(kernel_dll, sym);
            BW_EXPECT_MSG(info.file_ok && info.found && info.prologue.size() >= 16u,
                          std::string(label) + " missing TMKernel export: " + sym);
        }
    };

    if (!en_dir.empty()) {
        const std::filesystem::path en_bin(en_dir);
        verify_common_exports("EN", en_bin);

        const auto has_en = InspectPe32Export(en_bin / "TMVideo.dll", bw::kExportVideoHasPlayedEn);
        const auto has_ru = InspectPe32Export(en_bin / "TMVideo.dll", bw::kExportVideoHasPlayedRu);
        BW_EXPECT_MSG(has_en.file_ok && has_en.found && has_en.prologue.size() >= 16u,
                      "EN TMVideo.dll must export const HasPlayed (QBE_NXZ)");
        BW_EXPECT_MSG(!has_ru.found,
                      "EN TMVideo.dll should not export RU non-const HasPlayed (QAE_NXZ)");

        const char* chosen = nullptr;
        BW_EXPECT(bw::SelectTmVideoHasPlayedVariant(has_en.found, has_ru.found, chosen) ==
                  bw::TmVideoHasPlayedVariant::EnConst);

        const auto sleep_en = InspectPe32Export(en_bin / "TMRtl.dll", bw::kExportSysSleep);
        BW_EXPECT_MSG(sleep_en.file_ok && sleep_en.found && sleep_en.rva == 0x0005EDC0u &&
                          sleep_en.prologue.size() >= 12u &&
                          sleep_en.prologue[0] == 0x8Bu && sleep_en.prologue[1] == 0x44u &&
                          sleep_en.prologue[2] == 0x24u && sleep_en.prologue[3] == 0x04u &&
                          sleep_en.prologue[4] == 0x50u && sleep_en.prologue[11] == 0xC3u,
                      "EN TMRtl.dll Sys_Sleep export must match 0x6045EDC0 __cdecl ret 0");

        VerifyDualDepotSignature("EN", en_bin, bw::kSigUtopiaOnChunkChanged, true);
        VerifyDualDepotSignature("EN", en_bin, bw::kSigUtopiaGuiUp, true);
        VerifyDualDepotSignature("EN", en_bin, bw::kSigUtopiaGuiDown, true);
    }

    if (!ru_dir.empty()) {
        const std::filesystem::path ru_bin(ru_dir);
        verify_common_exports("RU", ru_bin);

        const auto has_en = InspectPe32Export(ru_bin / "TMVideo.dll", bw::kExportVideoHasPlayedEn);
        const auto has_ru = InspectPe32Export(ru_bin / "TMVideo.dll", bw::kExportVideoHasPlayedRu);
        BW_EXPECT_MSG(has_ru.file_ok && has_ru.found && has_ru.prologue.size() >= 7u,
                      "RU TMVideo.dll must export non-const HasPlayed (QAE_NXZ)");
        BW_EXPECT_MSG(!has_en.found,
                      "RU TMVideo.dll should not export EN const HasPlayed (QBE_NXZ)");

        const char* chosen = nullptr;
        BW_EXPECT(bw::SelectTmVideoHasPlayedVariant(has_en.found, has_ru.found, chosen) ==
                  bw::TmVideoHasPlayedVariant::RuNonConst);

        const auto sleep_ru = InspectPe32Export(ru_bin / "TMRtl.dll", bw::kExportSysSleep);
        BW_EXPECT_MSG(sleep_ru.file_ok && sleep_ru.found && sleep_ru.rva == 0x0005EE40u &&
                          sleep_ru.prologue.size() >= 12u &&
                          sleep_ru.prologue[0] == 0x8Bu && sleep_ru.prologue[1] == 0x44u &&
                          sleep_ru.prologue[2] == 0x24u && sleep_ru.prologue[3] == 0x04u &&
                          sleep_ru.prologue[4] == 0x50u && sleep_ru.prologue[11] == 0xC3u,
                      "RU TMRtl.dll Sys_Sleep export must match 0x6045EE40 __cdecl ret 0");

        VerifyDualDepotSignature("RU", ru_bin, bw::kSigUtopiaOnChunkChanged, false);
        VerifyDualDepotSignature("RU", ru_bin, bw::kSigUtopiaGuiUp, false);
        VerifyDualDepotSignature("RU", ru_bin, bw::kSigUtopiaGuiDown, false);
    }
}

BW_TEST(BootStabilityCleanRoomLuaMicroScriptsBehaviorAndParity) {
    const std::filesystem::path repo_root =
        std::filesystem::path(__FILE__).parent_path().parent_path();
    const std::filesystem::path lua_dir = repo_root / "bw_data_original" / "gui" / "lua";

    // 1. check_gameover_load.lua: <= 15 lines, uses real Game_IsLoadEnabled(), never GUI_IsLoad().
    {
        bool ok = false;
        const auto lines = ReadFileLines(lua_dir / "check_gameover_load.lua", ok);
        BW_EXPECT_MSG(ok, "Missing bw_data_original/gui/lua/check_gameover_load.lua");
        BW_EXPECT(lines.size() > 0u && lines.size() <= 15u);

        std::string full;
        for (const auto& l : lines) {
            full.append(l);
            full.push_back('\n');
        }
        BW_EXPECT(full.find("include(\"game\")") != std::string::npos);
        BW_EXPECT(full.find("include(\"gui\")") != std::string::npos);
        BW_EXPECT(full.find("Game_IsLoadEnabled()") != std::string::npos);
        BW_EXPECT(full.find("GUI_IsLoad") == std::string::npos);
        BW_EXPECT(full.find("txt_load_game") != std::string::npos);
        BW_EXPECT(full.find("bt_load") != std::string::npos);
    }

    // 2. prepare_input.lua: <= 15 lines, exact formula parity with C++ MouseSensitivityToSliderPos
    //    and MouseSliderPosToSensitivity across all 101 slider positions [0..100].
    {
        bool ok = false;
        const auto lines = ReadFileLines(lua_dir / "prepare_input.lua", ok);
        BW_EXPECT_MSG(ok, "Missing bw_data_original/gui/lua/prepare_input.lua");
        BW_EXPECT(lines.size() > 0u && lines.size() <= 15u);

        std::string full;
        for (const auto& l : lines) {
            full.append(l);
            full.push_back('\n');
        }
        BW_EXPECT(full.find("include(\"gui\")") != std::string::npos);
        BW_EXPECT(full.find("in_mouseSensitivity") != std::string::npos);
        BW_EXPECT(full.find("mouse/smooth") != std::string::npos);
        BW_EXPECT(full.find("in_mouseInvert") != std::string::npos);
        BW_EXPECT(full.find("in_enableJoystick") != std::string::npos);

        // Parse the actual offset and multiplier from prepare_input.lua and verify behaviorally
        // that the Lua formula matches C++ MouseSensitivityToSliderPos / MouseSliderPosToSensitivity
        // for every slider position [0..100] and out-of-range inputs.
        std::smatch m;
        const std::regex formula_re(
            R"(math\.floor\(\(sens\s*-\s*([0-9]+(?:\.[0-9]+)?)\)\s*\*\s*([0-9]+(?:\.[0-9]+)?)\s*\+\s*0\.5\))");
        BW_EXPECT_MSG(std::regex_search(full, m, formula_re),
                      "prepare_input.lua must use fine-grained math.floor((sens - offset) * scale + 0.5)");
        if (m.size() == 3) {
            const double lua_offset = std::stod(m[1].str());
            const double lua_scale = std::stod(m[2].str());
            BW_EXPECT(std::fabs(lua_offset - static_cast<double>(bw::kMouseSliderMinSensitivity)) < 1e-9);
            BW_EXPECT(std::fabs(lua_scale - (1.0 / static_cast<double>(bw::kMouseSliderStep))) < 1e-9);

            auto eval_lua_prepare_input = [&](double sens) -> int32_t {
                int32_t pos = static_cast<int32_t>(std::floor((sens - lua_offset) * lua_scale + 0.5));
                if (pos < 0) pos = 0;
                else if (pos > 100) pos = 100;
                return pos;
            };

            for (int32_t pos = 0; pos <= 100; ++pos) {
                const float written_sens = bw::MouseSliderPosToSensitivity(pos);
                const int32_t displayed_pos = eval_lua_prepare_input(static_cast<double>(written_sens));
                BW_EXPECT(displayed_pos == pos);
            }
            // Verify clamping matches for fractional values below min and above max.
            BW_EXPECT(eval_lua_prepare_input(0.1) == 0);
            BW_EXPECT(eval_lua_prepare_input(0.8) == 1);
            BW_EXPECT(eval_lua_prepare_input(4.0) == 14);
            BW_EXPECT(eval_lua_prepare_input(4.25) == 15);
            BW_EXPECT(eval_lua_prepare_input(8.0) == 30);
            BW_EXPECT(eval_lua_prepare_input(24.0) == 94);
            BW_EXPECT(eval_lua_prepare_input(50.0) == 100);
        }
    }
}

BW_TEST(BootStabilityStartupSleepBypassScopeAndPassthrough) {
    // Compile-time verification of TMRtl.dll::Sys_Sleep __cdecl(uint32_t) ABI.
    static_assert(std::is_same_v<bw::SysSleepFn, void(__cdecl*)(uint32_t)>,
                  "Sys_Sleep must be void __cdecl(uint32_t)");
    BW_EXPECT(bw::kStartupSettleSleepMs == 1000u);

    // Pure predicate verification: skip ONLY when active AND ms == 1000.
    BW_EXPECT(bw::ShouldSkipStartupSleep(1000u, true));
    BW_EXPECT(!bw::ShouldSkipStartupSleep(1000u, false));
    BW_EXPECT(!bw::ShouldSkipStartupSleep(0u, true));
    BW_EXPECT(!bw::ShouldSkipStartupSleep(1u, true));
    BW_EXPECT(!bw::ShouldSkipStartupSleep(20u, true));
    BW_EXPECT(!bw::ShouldSkipStartupSleep(999u, true));
    BW_EXPECT(!bw::ShouldSkipStartupSleep(1001u, true));
    BW_EXPECT(!bw::ShouldSkipStartupSleep(2000u, true));

    std::vector<uint32_t> forwarded;
    auto record_orig = [&](uint32_t ms) { forwarded.push_back(ms); };

    // Out-of-scope calls (including ms == 1000) always forward untouched to original Sys_Sleep.
    BW_EXPECT(!bw::IsSkipStartupSleepActive());
    BW_EXPECT(!bw::DispatchSysSleep(1000u, true, record_orig));
    BW_EXPECT(!bw::DispatchSysSleep(20u, true, record_orig));
    BW_EXPECT(forwarded.size() == 2u && forwarded[0] == 1000u && forwarded[1] == 20u);
    forwarded.clear();

    // Disabled guard leaves thread-local flag untouched and forwards ms == 1000.
    {
        const bw::ScopedSkipStartupSleep disabled_guard(false);
        BW_EXPECT(!bw::IsSkipStartupSleepActive());
        BW_EXPECT(!bw::DispatchSysSleep(1000u, true, record_orig));
    }
    BW_EXPECT(forwarded.size() == 1u && forwarded[0] == 1000u);
    forwarded.clear();

    // Inside ScopedSkipStartupSleep: ms == 1000 skips, non-1000 forwards, inactive patch forwards.
    {
        const bw::ScopedSkipStartupSleep guard;
        BW_EXPECT(bw::IsSkipStartupSleepActive());

        // In-scope ms == 1000 skipped when patch is active.
        BW_EXPECT(bw::DispatchSysSleep(1000u, true, record_orig));
        BW_EXPECT(forwarded.empty());

        // In-scope ms != 1000 forwarded untouched.
        BW_EXPECT(!bw::DispatchSysSleep(0u, true, record_orig));
        BW_EXPECT(!bw::DispatchSysSleep(20u, true, record_orig));
        BW_EXPECT(!bw::DispatchSysSleep(999u, true, record_orig));
        BW_EXPECT(!bw::DispatchSysSleep(1001u, true, record_orig));
        BW_EXPECT(forwarded.size() == 4u &&
                  forwarded[0] == 0u && forwarded[1] == 20u &&
                  forwarded[2] == 999u && forwarded[3] == 1001u);
        forwarded.clear();

        // In-scope ms == 1000 forwards untouched when patch_active is false (unloaded/teardown).
        BW_EXPECT(!bw::DispatchSysSleep(1000u, false, record_orig));
        BW_EXPECT(forwarded.size() == 1u && forwarded[0] == 1000u);
        forwarded.clear();

        // Nested guard preserves active state until outer guard exits.
        {
            const bw::ScopedSkipStartupSleep nested_guard;
            BW_EXPECT(bw::IsSkipStartupSleepActive());
            BW_EXPECT(bw::DispatchSysSleep(1000u, true, record_orig));
            BW_EXPECT(forwarded.empty());
        }
        BW_EXPECT(bw::IsSkipStartupSleepActive());
        BW_EXPECT(bw::DispatchSysSleep(1000u, true, record_orig));
        BW_EXPECT(forwarded.empty());

        // Thread-local isolation: another thread sees inactive scope and forwards ms == 1000.
        bool other_thread_active = true;
        bool other_thread_skipped = true;
        uint32_t other_thread_ms = 0u;
        std::thread worker([&]() {
            other_thread_active = bw::IsSkipStartupSleepActive();
            other_thread_skipped = bw::DispatchSysSleep(
                1000u, true, [&](uint32_t ms) { other_thread_ms = ms; });
        });
        worker.join();
        BW_EXPECT(!other_thread_active);
        BW_EXPECT(!other_thread_skipped);
        BW_EXPECT(other_thread_ms == 1000u);
    }

    // Scope ended (matching exit before ApplyBootCVars / RequestAudioResync): ms == 1000 forwards.
    BW_EXPECT(!bw::IsSkipStartupSleepActive());
    BW_EXPECT(!bw::DispatchSysSleep(1000u, true, record_orig));
    BW_EXPECT(forwarded.size() == 1u && forwarded[0] == 1000u);
    forwarded.clear();

    // Exception-safe RAII restore: throwing inside scope restores flag to false.
    bool caught = false;
    try {
        const bw::ScopedSkipStartupSleep guard;
        BW_EXPECT(bw::IsSkipStartupSleepActive());
        BW_EXPECT(bw::DispatchSysSleep(1000u, true, record_orig));
        throw std::runtime_error("simulated InitializeShooterEngine exception");
    } catch (const std::runtime_error&) {
        caught = true;
    }
    BW_EXPECT(caught);
    BW_EXPECT(!bw::IsSkipStartupSleepActive());
    BW_EXPECT(!bw::DispatchSysSleep(1000u, true, record_orig));
    BW_EXPECT(forwarded.size() == 1u && forwarded[0] == 1000u);
}
