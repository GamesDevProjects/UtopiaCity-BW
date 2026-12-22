#include "test_harness.h"

#include "common/bw_aob.h"
#include "common/bw_signatures.h"

#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <vector>

namespace {

std::string GetEnvString(const char* name) {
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

// Builds a minimal valid 32-bit PE32 image with one executable .text section
// and one non-executable .rdata section for offline unit tests.
std::vector<uint8_t> BuildSyntheticPe32(const std::vector<uint8_t>& text_bytes,
                                        const std::vector<uint8_t>& rdata_bytes,
                                        uint32_t image_base = 0x10000000u) {
    constexpr uint32_t kTextRawOff = 0x200;
    constexpr uint32_t kTextRawSize = 0x200;
    constexpr uint32_t kRdataRawOff = 0x400;
    constexpr uint32_t kRdataRawSize = 0x200;
    constexpr uint32_t kTotalFileSize = 0x600;

    std::vector<uint8_t> img(kTotalFileSize, 0);

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(img.data() + dos->e_lfanew);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = image_base;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = 0x3000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;

    IMAGE_SECTION_HEADER* secs = IMAGE_FIRST_SECTION(nt);
    std::memcpy(secs[0].Name, ".text", 5);
    secs[0].Misc.VirtualSize = static_cast<DWORD>(text_bytes.size());
    secs[0].VirtualAddress = 0x1000;
    secs[0].SizeOfRawData = kTextRawSize;
    secs[0].PointerToRawData = kTextRawOff;
    secs[0].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

    std::memcpy(secs[1].Name, ".rdata", 6);
    secs[1].Misc.VirtualSize = static_cast<DWORD>(rdata_bytes.size());
    secs[1].VirtualAddress = 0x2000;
    secs[1].SizeOfRawData = kRdataRawSize;
    secs[1].PointerToRawData = kRdataRawOff;
    secs[1].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    if (!text_bytes.empty()) {
        std::memcpy(img.data() + kTextRawOff, text_bytes.data(),
                    std::min<size_t>(text_bytes.size(), kTextRawSize));
    }
    if (!rdata_bytes.empty()) {
        std::memcpy(img.data() + kRdataRawOff, rdata_bytes.data(),
                    std::min<size_t>(rdata_bytes.size(), kRdataRawSize));
    }
    return img;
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

void VerifyDepotSignatures(const char* depot_label,
                           const std::filesystem::path& bin_dir,
                           bool is_en) {
    std::map<std::string, std::vector<uint32_t>> reloc_cache;

    for (const auto& sig : bw::kStage1Signatures) {
        const auto pat = bw::AoBPattern::Parse(sig.pattern);
        BW_EXPECT_MSG(pat.has_value(), std::string(sig.name) + ": pattern failed to parse");
        if (!pat.has_value()) {
            continue;
        }

        const std::filesystem::path dll_path = bin_dir / sig.module_name;
        const bw::PeFileScanResult scan = bw::ScanPeFile(dll_path, *pat);
        BW_EXPECT_MSG(scan.ok, std::string(depot_label) + " " + sig.name + ": " + scan.error);
        if (!scan.ok) {
            continue;
        }

        const uint32_t expected_va = is_en ? sig.expected_en_va : sig.expected_ru_va;
        char detail[256]{};
        std::snprintf(detail, sizeof(detail), "%s %s (%s): hits=%zu expected=0x%08X",
                      depot_label, sig.name, sig.module_name, scan.matches.size(), expected_va);
        BW_EXPECT_MSG(scan.matches.size() == 1, detail);

        if (scan.matches.size() == 1) {
            char va_detail[256]{};
            std::snprintf(va_detail, sizeof(va_detail),
                          "%s %s: got VA 0x%08X, expected 0x%08X",
                          depot_label, sig.name, scan.matches[0].preferred_va, expected_va);
            BW_EXPECT_MSG(scan.matches[0].preferred_va == expected_va, va_detail);

            // Verify every PE relocation byte overlapping the matched pattern is wildcarded.
            auto it = reloc_cache.find(sig.module_name);
            if (it == reloc_cache.end()) {
                std::vector<uint32_t> rvas;
                BW_EXPECT_MSG(ExtractPe32RelocationRvas(dll_path, rvas),
                              std::string(depot_label) + " " + sig.module_name + ": failed to parse .reloc");
                it = reloc_cache.emplace(sig.module_name, std::move(rvas)).first;
            }

            const uint32_t match_start = scan.matches[0].rva;
            const uint32_t match_end = match_start + static_cast<uint32_t>(pat->Size());
            for (uint32_t reloc_rva : it->second) {
                const uint32_t reloc_end = reloc_rva + 4u;
                if (reloc_end <= match_start || reloc_rva >= match_end) {
                    continue;
                }
                const uint32_t ov_start = std::max(match_start, reloc_rva);
                const uint32_t ov_end = std::min(match_end, reloc_end);
                for (uint32_t r = ov_start; r < ov_end; ++r) {
                    const size_t pat_idx = static_cast<size_t>(r - match_start);
                    char reloc_msg[256]{};
                    std::snprintf(reloc_msg, sizeof(reloc_msg),
                                  "%s %s: unmasked PE relocation byte at pattern index %zu (RVA 0x%08X)",
                                  depot_label, sig.name, pat_idx, r);
                    BW_EXPECT_MSG(pat->mask[pat_idx] == 0, reloc_msg);
                }
            }
        }
    }
}

} // namespace

BW_TEST(AoBPatternParseValidAndInvalid) {
    const auto p1 = bw::AoBPattern::Parse("83 EC 24 ?? ?? ? 53");
    BW_EXPECT(p1.has_value());
    if (p1.has_value()) {
        BW_EXPECT(p1->Size() == 7);
        BW_EXPECT(p1->anchor_index == 0);
        BW_EXPECT(p1->bytes[0] == 0x83 && p1->mask[0] == 1);
        BW_EXPECT(p1->mask[3] == 0 && p1->mask[4] == 0 && p1->mask[5] == 0);
        BW_EXPECT(p1->bytes[6] == 0x53 && p1->mask[6] == 1);
    }

    const auto leading_wc = bw::AoBPattern::Parse("?? ?? 6a ff");
    BW_EXPECT(leading_wc.has_value());
    if (leading_wc.has_value()) {
        BW_EXPECT(leading_wc->anchor_index == 2);
        BW_EXPECT(leading_wc->bytes[2] == 0x6A);
        BW_EXPECT(leading_wc->bytes[3] == 0xFF);
    }

    BW_EXPECT(!bw::AoBPattern::Parse("").has_value());
    BW_EXPECT(!bw::AoBPattern::Parse("   \t\n  ").has_value());
    BW_EXPECT(!bw::AoBPattern::Parse("?? ?? ??").has_value());
    BW_EXPECT(!bw::AoBPattern::Parse("8").has_value());
    BW_EXPECT(!bw::AoBPattern::Parse("ZZ 00").has_value());
    BW_EXPECT(!bw::AoBPattern::Parse("123").has_value());
}

BW_TEST(AoBScanBufferWildcardsAndOverlaps) {
    const std::vector<uint8_t> buf = {
        0x90, 0x68, 0x11, 0x22, 0x33, 0x44, 0x64, 0xA1,
        0x90, 0x68, 0xAA, 0xBB, 0xCC, 0xDD, 0x64, 0xA1
    };

    const auto pat = bw::AoBPattern::Parse("?? 68 ?? ?? ?? ?? 64 A1");
    BW_EXPECT(pat.has_value());
    if (pat.has_value()) {
        const auto hits = bw::ScanBuffer(buf.data(), buf.size(), *pat);
        BW_EXPECT(hits.size() == 2);
        if (hits.size() == 2) {
            BW_EXPECT(hits[0] == 0);
            BW_EXPECT(hits[1] == 8);
        }
    }

    const std::vector<uint8_t> overlap = {0xAA, 0xAA, 0xAA, 0xAA};
    const auto pat_aa = bw::AoBPattern::Parse("AA AA");
    BW_EXPECT(pat_aa.has_value());
    if (pat_aa.has_value()) {
        const auto hits = bw::ScanBuffer(overlap.data(), overlap.size(), *pat_aa);
        BW_EXPECT(hits.size() == 3);
    }

    const auto too_long = bw::AoBPattern::Parse("01 02 03 04 05");
    BW_EXPECT(too_long.has_value());
    if (too_long.has_value()) {
        BW_EXPECT(bw::ScanBuffer(overlap.data(), overlap.size(), *too_long).empty());
    }
}

BW_TEST(AoBScanSyntheticPe32AndSectionFilters) {
    const std::vector<uint8_t> text = {
        0x55, 0x8B, 0xEC, 0x68, 0x12, 0x34, 0x56, 0x78, 0xC3
    };
    const std::vector<uint8_t> rdata = {
        0x55, 0x8B, 0xEC, 0x68, 0x99, 0x88, 0x77, 0x66, 0xC3
    };
    const auto pe = BuildSyntheticPe32(text, rdata, 0x61000000u);

    const auto pat = bw::AoBPattern::Parse("55 8B EC 68 ?? ?? ?? ?? C3");
    BW_EXPECT(pat.has_value());
    if (pat.has_value()) {
        // Default executable-only scan finds ONLY .text (not .rdata).
        const auto exec_res = bw::ScanPeFileBytes(pe.data(), pe.size(), *pat);
        BW_EXPECT(exec_res.ok);
        BW_EXPECT(exec_res.matches.size() == 1);
        if (exec_res.matches.size() == 1) {
            BW_EXPECT(exec_res.matches[0].rva == 0x1000u);
            BW_EXPECT(exec_res.matches[0].preferred_va == 0x61001000u);
            BW_EXPECT(exec_res.matches[0].file_offset == 0x200u);
        }

        // Explicit .rdata scan finds ONLY .rdata.
        const auto rdata_res = bw::ScanPeFileBytes(pe.data(), pe.size(), *pat, ".rdata");
        BW_EXPECT(rdata_res.ok);
        BW_EXPECT(rdata_res.matches.size() == 1);
        if (rdata_res.matches.size() == 1) {
            BW_EXPECT(rdata_res.matches[0].rva == 0x2000u);
            BW_EXPECT(rdata_res.matches[0].preferred_va == 0x61002000u);
        }

        // Truncated/corrupt PE is rejected cleanly.
        const auto bad = bw::ScanPeFileBytes(pe.data(), 16, *pat);
        BW_EXPECT(!bad.ok);
    }
}

BW_TEST(AoBScanLoadedCurrentModule) {
    // Verifies in-memory PE32 ScanModule succeeds on the live bw_tests.exe process image.
    const HMODULE self = GetModuleHandleA(nullptr);
    BW_EXPECT(self != nullptr);
    const auto pat = bw::AoBPattern::Parse("55 8B EC");
    BW_EXPECT(pat.has_value());
    if (self && pat.has_value()) {
        const auto hits = bw::ScanModule(self, *pat);
        BW_EXPECT(!hits.empty());
    }
}

BW_TEST(Stage1SignaturesAreAslrSafe) {
    BW_EXPECT(bw::kStage1Signatures.size() == 8);
    for (const auto& sig : bw::kStage1Signatures) {
        const auto pat = bw::AoBPattern::Parse(sig.pattern);
        BW_EXPECT_MSG(pat.has_value(), sig.name);
        if (!pat.has_value()) {
            continue;
        }
        // Every wildcard run must cover at least a full 4-byte 32-bit relocated address.
        size_t i = 0;
        while (i < pat->Size()) {
            if (pat->mask[i] == 0) {
                size_t run = 0;
                while (i < pat->Size() && pat->mask[i] == 0) {
                    ++run;
                    ++i;
                }
                BW_EXPECT_MSG(run >= 4 && (run % 4) == 0,
                              std::string(sig.name) + ": wildcard run must mask full 4-byte addresses");
            } else {
                ++i;
            }
        }
    }
}

BW_TEST(Stage1SignaturesVerifySteamEnAndRuDepots) {
    const std::string en_bin = GetEnvString("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvString("BW_STEAM_RU_BIN");

    if (en_bin.empty() && ru_bin.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping live depot scan)\n");
        return;
    }

    if (!en_bin.empty()) {
        std::printf("    Scanning Steam EN Bin: %s\n", en_bin.c_str());
        VerifyDepotSignatures("EN", en_bin, true);
    }
    if (!ru_bin.empty()) {
        std::printf("    Scanning Steam RU Bin: %s\n", ru_bin.c_str());
        VerifyDepotSignatures("RU", ru_bin, false);
    }
}
