#include "common/bw_aob.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>

namespace bw {

namespace {

int HexDigitValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool MatchesSectionFilter(const IMAGE_SECTION_HEADER& sec, std::string_view section_name) {
    if (section_name.empty()) {
        return (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    }

    char name_buf[9]{};
    std::memcpy(name_buf, sec.Name, 8);
    return section_name == std::string_view(name_buf);
}

} // namespace

std::optional<AoBPattern> AoBPattern::Parse(std::string_view pattern_str) {
    AoBPattern pat{};
    bool has_anchor = false;

    size_t i = 0;
    const size_t n = pattern_str.size();
    while (i < n) {
        while (i < n && std::isspace(static_cast<unsigned char>(pattern_str[i]))) {
            ++i;
        }
        if (i >= n) {
            break;
        }

        const size_t start = i;
        while (i < n && !std::isspace(static_cast<unsigned char>(pattern_str[i]))) {
            ++i;
        }
        const std::string_view token = pattern_str.substr(start, i - start);

        if (token == "?" || token == "??") {
            pat.bytes.push_back(0);
            pat.mask.push_back(0);
        } else if (token.size() == 2) {
            const int hi = HexDigitValue(token[0]);
            const int lo = HexDigitValue(token[1]);
            if (hi < 0 || lo < 0) {
                return std::nullopt;
            }
            if (!has_anchor) {
                pat.anchor_index = pat.bytes.size();
                has_anchor = true;
            }
            pat.bytes.push_back(static_cast<uint8_t>((hi << 4) | lo));
            pat.mask.push_back(1);
        } else {
            return std::nullopt;
        }
    }

    if (!has_anchor || !pat.Valid()) {
        return std::nullopt;
    }
    return pat;
}

std::vector<size_t> ScanBuffer(const uint8_t* data, size_t size, const AoBPattern& pattern) {
    std::vector<size_t> matches;
    if (data == nullptr || !pattern.Valid() || size < pattern.Size()) {
        return matches;
    }

    const size_t pat_len = pattern.Size();
    const size_t anchor_idx = pattern.anchor_index;
    const uint8_t anchor_byte = pattern.bytes[anchor_idx];
    const size_t max_start = size - pat_len;

    size_t search_pos = anchor_idx;
    const size_t max_anchor_pos = max_start + anchor_idx;

    while (search_pos <= max_anchor_pos) {
        const size_t remaining = (max_anchor_pos - search_pos) + 1;
        const void* found = std::memchr(data + search_pos, anchor_byte, remaining);
        if (found == nullptr) {
            break;
        }

        const size_t anchor_pos = static_cast<size_t>(static_cast<const uint8_t*>(found) - data);
        const size_t start = anchor_pos - anchor_idx;

        bool matched = true;
        for (size_t j = 0; j < pat_len; ++j) {
            if (pattern.mask[j] != 0 && data[start + j] != pattern.bytes[j]) {
                matched = false;
                break;
            }
        }

        if (matched) {
            matches.push_back(start);
        }

        search_pos = anchor_pos + 1;
    }

    return matches;
}

std::vector<ModuleMatch> ScanModule(HMODULE module,
                                    const AoBPattern& pattern,
                                    std::string_view section_name) {
    std::vector<ModuleMatch> results;
    if (module == nullptr || !pattern.Valid()) {
        return results;
    }

    const auto* base = reinterpret_cast<const uint8_t*>(module);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
        return results;
    }

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return results;
    }

    const uint32_t image_size = nt->OptionalHeader.SizeOfImage;
    const WORD num_sections = nt->FileHeader.NumberOfSections;
    const IMAGE_SECTION_HEADER* sections = IMAGE_FIRST_SECTION(nt);

    for (WORD i = 0; i < num_sections; ++i) {
        const IMAGE_SECTION_HEADER& sec = sections[i];
        if (!MatchesSectionFilter(sec, section_name)) {
            continue;
        }
        if (sec.VirtualAddress >= image_size) {
            continue;
        }

        uint32_t sec_size = sec.Misc.VirtualSize != 0 ? sec.Misc.VirtualSize : sec.SizeOfRawData;
        const uint32_t max_avail = image_size - sec.VirtualAddress;
        sec_size = std::min(sec_size, max_avail);

        const auto offsets = ScanBuffer(base + sec.VirtualAddress, sec_size, pattern);
        for (size_t off : offsets) {
            const uint32_t rva = sec.VirtualAddress + static_cast<uint32_t>(off);
            const uintptr_t addr = reinterpret_cast<uintptr_t>(base) + rva;
            results.push_back(ModuleMatch{addr, rva});
        }
    }

    return results;
}

std::optional<uintptr_t> FindUniqueInModule(HMODULE module,
                                            const AoBPattern& pattern,
                                            std::string_view section_name) {
    const auto matches = ScanModule(module, pattern, section_name);
    if (matches.size() != 1) {
        return std::nullopt;
    }
    return matches[0].address;
}

PeFileScanResult ScanPeFileBytes(const uint8_t* file_data,
                                 size_t file_size,
                                 const AoBPattern& pattern,
                                 std::string_view section_name) {
    PeFileScanResult result{};

    if (!pattern.Valid()) {
        result.error = "Invalid AoB pattern";
        return result;
    }
    if (file_data == nullptr || file_size < sizeof(IMAGE_DOS_HEADER)) {
        result.error = "File too small for DOS header";
        return result;
    }

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, file_data, sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) {
        result.error = "Invalid DOS signature";
        return result;
    }
    if (dos.e_lfanew <= 0 ||
        static_cast<size_t>(dos.e_lfanew) > file_size ||
        file_size - static_cast<size_t>(dos.e_lfanew) < sizeof(IMAGE_NT_HEADERS32)) {
        result.error = "Invalid e_lfanew or truncated NT headers";
        return result;
    }

    const size_t nt_offset = static_cast<size_t>(dos.e_lfanew);
    IMAGE_NT_HEADERS32 nt{};
    std::memcpy(&nt, file_data + nt_offset, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE) {
        result.error = "Invalid NT signature";
        return result;
    }
    if (nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        result.error = "Not a 32-bit PE32 image";
        return result;
    }

    const size_t sec_table_offset =
        nt_offset + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    const size_t num_sections = nt.FileHeader.NumberOfSections;
    const size_t sec_table_bytes = num_sections * sizeof(IMAGE_SECTION_HEADER);
    if (sec_table_offset > file_size || file_size - sec_table_offset < sec_table_bytes) {
        result.error = "Truncated PE section table";
        return result;
    }

    result.image_base = nt.OptionalHeader.ImageBase;
    result.ok = true;

    for (size_t i = 0; i < num_sections; ++i) {
        IMAGE_SECTION_HEADER sec{};
        std::memcpy(&sec, file_data + sec_table_offset + i * sizeof(IMAGE_SECTION_HEADER), sizeof(sec));
        if (!MatchesSectionFilter(sec, section_name)) {
            continue;
        }
        if (sec.PointerToRawData >= file_size || sec.SizeOfRawData == 0) {
            continue;
        }

        const size_t raw_avail = std::min<size_t>(sec.SizeOfRawData, file_size - sec.PointerToRawData);
        const size_t scan_size = (sec.Misc.VirtualSize != 0)
                                     ? std::min<size_t>(sec.Misc.VirtualSize, raw_avail)
                                     : raw_avail;

        const auto offsets = ScanBuffer(file_data + sec.PointerToRawData, scan_size, pattern);
        for (size_t off : offsets) {
            const uint32_t file_off = sec.PointerToRawData + static_cast<uint32_t>(off);
            const uint32_t rva = sec.VirtualAddress + static_cast<uint32_t>(off);
            const uint32_t pref_va = result.image_base + rva;
            result.matches.push_back(PeFileMatch{rva, pref_va, file_off});
        }
    }

    return result;
}

PeFileScanResult ScanPeFile(const std::filesystem::path& pe_path,
                            const AoBPattern& pattern,
                            std::string_view section_name) {
    PeFileScanResult result{};

    std::ifstream in(pe_path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        result.error = "Failed to open PE file: " + pe_path.string();
        return result;
    }

    const std::streamoff end_pos = in.tellg();
    if (end_pos <= 0) {
        result.error = "PE file is empty: " + pe_path.string();
        return result;
    }

    std::vector<uint8_t> buffer(static_cast<size_t>(end_pos));
    in.seekg(0, std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(buffer.data()), end_pos)) {
        result.error = "Failed to read PE file: " + pe_path.string();
        return result;
    }

    return ScanPeFileBytes(buffer.data(), buffer.size(), pattern, section_name);
}

} // namespace bw
