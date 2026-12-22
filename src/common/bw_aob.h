#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace bw {

struct AoBPattern {
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> mask; // 1 = exact match, 0 = wildcard (?? / ?)
    size_t anchor_index = 0;   // index of first non-wildcard byte

    bool Valid() const noexcept {
        return !bytes.empty() && bytes.size() == mask.size() &&
               anchor_index < mask.size() && mask[anchor_index] != 0;
    }

    size_t Size() const noexcept { return bytes.size(); }

    // Parses space-separated hex bytes with '?' or '??' wildcards.
    // Returns std::nullopt on syntax errors, empty input, or all-wildcard patterns.
    static std::optional<AoBPattern> Parse(std::string_view pattern_str);
};

struct ModuleMatch {
    uintptr_t address = 0;
    uint32_t rva = 0;
};

struct PeFileMatch {
    uint32_t rva = 0;
    uint32_t preferred_va = 0;
    uint32_t file_offset = 0;
};

struct PeFileScanResult {
    bool ok = false;
    std::string error;
    uint32_t image_base = 0;
    std::vector<PeFileMatch> matches;
};

// Scans a raw byte buffer for all occurrences of `pattern`.
std::vector<size_t> ScanBuffer(const uint8_t* data, size_t size, const AoBPattern& pattern);

// Scans a loaded Win32 PE32 module in memory (ASLR-safe).
// When section_name is empty, scans all executable sections (IMAGE_SCN_MEM_EXECUTE).
std::vector<ModuleMatch> ScanModule(HMODULE module,
                                    const AoBPattern& pattern,
                                    std::string_view section_name = {});

// Convenience wrapper that returns the match address ONLY when exactly 1 match exists.
std::optional<uintptr_t> FindUniqueInModule(HMODULE module,
                                            const AoBPattern& pattern,
                                            std::string_view section_name = {});

// Scans an in-memory PE32 file image (raw on-disk bytes) without loading or executing it.
PeFileScanResult ScanPeFileBytes(const uint8_t* file_data,
                                 size_t file_size,
                                 const AoBPattern& pattern,
                                 std::string_view section_name = {});

// Reads a PE32 file from disk and scans its sections without loading or executing it.
PeFileScanResult ScanPeFile(const std::filesystem::path& pe_path,
                            const AoBPattern& pattern,
                            std::string_view section_name = {});

} // namespace bw
