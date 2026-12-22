#include "common/bw_game_env.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <vector>

namespace bw {

namespace {

constexpr std::string_view kExportVideoHasPlayedEn = "?HasPlayed@Video@tm_video@@QBE_NXZ";
constexpr std::string_view kExportVideoHasPlayedRu = "?HasPlayed@Video@tm_video@@QAE_NXZ";

char ToLowerAsciiChar(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (ToLowerAsciiChar(a[i]) != ToLowerAsciiChar(b[i])) {
            return false;
        }
    }
    return true;
}

bool RvaToFileOffset(const IMAGE_NT_HEADERS32* nt,
                     const IMAGE_SECTION_HEADER* sections,
                     uint32_t rva,
                     size_t file_size,
                     size_t& out_offset) noexcept {
    if (rva < nt->OptionalHeader.SizeOfHeaders && rva < file_size) {
        out_offset = rva;
        return true;
    }

    const uint16_t count = nt->FileHeader.NumberOfSections;
    for (uint16_t i = 0; i < count; ++i) {
        const auto& sec = sections[i];
        const uint32_t span = std::max(sec.Misc.VirtualSize, sec.SizeOfRawData);
        if (span == 0) {
            continue;
        }
        if (rva >= sec.VirtualAddress && (rva - sec.VirtualAddress) < span) {
            const uint32_t delta = rva - sec.VirtualAddress;
            if (delta >= sec.SizeOfRawData) {
                return false;
            }
            const size_t off = static_cast<size_t>(sec.PointerToRawData) + delta;
            if (off >= file_size) {
                return false;
            }
            out_offset = off;
            return true;
        }
    }
    return false;
}

bool PeFileInspectHasPlayedExports(const std::filesystem::path& pe_path,
                                   bool& out_has_en,
                                   bool& out_has_ru) {
    out_has_en = false;
    out_has_ru = false;

    std::ifstream in(pe_path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return false;
    }
    const std::streamoff end_pos = in.tellg();
    if (end_pos <= static_cast<std::streamoff>(sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    const size_t file_size = static_cast<size_t>(end_pos);
    std::vector<uint8_t> buf(file_size);
    in.seekg(0, std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(file_size))) {
        return false;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) {
        return false;
    }
    const size_t nt_off = static_cast<size_t>(dos->e_lfanew);
    if (nt_off > file_size || sizeof(IMAGE_NT_HEADERS32) > file_size - nt_off) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf.data() + nt_off);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return false;
    }

    const size_t sections_off = nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) +
                                nt->FileHeader.SizeOfOptionalHeader;
    if (sections_off > file_size ||
        static_cast<size_t>(nt->FileHeader.NumberOfSections) >
            (file_size - sections_off) / sizeof(IMAGE_SECTION_HEADER)) {
        return false;
    }
    const auto* sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(buf.data() + sections_off);

    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
        return false;
    }
    const auto& exp_dir_entry = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dir_entry.VirtualAddress == 0 || exp_dir_entry.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) {
        return false;
    }

    size_t exp_off = 0;
    if (!RvaToFileOffset(nt, sections, exp_dir_entry.VirtualAddress, file_size, exp_off) ||
        sizeof(IMAGE_EXPORT_DIRECTORY) > file_size - exp_off) {
        return false;
    }
    const auto* exp_dir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(buf.data() + exp_off);
    if (exp_dir->NumberOfNames == 0 || exp_dir->AddressOfNames == 0) {
        return true;
    }

    size_t names_off = 0;
    if (!RvaToFileOffset(nt, sections, exp_dir->AddressOfNames, file_size, names_off)) {
        return false;
    }
    if (exp_dir->NumberOfNames > (file_size - names_off) / sizeof(uint32_t)) {
        return false;
    }

    const auto* name_rvas = reinterpret_cast<const uint32_t*>(buf.data() + names_off);
    for (uint32_t i = 0; i < exp_dir->NumberOfNames; ++i) {
        size_t str_off = 0;
        if (!RvaToFileOffset(nt, sections, name_rvas[i], file_size, str_off)) {
            continue;
        }
        const char* start = reinterpret_cast<const char*>(buf.data() + str_off);
        const size_t max_len = file_size - str_off;
        const void* nul = std::memchr(start, '\0', max_len);
        if (!nul) {
            continue;
        }
        const size_t len = static_cast<size_t>(static_cast<const char*>(nul) - start);
        const std::string_view sym(start, len);
        if (sym == kExportVideoHasPlayedEn) {
            out_has_en = true;
        } else if (sym == kExportVideoHasPlayedRu) {
            out_has_ru = true;
        }
    }
    return true;
}

} // namespace

std::string_view ToString(GameEdition edition) {
    switch (edition) {
        case GameEdition::SteamEn2006: return "Steam EN 2006";
        case GameEdition::SteamRu2005: return "Steam RU 2005";
        case GameEdition::Unknown:     return "Unknown";
    }
    return "Unknown";
}

ResolvedGamePaths ResolveGamePaths(const std::filesystem::path& module_dir) {
    ResolvedGamePaths res{};
    if (module_dir.empty()) {
        return res;
    }

    const std::filesystem::path cleaned = module_dir.lexically_normal();
    std::filesystem::path trimmed = cleaned;
    if (trimmed.filename().empty() && trimmed.has_parent_path()) {
        trimmed = trimmed.parent_path();
    }

    const std::string leaf = trimmed.filename().string();
    if (EqualsIgnoreCaseAscii(leaf, "bin") && trimmed.has_parent_path()) {
        res.bin_dir = trimmed;
        res.game_root = trimmed.parent_path();
        return res;
    }

    std::error_code ec;
    const std::filesystem::path sub_bin = trimmed / "Bin";
    if (std::filesystem::is_directory(sub_bin, ec)) {
        res.game_root = trimmed;
        res.bin_dir = sub_bin;
        return res;
    }

    if (trimmed.has_parent_path() &&
        std::filesystem::is_directory(trimmed.parent_path() / "data", ec) &&
        !std::filesystem::is_directory(trimmed / "data", ec)) {
        res.bin_dir = trimmed;
        res.game_root = trimmed.parent_path();
        return res;
    }

    res.bin_dir = trimmed;
    res.game_root = trimmed.has_parent_path() ? trimmed.parent_path() : trimmed;
    return res;
}

GameEdition DetectGameEdition(const std::filesystem::path& bin_dir) {
    if (bin_dir.empty()) {
        return GameEdition::Unknown;
    }
    bool has_en = false;
    bool has_ru = false;
    if (!PeFileInspectHasPlayedExports(bin_dir / "TMVideo.dll", has_en, has_ru)) {
        return GameEdition::Unknown;
    }
    if (has_en) {
        return GameEdition::SteamEn2006;
    }
    if (has_ru) {
        return GameEdition::SteamRu2005;
    }
    return GameEdition::Unknown;
}

std::filesystem::path GetModuleFilePath(HMODULE module) {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        const DWORD len = GetModuleFileNameW(module, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) {
            return {};
        }
        if (len < buf.size() - 1) {
            buf.resize(len);
            return std::filesystem::path(buf);
        }
        if (buf.size() >= 32768) {
            return {};
        }
        buf.resize(buf.size() * 2);
    }
}

std::filesystem::path GetModuleDirectory(HMODULE module) {
    const std::filesystem::path file_path = GetModuleFilePath(module);
    if (file_path.empty()) {
        return {};
    }
    return file_path.parent_path();
}

std::string WideToUtf8(std::wstring_view wide) {
    if (wide.empty()) {
        return {};
    }
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(std::string_view utf8) {
    if (utf8.empty()) {
        return {};
    }
    const int needed = MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) {
        return {};
    }
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed);
    return out;
}

} // namespace bw
