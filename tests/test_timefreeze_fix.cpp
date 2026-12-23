#include "test_harness.h"

#include "common/bw_aob.h"
#include "common/bw_signatures.h"
#include "hook/patch_frame_pacer.h"
#include "hook/patch_timefreeze_fix.h"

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
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

bool ApproxEqual(double a, double b, double eps = 1e-4) {
    return std::fabs(a - b) <= eps;
}

std::string GetEnvTrimmed(const char* name) {
    const char* val = std::getenv(name);
    if (!val) {
        return {};
    }
    std::string s(val);
    while (!s.empty() &&
           (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    size_t start = 0u;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t')) {
        ++start;
    }
    return s.substr(start);
}

// ---------------------------------------------------------------------------
// Fake TMShooter.dll TimeManagerImpl::Tick (0x69040e40) simulator
// ---------------------------------------------------------------------------

struct FakeTimeManager {
    alignas(16) std::array<uint8_t, 0x500u> raw{};

    bw::TimeManagerTimeFieldsAbi& Fields() noexcept {
        return *reinterpret_cast<bw::TimeManagerTimeFieldsAbi*>(raw.data());
    }

    const bw::TimeManagerTimeFieldsAbi& Fields() const noexcept {
        return *reinterpret_cast<const bw::TimeManagerTimeFieldsAbi*>(raw.data());
    }

    void SetTimeScale(float scale) noexcept {
        *reinterpret_cast<float*>(raw.data() + bw::kTimeManagerTimeScaleOffset) = scale;
    }

    float GetTimeScale() const noexcept {
        return *reinterpret_cast<const float*>(raw.data() + bw::kTimeManagerTimeScaleOffset);
    }

    // Faithful simulation of vanilla TimeManagerImpl::Tick (0x69040ebe..0x69040f1d):
    // truncates (float)raw_delta_ms * m_fTimeScale via integer cast (no fractional carry).
    void RunVanillaTick(uint32_t raw_delta_ms) noexcept {
        auto& f = Fields();
        const float scale = GetTimeScale();
        const uint32_t truncated_scaled_ms =
            static_cast<uint32_t>(static_cast<float>(raw_delta_ms) * scale);

        f.prev_game_ms = f.cur_game_ms;
        f.cur_game_ms = f.prev_game_ms + truncated_scaled_ms;
        f.game_dt_ms = truncated_scaled_ms;
        f.game_dt_sec = static_cast<float>(truncated_scaled_ms) * 0.001f;

        f.prev_real_ms = f.cur_real_ms;
        f.cur_real_ms = f.prev_real_ms + raw_delta_ms;
        f.real_dt_ms = raw_delta_ms;
        f.real_dt_sec = static_cast<float>(raw_delta_ms) * 0.001f;
    }
};

// ---------------------------------------------------------------------------
// Fake TMPhysics.dll DRigidEngine::Do / Step (EN 0x61c36bc0 / RU 0x61c36c30)
// ---------------------------------------------------------------------------

struct FakeRigidEngine {
    alignas(16) std::array<uint8_t, 0xF00u> raw{};
    std::vector<bw::RigidTimeChannelAbi> channels;

    int step_calls = 0;
    float last_m_fTimeStep = 0.0f;
    float last_ch0_factor = 0.0f;
    float last_ch1_factor = 0.0f;
    float last_player_effective_dt = 0.0f;
    bool throw_during_step = false;

    void BindChannels() noexcept {
        bw::RigidTimeChannelAbi* begin = channels.empty() ? nullptr : channels.data();
        bw::RigidTimeChannelAbi* end = begin ? (begin + channels.size()) : nullptr;
        *reinterpret_cast<bw::RigidTimeChannelAbi**>(
            raw.data() + bw::kRigidEngineChannelsBeginOffset) = begin;
        *reinterpret_cast<bw::RigidTimeChannelAbi**>(
            raw.data() + bw::kRigidEngineChannelsEndOffset) = end;
    }

    float& TimeStepField() noexcept {
        return *reinterpret_cast<float*>(raw.data() + bw::kRigidEngineTimeStepOffset);
    }

    // Faithful Win32 x86 __thiscall simulation of TMPhysics.dll DRigidEngine::Do:
    // Loop 1: ch->dt_or_factor = (ch->cur_time_ms - ch->prev_time_ms) * 0.001f
    // Store:  m_fTimeStep (+0xe34) = ch[0].dt_or_factor
    // Loop 2: ch->dt_or_factor = ch->dt_or_factor / m_fTimeStep
    // SimStep (0x61c3683e): player_effective_dt = ch[1].dt_or_factor * m_fTimeStep
    void __thiscall OrigStep() {
        ++step_calls;
        auto* begin = *reinterpret_cast<bw::RigidTimeChannelAbi**>(
            raw.data() + bw::kRigidEngineChannelsBeginOffset);
        auto* end = *reinterpret_cast<bw::RigidTimeChannelAbi**>(
            raw.data() + bw::kRigidEngineChannelsEndOffset);
        if (begin == nullptr || end == nullptr || begin >= end) {
            return;
        }

        for (auto* ch = begin; ch != end; ++ch) {
            const uint32_t dt_ms = ch->cur_time_ms - ch->prev_time_ms;
            ch->dt_or_factor = static_cast<float>(dt_ms) * 0.001f;
        }

        const float time_step = begin[0].dt_or_factor;
        TimeStepField() = time_step;
        last_m_fTimeStep = time_step;

        for (auto* ch = begin; ch != end; ++ch) {
            ch->dt_or_factor = ch->dt_or_factor / time_step;
        }

        last_ch0_factor = begin[0].dt_or_factor;
        if (end - begin >= 2) {
            last_ch1_factor = begin[1].dt_or_factor;
            last_player_effective_dt = begin[1].dt_or_factor * time_step;
        }

        if (throw_during_step) {
            throw std::runtime_error("simulated_physics_step_exception");
        }
    }
};

static_assert(offsetof(FakeRigidEngine, raw) == 0u);

// ---------------------------------------------------------------------------
// Fake TMShooter.dll eg::Creature::TimeTick (EN 0x69146030 / RU 0x69145f40)
// ---------------------------------------------------------------------------

struct FakeCreature {
    alignas(16) std::array<uint8_t, 0x3800u> raw{};
    const FakeTimeManager* tm = nullptr;
    int tick_calls = 0;
    bool clear_cooldown_inside_orig = false;
    bool overwrite_cooldown_inside_orig = false;
    float overwrite_value = 0.0f;

    void SetType(int32_t type) noexcept {
        *reinterpret_cast<int32_t*>(raw.data() + bw::kCreatureTypeOffset) = type;
    }

    void SetCooldown(float val) noexcept {
        *reinterpret_cast<float*>(raw.data() + bw::kCreatureCooldownTimerOffset) = val;
    }

    float GetCooldown() const noexcept {
        return *reinterpret_cast<const float*>(raw.data() + bw::kCreatureCooldownTimerOffset);
    }

    // Faithful Win32 x86 __thiscall simulation of TMShooter.dll eg::Creature::TimeTick:
    // if (cooldown > 0.0f) cooldown -= g_pTimeManager->m_fUnscaledDeltaSec (+0x20);
    void __thiscall OrigTimeTick() {
        ++tick_calls;
        if (clear_cooldown_inside_orig) {
            SetCooldown(0.0f);
            return;
        }
        if (overwrite_cooldown_inside_orig) {
            SetCooldown(overwrite_value);
        }
        const float cur = GetCooldown();
        if (cur > 0.0f && tm != nullptr) {
            SetCooldown(cur - tm->Fields().real_dt_sec);
        }
    }
};

static_assert(offsetof(FakeCreature, raw) == 0u);

const FakeTimeManager* g_test_tm_provider_target = nullptr;
const void* TestTimeManagerProvider() noexcept {
    return g_test_tm_provider_target;
}

// ---------------------------------------------------------------------------
// PE32 export, AoB & relocation verifier (no LoadLibrary on retail binaries)
// ---------------------------------------------------------------------------

struct Pe32SectionInfo {
    uint32_t rva = 0u;
    uint32_t span = 0u;
    uint32_t raw_ptr = 0u;
    uint32_t raw_size = 0u;
};

struct ParsedPe32 {
    std::vector<uint8_t> bytes;
    uint32_t image_base = 0u;
    uint32_t size_of_headers = 0u;
    std::vector<Pe32SectionInfo> sections;
    std::vector<uint32_t> reloc_rvas;
    std::map<std::string, uint32_t> exports_va;
};

bool Pe32RvaToFileOffset(const ParsedPe32& pe, uint32_t rva, size_t& out_off) noexcept {
    if (rva < pe.size_of_headers && rva < pe.bytes.size()) {
        out_off = rva;
        return true;
    }
    for (const auto& sec : pe.sections) {
        if (rva >= sec.rva && rva < sec.rva + sec.span) {
            const uint32_t delta = rva - sec.rva;
            if (delta < sec.raw_size &&
                static_cast<size_t>(sec.raw_ptr) + delta < pe.bytes.size()) {
                out_off = static_cast<size_t>(sec.raw_ptr) + delta;
                return true;
            }
            return false;
        }
    }
    return false;
}

bool LoadParsedPe32(const std::filesystem::path& pe_path, ParsedPe32& out_pe) {
    out_pe = {};
    std::ifstream in(pe_path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return false;
    }
    const std::streamoff end_pos = in.tellg();
    if (end_pos <= static_cast<std::streamoff>(sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    out_pe.bytes.resize(static_cast<size_t>(end_pos));
    in.seekg(0, std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(out_pe.bytes.data()), end_pos)) {
        return false;
    }

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, out_pe.bytes.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        static_cast<size_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS32) > out_pe.bytes.size()) {
        return false;
    }

    const size_t nt_off = static_cast<size_t>(dos.e_lfanew);
    IMAGE_NT_HEADERS32 nt{};
    std::memcpy(&nt, out_pe.bytes.data() + nt_off, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return false;
    }
    out_pe.image_base = nt.OptionalHeader.ImageBase;
    out_pe.size_of_headers = nt.OptionalHeader.SizeOfHeaders;

    const size_t sec_off =
        nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    const size_t num_sec = nt.FileHeader.NumberOfSections;
    if (sec_off + num_sec * sizeof(IMAGE_SECTION_HEADER) > out_pe.bytes.size()) {
        return false;
    }

    out_pe.sections.reserve(num_sec);
    for (size_t i = 0u; i < num_sec; ++i) {
        IMAGE_SECTION_HEADER sec{};
        std::memcpy(&sec,
                    out_pe.bytes.data() + sec_off + i * sizeof(IMAGE_SECTION_HEADER),
                    sizeof(sec));
        out_pe.sections.push_back(
            {sec.VirtualAddress,
             std::max(sec.Misc.VirtualSize, sec.SizeOfRawData),
             sec.PointerToRawData,
             sec.SizeOfRawData});
    }

    // Parse base relocations (.reloc).
    if (nt.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC) {
        const auto& reloc_dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        size_t reloc_off = 0u;
        if (reloc_dir.VirtualAddress != 0u && reloc_dir.Size != 0u &&
            Pe32RvaToFileOffset(out_pe, reloc_dir.VirtualAddress, reloc_off)) {
            const size_t reloc_end = std::min<size_t>(
                out_pe.bytes.size(), reloc_off + static_cast<size_t>(reloc_dir.Size));
            size_t pos = reloc_off;
            while (pos + sizeof(IMAGE_BASE_RELOCATION) <= reloc_end) {
                IMAGE_BASE_RELOCATION blk{};
                std::memcpy(&blk, out_pe.bytes.data() + pos, sizeof(blk));
                if (blk.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
                    pos + blk.SizeOfBlock > reloc_end) {
                    break;
                }
                const size_t count =
                    (blk.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
                for (size_t k = 0u; k < count; ++k) {
                    uint16_t entry = 0u;
                    std::memcpy(&entry,
                                out_pe.bytes.data() + pos + sizeof(IMAGE_BASE_RELOCATION) +
                                    k * sizeof(uint16_t),
                                sizeof(entry));
                    if ((entry >> 12) == IMAGE_REL_BASED_HIGHLOW) {
                        out_pe.reloc_rvas.push_back(blk.VirtualAddress + (entry & 0x0FFFu));
                    }
                }
                pos += blk.SizeOfBlock;
            }
        }
    }

    // Parse export table.
    if (nt.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
        const auto& exp_dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        size_t exp_off = 0u;
        if (exp_dir.VirtualAddress != 0u &&
            Pe32RvaToFileOffset(out_pe, exp_dir.VirtualAddress, exp_off) &&
            sizeof(IMAGE_EXPORT_DIRECTORY) <= out_pe.bytes.size() - exp_off) {
            IMAGE_EXPORT_DIRECTORY exp{};
            std::memcpy(&exp, out_pe.bytes.data() + exp_off, sizeof(exp));

            size_t names_off = 0u;
            size_t funcs_off = 0u;
            size_t ords_off = 0u;
            if (Pe32RvaToFileOffset(out_pe, exp.AddressOfNames, names_off) &&
                Pe32RvaToFileOffset(out_pe, exp.AddressOfFunctions, funcs_off) &&
                Pe32RvaToFileOffset(out_pe, exp.AddressOfNameOrdinals, ords_off) &&
                exp.NumberOfNames <= (out_pe.bytes.size() - names_off) / sizeof(uint32_t) &&
                exp.NumberOfNames <= (out_pe.bytes.size() - ords_off) / sizeof(uint16_t) &&
                exp.NumberOfFunctions <= (out_pe.bytes.size() - funcs_off) / sizeof(uint32_t)) {
                const auto* name_rvas =
                    reinterpret_cast<const uint32_t*>(out_pe.bytes.data() + names_off);
                const auto* func_rvas =
                    reinterpret_cast<const uint32_t*>(out_pe.bytes.data() + funcs_off);
                const auto* name_ords =
                    reinterpret_cast<const uint16_t*>(out_pe.bytes.data() + ords_off);
                for (uint32_t i = 0u; i < exp.NumberOfNames; ++i) {
                    size_t str_off = 0u;
                    if (!Pe32RvaToFileOffset(out_pe, name_rvas[i], str_off)) {
                        continue;
                    }
                    const char* s = reinterpret_cast<const char*>(out_pe.bytes.data() + str_off);
                    const void* nul = std::memchr(s, '\0', out_pe.bytes.size() - str_off);
                    if (nul == nullptr) {
                        continue;
                    }
                    const uint16_t ord_idx = name_ords[i];
                    if (ord_idx >= exp.NumberOfFunctions) {
                        continue;
                    }
                    std::string sym(s, static_cast<size_t>(static_cast<const char*>(nul) - s));
                    out_pe.exports_va.emplace(std::move(sym),
                                              out_pe.image_base + func_rvas[ord_idx]);
                }
            }
        }
    }

    return true;
}

bool ContainsByteSeq(const uint8_t* haystack,
                     size_t haystack_len,
                     const uint8_t* needle,
                     size_t needle_len) {
    if (haystack == nullptr || needle == nullptr || needle_len == 0u ||
        needle_len > haystack_len) {
        return false;
    }
    for (size_t i = 0u; i + needle_len <= haystack_len; ++i) {
        if (std::memcmp(haystack + i, needle, needle_len) == 0) {
            return true;
        }
    }
    return false;
}

void VerifyTimeFreezeDepotParity(const char* depot_label,
                                 const std::filesystem::path& bin_dir,
                                 bool is_en) {
    std::map<std::string, ParsedPe32> pe_cache;
    auto get_pe = [&](const char* dll_name) -> const ParsedPe32* {
        auto it = pe_cache.find(dll_name);
        if (it != pe_cache.end()) {
            return &it->second;
        }
        ParsedPe32 parsed{};
        const bool ok = LoadParsedPe32(bin_dir / dll_name, parsed);
        BW_EXPECT_MSG(ok,
                      std::string(depot_label) + " " + dll_name + ": failed to load PE32 image");
        if (!ok) {
            return nullptr;
        }
        return &pe_cache.emplace(dll_name, std::move(parsed)).first->second;
    };

    // 1. Verify exported C++ symbols & exact VAs on both depots.
    struct ExpectedExport {
        const char* dll;
        const char* symbol;
        uint32_t expected_en_va;
        uint32_t expected_ru_va;
    };
    const std::array<ExpectedExport, 2> expected_exports = {{
        {"TMShooter.dll", bw::kExportCreatureTimeTick, 0x6900d364u, 0x6900d36eu},
        {"TMPhysics.dll", bw::kExportRigidEngineDo, 0x61c36bc0u, 0x61c36c30u},
    }};

    for (const auto& exp : expected_exports) {
        const ParsedPe32* pe = get_pe(exp.dll);
        if (pe == nullptr) {
            continue;
        }
        auto it = pe->exports_va.find(exp.symbol);
        BW_EXPECT_MSG(it != pe->exports_va.end(),
                      std::string(depot_label) + " " + exp.dll + ": missing export " + exp.symbol);
        if (it != pe->exports_va.end()) {
            const uint32_t expected_va = is_en ? exp.expected_en_va : exp.expected_ru_va;
            char msg[256]{};
            std::snprintf(msg,
                          sizeof(msg),
                          "%s %s export VA: got 0x%08X expected 0x%08X",
                          depot_label,
                          exp.dll,
                          it->second,
                          expected_va);
            BW_EXPECT_MSG(it->second == expected_va, msg);
        }
    }

    // 2. Verify AoB signatures (DRigidEngine::Step + existing TimeManager::Update) match 1:1
    //    with exact VAs and zero unmasked PE relocations.
    const std::array<bw::HookSignature, 2> sigs = {{
        bw::kSigRigidEngineStep,
        bw::kSigTimeManagerUpdate,
    }};

    for (const auto& sig : sigs) {
        const auto pat = bw::AoBPattern::Parse(sig.pattern);
        BW_EXPECT_MSG(pat.has_value(), std::string(sig.name) + ": pattern failed to parse");
        if (!pat.has_value()) {
            continue;
        }
        const ParsedPe32* pe = get_pe(sig.module_name);
        if (pe == nullptr) {
            continue;
        }

        const bw::PeFileScanResult scan =
            bw::ScanPeFileBytes(pe->bytes.data(), pe->bytes.size(), *pat);
        BW_EXPECT_MSG(scan.ok, std::string(depot_label) + " " + sig.name + ": " + scan.error);
        if (!scan.ok) {
            continue;
        }

        const uint32_t expected_va = is_en ? sig.expected_en_va : sig.expected_ru_va;
        char hit_msg[256]{};
        std::snprintf(hit_msg,
                      sizeof(hit_msg),
                      "%s %s (%s): hits=%zu expected=0x%08X",
                      depot_label,
                      sig.name,
                      sig.module_name,
                      scan.matches.size(),
                      expected_va);
        BW_EXPECT_MSG(scan.matches.size() == 1u, hit_msg);

        if (scan.matches.size() == 1u) {
            char va_msg[256]{};
            std::snprintf(va_msg,
                          sizeof(va_msg),
                          "%s %s: got VA 0x%08X expected 0x%08X",
                          depot_label,
                          sig.name,
                          scan.matches[0].preferred_va,
                          expected_va);
            BW_EXPECT_MSG(scan.matches[0].preferred_va == expected_va, va_msg);

            const uint32_t match_start = scan.matches[0].rva;
            const uint32_t match_end = match_start + static_cast<uint32_t>(pat->Size());
            for (uint32_t reloc_rva : pe->reloc_rvas) {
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
                        reloc_msg,
                        sizeof(reloc_msg),
                        "%s %s: unmasked PE relocation byte at pattern index %zu (RVA 0x%08X)",
                        depot_label,
                        sig.name,
                        pat_idx,
                        r);
                    BW_EXPECT_MSG(pat->mask[pat_idx] == 0u, reloc_msg);
                }
            }

            // 3. Verify DRigidEngine::Step struct offsets (+0xE84, +0xE88, +0xE34) inside body.
            if (std::string_view(sig.name) == "VF26_RigidEngineStep") {
                size_t fn_off = 0u;
                BW_EXPECT(Pe32RvaToFileOffset(*pe, match_start, fn_off));
                if (fn_off + 0x110u <= pe->bytes.size()) {
                    const uint8_t* fn = pe->bytes.data() + fn_off;
                    // mov eax, [esi+0xe84] -> 8B 86 84 0E 00 00
                    static constexpr uint8_t kLoadChBegin[] = {0x8B, 0x86, 0x84, 0x0E, 0x00, 0x00};
                    // mov ecx, [esi+0xe88] -> 8B 8E 88 0E 00 00
                    static constexpr uint8_t kLoadChEnd[] = {0x8B, 0x8E, 0x88, 0x0E, 0x00, 0x00};
                    // mov [esi+0xe34], edx -> 89 96 34 0E 00 00
                    static constexpr uint8_t kStoreTimeStep[] = {0x89, 0x96, 0x34, 0x0E, 0x00, 0x00};
                    // fdiv dword ptr [esi+0xe34] -> D8 B6 34 0E 00 00
                    static constexpr uint8_t kFdivTimeStep[] = {0xD8, 0xB6, 0x34, 0x0E, 0x00, 0x00};
                    BW_EXPECT_MSG(ContainsByteSeq(fn, 0x110u, kLoadChBegin, sizeof(kLoadChBegin)),
                                  std::string(depot_label) + ": DRigidEngine::Step missing +0xE84 load");
                    BW_EXPECT_MSG(ContainsByteSeq(fn, 0x110u, kLoadChEnd, sizeof(kLoadChEnd)),
                                  std::string(depot_label) + ": DRigidEngine::Step missing +0xE88 load");
                    BW_EXPECT_MSG(ContainsByteSeq(fn, 0x110u, kStoreTimeStep, sizeof(kStoreTimeStep)),
                                  std::string(depot_label) + ": DRigidEngine::Step missing +0xE34 store");
                    BW_EXPECT_MSG(ContainsByteSeq(fn, 0x110u, kFdivTimeStep, sizeof(kFdivTimeStep)),
                                  std::string(depot_label) + ": DRigidEngine::Step missing +0xE34 fdiv");
                }
            }
        }
    }
}

} // namespace

BW_TEST(TimeFreezeAbiLayoutsMatchEnAndRu) {
    bw::RigidTimeChannelAbi ch{};
    std::memset(&ch, 0, sizeof(ch));
    const auto base = reinterpret_cast<uintptr_t>(&ch);
    BW_EXPECT(sizeof(bw::RigidTimeChannelAbi) == 0x0Cu);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&ch.prev_time_ms) - base == 0x00u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&ch.cur_time_ms) - base == 0x04u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&ch.dt_or_factor) - base == 0x08u);

    BW_EXPECT(bw::kRigidEngineTimeStepOffset == 0xE34u);
    BW_EXPECT(bw::kRigidEngineChannelsBeginOffset == 0xE84u);
    BW_EXPECT(bw::kRigidEngineChannelsEndOffset == 0xE88u);
    BW_EXPECT(bw::kCreatureTypeOffset == 0x4Cu);
    BW_EXPECT(bw::kCreatureTypePlayer == 1);
    BW_EXPECT(bw::kCreatureCooldownTimerOffset == 0x3770u);
    BW_EXPECT(bw::kTimeManagerCurGameTimeMsOffset == 0x04u);
    BW_EXPECT(bw::kTimeManagerPrevGameTimeMsOffset == 0x08u);
    BW_EXPECT(bw::kTimeManagerGameDtMsOffset == 0x0Cu);
    BW_EXPECT(bw::kTimeManagerGameDtSecOffset == 0x10u);
    BW_EXPECT(bw::kTimeManagerRealDtMsOffset == 0x1Cu);
    BW_EXPECT(bw::kTimeManagerRealDtSecOffset == 0x20u);
    BW_EXPECT(bw::kTimeManagerTimeScaleOffset == 0x4DCu);
}

BW_TEST(TimeFreezeFractionalAccumulator240FpsDriftAndReset) {
    // 1. Realistic 240 FPS over 1.0 s (240 frames: 200x4ms + 40x5ms = 1000 ms real time)
    //    at eg_timeFreezeScale = 0.2f:
    //    - Vanilla _ftol loses 80% of scaled time (only 40 ms instead of 200 ms).
    //    - Fractional accumulator accumulates ~200 ms with <1 ms drift while preserving
    //      per-frame consistency across +0x04/+0x08/+0x0c/+0x10 and allowing individual 0-ms
    //      integer carry frames.
    {
        FakeTimeManager tm_vanilla{};
        FakeTimeManager tm_fixed{};
        tm_vanilla.Fields().cur_game_ms = 10000u;
        tm_vanilla.Fields().cur_real_ms = 50000u;
        tm_fixed.Fields().cur_game_ms = 10000u;
        tm_fixed.Fields().cur_real_ms = 50000u;
        tm_vanilla.SetTimeScale(0.2f);
        tm_fixed.SetTimeScale(0.2f);

        bw::ScaledTimeFractionalAccumulator accum;
        uint32_t total_real_ms = 0u;
        uint32_t total_fixed_scaled_ms = 0u;
        double total_fixed_scaled_sec = 0.0;
        uint32_t zero_delta_frames = 0u;

        for (int frame = 0; frame < 240; ++frame) {
            // 1 of every 6 frames is 5 ms, other 5 are 4 ms -> 240 frames = 1000 ms exact (240.0 FPS).
            const uint32_t raw_dt = ((frame % 6) == 5) ? 5u : 4u;
            total_real_ms += raw_dt;

            tm_vanilla.RunVanillaTick(raw_dt);

            const uint32_t expected_prev_game = tm_fixed.Fields().cur_game_ms;
            tm_fixed.RunVanillaTick(raw_dt);
            const bw::ScaledTimeStepResult step =
                accum.ApplyPostTick(&tm_fixed.Fields(), tm_fixed.GetTimeScale(), &tm_fixed);

            BW_EXPECT(step.applied);
            BW_EXPECT(!step.accumulator_reset);
            BW_EXPECT(step.remainder_ms >= 0.0 && step.remainder_ms < 1.0);
            BW_EXPECT(tm_fixed.Fields().prev_game_ms == expected_prev_game);
            BW_EXPECT(tm_fixed.Fields().cur_game_ms - tm_fixed.Fields().prev_game_ms ==
                      tm_fixed.Fields().game_dt_ms);
            BW_EXPECT(tm_fixed.Fields().game_dt_ms == step.scaled_delta_ms);
            BW_EXPECT(ApproxEqual(tm_fixed.Fields().game_dt_sec,
                                  static_cast<double>(step.scaled_delta_ms) * 0.001,
                                  1e-6));

            if (step.scaled_delta_ms == 0u) {
                ++zero_delta_frames;
            }
            total_fixed_scaled_ms += step.scaled_delta_ms;
            total_fixed_scaled_sec += static_cast<double>(tm_fixed.Fields().game_dt_sec);
        }

        BW_EXPECT(total_real_ms == 1000u);
        // Vanilla truncation control: drops 160 ms out of 200 ms!
        BW_EXPECT(tm_vanilla.Fields().cur_game_ms - 10000u == 40u);
        // Fixed fractional accumulator: exact 200 ms (within 1 ms) and some 0-ms carry frames allowed.
        const uint32_t elapsed_fixed_game = tm_fixed.Fields().cur_game_ms - 10000u;
        BW_EXPECT(elapsed_fixed_game == 200u);
        BW_EXPECT(total_fixed_scaled_ms == 200u);
        BW_EXPECT(ApproxEqual(total_fixed_scaled_sec, 0.200, 1e-4));
        BW_EXPECT(zero_delta_frames > 0u);
        BW_EXPECT(zero_delta_frames < 60u);
    }

    // 2. Pure 4 ms/frame (250 FPS, 250 frames = 1000 ms real) at 0.2x:
    //    Vanilla accumulates literally 0 ms; fractional accumulator emits 0,1,1,1,1 -> 200 ms exact!
    {
        FakeTimeManager tm_vanilla{};
        FakeTimeManager tm_fixed{};
        tm_vanilla.SetTimeScale(0.2f);
        tm_fixed.SetTimeScale(0.2f);
        bw::ScaledTimeFractionalAccumulator accum;

        for (int frame = 0; frame < 250; ++frame) {
            tm_vanilla.RunVanillaTick(4u);
            tm_fixed.RunVanillaTick(4u);
            const auto step =
                accum.ApplyPostTick(&tm_fixed.Fields(), tm_fixed.GetTimeScale(), &tm_fixed);
            BW_EXPECT(step.applied);
            if (frame == 0) {
                BW_EXPECT(step.scaled_delta_ms == 0u);
                BW_EXPECT(ApproxEqual(step.remainder_ms, 0.8, 1e-4));
            } else if (frame == 1) {
                BW_EXPECT(step.scaled_delta_ms == 1u);
                BW_EXPECT(ApproxEqual(step.remainder_ms, 0.6, 1e-4));
            }
        }
        BW_EXPECT(tm_vanilla.Fields().cur_game_ms == 0u);
        BW_EXPECT(tm_fixed.Fields().cur_game_ms == 200u);
    }

    // 3. 120 FPS (8/8/9 ms = 1000 ms over 120 frames) & 144 FPS (~7 ms) at 0.2x:
    {
        FakeTimeManager tm120{};
        tm120.SetTimeScale(0.2f);
        bw::ScaledTimeFractionalAccumulator accum120;
        for (int i = 0; i < 120; ++i) {
            const uint32_t dt = ((i % 3) == 2) ? 9u : 8u;
            tm120.RunVanillaTick(dt);
            (void)accum120.ApplyPostTick(&tm120.Fields(), 0.2f, &tm120);
        }
        BW_EXPECT(tm120.Fields().cur_game_ms == 200u);
    }

    // 4. Clean reset on Time Freeze end (scale == 1.0f), invalid scale, time jump, and instance change.
    {
        FakeTimeManager tm{};
        tm.Fields().cur_game_ms = 500u;
        tm.Fields().cur_real_ms = 500u;
        tm.SetTimeScale(0.2f);
        bw::ScaledTimeFractionalAccumulator accum;

        // Prime remainder to 0.8 ms.
        tm.RunVanillaTick(4u);
        auto s1 = accum.ApplyPostTick(&tm.Fields(), 0.2f, &tm);
        BW_EXPECT(s1.applied && s1.scaled_delta_ms == 0u && ApproxEqual(accum.RemainderMs(), 0.8, 1e-4));

        // Time Freeze ends -> scale == 1.0f resets remainder cleanly.
        tm.SetTimeScale(1.0f);
        tm.RunVanillaTick(4u);
        auto s_end = accum.ApplyPostTick(&tm.Fields(), 1.0f, &tm);
        BW_EXPECT(!s_end.applied);
        BW_EXPECT(s_end.accumulator_reset);
        BW_EXPECT(accum.RemainderMs() == 0.0);
        BW_EXPECT(tm.Fields().game_dt_ms == 4u);

        // Prime remainder again to 0.8 ms, then simulate QuickLoad time jump on cur_game_ms.
        tm.SetTimeScale(0.2f);
        tm.RunVanillaTick(4u);
        (void)accum.ApplyPostTick(&tm.Fields(), 0.2f, &tm);
        BW_EXPECT(ApproxEqual(accum.RemainderMs(), 0.8, 1e-4));

        tm.Fields().cur_game_ms = 90000u; // out-of-band jump!
        tm.RunVanillaTick(4u);
        auto s_jump = accum.ApplyPostTick(&tm.Fields(), 0.2f, &tm);
        BW_EXPECT(s_jump.applied);
        BW_EXPECT(s_jump.accumulator_reset);
        // Because remainder reset to 0.0 before adding 0.8, this frame emits 0 ms (not 1 ms)!
        BW_EXPECT(s_jump.scaled_delta_ms == 0u);
        BW_EXPECT(ApproxEqual(accum.RemainderMs(), 0.8, 1e-4));

        // Huge delta (> 500 ms loading hitch) also resets carried remainder before applying.
        tm.RunVanillaTick(600u);
        auto s_huge = accum.ApplyPostTick(&tm.Fields(), 0.2f, &tm);
        BW_EXPECT(s_huge.applied);
        BW_EXPECT(s_huge.accumulator_reset);
        BW_EXPECT(s_huge.scaled_delta_ms == 120u);

        // Instance pointer change resets remainder.
        tm.RunVanillaTick(4u);
        (void)accum.ApplyPostTick(&tm.Fields(), 0.2f, &tm);
        BW_EXPECT(ApproxEqual(accum.RemainderMs(), 0.8, 1e-4));
        FakeTimeManager tm_other{};
        tm_other.SetTimeScale(0.2f);
        tm_other.RunVanillaTick(4u);
        auto s_inst = accum.ApplyPostTick(&tm_other.Fields(), 0.2f, &tm_other);
        BW_EXPECT(s_inst.applied);
        BW_EXPECT(s_inst.accumulator_reset);
        BW_EXPECT(s_inst.scaled_delta_ms == 0u);

        // Invalid/non-positive scale resets remainder safely.
        auto s_nan = accum.ApplyPostTick(
            &tm_other.Fields(), std::numeric_limits<float>::quiet_NaN(), &tm_other);
        BW_EXPECT(!s_nan.applied && s_nan.accumulator_reset && accum.RemainderMs() == 0.0);

        // Null fields pointer is safe.
        auto s_null = accum.ApplyPostTick(nullptr, 0.2f, &tm_other);
        BW_EXPECT(!s_null.applied);
    }

    // 5. uint32_t rollover wraparound safety.
    {
        FakeTimeManager tm{};
        tm.Fields().cur_game_ms = 0xFFFFFFFFu;
        tm.Fields().cur_real_ms = 0xFFFFFFFEu;
        tm.SetTimeScale(0.2f);
        bw::ScaledTimeFractionalAccumulator accum;

        tm.RunVanillaTick(5u);
        auto s = accum.ApplyPostTick(&tm.Fields(), 0.2f, &tm);
        BW_EXPECT(s.applied && s.scaled_delta_ms == 1u);
        BW_EXPECT(tm.Fields().prev_game_ms == 0xFFFFFFFFu);
        BW_EXPECT(tm.Fields().cur_game_ms == 0x00000000u);
    }
}

BW_TEST(TimeFreezeRigidEngineStepZeroDtGuard) {
    bw::TimeFreezePhysicsHookState state{};
    bw::ResetTimeFreezePhysicsHookState(state);

    auto pmf = &FakeRigidEngine::OrigStep;
    static_assert(sizeof(pmf) == sizeof(bw::RigidEngineStepFn));
    bw::RigidEngineStepFn step_fn = nullptr;
    std::memcpy(&step_fn, &pmf, sizeof(step_fn));
    state.orig_rigid_engine_step.store(step_fn, std::memory_order_release);

    // 1. Control check (active == false): reproduce the exact vanilla NaN stall!
    //    ch[0] (bots/world) dt == 0 ms, ch[1] (player) dt == 4 ms ->
    //    m_fTimeStep = 0.0f, ch[1].factor = +INF, SimulationStep (+INF * 0.0f) = NaN!
    {
        state.active.store(false, std::memory_order_release);
        FakeRigidEngine eng{};
        eng.channels = {
            {1000u, 1000u, 0.0f}, // ch[0]: 0 ms scaled dt
            {5000u, 5004u, 0.0f}, // ch[1]: 4 ms player dt
        };
        eng.BindChannels();

        bw::RunRigidEngineStepDetour(state, &eng);
        BW_EXPECT(eng.step_calls == 1);
        BW_EXPECT(eng.last_m_fTimeStep == 0.0f);
        BW_EXPECT(std::isinf(eng.last_ch1_factor));
        BW_EXPECT(std::isnan(eng.last_player_effective_dt));
    }

    // 2. Active fix (active == true): ch[0].dt == 0 ms + ch[1].dt == 4 ms ->
    //    ch[0] gets safe 1 ms floor -> m_fTimeStep == 0.001f, ch[1].factor == 4.0f,
    //    player_effective_dt == 0.004f (EXACT & finite!), and ch[0].prev_time_ms is restored!
    {
        state.active.store(true, std::memory_order_release);
        FakeRigidEngine eng{};
        eng.channels = {
            {1000u, 1000u, 0.0f}, // ch[0]: 0 ms scaled dt
            {5000u, 5004u, 0.0f}, // ch[1]: 4 ms player dt
        };
        eng.BindChannels();

        bw::RunRigidEngineStepDetour(state, &eng);
        BW_EXPECT(eng.step_calls == 1);
        BW_EXPECT(ApproxEqual(eng.last_m_fTimeStep, 0.001, 1e-6));
        BW_EXPECT(ApproxEqual(eng.last_ch0_factor, 1.0, 1e-6));
        BW_EXPECT(ApproxEqual(eng.last_ch1_factor, 4.0, 1e-5));
        BW_EXPECT(std::isfinite(eng.last_player_effective_dt));
        BW_EXPECT(ApproxEqual(eng.last_player_effective_dt, 0.004, 1e-6));
        // ch[0].prev_time_ms restored cleanly after orig returns.
        BW_EXPECT(eng.channels[0].prev_time_ms == 1000u);
        BW_EXPECT(eng.channels[0].cur_time_ms == 1000u);
    }

    // 3. Wraparound edge case: ch[0].cur_time_ms == 0u (prev = 0 - 1 = 0xFFFFFFFFu -> dt = 1 ms)
    //    and exception-unwind restoration safety.
    {
        state.active.store(true, std::memory_order_release);
        FakeRigidEngine eng{};
        eng.channels = {
            {0u, 0u, 0.0f},
            {0xFFFFFFFEu, 0x00000002u, 0.0f}, // 4 ms across uint32 wraparound!
        };
        eng.throw_during_step = true;
        eng.BindChannels();

        bool caught = false;
        try {
            bw::RunRigidEngineStepDetour(state, &eng);
        } catch (const std::runtime_error&) {
            caught = true;
        }
        BW_EXPECT(caught);
        BW_EXPECT(ApproxEqual(eng.last_m_fTimeStep, 0.001, 1e-6));
        BW_EXPECT(ApproxEqual(eng.last_player_effective_dt, 0.004, 1e-6));
        // RAII guard restored ch[0].prev_time_ms even after exception unwind!
        BW_EXPECT(eng.channels[0].prev_time_ms == 0u);
    }

    // 4. Normal frame (ch[0].dt == 2 ms, ch[1].dt == 10 ms): guard does NOT alter timestamps.
    {
        state.active.store(true, std::memory_order_release);
        FakeRigidEngine eng{};
        eng.channels = {
            {1000u, 1002u, 0.0f},
            {5000u, 5010u, 0.0f},
        };
        eng.BindChannels();

        bw::RunRigidEngineStepDetour(state, &eng);
        BW_EXPECT(ApproxEqual(eng.last_m_fTimeStep, 0.002, 1e-6));
        BW_EXPECT(ApproxEqual(eng.last_ch1_factor, 5.0, 1e-5));
        BW_EXPECT(ApproxEqual(eng.last_player_effective_dt, 0.010, 1e-6));
    }

    // 5. Paused frame (both ch[0].dt == 0 AND ch[1].dt == 0): guard does NOT inject fake time.
    {
        FakeRigidEngine eng{};
        eng.channels = {
            {1000u, 1000u, 0.0f},
            {5000u, 5000u, 0.0f},
        };
        eng.BindChannels();

        bw::ScopedRigidChannel0Floor guard(&eng);
        BW_EXPECT(!guard.Applied());
        BW_EXPECT(eng.channels[0].prev_time_ms == 1000u);
    }

    // 6. Null / single-channel / empty vector safety.
    {
        bw::ScopedRigidChannel0Floor g_null(nullptr);
        BW_EXPECT(!g_null.Applied());

        FakeRigidEngine eng_one{};
        eng_one.channels = {{1000u, 1000u, 0.0f}};
        eng_one.BindChannels();
        bw::ScopedRigidChannel0Floor g_one(&eng_one);
        BW_EXPECT(!g_one.Applied());
    }
}

BW_TEST(TimeFreezeCreatureTimeTickBotVsPlayerScaling) {
    bw::TimeFreezeShooterHookState state{};
    bw::ResetTimeFreezeShooterHookState(state);

    auto pmf = &FakeCreature::OrigTimeTick;
    static_assert(sizeof(pmf) == sizeof(bw::CreatureTimeTickFn));
    bw::CreatureTimeTickFn tick_fn = nullptr;
    std::memcpy(&tick_fn, &pmf, sizeof(tick_fn));
    state.orig_creature_time_tick.store(tick_fn, std::memory_order_release);
    state.time_manager_provider.store(&TestTimeManagerProvider, std::memory_order_release);
    state.active.store(true, std::memory_order_release);

    FakeTimeManager tm{};
    g_test_tm_provider_target = &tm;

    // 1. Single-frame comparison during Time Freeze (scale = 0.2f, real_dt = 10 ms, scaled_dt = 2 ms):
    //    - Bot (type != 1) cooldown decrements by 0.002 s (scaled), NOT 0.010 s (unscaled)!
    //    - Player (type == 1) cooldown decrements by full 0.010 s (1.0x untouched)!
    {
        tm.SetTimeScale(0.2f);
        tm.RunVanillaTick(10u);
        BW_EXPECT(ApproxEqual(tm.Fields().real_dt_sec, 0.010, 1e-6));
        BW_EXPECT(ApproxEqual(tm.Fields().game_dt_sec, 0.002, 1e-6));

        FakeCreature bot{};
        bot.tm = &tm;
        bot.SetType(2); // non-player AI bot
        bot.SetCooldown(1.0f);

        FakeCreature player{};
        player.tm = &tm;
        player.SetType(bw::kCreatureTypePlayer); // player == 1
        player.SetCooldown(1.0f);

        bw::RunCreatureTimeTickDetour(state, &bot);
        bw::RunCreatureTimeTickDetour(state, &player);

        BW_EXPECT(bot.tick_calls == 1);
        BW_EXPECT(player.tick_calls == 1);
        BW_EXPECT(ApproxEqual(bot.GetCooldown(), 0.998, 1e-6));
        BW_EXPECT(ApproxEqual(player.GetCooldown(), 0.990, 1e-6));
    }

    // 2. Integrated 240 FPS + 0.2x scale multi-frame test (240 frames = 1.0 s real time):
    //    Bot cooldown decrements by 0.200 s (including 0-ms carry frames), Player by 1.000 s!
    {
        tm = {};
        tm.SetTimeScale(0.2f);
        bw::ScaledTimeFractionalAccumulator accum;

        FakeCreature bot{};
        bot.tm = &tm;
        bot.SetType(0); // non-player type 0
        bot.SetCooldown(2.0f);

        FakeCreature player{};
        player.tm = &tm;
        player.SetType(bw::kCreatureTypePlayer);
        player.SetCooldown(2.0f);

        for (int frame = 0; frame < 240; ++frame) {
            const uint32_t raw_dt = ((frame % 6) == 5) ? 5u : 4u;
            tm.RunVanillaTick(raw_dt);
            (void)accum.ApplyPostTick(&tm.Fields(), tm.GetTimeScale(), &tm);
            bw::RunCreatureTimeTickDetour(state, &bot);
            bw::RunCreatureTimeTickDetour(state, &player);
        }

        BW_EXPECT(ApproxEqual(bot.GetCooldown(), 1.800, 1e-4));
        BW_EXPECT(ApproxEqual(player.GetCooldown(), 1.000, 1e-4));
    }

    // 3. Clamping at 0.0f & preventing premature expiration when vanilla goes negative.
    {
        tm = {};
        tm.SetTimeScale(0.2f);
        tm.RunVanillaTick(10u); // unscaled 0.010, scaled 0.002

        // 3a. cooldown_before = 0.005f: vanilla computes -0.005f, fix preserves 0.003f!
        FakeCreature bot_mid{};
        bot_mid.tm = &tm;
        bot_mid.SetType(3);
        bot_mid.SetCooldown(0.005f);
        bw::RunCreatureTimeTickDetour(state, &bot_mid);
        BW_EXPECT(ApproxEqual(bot_mid.GetCooldown(), 0.003, 1e-6));

        // 3b. cooldown_before = 0.001f: vanilla computes -0.009f, fix clamps cleanly at 0.0f!
        FakeCreature bot_clamp{};
        bot_clamp.tm = &tm;
        bot_clamp.SetType(3);
        bot_clamp.SetCooldown(0.001f);
        bw::RunCreatureTimeTickDetour(state, &bot_clamp);
        BW_EXPECT(bot_clamp.GetCooldown() == 0.0f);

        // 3c. Cooldown already 0.0f stays 0.0f.
        FakeCreature bot_zero{};
        bot_zero.tm = &tm;
        bot_zero.SetType(3);
        bot_zero.SetCooldown(0.0f);
        bw::RunCreatureTimeTickDetour(state, &bot_zero);
        BW_EXPECT(bot_zero.GetCooldown() == 0.0f);

        // 3d. Cooldown explicitly cleared to 0.0f inside orig is NOT resurrected!
        FakeCreature bot_cleared{};
        bot_cleared.tm = &tm;
        bot_cleared.SetType(3);
        bot_cleared.SetCooldown(1.0f);
        bot_cleared.clear_cooldown_inside_orig = true;
        bw::RunCreatureTimeTickDetour(state, &bot_cleared);
        BW_EXPECT(bot_cleared.GetCooldown() == 0.0f);

        // 3e. Cooldown reassigned inside orig is NOT clobbered back to old value!
        FakeCreature bot_reassigned{};
        bot_reassigned.tm = &tm;
        bot_reassigned.SetType(3);
        bot_reassigned.SetCooldown(0.5f);
        bot_reassigned.overwrite_cooldown_inside_orig = true;
        bot_reassigned.overwrite_value = 3.0f;
        bw::RunCreatureTimeTickDetour(state, &bot_reassigned);
        BW_EXPECT(ApproxEqual(bot_reassigned.GetCooldown(), 2.990, 1e-5));
    }

    // 4. Full freeze (scale == 0.0f) joint Tick + DRigidEngine::Step + Creature::TimeTick test,
    //    plus normal speed (scale == 1.0f) & null TimeManager checks.
    {
        bw::TimeFreezePhysicsHookState phys_state{};
        bw::ResetTimeFreezePhysicsHookState(phys_state);
        auto pmf_step = &FakeRigidEngine::OrigStep;
        static_assert(sizeof(pmf_step) == sizeof(bw::RigidEngineStepFn));
        bw::RigidEngineStepFn step_fn = nullptr;
        std::memcpy(&step_fn, &pmf_step, sizeof(step_fn));
        phys_state.orig_rigid_engine_step.store(step_fn, std::memory_order_release);
        phys_state.active.store(true, std::memory_order_release);

        tm = {};
        tm.Fields().cur_game_ms = 2000u;
        tm.Fields().cur_real_ms = 8000u;
        bw::ScaledTimeFractionalAccumulator accum;

        // Prime a fractional remainder at 0.2x, then transition into full freeze (0.0f).
        tm.SetTimeScale(0.2f);
        tm.RunVanillaTick(4u);
        auto pre_post = bw::ApplyTimeManagerUpdatePostTick(&tm.Fields(), 0.2f, accum, &tm);
        BW_EXPECT(pre_post.fractional_applied);
        BW_EXPECT(ApproxEqual(accum.RemainderMs(), 0.8, 1e-4));

        tm.SetTimeScale(0.0f);
        FakeCreature bot_frozen{};
        bot_frozen.tm = &tm;
        bot_frozen.SetType(2);
        bot_frozen.SetCooldown(1.5f);

        FakeCreature player_live{};
        player_live.tm = &tm;
        player_live.SetType(bw::kCreatureTypePlayer);
        player_live.SetCooldown(1.5f);

        FakeRigidEngine eng{};
        eng.channels.resize(2u);
        eng.BindChannels();

        // Run 10 full-freeze frames through the REAL Tick post-hook + Step + TimeTick chain.
        for (int i = 0; i < 10; ++i) {
            const uint32_t raw_dt = (i == 5) ? 0u : 10u; // also test raw_dt == 0 repair
            tm.RunVanillaTick(raw_dt);
            const auto post = bw::ApplyTimeManagerUpdatePostTick(&tm.Fields(), 0.0f, accum, &tm);
            BW_EXPECT(post.full_freeze_zero_preserved);
            BW_EXPECT(!post.fractional_applied);
            BW_EXPECT(!post.nonzero_guard_repaired);
            BW_EXPECT(accum.RemainderMs() == 0.0);
            BW_EXPECT(tm.Fields().game_dt_ms == 0u);
            BW_EXPECT(tm.Fields().cur_game_ms == 2000u);
            BW_EXPECT(tm.Fields().prev_game_ms == 2000u);
            BW_EXPECT(tm.Fields().game_dt_sec == 0.0f);
            BW_EXPECT(tm.Fields().real_dt_ms == (raw_dt == 0u ? 1u : 10u));

            // Feed TimeManager channels straight into DRigidEngine::Step!
            eng.channels[0] = {tm.Fields().prev_game_ms, tm.Fields().cur_game_ms, 0.0f};
            eng.channels[1] = {tm.Fields().prev_real_ms, tm.Fields().cur_real_ms, 0.0f};
            bw::RunRigidEngineStepDetour(phys_state, &eng);
            BW_EXPECT(std::isfinite(eng.last_m_fTimeStep) && eng.last_m_fTimeStep > 0.0f);
            BW_EXPECT(std::isfinite(eng.last_player_effective_dt));
            BW_EXPECT(ApproxEqual(eng.last_player_effective_dt,
                                  static_cast<double>(tm.Fields().real_dt_sec),
                                  1e-6));

            // Run Creature::TimeTick for both bot and player.
            bw::RunCreatureTimeTickDetour(state, &bot_frozen);
            bw::RunCreatureTimeTickDetour(state, &player_live);
        }

        // Bot cooldown MUST remain completely frozen at 1.500 s (zero +1 ms/frame drift!),
        // while player decremented by 9*0.010 + 1*0.001 = 0.091 s -> 1.409 s.
        BW_EXPECT(ApproxEqual(bot_frozen.GetCooldown(), 1.500, 1e-6));
        BW_EXPECT(ApproxEqual(player_live.GetCooldown(), 1.409, 1e-5));

        // Transition back to normal speed (1.0f): zero-delta normal frame IS still guarded to 1 ms.
        tm.SetTimeScale(1.0f);
        tm.RunVanillaTick(0u);
        const auto normal_zero =
            bw::ApplyTimeManagerUpdatePostTick(&tm.Fields(), 1.0f, accum, &tm);
        BW_EXPECT(normal_zero.nonzero_guard_repaired);
        BW_EXPECT(tm.Fields().game_dt_ms == 1u);
        BW_EXPECT(tm.Fields().real_dt_ms == 1u);

        tm = {};
        tm.SetTimeScale(1.0f);
        tm.RunVanillaTick(10u);
        (void)bw::ApplyTimeManagerUpdatePostTick(&tm.Fields(), 1.0f, accum, &tm);

        FakeCreature bot{};
        bot.tm = &tm;
        bot.SetType(2);
        bot.SetCooldown(1.0f);
        bw::RunCreatureTimeTickDetour(state, &bot);
        BW_EXPECT(ApproxEqual(bot.GetCooldown(), 0.990, 1e-6));

        g_test_tm_provider_target = nullptr;
        tm.SetTimeScale(0.2f);
        tm.RunVanillaTick(10u);
        bot.SetCooldown(1.0f);
        bw::RunCreatureTimeTickDetour(state, &bot);
        // Null live TimeManager safely falls back to vanilla without crashing.
        BW_EXPECT(ApproxEqual(bot.GetCooldown(), 0.990, 1e-6));
    }

    g_test_tm_provider_target = nullptr;
}

BW_TEST(TimeFreezeDualDepotPe32Parity) {
    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");
    if (en_bin.empty() && ru_bin.empty()) {
        std::printf(
            "    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping VF-26 depot parity check)\n");
        return;
    }

    if (!en_bin.empty()) {
        std::printf("    Scanning Steam EN Bin for VF-26 exports & signatures: %s\n",
                    en_bin.c_str());
        VerifyTimeFreezeDepotParity("SteamEN", std::filesystem::path(en_bin), /*is_en=*/true);
    }
    if (!ru_bin.empty()) {
        std::printf("    Scanning Steam RU Bin for VF-26 exports & signatures: %s\n",
                    ru_bin.c_str());
        VerifyTimeFreezeDepotParity("SteamRU", std::filesystem::path(ru_bin), /*is_en=*/false);
    }
}

BW_TEST(TimeFreezeFixRegistersOnPhysicsAndShooterAndShutsDownCleanly) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(bw::RegisterFramePacerPatch(hooks));
    BW_EXPECT(bw::RegisterTimeFreezeFixPatch(hooks));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsInitialized());
    BW_EXPECT(!hooks.HasRequiredPatchFailed());
    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
}
