#include "test_harness.h"

#include "hook/patch_cafe_eggs.h"

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <vector>

namespace {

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
// Faithful Win32 x86 __thiscall fake for TMShooter.dll eg::Player::Command_Hit
// ---------------------------------------------------------------------------

struct FakePlayer {
    int orig_calls = 0;
    const char* last_cmd_ptr = nullptr;
    std::string last_cmd_copy;
    bool last_cmd_was_null = false;

    void __thiscall OrigCommandHit(const char* cmd_line) {
        ++orig_calls;
        last_cmd_ptr = cmd_line;
        last_cmd_was_null = (cmd_line == nullptr);
        if (cmd_line != nullptr) {
            last_cmd_copy = cmd_line;
        } else {
            last_cmd_copy.clear();
        }
    }
};

struct NullSelfCommandHitSpy {
    static inline int calls = 0;
    static inline void* last_self = reinterpret_cast<void*>(1);
    static inline const char* last_cmd = nullptr;

    static void __fastcall OrigCommandHit(void* self, void* /*edx*/, const char* cmd_line) {
        ++calls;
        last_self = self;
        last_cmd = cmd_line;
    }
};

struct CafeEggsDetourHarness {
    bw::CafeEggsHookState state{};

    void Init(bool active = true) {
        bw::ResetCafeEggsHookState(state);

        auto pmf = &FakePlayer::OrigCommandHit;
        static_assert(sizeof(pmf) == sizeof(bw::PlayerCommandHitFn));
        bw::PlayerCommandHitFn fn = nullptr;
        std::memcpy(&fn, &pmf, sizeof(fn));

        state.orig_command_hit.store(fn, std::memory_order_release);
        state.active.store(active, std::memory_order_release);
    }

    void Call(FakePlayer* player, const char* cmd_line) {
        bw::RunPlayerCommandHitDetour(state, player, cmd_line);
    }
};

// ---------------------------------------------------------------------------
// PE32 export & jump-thunk verifier (no LoadLibrary on retail binaries)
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
    std::map<std::string, uint32_t> exports_rva;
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
                    out_pe.exports_rva.emplace(std::move(sym), func_rvas[ord_idx]);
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

void VerifyCafeEggsDepotExportParity(const char* depot_label,
                                     const std::filesystem::path& bin_dir,
                                     bool is_en) {
    ParsedPe32 shooter{};
    const bool loaded = LoadParsedPe32(bin_dir / "TMShooter.dll", shooter);
    BW_EXPECT_MSG(loaded,
                  std::string(depot_label) + " TMShooter.dll: failed to load PE32 image");
    if (!loaded) {
        return;
    }

    const auto it = shooter.exports_rva.find(bw::kExportPlayerCommandHit);
    BW_EXPECT_MSG(it != shooter.exports_rva.end(),
                  std::string(depot_label) +
                      " TMShooter.dll missing export: eg::Player::Command_Hit");
    if (it == shooter.exports_rva.end()) {
        return;
    }

    const uint32_t export_rva = it->second;
    const uint32_t export_va = shooter.image_base + export_rva;
    const uint32_t expected_export_va = is_en ? 0x6900B974u : 0x6900B97Eu;
    char msg[256]{};
    std::snprintf(msg,
                  sizeof(msg),
                  "%s TMShooter.dll Command_Hit export VA: got 0x%08X expected 0x%08X",
                  depot_label,
                  export_va,
                  expected_export_va);
    BW_EXPECT_MSG(export_va == expected_export_va, msg);

    // Follow incremental-link E9 rel32 jump thunk and verify target body VA + ret 4 epilogue.
    size_t thunk_off = 0u;
    BW_EXPECT(Pe32RvaToFileOffset(shooter, export_rva, thunk_off));
    uint32_t body_rva = export_rva;
    if (thunk_off + 5u <= shooter.bytes.size() && shooter.bytes[thunk_off] == 0xE9u) {
        int32_t rel32 = 0;
        std::memcpy(&rel32, shooter.bytes.data() + thunk_off + 1u, sizeof(rel32));
        body_rva = static_cast<uint32_t>(
            static_cast<int64_t>(export_rva) + 5 + static_cast<int64_t>(rel32));
    }

    const uint32_t body_va = shooter.image_base + body_rva;
    const uint32_t expected_body_va = is_en ? 0x69165280u : 0x69165190u;
    std::snprintf(msg,
                  sizeof(msg),
                  "%s TMShooter.dll Command_Hit body VA: got 0x%08X expected 0x%08X",
                  depot_label,
                  body_va,
                  expected_body_va);
    BW_EXPECT_MSG(body_va == expected_body_va, msg);

    size_t body_off = 0u;
    BW_EXPECT(Pe32RvaToFileOffset(shooter, body_rva, body_off));
    const size_t scan_window = std::min<size_t>(512u, shooter.bytes.size() - body_off);
    // Exact __thiscall stack cleanup epilogue at end of eg::Player::Command_Hit:
    // add esp, 0x28c; ret 4
    static constexpr uint8_t kAddEspRet4Epilogue[] = {
        0x81u, 0xC4u, 0x8Cu, 0x02u, 0x00u, 0x00u,
        0xC2u, 0x04u, 0x00u,
    };
    BW_EXPECT_MSG(
        ContainsByteSeq(shooter.bytes.data() + body_off,
                        scan_window,
                        kAddEspRet4Epilogue,
                        sizeof(kAddEspRet4Epilogue)),
        std::string(depot_label) +
            " TMShooter.dll Command_Hit: expected __thiscall add esp, 0x28c; ret 4 epilogue");
}

} // namespace

BW_TEST(CafeEggsCommandParsingExactWhitespaceAndNonMatches) {
    // 1. Exact retail command and case/whitespace variations must match.
    BW_EXPECT(bw::IsCafeEggsDamageCommand("Player_hit 20"));
    BW_EXPECT(bw::IsCafeEggsDamageCommand("player_hit 20"));
    BW_EXPECT(bw::IsCafeEggsDamageCommand("PLAYER_HIT 20"));
    BW_EXPECT(bw::IsCafeEggsDamageCommand("pLaYeR_hIt 20"));
    BW_EXPECT(bw::IsCafeEggsDamageCommand("   Player_hit 20"));
    BW_EXPECT(bw::IsCafeEggsDamageCommand("Player_hit 20   "));
    BW_EXPECT(bw::IsCafeEggsDamageCommand(" \t\r\nPlayer_hit\t\v\f 20\r\n\t "));
    BW_EXPECT(bw::IsCafeEggsDamageCommand("Player_hit    20"));

    // 2. Different damage amounts, trailing digits/decimals, extra tokens, malformed, and null must NOT match.
    BW_EXPECT(!bw::IsCafeEggsDamageCommand(nullptr));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand(""));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("   \t\r\n"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit   "));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit20"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit 200"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit 20.5"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit 20.0"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit 20 extra"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit 20\t1"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit 20;"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit 10"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit 15"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit 33"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit 1000"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit 2"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit 020"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit +20"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit -20"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Other_cmd 20"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit\xA0" "20"));
    BW_EXPECT(!bw::IsCafeEggsDamageCommand("Player_hit 20\xA0"));
}

BW_TEST(CafeEggsDetourSuppressesPlayerHit20AndForwardsOthersUntouched) {
    CafeEggsDetourHarness h{};
    h.Init(/*active=*/true);

    FakePlayer player{};

    // 1. Matching "Player_hit 20" (exact, case, whitespace) is suppressed cleanly without calling orig.
    h.Call(&player, "Player_hit 20");
    h.Call(&player, "player_hit 20");
    h.Call(&player, "PLAYER_HIT 20");
    h.Call(&player, " \t Player_hit   \t 20 \r\n");
    BW_EXPECT(player.orig_calls == 0);
    BW_EXPECT(h.state.suppressed_count.load() == 4u);

    // 2. Non-20 amounts, 200, 20.5, extra tokens, malformed strings, and nullptr forward untouched.
    const char* const passthrough_cmds[] = {
        "Player_hit 200",
        "Player_hit 20.5",
        "Player_hit 20 extra",
        "Player_hit 10",
        "Player_hit 15",
        "Player_hit 33",
        "Player_hit 1000",
        "Player_hit 2",
        "Player_hit 020",
        "Player_hit +20",
        "Player_hit20",
        "",
    };

    int expected_calls = 0;
    for (const char* cmd : passthrough_cmds) {
        h.Call(&player, cmd);
        ++expected_calls;
        BW_EXPECT(player.orig_calls == expected_calls);
        BW_EXPECT(!player.last_cmd_was_null);
        BW_EXPECT(player.last_cmd_ptr == cmd);
        BW_EXPECT(player.last_cmd_copy == cmd);
        BW_EXPECT(h.state.suppressed_count.load() == 4u);
    }

    // Null cmd_line must forward directly to orig as nullptr without crashing or suppressing.
    h.Call(&player, nullptr);
    ++expected_calls;
    BW_EXPECT(player.orig_calls == expected_calls);
    BW_EXPECT(player.last_cmd_was_null);
    BW_EXPECT(player.last_cmd_ptr == nullptr);
    BW_EXPECT(h.state.suppressed_count.load() == 4u);
}

BW_TEST(CafeEggsDetourInactiveNullSelfAndResetSafety) {
    // 1. Inactive hook forwards even "Player_hit 20" untouched without incrementing suppressed_count.
    {
        CafeEggsDetourHarness h{};
        h.Init(/*active=*/false);
        FakePlayer player{};

        const char* cmd = "Player_hit 20";
        h.Call(&player, cmd);
        BW_EXPECT(player.orig_calls == 1);
        BW_EXPECT(player.last_cmd_ptr == cmd);
        BW_EXPECT(h.state.suppressed_count.load() == 0u);
    }

    // 2. Null self pointer forwards directly to orig without suppressing or crashing.
    {
        NullSelfCommandHitSpy::calls = 0;
        NullSelfCommandHitSpy::last_self = reinterpret_cast<void*>(1);
        NullSelfCommandHitSpy::last_cmd = nullptr;

        bw::CafeEggsHookState spy_state{};
        spy_state.orig_command_hit.store(
            reinterpret_cast<bw::PlayerCommandHitFn>(&NullSelfCommandHitSpy::OrigCommandHit),
            std::memory_order_release);
        spy_state.active.store(true, std::memory_order_release);

        const char* cmd = "Player_hit 20";
        bw::RunPlayerCommandHitDetour(spy_state, nullptr, cmd);
        BW_EXPECT(NullSelfCommandHitSpy::calls == 1);
        BW_EXPECT(NullSelfCommandHitSpy::last_self == nullptr);
        BW_EXPECT(NullSelfCommandHitSpy::last_cmd == cmd);
        BW_EXPECT(spy_state.suppressed_count.load() == 0u);

        // Reset clears all fields; subsequent detour call with null orig is a safe no-op.
        bw::ResetCafeEggsHookState(spy_state);
        BW_EXPECT(!spy_state.active.load());
        BW_EXPECT(spy_state.orig_command_hit.load() == nullptr);
        BW_EXPECT(spy_state.suppressed_count.load() == 0u);

        bw::RunPlayerCommandHitDetour(spy_state, nullptr, cmd);
        BW_EXPECT(NullSelfCommandHitSpy::calls == 1);
    }
}

BW_TEST(CafeEggsExportVerifiesSteamEnAndRuDepots) {
    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");

    if (en_bin.empty() && ru_bin.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping live depot scan)\n");
        return;
    }

    if (!en_bin.empty()) {
        std::printf("    Scanning Steam EN Bin for VF-30 Command_Hit export: %s\n", en_bin.c_str());
        VerifyCafeEggsDepotExportParity("EN", en_bin, /*is_en=*/true);
    }
    if (!ru_bin.empty()) {
        std::printf("    Scanning Steam RU Bin for VF-30 Command_Hit export: %s\n", ru_bin.c_str());
        VerifyCafeEggsDepotExportParity("RU", ru_bin, /*is_en=*/false);
    }
}

BW_TEST(CafeEggsRegistersOnTmShooterAndShutsDownCleanly) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(bw::RegisterCafeEggsPatch(hooks));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsInitialized());
    BW_EXPECT(!hooks.HasRequiredPatchFailed());
    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
}
