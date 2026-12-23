#include "test_harness.h"

#include "hook/patch_briefing_protect.h"
#include "hook/patch_lua_hooks.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <string_view>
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
// Faithful Win32 x86 ABI fakes for Creature, EntityManager, UtopiaGUI, TMGUI, GUILayer
// ---------------------------------------------------------------------------

struct FakeDamagePayload {
    float amount = 25.0f;
    uint32_t flags = 0x1u;
};

struct FakeCreature {
    int apply_damage_calls = 0;
    const void* last_damage_ptr = nullptr;
    float total_damage_taken = 0.0f;

    // Exact Win32 x86 __thiscall ABI of TMShooter.dll eg::Creature::ApplyDamage (ret 0x4).
    void __thiscall OrigApplyDamage(const void* damage) {
        ++apply_damage_calls;
        last_damage_ptr = damage;
        if (damage != nullptr) {
            total_damage_taken += static_cast<const FakeDamagePayload*>(damage)->amount;
        }
    }
};

struct FakeEntityManager {
    alignas(8) uint8_t bytes[0x20]{};

    void SetPlayer(void* player) noexcept {
        std::memcpy(bytes + bw::kEntityManagerPlayerOffset, &player, sizeof(player));
    }
};

struct FakeTmStringStorage {
    std::vector<uint8_t> raw;

    bw::TmStringRepository* Build(std::string_view text) {
        const uint32_t len = static_cast<uint32_t>(text.size());
        const uint32_t cap = std::max<uint32_t>(len + 1u, 16u);
        raw.assign(static_cast<size_t>(cap) + bw::kTmStringRepositoryHeaderSize, 0u);
        auto* rep = reinterpret_cast<bw::TmStringRepository*>(raw.data());
        rep->ref_count = 1;
        rep->capacity = cap;
        rep->length = len;
        if (len > 0u) {
            std::memcpy(rep->data, text.data(), len);
        }
        rep->data[len] = '\0';
        return rep;
    }
};

struct FakeGuiLayer {
    alignas(8) uint8_t bytes[0x60]{};
    FakeTmStringStorage name_storage{};

    void SetName(std::string_view name) {
        bw::TmString s{name_storage.Build(name)};
        std::memcpy(bytes + bw::kGuiLayerNameOffset, &s, sizeof(s));
    }

    void SetNameRep(bw::TmStringRepository* rep) noexcept {
        bw::TmString s{rep};
        std::memcpy(bytes + bw::kGuiLayerNameOffset, &s, sizeof(s));
    }

    void SetFlags(bool use_input, bool stop_game) noexcept {
        bytes[0x50] = use_input ? 1u : 0u;
        bytes[0x51] = stop_game ? 1u : 0u;
    }

    bool UseInput() const noexcept { return bytes[0x50] != 0u; }
    bool StopGame() const noexcept { return bytes[0x51] != 0u; }
};

struct FakeTmGui {
    alignas(8) uint8_t bytes[0x518]{};

    void SetScreenStackRange(const void* begin_ptr, const void* end_ptr) noexcept {
        std::memcpy(bytes + bw::kTmGuiScreenStackBeginOffset, &begin_ptr, sizeof(begin_ptr));
        std::memcpy(bytes + bw::kTmGuiScreenStackEndOffset, &end_ptr, sizeof(end_ptr));
    }

    void SetScreenStack(const std::vector<const void*>& layers) noexcept {
        if (layers.empty()) {
            SetScreenStackRange(nullptr, nullptr);
            return;
        }
        SetScreenStackRange(layers.data(), layers.data() + layers.size());
    }
};

struct FakeGuiManager {
    void* const* vtable = nullptr;
    void* gui_to_return = nullptr;
    int get_gui_calls = 0;

    // Exact Win32 x86 __thiscall ABI of TMUtopia.dll UtopiaGUI::GetGUI (vtable slot 25 / +0x64).
    void* __thiscall GetGuiImpl() {
        ++get_gui_calls;
        return gui_to_return;
    }

    void BindDefaultVtable(std::array<void*, 32>& storage) noexcept {
        storage.fill(nullptr);
        auto pmf = &FakeGuiManager::GetGuiImpl;
        static_assert(sizeof(pmf) == sizeof(void*));
        void* fn_ptr = nullptr;
        std::memcpy(&fn_ptr, &pmf, sizeof(fn_ptr));
        storage[bw::kGuiManagerGetGuiVtableIndex] = fn_ptr;
        vtable = storage.data();
    }
};

struct NullSelfApplyDamageSpy {
    static inline int calls = 0;
    static inline void* last_self = reinterpret_cast<void*>(1);
    static inline const void* last_damage = nullptr;

    static void __fastcall OrigApplyDamage(void* self_arg,
                                           void* /*edx*/,
                                           const void* damage_arg) {
        ++calls;
        last_self = self_arg;
        last_damage = damage_arg;
    }
};

struct BriefingDetourHarness {
    bw::BriefingProtectHookState state{};
    FakeEntityManager ent_mgr{};
    void* ent_mgr_ptr = nullptr;
    FakeGuiManager gui_mgr{};
    std::array<void*, 32> gui_vtable{};
    void* gui_mgr_ptr = nullptr;
    FakeTmGui tm_gui{};

    void Init(void* player_ptr, bool active = true) {
        bw::ResetBriefingProtectHookState(state);

        auto pmf = &FakeCreature::OrigApplyDamage;
        static_assert(sizeof(pmf) == sizeof(bw::CreatureApplyDamageFn));
        bw::CreatureApplyDamageFn apply_fn = nullptr;
        std::memcpy(&apply_fn, &pmf, sizeof(apply_fn));

        ent_mgr.SetPlayer(player_ptr);
        ent_mgr_ptr = &ent_mgr;

        gui_mgr.BindDefaultVtable(gui_vtable);
        gui_mgr.gui_to_return = &tm_gui;
        gui_mgr.get_gui_calls = 0;
        gui_mgr_ptr = &gui_mgr;

        tm_gui.SetScreenStackRange(nullptr, nullptr);

        state.orig_apply_damage.store(apply_fn, std::memory_order_release);
        state.entity_manager_global.store(&ent_mgr_ptr, std::memory_order_release);
        state.gui_manager_global.store(&gui_mgr_ptr, std::memory_order_release);
        state.active.store(active, std::memory_order_release);
    }

    void ApplyDamage(FakeCreature* target, const FakeDamagePayload& dmg) {
        bw::RunCreatureApplyDamageDetour(state, target, &dmg);
    }
};

// ---------------------------------------------------------------------------
// Mock Lua 5.0 stack for testing BW_SetCameraBriefingActive via LuaTryGetBool
// ---------------------------------------------------------------------------

struct MockLuaBoolArgState {
    int top = 0;
    bool arg1_present = false;
    bool arg1_value = false;
};

int __cdecl MockLuaGetTop(bw::LuaState* L) {
    return reinterpret_cast<MockLuaBoolArgState*>(L)->top;
}

bool __cdecl MockLuaValuePresent(bw::LuaState* L, int index) {
    const auto* st = reinterpret_cast<const MockLuaBoolArgState*>(L);
    return (index == 1) && st->arg1_present;
}

void __cdecl MockLuaStackPop(bw::LuaState* /*L*/, int /*count*/) {}

bool __cdecl MockLuaGetBool(bw::LuaState* L, int index) {
    const auto* st = reinterpret_cast<const MockLuaBoolArgState*>(L);
    return (index == 1) ? st->arg1_value : false;
}

int __cdecl DummyBwCallback(bw::LuaState* /*L*/) {
    return 0;
}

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

void VerifyBriefingDepotExportParity(const char* depot_label,
                                     const std::filesystem::path& bin_dir,
                                     bool is_en) {
    // 1. TMShooter.dll: eg::Creature::ApplyDamage (export + E9 thunk target + ret 0x4)
    //    and eg::g_pGUIManager global pointer.
    {
        ParsedPe32 shooter{};
        const bool loaded = LoadParsedPe32(bin_dir / "TMShooter.dll", shooter);
        BW_EXPECT_MSG(loaded,
                      std::string(depot_label) + " TMShooter.dll: failed to load PE32 image");
        if (loaded) {
            const auto it_apply = shooter.exports_rva.find(bw::kExportCreatureApplyDamage);
            BW_EXPECT_MSG(it_apply != shooter.exports_rva.end(),
                          std::string(depot_label) +
                              " TMShooter.dll missing export: eg::Creature::ApplyDamage");
            if (it_apply != shooter.exports_rva.end()) {
                const uint32_t export_rva = it_apply->second;
                const uint32_t export_va = shooter.image_base + export_rva;
                char msg[256]{};
                std::snprintf(msg,
                              sizeof(msg),
                              "%s TMShooter.dll ApplyDamage export VA: got 0x%08X expected 0x69005F15",
                              depot_label,
                              export_va);
                BW_EXPECT_MSG(export_va == 0x69005F15u, msg);

                // Resolve incremental-link E9 rel32 thunk if present, and verify body VA + ret 4.
                size_t fn_off = 0u;
                BW_EXPECT(Pe32RvaToFileOffset(shooter, export_rva, fn_off));
                uint32_t body_rva = export_rva;
                if (fn_off + 5u <= shooter.bytes.size() && shooter.bytes[fn_off] == 0xE9u) {
                    int32_t rel32 = 0;
                    std::memcpy(&rel32, shooter.bytes.data() + fn_off + 1u, sizeof(rel32));
                    body_rva = static_cast<uint32_t>(
                        static_cast<int64_t>(export_rva) + 5 + static_cast<int64_t>(rel32));
                }
                const uint32_t body_va = shooter.image_base + body_rva;
                const uint32_t expected_body_va = is_en ? 0x6914CCD0u : 0x6914CBE0u;
                std::snprintf(msg,
                              sizeof(msg),
                              "%s TMShooter.dll ApplyDamage body VA: got 0x%08X expected 0x%08X",
                              depot_label,
                              body_va,
                              expected_body_va);
                BW_EXPECT_MSG(body_va == expected_body_va, msg);

                size_t body_off = 0u;
                BW_EXPECT(Pe32RvaToFileOffset(shooter, body_rva, body_off));
                const size_t scan_window =
                    std::min<size_t>(8192u, shooter.bytes.size() - body_off);
                // Exact SEH epilogue + __thiscall ret 0x4 at end of eg::Creature::ApplyDamage:
                // mov fs:[0], ecx; pop ebx; add esp, 0x21c; ret 4
                static constexpr uint8_t kSehRet4Epilogue[] = {
                    0x64u, 0x89u, 0x0Du, 0x00u, 0x00u, 0x00u, 0x00u,
                    0x5Bu,
                    0x81u, 0xC4u, 0x1Cu, 0x02u, 0x00u, 0x00u,
                    0xC2u, 0x04u, 0x00u,
                };
                BW_EXPECT_MSG(
                    ContainsByteSeq(shooter.bytes.data() + body_off,
                                    scan_window,
                                    kSehRet4Epilogue,
                                    sizeof(kSehRet4Epilogue)),
                    std::string(depot_label) +
                        " TMShooter.dll ApplyDamage: expected SEH + __thiscall ret 0x4 epilogue");
            }

            const auto it_gui = shooter.exports_rva.find(bw::kExportGuiManagerGlobal);
            BW_EXPECT_MSG(it_gui != shooter.exports_rva.end(),
                          std::string(depot_label) +
                              " TMShooter.dll missing export: eg::g_pGUIManager");
            if (it_gui != shooter.exports_rva.end()) {
                const uint32_t gui_va = shooter.image_base + it_gui->second;
                char msg[256]{};
                std::snprintf(msg,
                              sizeof(msg),
                              "%s TMShooter.dll g_pGUIManager VA: got 0x%08X expected 0x6935F0FC",
                              depot_label,
                              gui_va);
                BW_EXPECT_MSG(gui_va == 0x6935F0FCu, msg);
            }
        }
    }

    // 2. TMKernel.dll: eg::g_pEntityManager global pointer.
    {
        ParsedPe32 kernel{};
        const bool loaded = LoadParsedPe32(bin_dir / "TMKernel.dll", kernel);
        BW_EXPECT_MSG(loaded,
                      std::string(depot_label) + " TMKernel.dll: failed to load PE32 image");
        if (loaded) {
            const auto it_ent = kernel.exports_rva.find(bw::kExportEntityManagerGlobal);
            BW_EXPECT_MSG(it_ent != kernel.exports_rva.end(),
                          std::string(depot_label) +
                              " TMKernel.dll missing export: eg::g_pEntityManager");
            if (it_ent != kernel.exports_rva.end()) {
                const uint32_t ent_va = kernel.image_base + it_ent->second;
                char msg[256]{};
                std::snprintf(msg,
                              sizeof(msg),
                              "%s TMKernel.dll g_pEntityManager VA: got 0x%08X expected 0x681188A0",
                              depot_label,
                              ent_va);
                BW_EXPECT_MSG(ent_va == 0x681188A0u, msg);
            }
        }
    }
}

bool ReadWholeTextFile(const std::filesystem::path& path, std::string& out) {
    out.clear();
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        return false;
    }
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

} // namespace

BW_TEST(BriefingProtectAbiConstantsAndProtectedScreenList) {
    BW_EXPECT(bw::kEntityManagerPlayerOffset == 0x0Cu);
    BW_EXPECT(bw::kGuiManagerGetGuiVtableIndex == 25u);
    BW_EXPECT(bw::kGuiManagerGetGuiVtableOffset == 0x64u);
    BW_EXPECT(bw::kTmGuiScreenStackBeginOffset == 0x4E0u);
    BW_EXPECT(bw::kTmGuiScreenStackEndOffset == 0x4E4u);
    BW_EXPECT(bw::kGuiLayerNameOffset == 0x10u);
    BW_EXPECT(bw::kMaxSaneGuiScreenStackDepth == 64u);
    BW_EXPECT(bw::kProtectedBriefingModalScreens.size() == 10u);
    BW_EXPECT(bw::IsValidBwLuaFunctionName(bw::kLuaFuncSetCameraBriefingActive));

    // All 10 protected screens match exactly and case-insensitively.
    for (const std::string_view screen : bw::kProtectedBriefingModalScreens) {
        BW_EXPECT(bw::IsProtectedModalScreenName(screen));
        std::string upper(screen);
        for (char& ch : upper) {
            if (ch >= 'a' && ch <= 'z') {
                ch = static_cast<char>(ch - 'a' + 'A');
            }
        }
        BW_EXPECT(bw::IsProtectedModalScreenName(upper));
    }

    BW_EXPECT(bw::IsProtectedModalScreenName("Pager"));
    BW_EXPECT(bw::IsProtectedModalScreenName("Code_Police_01"));
    BW_EXPECT(bw::IsProtectedModalScreenName("Skip_Tutorial"));

    // Non-protected screens, partial prefixes/suffixes, and empty strings must NOT match.
    BW_EXPECT(!bw::IsProtectedModalScreenName(""));
    BW_EXPECT(!bw::IsProtectedModalScreenName("ingame"));
    BW_EXPECT(!bw::IsProtectedModalScreenName("hud"));
    BW_EXPECT(!bw::IsProtectedModalScreenName("gameover"));
    BW_EXPECT(!bw::IsProtectedModalScreenName("start_main"));
    BW_EXPECT(!bw::IsProtectedModalScreenName("bonus_bulldog"));
    BW_EXPECT(!bw::IsProtectedModalScreenName("info_disk"));
    BW_EXPECT(!bw::IsProtectedModalScreenName("pager2"));
    BW_EXPECT(!bw::IsProtectedModalScreenName("pager "));
    BW_EXPECT(!bw::IsProtectedModalScreenName(" pager"));
    BW_EXPECT(!bw::IsProtectedModalScreenName("code_police_03"));
    BW_EXPECT(!bw::IsProtectedModalScreenName("code_police_0"));
    BW_EXPECT(!bw::IsProtectedModalScreenName("characteristic"));
}

BW_TEST(BriefingProtectPlayerVsBotAndAllTenModalScreens) {
    FakeCreature player{};
    FakeCreature bot_a{};
    FakeCreature bot_b{};
    const FakeDamagePayload dmg{35.0f, 0x3u};

    BriefingDetourHarness h{};
    h.Init(&player, /*active=*/true);

    // 1. Empty screen stack + camera inactive: both player and bots take normal damage.
    {
        h.ApplyDamage(&player, dmg);
        h.ApplyDamage(&bot_a, dmg);
        BW_EXPECT(player.apply_damage_calls == 1);
        BW_EXPECT(player.last_damage_ptr == &dmg);
        BW_EXPECT(player.total_damage_taken == 35.0f);
        BW_EXPECT(bot_a.apply_damage_calls == 1);
        BW_EXPECT(bot_a.last_damage_ptr == &dmg);
        BW_EXPECT(h.state.blocked_damage_count.load() == 0u);
    }

    // 2. Non-protected screen stack (ingame + hud): player and bots take normal damage.
    {
        FakeGuiLayer ingame{};
        ingame.SetName("ingame");
        FakeGuiLayer hud{};
        hud.SetName("hud");
        const std::vector<const void*> stack = {&ingame, &hud};
        h.tm_gui.SetScreenStack(stack);

        h.ApplyDamage(&player, dmg);
        h.ApplyDamage(&bot_a, dmg);
        BW_EXPECT(player.apply_damage_calls == 2);
        BW_EXPECT(bot_a.apply_damage_calls == 2);
        BW_EXPECT(h.state.blocked_damage_count.load() == 0u);
    }

    // 3. Every one of the 10 protected modal screens blocks player damage (both top of stack
    //    and deeper behind non-protected layers) while bots still take normal damage and
    //    Group B code_* UseInput/StopGame flags are NEVER altered!
    uint32_t expected_blocks = 0u;
    int expected_bot_hits = 2;
    FakeGuiLayer bg_layer{};
    bg_layer.SetName("ingame");

    for (size_t i = 0u; i < bw::kProtectedBriefingModalScreens.size(); ++i) {
        const std::string_view screen_name = bw::kProtectedBriefingModalScreens[i];
        const bool is_group_b = (screen_name.rfind("code_", 0u) == 0u);

        FakeGuiLayer modal{};
        modal.SetName(screen_name);
        modal.SetFlags(/*use_input=*/!is_group_b, /*stop_game=*/false);

        // Alternate single-element stack and multi-element stack (protected layer at index 1).
        std::vector<const void*> stack;
        if ((i % 2u) == 0u) {
            stack = {&modal};
        } else {
            stack = {&bg_layer, &modal};
        }
        h.tm_gui.SetScreenStack(stack);

        const int player_calls_before = player.apply_damage_calls;
        const int gui_calls_before = h.gui_mgr.get_gui_calls;

        // Player hit -> BLOCKED.
        h.ApplyDamage(&player, dmg);
        ++expected_blocks;
        BW_EXPECT(player.apply_damage_calls == player_calls_before);
        BW_EXPECT(h.state.blocked_damage_count.load() == expected_blocks);
        BW_EXPECT(h.gui_mgr.get_gui_calls == gui_calls_before + 1);

        // Non-player bot hit -> FORWARDED straight through without even calling GetGUI().
        const int gui_calls_before_bot = h.gui_mgr.get_gui_calls;
        h.ApplyDamage(&bot_b, dmg);
        ++expected_bot_hits;
        BW_EXPECT(bot_b.apply_damage_calls == static_cast<int>(i + 1u));
        BW_EXPECT(bot_b.last_damage_ptr == &dmg);
        BW_EXPECT(h.gui_mgr.get_gui_calls == gui_calls_before_bot);

        // Verify UseInput/StopGame flags on GUILayer were NEVER modified (preserves Group B timers).
        BW_EXPECT(modal.UseInput() == !is_group_b);
        BW_EXPECT(!modal.StopGame());
    }

    // 4. Clearing the modal stack immediately restores player damage.
    h.tm_gui.SetScreenStackRange(nullptr, nullptr);
    h.ApplyDamage(&player, dmg);
    BW_EXPECT(player.apply_damage_calls == 3);
    BW_EXPECT(expected_bot_hits == 12);
}

BW_TEST(BriefingProtectStackBoundsAndNullSafety) {
    FakeCreature player{};
    const FakeDamagePayload dmg{20.0f, 0u};

    BriefingDetourHarness h{};
    h.Init(&player, /*active=*/true);

    // 1. Corrupt/empty TMGUI::m_ScreenStack bounds must fail closed without reading out of bounds.
    {
        std::array<const void*, 65> huge_stack{};
        FakeGuiLayer pager{};
        pager.SetName("pager");
        huge_stack.fill(&pager);

        // begin == end (non-null empty vector)
        h.tm_gui.SetScreenStackRange(huge_stack.data(), huge_stack.data());
        BW_EXPECT(!bw::HasProtectedModalScreenOnStack(&h.tm_gui));

        // Inverted range (end < begin)
        h.tm_gui.SetScreenStackRange(huge_stack.data() + 2, huge_stack.data());
        BW_EXPECT(!bw::HasProtectedModalScreenOnStack(&h.tm_gui));

        // Misaligned span (not a multiple of sizeof(void*))
        const auto* raw_ptr = reinterpret_cast<const uint8_t*>(huge_stack.data());
        h.tm_gui.SetScreenStackRange(raw_ptr, raw_ptr + 6);
        BW_EXPECT(!bw::HasProtectedModalScreenOnStack(&h.tm_gui));

        // Oversized stack count == 65 (> kMaxSaneGuiScreenStackDepth == 64)
        h.tm_gui.SetScreenStackRange(huge_stack.data(), huge_stack.data() + 65);
        BW_EXPECT(!bw::HasProtectedModalScreenOnStack(&h.tm_gui));

        // Exact upper bound count == 64 is accepted cleanly
        h.tm_gui.SetScreenStackRange(huge_stack.data(), huge_stack.data() + 64);
        std::string_view matched{};
        BW_EXPECT(bw::HasProtectedModalScreenOnStack(&h.tm_gui, &matched));
        BW_EXPECT(matched == "pager");

        // Null begin or null end alone
        h.tm_gui.SetScreenStackRange(nullptr, huge_stack.data() + 1);
        BW_EXPECT(!bw::HasProtectedModalScreenOnStack(&h.tm_gui));
        h.tm_gui.SetScreenStackRange(huge_stack.data(), nullptr);
        BW_EXPECT(!bw::HasProtectedModalScreenOnStack(&h.tm_gui));

        // Null TMGUI*
        BW_EXPECT(!bw::HasProtectedModalScreenOnStack(nullptr));
    }

    // 2. Null layer entries, null m_Name.rep, and empty nilrep are skipped safely.
    {
        FakeGuiLayer null_rep_layer{};
        null_rep_layer.SetNameRep(nullptr);

        bw::TmStringRepository empty_nilrep{1, 0u, 0u, {'\0'}};
        FakeGuiLayer empty_layer{};
        empty_layer.SetNameRep(&empty_nilrep);

        FakeGuiLayer valid_modal{};
        valid_modal.SetName("code_rooms");

        const std::vector<const void*> mixed_only_bad = {nullptr, &null_rep_layer, &empty_layer};
        h.tm_gui.SetScreenStack(mixed_only_bad);
        BW_EXPECT(!bw::HasProtectedModalScreenOnStack(&h.tm_gui));

        const std::vector<const void*> mixed_with_modal = {
            nullptr, &null_rep_layer, &empty_layer, &valid_modal};
        h.tm_gui.SetScreenStack(mixed_with_modal);
        std::string_view matched{};
        BW_EXPECT(bw::HasProtectedModalScreenOnStack(&h.tm_gui, &matched));
        BW_EXPECT(matched == "code_rooms");
    }

    // 3. Null manager globals, null vtable, null GetGUI slot, and GetGUI() -> nullptr fail closed.
    {
        BW_EXPECT(bw::ReadCurrentPlayerPtr(nullptr) == nullptr);
        void* null_ent = nullptr;
        BW_EXPECT(bw::ReadCurrentPlayerPtr(&null_ent) == nullptr);

        BW_EXPECT(bw::ResolveTmGuiFromManager(nullptr) == nullptr);
        void* null_gui = nullptr;
        BW_EXPECT(bw::ResolveTmGuiFromManager(&null_gui) == nullptr);

        FakeGuiManager broken_mgr{};
        void* broken_ptr = &broken_mgr;
        broken_mgr.vtable = nullptr;
        BW_EXPECT(bw::ResolveTmGuiFromManager(&broken_ptr) == nullptr);

        std::array<void*, 32> empty_vtbl{};
        broken_mgr.vtable = empty_vtbl.data();
        BW_EXPECT(bw::ResolveTmGuiFromManager(&broken_ptr) == nullptr);

        broken_mgr.BindDefaultVtable(empty_vtbl);
        broken_mgr.gui_to_return = nullptr;
        BW_EXPECT(bw::ResolveTmGuiFromManager(&broken_ptr) == nullptr);
    }

    // 4. Inactive hook forwards damage even while protected screen and camera flag are active.
    {
        FakeGuiLayer modal{};
        modal.SetName("pager");
        const std::vector<const void*> stack = {&modal};
        h.tm_gui.SetScreenStack(stack);
        bw::SetCameraBriefingActive(h.state, true);
        h.state.active.store(false, std::memory_order_release);

        h.ApplyDamage(&player, dmg);
        BW_EXPECT(player.apply_damage_calls == 1);
    }

    // 5. Null self forwards safely to orig without dereferencing managers; null orig is a no-op.
    {
        NullSelfApplyDamageSpy::calls = 0;
        NullSelfApplyDamageSpy::last_self = reinterpret_cast<void*>(1);
        NullSelfApplyDamageSpy::last_damage = nullptr;

        bw::BriefingProtectHookState null_self_state{};
        null_self_state.orig_apply_damage.store(
            reinterpret_cast<bw::CreatureApplyDamageFn>(&NullSelfApplyDamageSpy::OrigApplyDamage),
            std::memory_order_release);
        null_self_state.active.store(true, std::memory_order_release);

        bw::RunCreatureApplyDamageDetour(null_self_state, nullptr, &dmg);
        BW_EXPECT(NullSelfApplyDamageSpy::calls == 1);
        BW_EXPECT(NullSelfApplyDamageSpy::last_self == nullptr);
        BW_EXPECT(NullSelfApplyDamageSpy::last_damage == &dmg);

        bw::ResetBriefingProtectHookState(null_self_state);
        bw::RunCreatureApplyDamageDetour(null_self_state, &player, &dmg);
        BW_EXPECT(NullSelfApplyDamageSpy::calls == 1);
    }
}

BW_TEST(BriefingProtectCameraFlagLuaHelperAndPlayerReset) {
    FakeCreature player1{};
    FakeCreature player2{};
    FakeCreature bot{};
    const FakeDamagePayload dmg{50.0f, 0u};

    BriefingDetourHarness h{};
    h.Init(&player1, /*active=*/true);

    bw::TmRtlApi rtl{};
    rtl.lua_gettop = &MockLuaGetTop;
    rtl.lua_value_present = &MockLuaValuePresent;
    rtl.lua_stack_pop = &MockLuaStackPop;
    rtl.lua_get_bool = &MockLuaGetBool;

    MockLuaBoolArgState lua_st{};
    auto* L = reinterpret_cast<bw::LuaState*>(&lua_st);

    // 1. BW_SetCameraBriefingActive(true) blocks player damage, leaves bots taking normal damage.
    {
        lua_st = {1, true, true};
        BW_EXPECT(bw::RunLuaSetCameraBriefingActive(h.state, rtl, L) == 0);
        BW_EXPECT(bw::IsCameraBriefingActive(h.state));

        h.ApplyDamage(&player1, dmg);
        h.ApplyDamage(&bot, dmg);
        BW_EXPECT(player1.apply_damage_calls == 0);
        BW_EXPECT(bot.apply_damage_calls == 1);
        BW_EXPECT(h.state.blocked_damage_count.load() == 1u);
    }

    // 2. Missing arg / nil arg / missing lua_gettop fail closed without altering the flag.
    {
        lua_st = {0, false, false};
        BW_EXPECT(bw::RunLuaSetCameraBriefingActive(h.state, rtl, L) == 0);
        BW_EXPECT(bw::IsCameraBriefingActive(h.state));

        lua_st = {1, false, false}; // nil present at index 1
        BW_EXPECT(bw::RunLuaSetCameraBriefingActive(h.state, rtl, L) == 0);
        BW_EXPECT(bw::IsCameraBriefingActive(h.state));

        bw::TmRtlApi no_gettop_rtl = rtl;
        no_gettop_rtl.lua_gettop = nullptr;
        lua_st = {1, true, false};
        BW_EXPECT(bw::RunLuaSetCameraBriefingActive(h.state, no_gettop_rtl, L) == 0);
        BW_EXPECT(bw::IsCameraBriefingActive(h.state));
    }

    // 3. BW_SetCameraBriefingActive(false) clears protection and restores normal player damage.
    {
        lua_st = {1, true, false};
        BW_EXPECT(bw::RunLuaSetCameraBriefingActive(h.state, rtl, L) == 0);
        BW_EXPECT(!bw::IsCameraBriefingActive(h.state));

        h.ApplyDamage(&player1, dmg);
        BW_EXPECT(player1.apply_damage_calls == 1);
    }

    // 4. Stale camera briefing flag auto-resets if player pointer changes (QuickLoad / level reload).
    {
        lua_st = {1, true, true};
        BW_EXPECT(bw::RunLuaSetCameraBriefingActive(h.state, rtl, L) == 0);
        BW_EXPECT(bw::IsCameraBriefingActive(h.state));

        // Simulate QuickLoad creating a new player entity while Camera:Deactivate never ran.
        h.ent_mgr.SetPlayer(&player2);
        const auto decision = bw::EvaluatePlayerDamageProtection(h.state, &player2);
        BW_EXPECT(!decision.should_block);
        BW_EXPECT(decision.stale_camera_reset);
        BW_EXPECT(!bw::IsCameraBriefingActive(h.state));

        h.ApplyDamage(&player2, dmg);
        BW_EXPECT(player2.apply_damage_calls == 1);
    }

    // 5. Player teardown (m_pPlayer == nullptr) also clears stale camera briefing flag.
    {
        h.ent_mgr.SetPlayer(&player2);
        bw::SetCameraBriefingActive(h.state, true);
        BW_EXPECT(bw::IsCameraBriefingActive(h.state));

        h.ent_mgr.SetPlayer(nullptr);
        const auto decision = bw::EvaluatePlayerDamageProtection(h.state, &bot);
        BW_EXPECT(!decision.should_block);
        BW_EXPECT(decision.stale_camera_reset);
        BW_EXPECT(!bw::IsCameraBriefingActive(h.state));
    }

    // 6. Hook unload / ResetBriefingProtectHookState clears camera flag and pointers cleanly.
    {
        h.ent_mgr.SetPlayer(&player1);
        bw::SetCameraBriefingActive(h.state, true);
        BW_EXPECT(bw::IsCameraBriefingActive(h.state));

        bw::ResetBriefingProtectHookState(h.state);
        BW_EXPECT(!h.state.active.load());
        BW_EXPECT(!bw::IsCameraBriefingActive(h.state));
        BW_EXPECT(h.state.orig_apply_damage.load() == nullptr);
        BW_EXPECT(h.state.entity_manager_global.load() == nullptr);
        BW_EXPECT(h.state.gui_manager_global.load() == nullptr);
        BW_EXPECT(h.state.camera_briefing_player.load() == nullptr);
        BW_EXPECT(h.state.blocked_damage_count.load() == 0u);
    }

    // 7. BW_SetCameraBriefingActive registers and unregisters cleanly in patch_lua_hooks registry.
    {
        bw::ClearBwLuaFunctions();
        BW_EXPECT(bw::RegisterBwLuaFunction(bw::kLuaFuncSetCameraBriefingActive, &DummyBwCallback));
        BW_EXPECT(bw::GetRegisteredBwLuaFunctionCount() == 1u);
        BW_EXPECT(bw::UnregisterBwLuaFunction(bw::kLuaFuncSetCameraBriefingActive));
        BW_EXPECT(bw::GetRegisteredBwLuaFunctionCount() == 0u);
    }
}

BW_TEST(BriefingProtectCameraLuaHookFileAndLua50Compliance) {
    const std::filesystem::path repo_root =
        std::filesystem::path(__FILE__).parent_path().parent_path();
    const std::filesystem::path camera_hook_path =
        repo_root / "bw_data_original" / "lua_hooks" / "lua" / "common" / "items" / "camera.lua";

    // 1. Verify Tier 2 post-load hook path resolution for both EN/RU retail path forms
    //    and both LaunchMode::Original and LaunchMode::Edition.
    {
        const auto orig_cands = bw::ResolveLuaHookCandidates(
            repo_root, "Lua/common/Items/Camera.lua", bw::LaunchMode::Original, true);
        BW_EXPECT(orig_cands.size() == 1u);
        if (orig_cands.size() == 1u) {
            BW_EXPECT(orig_cands[0].layer == bw::BridgeLayer::Original);
            BW_EXPECT(orig_cands[0].disk_path == camera_hook_path);
            BW_EXPECT(orig_cands[0].chunk_name ==
                      "@bw_data_original/lua_hooks/lua/common/items/camera.lua");
        }

        const auto edition_cands = bw::ResolveLuaHookCandidates(
            repo_root, "Lua\\common\\Items\\Camera.lua", bw::LaunchMode::Edition, true);
        BW_EXPECT(edition_cands.size() == 1u);
        if (edition_cands.size() == 1u) {
            BW_EXPECT(edition_cands[0].layer == bw::BridgeLayer::Original);
            BW_EXPECT(edition_cands[0].disk_path == camera_hook_path);
        }
    }

    // 2. Verify clean-room content, Lua 5.0 syntax, safe guards, and zero em dashes.
    std::string content;
    BW_EXPECT_MSG(ReadWholeTextFile(camera_hook_path, content),
                  "Missing bw_data_original/lua_hooks/lua/common/items/camera.lua");
    if (!content.empty()) {
        BW_EXPECT(content.find("function Camera:Activate(...)") != std::string::npos);
        BW_EXPECT(content.find("function Camera:Deactivate(...)") != std::string::npos);
        BW_EXPECT(content.find("unpack(arg)") != std::string::npos);
        BW_EXPECT(content.find("type(BW_SetCameraBriefingActive) == \"function\"") !=
                  std::string::npos);
        BW_EXPECT(content.find("BW_SetCameraBriefingActive(true)") != std::string::npos);
        BW_EXPECT(content.find("BW_SetCameraBriefingActive(false)") != std::string::npos);

        // Zero copied retail code, zero em dashes, zero Lua 5.1+ length operator.
        BW_EXPECT(content.find("Artefact_Handler") == std::string::npos);
        BW_EXPECT(content.find("\xE2\x80\x94") == std::string::npos);
        BW_EXPECT(content.find('#') == std::string::npos);
        BW_EXPECT(content.find("goto ") == std::string::npos);
    }
}

BW_TEST(BriefingProtectDualDepotPe32ExportParity) {
    const std::string en_dir = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_dir = GetEnvTrimmed("BW_STEAM_RU_BIN");

    if (en_dir.empty() && ru_dir.empty()) {
        std::printf(
            "    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping VF-23 PE32 export parity check)\n");
        return;
    }

    if (!en_dir.empty()) {
        VerifyBriefingDepotExportParity("EN", std::filesystem::path(en_dir), /*is_en=*/true);
    }
    if (!ru_dir.empty()) {
        VerifyBriefingDepotExportParity("RU", std::filesystem::path(ru_dir), /*is_en=*/false);
    }
}

BW_TEST(BriefingProtectRegistersOnShooterAndShutsDownCleanly) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(bw::RegisterLuaHooksPatch(hooks));
    BW_EXPECT(bw::RegisterBriefingProtectPatch(hooks));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsInitialized());
    BW_EXPECT(!hooks.HasRequiredPatchFailed());
    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
}
