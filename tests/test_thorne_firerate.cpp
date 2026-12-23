#include "test_harness.h"

#include "hook/patch_ai_los.h"
#include "hook/patch_thorne_firerate.h"

#include <windows.h>

#include <algorithm>
#include <array>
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
// Mock VC++ 7.1 TMRtl.dll string allocator & TMAI.dll IBotObject simulator
// ---------------------------------------------------------------------------

struct FakeTmStringAllocatorRuntime {
    bw::TmStringRepository nilrep{1, 0u, 0u, {'\0'}};
    int allocator_sentinel = 0x544D4149;

    int deallocate_calls = 0;
    int live_allocations = 0;
    void* last_dealloc_allocator = nullptr;
    uint32_t last_dealloc_bytes = 0u;
    bool nilrep_deallocated = false;

    static FakeTmStringAllocatorRuntime* s_active;

    struct ActiveScope {
        FakeTmStringAllocatorRuntime* prev = nullptr;
        explicit ActiveScope(FakeTmStringAllocatorRuntime* rt) noexcept : prev(s_active) {
            s_active = rt;
        }
        ~ActiveScope() noexcept { s_active = prev; }
    };

    bw::TmStringRepository* AllocateRep(std::string_view text, int32_t initial_refs = 1) {
        const uint32_t len = static_cast<uint32_t>(text.size());
        const uint32_t cap = std::max<uint32_t>(len + 1u, 16u);
        const size_t total_bytes = static_cast<size_t>(cap) + bw::kTmStringRepositoryHeaderSize;
        auto* raw = new uint8_t[total_bytes]();
        auto* rep = reinterpret_cast<bw::TmStringRepository*>(raw);
        rep->ref_count = initial_refs;
        rep->capacity = cap;
        rep->length = len;
        if (len > 0u) {
            std::memcpy(rep->data, text.data(), len);
        }
        rep->data[len] = '\0';
        ++live_allocations;
        return rep;
    }

    static void __fastcall MockDeallocate(void* allocator,
                                          void* /*edx*/,
                                          char* ptr,
                                          uint32_t bytes) {
        FakeTmStringAllocatorRuntime* rt = s_active;
        ++rt->deallocate_calls;
        rt->last_dealloc_allocator = allocator;
        rt->last_dealloc_bytes = bytes;
        if (reinterpret_cast<void*>(ptr) == reinterpret_cast<void*>(&rt->nilrep)) {
            rt->nilrep_deallocated = true;
            return;
        }
        --rt->live_allocations;
        delete[] reinterpret_cast<uint8_t*>(ptr);
    }

    bw::TmRtlApi MakeReleaseApi() {
        bw::TmRtlApi api{};
        api.nilrep = &nilrep;
        api.m_alloc = &allocator_sentinel;
        api.deallocate = reinterpret_cast<bw::TmStringDeallocateFn>(&MockDeallocate);
        return api;
    }
};

FakeTmStringAllocatorRuntime* FakeTmStringAllocatorRuntime::s_active = nullptr;

struct FakeBotObject {
    FakeTmStringAllocatorRuntime* rt = nullptr;
    bw::TmString stored_name{nullptr};
    std::string fresh_alloc_name;
    bool return_fresh_unique_rep = false;
    bool throw_after_writing_sret = false;
    bool throw_in_set_durations = false;

    int get_name_calls = 0;
    int set_durations_calls = 0;
    uint32_t last_burst_ms = 0u;
    uint32_t last_pause_ms = 0u;
    int32_t observed_stored_refcount_in_orig = -1;
    int observed_live_allocs_in_orig = -1;

    // Faithful Win32 x86 __thiscall simulation of TMAI.dll ai::IBotObject::GetName
    // (EN 0x10001940 / RU 0x10001920, ret 4, hidden sret com::tmstring* as first stack arg).
    bw::TmString* __thiscall OrigGetName(bw::TmString* sret_out) const {
        auto* mutable_self = const_cast<FakeBotObject*>(this);
        ++mutable_self->get_name_calls;

        if (return_fresh_unique_rep && rt != nullptr) {
            // Simulates a 1-ref sret string whose release must reach ref_count == 0 and deallocate.
            sret_out->rep = rt->AllocateRep(fresh_alloc_name, /*initial_refs=*/1);
        } else {
            sret_out->rep = stored_name.rep;
            if (sret_out->rep != nullptr) {
                ++sret_out->rep->ref_count;
            }
        }

        if (throw_after_writing_sret) {
            throw std::runtime_error("simulated_get_name_exception");
        }
        return sret_out;
    }

    // Faithful Win32 x86 __thiscall simulation of TMAI.dll ai::IBotObject::SetAttackPauseDuarations
    // (EN 0x1001ca00 / RU 0x1001c930, ret 8).
    void __thiscall OrigSetAttackPauseDuarations(uint32_t burst_ms, uint32_t pause_ms) {
        ++set_durations_calls;
        last_burst_ms = burst_ms;
        last_pause_ms = pause_ms;
        if (stored_name.rep != nullptr) {
            observed_stored_refcount_in_orig = stored_name.rep->ref_count;
        }
        if (rt != nullptr) {
            observed_live_allocs_in_orig = rt->live_allocations;
        }
        if (throw_in_set_durations) {
            throw std::runtime_error("simulated_set_durations_exception");
        }
    }
};

struct NullSelfSpy {
    static inline int orig_calls = 0;
    static inline void* orig_self = reinterpret_cast<void*>(1);
    static inline uint32_t orig_burst = 0u;
    static inline uint32_t orig_pause = 0u;
    static inline int get_name_calls = 0;

    static void __fastcall OrigSet(void* self_arg,
                                   void* /*edx*/,
                                   uint32_t burst_arg,
                                   uint32_t pause_arg) {
        ++orig_calls;
        orig_self = self_arg;
        orig_burst = burst_arg;
        orig_pause = pause_arg;
    }

    static bw::TmString* __fastcall UnexpectedGetName(const void* /*self_arg*/,
                                                      void* /*edx*/,
                                                      bw::TmString* sret_out) {
        ++get_name_calls;
        return sret_out;
    }
};

struct ThorneDetourHarness {
    bw::ThorneFireRateHookState state{};

    void Init(const bw::TmRtlApi& rtl_api, bool active) {
        bw::ResetThorneFireRateHookState(state);

        auto pmf_set = &FakeBotObject::OrigSetAttackPauseDuarations;
        auto pmf_get = &FakeBotObject::OrigGetName;
        static_assert(sizeof(pmf_set) == sizeof(bw::BotSetAttackPauseDurationsFn));
        static_assert(sizeof(pmf_get) == sizeof(bw::BotGetNameFn));

        bw::BotSetAttackPauseDurationsFn set_fn = nullptr;
        bw::BotGetNameFn get_fn = nullptr;
        std::memcpy(&set_fn, &pmf_set, sizeof(set_fn));
        std::memcpy(&get_fn, &pmf_get, sizeof(get_fn));

        state.rtl_api = rtl_api;
        state.orig_set_attack_pause_durations.store(set_fn, std::memory_order_release);
        state.bot_get_name.store(get_fn, std::memory_order_release);
        state.active.store(active, std::memory_order_release);
    }

    void Call(FakeBotObject* bot, uint32_t burst_ms, uint32_t pause_ms) {
        bw::RunBotSetAttackPauseDurationsDetour(state, bot, burst_ms, pause_ms);
    }
};

// ---------------------------------------------------------------------------
// PE32 export & epilogue verifier (no LoadLibrary on retail binaries)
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

void VerifyThorneDepotExportParity(const char* depot_label,
                                   const std::filesystem::path& bin_dir,
                                   bool is_en) {
    ParsedPe32 pe{};
    const bool loaded = LoadParsedPe32(bin_dir / "TMAI.dll", pe);
    BW_EXPECT_MSG(loaded, std::string(depot_label) + " TMAI.dll: failed to load PE32 image");
    if (!loaded) {
        return;
    }

    struct ExpectedExport {
        const char* symbol;
        uint32_t expected_en_va;
        uint32_t expected_ru_va;
        uint16_t ret_cleanup_bytes;
        size_t scan_window;
    };

    const std::array<ExpectedExport, 2> expected = {{
        {bw::kExportBotObjectSetAttackPauseDuarations, 0x1001ca00u, 0x1001c930u, 8u, 64u},
        {bw::kExportBotObjectGetName, 0x10001940u, 0x10001920u, 4u, 32u},
    }};

    for (const auto& exp : expected) {
        const auto it = pe.exports_rva.find(exp.symbol);
        BW_EXPECT_MSG(it != pe.exports_rva.end(),
                      std::string(depot_label) + " TMAI.dll missing export: " + exp.symbol);
        if (it == pe.exports_rva.end()) {
            continue;
        }

        const uint32_t actual_va = pe.image_base + it->second;
        const uint32_t expected_va = is_en ? exp.expected_en_va : exp.expected_ru_va;
        char msg[256]{};
        std::snprintf(msg,
                      sizeof(msg),
                      "%s TMAI.dll %s VA: got 0x%08X expected 0x%08X",
                      depot_label,
                      exp.symbol,
                      actual_va,
                      expected_va);
        BW_EXPECT_MSG(actual_va == expected_va, msg);

        size_t fn_off = 0u;
        BW_EXPECT(Pe32RvaToFileOffset(pe, it->second, fn_off));
        if (fn_off + exp.scan_window <= pe.bytes.size()) {
            const uint8_t ret_imm16[3] = {
                0xC2u,
                static_cast<uint8_t>(exp.ret_cleanup_bytes & 0xFFu),
                static_cast<uint8_t>((exp.ret_cleanup_bytes >> 8) & 0xFFu),
            };
            BW_EXPECT_MSG(
                ContainsByteSeq(pe.bytes.data() + fn_off, exp.scan_window, ret_imm16, 3u),
                std::string(depot_label) + " TMAI.dll " + exp.symbol +
                    ": expected __thiscall ret N epilogue not found");
        }
    }
}

} // namespace

BW_TEST(ThorneFireRateNameMatchingAndPauseBoundaryAndOverflowSafety) {
    // 1. Exact case-insensitive ASCII matching for "Torn".
    BW_EXPECT(bw::IsThorneBotName("Torn"));
    BW_EXPECT(bw::IsThorneBotName("torn"));
    BW_EXPECT(bw::IsThorneBotName("TORN"));
    BW_EXPECT(bw::IsThorneBotName("tOrN"));

    BW_EXPECT(!bw::IsThorneBotName(""));
    BW_EXPECT(!bw::IsThorneBotName("Tor"));
    BW_EXPECT(!bw::IsThorneBotName("Torn2"));
    BW_EXPECT(!bw::IsThorneBotName("Torn "));
    BW_EXPECT(!bw::IsThorneBotName(" Torn"));
    BW_EXPECT(!bw::IsThorneBotName("Thorne"));
    BW_EXPECT(!bw::IsThorneBotName("swat"));
    BW_EXPECT(!bw::IsThorneBotName("TM_swat"));
    BW_EXPECT(!bw::IsThorneBotName("police"));
    BW_EXPECT(!bw::IsThorneBotName("destructor"));

    // 2. Vanilla broken Torn (100, 100) overrides cleanly to (300, 800).
    {
        const auto r = bw::ResolveBotAttackPauseDurations("Torn", 100u, 100u);
        BW_EXPECT(r.overridden);
        BW_EXPECT(r.burst_ms == 300u);
        BW_EXPECT(r.pause_ms == 800u);

        const auto r_lower = bw::ResolveBotAttackPauseDurations("torn", 100u, 100u);
        BW_EXPECT(r_lower.overridden);
        BW_EXPECT(r_lower.burst_ms == 300u);
        BW_EXPECT(r_lower.pause_ms == 800u);

        const auto r_upper = bw::ResolveBotAttackPauseDurations("TORN", 100u, 100u);
        BW_EXPECT(r_upper.overridden);
        BW_EXPECT(r_upper.burst_ms == 300u);
        BW_EXPECT(r_upper.pause_ms == 800u);
    }

    // 3. Exact pause_ms 249/250 ms boundary and cycle <= 220 ms checks for Torn.
    {
        const auto r_249 = bw::ResolveBotAttackPauseDurations("Torn", 100u, 249u);
        BW_EXPECT(r_249.overridden);
        BW_EXPECT(r_249.burst_ms == 300u);
        BW_EXPECT(r_249.pause_ms == 800u);

        const auto r_long_burst_249 = bw::ResolveBotAttackPauseDurations("Torn", 500u, 249u);
        BW_EXPECT(r_long_burst_249.overridden);
        BW_EXPECT(r_long_burst_249.burst_ms == 300u);
        BW_EXPECT(r_long_burst_249.pause_ms == 800u);

        const auto r_250 = bw::ResolveBotAttackPauseDurations("Torn", 100u, 250u);
        BW_EXPECT(!r_250.overridden);
        BW_EXPECT(r_250.burst_ms == 100u);
        BW_EXPECT(r_250.pause_ms == 250u);

        const auto r_zero_250 = bw::ResolveBotAttackPauseDurations("Torn", 0u, 250u);
        BW_EXPECT(!r_zero_250.overridden);
        BW_EXPECT(r_zero_250.burst_ms == 0u);
        BW_EXPECT(r_zero_250.pause_ms == 250u);

        const auto r_zero_zero = bw::ResolveBotAttackPauseDurations("Torn", 0u, 0u);
        BW_EXPECT(r_zero_zero.overridden);
        BW_EXPECT(r_zero_zero.burst_ms == 300u);
        BW_EXPECT(r_zero_zero.pause_ms == 800u);

        const auto r_cycle_220 = bw::ResolveBotAttackPauseDurations("Torn", 220u, 0u);
        BW_EXPECT(r_cycle_220.overridden);

        // Idempotent when already overridden or custom non-bugged values.
        const auto r_idemp = bw::ResolveBotAttackPauseDurations("Torn", 300u, 800u);
        BW_EXPECT(!r_idemp.overridden);
        BW_EXPECT(r_idemp.burst_ms == 300u);
        BW_EXPECT(r_idemp.pause_ms == 800u);
    }

    // 4. Overflow safety for uint32_t burst_ms + pause_ms addition!
    {
        // In 32-bit unsigned math: 0xFFFFFF00u + 300u wraps to 44u <= 220u (must NOT trigger!).
        BW_EXPECT(!bw::IsThorneBrokenFireRate(0xFFFFFF00u, 300u));
        const auto r_wrap1 = bw::ResolveBotAttackPauseDurations("Torn", 0xFFFFFF00u, 300u);
        BW_EXPECT(!r_wrap1.overridden);
        BW_EXPECT(r_wrap1.burst_ms == 0xFFFFFF00u);
        BW_EXPECT(r_wrap1.pause_ms == 300u);

        // In 32-bit unsigned math: 0xFFFFFFFFu + 250u wraps to 249u (must NOT trigger!).
        BW_EXPECT(!bw::IsThorneBrokenFireRate(0xFFFFFFFFu, 250u));
        const auto r_wrap2 = bw::ResolveBotAttackPauseDurations("Torn", 0xFFFFFFFFu, 250u);
        BW_EXPECT(!r_wrap2.overridden);
        BW_EXPECT(r_wrap2.burst_ms == 0xFFFFFFFFu);
        BW_EXPECT(r_wrap2.pause_ms == 250u);

        // Max uint32 + max uint32 wraps to 0xFFFFFFFEu (> 220) and pause >= 250 -> must NOT trigger.
        BW_EXPECT(!bw::IsThorneBrokenFireRate(std::numeric_limits<uint32_t>::max(),
                                              std::numeric_limits<uint32_t>::max()));

        // Large burst with pause < 250 ms MUST still trigger via pause_ms < 250.
        BW_EXPECT(bw::IsThorneBrokenFireRate(0xFFFFFFFFu, 249u));
        const auto r_wrap_short_pause =
            bw::ResolveBotAttackPauseDurations("Torn", 0xFFFFFFFFu, 249u);
        BW_EXPECT(r_wrap_short_pause.overridden);
        BW_EXPECT(r_wrap_short_pause.burst_ms == 300u);
        BW_EXPECT(r_wrap_short_pause.pause_ms == 800u);
    }

    // 5. Non-Torn bots always pass through untouched regardless of durations.
    {
        const auto r_police = bw::ResolveBotAttackPauseDurations("police", 100u, 150u);
        BW_EXPECT(!r_police.overridden);
        BW_EXPECT(r_police.burst_ms == 100u && r_police.pause_ms == 150u);

        const auto r_swat = bw::ResolveBotAttackPauseDurations("swat", 100u, 100u);
        BW_EXPECT(!r_swat.overridden);
        BW_EXPECT(r_swat.burst_ms == 100u && r_swat.pause_ms == 100u);

        const auto r_empty = bw::ResolveBotAttackPauseDurations("", 100u, 100u);
        BW_EXPECT(!r_empty.overridden);
        BW_EXPECT(r_empty.burst_ms == 100u && r_empty.pause_ms == 100u);
    }
}

BW_TEST(ThorneFireRateDetourTornOverrideAndNonTornPassthrough) {
    FakeTmStringAllocatorRuntime rt{};
    FakeTmStringAllocatorRuntime::ActiveScope scope(&rt);
    const bw::TmRtlApi rtl_api = rt.MakeReleaseApi();

    ThorneDetourHarness h{};
    h.Init(rtl_api, /*active=*/true);

    // 1. Torn (100, 100) -> overridden to (300, 800), sret tmstring released before orig.
    {
        FakeBotObject torn{};
        torn.rt = &rt;
        torn.stored_name.rep = rt.AllocateRep("Torn", /*initial_refs=*/1);

        h.Call(&torn, 100u, 100u);
        BW_EXPECT(torn.get_name_calls == 1);
        BW_EXPECT(torn.set_durations_calls == 1);
        BW_EXPECT(torn.last_burst_ms == 300u);
        BW_EXPECT(torn.last_pause_ms == 800u);
        BW_EXPECT(torn.observed_stored_refcount_in_orig == 1);
        BW_EXPECT(torn.stored_name.rep->ref_count == 1);
        BW_EXPECT(h.state.override_count.load() == 1u);

        // 249 ms pause triggers override; 250 ms pause passes through untouched.
        h.Call(&torn, 100u, 249u);
        BW_EXPECT(torn.last_burst_ms == 300u && torn.last_pause_ms == 800u);
        BW_EXPECT(torn.observed_stored_refcount_in_orig == 1);
        BW_EXPECT(h.state.override_count.load() == 2u);

        h.Call(&torn, 100u, 250u);
        BW_EXPECT(torn.last_burst_ms == 100u && torn.last_pause_ms == 250u);
        BW_EXPECT(torn.observed_stored_refcount_in_orig == 1);
        BW_EXPECT(h.state.override_count.load() == 2u);

        // Custom non-bugged values pass through untouched.
        h.Call(&torn, 350u, 900u);
        BW_EXPECT(torn.last_burst_ms == 350u && torn.last_pause_ms == 900u);
        BW_EXPECT(torn.observed_stored_refcount_in_orig == 1);

        // Overflowing uint32 sum with safe pause passes through untouched.
        h.Call(&torn, 0xFFFFFF00u, 300u);
        BW_EXPECT(torn.last_burst_ms == 0xFFFFFF00u && torn.last_pause_ms == 300u);
        BW_EXPECT(torn.observed_stored_refcount_in_orig == 1);

        bw::ReleaseTmString(rtl_api, torn.stored_name);
        BW_EXPECT(rt.live_allocations == 0);
    }

    // 2. Non-Torn bots (case variants, police, swat, empty nilrep) pass through untouched.
    {
        FakeBotObject police{};
        police.rt = &rt;
        police.stored_name.rep = rt.AllocateRep("police", /*initial_refs=*/1);

        h.Call(&police, 100u, 150u);
        BW_EXPECT(police.get_name_calls == 1);
        BW_EXPECT(police.set_durations_calls == 1);
        BW_EXPECT(police.last_burst_ms == 100u && police.last_pause_ms == 150u);
        BW_EXPECT(police.observed_stored_refcount_in_orig == 1);
        bw::ReleaseTmString(rtl_api, police.stored_name);

        FakeBotObject swat{};
        swat.rt = &rt;
        swat.stored_name.rep = rt.AllocateRep("TM_swat", /*initial_refs=*/1);
        h.Call(&swat, 100u, 100u);
        BW_EXPECT(swat.last_burst_ms == 100u && swat.last_pause_ms == 100u);
        BW_EXPECT(swat.observed_stored_refcount_in_orig == 1);
        bw::ReleaseTmString(rtl_api, swat.stored_name);

        const int32_t nil_refs_before = rt.nilrep.ref_count;
        FakeBotObject unnamed{};
        unnamed.rt = &rt;
        unnamed.stored_name.rep = &rt.nilrep;
        h.Call(&unnamed, 100u, 100u);
        BW_EXPECT(unnamed.last_burst_ms == 100u && unnamed.last_pause_ms == 100u);
        BW_EXPECT(rt.nilrep.ref_count == nil_refs_before);
        BW_EXPECT(!rt.nilrep_deallocated);
        BW_EXPECT(rt.live_allocations == 0);
    }
}

BW_TEST(ThorneFireRateSretTmStringReleaseAndFailClosedPaths) {
    FakeTmStringAllocatorRuntime rt{};
    FakeTmStringAllocatorRuntime::ActiveScope scope(&rt);
    const bw::TmRtlApi rtl_api = rt.MakeReleaseApi();

    ThorneDetourHarness h{};
    h.Init(rtl_api, /*active=*/true);

    // 1. Fresh 1-ref sret allocation: refcount hits 0 and deallocates via TMRtl m_alloc
    //    with exact capacity + kTmStringRepositoryHeaderSize BEFORE orig runs!
    {
        FakeBotObject torn_fresh{};
        torn_fresh.rt = &rt;
        torn_fresh.fresh_alloc_name = "Torn";
        torn_fresh.return_fresh_unique_rep = true;

        const int deallocs_before = rt.deallocate_calls;
        h.Call(&torn_fresh, 100u, 100u);
        BW_EXPECT(torn_fresh.last_burst_ms == 300u && torn_fresh.last_pause_ms == 800u);
        BW_EXPECT(torn_fresh.observed_live_allocs_in_orig == 0);
        BW_EXPECT(rt.live_allocations == 0);
        BW_EXPECT(rt.deallocate_calls == deallocs_before + 1);
        BW_EXPECT(rt.last_dealloc_allocator == &rt.allocator_sentinel);
        BW_EXPECT(rt.last_dealloc_bytes == 16u + bw::kTmStringRepositoryHeaderSize);

        // Same for non-Torn fresh 1-ref sret allocation.
        FakeBotObject other_fresh{};
        other_fresh.rt = &rt;
        other_fresh.fresh_alloc_name = "soldier";
        other_fresh.return_fresh_unique_rep = true;
        h.Call(&other_fresh, 100u, 100u);
        BW_EXPECT(other_fresh.last_burst_ms == 100u && other_fresh.last_pause_ms == 100u);
        BW_EXPECT(other_fresh.observed_live_allocs_in_orig == 0);
        BW_EXPECT(rt.live_allocations == 0);
        BW_EXPECT(rt.deallocate_calls == deallocs_before + 2);
    }

    // 2. Exception thrown inside GetName AFTER writing sret_out->rep: RAII still releases it!
    {
        FakeBotObject throwing_get_name{};
        throwing_get_name.rt = &rt;
        throwing_get_name.fresh_alloc_name = "Torn";
        throwing_get_name.return_fresh_unique_rep = true;
        throwing_get_name.throw_after_writing_sret = true;

        const int deallocs_before = rt.deallocate_calls;
        bool caught = false;
        try {
            h.Call(&throwing_get_name, 100u, 100u);
        } catch (const std::runtime_error&) {
            caught = true;
        }
        BW_EXPECT(caught);
        BW_EXPECT(throwing_get_name.set_durations_calls == 0);
        BW_EXPECT(rt.live_allocations == 0);
        BW_EXPECT(rt.deallocate_calls == deallocs_before + 1);
    }

    // 3. Exception thrown inside orig SetAttackPauseDuarations: sret was already released!
    {
        FakeBotObject throwing_orig{};
        throwing_orig.rt = &rt;
        throwing_orig.fresh_alloc_name = "Torn";
        throwing_orig.return_fresh_unique_rep = true;
        throwing_orig.throw_in_set_durations = true;

        bool caught = false;
        try {
            h.Call(&throwing_orig, 100u, 100u);
        } catch (const std::runtime_error&) {
            caught = true;
        }
        BW_EXPECT(caught);
        BW_EXPECT(throwing_orig.observed_live_allocs_in_orig == 0);
        BW_EXPECT(rt.live_allocations == 0);
    }

    // 4. Nilrep with ref_count == 0 after release is NEVER passed to deallocate.
    {
        rt.nilrep.ref_count = 0;
        const int deallocs_before = rt.deallocate_calls;
        FakeBotObject nil_bot{};
        nil_bot.rt = &rt;
        nil_bot.stored_name.rep = &rt.nilrep;
        h.Call(&nil_bot, 100u, 100u);
        BW_EXPECT(rt.nilrep.ref_count == 0);
        BW_EXPECT(!rt.nilrep_deallocated);
        BW_EXPECT(rt.deallocate_calls == deallocs_before);
        rt.nilrep.ref_count = 1;
    }

    // 5. Fail-closed paths: never invoke GetName when inactive, null self, or release API missing.
    {
        FakeBotObject torn{};
        torn.rt = &rt;
        torn.stored_name.rep = rt.AllocateRep("Torn", /*initial_refs=*/1);

        // Inactive hook -> direct passthrough without touching GetName.
        h.Init(rtl_api, /*active=*/false);
        h.Call(&torn, 100u, 100u);
        BW_EXPECT(torn.get_name_calls == 0);
        BW_EXPECT(torn.last_burst_ms == 100u && torn.last_pause_ms == 100u);
        BW_EXPECT(torn.stored_name.rep->ref_count == 1);

        // Missing deallocate in rtl_api -> must NOT call GetName (would leak refcount!).
        bw::TmRtlApi incomplete_api = rtl_api;
        incomplete_api.deallocate = nullptr;
        h.Init(incomplete_api, /*active=*/true);
        h.Call(&torn, 100u, 100u);
        BW_EXPECT(torn.get_name_calls == 0);
        BW_EXPECT(torn.last_burst_ms == 100u && torn.last_pause_ms == 100u);
        BW_EXPECT(torn.stored_name.rep->ref_count == 1);

        // Null bot_get_name -> passthrough safely.
        h.Init(rtl_api, /*active=*/true);
        h.state.bot_get_name.store(nullptr, std::memory_order_release);
        h.Call(&torn, 100u, 100u);
        BW_EXPECT(torn.last_burst_ms == 100u && torn.last_pause_ms == 100u);

        // Null sret_out->rep returned by GetName -> safe passthrough, zero crash or dealloc.
        {
            FakeBotObject null_rep_bot{};
            null_rep_bot.rt = &rt;
            null_rep_bot.stored_name.rep = nullptr;
            const int deallocs_before = rt.deallocate_calls;
            h.Init(rtl_api, /*active=*/true);
            h.Call(&null_rep_bot, 100u, 100u);
            BW_EXPECT(null_rep_bot.get_name_calls == 1);
            BW_EXPECT(null_rep_bot.last_burst_ms == 100u && null_rep_bot.last_pause_ms == 100u);
            BW_EXPECT(rt.deallocate_calls == deallocs_before);
        }

        // Null self pointer -> must NOT invoke GetName, passes raw args straight to orig.
        {
            NullSelfSpy::orig_calls = 0;
            NullSelfSpy::orig_self = reinterpret_cast<void*>(1);
            NullSelfSpy::orig_burst = 0u;
            NullSelfSpy::orig_pause = 0u;
            NullSelfSpy::get_name_calls = 0;

            bw::ThorneFireRateHookState null_self_state{};
            null_self_state.rtl_api = rtl_api;
            null_self_state.orig_set_attack_pause_durations.store(
                reinterpret_cast<bw::BotSetAttackPauseDurationsFn>(&NullSelfSpy::OrigSet),
                std::memory_order_release);
            null_self_state.bot_get_name.store(
                reinterpret_cast<bw::BotGetNameFn>(&NullSelfSpy::UnexpectedGetName),
                std::memory_order_release);
            null_self_state.active.store(true, std::memory_order_release);

            bw::RunBotSetAttackPauseDurationsDetour(null_self_state, nullptr, 100u, 100u);
            BW_EXPECT(NullSelfSpy::get_name_calls == 0);
            BW_EXPECT(NullSelfSpy::orig_calls == 1);
            BW_EXPECT(NullSelfSpy::orig_self == nullptr);
            BW_EXPECT(NullSelfSpy::orig_burst == 100u && NullSelfSpy::orig_pause == 100u);
        }

        // Reset clears all state cleanly.
        bw::ResetThorneFireRateHookState(h.state);
        BW_EXPECT(!h.state.active.load());
        BW_EXPECT(h.state.orig_set_attack_pause_durations.load() == nullptr);
        BW_EXPECT(h.state.bot_get_name.load() == nullptr);
        BW_EXPECT(!h.state.rtl_api.HasStringReleaseApi());
        BW_EXPECT(h.state.override_count.load() == 0u);

        // Null orig is a safe no-op.
        h.Call(&torn, 100u, 100u);
        BW_EXPECT(torn.get_name_calls == 0);

        bw::ReleaseTmString(rtl_api, torn.stored_name);
        BW_EXPECT(rt.live_allocations == 0);
    }
}

BW_TEST(ThorneFireRateDualDepotPe32ExportParity) {
    const std::string en_dir = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_dir = GetEnvTrimmed("BW_STEAM_RU_BIN");

    if (en_dir.empty() && ru_dir.empty()) {
        std::printf(
            "    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping VF-28 TMAI.dll PE32 export check)\n");
        return;
    }

    if (!en_dir.empty()) {
        VerifyThorneDepotExportParity("EN", std::filesystem::path(en_dir), /*is_en=*/true);
    }
    if (!ru_dir.empty()) {
        VerifyThorneDepotExportParity("RU", std::filesystem::path(ru_dir), /*is_en=*/false);
    }
}

BW_TEST(ThorneFireRateRegistersOnTmaiAndShutsDownCleanly) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(bw::RegisterAiLosPatch(hooks));
    BW_EXPECT(bw::RegisterThorneFireRatePatch(hooks));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsInitialized());
    BW_EXPECT(!hooks.HasRequiredPatchFailed());
    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
}
