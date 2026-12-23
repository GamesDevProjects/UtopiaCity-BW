#include "test_harness.h"

#include "hook/tmrtl_api.h"

#include <windows.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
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

// Inspects a PE32 export table from raw bytes on disk without loading the DLL,
// validating full table counts before indexing.
bool Pe32FileExportsSymbol(const std::filesystem::path& pe_path,
                           std::string_view symbol_name,
                           bool& out_file_ok) {
    out_file_ok = false;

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
    if (!in.read(reinterpret_cast<char*>(buf.data()), end_pos)) {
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
    out_file_ok = true;

    const size_t sec_off = nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) +
                           nt->FileHeader.SizeOfOptionalHeader;
    if (sec_off > file_size ||
        static_cast<size_t>(nt->FileHeader.NumberOfSections) >
            (file_size - sec_off) / sizeof(IMAGE_SECTION_HEADER)) {
        return false;
    }
    const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(buf.data() + sec_off);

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
        return false;
    }
    const auto& exp_entry = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    size_t exp_off = 0;
    if (exp_entry.VirtualAddress == 0 || !rva_to_off(exp_entry.VirtualAddress, exp_off) ||
        sizeof(IMAGE_EXPORT_DIRECTORY) > file_size - exp_off) {
        return false;
    }
    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(buf.data() + exp_off);

    size_t names_off = 0;
    if (!rva_to_off(exp->AddressOfNames, names_off) ||
        exp->NumberOfNames > (file_size - names_off) / sizeof(uint32_t)) {
        return false;
    }

    const auto* name_rvas = reinterpret_cast<const uint32_t*>(buf.data() + names_off);
    for (uint32_t i = 0; i < exp->NumberOfNames; ++i) {
        size_t s_off = 0;
        if (!rva_to_off(name_rvas[i], s_off)) {
            continue;
        }
        const char* s = reinterpret_cast<const char*>(buf.data() + s_off);
        const void* nul = std::memchr(s, '\0', file_size - s_off);
        if (nul != nullptr &&
            std::string_view(s, static_cast<size_t>(static_cast<const char*>(nul) - s)) ==
                symbol_name) {
            return true;
        }
    }
    return false;
}

// Mock VC++ 7.1 TMRtl.dll com::tmstring & rtl::TMBBVar runtime for deterministic ABI tests.
struct FakeTmRtlRuntime {
    bw::TmStringRepository nilrep{1, 0u, 0u, {'\0'}};
    int allocator_sentinel = 0x544D5254;

    int replace_calls = 0;
    int deallocate_calls = 0;
    int live_allocations = 0;
    void* last_dealloc_allocator = nullptr;
    uint32_t last_dealloc_bytes = 0u;
    bool nilrep_deallocated = false;

    int bbvar_ctor_calls = 0;
    int bbvar_dtor_calls = 0;
    int bbvar_set_int_calls = 0;
    int bbvar_set_float_calls = 0;

    std::unordered_map<std::string, int32_t> int_cvars;
    std::unordered_map<std::string, float> float_cvars;
    std::unordered_map<void*, std::string> active_var_names;
    int master_sentinel = 1;

    static FakeTmRtlRuntime* s_active;

    struct ActiveScope {
        FakeTmRtlRuntime* prev = nullptr;
        explicit ActiveScope(FakeTmRtlRuntime* rt) noexcept : prev(s_active) { s_active = rt; }
        ~ActiveScope() noexcept { s_active = prev; }
    };

    bw::TmStringRepository* AllocateRep(std::string_view text) {
        const uint32_t len = static_cast<uint32_t>(text.size());
        const uint32_t cap = std::max<uint32_t>(len + 1u, 16u);
        const size_t total_bytes = static_cast<size_t>(cap) + bw::kTmStringRepositoryHeaderSize;
        auto* raw = new uint8_t[total_bytes]();
        auto* rep = reinterpret_cast<bw::TmStringRepository*>(raw);
        rep->ref_count = 1;
        rep->capacity = cap;
        rep->length = len;
        if (len > 0u) {
            std::memcpy(rep->data, text.data(), len);
        }
        rep->data[len] = '\0';
        ++live_allocations;
        return rep;
    }

    static bw::TmString* __fastcall MockReplace(bw::TmString* self,
                                                void* /*edx*/,
                                                uint32_t /*pos*/,
                                                uint32_t /*count*/,
                                                const char* text,
                                                uint32_t length) {
        FakeTmRtlRuntime* rt = s_active;
        ++rt->replace_calls;

        if (self->rep != nullptr) {
            const int32_t rem = --self->rep->ref_count;
            if (rem == 0 && self->rep != &rt->nilrep) {
                MockDeallocate(&rt->allocator_sentinel,
                               nullptr,
                               reinterpret_cast<char*>(self->rep),
                               self->rep->capacity + bw::kTmStringRepositoryHeaderSize);
            }
        }
        self->rep = rt->AllocateRep(std::string_view(text, length));
        return self;
    }

    static void __fastcall MockDeallocate(void* allocator,
                                          void* /*edx*/,
                                          char* ptr,
                                          uint32_t bytes) {
        FakeTmRtlRuntime* rt = s_active;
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

    static void* __fastcall MockBBVarCtor(void* self, void* /*edx*/, const bw::TmString* name) {
        FakeTmRtlRuntime* rt = s_active;
        ++rt->bbvar_ctor_calls;
        const std::string key(bw::ReadTmString(name));
        auto* storage = static_cast<uint8_t*>(self);
        const bool declared =
            (rt->int_cvars.find(key) != rt->int_cvars.end()) ||
            (rt->float_cvars.find(key) != rt->float_cvars.end());
        void* master_ptr = declared ? static_cast<void*>(&rt->master_sentinel) : nullptr;
        std::memcpy(storage + bw::kTmBBVarMasterOffset, &master_ptr, sizeof(master_ptr));
        rt->active_var_names[self] = key;
        return self;
    }

    static void __fastcall MockBBVarDtor(void* self, void* /*edx*/) {
        FakeTmRtlRuntime* rt = s_active;
        ++rt->bbvar_dtor_calls;
        rt->active_var_names.erase(self);
    }

    static void __fastcall MockBBVarSetInt(void* self, void* /*edx*/, int value) {
        FakeTmRtlRuntime* rt = s_active;
        ++rt->bbvar_set_int_calls;
        const auto it = rt->active_var_names.find(self);
        if (it != rt->active_var_names.end()) {
            rt->int_cvars[it->second] = static_cast<int32_t>(value);
        }
    }

    static void __fastcall MockBBVarSetFloat(void* self, void* /*edx*/, float value) {
        FakeTmRtlRuntime* rt = s_active;
        ++rt->bbvar_set_float_calls;
        const auto it = rt->active_var_names.find(self);
        if (it != rt->active_var_names.end()) {
            rt->float_cvars[it->second] = value;
        }
    }

    bw::TmRtlApi MakeApi() {
        bw::TmRtlApi api{};
        api.nilrep = &nilrep;
        api.m_alloc = &allocator_sentinel;
        api.replace = reinterpret_cast<bw::TmStringReplaceFn>(&MockReplace);
        api.deallocate = reinterpret_cast<bw::TmStringDeallocateFn>(&MockDeallocate);
        api.bbvar_ctor = reinterpret_cast<bw::TmBBVarCtorNameFn>(&MockBBVarCtor);
        api.bbvar_dtor = reinterpret_cast<bw::TmBBVarDtorFn>(&MockBBVarDtor);
        api.bbvar_set_int = reinterpret_cast<bw::TmBBVarSetIntFn>(&MockBBVarSetInt);
        api.bbvar_set_float = reinterpret_cast<bw::TmBBVarSetFloatFn>(&MockBBVarSetFloat);
        return api;
    }
};

FakeTmRtlRuntime* FakeTmRtlRuntime::s_active = nullptr;

} // namespace

BW_TEST(TmFileNameLayoutAndNormalization) {
    // Exact VC++ 7.1 layout guarantees.
    static_assert(sizeof(bw::TMFileName) == 0x100u);
    static_assert(offsetof(bw::TMFileName, path) == 0x00u);

    // Default construction is zero-filled and empty.
    bw::TMFileName empty_fn{};
    BW_EXPECT(empty_fn.Empty());
    BW_EXPECT(empty_fn.View().empty());
    BW_EXPECT(std::string_view(empty_fn.CStr()).empty());
    for (char ch : empty_fn.path) {
        BW_EXPECT(ch == '\0');
    }

    // Null C-string constructor and ReadTmFileName(nullptr) are safe.
    const bw::TMFileName from_null(static_cast<const char*>(nullptr));
    BW_EXPECT(from_null.Empty());
    BW_EXPECT(bw::ReadTmFileName(nullptr).empty());
    BW_EXPECT(bw::ReadTmFileName(&from_null).empty());

    // Backslash-to-slash normalization preserves case (exact TMFileName(const char*) parity).
    const bw::TMFileName win_path("lua\\common\\Items\\TimeFreeze.lua");
    BW_EXPECT(!win_path.Empty());
    BW_EXPECT(win_path.View() == "lua/common/Items/TimeFreeze.lua");
    BW_EXPECT(bw::ReadTmFileName(&win_path) == "lua/common/Items/TimeFreeze.lua");

    const bw::TMFileName mixed("data\\gui/lua\\prepare_input.lua");
    BW_EXPECT(mixed.View() == "data/gui/lua/prepare_input.lua");

    // Re-assigning a shorter path clears all trailing bytes for deterministic memcmp/std::set order.
    bw::TMFileName reused("translations\\en\\artefacts_with_long_suffix.tt");
    reused.Assign("a\\b.tt");
    BW_EXPECT(reused.View() == "a/b.tt");
    for (size_t i = 6u; i < bw::kTmFileNameCapacity; ++i) {
        BW_EXPECT(reused.path[i] == '\0');
    }

    // Self-aliasing Assign(View().substr(...)) is safe and zero-fills the tail.
    bw::TMFileName aliased("lua\\common\\Items\\TC.lua");
    aliased.Assign(aliased.View().substr(4u));
    BW_EXPECT(aliased.View() == "common/Items/TC.lua");
    BW_EXPECT(aliased.path[19] == '\0' && aliased.path[22] == '\0');

    // Embedded NUL stops copy and zeroes trailing bytes.
    const char embedded_raw[] = {'l', 'u', 'a', '\\', 'a', '\0', 'X', 'Y', 'Z'};
    bw::TMFileName embedded(std::string_view(embedded_raw, sizeof(embedded_raw)));
    BW_EXPECT(embedded.View() == "lua/a");
    BW_EXPECT(embedded.path[6] == '\0' && embedded.path[7] == '\0');

    // Truncation at 255 characters keeps NUL terminator at index 255 without overrun.
    std::string overlong(320u, 'a');
    overlong[0] = '\\';
    overlong[254] = '\\';
    overlong[255] = 'Z';
    const bw::TMFileName truncated(overlong);
    BW_EXPECT(truncated.path[255] == '\0');
    BW_EXPECT(truncated.View().size() == 255u);
    BW_EXPECT(truncated.path[0] == '/');
    BW_EXPECT(truncated.path[254] == '/');

    // Non-NUL-terminated synthetic engine buffer is bounded safely by View().
    bw::TMFileName unterminated{};
    std::memset(unterminated.path, 'Q', sizeof(unterminated.path));
    BW_EXPECT(unterminated.View().size() == bw::kTmFileNameCapacity);
}

BW_TEST(TmStringReadReleaseAndScopedLifecycle) {
    FakeTmRtlRuntime rt{};
    FakeTmRtlRuntime::ActiveScope scope(&rt);
    const bw::TmRtlApi api = rt.MakeApi();
    BW_EXPECT(api.HasStringReleaseApi());
    BW_EXPECT(api.HasStringApi());

    // ReadTmString handles null pointer, null rep, and zero-length nilrep cleanly.
    BW_EXPECT(bw::ReadTmString(nullptr).empty());
    bw::TmString null_str{nullptr};
    BW_EXPECT(bw::ReadTmString(&null_str).empty());
    bw::TmString empty_str{&rt.nilrep};
    BW_EXPECT(bw::ReadTmString(&empty_str).empty());

    // ScopedTmString with incomplete API fails closed without crashing.
    {
        bw::TmRtlApi incomplete{};
        bw::ScopedTmString invalid_s(incomplete, "ignored");
        BW_EXPECT(!invalid_s.Valid());
        BW_EXPECT(!static_cast<bool>(invalid_s));
        BW_EXPECT(invalid_s.View().empty());
    }
    BW_EXPECT(rt.replace_calls == 0);
    BW_EXPECT(rt.deallocate_calls == 0);

    // Empty string uses nilrep refcount without calling replace or deallocate.
    const int32_t initial_nilrep_refs = rt.nilrep.ref_count;
    {
        bw::ScopedTmString empty_scoped(api, "");
        BW_EXPECT(empty_scoped.Valid());
        BW_EXPECT(empty_scoped.View().empty());
        BW_EXPECT(rt.nilrep.ref_count == initial_nilrep_refs + 1);
        BW_EXPECT(rt.replace_calls == 0);
    }
    BW_EXPECT(rt.nilrep.ref_count == initial_nilrep_refs);
    BW_EXPECT(!rt.nilrep_deallocated);
    BW_EXPECT(rt.deallocate_calls == 0);

    // Non-empty string allocates via replace and deallocates with exact capacity + 0x0C on scope exit.
    {
        bw::ScopedTmString s(api, "in_mouseSensitivity");
        BW_EXPECT(s.Valid());
        BW_EXPECT(s.View() == "in_mouseSensitivity");
        BW_EXPECT(bw::ReadTmString(s.Ptr()) == "in_mouseSensitivity");
        BW_EXPECT(rt.replace_calls == 1);
        BW_EXPECT(rt.live_allocations == 1);
        const uint32_t expected_bytes = s.Ptr()->rep->capacity + bw::kTmStringRepositoryHeaderSize;
        BW_EXPECT(expected_bytes >= 19u + 0x0Cu);
    }
    BW_EXPECT(rt.live_allocations == 0);
    BW_EXPECT(rt.deallocate_calls == 1);
    BW_EXPECT(rt.last_dealloc_allocator == &rt.allocator_sentinel);
    BW_EXPECT(rt.last_dealloc_bytes >= 19u + bw::kTmStringRepositoryHeaderSize);
    BW_EXPECT(rt.nilrep.ref_count == initial_nilrep_refs);

    // Temporary TmRtlApi safety (ScopedTmString owns release pointers by value, no dangling ref).
    {
        bw::ScopedTmString temp_api_str(rt.MakeApi(), "temporary_api_ok");
        BW_EXPECT(temp_api_str.Valid());
        BW_EXPECT(temp_api_str.View() == "temporary_api_ok");
    }
    BW_EXPECT(rt.live_allocations == 0);

    // COW shared refcount: ScopedTmString decrements ref_count without freeing while engine still
    // holds a reference; subsequent ReleaseTmString frees cleanly and is idempotent.
    bw::TmString retained{nullptr};
    {
        bw::ScopedTmString shared(api, "shared_cow_string");
        BW_EXPECT(shared.Valid());
        retained.rep = shared.MutablePtr()->rep;
        ++retained.rep->ref_count;
        BW_EXPECT(retained.rep->ref_count == 2);
    }
    BW_EXPECT(rt.live_allocations == 1);
    BW_EXPECT(retained.rep != nullptr && retained.rep->ref_count == 1);
    BW_EXPECT(bw::ReadTmString(&retained) == "shared_cow_string");

    bw::ReleaseTmString(api, retained);
    BW_EXPECT(retained.rep == nullptr);
    BW_EXPECT(rt.live_allocations == 0);

    // Double ReleaseTmString is a safe no-op.
    const int deallocs_before = rt.deallocate_calls;
    bw::ReleaseTmString(api, retained);
    BW_EXPECT(rt.deallocate_calls == deallocs_before);

    // Never deallocate nilrep even if ref_count drops to 0.
    rt.nilrep.ref_count = 1;
    bw::TmString nil_copy{&rt.nilrep};
    bw::ReleaseTmString(api, nil_copy);
    BW_EXPECT(nil_copy.rep == nullptr);
    BW_EXPECT(!rt.nilrep_deallocated);
    BW_EXPECT(rt.deallocate_calls == deallocs_before);
}

BW_TEST(TmBBVarLookupAndIntFloatSetters) {
    FakeTmRtlRuntime rt{};
    FakeTmRtlRuntime::ActiveScope scope(&rt);
    rt.int_cvars["s_soundVolume"] = 100;
    rt.float_cvars["in_mouseSensitivity"] = 8.0f;

    const bw::TmRtlApi api = rt.MakeApi();
    BW_EXPECT(api.HasCVarIntApi());
    BW_EXPECT(api.HasCVarFloatApi());
    BW_EXPECT(api.HasCVarApi());

    // Declared int CVar updates and cleanly runs ctor/dtor + tmstring release.
    BW_EXPECT(bw::SetEngineIntCVar(api, "s_soundVolume", 42));
    BW_EXPECT(rt.int_cvars["s_soundVolume"] == 42);
    BW_EXPECT(rt.bbvar_ctor_calls == 1);
    BW_EXPECT(rt.bbvar_set_int_calls == 1);
    BW_EXPECT(rt.bbvar_dtor_calls == 1);
    BW_EXPECT(rt.live_allocations == 0);

    // Declared float CVar updates and cleans up.
    BW_EXPECT(bw::SetEngineFloatCVar(api, "in_mouseSensitivity", 12.25f));
    BW_EXPECT(std::fabs(rt.float_cvars["in_mouseSensitivity"] - 12.25f) < 1e-6f);
    BW_EXPECT(rt.bbvar_ctor_calls == 2);
    BW_EXPECT(rt.bbvar_set_float_calls == 1);
    BW_EXPECT(rt.bbvar_dtor_calls == 2);
    BW_EXPECT(rt.live_allocations == 0);

    // Undeclared CVars (master == nullptr at +0x10) do NOT call Set, still run dtor, return false.
    BW_EXPECT(!bw::SetEngineIntCVar(api, "nonexistent_int_cvar", 7));
    BW_EXPECT(!bw::SetEngineFloatCVar(api, "nonexistent_float_cvar", 1.5f));
    BW_EXPECT(rt.bbvar_ctor_calls == 4);
    BW_EXPECT(rt.bbvar_dtor_calls == 4);
    BW_EXPECT(rt.bbvar_set_int_calls == 1);
    BW_EXPECT(rt.bbvar_set_float_calls == 1);
    BW_EXPECT(rt.live_allocations == 0);

    // Incomplete API fails closed without invoking any callback.
    bw::TmRtlApi no_int_setter = api;
    no_int_setter.bbvar_set_int = nullptr;
    BW_EXPECT(!no_int_setter.HasCVarIntApi());
    BW_EXPECT(!no_int_setter.HasCVarApi());
    BW_EXPECT(no_int_setter.HasCVarFloatApi());
    BW_EXPECT(!bw::SetEngineIntCVar(no_int_setter, "s_soundVolume", 99));
    BW_EXPECT(rt.int_cvars["s_soundVolume"] == 42);

    bw::TmRtlApi no_float_setter = api;
    no_float_setter.bbvar_set_float = nullptr;
    BW_EXPECT(!no_float_setter.HasCVarFloatApi());
    BW_EXPECT(!bw::SetEngineFloatCVar(no_float_setter, "in_mouseSensitivity", 1.0f));
    BW_EXPECT(std::fabs(rt.float_cvars["in_mouseSensitivity"] - 12.25f) < 1e-6f);
}

BW_TEST(TmRtlApiResolveFailClosed) {
    const bw::TmRtlApi from_null = bw::ResolveTmRtlApi(nullptr);
    BW_EXPECT(!from_null.HasStringReleaseApi());
    BW_EXPECT(!from_null.HasStringApi());
    BW_EXPECT(!from_null.HasCVarIntApi());
    BW_EXPECT(!from_null.HasCVarFloatApi());
    BW_EXPECT(!from_null.HasCVarApi());
    BW_EXPECT(!from_null.HasAppDataQuitApi());
    BW_EXPECT(!from_null.HasLuaRegistrationApi());
    BW_EXPECT(!from_null.HasLuaStackApi());
    BW_EXPECT(!from_null.HasLuaValueApi());
    BW_EXPECT(from_null.sys_get_time == nullptr);
    BW_EXPECT(from_null.sys_sleep == nullptr);

    const bw::TmRtlApi from_kernel32 = bw::ResolveTmRtlApi(GetModuleHandleW(L"kernel32.dll"));
    BW_EXPECT(!from_kernel32.HasStringApi());
    BW_EXPECT(!from_kernel32.HasCVarApi());
    BW_EXPECT(!from_kernel32.HasAppDataQuitApi());
    BW_EXPECT(!from_kernel32.HasLuaRegistrationApi());
    BW_EXPECT(!from_kernel32.HasLuaStackApi());
    BW_EXPECT(!from_kernel32.HasLuaValueApi());
    BW_EXPECT(from_kernel32.sys_get_time == nullptr);
    BW_EXPECT(from_kernel32.sys_sleep == nullptr);
}

BW_TEST(TmRtlApiDualDepotPe32ExportParity) {
    const std::string en_dir = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_dir = GetEnvTrimmed("BW_STEAM_RU_BIN");

    if (en_dir.empty() && ru_dir.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping TMRtl.dll PE32 export check)\n");
        return;
    }

    auto verify_depot = [](const char* label, const std::filesystem::path& bin_dir) {
        const std::filesystem::path tmrtl_path = bin_dir / "TMRtl.dll";
        for (const char* sym : bw::kTmRtlApiExports) {
            bool file_ok = false;
            const bool found = Pe32FileExportsSymbol(tmrtl_path, sym, file_ok);
            BW_EXPECT_MSG(file_ok && found,
                          std::string(label) + " TMRtl.dll missing export: " + sym);
        }
    };

    if (!en_dir.empty()) {
        verify_depot("EN", std::filesystem::path(en_dir));
    }
    if (!ru_dir.empty()) {
        verify_depot("RU", std::filesystem::path(ru_dir));
    }
}
