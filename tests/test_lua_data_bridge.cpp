#include "test_harness.h"

#include "common/bw_aob.h"
#include "common/bw_signatures.h"
#include "hook/patch_lua_hooks.h"
#include "hook/patch_tt_overlay.h"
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
#include <map>
#include <set>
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

struct TempDirGuard {
    std::filesystem::path root;

    explicit TempDirGuard(const char* tag) {
        std::error_code ec;
        const std::filesystem::path base = std::filesystem::temp_directory_path(ec);
        const DWORD pid = GetCurrentProcessId();
        const ULONGLONG ticks = GetTickCount64();
        root = base / (std::string("bw_test_") + tag + "_" +
                       std::to_string(pid) + "_" + std::to_string(ticks));
        std::filesystem::create_directories(root, ec);
    }

    ~TempDirGuard() {
        std::error_code ec;
        if (!root.empty()) {
            std::filesystem::remove_all(root, ec);
        }
    }

    TempDirGuard(const TempDirGuard&) = delete;
    TempDirGuard& operator=(const TempDirGuard&) = delete;
};

void WriteTextFile(const std::filesystem::path& path, std::string_view content) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
}

// PE32 relocation extractor (identical algorithm to test_aob.cpp) for 1:1 ASLR safety checks.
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

// ---------------------------------------------------------------------------
// Deterministic Fake Lua 5.0 Runtime for ExecuteLuaChunkSafe & BW_* API tests
// ---------------------------------------------------------------------------

struct FakeLuaState {
    std::vector<std::string> stack;
    std::string last_loaded_source;
    std::string last_chunk_name;
    int next_load_rc = 0;
    int next_pcall_rc = 0;
    int pcall_extra_pushes = 0;
    std::string next_error_msg;
    int load_calls = 0;
    int pcall_calls = 0;
    int pop_calls = 0;

    // Mock exported lua::ScriptMachine & lua::lua_values<T> state
    std::vector<std::pair<std::string, bw::LuaCFunction>> registered_funcs;
    bool arg_bool = true;
    int arg_int = -42;
    unsigned int arg_uint = 123u;
    float arg_float = 3.5f;
    double arg_double = 6.25;
    std::string arg_str = "hello_lua";
    int present_max_idx = 6;
    bool mimic_tmrtl_tnone_bug = true; // Returns true for index > present_max_idx like TMRtl::ValuePresent

    std::vector<std::string> pushed_values;
};

FakeLuaState* AsFake(bw::LuaState* L) noexcept {
    return reinterpret_cast<FakeLuaState*>(L);
}

int __cdecl MockLuaGetTop(bw::LuaState* L) {
    return static_cast<int>(AsFake(L)->stack.size());
}

int __cdecl MockLuaType(bw::LuaState* L, int idx) {
    auto* st = AsFake(L);
    if (idx < 0) {
        idx = static_cast<int>(st->stack.size()) + idx + 1;
    }
    if (idx < 1 || idx > static_cast<int>(st->stack.size())) {
        return -1; // LUA_TNONE
    }
    return 4; // LUA_TSTRING
}

const char* __cdecl MockLuaToString(bw::LuaState* L, int idx) {
    auto* st = AsFake(L);
    if (idx < 0) {
        idx = static_cast<int>(st->stack.size()) + idx + 1;
    }
    if (idx < 1 || idx > static_cast<int>(st->stack.size())) {
        return nullptr;
    }
    return st->stack[static_cast<size_t>(idx - 1)].c_str();
}

int __cdecl MockLuaLoadBuffer(bw::LuaState* L, const char* buff, size_t size, const char* name) {
    auto* st = AsFake(L);
    ++st->load_calls;
    st->last_loaded_source.assign(buff, size);
    st->last_chunk_name = (name != nullptr) ? name : "";
    if (st->next_load_rc != 0) {
        st->stack.push_back(st->next_error_msg);
        return st->next_load_rc;
    }
    st->stack.push_back("<compiled_chunk>");
    return 0;
}

int __cdecl MockLuaPCall(bw::LuaState* L, int /*nargs*/, int /*nresults*/, int /*errfunc*/) {
    auto* st = AsFake(L);
    ++st->pcall_calls;
    if (!st->stack.empty()) {
        st->stack.pop_back(); // consume compiled chunk
    }
    if (st->next_pcall_rc != 0) {
        st->stack.push_back(st->next_error_msg);
        return st->next_pcall_rc;
    }
    for (int i = 0; i < st->pcall_extra_pushes; ++i) {
        st->stack.push_back("<stray>");
    }
    return 0;
}

void __cdecl MockLuaStackPop(bw::LuaState* L, int count) {
    auto* st = AsFake(L);
    ++st->pop_calls;
    while (count > 0 && !st->stack.empty()) {
        st->stack.pop_back();
        --count;
    }
}

void __fastcall MockLuaRegisterFunc(void* script_machine,
                                    void* /*edx*/,
                                    const char* name,
                                    bw::LuaCFunction fn) {
    const auto* view = reinterpret_cast<const bw::LuaScriptMachineView*>(script_machine);
    auto* st = AsFake(view->state);
    st->registered_funcs.emplace_back(name != nullptr ? name : "", fn);
}

bool __cdecl MockLuaValuePresent(bw::LuaState* L, int idx) {
    auto* st = AsFake(L);
    if (idx <= 0) {
        return false;
    }
    if (idx > st->present_max_idx) {
        // Reproduces TMRtl.dll::lua::ValuePresent returning true for LUA_TNONE (-1 != 0).
        return st->mimic_tmrtl_tnone_bug;
    }
    return true;
}

bool __cdecl MockLuaGetBool(bw::LuaState* L, int idx) {
    auto* st = AsFake(L);
    return (idx >= 1 && idx <= st->present_max_idx) ? st->arg_bool : false;
}
int __cdecl MockLuaGetInt(bw::LuaState* L, int idx) {
    auto* st = AsFake(L);
    return (idx >= 1 && idx <= st->present_max_idx) ? st->arg_int : 0;
}
unsigned int __cdecl MockLuaGetUInt(bw::LuaState* L, int idx) {
    auto* st = AsFake(L);
    return (idx >= 1 && idx <= st->present_max_idx) ? st->arg_uint : 0u;
}
float __cdecl MockLuaGetFloat(bw::LuaState* L, int idx) {
    auto* st = AsFake(L);
    return (idx >= 1 && idx <= st->present_max_idx) ? st->arg_float : 0.0f;
}
double __cdecl MockLuaGetDouble(bw::LuaState* L, int idx) {
    auto* st = AsFake(L);
    return (idx >= 1 && idx <= st->present_max_idx) ? st->arg_double : 0.0;
}
const char* __cdecl MockLuaGetCStr(bw::LuaState* L, int idx) {
    auto* st = AsFake(L);
    return (idx >= 1 && idx <= st->present_max_idx) ? st->arg_str.c_str() : "";
}

int __cdecl MockLuaPutBool(bw::LuaState* L, bool v) {
    AsFake(L)->pushed_values.push_back(v ? "bool:true" : "bool:false");
    return 1;
}
int __cdecl MockLuaPutInt(bw::LuaState* L, int v) {
    AsFake(L)->pushed_values.push_back("int:" + std::to_string(v));
    return 1;
}
int __cdecl MockLuaPutUInt(bw::LuaState* L, unsigned int v) {
    AsFake(L)->pushed_values.push_back("uint:" + std::to_string(v));
    return 1;
}
int __cdecl MockLuaPutFloat(bw::LuaState* L, float v) {
    AsFake(L)->pushed_values.push_back("float:" + std::to_string(static_cast<int>(std::lround(v * 100.0f))));
    return 1;
}
int __cdecl MockLuaPutDouble(bw::LuaState* L, double v) {
    AsFake(L)->pushed_values.push_back("double:" + std::to_string(static_cast<int>(std::lround(v * 100.0))));
    return 1;
}
int __cdecl MockLuaPutCStr(bw::LuaState* L, const char* v) {
    AsFake(L)->pushed_values.push_back(std::string("cstr:") + (v ? v : ""));
    return 1;
}
int __cdecl MockLuaPutTmString(bw::LuaState* L, const bw::TmString* v) {
    AsFake(L)->pushed_values.push_back("tmstr:" + std::string(bw::ReadTmString(v)));
    return 1;
}

int __cdecl SampleBwFuncA(bw::LuaState*) { return 1; }
int __cdecl SampleBwFuncB(bw::LuaState*) { return 2; }

// Mock naked callee reproducing FUN_6048b380's exact Win32 x86 ABI:
// ECX = file_manager, [ESP+4] = L, [ESP+8] = fn, returns AL, plain `ret` (caller cleans 8 bytes).
struct AbiCapture {
    void* fm = nullptr;
    bw::LuaState* L = nullptr;
    const bw::TMFileName* fn = nullptr;
    uint8_t ret_val = 1;
    int calls = 0;
};

AbiCapture g_abi_capture{};

uint8_t __cdecl RecordAbiCall(void* fm, bw::LuaState* L, const bw::TMFileName* fn) {
    g_abi_capture.fm = fm;
    g_abi_capture.L = L;
    g_abi_capture.fn = fn;
    ++g_abi_capture.calls;
    return g_abi_capture.ret_val;
}

__declspec(naked) void FakeLuaExecuteFileInternalCallee() {
    __asm {
        push dword ptr [esp + 8]
        push dword ptr [esp + 8]
        push ecx
        call RecordAbiCall
        add esp, 12
        ret
    }
}

// Faithful in-memory model of TMKernel.dll::eg::Translator (first-wins map + std::set loadedFiles).
struct FakeEgTranslator {
    // Physical file store:
    //   - Direct-disk "$/<path>" resolves directly from `disk_files` (bypassing VFS slots!)
    //   - Stock relative path resolves through `vfs_slots` [0..N-1] (highest priority first)
    std::map<std::string, std::map<std::string, std::string>> disk_files;
    std::vector<std::map<std::string, std::map<std::string, std::string>>> vfs_slots;

    std::map<std::string, std::string> m_tables; // first-wins via std::map::insert
    std::set<std::string> m_loaded_files;        // lexicographical order ('.' < '_')
    std::vector<std::string> add_call_log;

    static std::string NormLower(std::string_view sv) {
        std::string out;
        out.reserve(sv.size());
        for (char c : sv) {
            if (c >= 'A' && c <= 'Z') {
                out.push_back(static_cast<char>(c - 'A' + 'a'));
            } else {
                out.push_back(c == '\\' ? '/' : c);
            }
        }
        return out;
    }

    void OrigAddTable(const bw::TMFileName* fn) {
        if (fn == nullptr) {
            return;
        }
        const std::string key = NormLower(bw::ReadTmFileName(fn));
        add_call_log.push_back(key);
        m_loaded_files.insert(key);

        const std::map<std::string, std::string>* entries = nullptr;
        if (key.size() >= 2u && key[0] == '$' && key[1] == '/') {
            const auto it = disk_files.find(key);
            if (it != disk_files.end()) {
                entries = &it->second;
            }
        } else {
            for (const auto& slot : vfs_slots) {
                const auto it = slot.find(key);
                if (it != slot.end()) {
                    entries = &it->second;
                    break;
                }
            }
        }
        if (entries != nullptr) {
            for (const auto& kv : *entries) {
                // Exact eg::Translator::AddTable semantics: std::map::insert ignores duplicates!
                m_tables.insert(kv);
            }
        }
    }

    // Replays m_loaded_files in std::set lexicographical order via virtual AddTable (hooked).
    void OrigReloadTables(const std::function<void(const bw::TMFileName*)>& hooked_add_table) {
        m_tables.clear();
        for (const auto& file : m_loaded_files) {
            const bw::TMFileName fn(file);
            hooked_add_table(&fn);
        }
    }
};

} // namespace

BW_TEST(LuaHookPathNormalizationAndTraversalRejection) {
    // Valid paths normalize to lowercase forward slashes.
    const auto p1 = bw::NormalizeLuaHookRelativePath("lua\\common\\Items\\TimeFreeze.lua");
    BW_EXPECT(p1.has_value() && *p1 == "lua/common/items/timefreeze.lua");

    const auto p2 = bw::NormalizeLuaHookRelativePath("  ./Lua//Player_Hooks.LUA  ");
    BW_EXPECT(p2.has_value() && *p2 == "lua/player_hooks.lua");

    const auto p3 = bw::NormalizeLuaHookRelativePath("environment\\init.lua");
    BW_EXPECT(p3.has_value() && *p3 == "environment/init.lua");

    // Non-traversal double dots inside a filename remain valid.
    const auto p4 = bw::NormalizeLuaHookRelativePath("lua/a..b.lua");
    BW_EXPECT(p4.has_value() && *p4 == "lua/a..b.lua");

    // Traversal attempts must be rejected.
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("..").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("../secret.lua").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("..\\secret.lua").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("lua/../secret.lua").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("lua/common/../../secret.lua").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("lua/..").has_value());

    // Absolute, drive, UNC, ADS, direct-disk "$/", empty, trailing slash, and control chars rejected.
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("   \t ").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("/lua/a.lua").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("\\lua\\a.lua").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("\\\\server\\share\\a.lua").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("C:/lua/a.lua").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("C:lua/a.lua").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("lua/a.lua:ads").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("$/lua/a.lua").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("$\\lua\\a.lua").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("lua/").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath(".").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("./").has_value());
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath("lua/a.lua\n").has_value());
    const char with_nul[] = {'l', 'u', 'a', '/', 'a', '\0', 'b'};
    BW_EXPECT(!bw::NormalizeLuaHookRelativePath(std::string_view(with_nul, sizeof(with_nul))).has_value());
}

BW_TEST(LuaHookOriginalVsEditionLayeringOnDisk) {
    TempDirGuard tmp("lua_layers");
    WriteTextFile(tmp.root / "bw_data_original/lua_hooks/lua/player_hooks.lua", "-- orig");
    WriteTextFile(tmp.root / "bw_data_edition/lua_hooks/lua/player_hooks.lua", "-- edition");
    WriteTextFile(tmp.root / "bw_data_original/lua_hooks/lua/mastermind.lua", "-- orig only");
    WriteTextFile(tmp.root / "bw_data_edition/lua_hooks/lua/utopia.lua", "-- edition only");
    WriteTextFile(tmp.root / "outside.lua", "-- escape");

    // Edition mode: Original runs FIRST, then Edition runs SECOND in the same lua_State*.
    const auto ed_both = bw::ResolveLuaHookCandidates(
        tmp.root, "lua\\Player_Hooks.lua", bw::LaunchMode::Edition, true);
    BW_EXPECT(ed_both.size() == 2u);
    if (ed_both.size() == 2u) {
        BW_EXPECT(ed_both[0].layer == bw::BridgeLayer::Original);
        BW_EXPECT(ed_both[0].chunk_name == "@bw_data_original/lua_hooks/lua/player_hooks.lua");
        BW_EXPECT(ed_both[1].layer == bw::BridgeLayer::Edition);
        BW_EXPECT(ed_both[1].chunk_name == "@bw_data_edition/lua_hooks/lua/player_hooks.lua");
    }

    // Original mode: NEVER loads bw_data_edition even when present on disk.
    const auto orig_only_mode = bw::ResolveLuaHookCandidates(
        tmp.root, "lua/Player_Hooks.lua", bw::LaunchMode::Original, true);
    BW_EXPECT(orig_only_mode.size() == 1u);
    if (orig_only_mode.size() == 1u) {
        BW_EXPECT(orig_only_mode[0].layer == bw::BridgeLayer::Original);
        BW_EXPECT(orig_only_mode[0].chunk_name == "@bw_data_original/lua_hooks/lua/player_hooks.lua");
    }

    // Edition-only hook runs in Edition mode, ignored in Original mode.
    BW_EXPECT(bw::ResolveLuaHookCandidates(
        tmp.root, "lua/Utopia.lua", bw::LaunchMode::Original, true).empty());
    const auto ed_only_file = bw::ResolveLuaHookCandidates(
        tmp.root, "lua/Utopia.lua", bw::LaunchMode::Edition, true);
    BW_EXPECT(ed_only_file.size() == 1u);
    if (ed_only_file.size() == 1u) {
        BW_EXPECT(ed_only_file[0].layer == bw::BridgeLayer::Edition);
    }

    // Missing file and traversal paths resolve to empty.
    BW_EXPECT(bw::ResolveLuaHookCandidates(
        tmp.root, "lua/nonexistent.lua", bw::LaunchMode::Edition, true).empty());
    BW_EXPECT(bw::ResolveLuaHookCandidates(
        tmp.root, "../../outside.lua", bw::LaunchMode::Edition, true).empty());
}

BW_TEST(LuaHookSafeChunkExecutionAndErrorRecovery) {
    FakeLuaState fake{};
    auto* L = reinterpret_cast<bw::LuaState*>(&fake);

    bw::LuaRuntimePrimitives prims{};
    prims.gettop = &MockLuaGetTop;
    prims.type = &MockLuaType;
    prims.tostring = &MockLuaToString;
    prims.loadbuffer = &MockLuaLoadBuffer;
    prims.pcall = &MockLuaPCall;
    prims.stack_pop = &MockLuaStackPop;
    BW_EXPECT(prims.IsReady());

    // Pre-existing stack entries must be preserved untouched.
    fake.stack.push_back("caller_val");

    // UTF-8 BOM is stripped cleanly and stray return values are popped.
    fake.pcall_extra_pushes = 2;
    std::string err;
    const std::string bom_src = "\xEF\xBB\xBFlocal x = 1";
    BW_EXPECT(bw::ExecuteLuaChunkSafe(prims, L, bom_src, "@test_bom.lua", err));
    BW_EXPECT(err.empty());
    BW_EXPECT(fake.last_loaded_source == "local x = 1");
    BW_EXPECT(fake.last_chunk_name == "@test_bom.lua");
    BW_EXPECT(fake.stack.size() == 1u && fake.stack[0] == "caller_val");
    fake.pcall_extra_pushes = 0;

    // Syntax error (loadbuffer != 0): non-throwing, skips pcall, logs error, restores stack.
    fake.next_load_rc = 3; // LUA_ERRSYNTAX
    fake.next_error_msg = "unexpected symbol near 'end'";
    const int pcalls_before = fake.pcall_calls;
    BW_EXPECT(!bw::ExecuteLuaChunkSafe(prims, L, "end", "@bad_syntax.lua", err));
    BW_EXPECT(fake.pcall_calls == pcalls_before);
    BW_EXPECT(err.find("luaL_loadbuffer") != std::string::npos);
    BW_EXPECT(err.find("unexpected symbol") != std::string::npos);
    BW_EXPECT(fake.stack.size() == 1u && fake.stack[0] == "caller_val");
    fake.next_load_rc = 0;

    // Runtime error (pcall != 0): non-throwing, logs error, restores stack.
    fake.next_pcall_rc = 2; // LUA_ERRRUN
    fake.next_error_msg = "attempt to call global 'missing' (a nil value)";
    BW_EXPECT(!bw::ExecuteLuaChunkSafe(prims, L, "missing()", "@bad_runtime.lua", err));
    BW_EXPECT(err.find("lua_pcall") != std::string::npos);
    BW_EXPECT(err.find("attempt to call global") != std::string::npos);
    BW_EXPECT(fake.stack.size() == 1u && fake.stack[0] == "caller_val");
    fake.next_pcall_rc = 0;

    // Incomplete primitives fail closed cleanly.
    bw::LuaRuntimePrimitives incomplete = prims;
    incomplete.pcall = nullptr;
    BW_EXPECT(!incomplete.IsReady());
    BW_EXPECT(!bw::ExecuteLuaChunkSafe(incomplete, L, "return", "@x.lua", err));
    BW_EXPECT(!err.empty());
}

BW_TEST(LuaHookDispatchReentrancyNestedIncludeAndFailedStock) {
    FakeLuaState fake{};
    auto* L = reinterpret_cast<bw::LuaState*>(&fake);
    int fake_fm = 0;

    std::vector<std::string> events;
    std::function<bool(void*, bw::LuaState*, const bw::TMFileName*)> dispatch_file;

    dispatch_file = [&](void* fm, bw::LuaState* state, const bw::TMFileName* fn) -> bool {
        return bw::DispatchLuaExecuteFileWithHooks(
            fm,
            state,
            fn,
            [&](bw::LuaState* s) {
                BW_EXPECT(s == L);
                events.push_back("bind");
            },
            [&](void* inner_fm, bw::LuaState* inner_L, const bw::TMFileName* inner_fn) -> bool {
                const std::string p(bw::ReadTmFileName(inner_fn));
                events.push_back("orig:" + p);
                if (p == "lua/outer.lua") {
                    // Nested include_script inside stock script MUST still run inner hooks!
                    const bw::TMFileName inner("lua/inner.lua");
                    dispatch_file(inner_fm, inner_L, &inner);
                }
                return p != "lua/missing.lua";
            },
            [&](std::string_view raw) -> std::vector<bw::LuaHookCandidate> {
                const auto norm = bw::NormalizeLuaHookRelativePath(raw);
                if (!norm.has_value()) {
                    return {};
                }
                return {
                    bw::LuaHookCandidate{bw::BridgeLayer::Original, "", "orig_hook:" + *norm},
                    bw::LuaHookCandidate{bw::BridgeLayer::Edition, "", "ed_hook:" + *norm},
                };
            },
            [&](bw::LuaState* hook_L, const bw::LuaHookCandidate& cand) {
                BW_EXPECT(hook_L == L);
                events.push_back(cand.chunk_name);
                if (cand.chunk_name == "orig_hook:lua/outer.lua") {
                    // Reentrant include_script from inside a hook MUST NOT recurse into hook dispatch!
                    const bw::TMFileName reentrant("lua/reentrant.lua");
                    dispatch_file(&fake_fm, hook_L, &reentrant);
                }
            });
    };

    const bw::TMFileName outer("lua/outer.lua");
    BW_EXPECT(dispatch_file(&fake_fm, L, &outer));

    const std::vector<std::string> expected = {
        "bind",
        "orig:lua/outer.lua",
        "bind",
        "orig:lua/inner.lua",
        "orig_hook:lua/inner.lua",
        "ed_hook:lua/inner.lua",
        "orig_hook:lua/outer.lua",
        "bind",
        "orig:lua/reentrant.lua", // NO orig_hook/ed_hook for reentrant call!
        "ed_hook:lua/outer.lua",
    };
    BW_EXPECT(events == expected);

    // Failed stock script (returns false) must NOT execute any companion hooks.
    events.clear();
    const bw::TMFileName missing("lua/missing.lua");
    BW_EXPECT(!dispatch_file(&fake_fm, L, &missing));
    BW_EXPECT(events.size() == 2u && events[0] == "bind" && events[1] == "orig:lua/missing.lua");
}

BW_TEST(LuaExecuteFileInternalCustomAbiThunk) {
    FakeLuaState fake{};
    auto* L = reinterpret_cast<bw::LuaState*>(&fake);
    int fake_fm = 0x1234;
    const bw::TMFileName fn("lua/Player_Hooks.lua");

    g_abi_capture = AbiCapture{};
    g_abi_capture.ret_val = 1;
    BW_EXPECT(bw::InvokeLuaExecuteFileInternalAbi(
        reinterpret_cast<void*>(&FakeLuaExecuteFileInternalCallee), &fake_fm, L, &fn));
    BW_EXPECT(g_abi_capture.calls == 1);
    BW_EXPECT(g_abi_capture.fm == &fake_fm);
    BW_EXPECT(g_abi_capture.L == L);
    BW_EXPECT(g_abi_capture.fn == &fn);

    g_abi_capture.ret_val = 0;
    BW_EXPECT(!bw::InvokeLuaExecuteFileInternalAbi(
        reinterpret_cast<void*>(&FakeLuaExecuteFileInternalCallee), &fake_fm, L, &fn));
    BW_EXPECT(g_abi_capture.calls == 2);

    // Null target fails closed cleanly.
    BW_EXPECT(!bw::InvokeLuaExecuteFileInternalAbi(nullptr, &fake_fm, L, &fn));
}

BW_TEST(BwLuaFunctionRegistryAndTypedValueHelpers) {
    bw::ClearBwLuaFunctions();
    BW_EXPECT(bw::GetRegisteredBwLuaFunctionCount() == 0u);

    // Name validation enforces "BW_" prefix and identifier chars.
    BW_EXPECT(bw::IsValidBwLuaFunctionName("BW_Log"));
    BW_EXPECT(bw::IsValidBwLuaFunctionName("BW_GetMode_2"));
    BW_EXPECT(!bw::IsValidBwLuaFunctionName("BW_"));
    BW_EXPECT(!bw::IsValidBwLuaFunctionName("bw_log"));
    BW_EXPECT(!bw::IsValidBwLuaFunctionName("Log"));
    BW_EXPECT(!bw::IsValidBwLuaFunctionName("BW_Bad-Name"));
    BW_EXPECT(!bw::IsValidBwLuaFunctionName("BW_Has Space"));

    BW_EXPECT(!bw::RegisterBwLuaFunction("Invalid", &SampleBwFuncA));
    BW_EXPECT(!bw::RegisterBwLuaFunction("BW_NullFn", nullptr));
    BW_EXPECT(bw::RegisterBwLuaFunction("BW_FuncA", &SampleBwFuncA));
    BW_EXPECT(bw::RegisterBwLuaFunction("BW_FuncB", &SampleBwFuncB));
    // Re-registering same name updates in place without creating duplicates.
    BW_EXPECT(bw::RegisterBwLuaFunction("BW_FuncA", &SampleBwFuncB));
    BW_EXPECT(bw::GetRegisteredBwLuaFunctionCount() == 2u);

    FakeLuaState fake{};
    auto* L = reinterpret_cast<bw::LuaState*>(&fake);

    bw::TmRtlApi rtl{};
    BW_EXPECT(!rtl.HasLuaRegistrationApi());
    BW_EXPECT(!rtl.HasLuaStackApi());
    BW_EXPECT(!rtl.HasLuaValueApi());
    BW_EXPECT(bw::BindRegisteredBwLuaFunctionsToState(rtl, L) == 0u);

    rtl.lua_register_func = reinterpret_cast<bw::LuaRegisterFuncFn>(&MockLuaRegisterFunc);
    rtl.lua_value_present = &MockLuaValuePresent;
    rtl.lua_stack_pop = &MockLuaStackPop;
    rtl.lua_get_bool = &MockLuaGetBool;
    rtl.lua_get_int = &MockLuaGetInt;
    rtl.lua_get_uint = &MockLuaGetUInt;
    rtl.lua_get_float = &MockLuaGetFloat;
    rtl.lua_get_double = &MockLuaGetDouble;
    rtl.lua_get_cstr = &MockLuaGetCStr;
    rtl.lua_put_bool = &MockLuaPutBool;
    rtl.lua_put_int = &MockLuaPutInt;
    rtl.lua_put_uint = &MockLuaPutUInt;
    rtl.lua_put_float = &MockLuaPutFloat;
    rtl.lua_put_double = &MockLuaPutDouble;
    rtl.lua_put_cstr = &MockLuaPutCStr;
    rtl.lua_put_tmstring = &MockLuaPutTmString;

    BW_EXPECT(rtl.HasLuaRegistrationApi());
    BW_EXPECT(rtl.HasLuaStackApi());
    BW_EXPECT(rtl.HasLuaValueApi());

    BW_EXPECT(bw::BindRegisteredBwLuaFunctionsToState(rtl, L) == 2u);
    BW_EXPECT(fake.registered_funcs.size() == 2u);
    if (fake.registered_funcs.size() == 2u) {
        BW_EXPECT(fake.registered_funcs[0].first == "BW_FuncA");
        BW_EXPECT(fake.registered_funcs[0].second == &SampleBwFuncB);
        BW_EXPECT(fake.registered_funcs[1].first == "BW_FuncB");
        BW_EXPECT(fake.registered_funcs[1].second == &SampleBwFuncB);
    }

    // LuaHasArg / LuaTryGet* WITHOUT explicit top:
    // (a) When lua_gettop is absent and patch is inactive, MUST fail closed (never trust
    //     TMRtl::ValuePresent alone since it returns true for LUA_TNONE == -1).
    int32_t sentinel_int = 777;
    BW_EXPECT(!bw::LuaHasArg(rtl, L, 7));
    BW_EXPECT(!bw::LuaHasArg(rtl, L, 1));
    BW_EXPECT(!bw::LuaTryGetInt(rtl, L, 7, sentinel_int));
    BW_EXPECT(sentinel_int == 777);

    // (b) When lua_gettop IS wired (as populated by InstallLuaHooksOnTmRtl), default top_or_neg1=-1
    //     queries live lua_gettop(L) so missing arguments (> stack.size()) are rejected cleanly
    //     without overwriting out with 0, while present arguments succeed.
    rtl.lua_gettop = &MockLuaGetTop;
    fake.stack = {"a1", "a2", "a3", "a4", "a5", "a6"};
    BW_EXPECT(bw::LuaHasArg(rtl, L, 1));
    BW_EXPECT(bw::LuaHasArg(rtl, L, 6));
    BW_EXPECT(!bw::LuaHasArg(rtl, L, 7));
    BW_EXPECT(!bw::LuaTryGetInt(rtl, L, 7, sentinel_int));
    BW_EXPECT(sentinel_int == 777);
    BW_EXPECT(bw::LuaTryGetInt(rtl, L, 2, sentinel_int) && sentinel_int == -42);

    // (c) Explicit stack top also guards against LUA_TNONE.
    BW_EXPECT(bw::LuaHasArg(rtl, L, 1, /*top=*/6));
    BW_EXPECT(!bw::LuaHasArg(rtl, L, 7, /*top=*/6));
    BW_EXPECT(!bw::LuaHasArg(rtl, L, 0, /*top=*/6));

    bool out_b = false;
    int32_t out_i = 0;
    uint32_t out_u = 0;
    float out_f = 0.0f;
    double out_d = 0.0;
    std::string_view out_s;
    BW_EXPECT(bw::LuaTryGetBool(rtl, L, 1, out_b, 6) && out_b == true);
    BW_EXPECT(bw::LuaTryGetInt(rtl, L, 2, out_i, 6) && out_i == -42);
    BW_EXPECT(bw::LuaTryGetUInt(rtl, L, 3, out_u, 6) && out_u == 123u);
    BW_EXPECT(bw::LuaTryGetFloat(rtl, L, 4, out_f, 6) && std::fabs(out_f - 3.5f) < 1e-6f);
    BW_EXPECT(bw::LuaTryGetDouble(rtl, L, 5, out_d, 6) && std::fabs(out_d - 6.25) < 1e-9);
    BW_EXPECT(bw::LuaTryGetString(rtl, L, 6, out_s, 6) && out_s == "hello_lua");
    out_i = 999;
    BW_EXPECT(!bw::LuaTryGetInt(rtl, L, 7, out_i, 6));
    BW_EXPECT(out_i == 999);

    BW_EXPECT(bw::LuaPushBool(rtl, L, true) == 1);
    BW_EXPECT(bw::LuaPushInt(rtl, L, -7) == 1);
    BW_EXPECT(bw::LuaPushUInt(rtl, L, 99u) == 1);
    BW_EXPECT(bw::LuaPushFloat(rtl, L, 1.25f) == 1);
    BW_EXPECT(bw::LuaPushDouble(rtl, L, 2.50) == 1);
    BW_EXPECT(bw::LuaPushString(rtl, L, "ok") == 1);
    BW_EXPECT(fake.pushed_values.size() == 6u);
    BW_EXPECT(fake.pushed_values[0] == "bool:true");
    BW_EXPECT(fake.pushed_values[1] == "int:-7");
    BW_EXPECT(fake.pushed_values[2] == "uint:99");
    BW_EXPECT(fake.pushed_values[5] == "cstr:ok");

    // LuaPushTmString fails closed when tmstring allocator API is absent.
    BW_EXPECT(bw::LuaPushTmString(rtl, L, "ignored") == 0);

    fake.stack = {"a", "b", "c"};
    bw::LuaPop(rtl, L, 2);
    BW_EXPECT(fake.stack.size() == 1u && fake.stack[0] == "a");

    BW_EXPECT(bw::UnregisterBwLuaFunction("BW_FuncA"));
    BW_EXPECT(!bw::UnregisterBwLuaFunction("BW_FuncA"));
    BW_EXPECT(bw::GetRegisteredBwLuaFunctionCount() == 1u);
    bw::ClearBwLuaFunctions();
    BW_EXPECT(bw::GetRegisteredBwLuaFunctionCount() == 0u);
}

BW_TEST(TtOverlayPathParsingLocaleAndPriorityResolution) {
    BW_EXPECT(bw::EditionToDefaultLocale(bw::GameEdition::SteamEn2006) == "en");
    BW_EXPECT(bw::EditionToDefaultLocale(bw::GameEdition::SteamRu2005) == "ru");
    BW_EXPECT(bw::EditionToDefaultLocale(bw::GameEdition::Unknown).empty());

    const auto p_en = bw::ParseStockTtPath("translations/pager.tt", "en");
    BW_EXPECT(p_en.has_value() && p_en->stem == "pager" && p_en->locale == "en");

    const auto p_gui = bw::ParseStockTtPath("translations\\GUIMessages.tt", "RU");
    BW_EXPECT(p_gui.has_value() && p_gui->stem == "guimessages" && p_gui->locale == "ru");

    // Explicit locale subfolder in path takes precedence over edition fallback locale.
    const auto p_pl = bw::ParseStockTtPath("translations/pl/pager.tt", "en");
    BW_EXPECT(p_pl.has_value() && p_pl->stem == "pager" && p_pl->locale == "pl");

    const auto p_de = bw::ParseStockTtPath("translations/DE/artefacts.tt", "en");
    BW_EXPECT(p_de.has_value() && p_de->stem == "artefacts" && p_de->locale == "de");

    // Rejects invalid, non-.tt, traversal, direct-disk "$/", and overlay paths.
    BW_EXPECT(!bw::ParseStockTtPath("", "en").has_value());
    BW_EXPECT(!bw::ParseStockTtPath("translations/pager.lua", "en").has_value());
    BW_EXPECT(!bw::ParseStockTtPath("translations/.tt", "en").has_value());
    BW_EXPECT(!bw::ParseStockTtPath("../translations/pager.tt", "en").has_value());
    BW_EXPECT(!bw::ParseStockTtPath("$/E:/game/bw_data_original/tt_overrides/pager.tt", "en").has_value());
    BW_EXPECT(!bw::ParseStockTtPath("bw_data_original/tt_overrides/pager_en.tt", "en").has_value());
    BW_EXPECT(!bw::ParseStockTtPath("tt_overrides/pager.tt", "en").has_value());
    BW_EXPECT(!bw::ParseStockTtPath("C:/translations/pager.tt", "en").has_value());

    // Priority order & disk filtering across both Edition and Original modes.
    TempDirGuard tmp("tt_priority");
    WriteTextFile(tmp.root / "bw_data_edition/tt_overrides/pager_en.tt", "ed_en");
    WriteTextFile(tmp.root / "bw_data_edition/tt_overrides/pager.tt", "ed_any");
    WriteTextFile(tmp.root / "bw_data_original/tt_overrides/pager_en.tt", "orig_en");
    WriteTextFile(tmp.root / "bw_data_original/tt_overrides/pager.tt", "orig_any");
    WriteTextFile(tmp.root / "bw_data_original/tt_overrides/pager_pl.tt", "orig_pl");

    // Edition mode with locale "en": strict 4-step order edition_en -> edition -> original_en -> original.
    const auto ed_cands = bw::ResolveTtOverlayCandidates(
        tmp.root, "translations/pager.tt", bw::LaunchMode::Edition, "en", true);
    BW_EXPECT(ed_cands.size() == 4u);
    if (ed_cands.size() == 4u) {
        BW_EXPECT(ed_cands[0].layer == bw::BridgeLayer::Edition && ed_cands[0].is_locale_specific);
        BW_EXPECT(ed_cands[1].layer == bw::BridgeLayer::Edition && !ed_cands[1].is_locale_specific);
        BW_EXPECT(ed_cands[2].layer == bw::BridgeLayer::Original && ed_cands[2].is_locale_specific);
        BW_EXPECT(ed_cands[3].layer == bw::BridgeLayer::Original && !ed_cands[3].is_locale_specific);

        // Every candidate uses distinct "$/" direct-disk paths so slot [0] never shadows slot [1].
        for (const auto& c : ed_cands) {
            BW_EXPECT(c.engine_tm_path.rfind("$/", 0) == 0);
            BW_EXPECT(c.engine_tm_path.size() < bw::kTmFileNameCapacity);
        }
        BW_EXPECT(ed_cands[0].engine_tm_path != ed_cands[2].engine_tm_path);
        BW_EXPECT(ed_cands[0].engine_tm_path.find("bw_data_edition") != std::string::npos);
        BW_EXPECT(ed_cands[2].engine_tm_path.find("bw_data_original") != std::string::npos);
    }

    // Original mode: strictly excludes bw_data_edition overlays.
    const auto orig_cands = bw::ResolveTtOverlayCandidates(
        tmp.root, "translations/pager.tt", bw::LaunchMode::Original, "en", true);
    BW_EXPECT(orig_cands.size() == 2u);
    if (orig_cands.size() == 2u) {
        BW_EXPECT(orig_cands[0].layer == bw::BridgeLayer::Original && orig_cands[0].is_locale_specific);
        BW_EXPECT(orig_cands[1].layer == bw::BridgeLayer::Original && !orig_cands[1].is_locale_specific);
    }

    // Polish path locale picks pager_pl.tt + generic pager.tt.
    const auto pl_cands = bw::ResolveTtOverlayCandidates(
        tmp.root, "translations/pl/pager.tt", bw::LaunchMode::Original, "en", true);
    BW_EXPECT(pl_cands.size() == 2u);
    if (pl_cands.size() == 2u) {
        BW_EXPECT(pl_cands[0].engine_tm_path.find("pager_pl.tt") != std::string::npos);
        BW_EXPECT(pl_cands[1].engine_tm_path.find("pager.tt") != std::string::npos);
    }

    // Empty locale loads only locale-agnostic <stem>.tt.
    const auto agnostic_cands = bw::ResolveTtOverlayCandidates(
        tmp.root, "translations/pager.tt", bw::LaunchMode::Edition, "", true);
    BW_EXPECT(agnostic_cands.size() == 2u);
    if (agnostic_cands.size() == 2u) {
        BW_EXPECT(agnostic_cands[0].layer == bw::BridgeLayer::Edition && !agnostic_cands[0].is_locale_specific);
        BW_EXPECT(agnostic_cands[1].layer == bw::BridgeLayer::Original && !agnostic_cands[1].is_locale_specific);
    }
}

BW_TEST(TtOverlayRejectsBestFitAndDbcsTrailBackslashAndFallsBack) {
    // 1. Explicit per-codepage matrix verifying best-fit rejection, lossless codepage acceptance,
    //    UTF-16 pre-normalization of '\\' -> '/', and DBCS 0x5C trail-byte rejection.
    const std::wstring macron_path = L"C:\\G\u0101me\\bw_data_original\\tt_overrides\\pager.tt";
    const std::wstring cp932_trail5c_path = L"C:\\\u30BD\\bw_data_original\\tt_overrides\\pager.tt";
    const std::wstring cp932_safe_path = L"C:\\\u30A2\\bw_data_original\\tt_overrides\\pager.tt";

    if (IsValidCodePage(1251u)) {
        BW_EXPECT(bw::TryEncodeDirectDiskTmPathForCodePage(macron_path, 1251u).empty());
    }
    if (IsValidCodePage(1252u)) {
        BW_EXPECT(bw::TryEncodeDirectDiskTmPathForCodePage(macron_path, 1252u).empty());
    }
    if (IsValidCodePage(1257u)) {
        // Baltic CP1257 represents U+0101 losslessly without 0x5C trail bytes.
        const std::string enc1257 = bw::TryEncodeDirectDiskTmPathForCodePage(macron_path, 1257u);
        BW_EXPECT(enc1257.rfind("$/C:/G", 0) == 0);
        BW_EXPECT(enc1257.find("/Game/") == std::string::npos);
        BW_EXPECT(enc1257.find('\\') == std::string::npos);
    }
    if (IsValidCodePage(932u)) {
        // CP932 encodes Katakana U+30BD ('ソ') as 0x83 0x5C. Because TMFileName::Assign replaces
        // every 0x5C byte with 0x2F, this path MUST be rejected so fallback (8.3 / relative) runs.
        BW_EXPECT(bw::TryEncodeDirectDiskTmPathForCodePage(cp932_trail5c_path, 932u).empty());

        // CP932 encodes Katakana U+30A2 ('ア') as 0x83 0x41 (no 0x5C trail byte); directory
        // separators are normalized to '/' in UTF-16 prior to encoding.
        const std::string enc932_safe =
            bw::TryEncodeDirectDiskTmPathForCodePage(cp932_safe_path, 932u);
        BW_EXPECT(!enc932_safe.empty());
        BW_EXPECT(enc932_safe.rfind("$/C:/\x83\x41/bw_data_original/tt_overrides/pager.tt", 0) == 0);
    }
    {
        const std::string enc_utf8 =
            bw::TryEncodeDirectDiskTmPathForCodePage(macron_path, CP_UTF8);
        BW_EXPECT(enc_utf8 == "$/C:/G\xC4\x81me/bw_data_original/tt_overrides/pager.tt");
        const std::string enc_utf8_so =
            bw::TryEncodeDirectDiskTmPathForCodePage(cp932_trail5c_path, CP_UTF8);
        BW_EXPECT(enc_utf8_so == "$/C:/\xE3\x82\xBD/bw_data_original/tt_overrides/pager.tt");
    }

    // 2. Live FormatDirectDiskTmFilePath checks conditioned on an independent Win32 CP_ACP
    //    representability probe (works identically on CP1251, CP1252, CP1257, CP932, CP936, UTF-8).
    auto is_direct_representable_in_acp = [](std::wstring_view wide_sample) -> bool {
        std::wstring norm(wide_sample);
        for (wchar_t& wc : norm) {
            if (wc == L'\\') {
                wc = L'/';
            }
        }
        const UINT acp = GetACP();
        const bool use_flags = (acp != CP_UTF8 && acp != CP_UTF7 && acp != 54936u);
        BOOL used_def = FALSE;
        const int n = WideCharToMultiByte(
            CP_ACP, use_flags ? WC_NO_BEST_FIT_CHARS : 0u,
            norm.data(), static_cast<int>(norm.size()),
            nullptr, 0, nullptr, use_flags ? &used_def : nullptr);
        if (n <= 0 || used_def != FALSE) {
            return false;
        }
        std::string mb(static_cast<size_t>(n), '\0');
        used_def = FALSE;
        const int w = WideCharToMultiByte(
            CP_ACP, use_flags ? WC_NO_BEST_FIT_CHARS : 0u,
            norm.data(), static_cast<int>(norm.size()),
            mb.data(), n, nullptr, use_flags ? &used_def : nullptr);
        if (w != n || used_def != FALSE || mb.find('\\') != std::string::npos) {
            return false;
        }
        const int rn = MultiByteToWideChar(
            CP_ACP, MB_ERR_INVALID_CHARS, mb.data(), w, nullptr, 0);
        if (rn != static_cast<int>(norm.size())) {
            return false;
        }
        std::wstring rt(static_cast<size_t>(rn), L'\0');
        const int rw = MultiByteToWideChar(
            CP_ACP, MB_ERR_INVALID_CHARS, mb.data(), w, rt.data(), rn);
        return rw == rn && rt == norm;
    };

    const std::filesystem::path synth_root(L"C:\\G\u0101me");
    const std::filesystem::path synth_file =
        synth_root / L"bw_data_original" / L"tt_overrides" / L"pager.tt";
    const std::filesystem::path synth_bin = synth_root / L"Bin";

    const bool macron_ok_in_acp = is_direct_representable_in_acp(macron_path);
    if (!macron_ok_in_acp) {
        // Unrepresentable in current ACP: without cwd_hint (and non-existent -> no 8.3), must fail
        // closed rather than returning best-fit "$/C:/Game/...".
        const std::string no_fallback = bw::FormatDirectDiskTmFilePath(synth_file);
        BW_EXPECT_MSG(no_fallback.empty(),
                      "Non-representable ANSI path must be rejected, got: " + no_fallback);

        // With cwd_hint inside the same Unicode root, falls back cleanly to ASCII relative path.
        const std::string rel_fallback = bw::FormatDirectDiskTmFilePath(synth_file, synth_bin);
        BW_EXPECT_MSG(rel_fallback == "$/../bw_data_original/tt_overrides/pager.tt",
                      "Expected relative fallback, got: " + rel_fallback);
    } else {
        // Codepages that genuinely represent U+0101 losslessly (e.g. CP1257, CP936, CP_UTF8)
        // must preserve the exact absolute path without mangling it to ASCII "Game".
        const std::string direct_ok = bw::FormatDirectDiskTmFilePath(synth_file);
        BW_EXPECT(direct_ok.rfind("$/C:/", 0) == 0);
        BW_EXPECT(direct_ok.find("/Game/") == std::string::npos);
        BW_EXPECT(direct_ok.find('\\') == std::string::npos);
    }

    // Always test a symbol that is unrepresentable in legacy ANSI/DBCS codepages (U+2603 snowman):
    const std::filesystem::path snowman_root(L"C:\\G\u2603me");
    const std::filesystem::path snowman_file =
        snowman_root / L"bw_data_original" / L"tt_overrides" / L"pager.tt";
    const std::filesystem::path snowman_bin = snowman_root / L"Bin";
    if (!is_direct_representable_in_acp(snowman_file.wstring())) {
        BW_EXPECT(bw::FormatDirectDiskTmFilePath(snowman_file).empty());
        BW_EXPECT(bw::FormatDirectDiskTmFilePath(snowman_file, snowman_bin) ==
                  "$/../bw_data_original/tt_overrides/pager.tt");
    }

    // 3. Real file inside a best-fit-sensitive Unicode directory: FormatDirectDiskTmFilePath must
    //    resolve (directly if ACP-lossless, or via 8.3 / relative fallback) to the exact physical
    //    file on disk, never to a corrupted best-fit "Game" directory.
    TempDirGuard tmp("tt_bestfit");
    const std::filesystem::path unicode_root = tmp.root / L"G\u0101me";
    const std::filesystem::path unicode_bin = unicode_root / L"Bin";
    const std::filesystem::path real_overlay =
        unicode_root / L"bw_data_original" / L"tt_overrides" / L"pager_en.tt";
    std::error_code ec;
    std::filesystem::create_directories(unicode_bin, ec);
    WriteTextFile(real_overlay, "bw_bestfit_sentinel");

    const std::string direct = bw::FormatDirectDiskTmFilePath(real_overlay, unicode_bin);
    BW_EXPECT(direct.rfind("$/", 0) == 0);
    if (direct.size() > 2u) {
        const std::string stripped = direct.substr(2u);
        BW_EXPECT(stripped.find("/Game/") == std::string::npos);
        BW_EXPECT(stripped.find('\\') == std::string::npos);

        // Decode using CP_ACP (exact same codepage as TMPlaneFile::_open / CreateFileA)
        // and verify it resolves to the exact physical file relative to unicode_bin.
        const int wlen = MultiByteToWideChar(
            CP_ACP, MB_ERR_INVALID_CHARS, stripped.data(), static_cast<int>(stripped.size()),
            nullptr, 0);
        BW_EXPECT(wlen > 0);
        if (wlen > 0) {
            std::wstring wpath(static_cast<size_t>(wlen), L'\0');
            MultiByteToWideChar(
                CP_ACP, MB_ERR_INVALID_CHARS, stripped.data(), static_cast<int>(stripped.size()),
                wpath.data(), wlen);
            const std::filesystem::path candidate_path =
                std::filesystem::path(wpath).is_absolute()
                    ? std::filesystem::path(wpath)
                    : (unicode_bin / wpath);
            BW_EXPECT(std::filesystem::equivalent(candidate_path, real_overlay, ec) && !ec);
        }
    }
}

BW_TEST(TtOverlayDispatcherFirstWinsNoVfsShadowingAndReloadTables) {
    TempDirGuard tmp("tt_dispatcher");
    const auto p_ed_en = tmp.root / "bw_data_edition/tt_overrides/pager_en.tt";
    const auto p_ed_any = tmp.root / "bw_data_edition/tt_overrides/pager.tt";
    const auto p_orig_en = tmp.root / "bw_data_original/tt_overrides/pager_en.tt";
    const auto p_orig_any = tmp.root / "bw_data_original/tt_overrides/pager.tt";
    WriteTextFile(p_ed_en, "");
    WriteTextFile(p_ed_any, "");
    WriteTextFile(p_orig_en, "");
    WriteTextFile(p_orig_any, "");

    FakeEgTranslator tr{};
    // Simulate TMPackFileManager VFS slots where slot [0] = bw_data_edition would shadow slot [1]
    // if relative paths were used, while stock translations/pager.tt lives in slot [2] (data/).
    tr.vfs_slots.resize(3);
    tr.vfs_slots[0]["tt_overrides/pager_en.tt"] = {{"K_SHADOW_BUG", "wrong_if_vfs_used"}};
    tr.vfs_slots[1]["tt_overrides/pager_en.tt"] = {{"K_ORIG_EN", "unreachable_through_vfs"}};
    tr.vfs_slots[2]["translations/pager.tt"] = {
        {"K_ED_EN", "stock"},
        {"K_ED_ANY", "stock"},
        {"K_ORIG_EN", "stock"},
        {"K_ORIG_ANY", "stock"},
        {"K_STOCK_ONLY", "stock_untouched"}
    };

    const auto key_of = [](const std::filesystem::path& p) {
        return FakeEgTranslator::NormLower(bw::FormatDirectDiskTmFilePath(p));
    };
    tr.disk_files[key_of(p_ed_en)] = {
        {"K_ED_EN", "edition_en_wins"}
    };
    tr.disk_files[key_of(p_ed_any)] = {
        {"K_ED_EN", "edition_any_must_lose_to_edition_en"},
        {"K_ED_ANY", "edition_any_wins"}
    };
    tr.disk_files[key_of(p_orig_en)] = {
        {"K_ED_ANY", "orig_en_must_lose_to_edition_any"},
        {"K_ORIG_EN", "original_en_wins_without_vfs_shadow"}
    };
    tr.disk_files[key_of(p_orig_any)] = {
        {"K_ORIG_EN", "orig_any_must_lose_to_orig_en"},
        {"K_ORIG_ANY", "original_any_wins"}
    };

    bw::TtOverlayDispatcher dispatcher{};
    auto hooked_add = [&](const bw::TMFileName* fn) {
        dispatcher.OnAddTable(
            fn,
            [&](std::string_view stock_path) {
                return bw::ResolveTtOverlayCandidates(
                    tmp.root, stock_path, bw::LaunchMode::Edition, "en", true);
            },
            [&](const bw::TMFileName* inner_fn) {
                tr.OrigAddTable(inner_fn);
            });
    };

    // 1. Initial load of stock translations/pager.tt
    const bw::TMFileName stock_fn("translations/pager.tt");
    hooked_add(&stock_fn);

    BW_EXPECT(tr.m_tables["K_ED_EN"] == "edition_en_wins");
    BW_EXPECT(tr.m_tables["K_ED_ANY"] == "edition_any_wins");
    BW_EXPECT(tr.m_tables["K_ORIG_EN"] == "original_en_wins_without_vfs_shadow");
    BW_EXPECT(tr.m_tables["K_ORIG_ANY"] == "original_any_wins");
    BW_EXPECT(tr.m_tables["K_STOCK_ONLY"] == "stock_untouched");
    BW_EXPECT(dispatcher.TrackedInjectedCount() == 4u);
    BW_EXPECT(tr.m_loaded_files.size() == 5u);

    // Sanity check: in std::set lexicographical order, ".../pager.tt" sorts BEFORE ".../pager_en.tt"
    // ('.' == 0x2E < '_' == 0x5F), proving ReloadTables would break priority without our guard!
    BW_EXPECT(key_of(p_ed_any) < key_of(p_ed_en));

    // Also load an untracked direct-disk table to verify ReloadTables does NOT suppress it.
    const std::string custom_direct = "$/custom_external_table.tt";
    tr.disk_files[custom_direct] = {{"K_EXTERNAL", "external_ok"}};
    const bw::TMFileName custom_fn(custom_direct);
    hooked_add(&custom_fn);
    BW_EXPECT(tr.m_tables["K_EXTERNAL"] == "external_ok");

    // 2. ReloadTables (called twice to confirm idempotency, zero duplicate set entries, zero recursion)
    for (int reload_iter = 0; reload_iter < 2; ++reload_iter) {
        tr.add_call_log.clear();
        dispatcher.OnReloadTables([&]() {
            tr.OrigReloadTables(hooked_add);
        });

        BW_EXPECT(tr.m_tables["K_ED_EN"] == "edition_en_wins");
        BW_EXPECT(tr.m_tables["K_ED_ANY"] == "edition_any_wins");
        BW_EXPECT(tr.m_tables["K_ORIG_EN"] == "original_en_wins_without_vfs_shadow");
        BW_EXPECT(tr.m_tables["K_ORIG_ANY"] == "original_any_wins");
        BW_EXPECT(tr.m_tables["K_STOCK_ONLY"] == "stock_untouched");
        BW_EXPECT(tr.m_tables["K_EXTERNAL"] == "external_ok");
        BW_EXPECT(tr.m_loaded_files.size() == 6u); // 4 overlays + stock + external, zero duplicates
    }
    BW_EXPECT(dispatcher.ReloadSuppressedOverlayCount() == 8u); // 4 overlays skipped per reload x 2
}

BW_TEST(Stage2BridgeSignaturesAreAslrSafe) {
    BW_EXPECT(bw::kStage2BridgeSignatures.size() == 8u);
    for (const auto& sig : bw::kStage2BridgeSignatures) {
        const auto pat = bw::AoBPattern::Parse(sig.pattern);
        BW_EXPECT_MSG(pat.has_value(), sig.name);
        if (!pat.has_value()) {
            continue;
        }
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

BW_TEST(Stage2BridgeDualDepotPe32AoBAndLuaExportsParity) {
    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");

    if (en_bin.empty() && ru_bin.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping Stage 2 bridge PE32 scan)\n");
        return;
    }

    auto verify_depot = [](const char* label, const std::filesystem::path& bin_dir, bool is_en) {
        std::map<std::string, std::vector<uint32_t>> reloc_cache;

        for (const auto& sig : bw::kStage2BridgeSignatures) {
            const auto pat = bw::AoBPattern::Parse(sig.pattern);
            BW_EXPECT_MSG(pat.has_value(), std::string(sig.name) + ": pattern failed to parse");
            if (!pat.has_value()) {
                continue;
            }

            const std::filesystem::path dll_path = bin_dir / sig.module_name;
            const bw::PeFileScanResult scan = bw::ScanPeFile(dll_path, *pat);
            BW_EXPECT_MSG(scan.ok, std::string(label) + " " + sig.name + ": " + scan.error);
            if (!scan.ok) {
                continue;
            }

            const uint32_t expected_va = is_en ? sig.expected_en_va : sig.expected_ru_va;
            char detail[256]{};
            std::snprintf(detail, sizeof(detail), "%s %s (%s): hits=%zu expected=0x%08X",
                          label, sig.name, sig.module_name, scan.matches.size(), expected_va);
            BW_EXPECT_MSG(scan.matches.size() == 1u, detail);

            if (scan.matches.size() == 1u) {
                char va_detail[256]{};
                std::snprintf(va_detail, sizeof(va_detail),
                              "%s %s: got VA 0x%08X, expected 0x%08X",
                              label, sig.name, scan.matches[0].preferred_va, expected_va);
                BW_EXPECT_MSG(scan.matches[0].preferred_va == expected_va, va_detail);

                auto it = reloc_cache.find(sig.module_name);
                if (it == reloc_cache.end()) {
                    std::vector<uint32_t> rvas;
                    BW_EXPECT_MSG(ExtractPe32RelocationRvas(dll_path, rvas),
                                  std::string(label) + " " + sig.module_name + ": failed to parse .reloc");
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
                                      label, sig.name, pat_idx, r);
                        BW_EXPECT_MSG(pat->mask[pat_idx] == 0, reloc_msg);
                    }
                }
            }
        }

        // Verify all 17 TMRtl.dll Lua bridge exports exist identically in EN and RU.
        const std::filesystem::path tmrtl_path = bin_dir / "TMRtl.dll";
        for (const char* sym : bw::kTmRtlLuaExports) {
            bool file_ok = false;
            const bool found = Pe32FileExportsSymbol(tmrtl_path, sym, file_ok);
            BW_EXPECT_MSG(file_ok && found,
                          std::string(label) + " TMRtl.dll missing Lua export: " + sym);
        }
    };

    if (!en_bin.empty()) {
        std::printf("    Scanning Steam EN Bin (Stage 2 Bridge): %s\n", en_bin.c_str());
        verify_depot("EN", en_bin, true);
    }
    if (!ru_bin.empty()) {
        std::printf("    Scanning Steam RU Bin (Stage 2 Bridge): %s\n", ru_bin.c_str());
        verify_depot("RU", ru_bin, false);
    }
}
