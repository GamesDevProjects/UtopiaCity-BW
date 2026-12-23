#pragma once

#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <type_traits>

namespace bw {

// Exported C++ symbols in TMRtl.dll (100% identical in Steam EN 2006 & Steam RU 2005).
inline constexpr const char* kExportTmStringNilrep =
    "?nilrep@tmstring@com@@0Urepository@12@A";
inline constexpr const char* kExportTmStringAlloc =
    "?m_alloc@repository@tmstring@com@@2Vtmstring_allocator@3@A";
inline constexpr const char* kExportTmStringReplace =
    "?replace@tmstring@com@@QAEAAV12@IIPBDI@Z";
inline constexpr const char* kExportTmStringDeallocate =
    "?deallocate@tmstring_allocator@com@@QAEXPADI@Z";

inline constexpr const char* kExportTmBBVarCtorName =
    "??0TMBBVar@rtl@@QAE@ABVtmstring@com@@@Z";
inline constexpr const char* kExportTmBBVarDtor =
    "??1TMBBVar@rtl@@QAE@XZ";
inline constexpr const char* kExportTmBBVarSetInt =
    "?Set@TMBBVar@rtl@@QAEXH@Z";
inline constexpr const char* kExportTmBBVarSetFloat =
    "?Set@TMBBVar@rtl@@QAEXM@Z";

inline constexpr const char* kExportTmFileNameCtor =
    "??0TMFileName@@QAE@PBD@Z";

inline constexpr const char* kExportSysGetTime =
    "?Sys_GetTime@@YAIXZ";
inline constexpr const char* kExportSysSleep =
    "?Sys_Sleep@@YAXI@Z";
inline constexpr const char* kExportAppDataGetInstance =
    "?GetInstance@ApplicationData@rtl@@SAPAV12@XZ";
inline constexpr const char* kExportAppDataQuit =
    "?Quit@ApplicationData@rtl@@QAEXXZ";
inline constexpr const char* kExportAppDataIsQuitSignaled =
    "?IsQuitSignaled@ApplicationData@rtl@@QBE_NXZ";

inline constexpr std::array<const char*, 14> kTmRtlApiExports = {{
    kExportTmStringNilrep,
    kExportTmStringAlloc,
    kExportTmStringReplace,
    kExportTmStringDeallocate,
    kExportTmBBVarCtorName,
    kExportTmBBVarDtor,
    kExportTmBBVarSetInt,
    kExportTmBBVarSetFloat,
    kExportTmFileNameCtor,
    kExportSysGetTime,
    kExportSysSleep,
    kExportAppDataGetInstance,
    kExportAppDataQuit,
    kExportAppDataIsQuitSignaled,
}};

// Exported Lua 5.0 C++ bridge symbols in TMRtl.dll (100% identical in Steam EN 2006 & RU 2005).
inline constexpr const char* kExportLuaRegisterFunc =
    "?RegisterLuaFunc@ScriptMachine@lua@@QAEXPBDP6AHPAUlua_State@@@Z@Z";
inline constexpr const char* kExportLuaRegisterMemberFunc =
    "?RegisterLuaMemberFunc@ScriptMachine@lua@@QAEXPBDP6AHPAUlua_State@@@ZPAX@Z";
inline constexpr const char* kExportLuaValuePresent =
    "?ValuePresent@lua@@YA_NPAUlua_State@@H@Z";
inline constexpr const char* kExportLuaStackPop =
    "?StackPop@lua@@YAXPAUlua_State@@H@Z";
inline constexpr const char* kExportLuaGetBool =
    "?get@?$lua_values@_N@lua@@SA_NPAUlua_State@@H@Z";
inline constexpr const char* kExportLuaGetInt =
    "?get@?$lua_values@H@lua@@SAHPAUlua_State@@H@Z";
inline constexpr const char* kExportLuaGetUInt =
    "?get@?$lua_values@I@lua@@SAIPAUlua_State@@H@Z";
inline constexpr const char* kExportLuaGetFloat =
    "?get@?$lua_values@M@lua@@SAMPAUlua_State@@H@Z";
inline constexpr const char* kExportLuaGetDouble =
    "?get@?$lua_values@N@lua@@SANPAUlua_State@@H@Z";
inline constexpr const char* kExportLuaGetCStr =
    "?get@?$lua_values@PBD@lua@@SAPBDPAUlua_State@@H@Z";
inline constexpr const char* kExportLuaPutBool =
    "?put@?$lua_values@_N@lua@@SAHPAUlua_State@@_N@Z";
inline constexpr const char* kExportLuaPutInt =
    "?put@?$lua_values@H@lua@@SAHPAUlua_State@@H@Z";
inline constexpr const char* kExportLuaPutUInt =
    "?put@?$lua_values@I@lua@@SAHPAUlua_State@@I@Z";
inline constexpr const char* kExportLuaPutFloat =
    "?put@?$lua_values@M@lua@@SAHPAUlua_State@@M@Z";
inline constexpr const char* kExportLuaPutDouble =
    "?put@?$lua_values@N@lua@@SAHPAUlua_State@@N@Z";
inline constexpr const char* kExportLuaPutCStr =
    "?put@?$lua_values@PBD@lua@@SAHPAUlua_State@@PBD@Z";
inline constexpr const char* kExportLuaPutTmString =
    "?put@?$lua_values@Vtmstring@com@@@lua@@SAHPAUlua_State@@ABVtmstring@com@@@Z";

inline constexpr std::array<const char*, 17> kTmRtlLuaExports = {{
    kExportLuaRegisterFunc,
    kExportLuaRegisterMemberFunc,
    kExportLuaValuePresent,
    kExportLuaStackPop,
    kExportLuaGetBool,
    kExportLuaGetInt,
    kExportLuaGetUInt,
    kExportLuaGetFloat,
    kExportLuaGetDouble,
    kExportLuaGetCStr,
    kExportLuaPutBool,
    kExportLuaPutInt,
    kExportLuaPutUInt,
    kExportLuaPutFloat,
    kExportLuaPutDouble,
    kExportLuaPutCStr,
    kExportLuaPutTmString,
}};

// ---------------------------------------------------------------------------
// Exact Win32 x86 MSVC 7.1 ABI layout of TMRtl.dll::com::tmstring
// ---------------------------------------------------------------------------

inline constexpr uint32_t kTmStringRepositoryHeaderSize = 0x0Cu;

struct TmStringRepository {
    int32_t ref_count;  // +0x00 (decremented on release; 0 => deallocate unless nilrep)
    uint32_t capacity;  // +0x04 (buffer bytes after header; dealloc size = capacity + 0x0C)
    uint32_t length;    // +0x08 (character count excluding NUL)
    char data[1];       // +0x0C (NUL-terminated payload)
};

struct TmString {
    TmStringRepository* rep; // +0x00
};

static_assert(sizeof(TmString) == 4, "com::tmstring must be a single 32-bit pointer on Win32 x86");
static_assert(offsetof(TmStringRepository, ref_count) == 0x00u);
static_assert(offsetof(TmStringRepository, capacity) == 0x04u);
static_assert(offsetof(TmStringRepository, length) == 0x08u);
static_assert(offsetof(TmStringRepository, data) == kTmStringRepositoryHeaderSize);

// ---------------------------------------------------------------------------
// Exact Win32 x86 MSVC 7.1 ABI layout of TMRtl.dll::TMFileName
// ---------------------------------------------------------------------------

inline constexpr size_t kTmFileNameCapacity = 256u;

// Plain 256-byte inline ASCII path buffer (no vtable, no heap pointers) with '\' normalized to '/'.
struct TMFileName {
    char path[kTmFileNameCapacity]{}; // +0x00

    TMFileName() noexcept = default;
    explicit TMFileName(std::string_view input) noexcept { Assign(input); }
    explicit TMFileName(const char* input) noexcept {
        Assign(input != nullptr ? std::string_view(input) : std::string_view{});
    }

    // Copies `input`, converting every '\' to '/', stopping at embedded NUL or 255 characters,
    // and zero-filling the remainder so the buffer is NUL-terminated and memcmp-deterministic.
    void Assign(std::string_view input) noexcept;

    // Returns a view up to the first NUL terminator (bounded by kTmFileNameCapacity).
    std::string_view View() const noexcept;
    const char* CStr() const noexcept { return path; }
    bool Empty() const noexcept { return path[0] == '\0'; }
};

static_assert(sizeof(TMFileName) == 0x100u,
              "TMFileName must be exactly 256 bytes on Win32 x86");
static_assert(offsetof(TMFileName, path) == 0x00u);
static_assert(std::is_standard_layout_v<TMFileName>,
              "TMFileName must be standard-layout for VC++ 7.1 ABI interop");
static_assert(std::is_trivially_copyable_v<TMFileName>,
              "TMFileName must be trivially copyable for VC++ 7.1 ABI interop");

// ---------------------------------------------------------------------------
// Exact Win32 x86 MSVC 7.1 ABI constants & function signatures for TMRtl.dll
// ---------------------------------------------------------------------------

inline constexpr size_t kTmBBVarMasterOffset = 0x10u; // rtl::TMBBVar::m_pMaster (+0x10, total size 0x14)
inline constexpr size_t kTmBBVarStorageBytes = 64u;

using TmStringReplaceFn = TmString*(__thiscall*)(TmString* self,
                                                 uint32_t pos,
                                                 uint32_t count,
                                                 const char* text,
                                                 uint32_t length);
using TmStringDeallocateFn = void(__thiscall*)(void* allocator,
                                               char* ptr,
                                               uint32_t bytes);

using TmBBVarCtorNameFn = void*(__thiscall*)(void* self, const TmString* name);
using TmBBVarDtorFn = void(__thiscall*)(void* self);
using TmBBVarSetIntFn = void(__thiscall*)(void* self, int value);
using TmBBVarSetFloatFn = void(__thiscall*)(void* self, float value);

using SysGetTimeFn = uint32_t(__cdecl*)();
using SysSleepFn = void(__cdecl*)(uint32_t ms);
using AppDataGetInstanceFn = void*(__cdecl*)();
using AppDataQuitFn = void(__thiscall*)(void* app_data);
using AppDataIsQuitSignaledFn = bool(__thiscall*)(const void* app_data);

// Opaque handle representing TMRtl.dll's statically linked Lua 5.0 lua_State.
struct LuaState;

// Exact Win32 x86 MSVC 7.1 layout of TMRtl.dll::lua::ScriptMachine (+0x00 = lua_State* m_L).
struct LuaScriptMachineView {
    LuaState* state = nullptr;       // +0x00
    const void* exec_params = nullptr; // +0x04
};

static_assert(sizeof(LuaScriptMachineView) == 8u,
              "lua::ScriptMachine view must be 8 bytes on Win32 x86");
static_assert(offsetof(LuaScriptMachineView, state) == 0x00u);
static_assert(offsetof(LuaScriptMachineView, exec_params) == 0x04u);

using LuaCFunction = int(__cdecl*)(LuaState* L);
using LuaGetTopFn = int(__cdecl*)(LuaState* L);
using LuaRegisterFuncFn = void(__thiscall*)(void* script_machine, const char* name, LuaCFunction fn);
using LuaRegisterMemberFuncFn = void(__thiscall*)(void* script_machine,
                                                  const char* name,
                                                  LuaCFunction fn,
                                                  void* user_data);
using LuaValuePresentFn = bool(__cdecl*)(LuaState* L, int index);
using LuaStackPopFn = void(__cdecl*)(LuaState* L, int count);

using LuaGetBoolFn = bool(__cdecl*)(LuaState* L, int index);
using LuaGetIntFn = int(__cdecl*)(LuaState* L, int index);
using LuaGetUIntFn = unsigned int(__cdecl*)(LuaState* L, int index);
using LuaGetFloatFn = float(__cdecl*)(LuaState* L, int index);
using LuaGetDoubleFn = double(__cdecl*)(LuaState* L, int index);
using LuaGetCStrFn = const char*(__cdecl*)(LuaState* L, int index);

using LuaPutBoolFn = int(__cdecl*)(LuaState* L, bool value);
using LuaPutIntFn = int(__cdecl*)(LuaState* L, int value);
using LuaPutUIntFn = int(__cdecl*)(LuaState* L, unsigned int value);
using LuaPutFloatFn = int(__cdecl*)(LuaState* L, float value);
using LuaPutDoubleFn = int(__cdecl*)(LuaState* L, double value);
using LuaPutCStrFn = int(__cdecl*)(LuaState* L, const char* value);
using LuaPutTmStringFn = int(__cdecl*)(LuaState* L, const TmString* value);

struct TmRtlApi {
    // com::tmstring ABI
    TmStringRepository* nilrep = nullptr;
    void* m_alloc = nullptr;
    TmStringReplaceFn replace = nullptr;
    TmStringDeallocateFn deallocate = nullptr;

    // rtl::TMBBVar ABI
    TmBBVarCtorNameFn bbvar_ctor = nullptr;
    TmBBVarDtorFn bbvar_dtor = nullptr;
    TmBBVarSetIntFn bbvar_set_int = nullptr;
    TmBBVarSetFloatFn bbvar_set_float = nullptr;

    // rtl::ApplicationData & clock ABI
    SysGetTimeFn sys_get_time = nullptr;
    SysSleepFn sys_sleep = nullptr;
    AppDataGetInstanceFn app_data_get_instance = nullptr;
    AppDataQuitFn app_data_quit = nullptr;
    AppDataIsQuitSignaledFn app_data_is_quit_signaled = nullptr;

    // lua::ScriptMachine & lua::lua_values<T> exported ABI
    LuaRegisterFuncFn lua_register_func = nullptr;
    LuaRegisterMemberFuncFn lua_register_member_func = nullptr;
    LuaValuePresentFn lua_value_present = nullptr;
    LuaStackPopFn lua_stack_pop = nullptr;
    // AoB-resolved lua_gettop (populated by patch_lua_hooks on TMRtl.dll load; optional on raw ResolveTmRtlApi).
    LuaGetTopFn lua_gettop = nullptr;
    LuaGetBoolFn lua_get_bool = nullptr;
    LuaGetIntFn lua_get_int = nullptr;
    LuaGetUIntFn lua_get_uint = nullptr;
    LuaGetFloatFn lua_get_float = nullptr;
    LuaGetDoubleFn lua_get_double = nullptr;
    LuaGetCStrFn lua_get_cstr = nullptr;
    LuaPutBoolFn lua_put_bool = nullptr;
    LuaPutIntFn lua_put_int = nullptr;
    LuaPutUIntFn lua_put_uint = nullptr;
    LuaPutFloatFn lua_put_float = nullptr;
    LuaPutDoubleFn lua_put_double = nullptr;
    LuaPutCStrFn lua_put_cstr = nullptr;
    LuaPutTmStringFn lua_put_tmstring = nullptr;

    bool HasStringReleaseApi() const noexcept {
        return nilrep != nullptr && m_alloc != nullptr && deallocate != nullptr;
    }

    bool HasStringApi() const noexcept {
        return HasStringReleaseApi() && replace != nullptr;
    }

    bool HasCVarIntApi() const noexcept {
        return HasStringApi() &&
               bbvar_ctor != nullptr && bbvar_dtor != nullptr &&
               bbvar_set_int != nullptr;
    }

    bool HasCVarFloatApi() const noexcept {
        return HasStringApi() &&
               bbvar_ctor != nullptr && bbvar_dtor != nullptr &&
               bbvar_set_float != nullptr;
    }

    bool HasCVarApi() const noexcept {
        return HasCVarIntApi() && bbvar_set_float != nullptr;
    }

    bool HasAppDataQuitApi() const noexcept {
        return app_data_get_instance != nullptr &&
               app_data_quit != nullptr &&
               app_data_is_quit_signaled != nullptr;
    }

    bool HasLuaRegistrationApi() const noexcept {
        return lua_register_func != nullptr;
    }

    bool HasLuaStackApi() const noexcept {
        return lua_value_present != nullptr && lua_stack_pop != nullptr;
    }

    bool HasLuaValueApi() const noexcept {
        return HasLuaStackApi() &&
               lua_get_bool != nullptr && lua_get_int != nullptr &&
               lua_get_uint != nullptr && lua_get_float != nullptr &&
               lua_get_double != nullptr && lua_get_cstr != nullptr &&
               lua_put_bool != nullptr && lua_put_int != nullptr &&
               lua_put_uint != nullptr && lua_put_float != nullptr &&
               lua_put_double != nullptr && lua_put_cstr != nullptr &&
               lua_put_tmstring != nullptr;
    }
};

// Resolves all shared TMRtl.dll ABI exports from a loaded TMRtl.dll module handle.
// Fails closed (returns zeroed TmRtlApi) when tmrtl_module is null or missing exports.
TmRtlApi ResolveTmRtlApi(HMODULE tmrtl_module) noexcept;

// Safely reads a com::tmstring view (returns empty when null, rep is null, or length == 0).
std::string_view ReadTmString(const TmString* str) noexcept;

// Decrements the com::tmstring refcount, deallocates non-nilrep storage when refcount hits 0,
// and nulls str.rep. Safe no-op when str.rep is null or string release API is incomplete.
void ReleaseTmString(const TmRtlApi& api, TmString& str) noexcept;

// Safely reads a TMFileName view (returns empty when fn is null).
std::string_view ReadTmFileName(const TMFileName* fn) noexcept;

// RAII owner for a VC++ 7.1 com::tmstring allocated through TMRtl.dll's own allocator.
// Copies the release pointers by value so it remains safe even if constructed from a temporary TmRtlApi.
class ScopedTmString {
public:
    ScopedTmString(const TmRtlApi& api, std::string_view text);
    ~ScopedTmString() noexcept;

    ScopedTmString(const ScopedTmString&) = delete;
    ScopedTmString& operator=(const ScopedTmString&) = delete;

    const TmString* Ptr() const noexcept { return &str_; }
    TmString* MutablePtr() noexcept { return &str_; }
    std::string_view View() const noexcept { return ReadTmString(&str_); }
    bool Valid() const noexcept { return str_.rep != nullptr; }
    explicit operator bool() const noexcept { return Valid(); }

private:
    TmStringRepository* nilrep_ = nullptr;
    void* m_alloc_ = nullptr;
    TmStringDeallocateFn deallocate_ = nullptr;
    TmString str_{nullptr};
};

// Sets an integer engine CVar by name through TMRtl's Blackboard only if already declared
// (rtl::TMBBVar::m_pMaster at +0x10 is non-null). Returns true if updated.
bool SetEngineIntCVar(const TmRtlApi& api, std::string_view name, int32_t value);

// Sets a float engine CVar by name through TMRtl's Blackboard only if already declared
// (rtl::TMBBVar::m_pMaster at +0x10 is non-null). Returns true if updated.
bool SetEngineFloatCVar(const TmRtlApi& api, std::string_view name, float value);

} // namespace bw
