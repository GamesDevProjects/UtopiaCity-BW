#pragma once

#include "common/bw_settings.h"
#include "hook/hook_manager.h"
#include "hook/tmrtl_api.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace bw {

// Overlay layer identifier shared by Stage 2 Lua & data bridge modules.
enum class BridgeLayer {
    Original,
    Edition
};

// Companion post-load Lua hook candidate resolved from disk.
struct LuaHookCandidate {
    BridgeLayer layer = BridgeLayer::Original;
    std::filesystem::path disk_path;
    std::string chunk_name; // e.g. "@bw_data_original/lua_hooks/lua/player_hooks.lua"
};

// Non-throwing Lua 5.0 C API primitives resolved inside TMRtl.dll via 1:1 EN+RU AoBs
// paired with exported lua::StackPop (LuaGetTopFn is declared in tmrtl_api.h).
using LuaTypeFn = int(__cdecl*)(LuaState* L, int index);
using LuaToStringFn = const char*(__cdecl*)(LuaState* L, int index);
using LuaLoadBufferFn = int(__cdecl*)(LuaState* L,
                                      const char* buff,
                                      size_t size,
                                      const char* name);
using LuaPCallFn = int(__cdecl*)(LuaState* L, int nargs, int nresults, int errfunc);

struct LuaRuntimePrimitives {
    LuaGetTopFn gettop = nullptr;
    LuaTypeFn type = nullptr;
    LuaToStringFn tostring = nullptr;
    LuaLoadBufferFn loadbuffer = nullptr;
    LuaPCallFn pcall = nullptr;
    LuaStackPopFn stack_pop = nullptr;

    bool IsReady() const noexcept {
        return gettop != nullptr &&
               type != nullptr &&
               tostring != nullptr &&
               loadbuffer != nullptr &&
               pcall != nullptr &&
               stack_pop != nullptr;
    }
};

// Normalizes a retail script path from TMFileName::m_path for lua_hooks/ lookup:
// - Converts backslashes to forward slashes and ASCII uppercase to lowercase
// - Strips redundant "./" and consecutive slashes
// - Rejects empty/whitespace paths, embedded NUL/control bytes, leading '/', drive letters (':'),
//   direct-disk "$/" paths, trailing '/', and any ".." traversal segment.
std::optional<std::string> NormalizeLuaHookRelativePath(std::string_view raw_path);

// Resolves companion post-load Lua hook files for a retail script path in execution order:
//   1. <game_root>/bw_data_original/lua_hooks/<rel_path>           (Original & Edition)
//   2. <game_root>/bw_data_edition/lua_hooks/<rel_path>            (Edition only)
// When check_disk_exists is true, returns only regular files currently present on disk.
std::vector<LuaHookCandidate> ResolveLuaHookCandidates(const std::filesystem::path& game_root,
                                                       std::string_view raw_script_path,
                                                       LaunchMode mode,
                                                       bool check_disk_exists = true);

// Executes a Lua 5.0 source buffer inside `L` using luaL_loadbuffer + lua_pcall without ever
// invoking _ALERT or throwing VC++ 7.1 lua::LuaError exceptions. Strips a leading UTF-8 BOM if
// present, restores the Lua stack height on error or stray return values, and writes diagnostic
// details into `out_error` on failure.
bool ExecuteLuaChunkSafe(const LuaRuntimePrimitives& prims,
                         LuaState* L,
                         std::string_view source,
                         std::string_view chunk_name,
                         std::string& out_error);

// Reusable dispatch helper separating the post-load hook & reentrancy logic from the MinHook
// detour so unit tests can exercise Original vs Edition layering, nested include_script calls,
// reentrancy suppression, and failed-stock short-circuiting deterministically.
bool DispatchLuaExecuteFileWithHooks(
    void* file_manager,
    LuaState* L,
    const TMFileName* fn,
    const std::function<void(LuaState*)>& bind_bw_functions,
    const std::function<bool(void*, LuaState*, const TMFileName*)>& call_original,
    const std::function<std::vector<LuaHookCandidate>(std::string_view)>& resolve_hooks,
    const std::function<void(LuaState*, const LuaHookCandidate&)>& run_hook);

// Invokes a target using TMRtl.dll::lua_execute_file_internal's exact Win32 x86 ABI:
//   ECX = file_manager, [ESP+4] = L, [ESP+8] = fn, returns bool in AL, CALLER cleans 8 bytes.
bool InvokeLuaExecuteFileInternalAbi(void* target_fn,
                                     void* file_manager,
                                     LuaState* L,
                                     const TMFileName* fn) noexcept;

// ---------------------------------------------------------------------------
// Clean C++ BW_* Lua Function Registry & Typed Stack Helper API
// ---------------------------------------------------------------------------

// Returns true iff `name` starts with "BW_", has at least 4 characters, and uses only [A-Za-z0-9_].
bool IsValidBwLuaFunctionName(std::string_view name) noexcept;

// Registers (or updates) a C++ function to be exposed into Lua 5.0 VMs under `name` ("BW_*").
// Thread-safe; may be called before TMRtl.dll loads or at runtime.
bool RegisterBwLuaFunction(std::string_view name, LuaCFunction fn);

// Removes a previously registered BW_* function by name. Returns true if removed.
bool UnregisterBwLuaFunction(std::string_view name);

// Clears all registered BW_* functions (intended for test isolation).
void ClearBwLuaFunctions();

// Returns the number of currently registered BW_* functions.
size_t GetRegisteredBwLuaFunctionCount();

// Binds all currently registered BW_* functions onto an existing lua::ScriptMachine* via
// TMRtl.dll's exported lua::ScriptMachine::RegisterLuaFunc. Returns number of bound functions.
size_t BindRegisteredBwLuaFunctions(const TmRtlApi& rtl, void* script_machine);

// Binds all currently registered BW_* functions directly onto a raw lua_State* by constructing
// a stack LuaScriptMachineView { L, nullptr } matching TMRtl.dll's exact +0x00 m_L layout.
size_t BindRegisteredBwLuaFunctionsToState(const TmRtlApi& rtl, LuaState* L);

// Accessors for the active TMRtl Lua ABI once TMRtl.dll is loaded (zeroed / -1 if inactive).
TmRtlApi GetActiveLuaTmRtlApi() noexcept;
int GetActiveLuaStackTop(LuaState* L) noexcept;

// Safe typed argument readers / return pushers built on TMRtl.dll's exported ValuePresent,
// StackPop, and lua::lua_values<T>::get/put. When `top_or_neg1 < 0`, resolves the actual stack
// height via `rtl.lua_gettop(L)` (or the active patch's lua_gettop) and fails closed if stack
// height cannot be determined, preventing TMRtl::ValuePresent from accepting LUA_TNONE (-1).
bool LuaHasArg(const TmRtlApi& rtl, LuaState* L, int index, int top_or_neg1 = -1) noexcept;
bool LuaTryGetBool(const TmRtlApi& rtl, LuaState* L, int index, bool& out, int top_or_neg1 = -1) noexcept;
bool LuaTryGetInt(const TmRtlApi& rtl, LuaState* L, int index, int32_t& out, int top_or_neg1 = -1) noexcept;
bool LuaTryGetUInt(const TmRtlApi& rtl, LuaState* L, int index, uint32_t& out, int top_or_neg1 = -1) noexcept;
bool LuaTryGetFloat(const TmRtlApi& rtl, LuaState* L, int index, float& out, int top_or_neg1 = -1) noexcept;
bool LuaTryGetDouble(const TmRtlApi& rtl, LuaState* L, int index, double& out, int top_or_neg1 = -1) noexcept;
bool LuaTryGetString(const TmRtlApi& rtl, LuaState* L, int index, std::string_view& out, int top_or_neg1 = -1) noexcept;

int LuaPushBool(const TmRtlApi& rtl, LuaState* L, bool value) noexcept;
int LuaPushInt(const TmRtlApi& rtl, LuaState* L, int32_t value) noexcept;
int LuaPushUInt(const TmRtlApi& rtl, LuaState* L, uint32_t value) noexcept;
int LuaPushFloat(const TmRtlApi& rtl, LuaState* L, float value) noexcept;
int LuaPushDouble(const TmRtlApi& rtl, LuaState* L, double value) noexcept;
int LuaPushString(const TmRtlApi& rtl, LuaState* L, const char* value) noexcept;
int LuaPushTmString(const TmRtlApi& rtl, LuaState* L, std::string_view value);
void LuaPop(const TmRtlApi& rtl, LuaState* L, int count) noexcept;

// Registers the Stage 2 clean-room post-load Lua hook bridge on TMRtl.dll with HookManager.
bool RegisterLuaHooksPatch(HookManager& hooks);

} // namespace bw
