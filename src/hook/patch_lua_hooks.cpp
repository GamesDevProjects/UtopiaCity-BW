#include "hook/patch_lua_hooks.h"

#include "common/bw_aob.h"
#include "common/bw_logger.h"
#include "common/bw_signatures.h"
#include "hook/patch_vfs_profile.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace bw {

namespace {

constexpr size_t kMaxLuaHookFileBytes = 4u * 1024u * 1024u; // 4 MiB safety cap

struct RegisteredBwFunc {
    std::string name;
    LuaCFunction fn = nullptr;
};

struct LuaHooksState {
    std::atomic<bool> active{false};
    LaunchMode mode = LaunchMode::Edition;
    std::filesystem::path game_root;
    TmRtlApi rtl{};
    LuaRuntimePrimitives prims{};
    void* orig_lua_execute_file = nullptr;
};

LuaHooksState g_lua_hooks{};
std::mutex g_bw_func_mutex;
std::vector<RegisteredBwFunc> g_bw_funcs;
std::atomic<size_t> g_bw_func_count{0};

// Protects companion hook execution from infinite recursion if a hook itself invokes
// include_script / load_script, while still allowing nested stock include_script calls
// during original script execution to receive their own companion hooks.
thread_local bool g_in_lua_hook_dispatch = false;

struct ScopedThreadFlag {
    bool& flag;
    explicit ScopedThreadFlag(bool& f) noexcept : flag(f) { flag = true; }
    ~ScopedThreadFlag() noexcept { flag = false; }
    ScopedThreadFlag(const ScopedThreadFlag&) = delete;
    ScopedThreadFlag& operator=(const ScopedThreadFlag&) = delete;
};

char ToLowerAscii(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

bool IsAsciiIdentChar(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '_';
}

bool IsAsciiWhitespace(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool ReadFileToStringBounded(const std::filesystem::path& path,
                             size_t max_bytes,
                             std::string& out_data,
                             std::string& out_error) {
    out_data.clear();
    out_error.clear();

    std::error_code ec;
    const uintmax_t size = std::filesystem::file_size(path, ec);
    if (ec) {
        out_error = "failed to stat file";
        return false;
    }
    if (size > static_cast<uintmax_t>(max_bytes)) {
        out_error = "file exceeds maximum hook script size limit";
        return false;
    }

    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        out_error = "failed to open file for reading";
        return false;
    }

    out_data.resize(static_cast<size_t>(size));
    if (size > 0u) {
        in.read(out_data.data(), static_cast<std::streamsize>(size));
        if (!in) {
            out_data.clear();
            out_error = "failed while reading file contents";
            return false;
        }
    }
    return true;
}

template <typename FnPtr>
bool ResolveUniqueSignature(HMODULE module, const HookSignature& sig, FnPtr& out_fn) {
    out_fn = nullptr;
    const auto pat = AoBPattern::Parse(sig.pattern);
    if (!pat.has_value()) {
        Logger::Logf(LogLevel::Error, "lua", "Invalid AoB signature '%s'", sig.name);
        return false;
    }
    const auto addr = FindUniqueInModule(module, *pat);
    if (!addr.has_value()) {
        Logger::Logf(LogLevel::Error, "lua",
                     "Signature '%s' failed unique match in %s", sig.name, sig.module_name);
        return false;
    }
    out_fn = reinterpret_cast<FnPtr>(*addr);
    return true;
}

// Exact Win32 x86 caller for TMRtl.dll::lua_execute_file_internal:
//   ECX = file_manager, [ESP+4] = L, [ESP+8] = fn, caller cleans 8 bytes, returns AL.
__declspec(naked) uint8_t __cdecl InvokeOrigLuaExecuteFileNaked(void* /*target_fn*/,
                                                                void* /*file_manager*/,
                                                                LuaState* /*L*/,
                                                                const TMFileName* /*fn*/) noexcept {
    __asm {
        mov eax, dword ptr [esp + 4]
        mov ecx, dword ptr [esp + 8]
        push dword ptr [esp + 16]
        push dword ptr [esp + 16]
        call eax
        add esp, 8
        movzx eax, al
        ret
    }
}

void RunDiskLuaHook(LuaState* L, const LuaHookCandidate& candidate) {
    if (L == nullptr || !g_lua_hooks.prims.IsReady()) {
        return;
    }

    std::string source;
    std::string io_err;
    if (!ReadFileToStringBounded(candidate.disk_path, kMaxLuaHookFileBytes, source, io_err)) {
        Logger::Logf(LogLevel::Error, "lua",
                     "Failed to read Lua hook '%s': %s",
                     candidate.chunk_name.c_str(), io_err.c_str());
        return;
    }

    std::string lua_err;
    if (ExecuteLuaChunkSafe(g_lua_hooks.prims, L, source, candidate.chunk_name, lua_err)) {
        Logger::Logf(LogLevel::Info, "lua",
                     "Executed post-load Lua hook: %s", candidate.chunk_name.c_str());
    } else {
        Logger::Logf(LogLevel::Error, "lua",
                     "Lua hook error in %s: %s",
                     candidate.chunk_name.c_str(), lua_err.c_str());
    }
}

uint8_t __cdecl DetourLuaExecuteFileImpl(void* file_manager,
                                         LuaState* L,
                                         const TMFileName* fn) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    void* const orig_fn = g_lua_hooks.orig_lua_execute_file;
    if (!g_lua_hooks.active.load(std::memory_order_acquire) || orig_fn == nullptr) {
        return InvokeLuaExecuteFileInternalAbi(orig_fn, file_manager, L, fn) ? 1u : 0u;
    }

    const bool ok = DispatchLuaExecuteFileWithHooks(
        file_manager,
        L,
        fn,
        [](LuaState* state) {
            if (state != nullptr &&
                g_bw_func_count.load(std::memory_order_acquire) > 0u &&
                g_lua_hooks.rtl.HasLuaRegistrationApi()) {
                BindRegisteredBwLuaFunctionsToState(g_lua_hooks.rtl, state);
            }
        },
        [orig_fn](void* fm, LuaState* state, const TMFileName* file_name) -> bool {
            return InvokeLuaExecuteFileInternalAbi(orig_fn, fm, state, file_name);
        },
        [](std::string_view raw_path) -> std::vector<LuaHookCandidate> {
            return ResolveLuaHookCandidates(g_lua_hooks.game_root, raw_path, g_lua_hooks.mode,
                                            /*check_disk_exists=*/true);
        },
        [](LuaState* state, const LuaHookCandidate& candidate) {
            RunDiskLuaHook(state, candidate);
        });

    return ok ? 1u : 0u;
}

// Naked detour matching TMRtl.dll::lua_execute_file_internal's exact calling convention:
//   ECX = TMFileManager*, [ESP+4] = lua_State*, [ESP+8] = const TMFileName*, plain `ret`
//   (callers execute `add esp, 8` and inspect `al`).
__declspec(naked) void DetourLuaExecuteFileNaked() {
    __asm {
        push dword ptr [esp + 8]
        push dword ptr [esp + 8]
        push ecx
        call DetourLuaExecuteFileImpl
        add esp, 12
        ret
    }
}

bool InstallLuaHooksOnTmRtl(HMODULE tmrtl, const PatchContext& ctx) {
    g_lua_hooks.active.store(false, std::memory_order_release);
    g_lua_hooks.mode = ctx.settings.mode;
    g_lua_hooks.game_root = ctx.game_root;
    g_lua_hooks.rtl = ResolveTmRtlApi(tmrtl);
    g_lua_hooks.prims = LuaRuntimePrimitives{};
    g_lua_hooks.orig_lua_execute_file = nullptr;

    if (!g_lua_hooks.rtl.HasLuaRegistrationApi() ||
        !g_lua_hooks.rtl.HasLuaStackApi() ||
        !g_lua_hooks.rtl.HasLuaValueApi()) {
        Logger::Log(LogLevel::Error, "lua",
                    "Failed to resolve required TMRtl.dll Lua registration/value exports");
        return false;
    }

    LuaRuntimePrimitives prims{};
    prims.stack_pop = g_lua_hooks.rtl.lua_stack_pop;
    const bool ok_prims =
        ResolveUniqueSignature(tmrtl, kSigLuaGetTop, prims.gettop) &&
        ResolveUniqueSignature(tmrtl, kSigLuaType, prims.type) &&
        ResolveUniqueSignature(tmrtl, kSigLuaToString, prims.tostring) &&
        ResolveUniqueSignature(tmrtl, kSigLuaLoadBuffer, prims.loadbuffer) &&
        ResolveUniqueSignature(tmrtl, kSigLuaPCall, prims.pcall);
    if (!ok_prims || !prims.IsReady()) {
        Logger::Log(LogLevel::Error, "lua",
                    "Failed to resolve TMRtl.dll Lua 5.0 non-throwing pcall primitives");
        return false;
    }
    g_lua_hooks.prims = prims;
    g_lua_hooks.rtl.lua_gettop = prims.gettop;

    const bool ok_hook = ctx.hooks->CreateSignatureHook(
        tmrtl,
        kSigLuaExecuteFileInternal,
        reinterpret_cast<void*>(&DetourLuaExecuteFileNaked),
        &g_lua_hooks.orig_lua_execute_file);
    if (!ok_hook) {
        Logger::Log(LogLevel::Error, "lua",
                    "Failed to hook TMRtl.dll lua_execute_file_internal");
        return false;
    }

    g_lua_hooks.active.store(true, std::memory_order_release);
    const std::string_view mode_str = ToString(ctx.settings.mode);
    Logger::Logf(LogLevel::Info, "lua",
                 "Stage 2 Lua hook bridge active (mode=%.*s)",
                 static_cast<int>(mode_str.size()), mode_str.data());
    return true;
}

void UnloadLuaHooksOnTmRtl(HMODULE /*tmrtl*/) {
    g_lua_hooks.active.store(false, std::memory_order_release);
    g_lua_hooks.rtl = TmRtlApi{};
    g_lua_hooks.prims = LuaRuntimePrimitives{};
    g_lua_hooks.orig_lua_execute_file = nullptr;
    g_lua_hooks.game_root.clear();
}

} // namespace

std::optional<std::string> NormalizeLuaHookRelativePath(std::string_view raw_path) {
    if (raw_path.empty()) {
        return std::nullopt;
    }

    // Reject embedded NUL or ASCII control characters before any trimming/normalization.
    for (char c : raw_path) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (uc < 0x20u || uc == 0x7Fu) {
            return std::nullopt;
        }
    }

    while (!raw_path.empty() && IsAsciiWhitespace(raw_path.front())) {
        raw_path.remove_prefix(1);
    }
    while (!raw_path.empty() && IsAsciiWhitespace(raw_path.back())) {
        raw_path.remove_suffix(1);
    }
    if (raw_path.empty()) {
        return std::nullopt;
    }

    // Reject absolute/rooted paths, UNC paths, drive-letter / ADS colons, and "$/" direct paths.
    if (raw_path.front() == '/' || raw_path.front() == '\\') {
        return std::nullopt;
    }
    if (raw_path.back() == '/' || raw_path.back() == '\\') {
        return std::nullopt;
    }
    if (raw_path.find(':') != std::string_view::npos) {
        return std::nullopt;
    }
    if (raw_path.size() >= 2u && raw_path[0] == '$' &&
        (raw_path[1] == '/' || raw_path[1] == '\\')) {
        return std::nullopt;
    }

    std::vector<std::string> segments;
    size_t pos = 0;
    while (pos < raw_path.size()) {
        size_t end = pos;
        while (end < raw_path.size() && raw_path[end] != '/' && raw_path[end] != '\\') {
            ++end;
        }
        const std::string_view seg = raw_path.substr(pos, end - pos);
        pos = (end < raw_path.size()) ? (end + 1u) : raw_path.size();

        if (seg.empty() || seg == ".") {
            continue;
        }
        if (seg == "..") {
            return std::nullopt;
        }

        std::string lower_seg;
        lower_seg.reserve(seg.size());
        for (char c : seg) {
            lower_seg.push_back(ToLowerAscii(c));
        }
        segments.push_back(std::move(lower_seg));
    }

    if (segments.empty()) {
        return std::nullopt;
    }

    std::string normalized;
    for (size_t i = 0; i < segments.size(); ++i) {
        if (i > 0u) {
            normalized.push_back('/');
        }
        normalized.append(segments[i]);
    }
    return normalized;
}

std::vector<LuaHookCandidate> ResolveLuaHookCandidates(const std::filesystem::path& game_root,
                                                       std::string_view raw_script_path,
                                                       LaunchMode mode,
                                                       bool check_disk_exists) {
    std::vector<LuaHookCandidate> out;
    if (game_root.empty()) {
        return out;
    }

    const auto norm = NormalizeLuaHookRelativePath(raw_script_path);
    if (!norm.has_value()) {
        return out;
    }

    const std::filesystem::path rel_fs(*norm);
    auto append_layer = [&](BridgeLayer layer, std::string_view folder_name) {
        std::filesystem::path disk_path =
            game_root / std::filesystem::path(folder_name) / "lua_hooks" / rel_fs;
        if (check_disk_exists) {
            std::error_code ec;
            if (!std::filesystem::is_regular_file(disk_path, ec) || ec) {
                return;
            }
        }
        std::string chunk_name;
        chunk_name.reserve(1u + folder_name.size() + 11u + norm->size());
        chunk_name.push_back('@');
        chunk_name.append(folder_name);
        chunk_name.append("/lua_hooks/");
        chunk_name.append(*norm);
        out.push_back(LuaHookCandidate{layer, std::move(disk_path), std::move(chunk_name)});
    };

    // Strict execution order (last-wins monkey-patching): Original first, then Edition on top.
    append_layer(BridgeLayer::Original, kOverlayFolderOriginal);
    if (mode == LaunchMode::Edition) {
        append_layer(BridgeLayer::Edition, kOverlayFolderEdition);
    }
    return out;
}

bool ExecuteLuaChunkSafe(const LuaRuntimePrimitives& prims,
                         LuaState* L,
                         std::string_view source,
                         std::string_view chunk_name,
                         std::string& out_error) {
    out_error.clear();
    if (L == nullptr || !prims.IsReady()) {
        out_error = "Lua runtime primitives or lua_State unavailable";
        return false;
    }

    // Strip UTF-8 BOM so Lua 5.0 parser accepts UTF-8 files saved with BOM.
    if (source.size() >= 3u &&
        static_cast<unsigned char>(source[0]) == 0xEFu &&
        static_cast<unsigned char>(source[1]) == 0xBBu &&
        static_cast<unsigned char>(source[2]) == 0xBFu) {
        source.remove_prefix(3u);
    }

    const std::string chunk_name_owned(chunk_name.empty() ? "@bw_lua_hook" : chunk_name);
    const int saved_top = prims.gettop(L);

    auto pop_to_saved = [&]() {
        const int now_top = prims.gettop(L);
        if (now_top > saved_top) {
            prims.stack_pop(L, now_top - saved_top);
        }
    };

    auto capture_top_error = [&](const char* stage, int status) {
        const char* msg = nullptr;
        if (prims.gettop(L) > saved_top) {
            msg = prims.tostring(L, -1);
        }
        out_error = std::string(stage) + " failed (rc=" + std::to_string(status) + "): " +
                    (msg != nullptr ? msg : "<non-string error>");
        pop_to_saved();
    };

    const char* data_ptr = source.empty() ? "" : source.data();
    const int load_rc = prims.loadbuffer(L, data_ptr, source.size(), chunk_name_owned.c_str());
    if (load_rc != 0) {
        capture_top_error("luaL_loadbuffer", load_rc);
        return false;
    }

    const int call_rc = prims.pcall(L, 0, 0, 0);
    if (call_rc != 0) {
        capture_top_error("lua_pcall", call_rc);
        return false;
    }

    pop_to_saved();
    return true;
}

bool DispatchLuaExecuteFileWithHooks(
    void* file_manager,
    LuaState* L,
    const TMFileName* fn,
    const std::function<void(LuaState*)>& bind_bw_functions,
    const std::function<bool(void*, LuaState*, const TMFileName*)>& call_original,
    const std::function<std::vector<LuaHookCandidate>(std::string_view)>& resolve_hooks,
    const std::function<void(LuaState*, const LuaHookCandidate&)>& run_hook) {
    if (L != nullptr && bind_bw_functions) {
        bind_bw_functions(L);
    }

    const bool orig_ok = call_original ? call_original(file_manager, L, fn) : false;
    if (!orig_ok || L == nullptr || fn == nullptr || g_in_lua_hook_dispatch) {
        return orig_ok;
    }

    const std::string_view raw_path = ReadTmFileName(fn);
    if (raw_path.empty() || !resolve_hooks || !run_hook) {
        return orig_ok;
    }

    const std::vector<LuaHookCandidate> hooks = resolve_hooks(raw_path);
    if (hooks.empty()) {
        return orig_ok;
    }

    ScopedThreadFlag guard(g_in_lua_hook_dispatch);
    for (const auto& candidate : hooks) {
        run_hook(L, candidate);
    }
    return orig_ok;
}

bool InvokeLuaExecuteFileInternalAbi(void* target_fn,
                                     void* file_manager,
                                     LuaState* L,
                                     const TMFileName* fn) noexcept {
    if (target_fn == nullptr) {
        return false;
    }
    return InvokeOrigLuaExecuteFileNaked(target_fn, file_manager, L, fn) != 0u;
}

bool IsValidBwLuaFunctionName(std::string_view name) noexcept {
    if (name.size() < 4u || name.substr(0, 3u) != "BW_") {
        return false;
    }
    for (char c : name) {
        if (!IsAsciiIdentChar(c)) {
            return false;
        }
    }
    return true;
}

bool RegisterBwLuaFunction(std::string_view name, LuaCFunction fn) {
    if (!IsValidBwLuaFunctionName(name) || fn == nullptr) {
        return false;
    }
    std::lock_guard<std::mutex> lock(g_bw_func_mutex);
    for (auto& entry : g_bw_funcs) {
        if (entry.name == name) {
            entry.fn = fn;
            return true;
        }
    }
    g_bw_funcs.push_back(RegisteredBwFunc{std::string(name), fn});
    g_bw_func_count.store(g_bw_funcs.size(), std::memory_order_release);
    return true;
}

bool UnregisterBwLuaFunction(std::string_view name) {
    std::lock_guard<std::mutex> lock(g_bw_func_mutex);
    const auto it = std::find_if(g_bw_funcs.begin(), g_bw_funcs.end(),
                                 [&](const RegisteredBwFunc& e) { return e.name == name; });
    if (it == g_bw_funcs.end()) {
        return false;
    }
    g_bw_funcs.erase(it);
    g_bw_func_count.store(g_bw_funcs.size(), std::memory_order_release);
    return true;
}

void ClearBwLuaFunctions() {
    std::lock_guard<std::mutex> lock(g_bw_func_mutex);
    g_bw_funcs.clear();
    g_bw_func_count.store(0u, std::memory_order_release);
}

size_t GetRegisteredBwLuaFunctionCount() {
    return g_bw_func_count.load(std::memory_order_acquire);
}

size_t BindRegisteredBwLuaFunctions(const TmRtlApi& rtl, void* script_machine) {
    if (script_machine == nullptr || !rtl.HasLuaRegistrationApi()) {
        return 0u;
    }

    std::vector<RegisteredBwFunc> snapshot;
    {
        std::lock_guard<std::mutex> lock(g_bw_func_mutex);
        snapshot = g_bw_funcs;
    }

    size_t bound = 0u;
    for (const auto& entry : snapshot) {
        if (entry.fn != nullptr) {
            rtl.lua_register_func(script_machine, entry.name.c_str(), entry.fn);
            ++bound;
        }
    }
    return bound;
}

size_t BindRegisteredBwLuaFunctionsToState(const TmRtlApi& rtl, LuaState* L) {
    if (L == nullptr) {
        return 0u;
    }
    LuaScriptMachineView view{L, nullptr};
    return BindRegisteredBwLuaFunctions(rtl, &view);
}

TmRtlApi GetActiveLuaTmRtlApi() noexcept {
    if (!g_lua_hooks.active.load(std::memory_order_acquire)) {
        return TmRtlApi{};
    }
    return g_lua_hooks.rtl;
}

int GetActiveLuaStackTop(LuaState* L) noexcept {
    if (L == nullptr || !g_lua_hooks.active.load(std::memory_order_acquire) ||
        g_lua_hooks.prims.gettop == nullptr) {
        return -1;
    }
    return g_lua_hooks.prims.gettop(L);
}

bool LuaHasArg(const TmRtlApi& rtl, LuaState* L, int index, int top_or_neg1) noexcept {
    if (L == nullptr || index < 1 || !rtl.HasLuaStackApi()) {
        return false;
    }
    int effective_top = top_or_neg1;
    if (effective_top < 0) {
        if (rtl.lua_gettop != nullptr) {
            effective_top = rtl.lua_gettop(L);
        } else {
            effective_top = GetActiveLuaStackTop(L);
        }
    }
    if (effective_top < 0 || index > effective_top) {
        return false;
    }
    return rtl.lua_value_present(L, index);
}

bool LuaTryGetBool(const TmRtlApi& rtl, LuaState* L, int index, bool& out, int top_or_neg1) noexcept {
    if (rtl.lua_get_bool == nullptr || !LuaHasArg(rtl, L, index, top_or_neg1)) {
        return false;
    }
    out = rtl.lua_get_bool(L, index);
    return true;
}

bool LuaTryGetInt(const TmRtlApi& rtl, LuaState* L, int index, int32_t& out, int top_or_neg1) noexcept {
    if (rtl.lua_get_int == nullptr || !LuaHasArg(rtl, L, index, top_or_neg1)) {
        return false;
    }
    out = static_cast<int32_t>(rtl.lua_get_int(L, index));
    return true;
}

bool LuaTryGetUInt(const TmRtlApi& rtl, LuaState* L, int index, uint32_t& out, int top_or_neg1) noexcept {
    if (rtl.lua_get_uint == nullptr || !LuaHasArg(rtl, L, index, top_or_neg1)) {
        return false;
    }
    out = static_cast<uint32_t>(rtl.lua_get_uint(L, index));
    return true;
}

bool LuaTryGetFloat(const TmRtlApi& rtl, LuaState* L, int index, float& out, int top_or_neg1) noexcept {
    if (rtl.lua_get_float == nullptr || !LuaHasArg(rtl, L, index, top_or_neg1)) {
        return false;
    }
    out = rtl.lua_get_float(L, index);
    return true;
}

bool LuaTryGetDouble(const TmRtlApi& rtl, LuaState* L, int index, double& out, int top_or_neg1) noexcept {
    if (rtl.lua_get_double == nullptr || !LuaHasArg(rtl, L, index, top_or_neg1)) {
        return false;
    }
    out = rtl.lua_get_double(L, index);
    return true;
}

bool LuaTryGetString(const TmRtlApi& rtl, LuaState* L, int index, std::string_view& out, int top_or_neg1) noexcept {
    if (rtl.lua_get_cstr == nullptr || !LuaHasArg(rtl, L, index, top_or_neg1)) {
        return false;
    }
    const char* s = rtl.lua_get_cstr(L, index);
    if (s == nullptr) {
        return false;
    }
    out = std::string_view(s);
    return true;
}

int LuaPushBool(const TmRtlApi& rtl, LuaState* L, bool value) noexcept {
    if (L == nullptr || rtl.lua_put_bool == nullptr) {
        return 0;
    }
    return rtl.lua_put_bool(L, value);
}

int LuaPushInt(const TmRtlApi& rtl, LuaState* L, int32_t value) noexcept {
    if (L == nullptr || rtl.lua_put_int == nullptr) {
        return 0;
    }
    return rtl.lua_put_int(L, static_cast<int>(value));
}

int LuaPushUInt(const TmRtlApi& rtl, LuaState* L, uint32_t value) noexcept {
    if (L == nullptr || rtl.lua_put_uint == nullptr) {
        return 0;
    }
    return rtl.lua_put_uint(L, static_cast<unsigned int>(value));
}

int LuaPushFloat(const TmRtlApi& rtl, LuaState* L, float value) noexcept {
    if (L == nullptr || rtl.lua_put_float == nullptr) {
        return 0;
    }
    return rtl.lua_put_float(L, value);
}

int LuaPushDouble(const TmRtlApi& rtl, LuaState* L, double value) noexcept {
    if (L == nullptr || rtl.lua_put_double == nullptr) {
        return 0;
    }
    return rtl.lua_put_double(L, value);
}

int LuaPushString(const TmRtlApi& rtl, LuaState* L, const char* value) noexcept {
    if (L == nullptr || rtl.lua_put_cstr == nullptr) {
        return 0;
    }
    return rtl.lua_put_cstr(L, value != nullptr ? value : "");
}

int LuaPushTmString(const TmRtlApi& rtl, LuaState* L, std::string_view value) {
    if (L == nullptr || rtl.lua_put_tmstring == nullptr || !rtl.HasStringApi()) {
        return 0;
    }
    ScopedTmString tm_str(rtl, value);
    if (!tm_str.Valid()) {
        return 0;
    }
    return rtl.lua_put_tmstring(L, tm_str.Ptr());
}

void LuaPop(const TmRtlApi& rtl, LuaState* L, int count) noexcept {
    if (L == nullptr || count <= 0 || rtl.lua_stack_pop == nullptr) {
        return;
    }
    rtl.lua_stack_pop(L, count);
}

bool RegisterLuaHooksPatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
        "lua_hooks",
        "TMRtl.dll",
        &InstallLuaHooksOnTmRtl,
        &UnloadLuaHooksOnTmRtl,
        /*required=*/true);
}

} // namespace bw
