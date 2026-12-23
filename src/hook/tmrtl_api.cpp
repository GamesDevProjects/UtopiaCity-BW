#include "hook/tmrtl_api.h"

#include <algorithm>
#include <cstring>

namespace bw {

namespace {

void ReleaseTmStringParts(TmStringRepository* nilrep,
                          void* m_alloc,
                          TmStringDeallocateFn deallocate,
                          TmString& str) noexcept {
    if (str.rep == nullptr || nilrep == nullptr || m_alloc == nullptr || deallocate == nullptr) {
        return;
    }
    const int32_t remaining = --str.rep->ref_count;
    if (remaining == 0 && str.rep != nilrep) {
        deallocate(m_alloc,
                   reinterpret_cast<char*>(str.rep),
                   str.rep->capacity + kTmStringRepositoryHeaderSize);
    }
    str.rep = nullptr;
}

} // namespace

void TMFileName::Assign(std::string_view input) noexcept {
    char normalized[kTmFileNameCapacity]{};
    const size_t max_chars = kTmFileNameCapacity - 1u;
    const size_t limit = std::min<size_t>(input.size(), max_chars);
    for (size_t i = 0; i < limit; ++i) {
        const char ch = input[i];
        if (ch == '\0') {
            break;
        }
        normalized[i] = (ch == '\\') ? '/' : ch;
    }
    normalized[max_chars] = '\0';
    std::memcpy(path, normalized, sizeof(path));
}

std::string_view TMFileName::View() const noexcept {
    const void* nul = std::memchr(path, '\0', sizeof(path));
    const size_t len = (nul != nullptr)
                           ? static_cast<size_t>(static_cast<const char*>(nul) - path)
                           : sizeof(path);
    return std::string_view(path, len);
}

TmRtlApi ResolveTmRtlApi(HMODULE tmrtl_module) noexcept {
    TmRtlApi api{};
    if (tmrtl_module == nullptr) {
        return api;
    }

    api.nilrep = reinterpret_cast<TmStringRepository*>(
        GetProcAddress(tmrtl_module, kExportTmStringNilrep));
    api.m_alloc = reinterpret_cast<void*>(
        GetProcAddress(tmrtl_module, kExportTmStringAlloc));
    api.replace = reinterpret_cast<TmStringReplaceFn>(
        GetProcAddress(tmrtl_module, kExportTmStringReplace));
    api.deallocate = reinterpret_cast<TmStringDeallocateFn>(
        GetProcAddress(tmrtl_module, kExportTmStringDeallocate));

    api.bbvar_ctor = reinterpret_cast<TmBBVarCtorNameFn>(
        GetProcAddress(tmrtl_module, kExportTmBBVarCtorName));
    api.bbvar_dtor = reinterpret_cast<TmBBVarDtorFn>(
        GetProcAddress(tmrtl_module, kExportTmBBVarDtor));
    api.bbvar_set_int = reinterpret_cast<TmBBVarSetIntFn>(
        GetProcAddress(tmrtl_module, kExportTmBBVarSetInt));
    api.bbvar_set_float = reinterpret_cast<TmBBVarSetFloatFn>(
        GetProcAddress(tmrtl_module, kExportTmBBVarSetFloat));

    api.sys_get_time = reinterpret_cast<SysGetTimeFn>(
        GetProcAddress(tmrtl_module, kExportSysGetTime));
    api.sys_sleep = reinterpret_cast<SysSleepFn>(
        GetProcAddress(tmrtl_module, kExportSysSleep));
    api.app_data_get_instance = reinterpret_cast<AppDataGetInstanceFn>(
        GetProcAddress(tmrtl_module, kExportAppDataGetInstance));
    api.app_data_quit = reinterpret_cast<AppDataQuitFn>(
        GetProcAddress(tmrtl_module, kExportAppDataQuit));
    api.app_data_is_quit_signaled = reinterpret_cast<AppDataIsQuitSignaledFn>(
        GetProcAddress(tmrtl_module, kExportAppDataIsQuitSignaled));

    api.lua_register_func = reinterpret_cast<LuaRegisterFuncFn>(
        GetProcAddress(tmrtl_module, kExportLuaRegisterFunc));
    api.lua_register_member_func = reinterpret_cast<LuaRegisterMemberFuncFn>(
        GetProcAddress(tmrtl_module, kExportLuaRegisterMemberFunc));
    api.lua_value_present = reinterpret_cast<LuaValuePresentFn>(
        GetProcAddress(tmrtl_module, kExportLuaValuePresent));
    api.lua_stack_pop = reinterpret_cast<LuaStackPopFn>(
        GetProcAddress(tmrtl_module, kExportLuaStackPop));
    api.lua_get_bool = reinterpret_cast<LuaGetBoolFn>(
        GetProcAddress(tmrtl_module, kExportLuaGetBool));
    api.lua_get_int = reinterpret_cast<LuaGetIntFn>(
        GetProcAddress(tmrtl_module, kExportLuaGetInt));
    api.lua_get_uint = reinterpret_cast<LuaGetUIntFn>(
        GetProcAddress(tmrtl_module, kExportLuaGetUInt));
    api.lua_get_float = reinterpret_cast<LuaGetFloatFn>(
        GetProcAddress(tmrtl_module, kExportLuaGetFloat));
    api.lua_get_double = reinterpret_cast<LuaGetDoubleFn>(
        GetProcAddress(tmrtl_module, kExportLuaGetDouble));
    api.lua_get_cstr = reinterpret_cast<LuaGetCStrFn>(
        GetProcAddress(tmrtl_module, kExportLuaGetCStr));
    api.lua_put_bool = reinterpret_cast<LuaPutBoolFn>(
        GetProcAddress(tmrtl_module, kExportLuaPutBool));
    api.lua_put_int = reinterpret_cast<LuaPutIntFn>(
        GetProcAddress(tmrtl_module, kExportLuaPutInt));
    api.lua_put_uint = reinterpret_cast<LuaPutUIntFn>(
        GetProcAddress(tmrtl_module, kExportLuaPutUInt));
    api.lua_put_float = reinterpret_cast<LuaPutFloatFn>(
        GetProcAddress(tmrtl_module, kExportLuaPutFloat));
    api.lua_put_double = reinterpret_cast<LuaPutDoubleFn>(
        GetProcAddress(tmrtl_module, kExportLuaPutDouble));
    api.lua_put_cstr = reinterpret_cast<LuaPutCStrFn>(
        GetProcAddress(tmrtl_module, kExportLuaPutCStr));
    api.lua_put_tmstring = reinterpret_cast<LuaPutTmStringFn>(
        GetProcAddress(tmrtl_module, kExportLuaPutTmString));

    return api;
}

std::string_view ReadTmString(const TmString* str) noexcept {
    if (str == nullptr || str->rep == nullptr || str->rep->length == 0u) {
        return {};
    }
    return std::string_view(str->rep->data, str->rep->length);
}

void ReleaseTmString(const TmRtlApi& api, TmString& str) noexcept {
    ReleaseTmStringParts(api.nilrep, api.m_alloc, api.deallocate, str);
}

std::string_view ReadTmFileName(const TMFileName* fn) noexcept {
    if (fn == nullptr) {
        return {};
    }
    return fn->View();
}

ScopedTmString::ScopedTmString(const TmRtlApi& api, std::string_view text) {
    if (!api.HasStringApi()) {
        return;
    }
    nilrep_ = api.nilrep;
    m_alloc_ = api.m_alloc;
    deallocate_ = api.deallocate;

    ++nilrep_->ref_count;
    str_.rep = nilrep_;
    if (!text.empty()) {
        api.replace(&str_, 0u, 0xFFFFFFFFu, text.data(), static_cast<uint32_t>(text.size()));
    }
}

ScopedTmString::~ScopedTmString() noexcept {
    ReleaseTmStringParts(nilrep_, m_alloc_, deallocate_, str_);
}

bool SetEngineIntCVar(const TmRtlApi& api, std::string_view name, int32_t value) {
    if (!api.HasCVarIntApi()) {
        return false;
    }
    ScopedTmString tm_name(api, name);
    if (!tm_name.Valid()) {
        return false;
    }

    alignas(8) uint8_t var_storage[kTmBBVarStorageBytes]{};
    api.bbvar_ctor(var_storage, tm_name.Ptr());
    const void* master = *reinterpret_cast<void* const*>(var_storage + kTmBBVarMasterOffset);
    bool updated = false;
    if (master != nullptr) {
        api.bbvar_set_int(var_storage, static_cast<int>(value));
        updated = true;
    }
    api.bbvar_dtor(var_storage);
    return updated;
}

bool SetEngineFloatCVar(const TmRtlApi& api, std::string_view name, float value) {
    if (!api.HasCVarFloatApi()) {
        return false;
    }
    ScopedTmString tm_name(api, name);
    if (!tm_name.Valid()) {
        return false;
    }

    alignas(8) uint8_t var_storage[kTmBBVarStorageBytes]{};
    api.bbvar_ctor(var_storage, tm_name.Ptr());
    const void* master = *reinterpret_cast<void* const*>(var_storage + kTmBBVarMasterOffset);
    bool updated = false;
    if (master != nullptr) {
        api.bbvar_set_float(var_storage, value);
        updated = true;
    }
    api.bbvar_dtor(var_storage);
    return updated;
}

} // namespace bw
