#include "hook/patch_ui_fixes.h"

#include "common/bw_logger.h"
#include "common/bw_signatures.h"

#include <windows.h>

namespace bw {

namespace {

constexpr uint32_t kMaxUiFixLogs = 16u;

UiFixesHookState g_ui_fixes_state{};

char AsciiToLower(char ch) noexcept {
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<char>(ch + ('a' - 'A'));
    }
    return ch;
}

bool IsAsciiSpace(char ch) noexcept {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

bool EqualsAsciiIgnoreCase(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0u; i < a.size(); ++i) {
        if (AsciiToLower(a[i]) != AsciiToLower(b[i])) {
            return false;
        }
    }
    return true;
}

// RAII guard for the zero-leak Pager::AddMessage skip trick: clears Pager's +0x4A1 flag to 0
// so orig(this, msg_key) immediately decrements/frees the by-value com::tmstring and returns,
// then unconditionally restores the original byte even on stack unwind.
class ScopedPagerFlagZero {
public:
    ScopedPagerFlagZero(uint8_t* flag_ptr, uint8_t saved_value) noexcept
        : flag_ptr_(flag_ptr), saved_value_(saved_value) {
        *flag_ptr_ = 0u;
    }

    ~ScopedPagerFlagZero() noexcept {
        *flag_ptr_ = saved_value_;
    }

    ScopedPagerFlagZero(const ScopedPagerFlagZero&) = delete;
    ScopedPagerFlagZero& operator=(const ScopedPagerFlagZero&) = delete;

private:
    uint8_t* flag_ptr_;
    uint8_t saved_value_;
};

void __fastcall DetourPagerAddMessage(void* self, void* /*edx*/, TmString msg_key) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    RunPagerAddMessageDetour(g_ui_fixes_state, self, msg_key);
}

void __fastcall DetourPagerClear(void* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    RunPagerClearDetour(g_ui_fixes_state, self);
}

void __fastcall DetourUtopiaGuiCmdGuiPrepare(void* self, void* /*edx*/, const char* cmd_line) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());
    RunUtopiaGuiCmdGuiPrepareDetour(g_ui_fixes_state, self, cmd_line);
}

bool InstallUiFixesOnUtopia(HMODULE utopia_mod, const PatchContext& ctx) {
    ResetUiFixesHookState(g_ui_fixes_state);

    PagerAddMessageFn orig_add_message = nullptr;
    PagerClearFn orig_clear = nullptr;
    UtopiaGuiCmdGuiPrepareFn orig_cmd_prepare = nullptr;

    const bool ok_add = ctx.hooks->CreateSignatureHook(
        utopia_mod,
        kSigPagerAddMessage,
        reinterpret_cast<void*>(&DetourPagerAddMessage),
        reinterpret_cast<void**>(&orig_add_message));

    const bool ok_clear = ctx.hooks->CreateSignatureHook(
        utopia_mod,
        kSigPagerClear,
        reinterpret_cast<void*>(&DetourPagerClear),
        reinterpret_cast<void**>(&orig_clear));

    const bool ok_prepare = ctx.hooks->CreateSignatureHook(
        utopia_mod,
        kSigUtopiaGuiCmdGuiPrepare,
        reinterpret_cast<void*>(&DetourUtopiaGuiCmdGuiPrepare),
        reinterpret_cast<void**>(&orig_cmd_prepare));

    if (!ok_add || !ok_clear || !ok_prepare) {
        Logger::Log(LogLevel::Error,
                    "ui_fixes",
                    "TMUtopia.dll: failed to install VF-36 Pager / UtopiaGUI hooks");
        return false;
    }

    g_ui_fixes_state.orig_pager_add_message.store(orig_add_message, std::memory_order_release);
    g_ui_fixes_state.orig_pager_clear.store(orig_clear, std::memory_order_release);
    g_ui_fixes_state.orig_cmd_gui_prepare.store(orig_cmd_prepare, std::memory_order_release);
    g_ui_fixes_state.active.store(true, std::memory_order_release);

    Logger::Log(LogLevel::Info,
                "ui_fixes",
                "TMUtopia.dll: VF-36 Casino pager dedup and RU start_save delete refresh active");
    return true;
}

void UnloadUiFixesOnUtopia(HMODULE /*utopia_mod*/) {
    ResetUiFixesHookState(g_ui_fixes_state);
}

} // namespace

void ResetUiFixesHookState(UiFixesHookState& state) noexcept {
    state.active.store(false, std::memory_order_release);
    state.orig_pager_add_message.store(nullptr, std::memory_order_release);
    state.orig_pager_clear.store(nullptr, std::memory_order_release);
    state.orig_cmd_gui_prepare.store(nullptr, std::memory_order_release);
    state.casino_first_field_msg_shown.store(false, std::memory_order_release);
    state.suppressed_casino_msg_count.store(0u, std::memory_order_release);
    state.redirected_save_prepare_count.store(0u, std::memory_order_release);
}

bool IsCasinoFirstFieldPagerKey(std::string_view msg_key) noexcept {
    if (msg_key.empty()) {
        return false;
    }
    for (const std::string_view candidate : kCasinoFirstFieldPagerKeys) {
        if (EqualsAsciiIgnoreCase(msg_key, candidate)) {
            return true;
        }
    }
    return false;
}

bool IsGuiPrepareLoadCommand(std::string_view cmd_line) noexcept {
    size_t pos = 0u;
    const size_t n = cmd_line.size();

    auto next_token = [&]() -> std::string_view {
        while (pos < n && IsAsciiSpace(cmd_line[pos])) {
            ++pos;
        }
        const size_t start = pos;
        while (pos < n && !IsAsciiSpace(cmd_line[pos])) {
            ++pos;
        }
        return cmd_line.substr(start, pos - start);
    };

    const std::string_view tok0 = next_token();
    const std::string_view tok1 = next_token();
    const std::string_view tok2 = next_token();

    return tok2.empty() &&
           EqualsAsciiIgnoreCase(tok0, "gui_prepare") &&
           EqualsAsciiIgnoreCase(tok1, "load");
}

std::string_view ReadTopScreenNameFromTmGui(const void* tm_gui) noexcept {
    if (tm_gui == nullptr) {
        return {};
    }

    const auto* const gui_bytes = static_cast<const uint8_t*>(tm_gui);
    const void* const* const begin = *reinterpret_cast<const void* const* const*>(
        gui_bytes + kUiTmGuiScreenStackBeginOffset);
    const void* const* const end = *reinterpret_cast<const void* const* const*>(
        gui_bytes + kUiTmGuiScreenStackEndOffset);
    if (begin == nullptr || end == nullptr) {
        return {};
    }

    const uintptr_t begin_addr = reinterpret_cast<uintptr_t>(begin);
    const uintptr_t end_addr = reinterpret_cast<uintptr_t>(end);
    if (end_addr <= begin_addr) {
        return {};
    }

    const uintptr_t span = end_addr - begin_addr;
    if ((span % sizeof(void*)) != 0u) {
        return {};
    }

    const size_t count = span / sizeof(void*);
    if (count == 0u || count > kUiMaxSaneScreenStackDepth) {
        return {};
    }

    // TMGUI::m_ScreenStack stores the active top screen at front (*begin).
    const void* const top_layer = begin[0];
    if (top_layer == nullptr) {
        return {};
    }

    const auto* const name_str = reinterpret_cast<const TmString*>(
        static_cast<const uint8_t*>(top_layer) + kUiGuiLayerNameOffset);
    return ReadTmString(name_str);
}

std::string_view ReadTopScreenName(const void* utopia_gui) noexcept {
    if (utopia_gui == nullptr) {
        return {};
    }
    const auto* const utopia_bytes = static_cast<const uint8_t*>(utopia_gui);
    const void* const tm_gui =
        *reinterpret_cast<void* const*>(utopia_bytes + kUtopiaGuiTmGuiOffset);
    return ReadTopScreenNameFromTmGui(tm_gui);
}

bool ShouldRedirectGuiPrepareToSave(const void* utopia_gui, const char* cmd_line) noexcept {
    if (utopia_gui == nullptr || cmd_line == nullptr) {
        return false;
    }
    if (!IsGuiPrepareLoadCommand(cmd_line)) {
        return false;
    }
    return EqualsAsciiIgnoreCase(ReadTopScreenName(utopia_gui), "start_save");
}

void RunPagerAddMessageDetour(UiFixesHookState& state, void* self, TmString msg_key) {
    const PagerAddMessageFn orig =
        state.orig_pager_add_message.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return;
    }

    if (!state.active.load(std::memory_order_acquire) || self == nullptr) {
        orig(self, msg_key);
        return;
    }

    const std::string_view key = ReadTmString(&msg_key);
    if (IsCasinoFirstFieldPagerKey(key)) {
        auto* const flag_ptr = static_cast<uint8_t*>(self) + kPagerInitializedFlagOffset;
        const uint8_t orig_flag = *flag_ptr;

        // If Pager is not initialized (+0x4A1 == 0), orig will immediately release msg_key
        // without displaying anything; do not latch the per-session dedup flag in that case.
        if (orig_flag != 0u) {
            const bool already_shown =
                state.casino_first_field_msg_shown.exchange(true, std::memory_order_acq_rel);
            if (already_shown) {
                const uint32_t count =
                    state.suppressed_casino_msg_count.fetch_add(1u, std::memory_order_acq_rel) + 1u;
                if (count <= kMaxUiFixLogs) {
                    Logger::Logf(LogLevel::Info,
                                 "ui_fixes",
                                 "VF-36 suppressed duplicate Casino pager message '%.*s'",
                                 static_cast<int>(key.size()),
                                 key.data());
                }

                // Zero-leak by-value com::tmstring skip trick: temporarily zero +0x4A1 so orig
                // cleanly decrements/deallocates msg_key and returns without printing, then restore.
                const ScopedPagerFlagZero flag_guard(flag_ptr, orig_flag);
                orig(self, msg_key);
                return;
            }
        }
    }

    orig(self, msg_key);
}

void RunPagerClearDetour(UiFixesHookState& state, void* self) {
    const PagerClearFn orig =
        state.orig_pager_clear.load(std::memory_order_acquire);

    if (state.active.load(std::memory_order_acquire) && self != nullptr) {
        state.casino_first_field_msg_shown.store(false, std::memory_order_release);
    }

    if (orig != nullptr) {
        orig(self);
    }
}

void RunUtopiaGuiCmdGuiPrepareDetour(UiFixesHookState& state, void* self, const char* cmd_line) {
    const UtopiaGuiCmdGuiPrepareFn orig =
        state.orig_cmd_gui_prepare.load(std::memory_order_acquire);
    if (orig == nullptr) {
        return;
    }

    if (state.active.load(std::memory_order_acquire) &&
        ShouldRedirectGuiPrepareToSave(self, cmd_line)) {
        const uint32_t count =
            state.redirected_save_prepare_count.fetch_add(1u, std::memory_order_acq_rel) + 1u;
        if (count <= kMaxUiFixLogs) {
            Logger::Log(LogLevel::Info,
                        "ui_fixes",
                        "VF-36 redirected 'gui_prepare load' to 'gui_prepare save' on 'start_save' screen");
        }
        orig(self, kGuiPrepareSaveCommand);
        return;
    }

    orig(self, cmd_line);
}

bool RegisterUiFixesPatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
        "vf36_ui_fixes",
        "TMUtopia.dll",
        &InstallUiFixesOnUtopia,
        &UnloadUiFixesOnUtopia,
        /*required=*/true);
}

} // namespace bw
