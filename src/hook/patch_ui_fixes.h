#pragma once

#include "hook/hook_manager.h"
#include "hook/tmrtl_api.h"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <type_traits>

namespace bw {

// Verified Win32 x86 MSVC 7.1 struct offsets (100% identical in Steam EN 2006 & RU 2005).
inline constexpr size_t kPagerInitializedFlagOffset = 0x4A1u;       // game::Pager initialized flag (uint8_t)
inline constexpr size_t kUtopiaGuiTmGuiOffset = 0x4B8u;             // UtopiaGUI::m_pGUI (gui::TMGUI*)
inline constexpr size_t kUiTmGuiScreenStackBeginOffset = 0x4E0u;    // gui::TMGUI::m_ScreenStack._Myfirst
inline constexpr size_t kUiTmGuiScreenStackEndOffset = 0x4E4u;      // gui::TMGUI::m_ScreenStack._Mylast
inline constexpr size_t kUiGuiLayerNameOffset = 0x10u;              // gui::GUILayer::m_Name (com::tmstring)
inline constexpr size_t kUiMaxSaneScreenStackDepth = 64u;

// Canonical Casino first-energy-field pager keys wired redundantly in casino_bowling.bsf.
inline constexpr std::array<std::string_view, 3> kCasinoFirstFieldPagerKeys = {{
    "Message_casino_05",
    "Message_casino_06",
    "Message_casino_07",
}};

inline constexpr const char* kGuiPrepareSaveCommand = "gui_prepare save";

static_assert(sizeof(TmString) == 4u &&
                  std::is_trivially_copyable_v<TmString> &&
                  std::is_trivially_destructible_v<TmString>,
              "TmString must match VC++ 7.1 4-byte by-value com::tmstring ABI");

// Exact Win32 x86 __thiscall ABIs in TMUtopia.dll (verified EN + RU):
// - game::Pager::AddMessage (EN 0x6886f780 / RU 0x6886f750, ret 4): takes com::tmstring BY VALUE
//   and destroys/deallocates msg_key before returning.
// - game::Pager::Clear (EN 0x6886fe60 / RU 0x6886fe30, ret 0).
// - UtopiaGUI::Cmd_GuiPrepare (EN 0x68866a90 / RU 0x68866a60, ret 4).
using PagerAddMessageFn = void(__thiscall*)(void* self, TmString msg_key);
using PagerClearFn = void(__thiscall*)(void* self);
using UtopiaGuiCmdGuiPrepareFn = void(__thiscall*)(void* self, const char* cmd_line);

struct UiFixesHookState {
    std::atomic<bool> active{false};
    std::atomic<PagerAddMessageFn> orig_pager_add_message{nullptr};
    std::atomic<PagerClearFn> orig_pager_clear{nullptr};
    std::atomic<UtopiaGuiCmdGuiPrepareFn> orig_cmd_gui_prepare{nullptr};
    std::atomic<bool> casino_first_field_msg_shown{false};
    std::atomic<uint32_t> suppressed_casino_msg_count{0u};
    std::atomic<uint32_t> redirected_save_prepare_count{0u};
};

// Resets all VF-36 hook pointers, dedup state, and diagnostic counters cleanly.
void ResetUiFixesHookState(UiFixesHookState& state) noexcept;

// Returns true iff `msg_key` is one of the redundant Casino first-energy-field pager keys
// (Message_casino_05 / Message_casino_06 / Message_casino_07, ASCII case-insensitive).
bool IsCasinoFirstFieldPagerKey(std::string_view msg_key) noexcept;

// Returns true iff `cmd_line` consists of exactly the two whitespace-delimited tokens
// "gui_prepare" and "load" (ASCII case-insensitive).
bool IsGuiPrepareLoadCommand(std::string_view cmd_line) noexcept;

// Reads the top screen name (*m_ScreenStack._Myfirst -> +0x10) from a gui::TMGUI pointer
// with strict pointer/bounds validation (returns empty on null, empty, or corrupt stack).
std::string_view ReadTopScreenNameFromTmGui(const void* tm_gui) noexcept;

// Reads UtopiaGUI::m_pGUI (+0x4B8) and returns its top screen name from m_ScreenStack.
std::string_view ReadTopScreenName(const void* utopia_gui) noexcept;

// Returns true iff top screen on `utopia_gui`'s m_ScreenStack is "start_save" (case-insensitive)
// AND `cmd_line` is "gui_prepare load" (case-insensitive, trimmed).
bool ShouldRedirectGuiPrepareToSave(const void* utopia_gui, const char* cmd_line) noexcept;

// Production detour bodies invoked by MinHook trampolines and directly tested by unit tests.
void RunPagerAddMessageDetour(UiFixesHookState& state, void* self, TmString msg_key);
void RunPagerClearDetour(UiFixesHookState& state, void* self);
void RunUtopiaGuiCmdGuiPrepareDetour(UiFixesHookState& state, void* self, const char* cmd_line);

// Registers the Stage 2 VF-36 UI bugfix patch (Casino pager dedup & RU start_save delete refresh)
// on TMUtopia.dll.
bool RegisterUiFixesPatch(HookManager& hooks);

} // namespace bw
