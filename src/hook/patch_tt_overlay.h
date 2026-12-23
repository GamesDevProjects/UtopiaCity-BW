#pragma once

#include "common/bw_game_env.h"
#include "common/bw_settings.h"
#include "hook/hook_manager.h"
#include "hook/patch_lua_hooks.h"
#include "hook/tmrtl_api.h"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace bw {

// Parsed metadata from a stock .tt translation table path passed to eg::Translator::AddTable.
struct ParsedTtTablePath {
    std::string stem;   // lowercase filename stem without ".tt", e.g. "pager", "guimessages"
    std::string locale; // lowercase locale code (e.g. "en", "ru", "pl", "de") or empty
};

// Resolved key-level .tt overlay candidate in strict first-wins load order.
struct TtOverlayCandidate {
    BridgeLayer layer = BridgeLayer::Original;
    bool is_locale_specific = false;
    std::filesystem::path disk_path;
    // Direct-disk TMFileName path prefixed with "$/" so TMPackFileManager::FileOpen opens the
    // exact file via TMPlaneFileManager::FileOpen without VFS slot [0] shadowing slot [1].
    std::string engine_tm_path;
};

// Maps a detected GameEdition to its default two-letter locale suffix ("en", "ru", or "").
std::string_view EditionToDefaultLocale(GameEdition edition) noexcept;

// Parses a stock .tt path (e.g. "translations/pager.tt", "translations/pl/pager.tt",
// "translations\\GUIMessages.tt"). Rejects invalid/traversal/direct-disk ("$/") paths,
// non-.tt files, and paths already belonging to bw_data_*/tt_overrides.
std::optional<ParsedTtTablePath> ParseStockTtPath(std::string_view raw_path,
                                                  std::string_view fallback_locale);

// Encodes a wide path as a lossless "$/<path>" TMFileName string for the specified Windows code
// page (CP_ACP resolves via GetACP()). Normalizes L'\\' -> L'/' in UTF-16 BEFORE conversion,
// rejects best-fit/lossy mappings via exact MultiByteToWideChar round-trip verification, and
// rejects any remaining 0x5C trail byte (e.g., CP932 DBCS) that TMFileName::Assign would corrupt.
// Returns empty string if the path cannot be represented losslessly within 255 bytes.
std::string TryEncodeDirectDiskTmPathForCodePage(std::wstring_view wide_path, uint32_t code_page);

// Formats a physical disk path as a "$/<path>" direct-disk TMFileName string fitting inside
// TMFileName's 255-char ASCII/ANSI capacity (with 8.3 short-path and relative-path fallbacks).
// Returns empty string if the path cannot be safely encoded for TMPlaneFile::_open.
std::string FormatDirectDiskTmFilePath(const std::filesystem::path& disk_path,
                                       const std::filesystem::path& cwd_hint = {});

// Resolves matching .tt overlay files in strict first-wins priority order:
//   Edition mode:
//     1. <game_root>/bw_data_edition/tt_overrides/<stem>_<locale>.tt   (if locale non-empty)
//     2. <game_root>/bw_data_edition/tt_overrides/<stem>.tt
//     3. <game_root>/bw_data_original/tt_overrides/<stem>_<locale>.tt  (if locale non-empty)
//     4. <game_root>/bw_data_original/tt_overrides/<stem>.tt
//   Original mode:
//     1. <game_root>/bw_data_original/tt_overrides/<stem>_<locale>.tt  (if locale non-empty)
//     2. <game_root>/bw_data_original/tt_overrides/<stem>.tt
// Every candidate carries a distinct "$/" direct-disk engine_tm_path so Edition and Original
// overlays for the same table never shadow each other through TMPackFileManager.
std::vector<TtOverlayCandidate> ResolveTtOverlayCandidates(
    const std::filesystem::path& game_root,
    std::string_view stock_tt_path,
    LaunchMode mode,
    std::string_view fallback_locale,
    bool check_disk_exists = true,
    const std::filesystem::path& cwd_hint = {});

// Coordinates eg::Translator::AddTable and eg::Translator::ReloadTables detours:
// - Exploits AddTable's verified first-wins std::map::insert semantics by injecting overlays
//   before each stock .tt table (edition -> original -> stock).
// - Guards ReloadTables so previously-recorded "$/" overlay entries in m_loadedFiles are not
//   replayed out-of-order by std::set lexicographical ordering (e.g. pager.tt before pager_en.tt);
//   instead each stock .tt entry cleanly re-injects active overlays in strict priority order.
class TtOverlayDispatcher {
public:
    using ResolveOverlaysFn = std::function<std::vector<TtOverlayCandidate>(std::string_view)>;
    using InvokeOrigAddTableFn = std::function<void(const TMFileName*)>;
    using InvokeOrigReloadFn = std::function<void()>;
    using OnInjectedCallback = std::function<void(const TtOverlayCandidate&, std::string_view)>;

    void Reset();

    void OnAddTable(const TMFileName* incoming_fn,
                    const ResolveOverlaysFn& resolve_overlays,
                    const InvokeOrigAddTableFn& invoke_orig,
                    const OnInjectedCallback& on_injected = {});

    void OnReloadTables(const InvokeOrigReloadFn& invoke_orig_reload);

    bool IsTrackedInjectedPath(std::string_view path) const;
    size_t TrackedInjectedCount() const;
    uint32_t TotalOverlaysInjected() const;
    uint32_t ReloadSuppressedOverlayCount() const;

private:
    static std::string NormalizeKey(std::string_view raw);
    static bool HasDirectDiskPrefix(std::string_view normalized) noexcept;

    mutable std::mutex mutex_;
    std::unordered_set<std::string> injected_paths_;
    uint32_t total_overlays_injected_ = 0;
    uint32_t reload_suppressed_overlays_ = 0;
};

// Registers the Stage 2 clean-room key-level .tt overlay bridge on TMKernel.dll with HookManager.
bool RegisterTtOverlayPatch(HookManager& hooks);

} // namespace bw
