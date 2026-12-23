#include "hook/patch_tt_overlay.h"

#include "common/bw_logger.h"
#include "common/bw_signatures.h"
#include "hook/patch_vfs_profile.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <string>
#include <utility>
#include <vector>

namespace bw {

namespace {

using TranslatorAddTableFn = void(__thiscall*)(void* self, const TMFileName* file_name);
using TranslatorReloadTablesFn = void(__thiscall*)(void* self);

constexpr std::array<std::string_view, 8> kKnownLocaleDirs = {
    "en", "ru", "pl", "de", "fr", "es", "it", "cs"
};

struct TtOverlayState {
    std::atomic<bool> active{false};
    LaunchMode mode = LaunchMode::Edition;
    std::filesystem::path game_root;
    std::filesystem::path bin_dir;
    std::string default_locale;
    TranslatorAddTableFn orig_add_table = nullptr;
    TranslatorReloadTablesFn orig_reload_tables = nullptr;
    TtOverlayDispatcher dispatcher{};
};

TtOverlayState g_tt_state{};

thread_local bool g_in_tt_add_table_injection = false;
thread_local bool g_in_tt_reload_tables = false;

struct ScopedThreadBool {
    bool& flag;
    explicit ScopedThreadBool(bool& f) noexcept : flag(f) { flag = true; }
    ~ScopedThreadBool() noexcept { flag = false; }
    ScopedThreadBool(const ScopedThreadBool&) = delete;
    ScopedThreadBool& operator=(const ScopedThreadBool&) = delete;
};

char ToLowerAscii(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

bool IsAsciiAlpha(char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

bool IsAsciiWhitespace(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool IsKnownLocaleDir(std::string_view seg) noexcept {
    for (std::string_view loc : kKnownLocaleDirs) {
        if (seg == loc) {
            return true;
        }
    }
    return false;
}

std::string SanitizeLocaleCode(std::string_view raw_locale) {
    while (!raw_locale.empty() && IsAsciiWhitespace(raw_locale.front())) {
        raw_locale.remove_prefix(1);
    }
    while (!raw_locale.empty() && IsAsciiWhitespace(raw_locale.back())) {
        raw_locale.remove_suffix(1);
    }
    if (raw_locale.size() < 2u || raw_locale.size() > 8u) {
        return {};
    }
    std::string out;
    out.reserve(raw_locale.size());
    for (char c : raw_locale) {
        if (!IsAsciiAlpha(c)) {
            return {};
        }
        out.push_back(ToLowerAscii(c));
    }
    return out;
}

bool CodePageSupportsBestFitFlags(UINT cp) noexcept {
    return cp != CP_UTF8 &&
           cp != CP_UTF7 &&
           cp != 54936u &&
           cp != 52936u &&
           !(cp >= 50220u && cp <= 50229u);
}

bool TryWideToCodePageLossless(std::wstring_view wide, UINT code_page, std::string& out_bytes) {
    out_bytes.clear();
    if (wide.empty()) {
        return false;
    }

    const UINT resolved_cp = (code_page == CP_ACP) ? GetACP() : code_page;
    const bool supports_best_fit = CodePageSupportsBestFitFlags(resolved_cp);
    const DWORD wc_flags = supports_best_fit ? WC_NO_BEST_FIT_CHARS : 0u;
    BOOL used_default = FALSE;
    LPBOOL used_default_ptr = supports_best_fit ? &used_default : nullptr;

    const int needed = WideCharToMultiByte(
        resolved_cp, wc_flags, wide.data(), static_cast<int>(wide.size()),
        nullptr, 0, nullptr, used_default_ptr);
    if (needed <= 0 || used_default != FALSE) {
        return false;
    }

    out_bytes.resize(static_cast<size_t>(needed));
    used_default = FALSE;
    const int written = WideCharToMultiByte(
        resolved_cp, wc_flags, wide.data(), static_cast<int>(wide.size()),
        out_bytes.data(), needed, nullptr, used_default_ptr);
    if (written <= 0 || used_default != FALSE) {
        out_bytes.clear();
        return false;
    }
    out_bytes.resize(static_cast<size_t>(written));

    // Verify exact round-trip reversibility under resolved_cp so silent best-fit substitutions
    // (e.g. U+0101 -> 'a' on CP1251/CP1252) can never redirect AddTable to another directory.
    const int back_needed = MultiByteToWideChar(
        resolved_cp, MB_ERR_INVALID_CHARS, out_bytes.data(), static_cast<int>(out_bytes.size()),
        nullptr, 0);
    if (back_needed <= 0 || static_cast<size_t>(back_needed) != wide.size()) {
        out_bytes.clear();
        return false;
    }
    std::wstring roundtrip(static_cast<size_t>(back_needed), L'\0');
    const int back_written = MultiByteToWideChar(
        resolved_cp, MB_ERR_INVALID_CHARS, out_bytes.data(), static_cast<int>(out_bytes.size()),
        roundtrip.data(), back_needed);
    if (back_written != back_needed || roundtrip != wide) {
        out_bytes.clear();
        return false;
    }
    return true;
}

std::filesystem::path GetCurrentWorkingDirSafe() {
    std::error_code ec;
    std::filesystem::path cwd = std::filesystem::current_path(ec);
    return ec ? std::filesystem::path{} : cwd;
}

void __fastcall DetourTranslatorAddTable(void* self, void* /*edx*/, const TMFileName* file_name) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const TranslatorAddTableFn orig_fn = g_tt_state.orig_add_table;
    if (orig_fn == nullptr) {
        return;
    }
    if (!g_tt_state.active.load(std::memory_order_acquire) || self == nullptr) {
        orig_fn(self, file_name);
        return;
    }

    std::filesystem::path cwd_hint = GetCurrentWorkingDirSafe();
    if (cwd_hint.empty()) {
        cwd_hint = g_tt_state.bin_dir;
    }

    g_tt_state.dispatcher.OnAddTable(
        file_name,
        [&cwd_hint](std::string_view stock_path) -> std::vector<TtOverlayCandidate> {
            return ResolveTtOverlayCandidates(g_tt_state.game_root,
                                              stock_path,
                                              g_tt_state.mode,
                                              g_tt_state.default_locale,
                                              /*check_disk_exists=*/true,
                                              cwd_hint);
        },
        [self, orig_fn](const TMFileName* fn) {
            orig_fn(self, fn);
        },
        [](const TtOverlayCandidate& candidate, std::string_view stock_path) {
            const char* layer_str =
                (candidate.layer == BridgeLayer::Edition) ? "edition" : "original";
            Logger::Logf(LogLevel::Info, "tt",
                         "Injecting %s .tt overlay '%s' before stock '%.*s'",
                         layer_str,
                         candidate.engine_tm_path.c_str(),
                         static_cast<int>(stock_path.size()), stock_path.data());
        });
}

void __fastcall DetourTranslatorReloadTables(void* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const TranslatorReloadTablesFn orig_fn = g_tt_state.orig_reload_tables;
    if (orig_fn == nullptr) {
        return;
    }
    if (!g_tt_state.active.load(std::memory_order_acquire) || self == nullptr) {
        orig_fn(self);
        return;
    }

    Logger::Log(LogLevel::Info, "tt",
                "ReloadTables invoked; replaying .tt overlays in strict priority order");
    g_tt_state.dispatcher.OnReloadTables([self, orig_fn]() {
        orig_fn(self);
    });
}

bool InstallTtOverlayOnTmKernel(HMODULE kernel_mod, const PatchContext& ctx) {
    g_tt_state.active.store(false, std::memory_order_release);
    g_tt_state.mode = ctx.settings.mode;
    g_tt_state.game_root = ctx.game_root;
    g_tt_state.bin_dir = ctx.bin_dir;
    g_tt_state.default_locale = std::string(EditionToDefaultLocale(ctx.edition));
    g_tt_state.orig_add_table = nullptr;
    g_tt_state.orig_reload_tables = nullptr;
    g_tt_state.dispatcher.Reset();

    const bool ok_add = ctx.hooks->CreateSignatureHook(
        kernel_mod,
        kSigTranslatorAddTable,
        reinterpret_cast<void*>(&DetourTranslatorAddTable),
        reinterpret_cast<void**>(&g_tt_state.orig_add_table));

    const bool ok_reload = ctx.hooks->CreateSignatureHook(
        kernel_mod,
        kSigTranslatorReloadTables,
        reinterpret_cast<void*>(&DetourTranslatorReloadTables),
        reinterpret_cast<void**>(&g_tt_state.orig_reload_tables));

    if (!ok_add || !ok_reload) {
        Logger::Log(LogLevel::Error, "tt",
                    "Failed to hook TMKernel.dll eg::Translator::AddTable / ReloadTables");
        return false;
    }

    g_tt_state.active.store(true, std::memory_order_release);
    const std::string_view mode_str = ToString(ctx.settings.mode);
    Logger::Logf(LogLevel::Info, "tt",
                 "Stage 2 .tt overlay bridge active (mode=%.*s, default_locale='%s')",
                 static_cast<int>(mode_str.size()), mode_str.data(),
                 g_tt_state.default_locale.c_str());
    return true;
}

void UnloadTtOverlayOnTmKernel(HMODULE /*kernel_mod*/) {
    g_tt_state.active.store(false, std::memory_order_release);
    g_tt_state.orig_add_table = nullptr;
    g_tt_state.orig_reload_tables = nullptr;
    g_tt_state.game_root.clear();
    g_tt_state.bin_dir.clear();
    g_tt_state.default_locale.clear();
    g_tt_state.dispatcher.Reset();
}

} // namespace

std::string_view EditionToDefaultLocale(GameEdition edition) noexcept {
    switch (edition) {
        case GameEdition::SteamEn2006: return "en";
        case GameEdition::SteamRu2005: return "ru";
        case GameEdition::Unknown:     return "";
    }
    return "";
}

std::optional<ParsedTtTablePath> ParseStockTtPath(std::string_view raw_path,
                                                  std::string_view fallback_locale) {
    if (raw_path.empty()) {
        return std::nullopt;
    }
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

    // Reject direct-disk ("$/"), rooted, trailing-slash, or drive-letter paths.
    if (raw_path.front() == '/' || raw_path.front() == '\\' ||
        raw_path.back() == '/' || raw_path.back() == '\\' ||
        raw_path.find(':') != std::string_view::npos) {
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

        // Never treat overlay folders as stock .tt inputs.
        if (lower_seg == "tt_overrides" ||
            lower_seg == kOverlayFolderOriginal ||
            lower_seg == kOverlayFolderEdition) {
            return std::nullopt;
        }
        segments.push_back(std::move(lower_seg));
    }

    if (segments.empty()) {
        return std::nullopt;
    }

    const std::string& filename = segments.back();
    if (filename.size() <= 3u || filename.compare(filename.size() - 3u, 3u, ".tt") != 0) {
        return std::nullopt;
    }

    ParsedTtTablePath parsed{};
    parsed.stem = filename.substr(0, filename.size() - 3u);
    if (parsed.stem.empty()) {
        return std::nullopt;
    }

    // Check immediate parent segment for an explicit locale directory (e.g. translations/pl/pager.tt).
    if (segments.size() >= 2u && IsKnownLocaleDir(segments[segments.size() - 2u])) {
        parsed.locale = segments[segments.size() - 2u];
    } else {
        parsed.locale = SanitizeLocaleCode(fallback_locale);
    }

    return parsed;
}

std::string TryEncodeDirectDiskTmPathForCodePage(std::wstring_view wide_path, uint32_t code_page) {
    if (wide_path.empty()) {
        return {};
    }

    // Normalize directory separators in UTF-16 BEFORE converting to the target code page so
    // multibyte trail bytes are never confused with ASCII backslashes.
    std::wstring normalized_wide;
    normalized_wide.reserve(wide_path.size());
    for (wchar_t wc : wide_path) {
        if (wc == L'\0') {
            return {};
        }
        normalized_wide.push_back(wc == L'\\' ? L'/' : wc);
    }

    std::string encoded;
    if (!TryWideToCodePageLossless(normalized_wide, static_cast<UINT>(code_page), encoded)) {
        return {};
    }

    // TMFileName holds at most kTmFileNameCapacity - 1 bytes plus NUL ("$/" consumes 2 bytes).
    if (encoded.empty() || encoded.size() + 2u >= kTmFileNameCapacity) {
        return {};
    }

    // Reject embedded NUL or any remaining 0x5C byte (e.g., DBCS trail byte such as CP932
    // U+30BD = 0x83 0x5C), because TMFileName::Assign and TMFileName(const char*) replace
    // every 0x5C byte with 0x2F ('/') byte-by-byte.
    for (unsigned char b : encoded) {
        if (b == 0x00u || b == 0x5Cu) {
            return {};
        }
    }

    std::string direct;
    direct.reserve(encoded.size() + 2u);
    direct.append("$/");
    direct.append(encoded);
    return direct;
}

std::string FormatDirectDiskTmFilePath(const std::filesystem::path& disk_path,
                                       const std::filesystem::path& cwd_hint) {
    if (disk_path.empty()) {
        return {};
    }

    // 1. Direct lossless ANSI conversion (fast path, independent of CWD).
    std::string direct = TryEncodeDirectDiskTmPathForCodePage(disk_path.wstring(), CP_ACP);
    if (!direct.empty()) {
        return direct;
    }

    // 2. Win32 8.3 short path fallback for non-ACP Unicode, DBCS 0x5C trail bytes, or long paths.
    const std::wstring wide_src = disk_path.wstring();
    const DWORD short_len = GetShortPathNameW(wide_src.c_str(), nullptr, 0);
    if (short_len > 1u) {
        std::wstring short_buf(static_cast<size_t>(short_len), L'\0');
        const DWORD copied = GetShortPathNameW(wide_src.c_str(), short_buf.data(), short_len);
        if (copied > 0u && copied < short_len) {
            short_buf.resize(static_cast<size_t>(copied));
            direct = TryEncodeDirectDiskTmPathForCodePage(short_buf, CP_ACP);
            if (!direct.empty()) {
                return direct;
            }
        }
    }

    // 3. Relative path fallback against cwd_hint (e.g. "../bw_data_edition/tt_overrides/...").
    if (!cwd_hint.empty()) {
        std::error_code ec;
        const std::filesystem::path rel = std::filesystem::relative(disk_path, cwd_hint, ec);
        if (!ec && !rel.empty()) {
            direct = TryEncodeDirectDiskTmPathForCodePage(rel.wstring(), CP_ACP);
            if (!direct.empty()) {
                return direct;
            }
        }
    }

    return {};
}

std::vector<TtOverlayCandidate> ResolveTtOverlayCandidates(
    const std::filesystem::path& game_root,
    std::string_view stock_tt_path,
    LaunchMode mode,
    std::string_view fallback_locale,
    bool check_disk_exists,
    const std::filesystem::path& cwd_hint) {
    std::vector<TtOverlayCandidate> out;
    if (game_root.empty()) {
        return out;
    }

    const auto parsed = ParseStockTtPath(stock_tt_path, fallback_locale);
    if (!parsed.has_value()) {
        return out;
    }

    auto append_file = [&](BridgeLayer layer,
                           std::string_view folder_name,
                           bool is_locale_specific,
                           const std::string& filename) {
        std::filesystem::path disk_path =
            game_root / std::filesystem::path(folder_name) / "tt_overrides" / filename;
        if (check_disk_exists) {
            std::error_code ec;
            if (!std::filesystem::is_regular_file(disk_path, ec) || ec) {
                return;
            }
        }
        std::string engine_path = FormatDirectDiskTmFilePath(disk_path, cwd_hint);
        if (engine_path.empty()) {
            Logger::Logf(LogLevel::Warn, "tt",
                         "Skipping .tt overlay '%s': path cannot be encoded in TMFileName",
                         filename.c_str());
            return;
        }
        out.push_back(TtOverlayCandidate{
            layer,
            is_locale_specific,
            std::move(disk_path),
            std::move(engine_path)
        });
    };

    const std::string generic_name = parsed->stem + ".tt";
    const std::string locale_name =
        parsed->locale.empty() ? std::string{} : (parsed->stem + "_" + parsed->locale + ".tt");

    // Strict first-wins priority order:
    //   Edition locale-specific -> Edition generic -> Original locale-specific -> Original generic
    if (mode == LaunchMode::Edition) {
        if (!locale_name.empty()) {
            append_file(BridgeLayer::Edition, kOverlayFolderEdition, true, locale_name);
        }
        append_file(BridgeLayer::Edition, kOverlayFolderEdition, false, generic_name);
    }

    if (!locale_name.empty()) {
        append_file(BridgeLayer::Original, kOverlayFolderOriginal, true, locale_name);
    }
    append_file(BridgeLayer::Original, kOverlayFolderOriginal, false, generic_name);

    return out;
}

std::string TtOverlayDispatcher::NormalizeKey(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (char c : raw) {
        out.push_back(c == '\\' ? '/' : ToLowerAscii(c));
    }
    return out;
}

bool TtOverlayDispatcher::HasDirectDiskPrefix(std::string_view normalized) noexcept {
    return normalized.size() >= 2u && normalized[0] == '$' && normalized[1] == '/';
}

void TtOverlayDispatcher::Reset() {
    std::lock_guard<std::mutex> lock(mutex_);
    injected_paths_.clear();
    total_overlays_injected_ = 0u;
    reload_suppressed_overlays_ = 0u;
}

void TtOverlayDispatcher::OnAddTable(const TMFileName* incoming_fn,
                                     const ResolveOverlaysFn& resolve_overlays,
                                     const InvokeOrigAddTableFn& invoke_orig,
                                     const OnInjectedCallback& on_injected) {
    if (!invoke_orig) {
        return;
    }
    if (incoming_fn == nullptr || g_in_tt_add_table_injection) {
        invoke_orig(incoming_fn);
        return;
    }

    const std::string_view raw_path = ReadTmFileName(incoming_fn);
    const std::string key = NormalizeKey(raw_path);

    const bool tracked_overlay = IsTrackedInjectedPath(key);
    if (tracked_overlay || HasDirectDiskPrefix(key)) {
        if (g_in_tt_reload_tables && tracked_overlay) {
            // Suppress std::set lexicographical replay of our previously-injected overlays;
            // each stock .tt entry will re-inject current overlays in exact priority order.
            std::lock_guard<std::mutex> lock(mutex_);
            ++reload_suppressed_overlays_;
            return;
        }
        invoke_orig(incoming_fn);
        return;
    }

    const std::vector<TtOverlayCandidate> overlays =
        resolve_overlays ? resolve_overlays(raw_path) : std::vector<TtOverlayCandidate>{};

    ScopedThreadBool guard(g_in_tt_add_table_injection);
    for (const auto& candidate : overlays) {
        if (candidate.engine_tm_path.empty()) {
            continue;
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            injected_paths_.insert(NormalizeKey(candidate.engine_tm_path));
            ++total_overlays_injected_;
        }
        if (on_injected) {
            on_injected(candidate, raw_path);
        }
        const TMFileName overlay_fn(candidate.engine_tm_path);
        invoke_orig(&overlay_fn);
    }

    invoke_orig(incoming_fn);
}

void TtOverlayDispatcher::OnReloadTables(const InvokeOrigReloadFn& invoke_orig_reload) {
    if (!invoke_orig_reload) {
        return;
    }
    if (g_in_tt_reload_tables) {
        invoke_orig_reload();
        return;
    }
    ScopedThreadBool guard(g_in_tt_reload_tables);
    invoke_orig_reload();
}

bool TtOverlayDispatcher::IsTrackedInjectedPath(std::string_view path) const {
    const std::string key = NormalizeKey(path);
    std::lock_guard<std::mutex> lock(mutex_);
    return injected_paths_.find(key) != injected_paths_.end();
}

size_t TtOverlayDispatcher::TrackedInjectedCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return injected_paths_.size();
}

uint32_t TtOverlayDispatcher::TotalOverlaysInjected() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return total_overlays_injected_;
}

uint32_t TtOverlayDispatcher::ReloadSuppressedOverlayCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return reload_suppressed_overlays_;
}

bool RegisterTtOverlayPatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
        "tt_overlay",
        "TMKernel.dll",
        &InstallTtOverlayOnTmKernel,
        &UnloadTtOverlayOnTmKernel,
        /*required=*/true);
}

} // namespace bw
