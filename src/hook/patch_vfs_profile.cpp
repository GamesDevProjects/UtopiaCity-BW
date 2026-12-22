#include "hook/patch_vfs_profile.h"

#include "common/bw_logger.h"
#include "common/bw_signatures.h"

#include <shlobj.h>
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace bw {

namespace {

// Exact Win32 x86 MSVC 7.1 ABI layout of TMRtl.dll::com::tmstring (verified in EN & RU).
struct TmStringRepository {
    int32_t ref_count;  // +0x00
    uint32_t capacity;  // +0x04
    uint32_t length;    // +0x08
    char data[1];       // +0x0C
};

struct TmString {
    TmStringRepository* rep;
};

static_assert(sizeof(TmString) == 4, "com::tmstring must be a single 32-bit pointer on Win32 x86");

using TmStringReplaceFn = TmString*(__thiscall*)(TmString* self,
                                                 uint32_t pos,
                                                 uint32_t count,
                                                 const char* text,
                                                 uint32_t length);
using TmStringDeallocateFn = void(__thiscall*)(void* allocator,
                                               char* ptr,
                                               uint32_t bytes);
using SetConfigFolderNameFn = void(__thiscall*)(void* self, const TmString* path);
using AddResourceFolderFn = void(__thiscall*)(void* self, const TmString* folder, bool prepend);
using RemoveResourceFolderFn = void(__thiscall*)(void* self, const TmString* folder);

struct TmRtlApi {
    TmStringRepository* nilrep = nullptr;
    void* m_alloc = nullptr;
    TmStringReplaceFn replace = nullptr;
    TmStringDeallocateFn deallocate = nullptr;
    RemoveResourceFolderFn remove_resource_folder = nullptr;

    bool HasStringApi() const noexcept {
        return nilrep != nullptr && m_alloc != nullptr &&
               replace != nullptr && deallocate != nullptr;
    }
};

struct VfsProfileState {
    std::atomic<bool> active{false};
    LaunchMode mode = LaunchMode::Edition;
    TmRtlApi rtl{};
    SetConfigFolderNameFn orig_set_config_folder = nullptr;
    AddResourceFolderFn orig_add_resource_folder = nullptr;
};

VfsProfileState g_vfs_state{};
thread_local bool g_in_vfs_hook = false;

struct ScopedReentrancyGuard {
    bool& flag;
    explicit ScopedReentrancyGuard(bool& f) : flag(f) { flag = true; }
    ~ScopedReentrancyGuard() { flag = false; }
    ScopedReentrancyGuard(const ScopedReentrancyGuard&) = delete;
    ScopedReentrancyGuard& operator=(const ScopedReentrancyGuard&) = delete;
};

class ScopedTmString {
public:
    ScopedTmString(const TmRtlApi& api, std::string_view text) : api_(api) {
        if (!api_.HasStringApi()) {
            return;
        }
        ++api_.nilrep->ref_count;
        str_.rep = api_.nilrep;
        if (!text.empty()) {
            api_.replace(&str_, 0, 0xFFFFFFFFu, text.data(), static_cast<uint32_t>(text.size()));
        }
    }

    ~ScopedTmString() {
        if (str_.rep != nullptr && api_.HasStringApi()) {
            const int32_t remaining = --str_.rep->ref_count;
            if (remaining == 0 && str_.rep != api_.nilrep) {
                api_.deallocate(api_.m_alloc,
                                reinterpret_cast<char*>(str_.rep),
                                str_.rep->capacity + 0x0Cu);
            }
            str_.rep = nullptr;
        }
    }

    ScopedTmString(const ScopedTmString&) = delete;
    ScopedTmString& operator=(const ScopedTmString&) = delete;

    const TmString* Ptr() const noexcept { return &str_; }
    bool Valid() const noexcept { return str_.rep != nullptr; }

private:
    const TmRtlApi& api_;
    TmString str_{nullptr};
};

std::string_view ReadTmString(const TmString* s) noexcept {
    if (s == nullptr || s->rep == nullptr || s->rep->length == 0) {
        return {};
    }
    return std::string_view(s->rep->data, s->rep->length);
}

char ToLowerAscii(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

std::string ToLowerCopy(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) {
        out.push_back(ToLowerAscii(c));
    }
    return out;
}

bool EqualsIgnoreCase(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (ToLowerAscii(a[i]) != ToLowerAscii(b[i])) {
            return false;
        }
    }
    return true;
}

std::string_view StripTrailingSlashes(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.back() == '\\' || sv.back() == '/')) {
        sv.remove_suffix(1);
    }
    return sv;
}

std::string NormalizePathKey(std::string_view path) {
    path = StripTrailingSlashes(path);
    std::string out;
    out.reserve(path.size());
    for (char c : path) {
        out.push_back(c == '/' ? '\\' : ToLowerAscii(c));
    }
    return out;
}

std::string NormalizeBackslashes(std::string_view path) {
    path = StripTrailingSlashes(path);
    std::string out;
    out.reserve(path.size());
    for (char c : path) {
        out.push_back(c == '/' ? '\\' : c);
    }
    return out;
}

size_t FindLastSeparator(std::string_view sv) noexcept {
    const size_t bs = sv.rfind('\\');
    const size_t fs = sv.rfind('/');
    if (bs == std::string_view::npos) {
        return fs;
    }
    if (fs == std::string_view::npos) {
        return bs;
    }
    return std::max(bs, fs);
}

std::string_view ExtractLeafName(std::string_view path) noexcept {
    path = StripTrailingSlashes(path);
    const size_t sep = FindLastSeparator(path);
    if (sep == std::string_view::npos) {
        return path;
    }
    return path.substr(sep + 1);
}

std::string QueryDocumentsDirAnsi() {
    CHAR buf[MAX_PATH]{};
    if (SHGetSpecialFolderPathA(nullptr, buf, CSIDL_PERSONAL, FALSE)) {
        return std::string(buf);
    }
    return {};
}

std::wstring AnsiToWide(std::string_view ansi) {
    if (ansi.empty()) {
        return {};
    }
    const int needed = MultiByteToWideChar(
        CP_ACP, 0, ansi.data(), static_cast<int>(ansi.size()), nullptr, 0);
    if (needed <= 0) {
        return {};
    }
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_ACP, 0, ansi.data(), static_cast<int>(ansi.size()), out.data(), needed);
    return out;
}

std::vector<std::string> ReadLiveVfsFolders(const void* pack_file_manager) {
    std::vector<std::string> out;
    if (pack_file_manager == nullptr) {
        return out;
    }
    const auto* base = static_cast<const uint8_t*>(pack_file_manager);
    const uint32_t raw_count = *reinterpret_cast<const uint32_t*>(base + 0x04);
    const uint32_t count = std::min<uint32_t>(raw_count, static_cast<uint32_t>(kMaxResourceFolders));
    const auto* folders = reinterpret_cast<const TmString*>(base + 0x08);
    out.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        out.emplace_back(ReadTmString(&folders[i]));
    }
    return out;
}

bool DirectoryExistsAnsi(std::string_view ansi_path) {
    const std::wstring wide = AnsiToWide(ansi_path);
    if (wide.empty()) {
        return false;
    }
    std::error_code ec;
    return std::filesystem::is_directory(std::filesystem::path(wide), ec);
}

void LogMountedVfsLayers(const void* pack_file_manager) {
    const std::vector<std::string> layers = ReadLiveVfsFolders(pack_file_manager);
    Logger::Logf(LogLevel::Info, "vfs",
                 "Mounted VFS layers (%zu/%zu, highest priority [0] -> lowest):",
                 layers.size(), kMaxResourceFolders);
    for (size_t i = 0; i < layers.size(); ++i) {
        const bool exists = DirectoryExistsAnsi(layers[i]);
        Logger::Logf(LogLevel::Info, "vfs", "  [%zu] %s (%s)",
                     i, layers[i].c_str(), exists ? "exists" : "not present on disk");
    }
}

void __fastcall DetourSetConfigFolderName(void* self, void* /*edx*/, const TmString* path) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const bool is_active = g_vfs_state.active.load(std::memory_order_acquire);
    const SetConfigFolderNameFn orig_fn = g_vfs_state.orig_set_config_folder;
    if (!is_active) {
        if (orig_fn != nullptr) {
            orig_fn(self, path);
        }
        return;
    }

    const std::string_view incoming = ReadTmString(path);
    const std::string docs_fallback = QueryDocumentsDirAnsi();
    const std::string isolated = BuildIsolatedProfilePath(incoming, g_vfs_state.mode, docs_fallback);

    if (!isolated.empty() && g_vfs_state.rtl.HasStringApi()) {
        // Ensure the isolated profile directory exists before variables.cfg / gil_deviceguid.bin access.
        const std::wstring wide_dir = AnsiToWide(isolated);
        if (!wide_dir.empty()) {
            std::error_code ec;
            std::filesystem::create_directories(std::filesystem::path(wide_dir), ec);
            if (ec) {
                Logger::Logf(LogLevel::Warn, "profile",
                             "Failed to pre-create profile folder '%s' (err=%d)",
                             isolated.c_str(), ec.value());
            }
        }

        const std::string_view mode_str = ToString(g_vfs_state.mode);
        Logger::Logf(LogLevel::Info, "profile",
                     "Profile isolated (%.*s): '%.*s' -> '%s'",
                     static_cast<int>(mode_str.size()), mode_str.data(),
                     static_cast<int>(incoming.size()), incoming.data(),
                     isolated.c_str());

        ScopedTmString redirected(g_vfs_state.rtl, isolated);
        if (redirected.Valid()) {
            orig_fn(self, redirected.Ptr());
            return;
        }
    }

    Logger::Log(LogLevel::Warn, "profile",
                "Falling back to original SetConfigFolderName path (tmstring API unavailable)");
    orig_fn(self, path);
}

void __fastcall DetourAddResourceFolder(void* self, void* /*edx*/, const TmString* folder, bool prepend) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const bool is_active = g_vfs_state.active.load(std::memory_order_acquire);
    const AddResourceFolderFn orig_fn = g_vfs_state.orig_add_resource_folder;
    if (!is_active || g_in_vfs_hook) {
        if (orig_fn != nullptr) {
            orig_fn(self, folder, prepend);
        }
        return;
    }

    const std::string_view incoming = ReadTmString(folder);
    const std::vector<std::string> current = ReadLiveVfsFolders(self);
    const VfsMountPlan plan = PlanVfsMountActions(current, incoming, prepend, g_vfs_state.mode);

    if (!plan.should_mount_overlays) {
        orig_fn(self, folder, prepend);
        Logger::Logf(LogLevel::Debug, "vfs", "AddResourceFolder passthrough: '%.*s' (prepend=%d)",
                     static_cast<int>(incoming.size()), incoming.data(), prepend ? 1 : 0);
        return;
    }

    ScopedReentrancyGuard guard(g_in_vfs_hook);

    if (!plan.evicted_folders.empty()) {
        for (const auto& evicted : plan.evicted_folders) {
            Logger::Logf(LogLevel::Warn, "vfs",
                         "Evicting low-priority VFS folder '%s' to respect MAX_RESOURCE_FOLDERS=%zu",
                         evicted.c_str(), kMaxResourceFolders);
        }
    }

    if (g_vfs_state.rtl.HasStringApi() && g_vfs_state.rtl.remove_resource_folder != nullptr) {
        for (const auto& rm : plan.folders_to_remove) {
            ScopedTmString rm_str(g_vfs_state.rtl, rm);
            if (rm_str.Valid()) {
                g_vfs_state.rtl.remove_resource_folder(self, rm_str.Ptr());
            }
        }
    } else if (!plan.folders_to_remove.empty()) {
        Logger::Log(LogLevel::Warn, "vfs",
                    "RemoveResourceFolder unavailable; cannot reorder existing VFS slots");
    }

    // Mount the engine's incoming data/ or data_<locale>/ folder first.
    orig_fn(self, folder, prepend);

    // Prepend BW overlays at slot [0] in order so Edition sits above Original above stock folders.
    if (g_vfs_state.rtl.HasStringApi()) {
        for (const auto& ov : plan.overlays_to_prepend) {
            ScopedTmString ov_str(g_vfs_state.rtl, ov);
            if (ov_str.Valid()) {
                orig_fn(self, ov_str.Ptr(), true);
            }
        }
    } else {
        Logger::Log(LogLevel::Error, "vfs",
                    "Cannot mount bw_data overlays: TMRtl com::tmstring exports unavailable");
    }

    LogMountedVfsLayers(self);
}

bool InstallVfsProfileOnTmRtl(HMODULE tmrtl, const PatchContext& ctx) {
    g_vfs_state.active.store(false, std::memory_order_release);
    g_vfs_state.mode = ctx.settings.mode;
    g_vfs_state.rtl = TmRtlApi{};
    g_vfs_state.orig_set_config_folder = nullptr;
    g_vfs_state.orig_add_resource_folder = nullptr;

    g_vfs_state.rtl.nilrep = reinterpret_cast<TmStringRepository*>(
        GetProcAddress(tmrtl, kExportTmStringNilrep));
    g_vfs_state.rtl.m_alloc = reinterpret_cast<void*>(
        GetProcAddress(tmrtl, kExportTmStringAlloc));
    g_vfs_state.rtl.replace = reinterpret_cast<TmStringReplaceFn>(
        GetProcAddress(tmrtl, kExportTmStringReplace));
    g_vfs_state.rtl.deallocate = reinterpret_cast<TmStringDeallocateFn>(
        GetProcAddress(tmrtl, kExportTmStringDeallocate));
    g_vfs_state.rtl.remove_resource_folder = reinterpret_cast<RemoveResourceFolderFn>(
        GetProcAddress(tmrtl, kExportRemoveResourceFolder));

    if (!g_vfs_state.rtl.HasStringApi()) {
        Logger::Log(LogLevel::Error, "vfs",
                    "Failed to resolve TMRtl.dll com::tmstring exports (nilrep/m_alloc/replace/deallocate)");
        return false;
    }

    if (g_vfs_state.rtl.remove_resource_folder == nullptr) {
        Logger::Log(LogLevel::Warn, "vfs",
                    "TMRtl.dll RemoveResourceFolder export not found; locale reordering disabled");
    }

    const bool ok_profile = ctx.hooks->CreateExportHook(
        tmrtl,
        kExportSetConfigFolderName,
        reinterpret_cast<void*>(&DetourSetConfigFolderName),
        reinterpret_cast<void**>(&g_vfs_state.orig_set_config_folder),
        "TMRtl::SetConfigFolderName");

    const bool ok_vfs = ctx.hooks->CreateExportHook(
        tmrtl,
        kExportAddResourceFolder,
        reinterpret_cast<void*>(&DetourAddResourceFolder),
        reinterpret_cast<void**>(&g_vfs_state.orig_add_resource_folder),
        "TMRtl::TMPackFileManager::AddResourceFolder");

    if (ok_profile && ok_vfs) {
        g_vfs_state.active.store(true, std::memory_order_release);
        return true;
    }
    return false;
}

void UnloadVfsProfileOnTmRtl(HMODULE /*tmrtl*/) {
    // Guaranteed by HookManager to run strictly AFTER hooks are disabled and detours/trampolines quiesced.
    g_vfs_state.active.store(false, std::memory_order_release);
    g_vfs_state.rtl = TmRtlApi{};
    g_vfs_state.orig_set_config_folder = nullptr;
    g_vfs_state.orig_add_resource_folder = nullptr;
}

} // namespace

std::string_view GetProfileLeafName(LaunchMode mode) {
    switch (mode) {
        case LaunchMode::Edition:  return kProfileLeafEdition;
        case LaunchMode::Original: return kProfileLeafOriginal;
    }
    return kProfileLeafEdition;
}

std::string BuildIsolatedProfilePath(std::string_view original_path,
                                     LaunchMode mode,
                                     std::string_view fallback_documents_dir) {
    const std::string_view target_leaf = GetProfileLeafName(mode);
    const std::string normalized = NormalizeBackslashes(original_path);

    if (!normalized.empty()) {
        const size_t sep = normalized.rfind('\\');
        if (sep != std::string::npos && sep > 0) {
            const std::string_view parent(normalized.data(), sep);
            const std::string_view parent_leaf = ExtractLeafName(parent);
            if (EqualsIgnoreCase(parent_leaf, "My Games")) {
                std::string result(parent);
                result.push_back('\\');
                result.append(target_leaf);
                return result;
            }
        }
    }

    const std::string norm_docs = NormalizeBackslashes(fallback_documents_dir);
    if (!norm_docs.empty()) {
        std::string result = norm_docs;
        result.append("\\My Games\\");
        result.append(target_leaf);
        return result;
    }

    if (!normalized.empty()) {
        const size_t sep = normalized.rfind('\\');
        if (sep != std::string::npos && sep > 0) {
            std::string result(normalized.data(), sep + 1);
            result.append(target_leaf);
            return result;
        }
    }

    return std::string(target_leaf);
}

VfsFolderKind ClassifyVfsFolder(std::string_view folder_path) {
    const std::string leaf = ToLowerCopy(ExtractLeafName(folder_path));
    if (leaf.empty()) {
        return VfsFolderKind::Other;
    }
    if (leaf == "base") {
        return VfsFolderKind::Base;
    }
    if (leaf == "data") {
        return VfsFolderKind::MainData;
    }
    if (leaf.size() > 5 && leaf.compare(0, 5, "data_") == 0) {
        return VfsFolderKind::LocaleData;
    }
    if (leaf == kOverlayFolderOriginal) {
        return VfsFolderKind::BwOriginal;
    }
    if (leaf == kOverlayFolderEdition) {
        return VfsFolderKind::BwEdition;
    }
    return VfsFolderKind::Other;
}

std::string DeriveSiblingOverlayPath(std::string_view data_folder_path,
                                     std::string_view overlay_leaf) {
    const std::string_view trimmed = StripTrailingSlashes(data_folder_path);
    const size_t sep = FindLastSeparator(trimmed);
    if (sep == std::string_view::npos) {
        return std::string(overlay_leaf);
    }
    std::string result(trimmed.substr(0, sep + 1));
    result.append(overlay_leaf);
    return result;
}

VfsMountPlan PlanVfsMountActions(const std::vector<std::string>& current_folders,
                                 std::string_view incoming_folder,
                                 bool /*prepend*/,
                                 LaunchMode mode) {
    VfsMountPlan plan{};
    const VfsFolderKind incoming_kind = ClassifyVfsFolder(incoming_folder);

    const bool has_main_data_already = std::any_of(
        current_folders.begin(), current_folders.end(),
        [](const std::string& f) { return ClassifyVfsFolder(f) == VfsFolderKind::MainData; });

    // In TMKernel::FUN_68024ab0, mount order is: ../base -> -data2 -> data -> data_<locale>.
    // A folder named "data_*" arriving BEFORE main "data" is a -data2 folder, not a locale layer.
    const bool is_main_data = (incoming_kind == VfsFolderKind::MainData);
    const bool is_locale_after_data =
        (incoming_kind == VfsFolderKind::LocaleData && has_main_data_already);
    if (!is_main_data && !is_locale_after_data) {
        return plan;
    }

    plan.should_mount_overlays = true;

    // Prepend order: bw_data_original first, then bw_data_edition on top in Edition mode.
    const std::string original_overlay =
        DeriveSiblingOverlayPath(incoming_folder, kOverlayFolderOriginal);
    plan.overlays_to_prepend.push_back(original_overlay);
    if (mode == LaunchMode::Edition) {
        const std::string edition_overlay =
            DeriveSiblingOverlayPath(incoming_folder, kOverlayFolderEdition);
        plan.overlays_to_prepend.push_back(edition_overlay);
    }

    // Separate existing BW overlays (removed temporarily so incoming lands beneath them
    // before re-prepending) from non-BW engine folders.
    struct NonBwEntry {
        std::string path;
        VfsFolderKind kind;
    };
    std::vector<NonBwEntry> non_bw;
    non_bw.reserve(current_folders.size());

    const std::string incoming_key = NormalizePathKey(incoming_folder);
    bool incoming_already_present = false;

    for (const auto& f : current_folders) {
        const VfsFolderKind k = ClassifyVfsFolder(f);
        if (k == VfsFolderKind::BwOriginal || k == VfsFolderKind::BwEdition) {
            plan.folders_to_remove.push_back(f);
        } else {
            if (NormalizePathKey(f) == incoming_key) {
                incoming_already_present = true;
            }
            non_bw.push_back(NonBwEntry{f, k});
        }
    }

    // Reserve all required BW overlay slots plus the incoming data/data_<locale> slot so
    // MAX_RESOURCE_FOLDERS (4) is never exceeded and bw_data_edition / bw_data_original never drop.
    const size_t needed_for_new =
        plan.overlays_to_prepend.size() + (incoming_already_present ? 0u : 1u);
    const size_t max_non_bw =
        (needed_for_new < kMaxResourceFolders) ? (kMaxResourceFolders - needed_for_new) : 0u;

    auto evict_at = [&](size_t idx) {
        plan.folders_to_remove.push_back(non_bw[idx].path);
        plan.evicted_folders.push_back(non_bw[idx].path);
        non_bw.erase(non_bw.begin() + static_cast<ptrdiff_t>(idx));
    };

    auto evict_where = [&](auto&& predicate) {
        while (non_bw.size() > max_non_bw) {
            bool erased = false;
            for (size_t i = non_bw.size(); i-- > 0;) {
                if (predicate(i, non_bw[i])) {
                    evict_at(i);
                    erased = true;
                    break;
                }
            }
            if (!erased) {
                break;
            }
        }
    };

    // Eviction priority (lowest value first):
    // 1. Base ("../base", empty placeholder in stock Steam EN & RU)
    evict_where([](size_t, const NonBwEntry& e) { return e.kind == VfsFolderKind::Base; });

    // 2. Any folder below MainData in priority (mounted before data/, e.g. -data2 even if named "data_mod")
    evict_where([&](size_t idx, const NonBwEntry& e) {
        if (e.kind == VfsFolderKind::MainData) {
            return false;
        }
        auto main_it = std::find_if(non_bw.begin(), non_bw.end(), [](const NonBwEntry& x) {
            return x.kind == VfsFolderKind::MainData;
        });
        if (main_it == non_bw.end()) {
            return true; // Incoming itself is MainData: all pre-existing entries were mounted before data/.
        }
        const size_t main_idx = static_cast<size_t>(main_it - non_bw.begin());
        return idx > main_idx;
    });

    // 3. Any remaining non-MainData folder (Other / older locale layers) from lowest priority upward.
    evict_where([](size_t, const NonBwEntry& e) { return e.kind != VfsFolderKind::MainData; });

    // 4. Hard safety guarantee: never allow remaining + incoming + BW overlays to exceed 4.
    while (non_bw.size() > max_non_bw) {
        evict_at(non_bw.size() - 1);
    }

    return plan;
}

bool RegisterVfsProfilePatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
        "vfs_profile",
        "TMRtl.dll",
        &InstallVfsProfileOnTmRtl,
        &UnloadVfsProfileOnTmRtl,
        /*required=*/true);
}

} // namespace bw
