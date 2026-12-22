#pragma once

#include "common/bw_settings.h"
#include "hook/hook_manager.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace bw {

// Hardcoded VFS resource folder array capacity inside TMRtl.dll::TMPackFileManager.
inline constexpr size_t kMaxResourceFolders = 4;

inline constexpr std::string_view kProfileLeafEdition = "Utopia City BW Edition";
inline constexpr std::string_view kProfileLeafOriginal = "Utopia City BW Original";
inline constexpr std::string_view kOverlayFolderOriginal = "bw_data_original";
inline constexpr std::string_view kOverlayFolderEdition = "bw_data_edition";

// Additional TMRtl.dll exports used alongside kExportAddResourceFolder / kExportSetConfigFolderName
// (verified identical in Steam EN 2006 and Steam RU 2005).
inline constexpr const char* kExportRemoveResourceFolder =
    "?RemoveResourceFolder@TMPackFileManager@@QAEXABVtmstring@com@@@Z";
inline constexpr const char* kExportTmStringNilrep =
    "?nilrep@tmstring@com@@0Urepository@12@A";
inline constexpr const char* kExportTmStringAlloc =
    "?m_alloc@repository@tmstring@com@@2Vtmstring_allocator@3@A";
inline constexpr const char* kExportTmStringReplace =
    "?replace@tmstring@com@@QAEAAV12@IIPBDI@Z";
inline constexpr const char* kExportTmStringDeallocate =
    "?deallocate@tmstring_allocator@com@@QAEXPADI@Z";

enum class VfsFolderKind {
    Base,
    MainData,
    LocaleData,
    BwOriginal,
    BwEdition,
    Other
};

struct VfsMountPlan {
    bool should_mount_overlays = false;
    std::vector<std::string> folders_to_remove;
    std::vector<std::string> evicted_folders;
    // Ordered as calls to AddResourceFolder(path, /*prepend=*/true):
    // Edition mode: { bw_data_original, bw_data_edition } -> slot [0] is bw_data_edition.
    // Original mode: { bw_data_original } -> slot [0] is bw_data_original.
    std::vector<std::string> overlays_to_prepend;
};

// Returns the isolated profile leaf folder name for the active BW launch mode.
std::string_view GetProfileLeafName(LaunchMode mode);

// Computes the isolated profile folder path (<Documents>\My Games\Utopia City BW Edition|Original)
// from the engine's incoming config folder path and an optional Documents fallback directory.
std::string BuildIsolatedProfilePath(std::string_view original_path,
                                     LaunchMode mode,
                                     std::string_view fallback_documents_dir = {});

// Classifies an incoming TMPackFileManager::AddResourceFolder path by its leaf directory name.
VfsFolderKind ClassifyVfsFolder(std::string_view folder_path);

// Derives a sibling overlay path (e.g. "..\data" + "bw_data_original" -> "..\bw_data_original").
std::string DeriveSiblingOverlayPath(std::string_view data_folder_path,
                                     std::string_view overlay_leaf);

// Pure planner for TMPackFileManager::AddResourceFolder hook execution.
// Guarantees bw_data_edition > bw_data_original > data_<locale> > data priority within
// TMPackFileManager's hardcoded 4-slot limit (MAX_RESOURCE_FOLDERS = 4).
VfsMountPlan PlanVfsMountActions(const std::vector<std::string>& current_folders,
                                 std::string_view incoming_folder,
                                 bool prepend,
                                 LaunchMode mode);

// Registers the TMRtl.dll VFS overlay & profile isolation patch with HookManager.
bool RegisterVfsProfilePatch(HookManager& hooks);

} // namespace bw
