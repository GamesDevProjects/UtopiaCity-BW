#include "test_harness.h"

#include "common/bw_signatures.h"
#include "hook/hook_manager.h"
#include "hook/patch_vfs_profile.h"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace {

std::string GetEnvTrimmed(const char* name) {
    const char* val = std::getenv(name);
    if (!val) {
        return {};
    }
    std::string s(val);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t')) {
        ++start;
    }
    return s.substr(start);
}

std::string NormalizeKeyForSim(std::string_view s) {
    while (!s.empty() && (s.back() == '\\' || s.back() == '/')) {
        s.remove_suffix(1);
    }
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '/') {
            out.push_back('\\');
        } else if (c >= 'A' && c <= 'Z') {
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            out.push_back(c);
        }
    }
    return out;
}

// Simulates TMPackFileManager's exact 4-slot resource folder stack and applies our VFS hook planner.
class FakePackFileManager {
public:
    bool AddRaw(const std::string& folder, bool prepend) {
        const std::string key = NormalizeKeyForSim(folder);
        for (const auto& existing : folders_) {
            if (NormalizeKeyForSim(existing) == key) {
                return true; // Duplicate ignored by engine (_mbsicmp == 0).
            }
        }
        if (folders_.size() >= bw::kMaxResourceFolders) {
            overflow_hits_++;
            return false; // "MAX_RESOURCE_FOLDERS reached"
        }
        if (prepend && !folders_.empty()) {
            folders_.insert(folders_.begin(), folder);
        } else {
            folders_.push_back(folder);
        }
        return true;
    }

    void RemoveRaw(const std::string& folder) {
        const std::string key = NormalizeKeyForSim(folder);
        auto it = std::find_if(folders_.begin(), folders_.end(), [&](const std::string& existing) {
            return NormalizeKeyForSim(existing) == key;
        });
        if (it != folders_.end()) {
            folders_.erase(it);
        }
    }

    void HookedAdd(const std::string& folder, bool prepend, bw::LaunchMode mode) {
        const bw::VfsMountPlan plan = bw::PlanVfsMountActions(folders_, folder, prepend, mode);
        if (!plan.should_mount_overlays) {
            AddRaw(folder, prepend);
            return;
        }
        for (const auto& rm : plan.folders_to_remove) {
            RemoveRaw(rm);
        }
        AddRaw(folder, prepend);
        for (const auto& ov : plan.overlays_to_prepend) {
            AddRaw(ov, true);
        }
    }

    const std::vector<std::string>& Folders() const noexcept { return folders_; }
    int OverflowHits() const noexcept { return overflow_hits_; }

private:
    std::vector<std::string> folders_;
    int overflow_hits_ = 0;
};

// Inspects a PE32 file's export table on disk to verify a symbol is exported (no LoadLibrary).
bool PeFileExportsSymbol(const std::filesystem::path& pe_path, std::string_view symbol_name) {
    std::ifstream in(pe_path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return false;
    }
    const std::streamoff end_pos = in.tellg();
    if (end_pos <= static_cast<std::streamoff>(sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    const size_t file_size = static_cast<size_t>(end_pos);
    std::vector<uint8_t> buf(file_size);
    in.seekg(0, std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(file_size))) {
        return false;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) {
        return false;
    }
    const size_t nt_off = static_cast<size_t>(dos->e_lfanew);
    if (nt_off + sizeof(IMAGE_NT_HEADERS32) > file_size) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf.data() + nt_off);
    const size_t sec_off = nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) +
                           nt->FileHeader.SizeOfOptionalHeader;
    const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(buf.data() + sec_off);

    auto rva_to_off = [&](uint32_t rva, size_t& out) -> bool {
        if (rva < nt->OptionalHeader.SizeOfHeaders && rva < file_size) {
            out = rva;
            return true;
        }
        for (uint16_t i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            const uint32_t span = std::max(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
            if (rva >= secs[i].VirtualAddress && (rva - secs[i].VirtualAddress) < span) {
                const uint32_t delta = rva - secs[i].VirtualAddress;
                if (delta < secs[i].SizeOfRawData &&
                    static_cast<size_t>(secs[i].PointerToRawData) + delta < file_size) {
                    out = static_cast<size_t>(secs[i].PointerToRawData) + delta;
                    return true;
                }
            }
        }
        return false;
    };

    const auto& exp_entry = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    size_t exp_off = 0;
    if (exp_entry.VirtualAddress == 0 || !rva_to_off(exp_entry.VirtualAddress, exp_off)) {
        return false;
    }
    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(buf.data() + exp_off);
    size_t names_off = 0;
    if (!rva_to_off(exp->AddressOfNames, names_off)) {
        return false;
    }
    const auto* name_rvas = reinterpret_cast<const uint32_t*>(buf.data() + names_off);
    for (uint32_t i = 0; i < exp->NumberOfNames; ++i) {
        size_t s_off = 0;
        if (!rva_to_off(name_rvas[i], s_off)) {
            continue;
        }
        const char* s = reinterpret_cast<const char*>(buf.data() + s_off);
        const void* nul = std::memchr(s, '\0', file_size - s_off);
        if (nul && std::string_view(s, static_cast<size_t>(static_cast<const char*>(nul) - s)) ==
                       symbol_name) {
            return true;
        }
    }
    return false;
}

} // namespace

BW_TEST(ProfileIsolationPathsEditionAndOriginal) {
    const std::string stock = "C:\\Users\\TestUser\\Documents\\My Games\\Utopia City";

    BW_EXPECT(bw::BuildIsolatedProfilePath(stock, bw::LaunchMode::Edition) ==
              "C:\\Users\\TestUser\\Documents\\My Games\\Utopia City BW Edition");
    BW_EXPECT(bw::BuildIsolatedProfilePath(stock, bw::LaunchMode::Original) ==
              "C:\\Users\\TestUser\\Documents\\My Games\\Utopia City BW Original");

    // Trailing slash and forward slashes normalized cleanly.
    BW_EXPECT(bw::BuildIsolatedProfilePath("C:/Users/TestUser/Documents/My Games/Utopia City/",
                                           bw::LaunchMode::Edition) ==
              "C:\\Users\\TestUser\\Documents\\My Games\\Utopia City BW Edition");

    // Switching from an existing BW profile path isolates to the requested active mode.
    BW_EXPECT(bw::BuildIsolatedProfilePath(
                  "C:\\Users\\TestUser\\Documents\\My Games\\Utopia City BW Original",
                  bw::LaunchMode::Edition) ==
              "C:\\Users\\TestUser\\Documents\\My Games\\Utopia City BW Edition");

    // Empty or non-"My Games" incoming path falls back to <Documents>\My Games\Utopia City BW ...
    BW_EXPECT(bw::BuildIsolatedProfilePath("", bw::LaunchMode::Original,
                                           "C:\\Users\\TestUser\\Documents") ==
              "C:\\Users\\TestUser\\Documents\\My Games\\Utopia City BW Original");
    BW_EXPECT(bw::BuildIsolatedProfilePath("D:\\CustomConfig\\Stock", bw::LaunchMode::Edition,
                                           "C:\\Users\\TestUser\\Documents\\") ==
              "C:\\Users\\TestUser\\Documents\\My Games\\Utopia City BW Edition");
}

BW_TEST(VfsFolderClassificationAndSiblingOverlayPaths) {
    BW_EXPECT(bw::ClassifyVfsFolder("../base") == bw::VfsFolderKind::Base);
    BW_EXPECT(bw::ClassifyVfsFolder("..\\BASE\\") == bw::VfsFolderKind::Base);
    BW_EXPECT(bw::ClassifyVfsFolder("..\\data") == bw::VfsFolderKind::MainData);
    BW_EXPECT(bw::ClassifyVfsFolder("E:\\Games\\Utopia City\\Data/") == bw::VfsFolderKind::MainData);
    BW_EXPECT(bw::ClassifyVfsFolder("data") == bw::VfsFolderKind::MainData);
    BW_EXPECT(bw::ClassifyVfsFolder("..\\data_ru") == bw::VfsFolderKind::LocaleData);
    BW_EXPECT(bw::ClassifyVfsFolder("../DATA_EN/") == bw::VfsFolderKind::LocaleData);
    BW_EXPECT(bw::ClassifyVfsFolder("../data_") == bw::VfsFolderKind::Other);
    BW_EXPECT(bw::ClassifyVfsFolder("../metadata") == bw::VfsFolderKind::Other);
    BW_EXPECT(bw::ClassifyVfsFolder("..\\bw_data_original") == bw::VfsFolderKind::BwOriginal);
    BW_EXPECT(bw::ClassifyVfsFolder("../bw_data_edition/") == bw::VfsFolderKind::BwEdition);
    BW_EXPECT(bw::ClassifyVfsFolder("../custom_mod") == bw::VfsFolderKind::Other);

    BW_EXPECT(bw::DeriveSiblingOverlayPath("..\\data", bw::kOverlayFolderOriginal) ==
              "..\\bw_data_original");
    BW_EXPECT(bw::DeriveSiblingOverlayPath("../data/", bw::kOverlayFolderEdition) ==
              "../bw_data_edition");
    BW_EXPECT(bw::DeriveSiblingOverlayPath("E:\\Games\\UC\\data_ru", bw::kOverlayFolderOriginal) ==
              "E:\\Games\\UC\\bw_data_original");
    BW_EXPECT(bw::DeriveSiblingOverlayPath("data", bw::kOverlayFolderEdition) ==
              "bw_data_edition");
}

BW_TEST(VfsMountOrderOriginalAndEditionStandardSteam) {
    // BW Original: [0] bw_data_original > [1] data > [2] ../base
    {
        FakePackFileManager vfs;
        vfs.HookedAdd("../base", true, bw::LaunchMode::Original);
        vfs.HookedAdd("..\\data", true, bw::LaunchMode::Original);

        BW_EXPECT(vfs.OverflowHits() == 0);
        BW_EXPECT(vfs.Folders().size() == 3);
        BW_EXPECT(vfs.Folders()[0] == "..\\bw_data_original");
        BW_EXPECT(vfs.Folders()[1] == "..\\data");
        BW_EXPECT(vfs.Folders()[2] == "../base");
    }

    // BW Edition: [0] bw_data_edition > [1] bw_data_original > [2] data > [3] ../base
    {
        FakePackFileManager vfs;
        vfs.HookedAdd("../base", true, bw::LaunchMode::Edition);
        vfs.HookedAdd("..\\data", true, bw::LaunchMode::Edition);

        BW_EXPECT(vfs.OverflowHits() == 0);
        BW_EXPECT(vfs.Folders().size() == 4);
        BW_EXPECT(vfs.Folders()[0] == "..\\bw_data_edition");
        BW_EXPECT(vfs.Folders()[1] == "..\\bw_data_original");
        BW_EXPECT(vfs.Folders()[2] == "..\\data");
        BW_EXPECT(vfs.Folders()[3] == "../base");
    }
}

BW_TEST(VfsMountOrderWithLocaleAndMaxFolderCap) {
    // BW Original + -locale ru: [0] bw_data_original > [1] data_ru > [2] data > [3] ../base
    {
        FakePackFileManager vfs;
        vfs.HookedAdd("../base", true, bw::LaunchMode::Original);
        vfs.HookedAdd("..\\data", true, bw::LaunchMode::Original);
        vfs.HookedAdd("..\\data_ru", true, bw::LaunchMode::Original);

        BW_EXPECT(vfs.OverflowHits() == 0);
        BW_EXPECT(vfs.Folders().size() == 4);
        BW_EXPECT(vfs.Folders()[0] == "..\\bw_data_original");
        BW_EXPECT(vfs.Folders()[1] == "..\\data_ru");
        BW_EXPECT(vfs.Folders()[2] == "..\\data");
        BW_EXPECT(vfs.Folders()[3] == "../base");
    }

    // BW Edition + -locale ru: evicts ../base so all 4 real layers fit cleanly in MAX_RESOURCE_FOLDERS=4.
    {
        FakePackFileManager vfs;
        vfs.HookedAdd("../base", true, bw::LaunchMode::Edition);
        vfs.HookedAdd("..\\data", true, bw::LaunchMode::Edition);
        vfs.HookedAdd("..\\data_ru", true, bw::LaunchMode::Edition);

        BW_EXPECT(vfs.OverflowHits() == 0);
        BW_EXPECT(vfs.Folders().size() == 4);
        BW_EXPECT(vfs.Folders()[0] == "..\\bw_data_edition");
        BW_EXPECT(vfs.Folders()[1] == "..\\bw_data_original");
        BW_EXPECT(vfs.Folders()[2] == "..\\data_ru");
        BW_EXPECT(vfs.Folders()[3] == "..\\data");
    }

    // BW Edition + -data2 + -locale ru: evicts ../base and -data2, keeping Edition > Original > locale > data.
    {
        FakePackFileManager vfs;
        vfs.HookedAdd("../base", true, bw::LaunchMode::Edition);
        vfs.HookedAdd("..\\extra_data2", true, bw::LaunchMode::Edition);
        vfs.HookedAdd("..\\data", true, bw::LaunchMode::Edition);
        vfs.HookedAdd("..\\data_ru", true, bw::LaunchMode::Edition);

        BW_EXPECT(vfs.OverflowHits() == 0);
        BW_EXPECT(vfs.Folders().size() == 4);
        BW_EXPECT(vfs.Folders()[0] == "..\\bw_data_edition");
        BW_EXPECT(vfs.Folders()[1] == "..\\bw_data_original");
        BW_EXPECT(vfs.Folders()[2] == "..\\data_ru");
        BW_EXPECT(vfs.Folders()[3] == "..\\data");
    }
    // Regression: BW Edition + -data2 named "../data_mod" + "../data" + -locale "../data_ru".
    // "../data_mod" arrives before "../data" and MUST NOT be misclassified as locale or block bw_data_edition.
    {
        FakePackFileManager vfs;
        vfs.HookedAdd("../base", true, bw::LaunchMode::Edition);
        vfs.HookedAdd("../data_mod", true, bw::LaunchMode::Edition);
        BW_EXPECT(vfs.Folders().size() == 2);
        BW_EXPECT(vfs.Folders()[0] == "../data_mod");

        vfs.HookedAdd("../data", true, bw::LaunchMode::Edition);
        BW_EXPECT(vfs.OverflowHits() == 0);
        BW_EXPECT(vfs.Folders().size() == 4);
        BW_EXPECT(vfs.Folders()[0] == "../bw_data_edition");
        BW_EXPECT(vfs.Folders()[1] == "../bw_data_original");
        BW_EXPECT(vfs.Folders()[2] == "../data");
        BW_EXPECT(vfs.Folders()[3] == "../data_mod");

        vfs.HookedAdd("../data_ru", true, bw::LaunchMode::Edition);
        BW_EXPECT(vfs.OverflowHits() == 0);
        BW_EXPECT(vfs.Folders().size() == 4);
        BW_EXPECT(vfs.Folders()[0] == "../bw_data_edition");
        BW_EXPECT(vfs.Folders()[1] == "../bw_data_original");
        BW_EXPECT(vfs.Folders()[2] == "../data_ru");
        BW_EXPECT(vfs.Folders()[3] == "../data");
    }

    // Duplicate data mount call must remain idempotent without spurious eviction.
    {
        FakePackFileManager vfs;
        vfs.HookedAdd("../base", true, bw::LaunchMode::Edition);
        vfs.HookedAdd("..\\data", true, bw::LaunchMode::Edition);
        vfs.HookedAdd("..\\data", true, bw::LaunchMode::Edition);

        BW_EXPECT(vfs.OverflowHits() == 0);
        BW_EXPECT(vfs.Folders().size() == 4);
        BW_EXPECT(vfs.Folders()[0] == "..\\bw_data_edition");
        BW_EXPECT(vfs.Folders()[1] == "..\\bw_data_original");
        BW_EXPECT(vfs.Folders()[2] == "..\\data");
        BW_EXPECT(vfs.Folders()[3] == "../base");
    }
}

BW_TEST(ResolveGamePathsAndDllNameMatching) {
    const auto p1 = bw::ResolveGamePaths(std::filesystem::path("E:\\Games\\Utopia City\\Bin"));
    BW_EXPECT(p1.game_root == std::filesystem::path("E:\\Games\\Utopia City"));
    BW_EXPECT(p1.bin_dir == std::filesystem::path("E:\\Games\\Utopia City\\Bin"));

    BW_EXPECT(bw::DllNamesEqual("TMRtl.dll", L"tmrtl.dll"));
    BW_EXPECT(bw::DllNamesEqual("TMD3DGil.dll", L"TMD3DGIL.DLL"));
    BW_EXPECT(!bw::DllNamesEqual("TMRtl.dll", L"TMKernel.dll"));
    BW_EXPECT(!bw::DllNamesEqual("TMRtl.dll", L"TMRtl.dl"));
}

BW_TEST(HookManagerLdrNotificationLifecycle) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());

    static bool g_kernel32_callback_ran = false;
    static HMODULE g_dynamic_loaded_mod = nullptr;
    static HMODULE g_dynamic_unloaded_mod = nullptr;
    static int g_dynamic_load_count = 0;
    g_kernel32_callback_ran = false;
    g_dynamic_loaded_mod = nullptr;
    g_dynamic_unloaded_mod = nullptr;
    g_dynamic_load_count = 0;

    BW_EXPECT(hooks.RegisterModulePatch(
        "test_already_loaded_kernel32",
        "kernel32.dll",
        [](HMODULE mod, const bw::PatchContext& /*ctx*/) -> bool {
            g_kernel32_callback_ran = (mod != nullptr);
            return true;
        }));

    // Register a patch for a benign system DLL loaded dynamically below to verify
    // loader-lock-safe LdrRegisterDllNotification recording + synchronous outside-loader-lock
    // installation before LoadLibraryA/LoadLibraryW returns, plus safe teardown on FreeLibrary.
    BW_EXPECT(hooks.RegisterModulePatch(
        "test_dynamic_lz32",
        "lz32.dll",
        [](HMODULE mod, const bw::PatchContext& /*ctx*/) -> bool {
            g_dynamic_loaded_mod = mod;
            ++g_dynamic_load_count;
            return true;
        },
        [](HMODULE mod) {
            g_dynamic_unloaded_mod = mod;
        }));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Edition;
    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsInitialized());
    BW_EXPECT(hooks.IsLdrNotificationRegistered());
    BW_EXPECT(!hooks.HasRequiredPatchFailed());
    BW_EXPECT(g_kernel32_callback_ran);

    // Registering new patches after Initialize() must be refused cleanly.
    BW_EXPECT(!hooks.RegisterModulePatch(
        "late_patch", "TMRtl.dll", [](HMODULE, const bw::PatchContext&) { return true; }));

    const bool was_loaded = (GetModuleHandleW(L"lz32.dll") != nullptr);
    HMODULE h_lz32 = LoadLibraryA("lz32.dll");
    BW_EXPECT(h_lz32 != nullptr);
    if (h_lz32 != nullptr) {
        // Must have fired synchronously outside the loader lock before LoadLibraryA returned.
        BW_EXPECT(g_dynamic_loaded_mod == h_lz32);
        BW_EXPECT(g_dynamic_load_count == 1);

        // HookManager pins hooked modules until Shutdown() so cascading FreeLibrary cannot
        // unmap hooked code while hooks are still active.
        FreeLibrary(h_lz32);
        BW_EXPECT(GetModuleHandleW(L"lz32.dll") == h_lz32);
        BW_EXPECT(g_dynamic_unloaded_mod == nullptr);
    }

    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsLdrNotificationRegistered());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
    if (h_lz32 != nullptr) {
        BW_EXPECT(g_dynamic_unloaded_mod == h_lz32);
        if (!was_loaded) {
            // Confirm HookManager released its module pin cleanly during Shutdown().
            BW_EXPECT(GetModuleHandleW(L"lz32.dll") == nullptr);
        }
    }
}

BW_TEST(HookManagerConcurrentLoadWaitsForHookActivation) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT_MSG(GetModuleHandleW(L"lz32.dll") == nullptr,
                  "lz32.dll must not be preloaded before concurrent load test");

    // Two-threaded regression test: Thread B drains the lz32.dll load event and begins
    // installing its patch while Thread A concurrently calls LoadLibraryA("lz32.dll").
    // Thread A MUST NOT return from LoadLibraryA until Thread B has finished activating the patch.
    static HANDLE g_evt_b_in_onload = nullptr;
    static HANDLE g_evt_a_entering_load = nullptr;
    static std::atomic<bool> g_patch_activated{false};
    static std::atomic<bool> g_b_saw_a_signal{false};

    g_evt_b_in_onload = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_evt_a_entering_load = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_patch_activated.store(false, std::memory_order_release);
    g_b_saw_a_signal.store(false, std::memory_order_release);

    BW_EXPECT(g_evt_b_in_onload != nullptr);
    BW_EXPECT(g_evt_a_entering_load != nullptr);

    BW_EXPECT(hooks.RegisterModulePatch(
        "test_concurrent_lz32",
        "lz32.dll",
        [](HMODULE /*mod*/, const bw::PatchContext& /*ctx*/) -> bool {
            SetEvent(g_evt_b_in_onload);
            const DWORD a_wait = WaitForSingleObject(g_evt_a_entering_load, 3000);
            g_b_saw_a_signal.store(a_wait == WAIT_OBJECT_0, std::memory_order_release);
            // Hold lifecycle_mutex_ long enough for Thread A's LoadLibraryA to complete
            // orig_LoadLibraryExW and block waiting for hook activation.
            Sleep(60);
            g_patch_activated.store(true, std::memory_order_release);
            return true;
        }));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Edition;
    BW_EXPECT(hooks.Initialize(ctx));
    // Verify callback did NOT already fire during Initialize() (lz32.dll was not preloaded).
    BW_EXPECT(WaitForSingleObject(g_evt_b_in_onload, 0) == WAIT_TIMEOUT);

    HMODULE h_b = nullptr;
    std::thread thread_b([&]() {
        h_b = LoadLibraryA("lz32.dll");
    });

    const DWORD wait_res = WaitForSingleObject(g_evt_b_in_onload, 3000);
    BW_EXPECT(wait_res == WAIT_OBJECT_0);

    // Signal Thread B and concurrently call LoadLibraryA on Thread A.
    SetEvent(g_evt_a_entering_load);
    HMODULE h_a = LoadLibraryA("lz32.dll");
    const bool active_on_thread_a_return = g_patch_activated.load(std::memory_order_acquire);

    BW_EXPECT(h_a != nullptr);
    BW_EXPECT_MSG(active_on_thread_a_return,
                  "Thread A returned from LoadLibraryA before Thread B finished activating hooks");

    thread_b.join();
    BW_EXPECT(g_b_saw_a_signal.load(std::memory_order_acquire));
    BW_EXPECT(h_b != nullptr);
    if (h_a != nullptr) {
        FreeLibrary(h_a);
    }
    if (h_b != nullptr) {
        FreeLibrary(h_b);
    }

    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
    CloseHandle(g_evt_b_in_onload);
    CloseHandle(g_evt_a_entering_load);
    g_evt_b_in_onload = nullptr;
    g_evt_a_entering_load = nullptr;
}

namespace {

__declspec(noinline) int __cdecl DummyHookTarget(int x) {
    volatile int y = x + 10;
    return y * 2;
}

using DummyHookTargetFn = int(__cdecl*)(int);
DummyHookTargetFn g_orig_dummy_target = nullptr;
int g_dummy_detour_calls = 0;

int __cdecl DummyHookDetour(int x) {
    bw::ScopedPatchDetourGuard guard(bw::HookManager::Instance());
    ++g_dummy_detour_calls;
    return g_orig_dummy_target(x) + 1;
}

std::string CurrentExeNameAscii() {
    char buf[MAX_PATH]{};
    const DWORD len = GetModuleFileNameA(nullptr, buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return {};
    }
    const std::string_view full(buf, len);
    const size_t sep = full.find_last_of("\\/");
    return std::string(sep == std::string_view::npos ? full : full.substr(sep + 1));
}

} // namespace

BW_TEST(HookManagerRequiredPatchFailureRollsBackInitialize) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());

    const std::string exe_name = CurrentExeNameAscii();
    BW_EXPECT(!exe_name.empty());

    static bool g_first_patch_unloaded = false;
    g_first_patch_unloaded = false;
    g_orig_dummy_target = nullptr;
    g_dummy_detour_calls = 0;

    BW_EXPECT(hooks.RegisterModulePatch(
        "test_first_succeeds",
        exe_name,
        [](HMODULE mod, const bw::PatchContext& ctx) -> bool {
            return ctx.hooks->CreateAddressHook(
                mod,
                reinterpret_cast<void*>(&DummyHookTarget),
                reinterpret_cast<void*>(&DummyHookDetour),
                reinterpret_cast<void**>(&g_orig_dummy_target),
                "DummyHookTarget");
        },
        [](HMODULE) {
            g_first_patch_unloaded = true;
            g_orig_dummy_target = nullptr;
        },
        /*required=*/true));

    BW_EXPECT(hooks.RegisterModulePatch(
        "test_second_fails_required",
        exe_name,
        [](HMODULE, const bw::PatchContext&) -> bool { return false; },
        nullptr,
        /*required=*/true));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Edition;
    // Initialize MUST fail, roll back the first patch's hook, and leave HookManager uninitialized.
    BW_EXPECT(!hooks.Initialize(ctx));
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsLdrNotificationRegistered());
    BW_EXPECT(g_first_patch_unloaded);

    // Calling the target must execute the unhooked original function (not the rolled-back detour).
    BW_EXPECT(DummyHookTarget(5) == 30);
    BW_EXPECT(g_dummy_detour_calls == 0);
}

BW_TEST(HookManagerTeardownDisablesHooksBeforeOnUnload) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());

    const std::string exe_name = CurrentExeNameAscii();
    BW_EXPECT(!exe_name.empty());

    static bool g_hook_was_disabled_before_unload = false;
    g_hook_was_disabled_before_unload = false;
    g_orig_dummy_target = nullptr;
    g_dummy_detour_calls = 0;

    BW_EXPECT(hooks.RegisterModulePatch(
        "test_teardown_order",
        exe_name,
        [](HMODULE mod, const bw::PatchContext& ctx) -> bool {
            return ctx.hooks->CreateAddressHook(
                mod,
                reinterpret_cast<void*>(&DummyHookTarget),
                reinterpret_cast<void*>(&DummyHookDetour),
                reinterpret_cast<void**>(&g_orig_dummy_target),
                "DummyHookTarget");
        },
        [](HMODULE) {
            // Hooks MUST already be disabled before on_unload() runs, so calling the target
            // here must invoke the original function (30), never the detour (31).
            const int before = g_dummy_detour_calls;
            const int val = DummyHookTarget(5);
            g_hook_was_disabled_before_unload = (val == 30 && g_dummy_detour_calls == before);
            g_orig_dummy_target = nullptr;
        },
        /*required=*/true));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Edition;
    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(DummyHookTarget(5) == 31);
    BW_EXPECT(g_dummy_detour_calls == 1);

    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
    BW_EXPECT(g_hook_was_disabled_before_unload);
    BW_EXPECT(DummyHookTarget(5) == 30);
    BW_EXPECT(g_dummy_detour_calls == 1);

    // Verify GetModuleImageRangeForAddress covers the full module image (both ILT thunks and real bodies).
    uintptr_t img_start = 0;
    uintptr_t img_end = 0;
    BW_EXPECT(bw::HookManager::GetModuleImageRangeForAddress(
        reinterpret_cast<const void*>(&bw::HookManager::Instance), img_start, img_end));
    const auto detour_addr = reinterpret_cast<uintptr_t>(&DummyHookDetour);
    const auto target_addr = reinterpret_cast<uintptr_t>(&DummyHookTarget);
    BW_EXPECT(detour_addr >= img_start && detour_addr < img_end);
    BW_EXPECT(target_addr >= img_start && target_addr < img_end);
}

BW_TEST(HookDllExportsAreUndecorated) {
    wchar_t exe_buf[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(nullptr, exe_buf, MAX_PATH);
    BW_EXPECT(len > 0);
    if (len > 0) {
        const std::filesystem::path dll_path =
            std::filesystem::path(exe_buf).parent_path() / "UtopiaCityBW.dll";
        BW_EXPECT_MSG(std::filesystem::exists(dll_path),
                      "Expected UtopiaCityBW.dll next to bw_tests.exe");
        BW_EXPECT(PeFileExportsSymbol(dll_path, "BW_Initialize"));
        BW_EXPECT(PeFileExportsSymbol(dll_path, "BW_InitializeHooks"));
        BW_EXPECT(PeFileExportsSymbol(dll_path, "BW_HasRequiredPatchFailed"));
        BW_EXPECT(PeFileExportsSymbol(dll_path, "BW_ShutdownHooks"));
    }
}

BW_TEST(DualDepotEditionDetectionAndTmRtlExports) {
    BW_EXPECT(bw::DetectGameEdition(std::filesystem::path("Z:\\nonexistent_dir_bw_test")) ==
              bw::GameEdition::Unknown);

    const std::string en_dir = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_dir = GetEnvTrimmed("BW_STEAM_RU_BIN");

    const char* kRequiredTmRtlExports[] = {
        bw::kExportAddResourceFolder,
        bw::kExportRemoveResourceFolder,
        bw::kExportSetConfigFolderName,
        bw::kExportTmStringNilrep,
        bw::kExportTmStringAlloc,
        bw::kExportTmStringReplace,
        bw::kExportTmStringDeallocate
    };

    if (!en_dir.empty()) {
        const std::filesystem::path en_bin(en_dir);
        BW_EXPECT(bw::DetectGameEdition(en_bin) == bw::GameEdition::SteamEn2006);
        const std::filesystem::path tmrtl_en = en_bin / "TMRtl.dll";
        for (const char* sym : kRequiredTmRtlExports) {
            BW_EXPECT_MSG(PeFileExportsSymbol(tmrtl_en, sym),
                          std::string("Missing EN TMRtl export: ") + sym);
        }
    }

    if (!ru_dir.empty()) {
        const std::filesystem::path ru_bin(ru_dir);
        BW_EXPECT(bw::DetectGameEdition(ru_bin) == bw::GameEdition::SteamRu2005);
        const std::filesystem::path tmrtl_ru = ru_bin / "TMRtl.dll";
        for (const char* sym : kRequiredTmRtlExports) {
            BW_EXPECT_MSG(PeFileExportsSymbol(tmrtl_ru, sym),
                          std::string("Missing RU TMRtl export: ") + sym);
        }
    }
}
