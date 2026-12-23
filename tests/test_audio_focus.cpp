#include "test_harness.h"

#include "common/bw_aob.h"
#include "common/bw_settings.h"
#include "common/bw_signatures.h"
#include "hook/hook_manager.h"
#include "hook/patch_audio_focus.h"
#include "hook/patch_display_mode.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

namespace {

class MockAudioMuteBackend final : public bw::IAudioMuteBackend {
public:
    void SetMuted(bool muted) override {
        history.push_back(muted);
        current_muted = muted;
    }

    void RequestResync() override {
        ++resync_count;
    }

    bool current_muted = false;
    std::vector<bool> history;
    int resync_count = 0;
};

class MockCursorClipBackend final : public bw::ICursorClipBackend {
public:
    bool ClipToWindowClient(HWND hwnd) override {
        if (fail_clip) {
            return false;
        }
        ++clip_calls;
        last_clipped_hwnd = hwnd;
        currently_clipped = true;
        return true;
    }

    void ReleaseClip() override {
        ++release_calls;
        currently_clipped = false;
    }

    bool fail_clip = false;
    bool currently_clipped = false;
    HWND last_clipped_hwnd = nullptr;
    int clip_calls = 0;
    int release_calls = 0;
};

class MockWasapiWorkerOps final : public bw::IWasapiWorkerOps {
public:
    bool InitializeOnWorker(std::shared_ptr<bw::WasapiCallbackContext> callback_ctx) override {
        if (init_delay_ms > 0u) {
            Sleep(init_delay_ms);
        }
        {
            std::lock_guard<std::mutex> lock(events_mutex);
            captured_ctx = std::move(callback_ctx);
        }
        const int attempt = init_attempts.fetch_add(1, std::memory_order_acq_rel) + 1;
        if (attempt <= fail_first_n_inits) {
            return false;
        }
        initialized.store(true, std::memory_order_release);
        return init_result;
    }

    void RebindEndpoints() override {
        rebind_calls.fetch_add(1, std::memory_order_acq_rel);
        std::function<void(const std::shared_ptr<bw::WasapiCallbackContext>&)> hook;
        std::shared_ptr<bw::WasapiCallbackContext> ctx;
        {
            std::lock_guard<std::mutex> lock(events_mutex);
            events.push_back("rebind_endpoints");
            hook = on_rebind;
            ctx = captured_ctx;
        }
        if (hook) {
            hook(ctx);
        }
    }

    void CollectMuteTargets() override {
        collect_calls.fetch_add(1, std::memory_order_acq_rel);
        std::function<void(const std::shared_ptr<bw::WasapiCallbackContext>&)> hook;
        std::shared_ptr<bw::WasapiCallbackContext> ctx;
        {
            std::lock_guard<std::mutex> lock(events_mutex);
            events.push_back("collect_targets");
            hook = on_collect;
            ctx = captured_ctx;
        }
        if (hook) {
            hook(ctx);
        }
    }

    bw::WasapiSyncStatus ApplyMute(bool muted) override {
        apply_calls.fetch_add(1, std::memory_order_acq_rel);
        if (!muted) {
            apply_mute_false_calls.fetch_add(1, std::memory_order_acq_rel);
        }
        last_muted_arg.store(muted, std::memory_order_release);
        std::function<void(bool, const std::shared_ptr<bw::WasapiCallbackContext>&)> hook;
        std::shared_ptr<bw::WasapiCallbackContext> ctx;
        {
            std::lock_guard<std::mutex> lock(events_mutex);
            events.push_back(muted ? "apply_mute_true" : "apply_mute_false");
            hook = on_apply;
            ctx = captured_ctx;
        }
        if (hook) {
            hook(muted, ctx);
        }
        return next_status.load(std::memory_order_acquire);
    }

    void ReleaseMuteTargets() override {
        release_calls.fetch_add(1, std::memory_order_acq_rel);
        std::lock_guard<std::mutex> lock(events_mutex);
        events.push_back("release_targets");
    }

    void UnregisterNotificationsOnWorker() override {
        unregister_calls.fetch_add(1, std::memory_order_acq_rel);
        std::lock_guard<std::mutex> lock(events_mutex);
        events.push_back("unregister_notifications");
    }

    void ShutdownOnWorker() override {
        shutdown_calls.fetch_add(1, std::memory_order_acq_rel);
        std::lock_guard<std::mutex> lock(events_mutex);
        events.push_back("shutdown_worker");
    }

    std::shared_ptr<bw::WasapiCallbackContext> CapturedContext() {
        std::lock_guard<std::mutex> lock(events_mutex);
        return captured_ctx;
    }

    std::vector<std::string> SnapshotEvents() {
        std::lock_guard<std::mutex> lock(events_mutex);
        return events;
    }

    void RecordExternalEvent(std::string ev) {
        std::lock_guard<std::mutex> lock(events_mutex);
        events.push_back(std::move(ev));
    }

    uint32_t init_delay_ms = 0u;
    bool init_result = true;
    int fail_first_n_inits = 0;
    std::atomic<bw::WasapiSyncStatus> next_status{bw::WasapiSyncStatus::Applied};
    std::atomic<bool> initialized{false};
    std::atomic<int> init_attempts{0};
    std::atomic<int> rebind_calls{0};
    std::atomic<int> collect_calls{0};
    std::atomic<int> apply_calls{0};
    std::atomic<int> apply_mute_false_calls{0};
    std::atomic<int> release_calls{0};
    std::atomic<int> unregister_calls{0};
    std::atomic<bool> last_muted_arg{false};
    std::atomic<int> shutdown_calls{0};

    std::mutex events_mutex;
    std::shared_ptr<bw::WasapiCallbackContext> captured_ctx;
    std::vector<std::string> events;
    std::function<void(const std::shared_ptr<bw::WasapiCallbackContext>&)> on_rebind;
    std::function<void(const std::shared_ptr<bw::WasapiCallbackContext>&)> on_collect;
    std::function<void(bool, const std::shared_ptr<bw::WasapiCallbackContext>&)> on_apply;
};

struct ReentrantWndState {
    bool trigger_nested_activate_once = false;
    bool trigger_inflight_detach_once = false;
    bw::GameWindowSubclass* subclass_for_inflight = nullptr;
    bool inflight_detach_result = true;
    HANDLE block_entered_event = nullptr;
    HANDLE block_release_event = nullptr;
    std::atomic<bool>* app_quit_flag_for_close_check = nullptr;
    bool orig_saw_wm_close = false;
    bool quit_was_signaled_before_orig_wm_close = false;
    int orig_wndproc_calls = 0;
    int nested_depth = 0;
    int max_nested_depth = 0;
};

constexpr UINT kMsgInFlightDetachTest = WM_USER + 42;
constexpr UINT kMsgBlockInsideWndProc = WM_USER + 43;
constexpr UINT kMsgInstallOuterSubclass = WM_USER + 44;
constexpr UINT kMsgRemoveOuterSubclass = WM_USER + 45;

WNDPROC g_outer_test_prev_proc = nullptr;
int g_outer_test_calls = 0;

LRESULT CALLBACK OuterStackedTestWndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    ++g_outer_test_calls;
    if (msg == kMsgRemoveOuterSubclass && g_outer_test_prev_proc != nullptr) {
        WNDPROC prev = g_outer_test_prev_proc;
        g_outer_test_prev_proc = nullptr;
        SetWindowLongPtrA(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(prev));
        return 1;
    }
    if (g_outer_test_prev_proc != nullptr) {
        return CallWindowProcA(g_outer_test_prev_proc, hwnd, msg, wparam, lparam);
    }
    return DefWindowProcA(hwnd, msg, wparam, lparam);
}

LRESULT CALLBACK TestDummyWndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    auto* st = reinterpret_cast<ReentrantWndState*>(GetWindowLongPtrA(hwnd, GWLP_USERDATA));
    if (st != nullptr) {
        ++st->orig_wndproc_calls;
        ++st->nested_depth;
        st->max_nested_depth = std::max(st->max_nested_depth, st->nested_depth);
        if (msg == WM_ACTIVATE && LOWORD(wparam) == WA_INACTIVE &&
            st->trigger_nested_activate_once) {
            st->trigger_nested_activate_once = false;
            SendMessageA(hwnd, WM_ACTIVATEAPP, FALSE, 0);
        }
        if (msg == kMsgInFlightDetachTest && st->trigger_inflight_detach_once &&
            st->subclass_for_inflight != nullptr) {
            st->trigger_inflight_detach_once = false;
            st->inflight_detach_result = st->subclass_for_inflight->Detach();
        }
        if (msg == kMsgBlockInsideWndProc) {
            if (st->block_entered_event != nullptr) {
                SetEvent(st->block_entered_event);
            }
            if (st->block_release_event != nullptr) {
                WaitForSingleObject(st->block_release_event, 5000);
            }
        }
        if (msg == kMsgInstallOuterSubclass) {
            g_outer_test_prev_proc = reinterpret_cast<WNDPROC>(
                SetWindowLongPtrA(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(&OuterStackedTestWndProc)));
        }
        if (msg == WM_CLOSE) {
            st->orig_saw_wm_close = true;
            if (st->app_quit_flag_for_close_check != nullptr) {
                st->quit_was_signaled_before_orig_wm_close =
                    st->app_quit_flag_for_close_check->load(std::memory_order_acquire);
            }
        }
        --st->nested_depth;
    }
    return DefWindowProcA(hwnd, msg, wparam, lparam);
}

struct MockAppDataQuitRuntime {
    static inline MockAppDataQuitRuntime* s_active = nullptr;

    bool return_null_instance = false;
    std::atomic<bool> quit_signaled{false};
    std::atomic<int> quit_calls{0};
    std::atomic<int> get_instance_calls{0};
    std::atomic<int> is_quit_calls{0};

    static void* __cdecl MockGetInstance() {
        auto* rt = s_active;
        if (rt == nullptr) {
            return nullptr;
        }
        rt->get_instance_calls.fetch_add(1, std::memory_order_acq_rel);
        return rt->return_null_instance ? nullptr : static_cast<void*>(rt);
    }

    static void __fastcall MockQuit(void* self, void* /*edx*/) {
        auto* rt = static_cast<MockAppDataQuitRuntime*>(self);
        if (rt != nullptr) {
            rt->quit_calls.fetch_add(1, std::memory_order_acq_rel);
            rt->quit_signaled.store(true, std::memory_order_release);
        }
    }

    static bool __fastcall MockIsQuitSignaled(const void* self, void* /*edx*/) {
        const auto* rt = static_cast<const MockAppDataQuitRuntime*>(self);
        if (rt == nullptr) {
            return false;
        }
        const_cast<MockAppDataQuitRuntime*>(rt)->is_quit_calls.fetch_add(1, std::memory_order_acq_rel);
        return rt->quit_signaled.load(std::memory_order_acquire);
    }

    bw::TmRtlApi MakeApi() const {
        bw::TmRtlApi api{};
        api.app_data_get_instance = &MockGetInstance;
        api.app_data_quit = reinterpret_cast<bw::AppDataQuitFn>(&MockQuit);
        api.app_data_is_quit_signaled =
            reinterpret_cast<bw::AppDataIsQuitSignaledFn>(&MockIsQuitSignaled);
        return api;
    }
};

// __cdecl 3-argument ABI regression target matching TMShooter.dll!eg::InitializeShooterEngine.
struct MockInitEngineCapture {
    const void* arg0 = nullptr;
    const void* arg1 = nullptr;
    bool arg2 = false;
    int calls = 0;
};

MockInitEngineCapture g_mock_init_capture{};

void __cdecl MockInitializeShooterEngineTarget(const void* arg0, const void* arg1, bool arg2) {
    g_mock_init_capture.arg0 = arg0;
    g_mock_init_capture.arg1 = arg1;
    g_mock_init_capture.arg2 = arg2;
    ++g_mock_init_capture.calls;
}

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

bool RvaToFileOffset(const IMAGE_NT_HEADERS32& nt,
                     const std::vector<IMAGE_SECTION_HEADER>& sections,
                     uint32_t rva,
                     size_t file_size,
                     size_t& out_off) {
    if (rva < nt.OptionalHeader.SizeOfHeaders && rva < file_size) {
        out_off = rva;
        return true;
    }
    for (const auto& sec : sections) {
        const uint32_t span = std::max(sec.Misc.VirtualSize, sec.SizeOfRawData);
        if (span == 0) {
            continue;
        }
        if (rva >= sec.VirtualAddress && (rva - sec.VirtualAddress) < span) {
            const uint32_t delta = rva - sec.VirtualAddress;
            if (delta >= sec.SizeOfRawData) {
                return false;
            }
            const size_t off = static_cast<size_t>(sec.PointerToRawData) + delta;
            if (off >= file_size) {
                return false;
            }
            out_off = off;
            return true;
        }
    }
    return false;
}

// Resolves a named export's preferred VA (and follows an E9 rel32 ILT jump thunk if present),
// with full bounds checks on export directory tables and ordinals.
bool ResolvePe32ExportTargetVa(const std::filesystem::path& pe_path,
                               std::string_view export_name,
                               uint32_t& out_export_va,
                               uint32_t& out_resolved_target_va) {
    out_export_va = 0;
    out_resolved_target_va = 0;

    std::ifstream in(pe_path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return false;
    }
    const std::streamoff end_pos = in.tellg();
    if (end_pos <= static_cast<std::streamoff>(sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    std::vector<uint8_t> data(static_cast<size_t>(end_pos));
    in.seekg(0, std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(data.data()), end_pos)) {
        return false;
    }

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, data.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        static_cast<size_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS32) > data.size()) {
        return false;
    }
    const size_t nt_off = static_cast<size_t>(dos.e_lfanew);
    IMAGE_NT_HEADERS32 nt{};
    std::memcpy(&nt, data.data() + nt_off, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return false;
    }

    const size_t sec_off =
        nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    const size_t num_sec = nt.FileHeader.NumberOfSections;
    if (sec_off > data.size() || num_sec > (data.size() - sec_off) / sizeof(IMAGE_SECTION_HEADER)) {
        return false;
    }
    std::vector<IMAGE_SECTION_HEADER> sections(num_sec);
    std::memcpy(sections.data(), data.data() + sec_off, num_sec * sizeof(IMAGE_SECTION_HEADER));

    const IMAGE_DATA_DIRECTORY exp_dir_entry =
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dir_entry.VirtualAddress == 0 || exp_dir_entry.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) {
        return false;
    }
    size_t exp_off = 0;
    if (!RvaToFileOffset(nt, sections, exp_dir_entry.VirtualAddress, data.size(), exp_off) ||
        sizeof(IMAGE_EXPORT_DIRECTORY) > data.size() - exp_off) {
        return false;
    }
    IMAGE_EXPORT_DIRECTORY exp_dir{};
    std::memcpy(&exp_dir, data.data() + exp_off, sizeof(exp_dir));

    size_t names_off = 0;
    size_t ords_off = 0;
    size_t funcs_off = 0;
    if (!RvaToFileOffset(nt, sections, exp_dir.AddressOfNames, data.size(), names_off) ||
        !RvaToFileOffset(nt, sections, exp_dir.AddressOfNameOrdinals, data.size(), ords_off) ||
        !RvaToFileOffset(nt, sections, exp_dir.AddressOfFunctions, data.size(), funcs_off)) {
        return false;
    }

    if (exp_dir.NumberOfNames > (data.size() - names_off) / sizeof(uint32_t) ||
        exp_dir.NumberOfNames > (data.size() - ords_off) / sizeof(uint16_t) ||
        exp_dir.NumberOfFunctions > (data.size() - funcs_off) / sizeof(uint32_t)) {
        return false;
    }

    for (uint32_t i = 0; i < exp_dir.NumberOfNames; ++i) {
        uint32_t name_rva = 0;
        std::memcpy(&name_rva, data.data() + names_off + i * sizeof(uint32_t), sizeof(name_rva));
        size_t str_off = 0;
        if (!RvaToFileOffset(nt, sections, name_rva, data.size(), str_off)) {
            continue;
        }
        const char* s = reinterpret_cast<const char*>(data.data() + str_off);
        const void* nul = std::memchr(s, '\0', data.size() - str_off);
        if (!nul) {
            continue;
        }
        const std::string_view sym(s, static_cast<size_t>(static_cast<const char*>(nul) - s));
        if (sym == export_name) {
            uint16_t ord = 0;
            std::memcpy(&ord, data.data() + ords_off + i * sizeof(uint16_t), sizeof(ord));
            if (ord >= exp_dir.NumberOfFunctions) {
                return false;
            }
            uint32_t func_rva = 0;
            std::memcpy(&func_rva, data.data() + funcs_off + ord * sizeof(uint32_t), sizeof(func_rva));
            out_export_va = nt.OptionalHeader.ImageBase + func_rva;
            out_resolved_target_va = out_export_va;

            size_t code_off = 0;
            if (RvaToFileOffset(nt, sections, func_rva, data.size(), code_off) &&
                code_off + 5u <= data.size() && data[code_off] == 0xE9u) {
                int32_t rel = 0;
                std::memcpy(&rel, data.data() + code_off + 1u, sizeof(rel));
                out_resolved_target_va = static_cast<uint32_t>(
                    static_cast<int64_t>(out_export_va) + 5 + static_cast<int64_t>(rel));
            }
            return true;
        }
    }
    return false;
}

bool ExtractPe32RelocationRvas(const std::filesystem::path& pe_path,
                               std::vector<uint32_t>& out_rvas) {
    out_rvas.clear();
    std::ifstream in(pe_path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return false;
    }
    const std::streamoff end_pos = in.tellg();
    if (end_pos <= static_cast<std::streamoff>(sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    std::vector<uint8_t> data(static_cast<size_t>(end_pos));
    in.seekg(0, std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(data.data()), end_pos)) {
        return false;
    }

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, data.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        static_cast<size_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS32) > data.size()) {
        return false;
    }
    const size_t nt_off = static_cast<size_t>(dos.e_lfanew);
    IMAGE_NT_HEADERS32 nt{};
    std::memcpy(&nt, data.data() + nt_off, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return false;
    }

    const IMAGE_DATA_DIRECTORY reloc_dir =
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (reloc_dir.VirtualAddress == 0 || reloc_dir.Size == 0) {
        return true;
    }

    const size_t sec_off =
        nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    const size_t num_sec = nt.FileHeader.NumberOfSections;
    if (sec_off + num_sec * sizeof(IMAGE_SECTION_HEADER) > data.size()) {
        return false;
    }

    size_t reloc_file_off = 0;
    bool found_sec = false;
    for (size_t i = 0; i < num_sec; ++i) {
        IMAGE_SECTION_HEADER sec{};
        std::memcpy(&sec, data.data() + sec_off + i * sizeof(IMAGE_SECTION_HEADER), sizeof(sec));
        const uint32_t span = std::max(sec.Misc.VirtualSize, sec.SizeOfRawData);
        if (reloc_dir.VirtualAddress >= sec.VirtualAddress &&
            reloc_dir.VirtualAddress < sec.VirtualAddress + span) {
            reloc_file_off = sec.PointerToRawData + (reloc_dir.VirtualAddress - sec.VirtualAddress);
            found_sec = true;
            break;
        }
    }
    if (!found_sec || reloc_file_off >= data.size()) {
        return false;
    }

    const size_t reloc_end =
        std::min<size_t>(data.size(), reloc_file_off + static_cast<size_t>(reloc_dir.Size));
    size_t pos = reloc_file_off;
    while (pos + sizeof(IMAGE_BASE_RELOCATION) <= reloc_end) {
        IMAGE_BASE_RELOCATION block{};
        std::memcpy(&block, data.data() + pos, sizeof(block));
        if (block.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || pos + block.SizeOfBlock > reloc_end) {
            break;
        }
        const size_t entry_count = (block.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
        const size_t entries_off = pos + sizeof(IMAGE_BASE_RELOCATION);
        for (size_t e = 0; e < entry_count; ++e) {
            uint16_t entry = 0;
            std::memcpy(&entry, data.data() + entries_off + e * sizeof(uint16_t), sizeof(entry));
            const uint16_t type = entry >> 12;
            const uint16_t offset = entry & 0x0FFFu;
            if (type == IMAGE_REL_BASED_HIGHLOW) {
                const uint32_t base_rva = block.VirtualAddress + offset;
                for (uint32_t k = 0; k < 4u; ++k) {
                    out_rvas.push_back(base_rva + k);
                }
            }
        }
        pos += block.SizeOfBlock;
    }
    std::sort(out_rvas.begin(), out_rvas.end());
    out_rvas.erase(std::unique(out_rvas.begin(), out_rvas.end()), out_rvas.end());
    return true;
}

std::atomic<bool> g_early_shutdown_in_unload_result{true};

bool DummyIncompleteTeardownOnLoad(HMODULE /*mod*/, const bw::PatchContext& /*ctx*/) {
    return true;
}

void DummyIncompleteTeardownOnUnload(HMODULE /*mod*/) {
    // Exercises the real ShutdownAudioFocusEarly() -> ReportIncompleteTeardown() path
    // while a WASAPI callback is hung inside ExecuteIfStillMuted().
    g_early_shutdown_in_unload_result.store(
        bw::ShutdownAudioFocusEarly(/*drain_timeout_ms=*/100u),
        std::memory_order_release);
}

} // namespace

BW_TEST(audio_focus_mute_modes_and_wm_activate_state_machine) {
    bw::FocusState focus{};
    BW_EXPECT(focus.IsFocused());
    BW_EXPECT(focus.HasFullInputFocus());

    // Muted mode: always muted regardless of focus state.
    BW_EXPECT(bw::ComputeDesiredMute(bw::AudioMode::Muted, focus));
    focus.window_active = false;
    BW_EXPECT(bw::ComputeDesiredMute(bw::AudioMode::Muted, focus));

    // AlwaysOn mode: never muted regardless of focus state.
    BW_EXPECT(!bw::ComputeDesiredMute(bw::AudioMode::AlwaysOn, focus));
    focus.app_active = false;
    focus.minimized = true;
    BW_EXPECT(!bw::ComputeDesiredMute(bw::AudioMode::AlwaysOn, focus));

    // BackgroundMute mode: tracks both WM_ACTIVATE and WM_ACTIVATEAPP + minimized state.
    focus = bw::FocusState{};
    BW_EXPECT(!bw::ComputeDesiredMute(bw::AudioMode::BackgroundMute, focus));

    BW_EXPECT(bw::ApplyWindowMessageToFocusState(focus, WM_ACTIVATE, WA_INACTIVE, false));
    BW_EXPECT(!focus.IsFocused());
    BW_EXPECT(!focus.HasFullInputFocus());
    BW_EXPECT(bw::ComputeDesiredMute(bw::AudioMode::BackgroundMute, focus));

    BW_EXPECT(bw::ApplyWindowMessageToFocusState(focus, WM_ACTIVATE, WA_CLICKACTIVE, true));
    BW_EXPECT(focus.IsFocused());
    BW_EXPECT(focus.HasFullInputFocus());
    BW_EXPECT(!bw::ComputeDesiredMute(bw::AudioMode::BackgroundMute, focus));

    // WM_ACTIVATE with HIWORD != 0 (minimized) must remain unfocused/muted.
    BW_EXPECT(bw::ApplyWindowMessageToFocusState(focus, WM_ACTIVATE, MAKEWPARAM(WA_ACTIVE, 1), true));
    BW_EXPECT(focus.minimized);
    BW_EXPECT(!focus.IsFocused());
    BW_EXPECT(bw::ComputeDesiredMute(bw::AudioMode::BackgroundMute, focus));

    // Restoring from minimize + WM_ACTIVATEAPP(TRUE) while actually foreground unmutes cleanly.
    BW_EXPECT(bw::ApplyWindowMessageToFocusState(focus, WM_SIZE, SIZE_RESTORED, true));
    BW_EXPECT(!focus.minimized);
    BW_EXPECT(bw::ApplyWindowMessageToFocusState(focus, WM_ACTIVATEAPP, TRUE, true));
    BW_EXPECT(focus.IsFocused());
    BW_EXPECT(!bw::ComputeDesiredMute(bw::AudioMode::BackgroundMute, focus));

    // WM_ACTIVATEAPP(TRUE) when ANOTHER window of the process is foreground must NOT activate game HWND.
    BW_EXPECT(bw::ApplyWindowMessageToFocusState(focus, WM_ACTIVATEAPP, FALSE, false));
    BW_EXPECT(!focus.IsFocused());
    BW_EXPECT(bw::ApplyWindowMessageToFocusState(focus, WM_ACTIVATEAPP, TRUE, false));
    BW_EXPECT(focus.app_active);
    BW_EXPECT(!focus.window_active);
    BW_EXPECT(!focus.HasFullInputFocus());

    // WM_SIZE(SIZE_MINIMIZED) marks minimized & unfocused.
    focus = bw::FocusState{};
    BW_EXPECT(bw::ApplyWindowMessageToFocusState(focus, WM_SIZE, SIZE_MINIMIZED, false));
    BW_EXPECT(!focus.IsFocused());
    BW_EXPECT(bw::ComputeDesiredMute(bw::AudioMode::BackgroundMute, focus));
}

BW_TEST(audio_focus_controller_three_modes_and_idempotency) {
    const HWND fake_hwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(0x1234));

    // 1. Muted mode: frame-0 silence, never unmutes on focus gain/loss.
    {
        MockAudioMuteBackend audio;
        MockCursorClipBackend cursor;
        bw::AudioFocusController ctrl;
        ctrl.Configure(bw::AudioMode::Muted, bw::DisplayMode::Borderless, &audio, &cursor);
        ctrl.ApplyInitialAudioPolicy();
        BW_EXPECT(audio.history.size() == 1u);
        BW_EXPECT(audio.current_muted);
        BW_EXPECT(ctrl.IsAudioMuted());

        ctrl.OnWindowAttached(fake_hwnd, /*is_foreground=*/true, /*is_minimized=*/false);
        BW_EXPECT(audio.current_muted);

        ctrl.OnWindowMessage(fake_hwnd, WM_ACTIVATE, WA_INACTIVE, true, false);
        ctrl.OnWindowMessage(fake_hwnd, WM_ACTIVATEAPP, FALSE, true, false);
        ctrl.OnWindowMessage(fake_hwnd, WM_ACTIVATEAPP, TRUE, true, true);
        ctrl.OnWindowMessage(fake_hwnd, WM_ACTIVATE, WA_ACTIVE, true, true);
        BW_EXPECT(audio.current_muted);
        BW_EXPECT(audio.history.size() == 2u);
    }

    // 2. BackgroundMute mode: toggles instantaneously on WM_ACTIVATE / WM_ACTIVATEAPP without duplicate churn.
    {
        MockAudioMuteBackend audio;
        MockCursorClipBackend cursor;
        bw::AudioFocusController ctrl;
        ctrl.Configure(bw::AudioMode::BackgroundMute, bw::DisplayMode::Borderless, &audio, &cursor);
        ctrl.ApplyInitialAudioPolicy();
        BW_EXPECT(!audio.current_muted);

        ctrl.OnWindowAttached(fake_hwnd, /*is_foreground=*/true, /*is_minimized=*/false);
        BW_EXPECT(!audio.current_muted);
        const size_t before_alt_tab = audio.history.size();

        ctrl.OnWindowMessage(fake_hwnd, WM_ACTIVATE, WA_INACTIVE, true, false);
        ctrl.OnWindowMessage(fake_hwnd, WM_ACTIVATEAPP, FALSE, true, false);
        BW_EXPECT(audio.current_muted);
        BW_EXPECT(audio.history.size() == before_alt_tab + 1u);

        ctrl.OnWindowMessage(fake_hwnd, WM_ACTIVATEAPP, TRUE, true, true);
        ctrl.OnWindowMessage(fake_hwnd, WM_ACTIVATE, WA_ACTIVE, true, true);
        BW_EXPECT(!audio.current_muted);
        BW_EXPECT(audio.history.size() == before_alt_tab + 2u);
    }

    // 3. AlwaysOn mode: explicitly unmuted at startup and stays unmuted on focus loss.
    {
        MockAudioMuteBackend audio;
        MockCursorClipBackend cursor;
        bw::AudioFocusController ctrl;
        ctrl.Configure(bw::AudioMode::AlwaysOn, bw::DisplayMode::Windowed, &audio, &cursor);
        ctrl.ApplyInitialAudioPolicy();
        BW_EXPECT(!audio.current_muted);
        BW_EXPECT(audio.history.size() == 1u);

        ctrl.OnWindowAttached(fake_hwnd, /*is_foreground=*/true, /*is_minimized=*/false);
        ctrl.OnWindowMessage(fake_hwnd, WM_ACTIVATE, WA_INACTIVE, true, false);
        ctrl.OnWindowMessage(fake_hwnd, WM_ACTIVATEAPP, FALSE, true, false);
        BW_EXPECT(!audio.current_muted);
    }
}

BW_TEST(audio_focus_directsound_coop_downgrade_and_cvar_sync_plan) {
    // DirectSound8 cooperative level downgrade: DSSCL_EXCLUSIVE (3) -> DSSCL_PRIORITY (2).
    BW_EXPECT(bw::DowngradeDirectSoundCoopLevel(bw::kDssclExclusive) == bw::kDssclPriority);
    BW_EXPECT(bw::DowngradeDirectSoundCoopLevel(bw::kDssclWritePrimary) == bw::kDssclPriority);
    BW_EXPECT(bw::DowngradeDirectSoundCoopLevel(bw::kDssclPriority) == bw::kDssclPriority);
    BW_EXPECT(bw::DowngradeDirectSoundCoopLevel(bw::kDssclNormal) == bw::kDssclNormal);

    // Mouse sensitivity conversion: 1.0 launcher -> 8.0 stock engine default, clamped [0.1, 3.0].
    BW_EXPECT(std::fabs(bw::ConvertLauncherMouseSensitivity(1.0f) - 8.0f) < 1e-4f);
    BW_EXPECT(std::fabs(bw::ConvertLauncherMouseSensitivity(0.1f) - 0.8f) < 1e-4f);
    BW_EXPECT(std::fabs(bw::ConvertLauncherMouseSensitivity(3.0f) - 24.0f) < 1e-4f);
    BW_EXPECT(std::fabs(bw::ConvertLauncherMouseSensitivity(-5.0f) - 0.8f) < 1e-4f);
    BW_EXPECT(std::fabs(bw::ConvertLauncherMouseSensitivity(99.0f) - 24.0f) < 1e-4f);
    BW_EXPECT(std::fabs(bw::ConvertLauncherMouseSensitivity(std::numeric_limits<float>::quiet_NaN()) - 8.0f) < 1e-4f);

    bw::Settings s{};
    s.display = bw::DisplayMode::Borderless;
    s.audio_mode = bw::AudioMode::Muted;
    s.sfx_volume = 75;
    s.music_volume = 40;
    s.mouse_sensitivity = 1.5f;
    s.invert_y = true;
    s.pause_unfocused = true;

    const bw::BootCVarSyncPlan borderless_plan = bw::BuildBootCVarSyncPlan(s);
    BW_EXPECT(borderless_plan.sound_volume == 75);
    BW_EXPECT(borderless_plan.music_volume == 40);
    BW_EXPECT(std::fabs(borderless_plan.mouse_sensitivity - 12.0f) < 1e-4f);
    BW_EXPECT(borderless_plan.mouse_invert == 1);
    BW_EXPECT(borderless_plan.exclusive_mode == 0);
    BW_EXPECT(borderless_plan.pause_without_focus == 1);
    BW_EXPECT(borderless_plan.sleep_time_inactive == 20);
    BW_EXPECT(!borderless_plan.touch_s_disable);

    s.display = bw::DisplayMode::Windowed;
    s.pause_unfocused = false;
    s.invert_y = false;
    const bw::BootCVarSyncPlan windowed_plan = bw::BuildBootCVarSyncPlan(s);
    BW_EXPECT(windowed_plan.exclusive_mode == 0);
    BW_EXPECT(windowed_plan.pause_without_focus == 0);
    BW_EXPECT(windowed_plan.mouse_invert == 0);
    BW_EXPECT(windowed_plan.sleep_time_inactive == 20);

    s.display = bw::DisplayMode::Fullscreen;
    const bw::BootCVarSyncPlan fullscreen_plan = bw::BuildBootCVarSyncPlan(s);
    BW_EXPECT(fullscreen_plan.exclusive_mode == 1);
    BW_EXPECT(fullscreen_plan.sleep_time_inactive == 20);
}

BW_TEST(audio_focus_clip_cursor_policy_killfocus_activateapp_and_refresh_failure) {
    BW_EXPECT(bw::ClassifyInputFocusOwner("") == bw::InputFocusOwner::None);
    BW_EXPECT(bw::ClassifyInputFocusOwner(".?AVTMGameInputManager@eg@@") == bw::InputFocusOwner::Gameplay);
    BW_EXPECT(bw::ClassifyInputFocusOwner(".?AVTMGUI@gui@@") == bw::InputFocusOwner::MenuOrUi);
    BW_EXPECT(bw::ClassifyInputFocusOwner(".?AVTMGUIManager@eg@@") == bw::InputFocusOwner::MenuOrUi);
    BW_EXPECT(bw::ClassifyInputFocusOwner(".?AVConsoleActor@eg@@") == bw::InputFocusOwner::MenuOrUi);
    BW_EXPECT(bw::ClassifyInputFocusOwner(".?AVTMToggleConsole@eg@@") == bw::InputFocusOwner::MenuOrUi);

    const HWND fake_hwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(0x5678));

    MockAudioMuteBackend audio;
    MockCursorClipBackend cursor;
    bw::AudioFocusController ctrl;
    ctrl.Configure(bw::AudioMode::BackgroundMute, bw::DisplayMode::Borderless, &audio, &cursor);
    ctrl.OnWindowAttached(fake_hwnd, /*is_foreground=*/true, /*is_minimized=*/false);
    BW_EXPECT(!ctrl.IsCursorClipped());

    ctrl.OnInputFocusOwnerChanged(bw::InputFocusOwner::MenuOrUi, true, true);
    BW_EXPECT(!ctrl.IsCursorClipped());
    BW_EXPECT(cursor.clip_calls == 0);

    ctrl.OnInputFocusOwnerChanged(bw::InputFocusOwner::Gameplay, true, true);
    BW_EXPECT(ctrl.IsCursorClipped());
    BW_EXPECT(cursor.currently_clipped);
    BW_EXPECT(cursor.clip_calls == 1);

    // WM_KILLFOCUS releases clip, and subsequent WM_MOVE / WM_SIZE MUST NOT re-clip.
    ctrl.OnWindowMessage(fake_hwnd, WM_KILLFOCUS, 0, true, false);
    BW_EXPECT(!ctrl.IsCursorClipped());
    BW_EXPECT(!cursor.currently_clipped);
    const int clip_calls_after_killfocus = cursor.clip_calls;

    ctrl.OnWindowMessage(fake_hwnd, WM_MOVE, 0, true, false);
    ctrl.OnWindowMessage(fake_hwnd, WM_SIZE, SIZE_RESTORED, true, false);
    BW_EXPECT(!ctrl.IsCursorClipped());
    BW_EXPECT(!cursor.currently_clipped);
    BW_EXPECT(cursor.clip_calls == clip_calls_after_killfocus);

    // WM_ACTIVATEAPP(TRUE) when another window of the same app is foreground MUST NOT re-clip.
    ctrl.OnWindowMessage(fake_hwnd, WM_ACTIVATEAPP, FALSE, true, false);
    ctrl.OnWindowMessage(fake_hwnd, WM_ACTIVATEAPP, TRUE, true, false);
    BW_EXPECT(!ctrl.IsCursorClipped());
    BW_EXPECT(!cursor.currently_clipped);
    BW_EXPECT(cursor.clip_calls == clip_calls_after_killfocus);

    // Regaining actual foreground via WM_ACTIVATEAPP(TRUE, is_actual_foreground=true) re-clips cleanly.
    ctrl.OnWindowMessage(fake_hwnd, WM_ACTIVATEAPP, TRUE, true, true);
    BW_EXPECT(ctrl.IsCursorClipped());
    BW_EXPECT(cursor.currently_clipped);

    // Window move refreshes clip rect while staying clipped.
    const int clips_before_move = cursor.clip_calls;
    ctrl.OnWindowMessage(fake_hwnd, WM_MOVE, 0, true, true);
    BW_EXPECT(cursor.clip_calls == clips_before_move + 1);
    BW_EXPECT(cursor.currently_clipped);

    // Failed refresh MUST invoke ReleaseClip immediately so the previous OS clip rect is never leaked.
    cursor.fail_clip = true;
    const int releases_before_fail = cursor.release_calls;
    ctrl.OnWindowMessage(fake_hwnd, WM_MOVE, 0, true, true);
    BW_EXPECT(cursor.release_calls == releases_before_fail + 1);
    BW_EXPECT(!cursor.currently_clipped);
    BW_EXPECT(!ctrl.IsCursorClipped());
    cursor.fail_clip = false;

    ctrl.OnWindowMessage(fake_hwnd, WM_EXITSIZEMOVE, 0, true, true);
    BW_EXPECT(ctrl.IsCursorClipped());
    BW_EXPECT(cursor.currently_clipped);

    ctrl.OnWindowMessage(fake_hwnd, WM_ENTERSIZEMOVE, 0, true, true);
    BW_EXPECT(!ctrl.IsCursorClipped());
    BW_EXPECT(!cursor.currently_clipped);

    ctrl.OnWindowMessage(fake_hwnd, WM_EXITSIZEMOVE, 0, true, true);
    BW_EXPECT(ctrl.IsCursorClipped());

    ctrl.OnWindowMessage(fake_hwnd, WM_ACTIVATE, WA_INACTIVE, true, false);
    BW_EXPECT(!ctrl.IsCursorClipped());
    BW_EXPECT(!cursor.currently_clipped);
    BW_EXPECT(audio.current_muted);

    ctrl.OnWindowMessage(fake_hwnd, WM_ACTIVATE, WA_ACTIVE, true, true);
    BW_EXPECT(ctrl.IsCursorClipped());
    BW_EXPECT(!audio.current_muted);

    ctrl.OnInputFocusOwnerChanged(bw::InputFocusOwner::MenuOrUi, true, true);
    BW_EXPECT(!ctrl.IsCursorClipped());
    BW_EXPECT(!cursor.currently_clipped);
    BW_EXPECT(!audio.current_muted);

    ctrl.OnInputFocusOwnerChanged(bw::InputFocusOwner::Gameplay, true, true);
    BW_EXPECT(ctrl.IsCursorClipped());
    ctrl.OnWindowDetached();
    BW_EXPECT(!ctrl.IsCursorClipped());
    BW_EXPECT(!cursor.currently_clipped);

    MockCursorClipBackend fs_cursor;
    bw::AudioFocusController fs_ctrl;
    fs_ctrl.Configure(bw::AudioMode::BackgroundMute, bw::DisplayMode::Fullscreen, &audio, &fs_cursor);
    fs_ctrl.OnWindowAttached(fake_hwnd, true, false);
    fs_ctrl.OnInputFocusOwnerChanged(bw::InputFocusOwner::Gameplay, true, true);
    BW_EXPECT(!fs_ctrl.IsCursorClipped());
    BW_EXPECT(fs_cursor.clip_calls == 0);
}

BW_TEST(audio_focus_early_init_fail_closed_and_com_retry_recovery) {
    // Policy verification: Muted fails closed on Failed/TimedOut, allows Applied/NoAudioEndpoint.
    BW_EXPECT(bw::IsFrame0MuteStartupAllowed(bw::AudioMode::Muted, bw::WasapiSyncStatus::Applied));
    BW_EXPECT(bw::IsFrame0MuteStartupAllowed(bw::AudioMode::Muted, bw::WasapiSyncStatus::NoAudioEndpoint));
    BW_EXPECT(!bw::IsFrame0MuteStartupAllowed(bw::AudioMode::Muted, bw::WasapiSyncStatus::Failed));
    BW_EXPECT(!bw::IsFrame0MuteStartupAllowed(bw::AudioMode::Muted, bw::WasapiSyncStatus::TimedOut));
    BW_EXPECT(!bw::ShouldOpenDirectSound8(bw::AudioMode::Muted, bw::WasapiSyncStatus::Failed));
    BW_EXPECT(!bw::ShouldOpenDirectSound8(bw::AudioMode::Muted, bw::WasapiSyncStatus::TimedOut));
    BW_EXPECT(bw::ShouldOpenDirectSound8(bw::AudioMode::Muted, bw::WasapiSyncStatus::Applied));
    BW_EXPECT(bw::ShouldOpenDirectSound8(bw::AudioMode::BackgroundMute, bw::WasapiSyncStatus::Failed));

    // Caller fail-closed test 1: InitializeAudioFocusEarly refuses startup in Muted mode on Failed
    // and cleanly stops the worker before any audio stream opens.
    {
        bw::Settings s{};
        s.audio_mode = bw::AudioMode::Muted;
        auto ops = std::make_shared<MockWasapiWorkerOps>();
        ops->next_status.store(bw::WasapiSyncStatus::Failed);
        const bw::EarlyAudioInitResult res = bw::InitializeAudioFocusEarly(s, ops, 500u);
        BW_EXPECT(!res.ok);
        BW_EXPECT(res.status == bw::WasapiSyncStatus::Failed);
        BW_EXPECT(ops->shutdown_calls.load() == 1);
    }

    // Caller fail-closed test 2: InitializeAudioFocusEarly refuses startup in Muted mode on TimedOut
    // and cleanly shuts down the slow worker.
    {
        bw::Settings s{};
        s.audio_mode = bw::AudioMode::Muted;
        auto ops = std::make_shared<MockWasapiWorkerOps>();
        ops->init_delay_ms = 120u;
        ops->next_status.store(bw::WasapiSyncStatus::Applied);
        const bw::EarlyAudioInitResult res = bw::InitializeAudioFocusEarly(s, ops, 20u);
        BW_EXPECT(!res.ok);
        BW_EXPECT(res.status == bw::WasapiSyncStatus::TimedOut);
        BW_EXPECT(ops->shutdown_calls.load() == 1);
    }

    // Caller test 3: NoAudioEndpoint in Muted mode is safe to proceed (no output device exists).
    {
        bw::Settings s{};
        s.audio_mode = bw::AudioMode::Muted;
        auto ops = std::make_shared<MockWasapiWorkerOps>();
        ops->next_status.store(bw::WasapiSyncStatus::NoAudioEndpoint);
        const bw::EarlyAudioInitResult res = bw::InitializeAudioFocusEarly(s, ops, 500u);
        BW_EXPECT(res.ok);
        BW_EXPECT(res.status == bw::WasapiSyncStatus::NoAudioEndpoint);
        bw::ShutdownAudioFocusEarly();
        BW_EXPECT(ops->shutdown_calls.load() == 1);
    }

    // Caller test 4: BackgroundMute allows startup even if WASAPI fails (degrades gracefully).
    {
        bw::Settings s{};
        s.audio_mode = bw::AudioMode::BackgroundMute;
        auto ops = std::make_shared<MockWasapiWorkerOps>();
        ops->init_result = false;
        const bw::EarlyAudioInitResult res = bw::InitializeAudioFocusEarly(s, ops, 500u);
        BW_EXPECT(res.ok);
        BW_EXPECT(res.status == bw::WasapiSyncStatus::Failed);
        bw::ShutdownAudioFocusEarly();
        BW_EXPECT(ops->shutdown_calls.load() == 1);
    }

    // Transient COM init failure MUST retry on RequestResync()/SetMuted() instead of staying stuck false!
    {
        auto ops = std::make_shared<MockWasapiWorkerOps>();
        ops->fail_first_n_inits = 1;
        ops->next_status.store(bw::WasapiSyncStatus::Applied);
        bw::WasapiAudioController wasapi;
        BW_EXPECT(wasapi.Start(true, true, 500u, ops) == bw::WasapiSyncStatus::Failed);
        BW_EXPECT(!wasapi.IsMuteConfirmed());
        BW_EXPECT(ops->init_attempts.load() == 1);

        wasapi.RequestResync();
        BW_EXPECT(wasapi.WaitForSync(500u) == bw::WasapiSyncStatus::Applied);
        BW_EXPECT(wasapi.IsMuteConfirmed());
        BW_EXPECT(ops->init_attempts.load() == 2);
        BW_EXPECT(wasapi.Stop());
    }
}

BW_TEST(audio_focus_wasapi_callback_ownership_and_drain_before_shutdown_unmute) {
    auto ops = std::make_shared<MockWasapiWorkerOps>();
    ops->next_status.store(bw::WasapiSyncStatus::Applied);

    bw::WasapiAudioController wasapi;
    BW_EXPECT(wasapi.Start(/*initial_muted=*/true,
                           /*restore_unmuted_on_stop=*/true,
                           /*initial_wait_ms=*/500u,
                           ops) == bw::WasapiSyncStatus::Applied);
    BW_EXPECT(wasapi.IsMuteConfirmed());

    const std::shared_ptr<bw::WasapiCallbackContext> cb_ctx = ops->CapturedContext();
    BW_EXPECT(cb_ctx != nullptr);
    if (!cb_ctx) {
        wasapi.Stop();
        return;
    }

    HANDLE cb_entered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE cb_allow_finish = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::atomic<bool> fast_path_mute_ran{false};
    std::atomic<bool> callback_exited{false};

    // Simulate AudioSrv invoking OnSessionCreated on a separate thread right before Stop().
    std::thread audio_srv_thread([&]() {
        bw::WasapiCallbackContext::ScopedCallbackGuard gate(cb_ctx);
        if (gate.Entered()) {
            ops->RecordExternalEvent("callback_entered");
            SetEvent(cb_entered);
            WaitForSingleObject(cb_allow_finish, 2000);
            const bool ran = cb_ctx->ExecuteIfStillMuted([&]() {
                fast_path_mute_ran.store(true, std::memory_order_release);
                ops->RecordExternalEvent("callback_fast_mute");
            });
            (void)ran;
            ops->RecordExternalEvent("callback_leaving");
        }
        callback_exited.store(true, std::memory_order_release);
    });

    BW_EXPECT(WaitForSingleObject(cb_entered, 1000) == WAIT_OBJECT_0);

    // Start Stop() on another thread; Stop() MUST wait for the in-flight callback to drain
    // BEFORE running final ApplyMute(false) and ShutdownOnWorker().
    std::atomic<bool> stop_returned{false};
    std::atomic<bool> stop_drained_ok{false};
    std::thread stopper([&]() {
        stop_drained_ok.store(wasapi.Stop(), std::memory_order_release);
        stop_returned.store(true, std::memory_order_release);
    });

    // Give Stop() time to close the callback gate and wait in CloseAndDrainCallbacks().
    Sleep(40);
    BW_EXPECT(!stop_returned.load(std::memory_order_acquire));

    // Release the delayed callback; it must NOT re-mute after shutdown closes the gate!
    SetEvent(cb_allow_finish);
    audio_srv_thread.join();
    stopper.join();

    BW_EXPECT(callback_exited.load());
    BW_EXPECT(stop_returned.load());
    BW_EXPECT(stop_drained_ok.load());
    BW_EXPECT(!fast_path_mute_ran.load());
    BW_EXPECT(ops->unregister_calls.load(std::memory_order_acquire) == 1);

    // Verify exact ordering: callback_leaving -> unregister_notifications -> apply_mute_false -> shutdown_worker.
    const auto evs = ops->SnapshotEvents();
    auto idx_of = [&](const char* name) -> ptrdiff_t {
        for (size_t i = 0; i < evs.size(); ++i) {
            if (evs[i] == name) {
                return static_cast<ptrdiff_t>(i);
            }
        }
        return -1;
    };
    const ptrdiff_t i_cb_leave = idx_of("callback_leaving");
    const ptrdiff_t i_unreg = idx_of("unregister_notifications");
    const ptrdiff_t i_unmute = idx_of("apply_mute_false");
    const ptrdiff_t i_shutdown = idx_of("shutdown_worker");
    BW_EXPECT(i_cb_leave >= 0);
    BW_EXPECT(i_unreg > i_cb_leave);
    BW_EXPECT(i_unmute > i_unreg);
    BW_EXPECT(i_shutdown > i_unmute);

    // Late callback arriving after Stop() still holds shared_ptr safely and is a strict no-op.
    {
        bw::WasapiCallbackContext::ScopedCallbackGuard late_gate(cb_ctx);
        BW_EXPECT(!late_gate.Entered());
        bool late_ran = cb_ctx->ExecuteIfStillMuted([&]() { fast_path_mute_ran.store(true); });
        BW_EXPECT(!late_ran);
        BW_EXPECT(!fast_path_mute_ran.load());
    }

    CloseHandle(cb_entered);
    CloseHandle(cb_allow_finish);
}

BW_TEST(audio_focus_endpoint_role_bind_and_activate_error_status) {
    // Only E_NOTFOUND (0x80070490) indicates an absent audio endpoint.
    BW_EXPECT(bw::ClassifyEndpointRoleBind(
                  bw::kHresultEndpointNotFound, false, false, S_OK, false) ==
              bw::EndpointRoleBindResult::NotFound);

    // Any other GetDefaultAudioEndpoint failure (e.g. E_ACCESSDENIED / E_FAIL) is Failed.
    BW_EXPECT(bw::ClassifyEndpointRoleBind(
                  E_ACCESSDENIED, false, false, S_OK, false) ==
              bw::EndpointRoleBindResult::Failed);
    BW_EXPECT(bw::ClassifyEndpointRoleBind(
                  E_FAIL, false, false, S_OK, false) ==
              bw::EndpointRoleBindResult::Failed);
    BW_EXPECT(bw::ClassifyEndpointRoleBind(
                  S_OK, false, false, S_OK, false) ==
              bw::EndpointRoleBindResult::Failed);

    // Deduplicated device across eConsole and eMultimedia is NOT an error.
    BW_EXPECT(bw::ClassifyEndpointRoleBind(
                  S_OK, true, true, S_OK, false) ==
              bw::EndpointRoleBindResult::DuplicateDevice);

    // Present device whose Activate(IAudioSessionManager2) fails MUST be Failed, NOT NotFound!
    BW_EXPECT(bw::ClassifyEndpointRoleBind(
                  S_OK, true, false, E_FAIL, false) ==
              bw::EndpointRoleBindResult::Failed);
    BW_EXPECT(bw::ClassifyEndpointRoleBind(
                  S_OK, true, false, E_ACCESSDENIED, false) ==
              bw::EndpointRoleBindResult::Failed);
    BW_EXPECT(bw::ClassifyEndpointRoleBind(
                  S_OK, true, false, S_OK, false) ==
              bw::EndpointRoleBindResult::Failed);

    // Healthy device + session manager activation succeeds.
    BW_EXPECT(bw::ClassifyEndpointRoleBind(
                  S_OK, true, false, S_OK, true) ==
              bw::EndpointRoleBindResult::Bound);

    // Status resolution:
    // 1. Both roles genuinely returned E_NOTFOUND (0 bound, 0 bind failures) -> NoAudioEndpoint.
    const bw::WasapiSyncStatus no_ep = bw::ResolveWasapiApplyMuteStatus(0u, 0u, 0u, 0u);
    BW_EXPECT(no_ep == bw::WasapiSyncStatus::NoAudioEndpoint);
    BW_EXPECT(bw::IsFrame0MuteStartupAllowed(bw::AudioMode::Muted, no_ep));

    // 2. Device present, Activate failed (0 bound, 1 bind failure) -> Failed (NOT NoAudioEndpoint!).
    const bw::WasapiSyncStatus act_fail = bw::ResolveWasapiApplyMuteStatus(0u, 1u, 0u, 0u);
    BW_EXPECT(act_fail == bw::WasapiSyncStatus::Failed);
    BW_EXPECT(!bw::IsFrame0MuteStartupAllowed(bw::AudioMode::Muted, act_fail));
    BW_EXPECT(!bw::ShouldOpenDirectSound8(bw::AudioMode::Muted, act_fail));

    // 3. Partial role failure: eConsole bound & muted, eMultimedia Activate failed -> Failed (NOT false Applied!).
    const bw::WasapiSyncStatus partial_role_fail = bw::ResolveWasapiApplyMuteStatus(1u, 1u, 1u, 0u);
    BW_EXPECT(partial_role_fail == bw::WasapiSyncStatus::Failed);
    BW_EXPECT(!bw::IsFrame0MuteStartupAllowed(bw::AudioMode::Muted, partial_role_fail));
    BW_EXPECT(!bw::ShouldOpenDirectSound8(bw::AudioMode::Muted, partial_role_fail));

    // 4. All present roles bound and muted with zero errors -> Applied.
    BW_EXPECT(bw::ResolveWasapiApplyMuteStatus(1u, 0u, 1u, 0u) == bw::WasapiSyncStatus::Applied);
    BW_EXPECT(bw::ResolveWasapiApplyMuteStatus(2u, 0u, 3u, 0u) == bw::WasapiSyncStatus::Applied);

    // 5. Partial SetMute / enumeration error on bound endpoint -> Failed.
    BW_EXPECT(bw::ResolveWasapiApplyMuteStatus(1u, 0u, 1u, 1u) == bw::WasapiSyncStatus::Failed);
    BW_EXPECT(bw::ResolveWasapiApplyMuteStatus(1u, 0u, 0u, 0u) == bw::WasapiSyncStatus::Failed);
}

BW_TEST(audio_focus_wasapi_hung_callback_inside_execute_no_deadlock_and_retains_state) {
    auto ops = std::make_shared<MockWasapiWorkerOps>();
    ops->next_status.store(bw::WasapiSyncStatus::Applied);

    HANDLE inside_execute = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE release_execute = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::atomic<bool> callback_finished{false};
    std::thread hung_cb_thread;

    {
        bw::WasapiAudioController wasapi;
        BW_EXPECT(wasapi.Start(/*initial_muted=*/true,
                               /*restore_unmuted_on_stop=*/true,
                               /*initial_wait_ms=*/500u,
                               ops) == bw::WasapiSyncStatus::Applied);
        BW_EXPECT(wasapi.IsMuteConfirmed());

        const std::shared_ptr<bw::WasapiCallbackContext> cb_ctx = ops->CapturedContext();
        BW_EXPECT(cb_ctx != nullptr);
        if (cb_ctx) {
            // Simulate OnSessionCreated hanging directly INSIDE SetMute(TRUE) while holding mute_apply_mutex.
            hung_cb_thread = std::thread([cb_ctx, inside_execute, release_execute, &callback_finished]() {
                bw::WasapiCallbackContext::ScopedCallbackGuard gate(cb_ctx);
                if (gate.Entered()) {
                    (void)cb_ctx->ExecuteIfStillMuted([inside_execute, release_execute]() {
                        SetEvent(inside_execute);
                        WaitForSingleObject(release_execute, 5000);
                    });
                }
                callback_finished.store(true, std::memory_order_release);
            });

            BW_EXPECT(WaitForSingleObject(inside_execute, 1000) == WAIT_OBJECT_0);

            // Stop() MUST time out cleanly without deadlocking on mute_apply_mutex, MUST return false,
            // and MUST NOT call final ApplyMute(false), UnregisterNotifications, or ShutdownOnWorker!
            const ULONGLONG t0 = GetTickCount64();
            const bool stop_ok = wasapi.Stop(/*callback_drain_timeout_ms=*/100u);
            const ULONGLONG elapsed_ms = GetTickCount64() - t0;

            BW_EXPECT(!stop_ok);
            BW_EXPECT(elapsed_ms < 2000u);
            BW_EXPECT(!wasapi.IsRunning());
            BW_EXPECT(ops->apply_mute_false_calls.load(std::memory_order_acquire) == 0);
            BW_EXPECT(ops->unregister_calls.load(std::memory_order_acquire) == 0);
            BW_EXPECT(ops->shutdown_calls.load(std::memory_order_acquire) == 0);
        }
        // Destroy `wasapi` while `hung_cb_thread` is STILL blocked inside ExecuteIfStillMuted:
        // retained state keeps body/mutex/ops alive without use-after-free.
    }

    SetEvent(release_execute);
    if (hung_cb_thread.joinable()) {
        hung_cb_thread.join();
    }
    BW_EXPECT(callback_finished.load(std::memory_order_acquire));

    CloseHandle(inside_execute);
    CloseHandle(release_execute);
}

BW_TEST(audio_focus_wasapi_resync_waiting_on_hung_callback_interrupted_by_stop) {
    // Part 1: Normal serialization check - worker waiting on mute_apply_busy completes resync
    // immediately once OnSessionCreated finishes SetMute(TRUE) before Stop().
    {
        auto ops = std::make_shared<MockWasapiWorkerOps>();
        ops->next_status.store(bw::WasapiSyncStatus::Applied);
        HANDLE inside_execute = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE release_execute = CreateEventW(nullptr, TRUE, FALSE, nullptr);

        bw::WasapiAudioController wasapi;
        BW_EXPECT(wasapi.Start(true, true, 500u, ops) == bw::WasapiSyncStatus::Applied);
        BW_EXPECT(ops->apply_calls.load() == 1);

        const std::shared_ptr<bw::WasapiCallbackContext> cb_ctx = ops->CapturedContext();
        BW_EXPECT(cb_ctx != nullptr);
        std::thread cb_thread([cb_ctx, inside_execute, release_execute]() {
            if (!cb_ctx) {
                SetEvent(inside_execute);
                return;
            }
            bw::WasapiCallbackContext::ScopedCallbackGuard gate(cb_ctx);
            if (gate.Entered()) {
                (void)cb_ctx->ExecuteIfStillMuted([inside_execute, release_execute]() {
                    SetEvent(inside_execute);
                    WaitForSingleObject(release_execute, 5000);
                });
            }
        });
        BW_EXPECT(WaitForSingleObject(inside_execute, 1000) == WAIT_OBJECT_0);

        // Trigger resync while callback holds mute_apply_busy and confirm worker is waiting on lock.
        wasapi.RequestResync();
        const ULONGLONG wait_deadline = GetTickCount64() + 1000u;
        while (!wasapi.IsWorkerWaitingForMuteLock() && GetTickCount64() < wait_deadline) {
            Sleep(1);
        }
        BW_EXPECT(wasapi.IsWorkerWaitingForMuteLock());
        // Strict serialization: worker must NOT have run ApplyMute while callback holds the lock.
        BW_EXPECT(ops->apply_calls.load() == 1);

        // Release callback before Stop(): worker completes resync cleanly and Stop() succeeds.
        SetEvent(release_execute);
        cb_thread.join();
        BW_EXPECT(wasapi.WaitForSync(500u) == bw::WasapiSyncStatus::Applied);
        BW_EXPECT(ops->apply_calls.load() == 2);
        BW_EXPECT(wasapi.Stop(500u));
        BW_EXPECT(ops->apply_mute_false_calls.load() == 1);
        BW_EXPECT(ops->shutdown_calls.load() == 1);

        CloseHandle(inside_execute);
        CloseHandle(release_execute);
    }

    // Part 2: Blocking review regression - OnSessionCreated hangs inside SetMute(TRUE), worker
    // starts RequestResync (and SetMuted focus-change) and blocks on mute_apply_busy BEFORE Stop().
    // Stop() MUST interrupt the worker's wait, enter CloseAndDrainCallbacks(), time out within
    // bounded time, return false (retaining state and blocking DLL unload), and allow clean exit
    // if the hung callback later unblocks.
    {
        auto ops = std::make_shared<MockWasapiWorkerOps>();
        ops->next_status.store(bw::WasapiSyncStatus::Applied);
        HANDLE inside_execute = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE release_execute = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        std::atomic<bool> callback_finished{false};
        std::thread hung_cb_thread;

        {
            bw::WasapiAudioController wasapi;
            BW_EXPECT(wasapi.Start(true, true, 500u, ops) == bw::WasapiSyncStatus::Applied);
            BW_EXPECT(ops->apply_calls.load() == 1);

            const std::shared_ptr<bw::WasapiCallbackContext> cb_ctx = ops->CapturedContext();
            BW_EXPECT(cb_ctx != nullptr);
            if (cb_ctx) {
                hung_cb_thread = std::thread([cb_ctx, inside_execute, release_execute, &callback_finished]() {
                    bw::WasapiCallbackContext::ScopedCallbackGuard gate(cb_ctx);
                    if (gate.Entered()) {
                        (void)cb_ctx->ExecuteIfStillMuted([inside_execute, release_execute]() {
                            SetEvent(inside_execute);
                            WaitForSingleObject(release_execute, 5000);
                        });
                    }
                    callback_finished.store(true, std::memory_order_release);
                });

                BW_EXPECT(WaitForSingleObject(inside_execute, 1000) == WAIT_OBJECT_0);

                // Queue resync / focus-change mute pass and CONFIRM worker is actively blocked
                // inside apply_under_lock waiting on the hung callback BEFORE calling Stop().
                wasapi.SetMuted(false);
                wasapi.RequestResync();
                const ULONGLONG wait_deadline = GetTickCount64() + 1000u;
                while (!wasapi.IsWorkerWaitingForMuteLock() && GetTickCount64() < wait_deadline) {
                    Sleep(1);
                }
                BW_EXPECT(wasapi.IsWorkerWaitingForMuteLock());
                BW_EXPECT(ops->apply_calls.load() == 1);

                // Stop() must wake the waiting worker via RequestStop(), time out drain cleanly,
                // never call ApplyMute(false) / Unregister / ShutdownOnWorker, and return false.
                const ULONGLONG t0 = GetTickCount64();
                const bool stop_ok = wasapi.Stop(/*callback_drain_timeout_ms=*/100u);
                const ULONGLONG elapsed_ms = GetTickCount64() - t0;

                BW_EXPECT(!stop_ok);
                BW_EXPECT(elapsed_ms < 2000u);
                BW_EXPECT(!wasapi.IsRunning());
                BW_EXPECT(!wasapi.IsWorkerWaitingForMuteLock());
                BW_EXPECT(ops->apply_calls.load() == 1);
                BW_EXPECT(ops->apply_mute_false_calls.load() == 0);
                BW_EXPECT(ops->unregister_calls.load() == 0);
                BW_EXPECT(ops->shutdown_calls.load() == 0);
            }
            // Destroy controller while hung callback is still executing; retained state prevents UAF.
        }

        SetEvent(release_execute);
        if (hung_cb_thread.joinable()) {
            hung_cb_thread.join();
        }
        BW_EXPECT(callback_finished.load(std::memory_order_acquire));

        CloseHandle(inside_execute);
        CloseHandle(release_execute);
    }
}

BW_TEST(audio_focus_wasapi_reentrant_on_session_created_no_deadlock) {
    // Helper mirroring WasapiSessionNotification::OnSessionCreated on a new session of our PID.
    auto simulate_on_session_created = [](const std::shared_ptr<bw::WasapiCallbackContext>& ctx,
                                          std::atomic<int>& fast_mute_runs,
                                          std::atomic<int>& fast_mute_skipped) {
        if (!ctx) {
            return;
        }
        bw::WasapiCallbackContext::ScopedCallbackGuard gate(ctx);
        if (!gate.Entered()) {
            return;
        }
        if (ctx->IsDesiredMuted()) {
            const bool ran = ctx->ExecuteIfStillMuted([&]() {
                fast_mute_runs.fetch_add(1, std::memory_order_acq_rel);
            });
            if (!ran) {
                fast_mute_skipped.fetch_add(1, std::memory_order_acq_rel);
            }
        }
        ctx->SignalSessionsDirty();
    };

    // 1. Frame-0 AudioMode::Muted regression: mock ApplyMute(true) synchronously triggers
    //    OnSessionCreated() mid-call (both cross-thread RPC-style join and same-thread) while
    //    mute_apply_busy is held by the worker. InitializeAudioFocusEarly MUST complete
    //    immediately with Applied (never TimedOut/deadlock), OnSessionCreated MUST fall back
    //    to SignalSessionsDirty() without blocking, and the worker MUST reconcile the new
    //    session on the follow-up pass.
    for (int mode = 0; mode < 2; ++mode) {
        const bool cross_thread_rpc = (mode == 0);
        auto ops = std::make_shared<MockWasapiWorkerOps>();
        ops->next_status.store(bw::WasapiSyncStatus::Applied);
        std::atomic<bool> triggered{false};
        std::atomic<int> fast_mute_runs{0};
        std::atomic<int> fast_mute_skipped{0};

        ops->on_apply = [&](bool muted, const std::shared_ptr<bw::WasapiCallbackContext>& ctx) {
            if (muted && !triggered.exchange(true, std::memory_order_acq_rel)) {
                if (cross_thread_rpc) {
                    // Exact Windows audiosrv LRPC model: worker blocks until the MTA RPC thread
                    // finishes OnSessionCreated().
                    std::thread rpc_thread([&]() {
                        simulate_on_session_created(ctx, fast_mute_runs, fast_mute_skipped);
                    });
                    rpc_thread.join();
                } else {
                    // Same-thread synchronous re-entrancy model.
                    simulate_on_session_created(ctx, fast_mute_runs, fast_mute_skipped);
                }
            }
        };

        bw::Settings s{};
        s.audio_mode = bw::AudioMode::Muted;
        const ULONGLONG t0 = GetTickCount64();
        const bw::EarlyAudioInitResult res = bw::InitializeAudioFocusEarly(s, ops, /*initial_wait_ms=*/500u);
        const ULONGLONG elapsed_ms = GetTickCount64() - t0;

        BW_EXPECT(res.ok);
        BW_EXPECT(res.status == bw::WasapiSyncStatus::Applied);
        BW_EXPECT(elapsed_ms < 500u);
        BW_EXPECT(triggered.load(std::memory_order_acquire));
        BW_EXPECT(fast_mute_runs.load(std::memory_order_acquire) == 0);
        BW_EXPECT(fast_mute_skipped.load(std::memory_order_acquire) == 1);

        // Wait for the follow-up pass to reconcile the newly created session.
        const ULONGLONG deadline = GetTickCount64() + 1000u;
        while (ops->apply_calls.load(std::memory_order_acquire) < 2 && GetTickCount64() < deadline) {
            Sleep(1);
        }
        BW_EXPECT(ops->apply_calls.load(std::memory_order_acquire) >= 2);
        BW_EXPECT(bw::ShutdownAudioFocusEarly(/*drain_timeout_ms=*/500u));
        BW_EXPECT(ops->apply_mute_false_calls.load(std::memory_order_acquire) == 1);
        BW_EXPECT(ops->shutdown_calls.load(std::memory_order_acquire) == 1);
        BW_EXPECT(ops->collect_calls.load(std::memory_order_acquire) ==
                  ops->release_calls.load(std::memory_order_acquire));
    }

    // 1b. Direct WasapiAudioController::Start(true) with synchronous OnSessionCreated inside
    //     ApplyMute(true) proves SignalSessionsDirty() alone wakes the worker for a follow-up
    //     ApplyMute(true) pass without any external SetMuted() or RequestResync() call.
    {
        auto ops = std::make_shared<MockWasapiWorkerOps>();
        ops->next_status.store(bw::WasapiSyncStatus::Applied);
        std::atomic<bool> triggered{false};
        std::atomic<int> fast_mute_runs{0};
        std::atomic<int> fast_mute_skipped{0};

        ops->on_apply = [&](bool muted, const std::shared_ptr<bw::WasapiCallbackContext>& ctx) {
            if (muted && !triggered.exchange(true, std::memory_order_acq_rel)) {
                std::thread rpc_thread([&]() {
                    simulate_on_session_created(ctx, fast_mute_runs, fast_mute_skipped);
                });
                rpc_thread.join();
            }
        };

        bw::WasapiAudioController wasapi;
        const ULONGLONG t0 = GetTickCount64();
        const bw::WasapiSyncStatus st = wasapi.Start(
            /*initial_muted=*/true, /*restore_unmuted_on_stop=*/true, /*initial_wait_ms=*/500u, ops);
        BW_EXPECT(st == bw::WasapiSyncStatus::Applied);
        BW_EXPECT(GetTickCount64() - t0 < 500u);
        BW_EXPECT(fast_mute_runs.load(std::memory_order_acquire) == 0);
        BW_EXPECT(fast_mute_skipped.load(std::memory_order_acquire) == 1);

        const ULONGLONG deadline = GetTickCount64() + 1000u;
        while (ops->apply_calls.load(std::memory_order_acquire) < 2 && GetTickCount64() < deadline) {
            Sleep(1);
        }
        BW_EXPECT(ops->apply_calls.load(std::memory_order_acquire) >= 2);
        BW_EXPECT(wasapi.Stop(500u));
        BW_EXPECT(ops->apply_mute_false_calls.load(std::memory_order_acquire) == 1);
    }

    // 2. CollectMuteTargets() runs strictly OUTSIDE mute_apply_busy: synchronous OnSessionCreated
    //    fired during GetSimpleAudioVolume()/GetSessionEnumerator() acquires the gate immediately
    //    and runs fast-path SetMute(TRUE) without blocking or deferring.
    {
        auto ops = std::make_shared<MockWasapiWorkerOps>();
        ops->next_status.store(bw::WasapiSyncStatus::Applied);
        std::atomic<bool> triggered{false};
        std::atomic<int> fast_mute_runs{0};
        std::atomic<int> fast_mute_skipped{0};

        ops->on_collect = [&](const std::shared_ptr<bw::WasapiCallbackContext>& ctx) {
            if (!triggered.exchange(true, std::memory_order_acq_rel)) {
                std::thread rpc_thread([&]() {
                    simulate_on_session_created(ctx, fast_mute_runs, fast_mute_skipped);
                });
                rpc_thread.join();
            }
        };

        bw::WasapiAudioController wasapi;
        const ULONGLONG t0 = GetTickCount64();
        const bw::WasapiSyncStatus st = wasapi.Start(
            /*initial_muted=*/true, /*restore_unmuted_on_stop=*/true, /*initial_wait_ms=*/500u, ops);
        const ULONGLONG elapsed_ms = GetTickCount64() - t0;

        BW_EXPECT(st == bw::WasapiSyncStatus::Applied);
        BW_EXPECT(elapsed_ms < 500u);
        BW_EXPECT(fast_mute_runs.load(std::memory_order_acquire) == 1);
        BW_EXPECT(fast_mute_skipped.load(std::memory_order_acquire) == 0);
        BW_EXPECT(wasapi.Stop(500u));
        BW_EXPECT(ops->apply_mute_false_calls.load(std::memory_order_acquire) == 1);
        BW_EXPECT(ops->shutdown_calls.load(std::memory_order_acquire) == 1);

        const auto evs = ops->SnapshotEvents();
        BW_EXPECT(evs.size() >= 3u);
        if (evs.size() >= 3u) {
            BW_EXPECT(evs[0] == "collect_targets");
            BW_EXPECT(evs[1] == "apply_mute_true");
            BW_EXPECT(evs[2] == "release_targets");
        }
    }

    // 3. BackgroundMute focus loss (SetMuted(true)) + RebindEndpoints (SignalDeviceDirty) with
    //    synchronous re-entrant OnSessionCreated mid-call never deadlock and preserve clean
    //    serialized shutdown final unmute.
    {
        auto ops = std::make_shared<MockWasapiWorkerOps>();
        ops->next_status.store(bw::WasapiSyncStatus::Applied);
        std::atomic<int> rebind_reentrancy_triggers{0};
        std::atomic<int> apply_reentrancy_triggers{0};
        std::atomic<int> apply_true_after_rebind{0};
        std::atomic<int> fast_mute_runs{0};
        std::atomic<int> fast_mute_skipped{0};

        ops->on_rebind = [&](const std::shared_ptr<bw::WasapiCallbackContext>& ctx) {
            if (rebind_reentrancy_triggers.fetch_add(1, std::memory_order_acq_rel) == 0) {
                std::thread rpc_thread([&]() {
                    simulate_on_session_created(ctx, fast_mute_runs, fast_mute_skipped);
                });
                rpc_thread.join();
            }
        };
        ops->on_apply = [&](bool muted, const std::shared_ptr<bw::WasapiCallbackContext>& ctx) {
            if (muted && ops->rebind_calls.load(std::memory_order_acquire) >= 1) {
                apply_true_after_rebind.fetch_add(1, std::memory_order_acq_rel);
            }
            if (muted && apply_reentrancy_triggers.fetch_add(1, std::memory_order_acq_rel) < 2) {
                std::thread rpc_thread([&]() {
                    simulate_on_session_created(ctx, fast_mute_runs, fast_mute_skipped);
                });
                rpc_thread.join();
            }
        };

        bw::WasapiAudioController wasapi;
        BW_EXPECT(wasapi.Start(
                      /*initial_muted=*/false,
                      /*restore_unmuted_on_stop=*/true,
                      /*initial_wait_ms=*/500u,
                      ops) == bw::WasapiSyncStatus::Applied);

        // Focus loss in BackgroundMute -> SetMuted(true) triggers synchronous OnSessionCreated.
        const ULONGLONG t_focus = GetTickCount64();
        wasapi.SetMuted(true);
        BW_EXPECT(wasapi.WaitForSync(500u) == bw::WasapiSyncStatus::Applied);
        BW_EXPECT(GetTickCount64() - t_focus < 500u);
        BW_EXPECT(wasapi.IsMuteConfirmed());

        // Default device change -> RebindEndpoints + ApplyMute(true) while muted.
        const std::shared_ptr<bw::WasapiCallbackContext> cb_ctx = ops->CapturedContext();
        BW_EXPECT(cb_ctx != nullptr);
        if (cb_ctx) {
            cb_ctx->SignalDeviceDirty();
            const ULONGLONG deadline = GetTickCount64() + 1000u;
            while ((ops->rebind_calls.load(std::memory_order_acquire) < 1 ||
                    apply_true_after_rebind.load(std::memory_order_acquire) < 1) &&
                   GetTickCount64() < deadline) {
                Sleep(1);
            }
            BW_EXPECT(ops->rebind_calls.load(std::memory_order_acquire) >= 1);
            BW_EXPECT(apply_true_after_rebind.load(std::memory_order_acquire) >= 1);
        }

        BW_EXPECT(fast_mute_runs.load(std::memory_order_acquire) >= 1);
        BW_EXPECT(fast_mute_skipped.load(std::memory_order_acquire) >= 1);
        BW_EXPECT(wasapi.Stop(500u));
        BW_EXPECT(ops->apply_mute_false_calls.load(std::memory_order_acquire) >= 2);
        BW_EXPECT(ops->shutdown_calls.load(std::memory_order_acquire) == 1);
    }
}

BW_TEST(audio_focus_wasapi_stop_after_callback_mute_in_collect_restores_unmute) {
    // Regression for BackgroundMute false -> true transition: synchronous OnSessionCreated inside
    // CollectMuteTargets() executes fast-path SetMute(TRUE), then Stop() arrives BEFORE the worker
    // calls AcquireMuteApplyForWorker(). Even though ApplyMute(true) never runs and
    // last_applied_muted stays false, Stop() MUST still restore unmuted state (ApplyMute(false))
    // after draining callbacks and unregistering notifications.
    auto ops = std::make_shared<MockWasapiWorkerOps>();
    ops->next_status.store(bw::WasapiSyncStatus::Applied);

    HANDLE cb_muted_in_collect = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE allow_collect_return = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::atomic<bool> triggered{false};
    std::atomic<bool> callback_fast_muted{false};
    std::atomic<int> apply_true_calls{0};

    ops->on_collect = [&](const std::shared_ptr<bw::WasapiCallbackContext>& ctx) {
        if (ctx && ctx->IsDesiredMuted() &&
            !triggered.exchange(true, std::memory_order_acq_rel)) {
            std::thread rpc_thread([&]() {
                bw::WasapiCallbackContext::ScopedCallbackGuard gate(ctx);
                if (gate.Entered() && ctx->IsDesiredMuted()) {
                    const bool ran = ctx->ExecuteIfStillMuted([&]() {
                        callback_fast_muted.store(true, std::memory_order_release);
                        ops->RecordExternalEvent("callback_fast_mute_in_collect");
                    });
                    BW_EXPECT(ran);
                    ctx->SignalSessionsDirty();
                }
            });
            rpc_thread.join();

            SetEvent(cb_muted_in_collect);
            WaitForSingleObject(allow_collect_return, 5000);
        }
    };
    ops->on_apply = [&](bool muted, const std::shared_ptr<bw::WasapiCallbackContext>&) {
        if (muted) {
            apply_true_calls.fetch_add(1, std::memory_order_acq_rel);
        }
    };

    bw::WasapiAudioController wasapi;
    BW_EXPECT(wasapi.Start(
                  /*initial_muted=*/false,
                  /*restore_unmuted_on_stop=*/true,
                  /*initial_wait_ms=*/500u,
                  ops) == bw::WasapiSyncStatus::Applied);
    BW_EXPECT(ops->apply_mute_false_calls.load(std::memory_order_acquire) == 1);

    const std::shared_ptr<bw::WasapiCallbackContext> cb_ctx = ops->CapturedContext();
    BW_EXPECT(cb_ctx != nullptr);

    // Trigger BackgroundMute focus loss (false -> true) and wait until callback muted inside on_collect.
    wasapi.SetMuted(true);
    BW_EXPECT(WaitForSingleObject(cb_muted_in_collect, 1000) == WAIT_OBJECT_0);
    BW_EXPECT(callback_fast_muted.load(std::memory_order_acquire));
    BW_EXPECT(apply_true_calls.load(std::memory_order_acquire) == 0);

    // Invoke Stop() on another thread BEFORE releasing on_collect -> worker will see
    // stop_requested == true in AcquireMuteApplyForWorker() and skip ApplyMute(true).
    std::atomic<bool> stop_ok{false};
    std::thread stopper([&]() {
        stop_ok.store(wasapi.Stop(/*callback_drain_timeout_ms=*/500u), std::memory_order_release);
    });

    // Wait deterministically until RequestStop() has set stop_requested=true & alive=false.
    if (cb_ctx) {
        const ULONGLONG stop_deadline = GetTickCount64() + 1000u;
        while (GetTickCount64() < stop_deadline) {
            bw::WasapiCallbackContext::ScopedCallbackGuard probe(cb_ctx);
            if (!probe.Entered()) {
                break;
            }
            Sleep(1);
        }
    }

    SetEvent(allow_collect_return);
    stopper.join();

    BW_EXPECT(stop_ok.load(std::memory_order_acquire));
    BW_EXPECT(apply_true_calls.load(std::memory_order_acquire) == 0);
    BW_EXPECT(ops->apply_mute_false_calls.load(std::memory_order_acquire) == 2);
    BW_EXPECT(ops->unregister_calls.load(std::memory_order_acquire) == 1);
    BW_EXPECT(ops->shutdown_calls.load(std::memory_order_acquire) == 1);
    BW_EXPECT(ops->collect_calls.load(std::memory_order_acquire) ==
              ops->release_calls.load(std::memory_order_acquire));

    // Verify exact ordering: callback_fast_mute_in_collect -> unregister_notifications ->
    // final apply_mute_false -> shutdown_worker.
    const auto evs = ops->SnapshotEvents();
    ptrdiff_t i_cb_mute = -1;
    ptrdiff_t i_unreg = -1;
    ptrdiff_t i_final_unmute = -1;
    ptrdiff_t i_shutdown = -1;
    for (size_t i = 0; i < evs.size(); ++i) {
        if (evs[i] == "callback_fast_mute_in_collect") {
            i_cb_mute = static_cast<ptrdiff_t>(i);
        } else if (evs[i] == "unregister_notifications") {
            i_unreg = static_cast<ptrdiff_t>(i);
        } else if (evs[i] == "apply_mute_false") {
            i_final_unmute = static_cast<ptrdiff_t>(i);
        } else if (evs[i] == "shutdown_worker") {
            i_shutdown = static_cast<ptrdiff_t>(i);
        }
    }
    BW_EXPECT(i_cb_mute >= 0);
    BW_EXPECT(i_unreg > i_cb_mute);
    BW_EXPECT(i_final_unmute > i_unreg);
    BW_EXPECT(i_shutdown > i_final_unmute);

    CloseHandle(cb_muted_in_collect);
    CloseHandle(allow_collect_return);
}

BW_TEST(audio_focus_wasapi_real_controller_lifecycle_no_hang) {
    bw::WasapiAudioController wasapi;
    BW_EXPECT(!wasapi.IsRunning());

    // Exercise frame-0 AudioMode::Muted (initial_muted = true) FIRST on a fresh process before
    // any prior call has created the process's default WASAPI session, proving real audiosrv
    // OnSessionCreated never deadlocks.
    const ULONGLONG t0 = GetTickCount64();
    const bw::WasapiSyncStatus st_muted = wasapi.Start(/*initial_muted=*/true,
                                                       /*restore_unmuted_on_stop=*/true,
                                                       /*initial_wait_ms=*/1000u);
    const ULONGLONG muted_elapsed = GetTickCount64() - t0;
    BW_EXPECT(st_muted == bw::WasapiSyncStatus::Applied ||
              st_muted == bw::WasapiSyncStatus::NoAudioEndpoint);
    BW_EXPECT(muted_elapsed < 1000u);
    BW_EXPECT(wasapi.IsRunning());
    wasapi.RequestResync();
    const bw::WasapiSyncStatus st_resync = wasapi.WaitForSync(1000u);
    BW_EXPECT(st_resync == bw::WasapiSyncStatus::Applied ||
              st_resync == bw::WasapiSyncStatus::NoAudioEndpoint);
    BW_EXPECT(wasapi.Stop());
    BW_EXPECT(!wasapi.IsRunning());

    const bw::WasapiSyncStatus st = wasapi.Start(/*initial_muted=*/false,
                                                 /*restore_unmuted_on_stop=*/true,
                                                 /*initial_wait_ms=*/1000u);
    BW_EXPECT(st == bw::WasapiSyncStatus::Applied ||
              st == bw::WasapiSyncStatus::NoAudioEndpoint);
    BW_EXPECT(wasapi.IsRunning());
    wasapi.RequestResync();
    const bw::WasapiSyncStatus st2 = wasapi.WaitForSync(1000u);
    BW_EXPECT(st2 == bw::WasapiSyncStatus::Applied ||
              st2 == bw::WasapiSyncStatus::NoAudioEndpoint);
    BW_EXPECT(wasapi.Stop());
    BW_EXPECT(!wasapi.IsRunning());
}

BW_TEST(audio_focus_live_wndproc_subclass_reentrancy_and_safe_detach) {
    const HINSTANCE hinst = GetModuleHandleA(nullptr);
    const char* kClassName = "BwAudioFocusTestDummyWindowClass";

    WNDCLASSA wc{};
    wc.lpfnWndProc = &TestDummyWndProc;
    wc.hInstance = hinst;
    wc.lpszClassName = kClassName;
    RegisterClassA(&wc);

    HWND hwnd = CreateWindowExA(
        0, kClassName, "BW Test", WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 320, 240,
        nullptr, nullptr, hinst, nullptr);
    BW_EXPECT(hwnd != nullptr);
    if (hwnd == nullptr) {
        UnregisterClassA(kClassName, hinst);
        return;
    }

    ReentrantWndState wnd_state{};
    wnd_state.trigger_nested_activate_once = true;
    SetWindowLongPtrA(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(&wnd_state));
    const LONG_PTR orig_proc = GetWindowLongPtrA(hwnd, GWLP_WNDPROC);

    MockAudioMuteBackend audio;
    MockCursorClipBackend cursor;
    bw::AudioFocusController ctrl;
    ctrl.Configure(bw::AudioMode::BackgroundMute, bw::DisplayMode::Windowed, &audio, &cursor);

    bw::GameWindowSubclass subclass;
    BW_EXPECT(subclass.Attach(hwnd, &ctrl));
    BW_EXPECT(subclass.IsAttached());
    BW_EXPECT(subclass.AttachedHwnd() == hwnd);

    bw::GameWindowSubclass duplicate;
    BW_EXPECT(!duplicate.Attach(hwnd, &ctrl));

    BW_EXPECT(GetWindowLongPtrA(hwnd, GWLP_USERDATA) == reinterpret_cast<LONG_PTR>(&wnd_state));

    ctrl.OnWindowAttached(hwnd, /*is_foreground=*/true, /*is_minimized=*/false);
    ctrl.OnInputFocusOwnerChanged(bw::InputFocusOwner::Gameplay, /*window_visible=*/true, true);
    BW_EXPECT(!audio.current_muted);
    BW_EXPECT(cursor.currently_clipped);

    // Send WM_ACTIVATE(WA_INACTIVE); TestDummyWndProc synchronously re-enters with WM_ACTIVATEAPP(FALSE).
    SendMessageA(hwnd, WM_ACTIVATE, WA_INACTIVE, 0);
    BW_EXPECT(wnd_state.max_nested_depth >= 2);
    BW_EXPECT(audio.current_muted);
    BW_EXPECT(!cursor.currently_clipped);

    // Detach while an outer subclass is stacked on top MUST return false and preserve forwarding.
    g_outer_test_calls = 0;
    g_outer_test_prev_proc = reinterpret_cast<WNDPROC>(
        SetWindowLongPtrA(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(&OuterStackedTestWndProc)));
    BW_EXPECT(!subclass.Detach());
    BW_EXPECT(!subclass.IsAttached());

    const int orig_before_passthrough = wnd_state.orig_wndproc_calls;
    SendMessageA(hwnd, WM_NULL, 0, 0);
    BW_EXPECT(g_outer_test_calls >= 1);
    BW_EXPECT(wnd_state.orig_wndproc_calls == orig_before_passthrough + 1);

    SetWindowLongPtrA(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(g_outer_test_prev_proc));
    g_outer_test_prev_proc = nullptr;
    BW_EXPECT(subclass.Detach());
    BW_EXPECT(GetWindowLongPtrA(hwnd, GWLP_WNDPROC) == orig_proc);

    // Detach called while a call is in-flight on owner thread MUST return false.
    BW_EXPECT(subclass.Attach(hwnd, &ctrl));
    wnd_state.trigger_inflight_detach_once = true;
    wnd_state.subclass_for_inflight = &subclass;
    wnd_state.inflight_detach_result = true;
    SendMessageA(hwnd, kMsgInFlightDetachTest, 0, 0);
    BW_EXPECT(!wnd_state.inflight_detach_result);
    BW_EXPECT(subclass.Detach());
    BW_EXPECT(GetWindowLongPtrA(hwnd, GWLP_WNDPROC) == orig_proc);

    // WM_NCDESTROY auto-detaches and releases ClipCursor cleanly.
    BW_EXPECT(subclass.Attach(hwnd, &ctrl));
    ctrl.OnWindowAttached(hwnd, true, false);
    ctrl.OnInputFocusOwnerChanged(bw::InputFocusOwner::Gameplay, true, true);
    BW_EXPECT(cursor.currently_clipped);

    DestroyWindow(hwnd);
    BW_EXPECT(!subclass.IsAttached());
    BW_EXPECT(!cursor.currently_clipped);
    BW_EXPECT(subclass.Detach());

    UnregisterClassA(kClassName, hinst);
}

BW_TEST(audio_focus_cross_thread_subclass_detach_serialization) {
    const HINSTANCE hinst = GetModuleHandleA(nullptr);
    const char* kClassName = "BwAudioFocusCrossThreadWindowClass";

    WNDCLASSA wc{};
    wc.lpfnWndProc = &TestDummyWndProc;
    wc.hInstance = hinst;
    wc.lpszClassName = kClassName;
    RegisterClassA(&wc);

    HANDLE gui_ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE block_entered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE block_release = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    ReentrantWndState wnd_state{};
    wnd_state.block_entered_event = block_entered;
    wnd_state.block_release_event = block_release;

    std::atomic<HWND> gui_hwnd{nullptr};
    std::atomic<LONG_PTR> orig_proc{0};
    MockAudioMuteBackend audio;
    MockCursorClipBackend cursor;
    bw::AudioFocusController ctrl;
    ctrl.Configure(bw::AudioMode::BackgroundMute, bw::DisplayMode::Windowed, &audio, &cursor);
    bw::GameWindowSubclass subclass;

    std::thread gui_thread([&]() {
        HWND hwnd = CreateWindowExA(
            0, kClassName, "BW CrossThread", WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT, CW_USEDEFAULT, 320, 240,
            nullptr, nullptr, hinst, nullptr);
        if (hwnd == nullptr) {
            SetEvent(gui_ready);
            return;
        }
        SetWindowLongPtrA(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(&wnd_state));
        orig_proc.store(GetWindowLongPtrA(hwnd, GWLP_WNDPROC), std::memory_order_release);
        gui_hwnd.store(hwnd, std::memory_order_release);
        SetEvent(gui_ready);

        MSG msg{};
        while (GetMessageA(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }
        if (hwnd != nullptr && IsWindow(hwnd)) {
            DestroyWindow(hwnd);
        }
    });

    BW_EXPECT(WaitForSingleObject(gui_ready, 2000) == WAIT_OBJECT_0);
    const HWND hwnd = gui_hwnd.load(std::memory_order_acquire);
    BW_EXPECT(hwnd != nullptr);
    if (hwnd != nullptr) {
        // 1. Clean cross-thread detach serialized onto GUI thread via wm_detach + WM_NULL barrier.
        BW_EXPECT(subclass.Attach(hwnd, &ctrl));
        BW_EXPECT(subclass.Detach(1000u));
        BW_EXPECT(GetWindowLongPtrA(hwnd, GWLP_WNDPROC) == orig_proc.load());

        // 2. Cross-thread detach while GUI thread is blocked inside an in-flight WndProc message
        //    MUST fail (return false) until the in-flight call completes!
        BW_EXPECT(subclass.Attach(hwnd, &ctrl));
        ResetEvent(block_entered);
        ResetEvent(block_release);
        PostMessageA(hwnd, kMsgBlockInsideWndProc, 0, 0);
        BW_EXPECT(WaitForSingleObject(block_entered, 2000) == WAIT_OBJECT_0);

        BW_EXPECT(!subclass.Detach(150u));

        // Release blocked GUI thread; subsequent cross-thread Detach succeeds cleanly.
        SetEvent(block_release);
        BW_EXPECT(subclass.Detach(1000u));
        BW_EXPECT(GetWindowLongPtrA(hwnd, GWLP_WNDPROC) == orig_proc.load());

        // 3. Cross-thread detach when an outer subclass sits on top MUST return false,
        //    then succeed once the outer subclass unwinds.
        BW_EXPECT(subclass.Attach(hwnd, &ctrl));
        SendMessageA(hwnd, kMsgInstallOuterSubclass, 0, 0);
        BW_EXPECT(!subclass.Detach(500u));
        SendMessageA(hwnd, kMsgRemoveOuterSubclass, 0, 0);
        BW_EXPECT(subclass.Detach(1000u));
        BW_EXPECT(GetWindowLongPtrA(hwnd, GWLP_WNDPROC) == orig_proc.load());

        PostThreadMessageA(GetWindowThreadProcessId(hwnd, nullptr), WM_QUIT, 0, 0);
    }

    gui_thread.join();
    CloseHandle(gui_ready);
    CloseHandle(block_entered);
    CloseHandle(block_release);
    UnregisterClassA(kClassName, hinst);
}

BW_TEST(audio_focus_initialize_shooter_engine_cdecl_abi_and_dual_depot_verification) {
    // Compile-time & runtime verification of __cdecl 3-arg InitializeShooterEngine ABI.
    static_assert(std::is_same_v<bw::InitializeShooterEngineFn,
                                 void(__cdecl*)(const void*, const void*, bool)>,
                  "InitializeShooterEngine must be __cdecl(const tmstring&, const tmstring&, bool)");

    g_mock_init_capture = MockInitEngineCapture{};
    const int sentinel0 = 0x11111111;
    const int sentinel1 = 0x22222222;
    const bw::InitializeShooterEngineFn fn_ptr = &MockInitializeShooterEngineTarget;
    fn_ptr(&sentinel0, &sentinel1, true);
    BW_EXPECT(g_mock_init_capture.calls == 1);
    BW_EXPECT(g_mock_init_capture.arg0 == &sentinel0);
    BW_EXPECT(g_mock_init_capture.arg1 == &sentinel1);
    BW_EXPECT(g_mock_init_capture.arg2 == true);

    const std::array<bw::HookSignature, 7> kAudioFocusSigs = {{
        bw::kSigGilDevCtor,
        bw::kSigTmSoundCreatePlayer,
        bw::kSigTmSoundDs8Init,
        bw::kSigTmGuiSetFocus,
        bw::kSigTmGuiExclusiveMode,
        bw::kSigTmShooterSetFocus,
        bw::kSigTmShooterExclusiveMode
    }};

    for (const auto& sig : kAudioFocusSigs) {
        const auto parsed = bw::AoBPattern::Parse(sig.pattern);
        BW_EXPECT_MSG(parsed.has_value(), sig.name);
    }

    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");
    if (en_bin.empty() && ru_bin.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping audio focus depot scan)\n");
        return;
    }

    auto verify_depot = [&](const std::filesystem::path& bin_dir, bool is_en) {
        if (bin_dir.empty()) {
            return;
        }
        const char* depot_label = is_en ? "EN" : "RU";

        uint32_t exp_va = 0;
        uint32_t target_va = 0;
        BW_EXPECT_MSG(ResolvePe32ExportTargetVa(
                          bin_dir / "TMShooter.dll",
                          bw::kExportInitializeShooterEngine,
                          exp_va,
                          target_va),
                      std::string(depot_label) + " InitializeShooterEngine export");
        BW_EXPECT_MSG(target_va == 0x6902df10u,
                      std::string(depot_label) + " InitializeShooterEngine target VA");

        // Verify TMRtl.dll exports ApplicationData::GetInstance / Quit / IsQuitSignaled (WM_CLOSE).
        for (const char* sym : {bw::kExportAppDataGetInstance,
                                bw::kExportAppDataQuit,
                                bw::kExportAppDataIsQuitSignaled}) {
            uint32_t rtl_exp_va = 0;
            uint32_t rtl_target_va = 0;
            BW_EXPECT_MSG(ResolvePe32ExportTargetVa(
                              bin_dir / "TMRtl.dll",
                              sym,
                              rtl_exp_va,
                              rtl_target_va),
                          std::string(depot_label) + " TMRtl export " + sym);
            BW_EXPECT_MSG(rtl_target_va != 0u,
                          std::string(depot_label) + " TMRtl non-zero VA " + sym);
        }

        for (const auto& sig : kAudioFocusSigs) {
            const std::filesystem::path dll_path = bin_dir / sig.module_name;
            const auto pat = bw::AoBPattern::Parse(sig.pattern);
            BW_EXPECT(pat.has_value());
            if (!pat.has_value()) {
                continue;
            }
            const bw::PeFileScanResult scan = bw::ScanPeFile(dll_path, *pat);
            BW_EXPECT_MSG(scan.ok && scan.matches.size() == 1u, std::string(depot_label) + " " + sig.name);
            if (scan.ok && scan.matches.size() == 1u) {
                const uint32_t expected_va = is_en ? sig.expected_en_va : sig.expected_ru_va;
                BW_EXPECT_MSG(scan.matches[0].preferred_va == expected_va,
                              std::string(depot_label) + " VA " + sig.name);

                std::vector<uint32_t> reloc_rvas;
                BW_EXPECT(ExtractPe32RelocationRvas(dll_path, reloc_rvas));
                const uint32_t match_rva = scan.matches[0].rva;
                for (size_t i = 0; i < pat->mask.size(); ++i) {
                    if (pat->mask[i]) {
                        const uint32_t byte_rva = match_rva + static_cast<uint32_t>(i);
                        const bool is_reloc = std::binary_search(reloc_rvas.begin(), reloc_rvas.end(), byte_rva);
                        BW_EXPECT_MSG(!is_reloc, std::string(depot_label) + " reloc " + sig.name);
                    }
                }
            }
        }

        // Verify AudioFocus_GilDevCtor does NOT collide with Borderless_CreateWindow (CreateGameWindow).
        const bw::HookSignature* create_win_sig = nullptr;
        for (const auto& s : bw::kStage1Signatures) {
            if (std::string_view(s.name) == "Borderless_CreateWindow") {
                create_win_sig = &s;
                break;
            }
        }
        BW_EXPECT(create_win_sig != nullptr);
        if (create_win_sig != nullptr) {
            const auto pat_cw = bw::AoBPattern::Parse(create_win_sig->pattern);
            const auto pat_dc = bw::AoBPattern::Parse(bw::kSigGilDevCtor.pattern);
            BW_EXPECT(pat_cw.has_value() && pat_dc.has_value());
            if (pat_cw.has_value() && pat_dc.has_value()) {
                const bw::PeFileScanResult m_cw = bw::ScanPeFile(bin_dir / "TMD3DGil.dll", *pat_cw);
                const bw::PeFileScanResult m_dc = bw::ScanPeFile(bin_dir / "TMD3DGil.dll", *pat_dc);
                BW_EXPECT(m_cw.ok && m_cw.matches.size() == 1u &&
                          m_dc.ok && m_dc.matches.size() == 1u);
                if (m_cw.ok && m_cw.matches.size() == 1u &&
                    m_dc.ok && m_dc.matches.size() == 1u) {
                    BW_EXPECT(m_cw.matches[0].preferred_va != m_dc.matches[0].preferred_va);
                }
            }
        }

        // Verify DecodeExclusiveModeCVarAddress decodes exact in_exclusiveMode TMBBVar VA
        // in both TMGui.dll (0x62c61e7c) and TMShooter.dll (0x69369f04) across EN & RU.
        auto verify_excl_cvar = [&](const bw::HookSignature& sig, uint32_t expected_cvar_va) {
            const auto pat = bw::AoBPattern::Parse(sig.pattern);
            BW_EXPECT(pat.has_value());
            if (!pat.has_value()) {
                return;
            }
            const std::filesystem::path dll_path = bin_dir / sig.module_name;
            const bw::PeFileScanResult scan = bw::ScanPeFile(dll_path, *pat);
            BW_EXPECT(scan.ok && scan.matches.size() == 1u);
            if (!scan.ok || scan.matches.size() != 1u) {
                return;
            }
            std::ifstream in(dll_path, std::ios::binary);
            std::array<uint8_t, 16> prologue{};
            in.seekg(static_cast<std::streamoff>(scan.matches[0].file_offset), std::ios::beg);
            BW_EXPECT(static_cast<bool>(
                in.read(reinterpret_cast<char*>(prologue.data()), static_cast<std::streamsize>(prologue.size()))));
            const auto decoded = bw::DecodeExclusiveModeCVarAddress(prologue.data(), prologue.size());
            BW_EXPECT(decoded.has_value());
            if (decoded.has_value()) {
                BW_EXPECT(*decoded == expected_cvar_va);
            }
        };
        verify_excl_cvar(bw::kSigTmGuiExclusiveMode, 0x62c61e7cu);
        verify_excl_cvar(bw::kSigTmShooterExclusiveMode, 0x69369f04u);
    };

    if (!en_bin.empty()) {
        verify_depot(std::filesystem::path(en_bin), true);
    }
    if (!ru_bin.empty()) {
        verify_depot(std::filesystem::path(ru_bin), false);
    }
}

BW_TEST(audio_focus_wm_close_signals_app_quit_and_posts_wm_quit) {
    // 1. Pure SignalGameWindowCloseQuit policy & Win32 x86 __thiscall ABI check.
    {
        MockAppDataQuitRuntime rt{};
        MockAppDataQuitRuntime::s_active = &rt;
        const bw::TmRtlApi api = rt.MakeApi();
        BW_EXPECT(api.HasAppDataQuitApi());

        int posted_count = 0;
        int last_quit_code = -1;
        auto record_post_quit = [&](int code) {
            ++posted_count;
            last_quit_code = code;
        };

        BW_EXPECT(bw::SignalGameWindowCloseQuit(api, record_post_quit));
        BW_EXPECT(rt.quit_signaled.load(std::memory_order_acquire));
        BW_EXPECT(rt.quit_calls.load(std::memory_order_acquire) == 1);
        BW_EXPECT(posted_count == 1);
        BW_EXPECT(last_quit_code == 0);

        // Already signaled: does not redundantly invoke Quit(), still posts WM_QUIT(0).
        BW_EXPECT(bw::SignalGameWindowCloseQuit(api, record_post_quit));
        BW_EXPECT(rt.quit_calls.load(std::memory_order_acquire) == 1);
        BW_EXPECT(posted_count == 2);
        BW_EXPECT(last_quit_code == 0);

        // Null ApplicationData instance: skips Quit(), still posts WM_QUIT(0), returns false.
        rt.return_null_instance = true;
        BW_EXPECT(!bw::SignalGameWindowCloseQuit(api, record_post_quit));
        BW_EXPECT(posted_count == 3);
        BW_EXPECT(last_quit_code == 0);

        // Unresolved TmRtlApi: skips Quit(), still posts WM_QUIT(0), returns false.
        bw::TmRtlApi empty_api{};
        BW_EXPECT(!empty_api.HasAppDataQuitApi());
        BW_EXPECT(!bw::SignalGameWindowCloseQuit(empty_api, record_post_quit));
        BW_EXPECT(posted_count == 4);
        BW_EXPECT(last_quit_code == 0);

        MockAppDataQuitRuntime::s_active = nullptr;
    }

    // 2. Live Win32 HWND on a dedicated message-loop thread: sending WM_CLOSE invokes
    //    ApplicationData::Quit() BEFORE forwarding/destroying the window, posts WM_QUIT(0)
    //    so GetMessageA exits cleanly (no headless hang), destroys the HWND, auto-detaches
    //    the subclass, and releases ClipCursor.
    {
        const HINSTANCE hinst = GetModuleHandleA(nullptr);
        const char* kClassName = "BwAudioFocusWmCloseTestWindowClass";

        WNDCLASSA wc{};
        wc.lpfnWndProc = &TestDummyWndProc;
        wc.hInstance = hinst;
        wc.lpszClassName = kClassName;
        RegisterClassA(&wc);

        MockAppDataQuitRuntime rt{};
        MockAppDataQuitRuntime::s_active = &rt;
        const bw::TmRtlApi api = rt.MakeApi();

        HANDLE gui_ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE loop_exited = CreateEventW(nullptr, TRUE, FALSE, nullptr);

        ReentrantWndState wnd_state{};
        wnd_state.app_quit_flag_for_close_check = &rt.quit_signaled;

        MockAudioMuteBackend audio;
        MockCursorClipBackend cursor;
        bw::AudioFocusController ctrl;
        ctrl.Configure(bw::AudioMode::BackgroundMute, bw::DisplayMode::Windowed, &audio, &cursor);
        bw::GameWindowSubclass subclass;

        std::atomic<HWND> gui_hwnd{nullptr};
        std::atomic<DWORD> gui_tid{0u};
        std::atomic<bool> abort_loop{false};
        std::atomic<bool> saw_wm_quit{false};
        std::atomic<WPARAM> quit_wparam{999u};

        std::thread gui_thread([&]() {
            gui_tid.store(GetCurrentThreadId(), std::memory_order_release);
            // Ensure the thread message queue exists before signaling gui_ready so fallback
            // PostThreadMessageA always wakes GetMessageA even after HWND destruction.
            MSG init_msg{};
            PeekMessageA(&init_msg, nullptr, WM_USER, WM_USER, PM_NOREMOVE);

            HWND hwnd = CreateWindowExA(
                0, kClassName, "BW WM_CLOSE Test", WS_OVERLAPPEDWINDOW,
                CW_USEDEFAULT, CW_USEDEFAULT, 320, 240,
                nullptr, nullptr, hinst, nullptr);
            if (hwnd == nullptr) {
                SetEvent(gui_ready);
                SetEvent(loop_exited);
                return;
            }
            SetWindowLongPtrA(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(&wnd_state));
            const bool attached = subclass.Attach(
                hwnd,
                &ctrl,
                [api]() { (void)bw::SignalGameWindowCloseQuit(api); });
            BW_EXPECT(attached);
            ctrl.OnWindowAttached(hwnd, /*is_foreground=*/true, /*is_minimized=*/false);
            ctrl.OnInputFocusOwnerChanged(bw::InputFocusOwner::Gameplay, /*window_visible=*/true, true);
            gui_hwnd.store(hwnd, std::memory_order_release);
            SetEvent(gui_ready);

            if (!abort_loop.load(std::memory_order_acquire)) {
                MSG msg{};
                BOOL gm = FALSE;
                while ((gm = GetMessageA(&msg, nullptr, 0, 0)) > 0) {
                    TranslateMessage(&msg);
                    DispatchMessageA(&msg);
                    if (abort_loop.load(std::memory_order_acquire)) {
                        break;
                    }
                }
                if (gm == 0 && msg.message == WM_QUIT) {
                    saw_wm_quit.store(true, std::memory_order_release);
                    quit_wparam.store(msg.wParam, std::memory_order_release);
                }
            }
            if (IsWindow(hwnd)) {
                DestroyWindow(hwnd);
            }
            SetEvent(loop_exited);
        });

        auto force_stop_gui_thread = [&]() {
            abort_loop.store(true, std::memory_order_release);
            const ULONGLONG deadline = GetTickCount64() + 2000u;
            while (WaitForSingleObject(loop_exited, 20) != WAIT_OBJECT_0 &&
                   GetTickCount64() < deadline) {
                const DWORD tid = gui_tid.load(std::memory_order_acquire);
                if (tid != 0u) {
                    PostThreadMessageA(tid, WM_QUIT, 1, 0);
                }
            }
        };

        const DWORD ready_rc = WaitForSingleObject(gui_ready, 2000);
        BW_EXPECT(ready_rc == WAIT_OBJECT_0);
        const HWND hwnd = gui_hwnd.load(std::memory_order_acquire);
        if (ready_rc == WAIT_OBJECT_0 && hwnd != nullptr) {
            BW_EXPECT(cursor.currently_clipped);
            // Simulate user clicking the Windowed X button (sends WM_CLOSE to game HWND).
            PostMessageA(hwnd, WM_CLOSE, 0, 0);

            // Message loop MUST exit promptly via WM_QUIT (never stay alive headless).
            const DWORD wait_rc = WaitForSingleObject(loop_exited, 2000);
            BW_EXPECT(wait_rc == WAIT_OBJECT_0);
            if (wait_rc != WAIT_OBJECT_0) {
                force_stop_gui_thread();
            }
        } else {
            BW_EXPECT(hwnd != nullptr);
            force_stop_gui_thread();
        }

        gui_thread.join();

        BW_EXPECT(rt.quit_signaled.load(std::memory_order_acquire));
        BW_EXPECT(rt.quit_calls.load(std::memory_order_acquire) == 1);
        BW_EXPECT(wnd_state.orig_saw_wm_close);
        BW_EXPECT(wnd_state.quit_was_signaled_before_orig_wm_close);
        BW_EXPECT(saw_wm_quit.load(std::memory_order_acquire));
        BW_EXPECT(quit_wparam.load(std::memory_order_acquire) == 0u);
        BW_EXPECT(hwnd == nullptr || !IsWindow(hwnd));
        BW_EXPECT(!subclass.IsAttached());
        BW_EXPECT(!cursor.currently_clipped);
        BW_EXPECT(subclass.Detach());

        MockAppDataQuitRuntime::s_active = nullptr;
        CloseHandle(gui_ready);
        CloseHandle(loop_exited);
        UnregisterClassA(kClassName, hinst);
    }

    // 3. After Detach(), WM_CLOSE MUST NOT invoke the detached on_close callback.
    {
        const HINSTANCE hinst = GetModuleHandleA(nullptr);
        const char* kClassName = "BwAudioFocusWmCloseDetachedClass";

        WNDCLASSA wc{};
        wc.lpfnWndProc = &TestDummyWndProc;
        wc.hInstance = hinst;
        wc.lpszClassName = kClassName;
        RegisterClassA(&wc);

        HWND hwnd = CreateWindowExA(
            0, kClassName, "BW Detached Close", WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT, CW_USEDEFAULT, 320, 240,
            nullptr, nullptr, hinst, nullptr);
        BW_EXPECT(hwnd != nullptr);
        if (hwnd != nullptr) {
            MockAudioMuteBackend audio;
            MockCursorClipBackend cursor;
            bw::AudioFocusController ctrl;
            ctrl.Configure(bw::AudioMode::BackgroundMute, bw::DisplayMode::Windowed, &audio, &cursor);

            int close_cb_calls = 0;
            bw::GameWindowSubclass subclass;
            BW_EXPECT(subclass.Attach(hwnd, &ctrl, [&]() { ++close_cb_calls; }));
            BW_EXPECT(subclass.Detach());

            SendMessageA(hwnd, WM_CLOSE, 0, 0);
            BW_EXPECT(close_cb_calls == 0);
            BW_EXPECT(!IsWindow(hwnd));
        }

        UnregisterClassA(kClassName, hinst);
    }
}

// Runs after all regular BW_TEST cases because ReportIncompleteTeardown permanently transitions
// the process-wide HookManager singleton into IsTeardownIncomplete() == true.
BW_TEST_FINAL(audio_focus_hook_manager_reports_incomplete_teardown_on_unload_failure) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsTeardownIncomplete());

    // Start early WASAPI with a callback hung inside ExecuteIfStillMuted (holding mute_apply_mutex),
    // then run HookManager::Shutdown() whose on_unload invokes ShutdownAudioFocusEarly(100u):
    // neither ShutdownAudioFocusEarly() nor HookManager::Shutdown() may deadlock, both must return
    // false, HookManager must mark teardown incomplete (pinning our module), and re-init must fail.
    bw::Settings s{};
    s.audio_mode = bw::AudioMode::Muted;
    auto ops = std::make_shared<MockWasapiWorkerOps>();
    ops->next_status.store(bw::WasapiSyncStatus::Applied);
    const bw::EarlyAudioInitResult init_res = bw::InitializeAudioFocusEarly(s, ops, 500u);
    BW_EXPECT(init_res.ok);

    const std::shared_ptr<bw::WasapiCallbackContext> cb_ctx = ops->CapturedContext();
    BW_EXPECT(cb_ctx != nullptr);
    HANDLE inside_execute = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE release_execute = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::thread hung_cb([cb_ctx, inside_execute, release_execute]() {
        if (!cb_ctx) {
            SetEvent(inside_execute);
            return;
        }
        bw::WasapiCallbackContext::ScopedCallbackGuard gate(cb_ctx);
        if (gate.Entered()) {
            (void)cb_ctx->ExecuteIfStillMuted([inside_execute, release_execute]() {
                SetEvent(inside_execute);
                WaitForSingleObject(release_execute, 5000);
            });
        }
    });
    BW_EXPECT(WaitForSingleObject(inside_execute, 1000) == WAIT_OBJECT_0);

    BW_EXPECT(hooks.RegisterModulePatch(
        "test_incomplete_wasapi_teardown",
        "kernel32.dll",
        &DummyIncompleteTeardownOnLoad,
        &DummyIncompleteTeardownOnUnload,
        /*required=*/true));

    bw::PatchContext ctx{};
    BW_EXPECT(hooks.Initialize(ctx));

    g_early_shutdown_in_unload_result.store(true, std::memory_order_release);
    const ULONGLONG t0 = GetTickCount64();
    BW_EXPECT(!hooks.Shutdown());
    BW_EXPECT(GetTickCount64() - t0 < 2000u);
    BW_EXPECT(!g_early_shutdown_in_unload_result.load(std::memory_order_acquire));
    BW_EXPECT(hooks.IsTeardownIncomplete());
    BW_EXPECT(!hooks.Initialize(ctx));

    SetEvent(release_execute);
    hung_cb.join();
    CloseHandle(inside_execute);
    CloseHandle(release_execute);
}
