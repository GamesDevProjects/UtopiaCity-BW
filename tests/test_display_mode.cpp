#include "test_harness.h"

#include "common/bw_aob.h"
#include "common/bw_settings.h"
#include "common/bw_signatures.h"
#include "hook/hook_manager.h"
#include "hook/patch_display_mode.h"
#include "hook/patch_vfs_profile.h"
#include "hook/patch_video_enum.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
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

bool ReadFileBytes(const std::filesystem::path& p, std::vector<uint8_t>& out) {
    std::ifstream in(p, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return false;
    }
    const std::streamoff sz = in.tellg();
    if (sz <= 0) {
        return false;
    }
    out.resize(static_cast<size_t>(sz));
    in.seekg(0, std::ios::beg);
    return static_cast<bool>(in.read(reinterpret_cast<char*>(out.data()), sz));
}

const bw::HookSignature* FindSig(std::string_view name) {
    for (const auto& s : bw::kStage1Signatures) {
        if (name == s.name) {
            return &s;
        }
    }
    return nullptr;
}

bw::MonitorDescriptor MakeMonitor(int32_t left,
                                  int32_t top,
                                  int32_t width,
                                  int32_t height,
                                  int32_t taskbar_h,
                                  bool primary,
                                  uint32_t hz,
                                  const wchar_t* name,
                                  uintptr_t hmon = 0) {
    bw::MonitorDescriptor m{};
    m.monitor_rect = bw::DisplayRect{left, top, left + width, top + height};
    m.work_rect = bw::DisplayRect{left, top, left + width, top + height - taskbar_h};
    m.is_primary = primary;
    m.current_refresh_hz = hz;
    m.hmonitor_handle = hmon;
    m.device_name = name;
    return m;
}

std::filesystem::path MakeUniqueTempFilePath(const char* prefix) {
    static std::atomic<uint32_t> counter{0};
    std::error_code ec;
    const std::filesystem::path dir = std::filesystem::temp_directory_path(ec);
    const uint32_t seq = ++counter;
    char name[128]{};
    std::snprintf(name, sizeof(name), "%s_%lu_%llu_%u.ini",
                  prefix,
                  static_cast<unsigned long>(GetCurrentProcessId()),
                  static_cast<unsigned long long>(GetTickCount64()),
                  seq);
    return dir / name;
}

struct ScopedTempFileCleanup {
    std::filesystem::path path;
    ~ScopedTempFileCleanup() {
        if (!path.empty()) {
            std::error_code ec;
            std::filesystem::remove(path, ec);
        }
    }
};

bool ContainsRetOpcode(const uint8_t* data, size_t max_len, uint16_t imm16) {
    if (data == nullptr || max_len == 0) {
        return false;
    }
    if (imm16 == 0u) {
        for (size_t i = 0; i < max_len; ++i) {
            if (data[i] == 0xC3u) {
                return true;
            }
        }
        return false;
    }
    if (max_len < 3) {
        return false;
    }
    const uint8_t lo = static_cast<uint8_t>(imm16 & 0xFFu);
    const uint8_t hi = static_cast<uint8_t>((imm16 >> 8) & 0xFFu);
    for (size_t i = 0; i + 3 <= max_len; ++i) {
        if (data[i] == 0xC2u && data[i + 1] == lo && data[i + 2] == hi) {
            return true;
        }
    }
    return false;
}

bool ExtractPe32RelocationRvas(const std::vector<uint8_t>& data, std::vector<uint32_t>& out_rvas) {
    out_rvas.clear();
    if (data.size() < sizeof(IMAGE_DOS_HEADER)) {
        return false;
    }
    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, data.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) {
        return false;
    }
    const size_t nt_off = static_cast<size_t>(dos.e_lfanew);
    if (nt_off > data.size() || sizeof(IMAGE_NT_HEADERS32) > data.size() - nt_off) {
        return false;
    }
    IMAGE_NT_HEADERS32 nt{};
    std::memcpy(&nt, data.data() + nt_off, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return false;
    }
    if (nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_BASERELOC) {
        return true;
    }
    const IMAGE_DATA_DIRECTORY reloc_dir =
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (reloc_dir.VirtualAddress == 0 || reloc_dir.Size == 0) {
        return true;
    }
    const size_t opt_off = nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader);
    if (opt_off > data.size() || nt.FileHeader.SizeOfOptionalHeader > data.size() - opt_off) {
        return false;
    }
    const size_t sec_off = opt_off + nt.FileHeader.SizeOfOptionalHeader;
    const size_t num_sec = nt.FileHeader.NumberOfSections;
    if (num_sec > (data.size() - sec_off) / sizeof(IMAGE_SECTION_HEADER)) {
        return false;
    }

    size_t reloc_file_off = 0;
    bool found_sec = false;
    for (size_t i = 0; i < num_sec; ++i) {
        IMAGE_SECTION_HEADER sec{};
        std::memcpy(&sec, data.data() + sec_off + i * sizeof(IMAGE_SECTION_HEADER), sizeof(sec));
        const uint32_t span = std::max(sec.Misc.VirtualSize, sec.SizeOfRawData);
        if (reloc_dir.VirtualAddress >= sec.VirtualAddress &&
            (reloc_dir.VirtualAddress - sec.VirtualAddress) < span) {
            const uint32_t delta = reloc_dir.VirtualAddress - sec.VirtualAddress;
            if (delta >= sec.SizeOfRawData) {
                return false;
            }
            const size_t raw_ptr = static_cast<size_t>(sec.PointerToRawData);
            if (raw_ptr > data.size() || static_cast<size_t>(delta) >= data.size() - raw_ptr) {
                return false;
            }
            reloc_file_off = raw_ptr + static_cast<size_t>(delta);
            found_sec = true;
            break;
        }
    }
    if (!found_sec || static_cast<size_t>(reloc_dir.Size) > data.size() - reloc_file_off) {
        return false;
    }

    const size_t reloc_end = reloc_file_off + static_cast<size_t>(reloc_dir.Size);
    size_t pos = reloc_file_off;
    while (pos < reloc_end) {
        if (sizeof(IMAGE_BASE_RELOCATION) > reloc_end - pos) {
            return false;
        }
        IMAGE_BASE_RELOCATION block{};
        std::memcpy(&block, data.data() + pos, sizeof(block));
        if (block.SizeOfBlock == 0) {
            break;
        }
        if (block.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
            static_cast<size_t>(block.SizeOfBlock) > reloc_end - pos ||
            ((block.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) % sizeof(uint16_t)) != 0) {
            return false;
        }
        const size_t count = (block.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
        for (size_t k = 0; k < count; ++k) {
            uint16_t entry = 0;
            std::memcpy(&entry,
                        data.data() + pos + sizeof(IMAGE_BASE_RELOCATION) + k * sizeof(uint16_t),
                        sizeof(entry));
            if ((entry >> 12) == IMAGE_REL_BASED_HIGHLOW) {
                out_rvas.push_back(block.VirtualAddress + (entry & 0x0FFFu));
            }
        }
        pos += static_cast<size_t>(block.SizeOfBlock);
    }
    return true;
}

void VerifyDepotDisplaySignatures(const char* label,
                                  const std::filesystem::path& bin_dir,
                                  bool is_en) {
    const std::filesystem::path gil_path = bin_dir / "TMD3DGil.dll";
    std::vector<uint8_t> gil_bytes;
    BW_EXPECT_MSG(ReadFileBytes(gil_path, gil_bytes),
                  std::string(label) + ": failed to read TMD3DGil.dll");
    if (gil_bytes.empty()) {
        return;
    }

    std::vector<uint32_t> reloc_rvas;
    BW_EXPECT_MSG(ExtractPe32RelocationRvas(gil_bytes, reloc_rvas),
                  std::string(label) + ": failed to parse TMD3DGil.dll .reloc");

    struct ExpectedHookAbi {
        const bw::HookSignature* sig;
        size_t scan_window;
        uint16_t ret_bytes;
    };
    const std::array<ExpectedHookAbi, 6> hooks = {{
        {FindSig("Borderless_CreateWindow"),     0x2C0u, 0x0014u},
        {FindSig("Borderless_StyleSwitch"),      0x070u, 0x0004u},
        {FindSig("VF05_PresentParams"),          0x340u, 0x0004u},
        {FindSig("D3D9_ResetWrapper"),           0x1C0u, 0x0008u},
        {&bw::kSigD3d9RestoreReset,              0x240u, 0x0000u},
        {&bw::kSigD3d9CreateDeviceWrapper,       0x260u, 0x0008u},
    }};

    for (const auto& hk : hooks) {
        BW_EXPECT(hk.sig != nullptr);
        if (hk.sig == nullptr) {
            continue;
        }
        const auto pat = bw::AoBPattern::Parse(hk.sig->pattern);
        BW_EXPECT(pat.has_value());
        if (!pat.has_value()) {
            continue;
        }
        const auto res = bw::ScanPeFileBytes(gil_bytes.data(), gil_bytes.size(), *pat);
        BW_EXPECT_MSG(res.ok && res.matches.size() == 1,
                      std::string(label) + ": " + hk.sig->name + " must match once");
        if (res.ok && res.matches.size() == 1) {
            const uint32_t expected_va = is_en ? hk.sig->expected_en_va : hk.sig->expected_ru_va;
            BW_EXPECT(res.matches[0].preferred_va == expected_va);

            // Verify every PE relocation overlapping the matched signature is wildcarded.
            const uint32_t match_start = res.matches[0].rva;
            const uint32_t match_end = match_start + static_cast<uint32_t>(pat->Size());
            for (uint32_t reloc_rva : reloc_rvas) {
                const uint32_t reloc_end = reloc_rva + 4u;
                if (reloc_end <= match_start || reloc_rva >= match_end) {
                    continue;
                }
                const uint32_t ov_start = std::max(match_start, reloc_rva);
                const uint32_t ov_end = std::min(match_end, reloc_end);
                for (uint32_t r = ov_start; r < ov_end; ++r) {
                    BW_EXPECT_MSG(pat->mask[static_cast<size_t>(r - match_start)] == 0,
                                  std::string(label) + ": unmasked relocation in " + hk.sig->name);
                }
            }

            const size_t foff = res.matches[0].file_offset;
            const size_t avail = std::min<size_t>(hk.scan_window, gil_bytes.size() - foff);
            BW_EXPECT_MSG(ContainsRetOpcode(gil_bytes.data() + foff, avail, hk.ret_bytes),
                          std::string(label) + ": " + hk.sig->name + " RET ABI mismatch");

            if (hk.sig == &bw::kSigD3d9CreateDeviceWrapper) {
                const auto create_d3d9_va = bw::DecodeCreateDirect3D9Target(
                    gil_bytes.data() + foff,
                    std::min<size_t>(0x90u, gil_bytes.size() - foff),
                    res.matches[0].preferred_va);
                const uintptr_t expected_create_d3d9 = is_en ? 0x610b0fc0u : 0x610b1b50u;
                BW_EXPECT(create_d3d9_va.has_value() && *create_d3d9_va == expected_create_d3d9);
            }
        }
    }
}

// Synthetic COM mock of IDirect3D9 to verify AdapterRedirectD3D9Proxy vtable dispatch.
struct MockIdirect3D9 {
    const void* const* vtbl = nullptr;
    UINT adapter_count = 2;
    UINT last_caps_adapter = 0xFFFFFFFFu;
    UINT last_create_adapter = 0xFFFFFFFFu;
    HWND last_create_hwnd = nullptr;
    void* fake_device_out = reinterpret_cast<void*>(0x12345678u);
    bool fail_create = false;
};

UINT __stdcall MockGetAdapterCount(void* self) {
    return static_cast<MockIdirect3D9*>(self)->adapter_count;
}

HRESULT __stdcall MockGetDeviceCaps(void* self, UINT adapter, UINT /*dev_type*/, void* /*out_caps*/) {
    static_cast<MockIdirect3D9*>(self)->last_caps_adapter = adapter;
    return S_OK;
}

HMONITOR __stdcall MockGetAdapterMonitor(void* /*self*/, UINT adapter) {
    return reinterpret_cast<HMONITOR>(static_cast<uintptr_t>(0x1000u + adapter));
}

HRESULT __stdcall MockCreateDevice(void* self,
                                   UINT adapter,
                                   UINT /*dev_type*/,
                                   HWND focus_wnd,
                                   DWORD /*flags*/,
                                   void* /*pp*/,
                                   void** out_dev) {
    auto* m = static_cast<MockIdirect3D9*>(self);
    m->last_create_adapter = adapter;
    m->last_create_hwnd = focus_wnd;
    if (out_dev != nullptr) {
        *out_dev = m->fake_device_out;
    }
    return m->fail_create ? E_FAIL : S_OK;
}

const std::array<const void*, 17> kMockD3d9Vtbl = {{
    nullptr, nullptr, nullptr, nullptr,
    reinterpret_cast<const void*>(&MockGetAdapterCount),
    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
    reinterpret_cast<const void*>(&MockGetDeviceCaps),
    reinterpret_cast<const void*>(&MockGetAdapterMonitor),
    reinterpret_cast<const void*>(&MockCreateDevice),
}};

} // namespace

BW_TEST(DisplayMonitorOrderingAndSelection) {
    const auto left_mon = MakeMonitor(-1920, 0, 1920, 1080, 40, false, 60, L"\\\\.\\DISPLAY2", 0x2002u);
    const auto primary_mon = MakeMonitor(0, 0, 2560, 1440, 48, true, 144, L"\\\\.\\DISPLAY1", 0x1001u);
    const auto right_4k = MakeMonitor(2560, 0, 3840, 2160, 48, false, 120, L"\\\\.\\DISPLAY3", 0x3003u);

    const auto ordered = bw::OrderMonitorsPrimaryFirst({right_4k, left_mon, primary_mon});
    BW_EXPECT(ordered.size() == 3);
    if (ordered.size() == 3) {
        BW_EXPECT(ordered[0].is_primary);
        BW_EXPECT(ordered[0].monitor_rect.left == 0 && ordered[0].monitor_rect.Width() == 2560);
        BW_EXPECT(ordered[1].monitor_rect.left == -1920);
        BW_EXPECT(ordered[2].monitor_rect.left == 2560);
    }

    const auto fallback = MakeMonitor(0, 0, 1280, 720, 0, true, 60, L"FALLBACK");
    BW_EXPECT(bw::SelectMonitorDescriptor(ordered, 0, fallback).monitor_rect.Width() == 2560);
    BW_EXPECT(bw::SelectMonitorDescriptor(ordered, 1, fallback).monitor_rect.left == -1920);
    BW_EXPECT(bw::SelectMonitorDescriptor(ordered, 2, fallback).monitor_rect.Width() == 3840);
    // Out-of-range and negative indices fall back safely to primary monitor (index 0).
    BW_EXPECT(bw::SelectMonitorDescriptor(ordered, -1, fallback).monitor_rect.Width() == 2560);
    BW_EXPECT(bw::SelectMonitorDescriptor(ordered, 9, fallback).monitor_rect.Width() == 2560);
    // Empty monitor list uses explicit fallback.
    BW_EXPECT(bw::SelectMonitorDescriptor({}, 0, fallback).monitor_rect.Width() == 1280);
}

BW_TEST(DisplayBorderlessWindowLayoutOnSelectedMonitor) {
    const auto primary_1440p = MakeMonitor(0, 0, 2560, 1440, 48, true, 144, L"\\\\.\\DISPLAY1");
    const auto secondary_4k = MakeMonitor(2560, 0, 3840, 2160, 48, false, 120, L"\\\\.\\DISPLAY2");

    // 1. Auto (0x0) Borderless fills selected secondary 4K monitor completely with zero borders.
    {
        const auto layout = bw::ComputeWindowLayout(
            bw::DisplayMode::Borderless, 0, 0, secondary_4k, 16, 39);
        BW_EXPECT(layout.mode == bw::DisplayMode::Borderless);
        BW_EXPECT(layout.x == 2560 && layout.y == 0);
        BW_EXPECT(layout.client_width == 3840 && layout.client_height == 2160);
        BW_EXPECT(layout.outer_width == 3840 && layout.outer_height == 2160);
        BW_EXPECT(layout.border_w == 0 && layout.border_h == 0);
        BW_EXPECT(layout.window_style == bw::kBorderlessWindowStyle);
        BW_EXPECT(!layout.topmost);
        BW_EXPECT(!bw::NeedsBorderlessWindowRectFixup(layout));
    }

    // 2. Explicit 1440p Borderless on 1440p primary monitor: exact rect (0, 0, 2560, 1440).
    {
        const auto layout = bw::ComputeWindowLayout(
            bw::DisplayMode::Borderless, 2560, 1440, primary_1440p, 16, 39);
        BW_EXPECT(layout.x == 0 && layout.y == 0);
        BW_EXPECT(layout.client_width == 2560 && layout.client_height == 1440);
        BW_EXPECT(layout.outer_width == 2560 && layout.outer_height == 1440);
        BW_EXPECT(layout.border_w == 0 && layout.border_h == 0);
        BW_EXPECT(layout.window_style == bw::kBorderlessWindowStyle);
        BW_EXPECT(!layout.topmost);
        BW_EXPECT(!bw::NeedsBorderlessWindowRectFixup(layout));
    }

    // 3. Explicit smaller render resolution (1920x1080) Borderless on 2560x1440 monitor:
    //    Window rect MUST cover exact rcMonitor (0, 0, 2560, 1440) with zero exposed desktop,
    //    while render backbuffer stays 1920x1080 and flags post-Reset window rect fixup.
    {
        const auto layout = bw::ComputeWindowLayout(
            bw::DisplayMode::Borderless, 1920, 1080, primary_1440p, 16, 39);
        BW_EXPECT(layout.x == 0 && layout.y == 0);
        BW_EXPECT(layout.outer_width == 2560 && layout.outer_height == 1440);
        BW_EXPECT(layout.client_width == 1920 && layout.client_height == 1080);
        BW_EXPECT(layout.border_w == 0 && layout.border_h == 0);
        BW_EXPECT(layout.window_style == bw::kBorderlessWindowStyle);
        BW_EXPECT(!layout.topmost);
        BW_EXPECT(bw::NeedsBorderlessWindowRectFixup(layout));
    }

    // 4. Explicit larger render resolution (3840x2160) Borderless on 2560x1440 monitor:
    //    Window rect MUST stay clamped to exact rcMonitor (0, 0, 2560, 1440) without spilling
    //    onto adjacent displays, while render backbuffer is 3840x2160.
    {
        const auto layout = bw::ComputeWindowLayout(
            bw::DisplayMode::Borderless, 3840, 2160, primary_1440p, 16, 39);
        BW_EXPECT(layout.x == 0 && layout.y == 0);
        BW_EXPECT(layout.outer_width == 2560 && layout.outer_height == 1440);
        BW_EXPECT(layout.client_width == 3840 && layout.client_height == 2160);
        BW_EXPECT(layout.border_w == 0 && layout.border_h == 0);
        BW_EXPECT(bw::NeedsBorderlessWindowRectFixup(layout));
    }
}

BW_TEST(DisplayBorderlessRestoreResetAndFullscreenExitSync) {
    // Regression 1: Minimized window restore / device-lost RestoreReset (0x610b1ed0 / 0x610b2a60)
    // must preserve the chosen 1920x1080 Borderless render backbuffer on a 4K monitor instead of
    // letting GetClientRect overwrite it with 3840x2160, and must preserve VSync.
    {
        bw::Settings cfg{};
        cfg.display = bw::DisplayMode::Borderless;
        cfg.resolution_width = 1920;
        cfg.resolution_height = 1080;
        cfg.vsync = true;
        auto session = bw::MakeDisplaySessionState(cfg);
        session.active_width = 1920;
        session.active_height = 1080;
        session.boot_enforced = true;

        // Simulate TMD3DGil::RestoreReset state where GetClientRect/prior field had 3840x2160
        // and PresentationInterval was IMMEDIATE.
        bw::D3dPresentParametersAbi current_pp{};
        current_pp.back_buffer_width = 3840;
        current_pp.back_buffer_height = 2160;
        current_pp.windowed = 1;
        current_pp.fullscreen_refresh_rate_hz = 120;
        current_pp.presentation_interval = bw::kD3dPresentIntervalImmediate;

        const auto restored = bw::BuildRestoreResetPresentParams(current_pp, session);
        BW_EXPECT(restored.windowed == 1);
        BW_EXPECT(restored.back_buffer_width == 1920u);
        BW_EXPECT(restored.back_buffer_height == 1080u);
        BW_EXPECT(restored.fullscreen_refresh_rate_hz == 0u);
        BW_EXPECT(restored.presentation_interval == bw::kD3dPresentIntervalOne);

        // Passing restored pp through BuildResetPresentParams on a 4K monitor keeps 1080p render
        // backbuffer while snapping window bounds to full 4K rcMonitor.
        const auto mon_4k = MakeMonitor(0, 0, 3840, 2160, 48, true, 120, L"\\\\.\\DISPLAY1");
        bw::WindowLayout layout{};
        const auto reset_pp = bw::BuildResetPresentParams(
            restored, session, mon_4k, 16, 39, false, 0, layout);
        BW_EXPECT(reset_pp.back_buffer_width == 1920u);
        BW_EXPECT(reset_pp.back_buffer_height == 1080u);
        BW_EXPECT(reset_pp.presentation_interval == bw::kD3dPresentIntervalOne);
        BW_EXPECT(layout.outer_width == 3840 && layout.outer_height == 2160);
        BW_EXPECT(bw::NeedsBorderlessWindowRectFixup(layout));
    }

    // Regression 2: Transitioning from Exclusive Fullscreen 1920x1080 back to Borderless 1920x1080
    // on a 2560x1440 desktop:
    //   - Pre-Reset monitor query still sees stale Fullscreen rcMonitor = 1920x1080
    //     (so pre-Reset NeedsBorderlessWindowRectFixup is false!).
    //   - Post-Reset monitor query sees restored desktop rcMonitor = 2560x1440.
    //   - NeedsPostResetBorderlessSync MUST return true so SetWindowPos expands the window to
    //     full 2560x1440 rcMonitor while keeping 1920x1080 render backbuffer.
    {
        const auto stale_fs_mon = MakeMonitor(0, 0, 1920, 1080, 0, true, 144, L"\\\\.\\DISPLAY1");
        const auto restored_desktop_mon = MakeMonitor(0, 0, 2560, 1440, 48, true, 144, L"\\\\.\\DISPLAY1");

        const auto pre_layout = bw::ComputeWindowLayout(
            bw::DisplayMode::Borderless, 1920, 1080, stale_fs_mon, 16, 39);
        BW_EXPECT(!bw::NeedsBorderlessWindowRectFixup(pre_layout));
        BW_EXPECT(pre_layout.outer_width == 1920 && pre_layout.outer_height == 1080);

        const auto post_layout = bw::ComputeWindowLayout(
            bw::DisplayMode::Borderless, pre_layout.client_width, pre_layout.client_height,
            restored_desktop_mon, 0, 0);
        BW_EXPECT(post_layout.x == 0 && post_layout.y == 0);
        BW_EXPECT(post_layout.outer_width == 2560 && post_layout.outer_height == 1440);
        BW_EXPECT(post_layout.client_width == 1920 && post_layout.client_height == 1080);
        BW_EXPECT(bw::NeedsPostResetBorderlessSync(pre_layout, post_layout, /*exited_fullscreen=*/true));

        // Even if fullscreen was native 2560x1440 -> Borderless 2560x1440, exited_fullscreen
        // triggers post-Reset sync so deferred SWP_SHOWWINDOW is applied cleanly.
        const auto native_pre = bw::ComputeWindowLayout(
            bw::DisplayMode::Borderless, 2560, 1440, restored_desktop_mon, 0, 0);
        BW_EXPECT(bw::NeedsPostResetBorderlessSync(native_pre, native_pre, /*exited_fullscreen=*/true));
        BW_EXPECT(!bw::NeedsPostResetBorderlessSync(native_pre, native_pre, /*exited_fullscreen=*/false));
    }

    // Regression 3: Full sequence Failure -> 800x600 Fallback -> Minimize/Restore:
    //   1. Boot SetMode requests Borderless 3840x2160 on 4K monitor.
    //   2. First ResetDevice (3840x2160) fails and throws -> applied_width/height NOT recorded.
    //   3. Engine Catch@6100eed2 fallback ResetDevice (800x600) succeeds -> RecordAppliedResetOutcome
    //      records 800x600 as applied dimensions while configured_settings remains 3840x2160.
    //   4. Window minimize/restore invokes RestoreReset (outside SetMode's catch) -> MUST reuse
    //      the proven 800x600 backbuffer instead of retrying rejected 3840x2160, while still
    //      covering exact 4K rcMonitor and preserving VSync and immutable configured_settings.
    {
        const auto mon_4k = MakeMonitor(0, 0, 3840, 2160, 48, true, 120, L"\\\\.\\DISPLAY1");
        bw::Settings cfg{};
        cfg.display = bw::DisplayMode::Borderless;
        cfg.resolution_width = 3840;
        cfg.resolution_height = 2160;
        cfg.vsync = true;
        auto session = bw::MakeDisplaySessionState(cfg);

        // Step 1: Boot SetMode enforces 3840x2160.
        bw::GilSetModeRequest boot_req{};
        boot_req.width = 800;
        boot_req.height = 600;
        boot_req.windowed = 0;
        boot_req.color_mode = 1;
        boot_req.swap_count = 1;
        const auto enforced = bw::BuildEffectiveSetModeRequest(boot_req, session, mon_4k, 16, 39, 120);
        BW_EXPECT(enforced.width == 3840u && enforced.height == 2160u);
        BW_EXPECT(session.applied_width == 0 && session.applied_height == 0);

        // Step 2: Primary ResetDevice for 3840x2160 fails (throws before RecordAppliedResetOutcome).
        bw::D3dPresentParametersAbi primary_pp{};
        primary_pp.back_buffer_width = enforced.width;
        primary_pp.back_buffer_height = enforced.height;
        primary_pp.windowed = 1;
        bw::WindowLayout primary_layout{};
        const auto out_primary = bw::BuildResetPresentParams(
            primary_pp, session, mon_4k, 16, 39, /*is_engine_fallback_reset=*/false, 120, primary_layout);
        BW_EXPECT(out_primary.back_buffer_width == 3840u && out_primary.back_buffer_height == 2160u);
        // (Simulated throw here: RecordAppliedResetOutcome is NOT called.)
        BW_EXPECT(session.applied_width == 0 && session.applied_height == 0);

        // Step 3: Catch@6100eed2 fallback ResetDevice at 800x600 succeeds.
        bw::D3dPresentParametersAbi fb_pp{};
        fb_pp.back_buffer_width = 800;
        fb_pp.back_buffer_height = 600;
        fb_pp.windowed = 1;
        fb_pp.presentation_interval = bw::kD3dPresentIntervalImmediate;
        bw::WindowLayout fb_layout{};
        const auto out_fb = bw::BuildResetPresentParams(
            fb_pp, session, mon_4k, 16, 39, /*is_engine_fallback_reset=*/true, 120, fb_layout);
        BW_EXPECT(out_fb.back_buffer_width == 800u && out_fb.back_buffer_height == 600u);
        BW_EXPECT(out_fb.presentation_interval == bw::kD3dPresentIntervalOne);
        bw::RecordAppliedResetOutcome(session, fb_layout, /*was_fallback_reset=*/true);

        BW_EXPECT(session.applied_width == 800 && session.applied_height == 600);
        BW_EXPECT(session.active_width == 800 && session.active_height == 600);
        BW_EXPECT(session.using_fallback_resolution);
        BW_EXPECT(session.configured_settings == cfg); // Immutable!

        // Step 4: RestoreReset after minimize/restore (with current_pp polluted by 4K GetClientRect)
        // MUST use 800x600 (never rejected 3840x2160!), VSync ONE, and full 4K rcMonitor window.
        bw::D3dPresentParametersAbi restore_in = out_fb;
        restore_in.back_buffer_width = 3840;
        restore_in.back_buffer_height = 2160;
        restore_in.presentation_interval = bw::kD3dPresentIntervalImmediate;
        const auto restore_pp = bw::BuildRestoreResetPresentParams(restore_in, session);
        BW_EXPECT(restore_pp.back_buffer_width == 800u);
        BW_EXPECT(restore_pp.back_buffer_height == 600u);
        BW_EXPECT(restore_pp.presentation_interval == bw::kD3dPresentIntervalOne);

        bw::WindowLayout restore_layout{};
        const auto final_pp = bw::BuildResetPresentParams(
            restore_pp, session, mon_4k, 16, 39, false, 120, restore_layout);
        BW_EXPECT(final_pp.back_buffer_width == 800u && final_pp.back_buffer_height == 600u);
        BW_EXPECT(final_pp.presentation_interval == bw::kD3dPresentIntervalOne);
        BW_EXPECT(restore_layout.outer_width == 3840 && restore_layout.outer_height == 2160);
        BW_EXPECT(bw::NeedsBorderlessWindowRectFixup(restore_layout));
        BW_EXPECT(session.configured_settings == cfg);

        // Step 5: Later successful runtime switch to 1920x1080 clears fallback state.
        bw::WindowLayout ok_1080p = bw::ComputeWindowLayout(
            bw::DisplayMode::Borderless, 1920, 1080, mon_4k, 16, 39);
        bw::RecordAppliedResetOutcome(session, ok_1080p, /*was_fallback_reset=*/false);
        BW_EXPECT(session.applied_width == 1920 && session.applied_height == 1080);
        BW_EXPECT(!session.using_fallback_resolution);
        BW_EXPECT(session.configured_settings == cfg);
    }
}

BW_TEST(DisplayWindowedAndFullscreenLayouts) {
    const auto left_1080p = MakeMonitor(-1920, 0, 1920, 1080, 40, false, 60, L"\\\\.\\DISPLAY2");
    const auto primary_1440p = MakeMonitor(0, 0, 2560, 1440, 40, true, 165, L"\\\\.\\DISPLAY1");

    // 1. Centered 1920x1080 Windowed on 2560x1440 (work area 2560x1400) with 16x39 chrome.
    {
        const auto layout = bw::ComputeWindowLayout(
            bw::DisplayMode::Windowed, 1920, 1080, primary_1440p, 16, 39);
        BW_EXPECT(layout.mode == bw::DisplayMode::Windowed);
        BW_EXPECT(layout.client_width == 1920 && layout.client_height == 1080);
        BW_EXPECT(layout.border_w == 16 && layout.border_h == 39);
        BW_EXPECT(layout.outer_width == 1936 && layout.outer_height == 1119);
        BW_EXPECT(layout.x == (2560 - 1936) / 2);
        BW_EXPECT(layout.y == (1400 - 1119) / 2);
        BW_EXPECT(layout.window_style == bw::kWindowedWindowStyle);
        BW_EXPECT(!layout.topmost);
        BW_EXPECT(!bw::NeedsBorderlessWindowRectFixup(layout));
    }

    // 2. Centered 1280x720 Windowed on negative-offset secondary monitor (-1920..0, work 1040).
    {
        const auto layout = bw::ComputeWindowLayout(
            bw::DisplayMode::Windowed, 1280, 720, left_1080p, 16, 39);
        BW_EXPECT(layout.client_width == 1280 && layout.client_height == 720);
        BW_EXPECT(layout.outer_width == 1296 && layout.outer_height == 759);
        BW_EXPECT(layout.x == -1920 + (1920 - 1296) / 2);
        BW_EXPECT(layout.y == (1040 - 759) / 2);
    }

    // 3. Large Windowed (1920x1080) on 1920x1080 work area clamps x/y so title bar stays visible.
    {
        const auto layout = bw::ComputeWindowLayout(
            bw::DisplayMode::Windowed, 1920, 1080, left_1080p, 16, 39);
        BW_EXPECT(layout.x == -1920);
        BW_EXPECT(layout.y == 0);
        BW_EXPECT(layout.client_width == 1920 && layout.client_height == 1080);
        BW_EXPECT(layout.outer_width == 1936 && layout.outer_height == 1119);
    }

    // 4. Fullscreen 4K layout on secondary monitor starts at monitor origin.
    {
        const auto secondary_4k = MakeMonitor(2560, 0, 3840, 2160, 40, false, 120, L"\\\\.\\DISPLAY2");
        const auto layout = bw::ComputeWindowLayout(
            bw::DisplayMode::Fullscreen, 3840, 2160, secondary_4k, 16, 39);
        BW_EXPECT(layout.mode == bw::DisplayMode::Fullscreen);
        BW_EXPECT(layout.x == 2560 && layout.y == 0);
        BW_EXPECT(layout.client_width == 3840 && layout.client_height == 2160);
        BW_EXPECT(layout.outer_width == 3840 && layout.outer_height == 2160);
        BW_EXPECT(layout.border_w == 0 && layout.border_h == 0);
        BW_EXPECT(layout.window_style == bw::kFullscreenWindowStyle);
        BW_EXPECT(layout.topmost);
    }
}

BW_TEST(DisplayD3D9AdapterSelectionAndComProxyRedirect) {
    const auto mon0 = MakeMonitor(0, 0, 2560, 1440, 48, true, 144, L"\\\\.\\DISPLAY1", 0x1001u);
    const auto mon1 = MakeMonitor(2560, 0, 3840, 2160, 48, false, 120, L"\\\\.\\DISPLAY2", 0x2002u);

    const std::vector<bw::D3d9AdapterInfo> adapters = {
        {0u, 0x1001u, L"\\\\.\\DISPLAY1", bw::DisplayRect{0, 0, 2560, 1440}},
        {1u, 0x2002u, L"\\\\.\\DISPLAY2", bw::DisplayRect{2560, 0, 6400, 2160}},
    };

    // 1. Exact HMONITOR match selects adapter 1 for secondary monitor and adapter 0 for primary.
    BW_EXPECT(bw::ResolveD3D9AdapterForMonitor(adapters, mon0) == 0u);
    BW_EXPECT(bw::ResolveD3D9AdapterForMonitor(adapters, mon1) == 1u);

    // 2. Fallback matching by device_name (case-insensitive) when HMONITOR handle is 0.
    auto mon1_by_name = mon1;
    mon1_by_name.hmonitor_handle = 0;
    mon1_by_name.device_name = L"\\\\.\\display2";
    BW_EXPECT(bw::ResolveD3D9AdapterForMonitor(adapters, mon1_by_name) == 1u);

    // 3. Fallback matching by monitor_rect when handle and device_name are absent.
    auto mon1_by_rect = mon1;
    mon1_by_rect.hmonitor_handle = 0;
    mon1_by_rect.device_name.clear();
    BW_EXPECT(bw::ResolveD3D9AdapterForMonitor(adapters, mon1_by_rect) == 1u);

    // 4. Unknown monitor falls back cleanly to adapter 0.
    const auto unknown_mon = MakeMonitor(9999, 0, 1920, 1080, 0, false, 60, L"\\\\.\\DISPLAY9", 0x9999u);
    BW_EXPECT(bw::ResolveD3D9AdapterForMonitor(adapters, unknown_mon) == 0u);

    // 5. End-to-end COM vtable test: AdapterRedirectD3D9Proxy redirects adapter 0 -> 1 on
    //    GetDeviceCaps, GetAdapterMonitor, and CreateDevice, and ScopedD3D9AdapterSlotGuard
    //    unconditionally restores real_d3d9 on normal return AND on exception unwind.
    MockIdirect3D9 mock{};
    mock.vtbl = kMockD3d9Vtbl.data();
    void* device_d3d9_slot = &mock;

    {
        auto proxy = bw::AdapterRedirectD3D9Proxy::Create(&mock, 1u);
        bw::ScopedD3D9AdapterSlotGuard guard(&device_d3d9_slot, &proxy);
        BW_EXPECT(device_d3d9_slot == &proxy);

        using GetCapsFn = HRESULT(__stdcall*)(void*, UINT, UINT, void*);
        using GetMonFn = HMONITOR(__stdcall*)(void*, UINT);
        using CreateDevFn = HRESULT(__stdcall*)(void*, UINT, UINT, HWND, DWORD, void*, void**);

        void** vtbl = *reinterpret_cast<void***>(device_d3d9_slot);
        auto get_caps = reinterpret_cast<GetCapsFn>(vtbl[14]);
        auto get_mon = reinterpret_cast<GetMonFn>(vtbl[15]);
        auto create_dev = reinterpret_cast<CreateDevFn>(vtbl[16]);

        BW_EXPECT(get_caps(device_d3d9_slot, 0u, 1u, nullptr) == S_OK);
        BW_EXPECT(mock.last_caps_adapter == 1u);

        BW_EXPECT(get_mon(device_d3d9_slot, 0u) == reinterpret_cast<HMONITOR>(static_cast<uintptr_t>(0x1001u)));

        void* out_dev = nullptr;
        const HWND fake_hwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(0x55AAu));
        BW_EXPECT(create_dev(device_d3d9_slot, 0u, 1u, fake_hwnd, 0x54u, nullptr, &out_dev) == S_OK);
        BW_EXPECT(mock.last_create_adapter == 1u);
        BW_EXPECT(mock.last_create_hwnd == fake_hwnd);
        BW_EXPECT(out_dev == mock.fake_device_out);
    }
    BW_EXPECT(device_d3d9_slot == &mock);

    // Exception safety check: slot restores real_d3d9 when CreateDevice throws.
    bool caught = false;
    try {
        auto proxy = bw::AdapterRedirectD3D9Proxy::Create(&mock, 1u);
        bw::ScopedD3D9AdapterSlotGuard guard(&device_d3d9_slot, &proxy);
        BW_EXPECT(device_d3d9_slot == &proxy);
        throw std::runtime_error("simulated CreateDevice throw");
    } catch (const std::runtime_error&) {
        caught = true;
    }
    BW_EXPECT(caught);
    BW_EXPECT(device_d3d9_slot == &mock);

    // Synthetic DecodeCreateDirect3D9Target test.
    std::vector<uint8_t> code(40, 0x90);
    const uint8_t anchor[] = {
        0x85, 0xC0, 0x89, 0x8B, 0x4C, 0x35, 0x00, 0x00, 0x75, 0x07, 0x8B, 0xCB, 0xE8
    };
    std::memcpy(code.data() + 6, anchor, sizeof(anchor));
    const int32_t rel = -0x159E;
    std::memcpy(code.data() + 6 + sizeof(anchor), &rel, sizeof(rel));
    const auto decoded = bw::DecodeCreateDirect3D9Target(code.data(), code.size(), 0x610B2500u);
    BW_EXPECT(decoded.has_value());
    if (decoded.has_value()) {
        const uintptr_t expected_target = static_cast<uintptr_t>(
            static_cast<intptr_t>(0x610B2500u + 6u + sizeof(anchor) + 4u) +
            static_cast<intptr_t>(rel));
        BW_EXPECT(*decoded == expected_target);
    }
}

BW_TEST(DisplayVf05VSyncAndWindowedBorderCompensationInPresentParams) {
    BW_EXPECT(bw::ComputePresentationInterval(true) == bw::kD3dPresentIntervalOne);
    BW_EXPECT(bw::ComputePresentationInterval(false) == bw::kD3dPresentIntervalImmediate);

    const auto primary_1440p = MakeMonitor(0, 0, 2560, 1440, 40, true, 144, L"\\\\.\\DISPLAY1");

    // Case 1: Borderless + VSync ON with explicit 1920x1080 render resolution on 2560x1440 monitor:
    //   - PresentationInterval overridden from stock IMMEDIATE to ONE (VF-05)
    //   - BackBuffer is exact 1920x1080 (border=0)
    //   - out_layout window rect covers exact 2560x1440 rcMonitor (NeedsBorderlessWindowRectFixup == true)
    {
        bw::Settings cfg{};
        cfg.display = bw::DisplayMode::Borderless;
        cfg.resolution_width = 1920;
        cfg.resolution_height = 1080;
        cfg.vsync = true;
        const auto session = bw::MakeDisplaySessionState(cfg);

        bw::D3dPresentParametersAbi incoming{};
        incoming.back_buffer_width = 1920;
        incoming.back_buffer_height = 1080;
        incoming.windowed = 1;
        incoming.fullscreen_refresh_rate_hz = 144; // Must be forced to 0 for windowed D3D9
        incoming.presentation_interval = bw::kD3dPresentIntervalImmediate; // Stock VF-05 bug

        bw::WindowLayout layout{};
        const auto out = bw::BuildResetPresentParams(
            incoming, session, primary_1440p, 16, 39, false, 144, layout);

        BW_EXPECT(out.windowed == 1);
        BW_EXPECT(out.fullscreen_refresh_rate_hz == 0u);
        BW_EXPECT(out.presentation_interval == bw::kD3dPresentIntervalOne);
        BW_EXPECT(layout.border_w == 0 && layout.border_h == 0);
        BW_EXPECT(layout.x == 0 && layout.y == 0);
        BW_EXPECT(layout.outer_width == 2560 && layout.outer_height == 1440);
        BW_EXPECT(layout.client_width == 1920 && layout.client_height == 1080);
        BW_EXPECT(bw::NeedsBorderlessWindowRectFixup(layout));
        BW_EXPECT(out.back_buffer_width == 1920u && out.back_buffer_height == 1080u);
        // Simulate stock TMD3DGil::ResetDevice border subtraction (0):
        BW_EXPECT(out.back_buffer_width - static_cast<uint32_t>(layout.border_w) == 1920u);
        BW_EXPECT(out.back_buffer_height - static_cast<uint32_t>(layout.border_h) == 1080u);
    }

    // Case 2: Windowed + VSync OFF honors IMMEDIATE and compensates +borderW/+borderH so
    // stock ResetDevice's subtraction yields exact 1920x1080 backbuffer on repeated resets.
    {
        bw::Settings cfg{};
        cfg.display = bw::DisplayMode::Windowed;
        cfg.resolution_width = 1920;
        cfg.resolution_height = 1080;
        cfg.vsync = false;
        const auto session = bw::MakeDisplaySessionState(cfg);

        bw::D3dPresentParametersAbi incoming{};
        incoming.back_buffer_width = 1920;
        incoming.back_buffer_height = 1080;
        incoming.windowed = 1;
        incoming.presentation_interval = bw::kD3dPresentIntervalOne;

        for (int pass = 0; pass < 2; ++pass) {
            bw::WindowLayout layout{};
            const auto out = bw::BuildResetPresentParams(
                incoming, session, primary_1440p, 16, 39, false, 0, layout);

            BW_EXPECT(out.windowed == 1);
            BW_EXPECT(out.fullscreen_refresh_rate_hz == 0u);
            BW_EXPECT(out.presentation_interval == bw::kD3dPresentIntervalImmediate);
            BW_EXPECT(layout.border_w == 16 && layout.border_h == 39);
            BW_EXPECT(out.back_buffer_width == 1936u && out.back_buffer_height == 1119u);

            incoming = out;
            incoming.back_buffer_width -= static_cast<uint32_t>(layout.border_w);
            incoming.back_buffer_height -= static_cast<uint32_t>(layout.border_h);
            BW_EXPECT(incoming.back_buffer_width == 1920u);
            BW_EXPECT(incoming.back_buffer_height == 1080u);
        }
    }

    // Case 3: Fullscreen on secondary monitor honors VSync ON and populates valid refresh rate.
    {
        const auto secondary_4k = MakeMonitor(2560, 0, 3840, 2160, 40, false, 120, L"\\\\.\\DISPLAY2", 0x2002u);
        bw::Settings cfg{};
        cfg.display = bw::DisplayMode::Fullscreen;
        cfg.resolution_width = 3840;
        cfg.resolution_height = 2160;
        cfg.monitor = 1;
        cfg.vsync = true;
        const auto session = bw::MakeDisplaySessionState(cfg);

        bw::D3dPresentParametersAbi incoming{};
        incoming.back_buffer_width = 3840;
        incoming.back_buffer_height = 2160;
        incoming.windowed = 0;
        incoming.fullscreen_refresh_rate_hz = 0;
        incoming.presentation_interval = bw::kD3dPresentIntervalImmediate;

        bw::WindowLayout layout{};
        const auto out = bw::BuildResetPresentParams(
            incoming, session, secondary_4k, 16, 39, false, 120, layout);

        BW_EXPECT(out.windowed == 0);
        BW_EXPECT(layout.x == 2560 && layout.y == 0);
        BW_EXPECT(out.back_buffer_width == 3840u && out.back_buffer_height == 2160u);
        BW_EXPECT(out.fullscreen_refresh_rate_hz == 120u);
        BW_EXPECT(out.presentation_interval == bw::kD3dPresentIntervalOne);
    }
}

BW_TEST(DisplayVf02BootEnforcementAnd800x600FallbackPreservesSettingsIni) {
    const auto secondary_4k = MakeMonitor(2560, 0, 3840, 2160, 48, false, 120, L"\\\\.\\DISPLAY2");

    // Persist launcher settings to a unique temporary bw_settings.ini to assert zero clobbering.
    ScopedTempFileCleanup tmp_guard{MakeUniqueTempFilePath("bw_test_vf02_display")};
    BW_EXPECT(!tmp_guard.path.empty());

    bw::Settings launcher_cfg{};
    launcher_cfg.display = bw::DisplayMode::Borderless;
    launcher_cfg.resolution_width = 3840;
    launcher_cfg.resolution_height = 2160;
    launcher_cfg.monitor = 1;
    launcher_cfg.vsync = true;
    BW_EXPECT(bw::SaveSettings(tmp_guard.path, launcher_cfg));

    auto session = bw::MakeDisplaySessionState(launcher_cfg);
    BW_EXPECT(!session.boot_enforced);

    // 1. Boot SetMode arrives from stock variables.cfg with 800x600, Fullscreen, 16-bit, VSync OFF.
    bw::GilSetModeRequest stock_boot_req{};
    stock_boot_req.width = 800;
    stock_boot_req.height = 600;
    stock_boot_req.windowed = 0;      // stock eg_screenfull = 1
    stock_boot_req.refresh_rate_hz = 60;
    stock_boot_req.flags = 0;         // VSync OFF
    stock_boot_req.color_mode = 2;    // 16-bit R5G6B5
    stock_boot_req.swap_count = 0;

    const auto enforced = bw::BuildEffectiveSetModeRequest(
        stock_boot_req, session, secondary_4k, 16, 39, 120);

    BW_EXPECT(session.boot_enforced);
    BW_EXPECT(enforced.width == 3840u && enforced.height == 2160u);
    BW_EXPECT(enforced.windowed == 1u);
    BW_EXPECT(enforced.refresh_rate_hz == 0u);
    BW_EXPECT((enforced.flags & 1u) == 1u);
    BW_EXPECT(enforced.color_mode != 2u); // Upgraded to 32-bit
    BW_EXPECT(enforced.swap_count == 1u);
    BW_EXPECT(session.active_mode == bw::DisplayMode::Borderless);
    BW_EXPECT(session.active_monitor == 1);
    BW_EXPECT(session.active_vsync);

    // 2. Simulate TMD3DGil Catch@6100eed2 800x600 rollback reset:
    // Must let 800x600 backbuffer succeed while still covering exact rcMonitor on secondary
    // display, preserving VSync, and NEVER clobbering configured_settings or bw_settings.ini!
    bw::D3dPresentParametersAbi fallback_pp{};
    fallback_pp.back_buffer_width = 800;
    fallback_pp.back_buffer_height = 600;
    fallback_pp.windowed = 1;
    fallback_pp.fullscreen_refresh_rate_hz = 0;
    fallback_pp.presentation_interval = bw::kD3dPresentIntervalImmediate;

    bw::WindowLayout fb_layout{};
    const auto out_fb = bw::BuildResetPresentParams(
        fallback_pp, session, secondary_4k, 16, 39, /*is_engine_fallback_reset=*/true, 120, fb_layout);

    BW_EXPECT(out_fb.back_buffer_width == 800u && out_fb.back_buffer_height == 600u);
    BW_EXPECT(out_fb.presentation_interval == bw::kD3dPresentIntervalOne);
    BW_EXPECT(fb_layout.border_w == 0 && fb_layout.border_h == 0);
    BW_EXPECT(fb_layout.x == 2560 && fb_layout.y == 0);
    BW_EXPECT(fb_layout.outer_width == 3840 && fb_layout.outer_height == 2160);
    BW_EXPECT(bw::NeedsBorderlessWindowRectFixup(fb_layout));
    // configured_settings and bw_settings.ini remain completely untouched.
    BW_EXPECT(session.configured_settings == launcher_cfg);
    BW_EXPECT(bw::LoadSettings(tmp_guard.path) == launcher_cfg);

    // 3. Post-boot in-game resolution change (1920x1080 windowed) retains Borderless & VSync
    // while leaving configured_settings intact.
    bw::GilSetModeRequest ingame_req{};
    ingame_req.width = 1920;
    ingame_req.height = 1080;
    ingame_req.windowed = 1;
    ingame_req.flags = 0;
    ingame_req.color_mode = 1;
    ingame_req.swap_count = 1;

    const auto runtime_req = bw::BuildEffectiveSetModeRequest(
        ingame_req, session, secondary_4k, 16, 39, 120);
    BW_EXPECT(runtime_req.width == 1920u && runtime_req.height == 1080u);
    BW_EXPECT(runtime_req.windowed == 1u);
    BW_EXPECT((runtime_req.flags & 1u) == 1u);
    BW_EXPECT(session.active_mode == bw::DisplayMode::Borderless);
    BW_EXPECT(session.configured_settings == launcher_cfg);
}

BW_TEST(DisplayModeCoRegistersWithVf01BeforeInitialize) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(bw::RegisterVfsProfilePatch(hooks));
    BW_EXPECT(bw::RegisterVideoEnumPatch(hooks));
    BW_EXPECT(bw::RegisterDisplayModePatch(hooks));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Edition;
    ctx.settings.display = bw::DisplayMode::Borderless;
    ctx.settings.resolution_width = 2560;
    ctx.settings.resolution_height = 1440;
    ctx.settings.monitor = 0;
    ctx.settings.vsync = true;

    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsInitialized());
    BW_EXPECT(!hooks.HasRequiredPatchFailed());
    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
}

BW_TEST(DisplayModeVerifySteamEnAndRuDepots) {
    // Also verify ExtractPe32RelocationRvas rejects truncated/corrupt PE inputs cleanly.
    {
        std::vector<uint8_t> corrupt(32, 0);
        std::vector<uint32_t> rvas;
        BW_EXPECT(!ExtractPe32RelocationRvas(corrupt, rvas));
    }

    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");

    if (en_bin.empty() && ru_bin.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping REQ-6 depot scan)\n");
        return;
    }

    if (!en_bin.empty()) {
        VerifyDepotDisplaySignatures("EN", en_bin, true);
    }
    if (!ru_bin.empty()) {
        VerifyDepotDisplaySignatures("RU", ru_bin, false);
    }
}
