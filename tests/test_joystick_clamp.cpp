#include "test_harness.h"

#include "common/bw_aob.h"
#include "common/bw_signatures.h"
#include "hook/patch_joystick_clamp.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <string>
#include <vector>

namespace {

bool NearlyEqual(float a, float b, float eps = 1e-4f) noexcept {
    return std::fabs(a - b) <= eps;
}

std::string GetEnvTrimmed(const char* name) {
    const char* val = std::getenv(name);
    if (!val) {
        return {};
    }
    std::string s(val);
    while (!s.empty() &&
           (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    size_t start = 0u;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t')) {
        ++start;
    }
    return s.substr(start);
}

void InitCalibratedJoystickDevice(bw::JoystickDeviceAbi& dev,
                                  void* input_system,
                                  int32_t center,
                                  void* di_device = nullptr) {
    std::memset(&dev, 0, sizeof(dev));
    dev.input_system = input_system;
    dev.di_device = di_device;
    for (size_t i = 0u; i < 8u; ++i) {
        dev.axis_center[i] = center;
        dev.axis_calibrated[i] = 1u;
        dev.raw_axes[i] = center;
    }
    dev.out_pov0 = -1;
    dev.raw_axes[bw::kJoystickAxisIndexPOV0] = -1;
}

// Win32 x86 COM mock matching IDirectInputDevice8A vtable slot 5 (+0x14 = GetProperty).
struct MockDirectInputDevice8 {
    void* const* vtable = nullptr;
    HRESULT result_hr = S_OK;
    int32_t range_min_x = -1000;
    int32_t range_max_x = 1000;
    int32_t range_min_y = -1000;
    int32_t range_max_y = 1000;
    int32_t range_min_ry = -1000;
    int32_t range_max_ry = 1000;
    int32_t range_min_rz = -1000;
    int32_t range_max_rz = 1000;
    int get_property_calls = 0;

    static HRESULT __stdcall GetPropertyThunk(void* self_ptr,
                                              const void* prop_guid,
                                              bw::DirectInputPropHeaderAbi* header) {
        auto* self = static_cast<MockDirectInputDevice8*>(self_ptr);
        if (self == nullptr || header == nullptr) {
            return E_POINTER;
        }
        ++self->get_property_calls;
        if (FAILED(self->result_hr)) {
            return self->result_hr;
        }
        if (reinterpret_cast<uintptr_t>(prop_guid) != bw::kDirectInputPropRangeId ||
            header->dwSize != sizeof(bw::DirectInputPropRangeAbi) ||
            header->dwHeaderSize != sizeof(bw::DirectInputPropHeaderAbi) ||
            header->dwHow != bw::kDirectInputPropByOffset) {
            return E_INVALIDARG;
        }
        auto* range = reinterpret_cast<bw::DirectInputPropRangeAbi*>(header);
        switch (header->dwObj) {
            case bw::kJoystickAxisDwOfsX:
                range->lMin = self->range_min_x;
                range->lMax = self->range_max_x;
                return S_OK;
            case bw::kJoystickAxisDwOfsY:
                range->lMin = self->range_min_y;
                range->lMax = self->range_max_y;
                return S_OK;
            case bw::kJoystickAxisDwOfsRY:
                range->lMin = self->range_min_ry;
                range->lMax = self->range_max_ry;
                return S_OK;
            case bw::kJoystickAxisDwOfsRZ:
                range->lMin = self->range_min_rz;
                range->lMax = self->range_max_rz;
                return S_OK;
            default:
                return E_FAIL;
        }
    }

    static void* const* Vtable() noexcept {
        static void* const kVtbl[8] = {
            nullptr, // 0: QueryInterface
            nullptr, // 1: AddRef
            nullptr, // 2: Release
            nullptr, // 3: GetCapabilities
            nullptr, // 4: EnumObjects
            reinterpret_cast<void*>(&GetPropertyThunk), // 5: GetProperty (+0x14)
            nullptr, // 6: SetProperty (+0x18)
            nullptr  // 7: Acquire (+0x1c)
        };
        return kVtbl;
    }

    void SetUniformRange(int32_t min_v, int32_t max_v, HRESULT hr = S_OK) noexcept {
        vtable = Vtable();
        result_hr = hr;
        range_min_x = range_min_y = range_min_ry = range_min_rz = min_v;
        range_max_x = range_max_y = range_max_ry = range_max_rz = max_v;
    }
};

struct CapturedDispatchEvent {
    void* input_system = nullptr;
    int32_t event_type = 0;
    uint32_t event_code = 0u;
    bool has_joystick_payload = false;
    bw::JoystickPayloadAbi payload{};
};

// Exercises the EXACT production RunJoystickPollDetour / RunJoystickDispatchEventDetour path
// using real Win32 x86 __thiscall member functions simulating vanilla Poll + DispatchEvent.
struct ProductionDetourJoystickHarness {
    struct FakeInputSystem {
        std::vector<CapturedDispatchEvent> delivered;

        bool __thiscall OrigDispatchEvent(int32_t event_type,
                                          uint32_t event_code,
                                          void* payload) {
            CapturedDispatchEvent ev{};
            ev.input_system = this;
            ev.event_type = event_type;
            ev.event_code = event_code;
            if (event_type == bw::kJoystickEventMove && payload != nullptr) {
                ev.has_joystick_payload = true;
                std::memcpy(&ev.payload, payload, sizeof(ev.payload));
            }
            delivered.push_back(ev);
            return true;
        }
    };

    struct PendingBatch {
        int32_t raw_x = 0;
        int32_t raw_y = 0;
        int32_t raw_ry = 0;
        int32_t raw_rz = 0;
        int32_t raw_pov0 = -1;
        bool emit_button_down = false;
        bool emit_button_up = false;
    };

    // Embeds JoystickDeviceAbi at offset 0 so ECX == &abi == this in __thiscall Poll.
    struct FakeJoystickDevice {
        bw::JoystickDeviceAbi abi{};
        bw::JoystickModuleHookState* hook_state = nullptr;
        const float* sensitivity_ptr = nullptr;
        const int32_t* invert_y_ptr = nullptr;
        PendingBatch batch{};

        void __thiscall OrigVanillaPoll() {
            const float sens = (sensitivity_ptr != nullptr) ? *sensitivity_ptr
                                                            : bw::kJoystickDefaultSensitivity;
            const bool inv_y = (invert_y_ptr != nullptr) && (*invert_y_ptr != 0);

            auto dispatch = [&](int32_t type, uint32_t code, void* payload) {
                // Inside vanilla Poll, call InputSystem::DispatchEvent is MinHook-detoured
                // directly to RunJoystickDispatchEventDetour.
                (void)bw::RunJoystickDispatchEventDetour(
                    *hook_state, abi.input_system, type, code, payload);
            };

            if (batch.emit_button_down) {
                dispatch(bw::kJoystickEventKeyDown, 0xbau, nullptr);
            }

            // X axis: vanilla computes unclamped (raw - center) * sens * 0.001f
            abi.raw_axes[bw::kJoystickAxisIndexX] = batch.raw_x;
            abi.out_x = static_cast<float>(batch.raw_x - abi.axis_center[bw::kJoystickAxisIndexX]) *
                        sens * 0.001f;
            dispatch(bw::kJoystickEventMove, 0u, &abi.out_x);

            // Y axis: vanilla computes unclamped (raw - center) * sens * (+/-0.001f)
            abi.raw_axes[bw::kJoystickAxisIndexY] = batch.raw_y;
            abi.out_y = static_cast<float>(batch.raw_y - abi.axis_center[bw::kJoystickAxisIndexY]) *
                        sens * (inv_y ? 0.001f : -0.001f);
            dispatch(bw::kJoystickEventMove, 0u, &abi.out_x);

            // RY axis: vanilla computes unclamped * (+0.0001f)
            abi.raw_axes[bw::kJoystickAxisIndexRY] = batch.raw_ry;
            abi.out_ry =
                static_cast<float>(batch.raw_ry - abi.axis_center[bw::kJoystickAxisIndexRY]) *
                sens * 0.0001f;
            dispatch(bw::kJoystickEventMove, 0u, &abi.out_x);

            // RZ axis: vanilla computes unclamped * (-0.0001f)
            abi.raw_axes[bw::kJoystickAxisIndexRZ] = batch.raw_rz;
            abi.out_rz =
                static_cast<float>(batch.raw_rz - abi.axis_center[bw::kJoystickAxisIndexRZ]) *
                sens * -0.0001f;
            dispatch(bw::kJoystickEventMove, 0u, &abi.out_x);

            // POV0 hat switch
            abi.raw_axes[bw::kJoystickAxisIndexPOV0] = batch.raw_pov0;
            abi.out_pov0 = batch.raw_pov0;
            dispatch(bw::kJoystickEventMove, 0u, &abi.out_x);

            if (batch.emit_button_up) {
                dispatch(bw::kJoystickEventKeyUp, 0xbau, nullptr);
            }
        }
    };

    static_assert(offsetof(FakeJoystickDevice, abi) == 0u);

    bw::JoystickModuleHookState hook_state{};
    FakeInputSystem input_sys{};
    FakeJoystickDevice dev{};
    float sensitivity = bw::kJoystickDefaultSensitivity;
    int32_t invert_y = 0;

    void Init(int32_t center, void* di_device = nullptr, bool active = true) {
        bw::ResetJoystickModuleHookState(hook_state);
        input_sys.delivered.clear();
        InitCalibratedJoystickDevice(dev.abi, &input_sys, center, di_device);
        dev.hook_state = &hook_state;
        dev.sensitivity_ptr = &sensitivity;
        dev.invert_y_ptr = &invert_y;

        auto poll_pmf = &FakeJoystickDevice::OrigVanillaPoll;
        auto dispatch_pmf = &FakeInputSystem::OrigDispatchEvent;
        static_assert(sizeof(poll_pmf) == sizeof(bw::JoystickPollFn));
        static_assert(sizeof(dispatch_pmf) == sizeof(bw::InputDispatchEventFn));

        bw::JoystickPollFn poll_fn = nullptr;
        bw::InputDispatchEventFn dispatch_fn = nullptr;
        std::memcpy(&poll_fn, &poll_pmf, sizeof(poll_fn));
        std::memcpy(&dispatch_fn, &dispatch_pmf, sizeof(dispatch_fn));

        hook_state.orig_poll.store(poll_fn, std::memory_order_release);
        hook_state.orig_dispatch.store(dispatch_fn, std::memory_order_release);
        hook_state.sensitivity_ptr.store(&sensitivity, std::memory_order_release);
        hook_state.invert_y_ptr.store(&invert_y, std::memory_order_release);
        hook_state.active.store(active, std::memory_order_release);
    }

    void RunPoll(const PendingBatch& batch) {
        dev.batch = batch;
        bw::RunJoystickPollDetour(hook_state, &dev.abi);
    }
};

// Reads raw PE32 image bytes and extracts all IMAGE_REL_BASED_HIGHLOW relocation RVAs.
bool ReadPe32FileAndRelocs(const std::filesystem::path& pe_path,
                           std::vector<uint8_t>& out_file_bytes,
                           uint32_t& out_image_base,
                           uint32_t& out_size_of_image,
                           std::vector<uint32_t>& out_reloc_rvas) {
    out_file_bytes.clear();
    out_reloc_rvas.clear();
    out_image_base = 0u;
    out_size_of_image = 0u;

    std::ifstream in(pe_path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return false;
    }
    const std::streamoff end_pos = in.tellg();
    if (end_pos <= static_cast<std::streamoff>(sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    out_file_bytes.resize(static_cast<size_t>(end_pos));
    in.seekg(0, std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(out_file_bytes.data()), end_pos)) {
        return false;
    }

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, out_file_bytes.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        static_cast<size_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS32) > out_file_bytes.size()) {
        return false;
    }

    const size_t nt_off = static_cast<size_t>(dos.e_lfanew);
    IMAGE_NT_HEADERS32 nt{};
    std::memcpy(&nt, out_file_bytes.data() + nt_off, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return false;
    }

    out_image_base = nt.OptionalHeader.ImageBase;
    out_size_of_image = nt.OptionalHeader.SizeOfImage;

    const IMAGE_DATA_DIRECTORY reloc_dir =
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (reloc_dir.VirtualAddress == 0u || reloc_dir.Size == 0u) {
        return true;
    }

    const size_t sec_off =
        nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    const size_t num_sec = nt.FileHeader.NumberOfSections;
    if (sec_off + num_sec * sizeof(IMAGE_SECTION_HEADER) > out_file_bytes.size()) {
        return false;
    }

    size_t reloc_file_off = 0u;
    bool found_sec = false;
    for (size_t i = 0u; i < num_sec; ++i) {
        IMAGE_SECTION_HEADER sec{};
        std::memcpy(&sec,
                    out_file_bytes.data() + sec_off + i * sizeof(IMAGE_SECTION_HEADER),
                    sizeof(sec));
        const uint32_t span = std::max(sec.Misc.VirtualSize, sec.SizeOfRawData);
        if (reloc_dir.VirtualAddress >= sec.VirtualAddress &&
            reloc_dir.VirtualAddress < sec.VirtualAddress + span) {
            reloc_file_off = sec.PointerToRawData + (reloc_dir.VirtualAddress - sec.VirtualAddress);
            found_sec = true;
            break;
        }
    }
    if (!found_sec || reloc_file_off >= out_file_bytes.size()) {
        return false;
    }

    const size_t reloc_end = std::min<size_t>(
        out_file_bytes.size(), reloc_file_off + static_cast<size_t>(reloc_dir.Size));
    size_t pos = reloc_file_off;
    while (pos + sizeof(IMAGE_BASE_RELOCATION) <= reloc_end) {
        IMAGE_BASE_RELOCATION block{};
        std::memcpy(&block, out_file_bytes.data() + pos, sizeof(block));
        if (block.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
            pos + block.SizeOfBlock > reloc_end) {
            break;
        }
        const size_t count =
            (block.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
        for (size_t k = 0u; k < count; ++k) {
            uint16_t entry = 0u;
            std::memcpy(&entry,
                        out_file_bytes.data() + pos + sizeof(IMAGE_BASE_RELOCATION) +
                            k * sizeof(uint16_t),
                        sizeof(entry));
            const uint16_t type = entry >> 12;
            const uint16_t offset = entry & 0x0FFFu;
            if (type == IMAGE_REL_BASED_HIGHLOW) {
                out_reloc_rvas.push_back(block.VirtualAddress + offset);
            }
        }
        pos += block.SizeOfBlock;
    }
    return true;
}

void VerifyJoystickDepotSignatures(const char* depot_label,
                                   const std::filesystem::path& bin_dir,
                                   bool is_en) {
    struct CachedPe {
        std::vector<uint8_t> bytes;
        uint32_t image_base = 0u;
        uint32_t size_of_image = 0u;
        std::vector<uint32_t> reloc_rvas;
    };
    std::map<std::string, CachedPe> pe_cache;

    for (const auto& sig : bw::kStage2JoystickClampSignatures) {
        const auto pat = bw::AoBPattern::Parse(sig.pattern);
        BW_EXPECT_MSG(pat.has_value(), std::string(sig.name) + ": pattern failed to parse");
        if (!pat.has_value()) {
            continue;
        }

        const std::filesystem::path dll_path = bin_dir / sig.module_name;
        auto it = pe_cache.find(sig.module_name);
        if (it == pe_cache.end()) {
            CachedPe cached{};
            BW_EXPECT_MSG(ReadPe32FileAndRelocs(dll_path,
                                                cached.bytes,
                                                cached.image_base,
                                                cached.size_of_image,
                                                cached.reloc_rvas),
                          std::string(depot_label) + " " + sig.module_name +
                              ": failed to read PE32 and .reloc");
            it = pe_cache.emplace(sig.module_name, std::move(cached)).first;
        }

        const bw::PeFileScanResult scan =
            bw::ScanPeFileBytes(it->second.bytes.data(), it->second.bytes.size(), *pat);
        BW_EXPECT_MSG(scan.ok, std::string(depot_label) + " " + sig.name + ": " + scan.error);
        if (!scan.ok) {
            continue;
        }

        const uint32_t expected_va = is_en ? sig.expected_en_va : sig.expected_ru_va;
        char detail[256]{};
        std::snprintf(detail, sizeof(detail), "%s %s (%s): hits=%zu expected=0x%08X",
                      depot_label, sig.name, sig.module_name, scan.matches.size(), expected_va);
        BW_EXPECT_MSG(scan.matches.size() == 1u, detail);

        if (scan.matches.size() == 1u) {
            char va_detail[256]{};
            std::snprintf(va_detail, sizeof(va_detail),
                          "%s %s: got VA 0x%08X, expected 0x%08X",
                          depot_label, sig.name, scan.matches[0].preferred_va, expected_va);
            BW_EXPECT_MSG(scan.matches[0].preferred_va == expected_va, va_detail);

            // Confirm zero unmasked PE relocation bytes inside the pattern.
            const uint32_t match_start = scan.matches[0].rva;
            const uint32_t match_end = match_start + static_cast<uint32_t>(pat->Size());
            for (uint32_t reloc_rva : it->second.reloc_rvas) {
                const uint32_t reloc_end = reloc_rva + 4u;
                if (reloc_end <= match_start || reloc_rva >= match_end) {
                    continue;
                }
                const uint32_t ov_start = std::max(match_start, reloc_rva);
                const uint32_t ov_end = std::min(match_end, reloc_end);
                for (uint32_t r = ov_start; r < ov_end; ++r) {
                    const size_t pat_idx = static_cast<size_t>(r - match_start);
                    char reloc_msg[256]{};
                    std::snprintf(
                        reloc_msg, sizeof(reloc_msg),
                        "%s %s: unmasked PE relocation byte at pattern index %zu (RVA 0x%08X)",
                        depot_label, sig.name, pat_idx, r);
                    BW_EXPECT_MSG(pat->mask[pat_idx] == 0u, reloc_msg);
                }
            }

            // For both JoystickDevice::Poll targets, verify live CVar pointer extraction
            // succeeds on the exact on-disk machine code bytes of both EN and RU DLLs.
            if (std::string_view(sig.name).find("JoystickPoll") != std::string_view::npos) {
                const size_t file_off = scan.matches[0].file_offset;
                BW_EXPECT(file_off + bw::kJoystickPollInspectMinBytes <= it->second.bytes.size());
                if (file_off + bw::kJoystickPollInspectMinBytes <= it->second.bytes.size()) {
                    const float* sens_ptr = nullptr;
                    const int32_t* inv_ptr = nullptr;
                    const uintptr_t img_start = static_cast<uintptr_t>(it->second.image_base);
                    const uintptr_t img_end =
                        img_start + static_cast<uintptr_t>(it->second.size_of_image);
                    const bool extracted = bw::ExtractJoystickCvarPointers(
                        it->second.bytes.data() + file_off,
                        it->second.bytes.size() - file_off,
                        img_start,
                        img_end,
                        sens_ptr,
                        inv_ptr);
                    BW_EXPECT_MSG(extracted,
                                  std::string(depot_label) + " " + sig.name +
                                      ": ExtractJoystickCvarPointers failed");
                    if (extracted) {
                        const uint32_t expected_sens =
                            (std::string_view(sig.module_name) == "TMShooter.dll") ? 0x69369ea4u
                                                                                   : 0x62c61e1cu;
                        const uint32_t expected_inv =
                            (std::string_view(sig.module_name) == "TMShooter.dll") ? 0x69369eb4u
                                                                                   : 0x62c61e2cu;
                        BW_EXPECT(reinterpret_cast<uintptr_t>(sens_ptr) == expected_sens);
                        BW_EXPECT(reinterpret_cast<uintptr_t>(inv_ptr) == expected_inv);
                    }
                }
            }
        }
    }
}

} // namespace

BW_TEST(JoystickDeviceAbiLayoutMatchesEnAndRu) {
    bw::JoystickDeviceAbi dev{};
    std::memset(&dev, 0, sizeof(dev));

    const auto base = reinterpret_cast<uintptr_t>(&dev);
    BW_EXPECT(sizeof(bw::JoystickDeviceAbi) == 0x7cu);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.input_system) - base == 0x04u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.di_device) - base == 0x0cu);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.axis_center[0]) - base == 0x10u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.axis_center[1]) - base == 0x14u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.axis_center[5]) - base == 0x24u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.axis_center[6]) - base == 0x28u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.axis_calibrated[0]) - base == 0x30u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.out_x) - base == 0x38u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.out_y) - base == 0x3cu);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.out_rz) - base == 0x40u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.out_ry) - base == 0x44u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.out_pov0) - base == 0x48u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.raw_axes[0]) - base == 0x4cu);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.raw_axes[1]) - base == 0x50u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.raw_axes[5]) - base == 0x60u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.raw_axes[6]) - base == 0x64u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&dev.raw_axes[8]) - base == 0x6cu);
}

BW_TEST(JoystickRawDeltaNormalizationAndRangeResolution) {
    // Engine EnumObjects DIPROP_RANGE = [-1000, 1000] centered at 0.
    BW_EXPECT(NearlyEqual(
        bw::NormalizeJoystickRawDelta(0, 0, bw::kJoystickEngineDefaultHalfRange), 0.0f));
    BW_EXPECT(NearlyEqual(
        bw::NormalizeJoystickRawDelta(1000, 0, bw::kJoystickEngineDefaultHalfRange), 1.0f));
    BW_EXPECT(NearlyEqual(
        bw::NormalizeJoystickRawDelta(-1000, 0, bw::kJoystickEngineDefaultHalfRange), -1.0f));
    BW_EXPECT(NearlyEqual(
        bw::NormalizeJoystickRawDelta(575, 0, bw::kJoystickEngineDefaultHalfRange), 0.575f));

    // Standard 16-bit unsigned DirectInput range [0..65535] centered at 32768.
    BW_EXPECT(NearlyEqual(
        bw::NormalizeJoystickRawDelta(32768, 32768, bw::kJoystick16BitHalfRange), 0.0f));
    BW_EXPECT(NearlyEqual(
        bw::NormalizeJoystickRawDelta(65535, 32768, bw::kJoystick16BitHalfRange), 1.0f));
    BW_EXPECT(NearlyEqual(
        bw::NormalizeJoystickRawDelta(0, 32768, bw::kJoystick16BitHalfRange), -1.0f));

    // Signed 16-bit range [-32768..32767] centered at 0.
    BW_EXPECT(NearlyEqual(
        bw::NormalizeJoystickRawDelta(32767, 0, bw::kJoystick16BitHalfRange), 1.0f));
    BW_EXPECT(NearlyEqual(
        bw::NormalizeJoystickRawDelta(-32768, 0, bw::kJoystick16BitHalfRange), -1.0f));
    BW_EXPECT(NearlyEqual(
        bw::NormalizeJoystickRawDelta(16384, 0, bw::kJoystick16BitHalfRange), 16384.0f / 32767.0f));

    // Extreme 32-bit values never overflow signed arithmetic and strictly clamp to [-1, 1].
    BW_EXPECT(NearlyEqual(
        bw::NormalizeJoystickRawDelta(std::numeric_limits<int32_t>::max(),
                                      std::numeric_limits<int32_t>::min(),
                                      bw::kJoystick16BitHalfRange),
        1.0f));
    BW_EXPECT(NearlyEqual(
        bw::NormalizeJoystickRawDelta(std::numeric_limits<int32_t>::min(),
                                      std::numeric_limits<int32_t>::max(),
                                      bw::kJoystick16BitHalfRange),
        -1.0f));

    // ResolveJoystickAxisHalfRange: queried range, off-center valid range, lying driver, fallback.
    const bw::JoystickAxisRange engine_range{true, -1000, 1000};
    const bw::JoystickAxisRange u16_range{true, 0, 65535};
    const bw::JoystickAxisRange custom_range{true, 0, 255};
    const bw::JoystickAxisRange no_range{};

    BW_EXPECT(NearlyEqual(bw::ResolveJoystickAxisHalfRange(575, 0, engine_range), 1000.0f));
    BW_EXPECT(NearlyEqual(bw::ResolveJoystickAxisHalfRange(-1000, 500, engine_range), 1000.0f));
    BW_EXPECT(NearlyEqual(bw::ResolveJoystickAxisHalfRange(65535, 32768, u16_range), 32767.5f));
    BW_EXPECT(NearlyEqual(bw::ResolveJoystickAxisHalfRange(255, 128, custom_range), 127.5f));
    // Driver claims [-1000, 1000] while emitting raw 16-bit values -> detected and switched to 16-bit.
    BW_EXPECT(NearlyEqual(
        bw::ResolveJoystickAxisHalfRange(65535, 32768, engine_range), bw::kJoystick16BitHalfRange));
    BW_EXPECT(NearlyEqual(
        bw::ResolveJoystickAxisHalfRange(20000, 0, engine_range), bw::kJoystick16BitHalfRange));
    // Fallback without GetProperty: [-1000, 1000] (including off-center calibration!) vs 16-bit.
    BW_EXPECT(NearlyEqual(
        bw::ResolveJoystickAxisHalfRange(575, 0, no_range), bw::kJoystickEngineDefaultHalfRange));
    BW_EXPECT(NearlyEqual(
        bw::ResolveJoystickAxisHalfRange(-1000, 125, no_range), bw::kJoystickEngineDefaultHalfRange));
    BW_EXPECT(NearlyEqual(
        bw::ResolveJoystickAxisHalfRange(-1000, 500, no_range), bw::kJoystickEngineDefaultHalfRange));
    BW_EXPECT(NearlyEqual(
        bw::ResolveJoystickAxisHalfRange(33000, 32768, no_range), bw::kJoystick16BitHalfRange));
    BW_EXPECT(NearlyEqual(
        bw::ResolveJoystickAxisHalfRange(1500, 0, no_range), bw::kJoystick16BitHalfRange));
    // Sticky range_exceeded latch preserves 16-bit divisor even when later samples return <= 1000.
    const bw::JoystickAxisRange exceeded_engine_range{true, -1000, 1000, true};
    BW_EXPECT(NearlyEqual(
        bw::ResolveJoystickAxisHalfRange(1000, 0, exceeded_engine_range),
        bw::kJoystick16BitHalfRange));
}

BW_TEST(JoystickRadialDeadzoneAndCircularClamping) {
    // Center and inside 0.15 radial deadzone snap cleanly to 0.
    const auto center = bw::ApplyRadialDeadzone(0.0f, 0.0f, 0.15f);
    BW_EXPECT(center.x == 0.0f && center.y == 0.0f);

    const auto inside_cardinal = bw::ApplyRadialDeadzone(0.149f, 0.0f, 0.15f);
    BW_EXPECT(inside_cardinal.x == 0.0f && inside_cardinal.y == 0.0f);

    const auto inside_diag = bw::ApplyRadialDeadzone(0.10f, 0.10f, 0.15f); // r ~= 0.1414 < 0.15
    BW_EXPECT(inside_diag.x == 0.0f && inside_diag.y == 0.0f);

    // True radial deadzone: (0.12, 0.12) has r ~= 0.1697 > 0.15 so it outputs smoothly non-zero
    // even though both individual components are < 0.15.
    const auto just_outside_diag = bw::ApplyRadialDeadzone(0.12f, 0.12f, 0.15f);
    BW_EXPECT(just_outside_diag.x > 0.0f && just_outside_diag.y > 0.0f);
    BW_EXPECT(NearlyEqual(just_outside_diag.x, just_outside_diag.y));

    // Mid-deflection linear rescaling: (0.575 - 0.15) / (1.0 - 0.15) = 0.5.
    const auto half = bw::ApplyRadialDeadzone(0.575f, 0.0f, 0.15f);
    BW_EXPECT(NearlyEqual(half.x, 0.5f));
    BW_EXPECT(NearlyEqual(half.y, 0.0f));

    // Full cardinal deflection reaches exact +/-1.0.
    const auto full_x = bw::ApplyRadialDeadzone(1.0f, 0.0f, 0.15f);
    BW_EXPECT(NearlyEqual(full_x.x, 1.0f));
    BW_EXPECT(NearlyEqual(full_x.y, 0.0f));

    // Square-gate diagonal (1.0, 1.0) is normalized onto the unit circle (mag == 1.0, no sqrt(2) boost).
    const auto full_diag = bw::ApplyRadialDeadzone(1.0f, 1.0f, 0.15f);
    const float diag_mag = std::sqrt(full_diag.x * full_diag.x + full_diag.y * full_diag.y);
    BW_EXPECT(NearlyEqual(diag_mag, 1.0f));
    BW_EXPECT(full_diag.x >= -1.0f && full_diag.x <= 1.0f);
    BW_EXPECT(full_diag.y >= -1.0f && full_diag.y <= 1.0f);

    // NaN / Inf inputs are sanitized cleanly to 0.
    const auto nan_in = bw::ApplyRadialDeadzone(std::numeric_limits<float>::quiet_NaN(),
                                                std::numeric_limits<float>::infinity(),
                                                0.15f);
    BW_EXPECT(nan_in.x == 0.0f && nan_in.y == 0.0f);
}

BW_TEST(JoystickProductionDetourNormalizesEngineDipropRange1000Payloads) {
    // Regression test for the engine's EnumObjects DIPROP_RANGE = [-1000, 1000] configuration
    // (TMShooter.dll EN 0x69171c80 / RU 0x69171b90, TMGui.dll EN & RU 0x62c39ae0).
    MockDirectInputDevice8 mock_di{};
    mock_di.SetUniformRange(-1000, 1000);

    ProductionDetourJoystickHarness h{};
    h.sensitivity = 8.0f;
    h.invert_y = 0;
    h.Init(/*center=*/0, &mock_di, /*active=*/true);

    // 1. Inside 0.15 deadzone (raw = 100 -> 0.10 < 0.15) zeros both movement & look.
    h.RunPoll({/*raw_x=*/100, /*raw_y=*/-100, /*raw_ry=*/100, /*raw_rz=*/-100, /*raw_pov0=*/-1});
    BW_EXPECT(mock_di.get_property_calls == 4); // queried once for X, Y, RY, RZ
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        const auto& last = h.input_sys.delivered.back();
        BW_EXPECT(NearlyEqual(last.payload.out_x, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_y, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_rz, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_ry, 0.0f));
    }

    // 2. Half-deflection (raw_x = 575 -> norm 0.575 -> after 0.15 deadzone = 0.5f).
    //    Also confirms GetProperty range is cached (no additional COM calls).
    h.input_sys.delivered.clear();
    h.RunPoll({/*raw_x=*/575, /*raw_y=*/0, /*raw_ry=*/575, /*raw_rz=*/0, /*raw_pov0=*/4500});
    BW_EXPECT(mock_di.get_property_calls == 4); // still cached!
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        const auto& last = h.input_sys.delivered.back();
        BW_EXPECT(NearlyEqual(last.payload.out_x, 0.5f));
        BW_EXPECT(NearlyEqual(last.payload.out_y, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_rz, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_ry, 0.4f)); // 0.5 * (8.0 * 0.1) = 0.4
        BW_EXPECT(last.payload.out_pov0 == 4500);
    }

    // 3. Full cardinal & diagonal deflection on [-1000, 1000]:
    //    Vanilla would emit +/-8.0f (8x speed!). Production detour MUST normalize BEFORE
    //    FakeInputSystem::OrigDispatchEvent sees the payload.
    h.input_sys.delivered.clear();
    h.RunPoll({/*raw_x=*/1000,
               /*raw_y=*/-1000,
               /*raw_ry=*/1000,
               /*raw_rz=*/-1000,
               /*raw_pov0=*/18000,
               /*emit_button_down=*/true,
               /*emit_button_up=*/true});

    BW_EXPECT(h.input_sys.delivered.size() == 7u);
    if (h.input_sys.delivered.size() == 7u) {
        BW_EXPECT(h.input_sys.delivered[0].event_type == bw::kJoystickEventKeyDown);
        BW_EXPECT(h.input_sys.delivered[0].event_code == 0xbau);
        BW_EXPECT(h.input_sys.delivered[6].event_type == bw::kJoystickEventKeyUp);
        BW_EXPECT(h.input_sys.delivered[6].event_code == 0xbau);

        // Every dispatched ET_JOYSTICK_MOVE payload observed by the engine handler is in [-1, 1].
        for (size_t i = 1u; i <= 5u; ++i) {
            const auto& ev = h.input_sys.delivered[i];
            BW_EXPECT(ev.event_type == bw::kJoystickEventMove);
            BW_EXPECT(ev.has_joystick_payload);
            BW_EXPECT(ev.payload.out_x >= -1.0f && ev.payload.out_x <= 1.0f);
            BW_EXPECT(ev.payload.out_y >= -1.0f && ev.payload.out_y <= 1.0f);
            BW_EXPECT(ev.payload.out_rz >= -1.0f && ev.payload.out_rz <= 1.0f);
            BW_EXPECT(ev.payload.out_ry >= -1.0f && ev.payload.out_ry <= 1.0f);
        }

        // After X-only update: out_x == +1.0, out_y == 0.0.
        BW_EXPECT(NearlyEqual(h.input_sys.delivered[1].payload.out_x, 1.0f));
        BW_EXPECT(NearlyEqual(h.input_sys.delivered[1].payload.out_y, 0.0f));

        // After X+Y update: diagonal clamped to unit circle (+0.7071, +0.7071).
        BW_EXPECT(NearlyEqual(h.input_sys.delivered[2].payload.out_x, 0.70710678f, 1e-3f));
        BW_EXPECT(NearlyEqual(h.input_sys.delivered[2].payload.out_y, 0.70710678f, 1e-3f));

        // Final payload preserves POV0 and vanilla look signs (-RZ => +, +RY => +) at 0.8 scale.
        const auto& last = h.input_sys.delivered[5];
        BW_EXPECT(last.payload.out_pov0 == 18000);
        BW_EXPECT(NearlyEqual(last.payload.out_rz, 0.70710678f * 0.8f, 1e-3f));
        BW_EXPECT(NearlyEqual(last.payload.out_ry, 0.70710678f * 0.8f, 1e-3f));
    }

    // 4. Live Y-invert toggle + extreme sensitivity clamping on [-1000, 1000].
    h.input_sys.delivered.clear();
    h.invert_y = 1;
    h.sensitivity = 50.0f;
    h.RunPoll({/*raw_x=*/0, /*raw_y=*/-1000, /*raw_ry=*/1000, /*raw_rz=*/1000, /*raw_pov0=*/27000});
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        const auto& last = h.input_sys.delivered.back();
        BW_EXPECT(NearlyEqual(last.payload.out_x, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_y, -1.0f)); // inverted!
        BW_EXPECT(NearlyEqual(last.payload.out_rz, -0.70710678f, 1e-3f));
        BW_EXPECT(NearlyEqual(last.payload.out_ry, 0.70710678f, 1e-3f));
        BW_EXPECT(last.payload.out_pov0 == 27000);
    }

    // 5. Proof the harness truly runs through production active flag: disabling active lets
    //    vanilla unclamped 8.0f through (so skipping normalization would break tests above).
    h.input_sys.delivered.clear();
    h.sensitivity = 8.0f;
    h.invert_y = 0;
    h.hook_state.active.store(false, std::memory_order_release);
    h.RunPoll({/*raw_x=*/1000, /*raw_y=*/0, /*raw_ry=*/0, /*raw_rz=*/0, /*raw_pov0=*/-1});
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        BW_EXPECT(NearlyEqual(h.input_sys.delivered[0].payload.out_x, 8.0f));
    }
}

BW_TEST(JoystickProductionDetourNormalizes16BitUnsignedAndSignedPayloads) {
    // 1. Unsigned 16-bit [0..65535] device (center 32768) reporting its real range via GetProperty.
    MockDirectInputDevice8 mock_u16{};
    mock_u16.SetUniformRange(0, 65535);

    ProductionDetourJoystickHarness h{};
    h.sensitivity = 8.0f;
    h.invert_y = 0;
    h.Init(/*center=*/32768, &mock_u16, /*active=*/true);

    h.RunPoll({/*raw_x=*/65535,
               /*raw_y=*/0,
               /*raw_ry=*/65535,
               /*raw_rz=*/0,
               /*raw_pov0=*/9000,
               /*emit_button_down=*/true,
               /*emit_button_up=*/true});

    BW_EXPECT(h.input_sys.delivered.size() == 7u);
    if (h.input_sys.delivered.size() == 7u) {
        for (size_t i = 1u; i <= 5u; ++i) {
            const auto& ev = h.input_sys.delivered[i];
            BW_EXPECT(ev.payload.out_x >= -1.0f && ev.payload.out_x <= 1.0f);
            BW_EXPECT(ev.payload.out_y >= -1.0f && ev.payload.out_y <= 1.0f);
            BW_EXPECT(ev.payload.out_rz >= -1.0f && ev.payload.out_rz <= 1.0f);
            BW_EXPECT(ev.payload.out_ry >= -1.0f && ev.payload.out_ry <= 1.0f);
        }
        BW_EXPECT(NearlyEqual(h.input_sys.delivered[1].payload.out_x, 1.0f, 1e-3f));
        BW_EXPECT(NearlyEqual(h.input_sys.delivered[2].payload.out_x, 0.70710678f, 1e-3f));
        BW_EXPECT(NearlyEqual(h.input_sys.delivered[2].payload.out_y, 0.70710678f, 1e-3f));
        BW_EXPECT(NearlyEqual(h.input_sys.delivered[5].payload.out_rz, 0.70710678f * 0.8f, 1e-3f));
        BW_EXPECT(NearlyEqual(h.input_sys.delivered[5].payload.out_ry, 0.70710678f * 0.8f, 1e-3f));
        BW_EXPECT(h.input_sys.delivered[5].payload.out_pov0 == 9000);
    }

    // 2. Signed 16-bit [-32768..32767] device (center 0) reporting via GetProperty:
    //    Small 3% nudge (raw = 1000) MUST stay inside the 0.15 deadzone, while full throw
    //    (raw = 32767) reaches exact +/-1.0 and +/-0.8 look!
    MockDirectInputDevice8 mock_s16{};
    mock_s16.SetUniformRange(-32768, 32767);
    h.Init(/*center=*/0, &mock_s16, /*active=*/true);

    h.RunPoll({/*raw_x=*/1000, /*raw_y=*/-1000, /*raw_ry=*/1000, /*raw_rz=*/-1000, /*raw_pov0=*/-1});
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        const auto& last = h.input_sys.delivered.back();
        BW_EXPECT(NearlyEqual(last.payload.out_x, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_y, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_rz, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_ry, 0.0f));
    }

    h.input_sys.delivered.clear();
    h.RunPoll({/*raw_x=*/32767, /*raw_y=*/0, /*raw_ry=*/0, /*raw_rz=*/32767, /*raw_pov0=*/0});
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        const auto& last = h.input_sys.delivered.back();
        BW_EXPECT(NearlyEqual(last.payload.out_x, 1.0f, 1e-3f));
        BW_EXPECT(NearlyEqual(last.payload.out_y, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_rz, -0.8f, 1e-3f));
        BW_EXPECT(NearlyEqual(last.payload.out_ry, 0.0f));
        BW_EXPECT(last.payload.out_pov0 == 0);
    }

    // 3. Fallback when GetProperty fails (E_FAIL) on signed 16-bit device:
    //    Large sample locks that axis to 16-bit scale persistently across subsequent small samples
    //    AND failed GetProperty is cached (not re-queried on every DispatchEvent).
    MockDirectInputDevice8 mock_fail{};
    mock_fail.SetUniformRange(-1000, 1000, E_FAIL);
    h.Init(/*center=*/0, &mock_fail, /*active=*/true);

    h.RunPoll({/*raw_x=*/32767, /*raw_y=*/0, /*raw_ry=*/0, /*raw_rz=*/0, /*raw_pov0=*/-1});
    BW_EXPECT(mock_fail.get_property_calls == 4);
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        BW_EXPECT(NearlyEqual(h.input_sys.delivered.back().payload.out_x, 1.0f, 1e-3f));
    }
    h.input_sys.delivered.clear();
    h.RunPoll({/*raw_x=*/1000, /*raw_y=*/0, /*raw_ry=*/0, /*raw_rz=*/0, /*raw_pov0=*/-1});
    BW_EXPECT(mock_fail.get_property_calls == 4); // failed query stays cached!
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        // Because X observed_max_abs_delta == 32767 was cached, raw_x = 1000 stays in 16-bit deadzone.
        BW_EXPECT(NearlyEqual(h.input_sys.delivered.back().payload.out_x, 0.0f));
    }

    // 4. Mixed per-axis ranges: X/Y on [-1000, 1000] while RY/RZ on [0..65535].
    //    Large 16-bit deflection on RY/RZ MUST NOT poison X/Y's [-1000, 1000] range!
    MockDirectInputDevice8 mock_mixed{};
    mock_mixed.SetUniformRange(-1000, 1000);
    mock_mixed.range_min_ry = 0;
    mock_mixed.range_max_ry = 65535;
    mock_mixed.range_min_rz = 0;
    mock_mixed.range_max_rz = 65535;
    h.Init(/*center=*/0, &mock_mixed, /*active=*/true);
    h.dev.abi.axis_center[bw::kJoystickAxisIndexRY] = 32768;
    h.dev.abi.raw_axes[bw::kJoystickAxisIndexRY] = 32768;
    h.dev.abi.axis_center[bw::kJoystickAxisIndexRZ] = 32768;
    h.dev.abi.raw_axes[bw::kJoystickAxisIndexRZ] = 32768;

    h.RunPoll({/*raw_x=*/575,
               /*raw_y=*/-1000,
               /*raw_ry=*/65535,
               /*raw_rz=*/32768,
               /*raw_pov0=*/-1});
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        const auto& last = h.input_sys.delivered.back();
        // X=575/1000, Y=1000/1000 -> norm vector (0.575, 1.0), mag > 1 -> clamped onto unit disk.
        BW_EXPECT(last.payload.out_x > 0.45f && last.payload.out_x < 0.55f);
        BW_EXPECT(last.payload.out_y > 0.80f && last.payload.out_y <= 1.0f);
        BW_EXPECT(NearlyEqual(
            std::sqrt(last.payload.out_x * last.payload.out_x +
                      last.payload.out_y * last.payload.out_y),
            1.0f));
        // RY full throw on [0..65535] -> +0.8f; RZ centered -> 0.0f.
        BW_EXPECT(NearlyEqual(last.payload.out_ry, 0.8f, 1e-3f));
        BW_EXPECT(NearlyEqual(last.payload.out_rz, 0.0f));
    }
}

BW_TEST(JoystickCustomDipropRangeAndBrokenDriverOverrideAndCacheInvalidation) {
    // 1. Custom 8-bit DirectInput range [0..255] centered at 128.
    MockDirectInputDevice8 mock_custom{};
    mock_custom.SetUniformRange(0, 255);

    ProductionDetourJoystickHarness h{};
    h.sensitivity = 8.0f;
    h.invert_y = 0;
    h.Init(/*center=*/128, &mock_custom, /*active=*/true);

    h.RunPoll({/*raw_x=*/255, /*raw_y=*/128, /*raw_ry=*/255, /*raw_rz=*/128, /*raw_pov0=*/-1});
    BW_EXPECT(mock_custom.get_property_calls == 4);
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        const auto& last = h.input_sys.delivered.back();
        // 127 / 127.5 = 0.99608 -> after 0.15 deadzone ~= 0.99539
        BW_EXPECT(NearlyEqual(last.payload.out_x, 0.9954f, 1e-3f));
        BW_EXPECT(NearlyEqual(last.payload.out_ry, 0.9954f * 0.8f, 1e-3f));
    }

    // 2. Broken driver reports [-1000, 1000] via GetProperty while emitting raw 16-bit [0..65535].
    MockDirectInputDevice8 mock_liar{};
    mock_liar.SetUniformRange(-1000, 1000);
    h.Init(/*center=*/32768, &mock_liar, /*active=*/true);

    // Halfway right on 16-bit: 32768 + 0.575 * 32767 = 51609 -> should output ~0.5, NOT 1.0!
    h.RunPoll({/*raw_x=*/51609, /*raw_y=*/32768, /*raw_ry=*/32768, /*raw_rz=*/32768, /*raw_pov0=*/-1});
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        BW_EXPECT(NearlyEqual(h.input_sys.delivered.back().payload.out_x, 0.5f, 1e-3f));
    }

    // 3. Regression: broken driver reports [-1000, 1000] while streaming signed 16-bit values
    //    centered at 0. Consecutive Poll sequence X=1500 -> X=1000 (and RZ=1500 -> RZ=1000) MUST
    //    keep BOTH samples inside the 16-bit deadzone (0.0 -> 0.0, NEVER snapping back to 1.0 on
    //    the second Poll!), while independently leaving Y and RY unaffected on [-1000, 1000].
    MockDirectInputDevice8 mock_liar_signed{};
    mock_liar_signed.SetUniformRange(-1000, 1000);
    h.Init(/*center=*/0, &mock_liar_signed, /*active=*/true);

    // Poll 1: X=1500, RZ=1500 exceed [-1000, 1000] -> latch 16-bit scale -> 1500/32767 < 0.15 -> 0.0.
    h.RunPoll({/*raw_x=*/1500, /*raw_y=*/0, /*raw_ry=*/0, /*raw_rz=*/1500, /*raw_pov0=*/-1});
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        const auto& last = h.input_sys.delivered.back();
        BW_EXPECT(NearlyEqual(last.payload.out_x, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_y, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_rz, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_ry, 0.0f));
    }

    // Poll 2: X=1000, RZ=1000 MUST stay latched to 16-bit scale -> 1000/32767 < 0.15 -> still 0.0!
    h.input_sys.delivered.clear();
    h.RunPoll({/*raw_x=*/1000, /*raw_y=*/0, /*raw_ry=*/0, /*raw_rz=*/1000, /*raw_pov0=*/-1});
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        const auto& last = h.input_sys.delivered.back();
        BW_EXPECT(NearlyEqual(last.payload.out_x, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_rz, 0.0f));
    }

    // Poll 3: Y and RY were never exceeded -> remain independently on [-1000, 1000]!
    h.input_sys.delivered.clear();
    h.RunPoll({/*raw_x=*/0, /*raw_y=*/-575, /*raw_ry=*/575, /*raw_rz=*/0, /*raw_pov0=*/-1});
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        const auto& last = h.input_sys.delivered.back();
        BW_EXPECT(NearlyEqual(last.payload.out_x, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_y, 0.5f));
        BW_EXPECT(NearlyEqual(last.payload.out_rz, 0.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_ry, 0.4f));
    }

    // Poll 4: Full 16-bit throw on latched X and RZ reaches exact +1.0 / -0.8.
    h.input_sys.delivered.clear();
    h.RunPoll({/*raw_x=*/32767, /*raw_y=*/0, /*raw_ry=*/0, /*raw_rz=*/32767, /*raw_pov0=*/-1});
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        const auto& last = h.input_sys.delivered.back();
        BW_EXPECT(NearlyEqual(last.payload.out_x, 1.0f, 1e-3f));
        BW_EXPECT(NearlyEqual(last.payload.out_rz, -0.8f, 1e-3f));
    }

    // 4. Regression: GetProperty E_FAIL with valid off-center calibration inside [-1000, 1000]
    //    (e.g. center=125, raw=-1000 => |delta|=1125) MUST NOT trip the 16-bit fallback or disable
    //    subsequent deflections on that axis!
    MockDirectInputDevice8 mock_fail_offcenter{};
    mock_fail_offcenter.SetUniformRange(-1000, 1000, E_FAIL);
    h.Init(/*center=*/125, &mock_fail_offcenter, /*active=*/true);

    h.RunPoll({/*raw_x=*/-1000, /*raw_y=*/125, /*raw_ry=*/125, /*raw_rz=*/-1000, /*raw_pov0=*/-1});
    BW_EXPECT(mock_fail_offcenter.get_property_calls == 4);
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        const auto& last = h.input_sys.delivered.back();
        BW_EXPECT(NearlyEqual(last.payload.out_x, -1.0f));
        BW_EXPECT(NearlyEqual(last.payload.out_rz, 0.8f));
    }

    // Subsequent normal deflection (delta = +575 from center=125) stays responsive at +0.5 / -0.4.
    h.input_sys.delivered.clear();
    h.RunPoll({/*raw_x=*/700, /*raw_y=*/125, /*raw_ry=*/125, /*raw_rz=*/700, /*raw_pov0=*/-1});
    BW_EXPECT(mock_fail_offcenter.get_property_calls == 4);
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        const auto& last = h.input_sys.delivered.back();
        BW_EXPECT(NearlyEqual(last.payload.out_x, 0.5f));
        BW_EXPECT(NearlyEqual(last.payload.out_rz, -0.4f));
    }

    // 5. Swapping di_device pointer on the same JoystickDeviceAbi invalidates the cache entry.
    MockDirectInputDevice8 mock_new_dev{};
    mock_new_dev.SetUniformRange(-500, 500);
    h.dev.abi.di_device = &mock_new_dev;
    for (size_t i = 0u; i < 8u; ++i) {
        h.dev.abi.axis_center[i] = 0;
        h.dev.abi.raw_axes[i] = 0;
    }
    h.input_sys.delivered.clear();
    h.RunPoll({/*raw_x=*/500, /*raw_y=*/0, /*raw_ry=*/0, /*raw_rz=*/0, /*raw_pov0=*/-1});
    BW_EXPECT(mock_new_dev.get_property_calls == 4);
    BW_EXPECT(!h.input_sys.delivered.empty());
    if (!h.input_sys.delivered.empty()) {
        BW_EXPECT(NearlyEqual(h.input_sys.delivered.back().payload.out_x, 1.0f));
    }
}

BW_TEST(JoystickNormalizeAxesHandlesUncalibratedAxesAndExplicitOverrides) {
    int dummy_input_sys = 0;
    bw::JoystickDeviceAbi dev{};
    InitCalibratedJoystickDevice(dev, &dummy_input_sys, /*center=*/0);

    dev.raw_axes[bw::kJoystickAxisIndexX] = 1000;
    dev.raw_axes[bw::kJoystickAxisIndexY] = -1000;
    dev.raw_axes[bw::kJoystickAxisIndexRZ] = 1000;
    dev.raw_axes[bw::kJoystickAxisIndexRY] = -1000;
    dev.out_pov0 = 9000;

    bw::JoystickClampConfig cfg{};
    cfg.sensitivity = 8.0f;
    cfg.invert_y = false;
    cfg.deadzone = bw::kJoystickRadialDeadzone;
    cfg.axis_half_ranges = {1000.0f, 1000.0f, 1000.0f, 1000.0f};

    bw::NormalizeJoystickDeviceAxes(dev, cfg);
    BW_EXPECT(NearlyEqual(dev.out_x, 0.70710678f, 1e-3f));
    BW_EXPECT(NearlyEqual(dev.out_y, 0.70710678f, 1e-3f));
    BW_EXPECT(NearlyEqual(dev.out_rz, -0.70710678f * 0.8f, 1e-3f));
    BW_EXPECT(NearlyEqual(dev.out_ry, -0.70710678f * 0.8f, 1e-3f));
    BW_EXPECT(dev.out_pov0 == 9000);

    // Uncalibrated axes always produce 0.0f.
    dev.axis_calibrated[bw::kJoystickAxisIndexX] = 0u;
    dev.axis_calibrated[bw::kJoystickAxisIndexRZ] = 0u;
    bw::NormalizeJoystickDeviceAxes(dev, cfg);
    BW_EXPECT(NearlyEqual(dev.out_x, 0.0f));
    BW_EXPECT(NearlyEqual(dev.out_y, 1.0f));
    BW_EXPECT(NearlyEqual(dev.out_rz, 0.0f));
    BW_EXPECT(NearlyEqual(dev.out_ry, -0.8f));
}

BW_TEST(JoystickPollContextHandlesNestedDevicesAndRejectsMismatchedPayloads) {
    int shooter_sys = 0;
    int gui_sys = 0;
    bw::JoystickDeviceAbi shooter_dev{};
    bw::JoystickDeviceAbi gui_dev{};
    InitCalibratedJoystickDevice(shooter_dev, &shooter_sys, 32768);
    InitCalibratedJoystickDevice(gui_dev, &gui_sys, 0);

    shooter_dev.raw_axes[bw::kJoystickAxisIndexX] = 65535;
    shooter_dev.out_x = 262.0f;
    gui_dev.raw_axes[bw::kJoystickAxisIndexX] = -1000;
    gui_dev.out_x = -8.0f;

    float sens = 8.0f;
    int32_t inv = 0;
    bw::ScopedJoystickPollContext outer(&shooter_dev, &sens, &inv);
    bw::ScopedJoystickPollContext inner(&gui_dev, &sens, &inv);

    // Mismatched input_system or unrelated payload pointer is NOT touched.
    bw::JoystickPayloadAbi foreign_payload{99.0f, -99.0f, 5.0f, -5.0f, 4500};
    BW_EXPECT(!bw::NormalizeActiveJoystickPayload(
        &shooter_sys, bw::kJoystickEventMove, 0u, &foreign_payload));
    BW_EXPECT(NearlyEqual(foreign_payload.out_x, 99.0f));
    BW_EXPECT(!bw::NormalizeActiveJoystickPayload(
        &gui_sys, bw::kJoystickEventMove, 0u, &shooter_dev.out_x));
    BW_EXPECT(NearlyEqual(shooter_dev.out_x, 262.0f));

    // Each nested device normalizes strictly against its own raw_axes & range (16-bit vs [-1000,1000]).
    BW_EXPECT(bw::NormalizeActiveJoystickPayload(&gui_sys, bw::kJoystickEventMove, 0u, &gui_dev.out_x));
    BW_EXPECT(NearlyEqual(gui_dev.out_x, -1.0f));
    BW_EXPECT(
        bw::NormalizeActiveJoystickPayload(&shooter_sys, bw::kJoystickEventMove, 0u, &shooter_dev.out_x));
    BW_EXPECT(NearlyEqual(shooter_dev.out_x, 1.0f));
}

BW_TEST(JoystickCvarExtractionValidatesOpcodesAndModuleBounds) {
    std::vector<uint8_t> code(bw::kJoystickPollInspectMinBytes, 0x90u);
    const uintptr_t mod_start = 0x69000000u;
    const uintptr_t mod_end = 0x693f9000u;
    const uint32_t sens_va = 0x69369ea4u;
    const uint32_t inv_va = 0x69369eb4u;

    code[bw::kJoystickPollSensOpcodeOffset] = 0xD8u;
    code[bw::kJoystickPollSensOpcodeOffset + 1u] = 0x0Du;
    std::memcpy(code.data() + bw::kJoystickPollSensOpcodeOffset + 2u, &sens_va, sizeof(sens_va));
    code[bw::kJoystickPollInvertOpcodeOffset] = 0xA1u;
    std::memcpy(code.data() + bw::kJoystickPollInvertOpcodeOffset + 1u, &inv_va, sizeof(inv_va));

    const float* sens_ptr = nullptr;
    const int32_t* inv_ptr = nullptr;
    BW_EXPECT(bw::ExtractJoystickCvarPointers(
        code.data(), code.size(), mod_start, mod_end, sens_ptr, inv_ptr));
    BW_EXPECT(reinterpret_cast<uintptr_t>(sens_ptr) == sens_va);
    BW_EXPECT(reinterpret_cast<uintptr_t>(inv_ptr) == inv_va);

    // Out-of-bounds pointer is rejected cleanly.
    const uint32_t bad_va = 0x70000000u;
    std::memcpy(code.data() + bw::kJoystickPollInvertOpcodeOffset + 1u, &bad_va, sizeof(bad_va));
    BW_EXPECT(!bw::ExtractJoystickCvarPointers(
        code.data(), code.size(), mod_start, mod_end, sens_ptr, inv_ptr));
    BW_EXPECT(sens_ptr == nullptr && inv_ptr == nullptr);

    // Wrong opcode or truncated buffer is rejected cleanly.
    std::memcpy(code.data() + bw::kJoystickPollInvertOpcodeOffset + 1u, &inv_va, sizeof(inv_va));
    code[bw::kJoystickPollSensOpcodeOffset] = 0x90u;
    BW_EXPECT(!bw::ExtractJoystickCvarPointers(
        code.data(), code.size(), mod_start, mod_end, sens_ptr, inv_ptr));
    BW_EXPECT(!bw::ExtractJoystickCvarPointers(
        code.data(), bw::kJoystickPollInspectMinBytes - 1u, mod_start, mod_end, sens_ptr, inv_ptr));
}

BW_TEST(JoystickClampSignaturesVerifySteamEnAndRuDepots) {
    BW_EXPECT(bw::kStage2JoystickClampSignatures.size() == 4u);

    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");
    if (en_bin.empty() && ru_bin.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping live depot scan)\n");
        return;
    }

    if (!en_bin.empty()) {
        std::printf("    Scanning Steam EN Bin for VF-11 signatures: %s\n", en_bin.c_str());
        VerifyJoystickDepotSignatures("EN", en_bin, true);
    }
    if (!ru_bin.empty()) {
        std::printf("    Scanning Steam RU Bin for VF-11 signatures: %s\n", ru_bin.c_str());
        VerifyJoystickDepotSignatures("RU", ru_bin, false);
    }
}

BW_TEST(JoystickClampRegistersOnShooterAndGuiAndShutsDownCleanly) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(bw::RegisterJoystickClampPatch(hooks));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsInitialized());
    BW_EXPECT(!hooks.HasRequiredPatchFailed());
    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
}
