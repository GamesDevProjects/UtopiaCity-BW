#include "test_harness.h"

#include "common/bw_aob.h"
#include "common/bw_signatures.h"
#include "hook/patch_crouch_fix.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <vector>

namespace {

// Vanilla InputDispatcher::OnEvent modifier bitmask encoding in `payload` for key events (0/1/2),
// verified directly from TMShooter.dll (EN 0x6906ebc2 / RU 0x6906eb02):
//   bit 0 (0x1) = Shift (cleared for LSHIFT 0x86 / RSHIFT 0x89)
//   bit 1 (0x2) = Alt   (cleared for LALT   0x84 / RALT   0x87)
//   bit 2 (0x4) = Ctrl  (cleared for LCTRL  0x85 / RCTRL  0x88)
constexpr uintptr_t kPayloadShiftBit = 0x1u;
constexpr uintptr_t kPayloadAltBit = 0x2u;
constexpr uintptr_t kPayloadCtrlBit = 0x4u;

void* MakeModifierPayload(bool ctrl, bool shift, bool alt = false) noexcept {
    uintptr_t mask = 0u;
    if (shift) {
        mask |= kPayloadShiftBit;
    }
    if (alt) {
        mask |= kPayloadAltBit;
    }
    if (ctrl) {
        mask |= kPayloadCtrlBit;
    }
    return reinterpret_cast<void*>(mask);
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

// Faithful Win32 x86 __thiscall simulation of TMShooter.dll InputDispatcher::OnEvent
// (EN 0x6906eb00 / RU 0x6906ea40), reproducing the exact bound-other-modifier skip &
// modifier-key swallow branch verified from disassembly.
struct FakeInputDispatcher {
    static constexpr uint32_t kActionRunWalk = 1u << 0;
    static constexpr uint32_t kActionMoveDown = 1u << 1;

    struct ReceivedCall {
        int32_t event_type = 0;
        uint32_t key_code = 0u;
        void* payload = nullptr;
    };

    uint32_t held_actions = 0u;
    std::vector<std::string> executed_commands;
    std::vector<ReceivedCall> calls;
    std::array<float, 2> last_mouse_delta{};
    std::array<float, 5> last_joystick_payload{};
    void* last_joystick_payload_ptr = nullptr;
    int focus_reset_calls = 0;

    // Independent defaultkeys.cfg bindings using verified raw TMShooter.dll key codes:
    //   0x86 = LSHIFT (-runwalk), 0x89 = RSHIFT (-runwalk), 0x85 = LCTRL (-movedown), 'C' (-movedown)
    static bool HasDefaultBinding(uint32_t key_code) noexcept {
        return key_code == 0x86u || key_code == 0x89u ||
               key_code == 0x85u || key_code == static_cast<uint32_t>('C');
    }

    void ExecuteBindingForKey(uint32_t key_code, bool is_down) {
        if (key_code == 0x86u || key_code == 0x89u) {
            if (is_down) {
                held_actions |= kActionRunWalk;
                executed_commands.emplace_back("+runwalk");
            } else {
                held_actions &= ~kActionRunWalk;
                executed_commands.emplace_back("-runwalk");
            }
        } else if (key_code == 0x85u || key_code == static_cast<uint32_t>('C')) {
            if (is_down) {
                held_actions |= kActionMoveDown;
                executed_commands.emplace_back("+movedown");
            } else {
                held_actions &= ~kActionMoveDown;
                executed_commands.emplace_back("-movedown");
            }
        }
    }

    bool __thiscall OrigVanillaOnEvent(int32_t event_type, uint32_t key_code, void* payload) {
        calls.push_back({event_type, key_code, payload});

        if (event_type == bw::kCrouchInputEventFocusReset) {
            held_actions = 0u;
            ++focus_reset_calls;
            return false;
        }
        if (event_type == bw::kCrouchInputEventMouseDelta) {
            if (payload != nullptr) {
                const auto* m = static_cast<const float*>(payload);
                last_mouse_delta[0] = m[0];
                last_mouse_delta[1] = m[1];
            }
            return false;
        }
        if (event_type == bw::kCrouchInputEventJoystickMove) {
            last_joystick_payload_ptr = payload;
            if (payload != nullptr) {
                const auto* j = static_cast<const float*>(payload);
                for (size_t i = 0u; i < 5u; ++i) {
                    last_joystick_payload[i] = j[i];
                }
            }
            return false;
        }
        if (event_type != bw::kCrouchInputEventKeyDown &&
            event_type != bw::kCrouchInputEventKeyRepeat &&
            event_type != bw::kCrouchInputEventKeyUp) {
            return false;
        }

        const bool is_down = (event_type != bw::kCrouchInputEventKeyUp);
        const uintptr_t bits = reinterpret_cast<uintptr_t>(payload);
        bool b_shift = (bits & kPayloadShiftBit) != 0u;
        bool b_alt = (bits & kPayloadAltBit) != 0u;
        bool b_ctrl = (bits & kPayloadCtrlBit) != 0u;

        // Vanilla strips self-modifier bit (EN 0x6906ec85..0x6906ece1 & 0x6906f3c8..0x6906f424):
        //   0x85/0x88 -> clear Ctrl  ([esp+0x2c], payload bit 2 = 0x4)
        //   0x86/0x89 -> clear Shift ([esp+0x2d], payload bit 0 = 0x1)
        //   0x84/0x87 -> clear Alt   ([esp+0x2e], payload bit 1 = 0x2)
        if (key_code == 0x85u || key_code == 0x88u) {
            b_ctrl = false;
        }
        if (key_code == 0x86u || key_code == 0x89u) {
            b_shift = false;
        }
        if (key_code == 0x84u || key_code == 0x87u) {
            b_alt = false;
        }

        // Vanilla skips the first lookup if any remaining modifier bit belongs to a bound
        // modifier key (0x85/0x88 Ctrl, 0x86/0x89 Shift, 0x84/0x87 Alt).
        const bool other_mod_is_bound =
            (b_ctrl && (HasDefaultBinding(0x85u) || HasDefaultBinding(0x88u))) ||
            (b_shift && (HasDefaultBinding(0x86u) || HasDefaultBinding(0x89u))) ||
            (b_alt && (HasDefaultBinding(0x84u) || HasDefaultBinding(0x87u)));

        if (!other_mod_is_bound) {
            // Exact lookup succeeds for unmodified key bindings.
            if (!b_ctrl && !b_alt && !b_shift && HasDefaultBinding(key_code)) {
                ExecuteBindingForKey(key_code, is_down);
                return false;
            }
        }

        // Vanilla fallback early-return bug (0x6906f107..0x6906f147 & 0x6906f7d2..0x6906f812):
        // modifier keys ALWAYS exit here without running the unmodified fallback lookup!
        if (bw::IsModifierKeyCode(key_code)) {
            return false;
        }

        // Non-modifier keys fall through to the unmodified lookup (0x6906f16f / 0x6906f83a).
        if (HasDefaultBinding(key_code)) {
            ExecuteBindingForKey(key_code, is_down);
        }
        return false;
    }
};

struct InputDispatcherDetourHarness {
    bw::CrouchFixHookState hook_state{};
    FakeInputDispatcher dispatcher{};

    void Init(bool active) {
        bw::ResetCrouchFixHookState(hook_state);
        dispatcher = {};

        auto pmf = &FakeInputDispatcher::OrigVanillaOnEvent;
        static_assert(sizeof(pmf) == sizeof(bw::InputDispatcherOnEventFn));
        bw::InputDispatcherOnEventFn fn = nullptr;
        std::memcpy(&fn, &pmf, sizeof(fn));

        hook_state.orig_on_event.store(fn, std::memory_order_release);
        hook_state.active.store(active, std::memory_order_release);
    }

    bool Dispatch(int32_t event_type, uint32_t key_code, void* payload) {
        return bw::RunInputDispatcherOnEventDetour(
            hook_state, &dispatcher, event_type, key_code, payload);
    }
};

// Faithful Win32 x86 __thiscall simulation of TMShooter.dll CreatureBody::UpdateCrouch
// (EN 0x691670b0 / RU 0x69166fc0), including CanStandUp(), m_bDucking, m_bDucked,
// m_flDucktime, FinishCrouch, and FinishStandUp.
struct FakeCreatureBody {
    bw::CreatureBodyCrouchAbi abi{};
    bool owner_dead = false;
    bool can_stand_up = true;
    bool sit_state = false;
    int can_stand_up_calls = 0;
    int finish_crouch_calls = 0;
    int finish_stand_up_calls = 0;
    int interpolate_up_calls = 0;

    static constexpr float kStandingEyeHeight = 1.65f;
    static constexpr float kCrouchEyeHeight = 0.90f;
    static constexpr float kCrouchDurationSec = 0.4f;
    static constexpr float kUncrouchDurationSec = 0.2f;

    void FinishCrouch() noexcept {
        abi.move_flags |= bw::kCreatureMoveFlagCrouched;
        abi.is_ducked = 1u;
        abi.eye_height = kCrouchEyeHeight;
        sit_state = true;
        abi.is_ducking = 0u;
        ++finish_crouch_calls;
    }

    void FinishStandUp() noexcept {
        abi.move_flags &= ~bw::kCreatureMoveFlagCrouched;
        abi.is_ducked = 0u;
        abi.is_ducking = 0u;
        abi.eye_height = kStandingEyeHeight;
        sit_state = false;
        abi.duck_time_ms = 0.0f;
        ++finish_stand_up_calls;
    }

    // Simulates CreatureBody::Move timer tick before UpdateCrouch.
    void AdvanceFrameTimer(float delta_ms) noexcept {
        if (abi.duck_time_ms > 0.0f) {
            abi.duck_time_ms = std::max(0.0f, abi.duck_time_ms - delta_ms);
        }
    }

    void __thiscall OrigVanillaUpdateCrouch() {
        // 0x691670b4..0x691670cb: dead or noclip -> force stand up unconditionally.
        if (owner_dead || abi.move_mode == bw::kCreatureMoveModeNoclip) {
            if ((abi.move_flags & bw::kCreatureMoveFlagCrouched) != 0u) {
                FinishStandUp();
            }
            return;
        }

        const bool is_crouched = (abi.move_flags & bw::kCreatureMoveFlagCrouched) != 0u;
        if (is_crouched) {
            constexpr float kCrouchSpeedScale = 0.33333334f;
            abi.forward_move *= kCrouchSpeedScale;
            abi.strafe_move *= kCrouchSpeedScale;
            abi.up_move *= kCrouchSpeedScale;
        }

        const bool crouch_held = (abi.buttons & bw::kGameInputButtonCrouch) != 0u;
        if (!crouch_held && abi.is_ducking == 0u && !is_crouched) {
            return;
        }

        if (crouch_held) {
            if ((abi.buttons_pressed & bw::kGameInputButtonCrouch) != 0u && !is_crouched) {
                abi.duck_time_ms = bw::kCreatureDuckTimeInitialMs;
                abi.is_ducking = 1u;
            }
            const float elapsed_sec =
                std::min(bw::kCreatureDuckTimeInitialMs - abi.duck_time_ms,
                         bw::kCreatureDuckTimeInitialMs) *
                0.001f;
            if (abi.is_ducking == 0u) {
                return;
            }
            if (elapsed_sec <= kCrouchDurationSec && abi.on_ground != 0u && !is_crouched) {
                const float frac = std::clamp(elapsed_sec / kCrouchDurationSec, 0.0f, 1.0f);
                abi.eye_height = kStandingEyeHeight - frac * (kStandingEyeHeight - kCrouchEyeHeight);
                return;
            }
            FinishCrouch();
            return;
        }

        // --- Stand-up branch (0x691671cb) ---
        if ((abi.buttons_released & bw::kGameInputButtonCrouch) != 0u && is_crouched) {
            abi.duck_time_ms = bw::kCreatureDuckTimeInitialMs;
            abi.is_ducking = 1u;
        }
        const float elapsed_sec =
            std::min(bw::kCreatureDuckTimeInitialMs - abi.duck_time_ms,
                     bw::kCreatureDuckTimeInitialMs) *
            0.001f;

        // 0x69167217: ph::DPersonBody::CanStandUp()
        ++can_stand_up_calls;
        if (!can_stand_up) {
            abi.duck_time_ms = bw::kCreatureDuckTimeInitialMs;
            return;
        }

        // 0x69167221..0x69167233: vanilla stuck-crouch bug when both flags are 0!
        if (abi.is_ducking == 0u && abi.is_ducked == 0u) {
            return;
        }

        if (elapsed_sec <= kUncrouchDurationSec && abi.on_ground != 0u) {
            const float frac = std::clamp(elapsed_sec / kUncrouchDurationSec, 0.0f, 1.0f);
            abi.eye_height = kCrouchEyeHeight + frac * (kStandingEyeHeight - kCrouchEyeHeight);
            ++interpolate_up_calls;
            return;
        }

        FinishStandUp();
    }
};

static_assert(offsetof(FakeCreatureBody, abi) == 0u);

struct UpdateCrouchDetourHarness {
    bw::CrouchFixHookState hook_state{};
    FakeCreatureBody body{};

    void Init(bool active) {
        bw::ResetCrouchFixHookState(hook_state);
        std::memset(&body.abi, 0, sizeof(body.abi));
        body.owner_dead = false;
        body.can_stand_up = true;
        body.sit_state = false;
        body.can_stand_up_calls = 0;
        body.finish_crouch_calls = 0;
        body.finish_stand_up_calls = 0;
        body.interpolate_up_calls = 0;
        body.abi.on_ground = 1u;
        body.abi.eye_height = FakeCreatureBody::kStandingEyeHeight;

        auto pmf = &FakeCreatureBody::OrigVanillaUpdateCrouch;
        static_assert(sizeof(pmf) == sizeof(bw::CreatureBodyUpdateCrouchFn));
        bw::CreatureBodyUpdateCrouchFn fn = nullptr;
        std::memcpy(&fn, &pmf, sizeof(fn));

        hook_state.orig_update_crouch.store(fn, std::memory_order_release);
        hook_state.active.store(active, std::memory_order_release);
    }

    void RunUpdate() { bw::RunCreatureUpdateCrouchDetour(hook_state, &body.abi); }
};

// Reads raw PE32 image bytes, preferred ImageBase, section table, and all
// IMAGE_REL_BASED_HIGHLOW relocation RVAs.
struct Pe32SectionInfo {
    uint32_t rva = 0u;
    uint32_t span = 0u;
    uint32_t raw_ptr = 0u;
};

bool Pe32VaToFileOffset(uint32_t va,
                        uint32_t image_base,
                        const std::vector<Pe32SectionInfo>& sections,
                        size_t file_size,
                        size_t& out_offset) noexcept {
    if (va < image_base) {
        return false;
    }
    const uint32_t rva = va - image_base;
    for (const auto& sec : sections) {
        if (rva >= sec.rva && rva < sec.rva + sec.span) {
            const size_t off = static_cast<size_t>(sec.raw_ptr) + static_cast<size_t>(rva - sec.rva);
            if (off < file_size) {
                out_offset = off;
                return true;
            }
            return false;
        }
    }
    return false;
}

bool ReadPe32FileAndRelocs(const std::filesystem::path& pe_path,
                           std::vector<uint8_t>& out_file_bytes,
                           uint32_t& out_image_base,
                           std::vector<Pe32SectionInfo>& out_sections,
                           std::vector<uint32_t>& out_reloc_rvas) {
    out_file_bytes.clear();
    out_sections.clear();
    out_reloc_rvas.clear();
    out_image_base = 0u;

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

    const size_t sec_off =
        nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    const size_t num_sec = nt.FileHeader.NumberOfSections;
    if (sec_off + num_sec * sizeof(IMAGE_SECTION_HEADER) > out_file_bytes.size()) {
        return false;
    }

    out_sections.reserve(num_sec);
    for (size_t i = 0u; i < num_sec; ++i) {
        IMAGE_SECTION_HEADER sec{};
        std::memcpy(&sec,
                    out_file_bytes.data() + sec_off + i * sizeof(IMAGE_SECTION_HEADER),
                    sizeof(sec));
        out_sections.push_back(
            {sec.VirtualAddress, std::max(sec.Misc.VirtualSize, sec.SizeOfRawData), sec.PointerToRawData});
    }

    const IMAGE_DATA_DIRECTORY reloc_dir =
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (reloc_dir.VirtualAddress == 0u || reloc_dir.Size == 0u) {
        return true;
    }

    size_t reloc_file_off = 0u;
    if (!Pe32VaToFileOffset(out_image_base + reloc_dir.VirtualAddress,
                            out_image_base,
                            out_sections,
                            out_file_bytes.size(),
                            reloc_file_off)) {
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

void VerifyCrouchDepotSignatures(const char* depot_label,
                                 const std::filesystem::path& bin_dir,
                                 bool is_en) {
    struct CachedPe {
        std::vector<uint8_t> bytes;
        uint32_t image_base = 0u;
        std::vector<Pe32SectionInfo> sections;
        std::vector<uint32_t> reloc_rvas;
    };
    std::map<std::string, CachedPe> pe_cache;

    for (const auto& sig : bw::kStage2CrouchFixSignatures) {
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
                                                cached.sections,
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
        std::snprintf(detail,
                      sizeof(detail),
                      "%s %s (%s): hits=%zu expected=0x%08X",
                      depot_label,
                      sig.name,
                      sig.module_name,
                      scan.matches.size(),
                      expected_va);
        BW_EXPECT_MSG(scan.matches.size() == 1u, detail);

        if (scan.matches.size() == 1u) {
            char va_detail[256]{};
            std::snprintf(va_detail,
                          sizeof(va_detail),
                          "%s %s: got VA 0x%08X, expected 0x%08X",
                          depot_label,
                          sig.name,
                          scan.matches[0].preferred_va,
                          expected_va);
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
                        reloc_msg,
                        sizeof(reloc_msg),
                        "%s %s: unmasked PE relocation byte at pattern index %zu (RVA 0x%08X)",
                        depot_label,
                        sig.name,
                        pat_idx,
                        r);
                    BW_EXPECT_MSG(pat->mask[pat_idx] == 0u, reloc_msg);
                }
            }
        }
    }

    // Independently verify TMShooter.dll's on-disk key name table (EN 0x692c4050 / RU 0x692c3ff0)
    // confirms exact modifier virtual key codes (LALT=0x84, LCTRL=0x85, LSHIFT=0x86,
    // RALT=0x87, RCTRL=0x88, RSHIFT=0x89) in both depots.
    auto shooter_it = pe_cache.find("TMShooter.dll");
    if (shooter_it != pe_cache.end()) {
        const auto& pe = shooter_it->second;
        const uint32_t key_table_va = is_en ? 0x692c4050u : 0x692c3ff0u;
        size_t table_off = 0u;
        BW_EXPECT_MSG(Pe32VaToFileOffset(
                          key_table_va, pe.image_base, pe.sections, pe.bytes.size(), table_off),
                      std::string(depot_label) + ": failed to locate TMShooter.dll key name table");
        if (table_off != 0u) {
            std::map<uint32_t, std::string> code_to_name;
            for (size_t i = 0u; i < 64u && table_off + (i + 1u) * 8u <= pe.bytes.size(); ++i) {
                uint32_t name_va = 0u;
                uint32_t key_code = 0u;
                std::memcpy(&name_va, pe.bytes.data() + table_off + i * 8u, sizeof(name_va));
                std::memcpy(&key_code, pe.bytes.data() + table_off + i * 8u + 4u, sizeof(key_code));
                if (key_code < 0x84u || key_code > 0x89u) {
                    continue;
                }
                size_t str_off = 0u;
                if (Pe32VaToFileOffset(
                        name_va, pe.image_base, pe.sections, pe.bytes.size(), str_off)) {
                    size_t end_off = str_off;
                    while (end_off < pe.bytes.size() && pe.bytes[end_off] != 0u &&
                           (end_off - str_off) < 32u) {
                        ++end_off;
                    }
                    code_to_name[key_code] = std::string(
                        reinterpret_cast<const char*>(pe.bytes.data() + str_off),
                        end_off - str_off);
                }
            }
            BW_EXPECT(code_to_name[bw::kEngineKeyLAlt] == "LALT");
            BW_EXPECT(code_to_name[bw::kEngineKeyLCtrl] == "LCTRL");
            BW_EXPECT(code_to_name[bw::kEngineKeyLShift] == "LSHIFT");
            BW_EXPECT(code_to_name[bw::kEngineKeyRAlt] == "RALT");
            BW_EXPECT(code_to_name[bw::kEngineKeyRCtrl] == "RCTRL");
            BW_EXPECT(code_to_name[bw::kEngineKeyRShift] == "RSHIFT");
        }
    }
}

} // namespace

BW_TEST(CreatureBodyCrouchAbiLayoutMatchesEnAndRu) {
    bw::CreatureBodyCrouchAbi body{};
    std::memset(&body, 0, sizeof(body));
    const auto base = reinterpret_cast<uintptr_t>(&body);

    BW_EXPECT(sizeof(bw::CreatureBodyCrouchAbi) == 0x520u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&body.owner) - base == 0x34u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&body.forward_move) - base == 0x38u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&body.strafe_move) - base == 0x3cu);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&body.up_move) - base == 0x40u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&body.buttons) - base == 0x58u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&body.buttons_pressed) - base == 0x5cu);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&body.buttons_released) - base == 0x60u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&body.on_ground) - base == 0x70u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&body.move_mode) - base == 0x4e8u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&body.move_flags) - base == 0x4ecu);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&body.eye_height) - base == 0x4f4u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&body.is_ducking) - base == 0x514u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&body.duck_time_ms) - base == 0x518u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&body.is_ducked) - base == 0x51cu);
}

BW_TEST(CrouchFixModifierKeyCodeMapping) {
    // Independent check against verified TMShooter.dll key name tables (EN 0x692c4050 / RU 0x692c3ff0)
    // and InputDispatcher::OnEvent payload bitmask (0x1=Shift, 0x2=Alt, 0x4=Ctrl).
    BW_EXPECT(bw::kEngineKeyLAlt == 0x84u);
    BW_EXPECT(bw::kEngineKeyLCtrl == 0x85u);
    BW_EXPECT(bw::kEngineKeyLShift == 0x86u);
    BW_EXPECT(bw::kEngineKeyRAlt == 0x87u);
    BW_EXPECT(bw::kEngineKeyRCtrl == 0x88u);
    BW_EXPECT(bw::kEngineKeyRShift == 0x89u);
    BW_EXPECT(bw::kInputPayloadShiftBit == 0x1u);
    BW_EXPECT(bw::kInputPayloadAltBit == 0x2u);
    BW_EXPECT(bw::kInputPayloadCtrlBit == 0x4u);

    uint8_t combined = 0u;
    for (const auto& entry : bw::kTrackedModifierKeys) {
        BW_EXPECT(bw::IsModifierKeyCode(entry.key_code));
        const uint8_t bit = bw::ModifierKeyCodeToMask(entry.key_code);
        BW_EXPECT(bit == entry.mask_bit);
        BW_EXPECT((combined & bit) == 0u); // all 6 modifier bits are distinct
        combined |= bit;
    }
    BW_EXPECT(combined == 0x3Fu);

    BW_EXPECT(!bw::IsModifierKeyCode(0u));
    BW_EXPECT(!bw::IsModifierKeyCode(0x83u));
    BW_EXPECT(!bw::IsModifierKeyCode(0x8au));
    BW_EXPECT(!bw::IsModifierKeyCode(static_cast<uint32_t>('C')));
    BW_EXPECT(bw::ModifierKeyCodeToMask(static_cast<uint32_t>('W')) == 0u);
}

BW_TEST(CrouchFixOverlappingShiftCtrlChordsNeverSwallowRelease) {
    // Independent raw-code / raw-mask verification using actual TMShooter.dll constants:
    //   LSHIFT = 0x86 (payload bit 0x1), LCTRL = 0x85 (payload bit 0x4), LALT = 0x84 (payload bit 0x2).
    // 1. Control check: prove our vanilla simulator reproduces the exact VF-12 swallow bug
    //    when the detour is inactive (active=false): releasing LCTRL (0x85) while LSHIFT (0x86,
    //    payload=0x1) is held swallows -movedown and leaves kActionMoveDown stuck on!
    InputDispatcherDetourHarness h{};
    h.Init(/*active=*/false);
    h.Dispatch(0, 0x85u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x4u))); // LCTRL down (Ctrl)
    h.Dispatch(0, 0x86u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x5u))); // LSHIFT down (Ctrl|Shift)
    h.Dispatch(2, 0x85u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x1u))); // LCTRL up (Shift still held)
    h.Dispatch(2, 0x86u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x0u))); // LSHIFT up
    BW_EXPECT((h.dispatcher.held_actions & FakeInputDispatcher::kActionMoveDown) != 0u);

    // 2. Active fix - Release sequence 1 (raw codes & masks):
    //    Press LCTRL (0x85, 0x4) -> Press LSHIFT (0x86, 0x5) -> Release LCTRL (0x85, 0x1) -> Release LSHIFT (0x86, 0x0).
    h.Init(/*active=*/true);
    h.Dispatch(0, 0x85u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x4u)));
    h.Dispatch(0, 0x86u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x5u)));
    BW_EXPECT(h.dispatcher.held_actions ==
              (FakeInputDispatcher::kActionMoveDown | FakeInputDispatcher::kActionRunWalk));
    h.Dispatch(2, 0x85u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x1u)));
    BW_EXPECT(h.dispatcher.held_actions == FakeInputDispatcher::kActionRunWalk);
    h.Dispatch(2, 0x86u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x0u)));
    BW_EXPECT(h.dispatcher.held_actions == 0u);
    BW_EXPECT(h.hook_state.held_modifiers.load(std::memory_order_acquire) == 0u);
    BW_EXPECT(h.dispatcher.executed_commands ==
              std::vector<std::string>({"+movedown", "+runwalk", "-movedown", "-runwalk"}));

    // 3. Active fix - Release sequence 2 (raw codes & masks):
    //    Press LCTRL (0x85, 0x4) -> Press LSHIFT (0x86, 0x5) -> Release LSHIFT (0x86, 0x4) -> Release LCTRL (0x85, 0x0).
    h.Init(/*active=*/true);
    h.Dispatch(0, 0x85u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x4u)));
    h.Dispatch(0, 0x86u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x5u)));
    h.Dispatch(2, 0x86u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x4u)));
    BW_EXPECT(h.dispatcher.held_actions == FakeInputDispatcher::kActionMoveDown);
    h.Dispatch(2, 0x85u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x0u)));
    BW_EXPECT(h.dispatcher.held_actions == 0u);
    BW_EXPECT(h.hook_state.held_modifiers.load(std::memory_order_acquire) == 0u);
    BW_EXPECT(h.dispatcher.executed_commands ==
              std::vector<std::string>({"+movedown", "+runwalk", "-runwalk", "-movedown"}));

    // 4. Active fix - Shift-first press, Shift-first release:
    //    Press LSHIFT (0x86, 0x1) -> Press LCTRL (0x85, 0x5) -> Release LSHIFT (0x86, 0x4) -> Release LCTRL (0x85, 0x0).
    h.Init(/*active=*/true);
    h.Dispatch(0, 0x86u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x1u)));
    h.Dispatch(0, 0x85u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x5u)));
    BW_EXPECT(h.dispatcher.held_actions ==
              (FakeInputDispatcher::kActionMoveDown | FakeInputDispatcher::kActionRunWalk));
    h.Dispatch(2, 0x86u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x4u)));
    BW_EXPECT(h.dispatcher.held_actions == FakeInputDispatcher::kActionMoveDown);
    h.Dispatch(2, 0x85u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x0u)));
    BW_EXPECT(h.dispatcher.held_actions == 0u);
    BW_EXPECT(h.dispatcher.executed_commands ==
              std::vector<std::string>({"+runwalk", "+movedown", "-runwalk", "-movedown"}));

    // 5. Active fix - Shift-first press, Ctrl-first release:
    //    Press LSHIFT (0x86, 0x1) -> Press LCTRL (0x85, 0x5) -> Release LCTRL (0x85, 0x1) -> Release LSHIFT (0x86, 0x0).
    h.Init(/*active=*/true);
    h.Dispatch(0, 0x86u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x1u)));
    h.Dispatch(0, 0x85u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x5u)));
    h.Dispatch(2, 0x85u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x1u)));
    BW_EXPECT(h.dispatcher.held_actions == FakeInputDispatcher::kActionRunWalk);
    h.Dispatch(2, 0x86u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x0u)));
    BW_EXPECT(h.dispatcher.held_actions == 0u);
    BW_EXPECT(h.dispatcher.executed_commands ==
              std::vector<std::string>({"+runwalk", "+movedown", "-movedown", "-runwalk"}));

    // 6. Unbound LALT (0x84, payload bit 0x2) overlapping with LCTRL (0x85) never swallows -movedown.
    h.Init(/*active=*/true);
    h.Dispatch(0, 0x85u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x4u))); // LCTRL down
    h.Dispatch(0, 0x84u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x6u))); // LALT down (Ctrl|Alt)
    h.Dispatch(2, 0x85u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x2u))); // LCTRL up (Alt held)
    h.Dispatch(2, 0x84u, reinterpret_cast<void*>(static_cast<uintptr_t>(0x0u))); // LALT up
    BW_EXPECT(h.dispatcher.held_actions == 0u);
    BW_EXPECT(h.dispatcher.executed_commands == std::vector<std::string>({"+movedown", "-movedown"}));

    // 7. RSHIFT (0x89) + RCTRL (0x88) + KEY_REPEAT & un-tracked KEY_UP still sanitize cleanly.
    h.Init(/*active=*/true);
    h.Dispatch(bw::kCrouchInputEventKeyDown, 0x89u, MakeModifierPayload(false, true));
    h.Dispatch(bw::kCrouchInputEventKeyRepeat, 0x89u, MakeModifierPayload(true, true, true));
    h.Dispatch(bw::kCrouchInputEventKeyUp, 0x85u, MakeModifierPayload(false, true));
    h.Dispatch(bw::kCrouchInputEventKeyUp, 0x89u, MakeModifierPayload(true, false));
    BW_EXPECT(h.dispatcher.held_actions == 0u);
    BW_EXPECT(h.hook_state.held_modifiers.load(std::memory_order_acquire) == 0u);
    BW_EXPECT(h.dispatcher.executed_commands ==
              std::vector<std::string>({"+runwalk", "+runwalk", "-movedown", "-runwalk"}));
}

BW_TEST(CrouchFixFocusLostFlushesModifiersAndPreservesVf11JoystickAndMousePayloads) {
    InputDispatcherDetourHarness h{};
    h.Init(/*active=*/true);

    // Hold LSHIFT, LCTRL, and LALT (e.g. player Alt+Tabs while sprinting and crouching).
    h.Dispatch(bw::kCrouchInputEventKeyDown, bw::kEngineKeyLShift, MakeModifierPayload(false, true));
    h.Dispatch(bw::kCrouchInputEventKeyDown, bw::kEngineKeyLCtrl, MakeModifierPayload(true, true));
    h.Dispatch(
        bw::kCrouchInputEventKeyDown, bw::kEngineKeyLAlt, MakeModifierPayload(true, true, true));
    BW_EXPECT(h.dispatcher.held_actions ==
              (FakeInputDispatcher::kActionRunWalk | FakeInputDispatcher::kActionMoveDown));
    BW_EXPECT(h.hook_state.held_modifiers.load(std::memory_order_acquire) ==
              (bw::kModifierMaskLShift | bw::kModifierMaskLCtrl | bw::kModifierMaskLAlt));

    // Focus lost (eventType == 10): must synthesize unmodified KEY_UP for every held modifier
    // BEFORE forwarding eventType == 10 to vanilla InputDispatcher::OnEvent.
    h.dispatcher.calls.clear();
    h.dispatcher.executed_commands.clear();
    h.Dispatch(bw::kCrouchInputEventFocusReset, 0u, nullptr);

    BW_EXPECT(h.hook_state.held_modifiers.load(std::memory_order_acquire) == 0u);
    BW_EXPECT(h.dispatcher.held_actions == 0u);
    BW_EXPECT(h.dispatcher.focus_reset_calls == 1);
    BW_EXPECT(h.dispatcher.calls.size() == 4u);
    if (h.dispatcher.calls.size() == 4u) {
        BW_EXPECT(h.dispatcher.calls[0].event_type == bw::kCrouchInputEventKeyUp);
        BW_EXPECT(h.dispatcher.calls[0].key_code == bw::kEngineKeyLShift);
        BW_EXPECT(h.dispatcher.calls[0].payload == nullptr);
        BW_EXPECT(h.dispatcher.calls[1].event_type == bw::kCrouchInputEventKeyUp);
        BW_EXPECT(h.dispatcher.calls[1].key_code == bw::kEngineKeyLCtrl);
        BW_EXPECT(h.dispatcher.calls[1].payload == nullptr);
        BW_EXPECT(h.dispatcher.calls[2].event_type == bw::kCrouchInputEventKeyUp);
        BW_EXPECT(h.dispatcher.calls[2].key_code == bw::kEngineKeyLAlt);
        BW_EXPECT(h.dispatcher.calls[2].payload == nullptr);
        BW_EXPECT(h.dispatcher.calls[3].event_type == bw::kCrouchInputEventFocusReset);
        BW_EXPECT(h.dispatcher.calls[3].key_code == 0u);
    }
    BW_EXPECT(h.dispatcher.executed_commands == std::vector<std::string>({"-runwalk", "-movedown"}));

    // Focus regained (second eventType == 10): zero held modifiers -> zero spurious KEY_UP calls.
    h.dispatcher.calls.clear();
    h.dispatcher.executed_commands.clear();
    h.Dispatch(bw::kCrouchInputEventFocusReset, 1u, nullptr);
    BW_EXPECT(h.dispatcher.calls.size() == 1u);
    BW_EXPECT(h.dispatcher.calls[0].event_type == bw::kCrouchInputEventFocusReset);
    BW_EXPECT(h.dispatcher.executed_commands.empty());

    // VF-11 already-normalized joystick payload (eventType == 9) MUST pass through verbatim.
    std::array<float, 5> vf11_joystick = {0.7071f, -0.7071f, 0.4f, -0.25f, 0.0f};
    h.Dispatch(bw::kCrouchInputEventJoystickMove, 0u, vf11_joystick.data());
    BW_EXPECT(h.dispatcher.last_joystick_payload_ptr == vf11_joystick.data());
    for (size_t i = 0u; i < 5u; ++i) {
        BW_EXPECT(std::fabs(h.dispatcher.last_joystick_payload[i] - vf11_joystick[i]) < 1e-6f);
    }

    // Mouse delta (eventType == 8) and non-modifier keys ('C' with Shift bit) pass untouched.
    std::array<float, 2> mouse_delta = {12.5f, -6.25f};
    h.Dispatch(bw::kCrouchInputEventMouseDelta, 0u, mouse_delta.data());
    BW_EXPECT(std::fabs(h.dispatcher.last_mouse_delta[0] - 12.5f) < 1e-6f);
    BW_EXPECT(std::fabs(h.dispatcher.last_mouse_delta[1] + 6.25f) < 1e-6f);

    h.dispatcher.calls.clear();
    void* shift_payload = MakeModifierPayload(false, true);
    h.Dispatch(bw::kCrouchInputEventKeyDown, static_cast<uint32_t>('C'), shift_payload);
    h.Dispatch(bw::kCrouchInputEventKeyUp, static_cast<uint32_t>('C'), shift_payload);
    BW_EXPECT(h.dispatcher.calls.size() == 2u);
    if (h.dispatcher.calls.size() == 2u) {
        BW_EXPECT(h.dispatcher.calls[0].payload == shift_payload);
        BW_EXPECT(h.dispatcher.calls[1].payload == shift_payload);
    }
    BW_EXPECT(h.dispatcher.held_actions == 0u);
}

BW_TEST(CreatureBodyStuckCrouchRecoveryWhenDuckingAndDuckedAreZero) {
    // 1. Control check: prove vanilla UpdateCrouch (active=false) stays permanently stuck crouched
    //    when crouch is NOT held (+0x58 & 0x8000 == 0), body is crouched (+0x4ec & 1 != 0),
    //    buttons_released (+0x60) missed the edge, and both m_bDucking (+0x514) and m_bDucked
    //    (+0x51c) are 0!
    UpdateCrouchDetourHarness h{};
    h.Init(/*active=*/false);
    h.body.abi.buttons = 0u;
    h.body.abi.buttons_released = 0u;
    h.body.abi.move_flags = bw::kCreatureMoveFlagCrouched;
    h.body.abi.is_ducking = 0u;
    h.body.abi.is_ducked = 0u;
    h.body.abi.duck_time_ms = 0.0f;
    h.body.sit_state = true;
    h.body.can_stand_up = true;

    for (int i = 0; i < 10; ++i) {
        h.body.AdvanceFrameTimer(50.0f);
        h.RunUpdate();
    }
    BW_EXPECT((h.body.abi.move_flags & bw::kCreatureMoveFlagCrouched) != 0u);
    BW_EXPECT(h.body.finish_stand_up_calls == 0);

    // 2. Active fix: recovers cleanly from m_bDucking == 0 && m_bDucked == 0!
    h.Init(/*active=*/true);
    h.body.abi.buttons = 0u;
    h.body.abi.buttons_released = 0u;
    h.body.abi.move_flags = bw::kCreatureMoveFlagCrouched;
    h.body.abi.is_ducking = 0u;
    h.body.abi.is_ducked = 0u;
    h.body.abi.duck_time_ms = 0.0f;
    h.body.abi.eye_height = FakeCreatureBody::kCrouchEyeHeight;
    h.body.sit_state = true;
    h.body.can_stand_up = true;

    // Frame 1: detour synthesizes +0x60 |= 0x8000 -> vanilla starts uncrouch transition.
    h.RunUpdate();
    BW_EXPECT((h.body.abi.buttons_released & bw::kGameInputButtonCrouch) != 0u);
    BW_EXPECT(h.body.abi.is_ducking == 1u);
    BW_EXPECT(h.body.abi.duck_time_ms == bw::kCreatureDuckTimeInitialMs);
    BW_EXPECT(h.body.interpolate_up_calls == 1);
    BW_EXPECT(h.body.finish_stand_up_calls == 0);

    // Subsequent frames: engine clears per-frame buttons_released, Move() decrements duck_time_ms.
    // Because is_ducking == 1, our hook MUST NOT re-synthesize +0x60 or reset duck_time_ms.
    h.body.abi.buttons_released = 0u;
    h.body.AdvanceFrameTimer(100.0f); // duck_time_ms = 900 -> elapsed = 0.1s <= 0.2s
    h.RunUpdate();
    BW_EXPECT((h.body.abi.buttons_released & bw::kGameInputButtonCrouch) == 0u);
    BW_EXPECT(h.body.abi.is_ducking == 1u);
    BW_EXPECT(h.body.abi.duck_time_ms == 900.0f);
    BW_EXPECT(h.body.finish_stand_up_calls == 0);

    // Final frame: elapsed > 0.2s -> vanilla executes FinishStandUp()!
    h.body.abi.buttons_released = 0u;
    h.body.AdvanceFrameTimer(150.0f); // duck_time_ms = 750 -> elapsed = 0.25s > 0.2s
    h.RunUpdate();
    BW_EXPECT((h.body.abi.move_flags & bw::kCreatureMoveFlagCrouched) == 0u);
    BW_EXPECT(h.body.abi.is_ducking == 0u);
    BW_EXPECT(h.body.abi.is_ducked == 0u);
    BW_EXPECT(!h.body.sit_state);
    BW_EXPECT(h.body.finish_stand_up_calls == 1);

    // 3. Recovery also works smoothly when m_bDucked == 1 && m_bDucking == 0 with missed edge.
    h.Init(/*active=*/true);
    h.body.abi.buttons = 0u;
    h.body.abi.buttons_released = 0u;
    h.body.abi.move_flags = bw::kCreatureMoveFlagCrouched;
    h.body.abi.is_ducking = 0u;
    h.body.abi.is_ducked = 1u;
    h.body.abi.duck_time_ms = 0.0f;
    h.body.sit_state = true;
    h.body.can_stand_up = true;

    h.RunUpdate();
    BW_EXPECT(h.body.abi.is_ducking == 1u);
    BW_EXPECT(h.body.finish_stand_up_calls == 0);
    h.body.abi.buttons_released = 0u;
    h.body.AdvanceFrameTimer(250.0f);
    h.RunUpdate();
    BW_EXPECT((h.body.abi.move_flags & bw::kCreatureMoveFlagCrouched) == 0u);
    BW_EXPECT(h.body.abi.is_ducked == 0u);
    BW_EXPECT(h.body.finish_stand_up_calls == 1);

    // 4. Stale is_ducked == 1 while already standing and not ducking is cleaned up cleanly.
    bw::CreatureBodyCrouchAbi stale{};
    std::memset(&stale, 0, sizeof(stale));
    stale.buttons = 0u;
    stale.move_flags = 0u;
    stale.is_ducking = 0u;
    stale.is_ducked = 1u;
    BW_EXPECT(!bw::PrepareCreatureCrouchRecovery(stale));
    BW_EXPECT(stale.is_ducked == 0u);
    BW_EXPECT(stale.buttons_released == 0u);
}

BW_TEST(CreatureBodyLowCeilingHeadroomRetryRespectsCanStandUp) {
    UpdateCrouchDetourHarness h{};
    h.Init(/*active=*/true);

    // Start crouched under a low ceiling with missed release edge (buttons_released == 0).
    h.body.abi.buttons = 0u;
    h.body.abi.buttons_released = 0u;
    h.body.abi.move_flags = bw::kCreatureMoveFlagCrouched;
    h.body.abi.is_ducking = 0u;
    h.body.abi.is_ducked = 0u;
    h.body.abi.duck_time_ms = 0.0f;
    h.body.sit_state = true;
    h.body.can_stand_up = false; // low ceiling overhead!

    // Multiple frames under low ceiling: MUST stay crouched and keep checking CanStandUp().
    for (int frame = 0; frame < 6; ++frame) {
        h.body.abi.buttons_released = 0u;
        h.body.AdvanceFrameTimer(50.0f);
        h.RunUpdate();
        BW_EXPECT((h.body.abi.move_flags & bw::kCreatureMoveFlagCrouched) != 0u);
        BW_EXPECT(h.body.sit_state);
        BW_EXPECT(h.body.finish_stand_up_calls == 0);
        BW_EXPECT(h.body.abi.is_ducking == 1u);
        BW_EXPECT(h.body.abi.duck_time_ms == bw::kCreatureDuckTimeInitialMs);
    }
    BW_EXPECT(h.body.can_stand_up_calls == 6);

    // Player walks out from under the low ceiling -> CanStandUp() now returns true!
    h.body.can_stand_up = true;
    for (int frame = 0; frame < 6; ++frame) {
        h.body.abi.buttons_released = 0u;
        h.body.AdvanceFrameTimer(60.0f);
        h.RunUpdate();
    }
    BW_EXPECT((h.body.abi.move_flags & bw::kCreatureMoveFlagCrouched) == 0u);
    BW_EXPECT(h.body.abi.is_ducking == 0u);
    BW_EXPECT(h.body.abi.is_ducked == 0u);
    BW_EXPECT(!h.body.sit_state);
    BW_EXPECT(h.body.finish_stand_up_calls == 1);

    // Edge case: even if is_ducking & is_ducked were cleared to 0 while still blocked under a
    // low ceiling, once headroom clears the player STILL retries CanStandUp() and stands up!
    h.Init(/*active=*/true);
    h.body.abi.buttons = 0u;
    h.body.abi.move_flags = bw::kCreatureMoveFlagCrouched;
    h.body.abi.is_ducking = 0u;
    h.body.abi.is_ducked = 0u;
    h.body.sit_state = true;
    h.body.can_stand_up = false;

    h.RunUpdate();
    BW_EXPECT((h.body.abi.move_flags & bw::kCreatureMoveFlagCrouched) != 0u);
    BW_EXPECT(h.body.finish_stand_up_calls == 0);

    // Simulate external clear of m_bDucking while still under low ceiling.
    h.body.abi.is_ducking = 0u;
    h.body.abi.is_ducked = 0u;
    h.body.abi.buttons_released = 0u;
    h.body.can_stand_up = true;
    h.RunUpdate(); // re-synthesizes +0x60 |= 0x8000 and starts stand-up
    BW_EXPECT(h.body.abi.is_ducking == 1u);
    h.body.abi.buttons_released = 0u;
    h.body.AdvanceFrameTimer(250.0f);
    h.RunUpdate();
    BW_EXPECT((h.body.abi.move_flags & bw::kCreatureMoveFlagCrouched) == 0u);
    BW_EXPECT(h.body.finish_stand_up_calls == 1);

    // Active crouch hold, noclip, and dead owner are never disrupted by recovery logic.
    bw::CreatureBodyCrouchAbi held{};
    std::memset(&held, 0, sizeof(held));
    held.buttons = bw::kGameInputButtonCrouch;
    held.move_flags = bw::kCreatureMoveFlagCrouched;
    BW_EXPECT(!bw::PrepareCreatureCrouchRecovery(held));
    BW_EXPECT(held.buttons_released == 0u);

    bw::CreatureBodyCrouchAbi noclip{};
    std::memset(&noclip, 0, sizeof(noclip));
    noclip.move_mode = bw::kCreatureMoveModeNoclip;
    noclip.move_flags = bw::kCreatureMoveFlagCrouched;
    BW_EXPECT(!bw::PrepareCreatureCrouchRecovery(noclip));
    BW_EXPECT(noclip.buttons_released == 0u);
}

BW_TEST(CrouchFixSignaturesVerifySteamEnAndRuDepots) {
    BW_EXPECT(bw::kStage2CrouchFixSignatures.size() == 2u);

    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");
    if (en_bin.empty() && ru_bin.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping live depot scan)\n");
        return;
    }

    if (!en_bin.empty()) {
        std::printf("    Scanning Steam EN Bin for VF-12 signatures: %s\n", en_bin.c_str());
        VerifyCrouchDepotSignatures("EN", en_bin, true);
    }
    if (!ru_bin.empty()) {
        std::printf("    Scanning Steam RU Bin for VF-12 signatures: %s\n", ru_bin.c_str());
        VerifyCrouchDepotSignatures("RU", ru_bin, false);
    }
}

BW_TEST(CrouchFixRegistersOnShooterAndShutsDownCleanly) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(bw::RegisterCrouchFixPatch(hooks));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsInitialized());
    BW_EXPECT(!hooks.HasRequiredPatchFailed());
    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
}
