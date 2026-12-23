#include "test_harness.h"

#include "common/bw_aob.h"
#include "common/bw_signatures.h"
#include "hook/patch_ai_los.h"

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
#include <limits>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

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

// ---------------------------------------------------------------------------
// Fake TMKernel.dll TestTracer::TraceShotPropability + LogMissingPhysMaterial
// ---------------------------------------------------------------------------

struct FakeEntityControlBlock {
    void* entity = nullptr;
    int32_t ref_count = 0;
};

struct FakeTraceHit {
    bool has_phys_material = true;
    float attenuation = 0.0f; // 0.0 = fully transparent, 1.0 = fully opaque
};

struct FakeKernelTracer {
    bw::AiLosKernelHookState* hook_state = nullptr;
    std::vector<FakeTraceHit> hits;
    bool trigger_nested_missing_material = false;
    bool throw_mid_trace = false;

    int trace_calls = 0;
    int log_calls = 0;
    uint32_t last_ignore_handle = 0u;
    uint32_t last_target_handle = 0u;
    int32_t last_bullet_type = 0;
    const void* last_start = nullptr;
    const void* last_end = nullptr;

    static FakeKernelTracer* s_active_instance;

    static void __cdecl OrigLogMissingPhysMaterial(const void* /*hit_payload*/,
                                                   const void* /*msg_tmstring*/) {
        if (s_active_instance != nullptr) {
            ++s_active_instance->log_calls;
        }
    }

    static void ConsumeObjectRefHandle(uint32_t handle) noexcept {
        if (handle == 0u) {
            return;
        }
        auto* cb = reinterpret_cast<FakeEntityControlBlock*>(static_cast<uintptr_t>(handle));
        --cb->ref_count;
    }

    // Faithful Win32 x86 __thiscall simulation of TMKernel.dll TestTracer::TraceShotPropability
    // overload 1: consumes BOTH 4-byte ObjectReference handles by decrementing refCount once,
    // logs missing PHMaterial without reducing prob (reproducing the vanilla bug), and returns
    // prob in ST(0).
    float __thiscall OrigTraceShotPropability(const void* start_vec3,
                                              const void* end_vec3,
                                              uint32_t ignore_ent_ref,
                                              uint32_t target_ent_ref,
                                              int32_t bullet_type) {
        ++trace_calls;
        last_start = start_vec3;
        last_end = end_vec3;
        last_ignore_handle = ignore_ent_ref;
        last_target_handle = target_ent_ref;
        last_bullet_type = bullet_type;

        float prob = 1.0f;
        try {
            if (trigger_nested_missing_material && hook_state != nullptr) {
                trigger_nested_missing_material = false;
                FakeKernelTracer inner{};
                inner.hook_state = hook_state;
                inner.hits = {{/*has_phys_material=*/false, 0.0f}};
                const float inner_prob = bw::RunTraceShotPropabilityDetour(
                    *hook_state, &inner, start_vec3, end_vec3, 0u, 0u, bullet_type);
                (void)inner_prob;
            }

            for (const auto& hit : hits) {
                if (!hit.has_phys_material) {
                    // Vanilla bug: calls LogMissingPhysMaterial and leaves prob unchanged!
                    if (hook_state != nullptr) {
                        bw::RunLogMissingPhysMaterialDetour(*hook_state, &hit, "missing_mat");
                    } else {
                        OrigLogMissingPhysMaterial(&hit, "missing_mat");
                    }
                    continue;
                }
                prob *= (1.0f - hit.attenuation);
                if (prob < 0.01f) {
                    prob = 0.0f;
                    break;
                }
            }

            if (throw_mid_trace) {
                throw std::runtime_error("simulated_trace_exception");
            }
        } catch (...) {
            ConsumeObjectRefHandle(ignore_ent_ref);
            ConsumeObjectRefHandle(target_ent_ref);
            throw;
        }

        ConsumeObjectRefHandle(ignore_ent_ref);
        ConsumeObjectRefHandle(target_ent_ref);
        return prob;
    }
};

FakeKernelTracer* FakeKernelTracer::s_active_instance = nullptr;

struct KernelLosDetourHarness {
    bw::AiLosKernelHookState state{};
    FakeKernelTracer tracer{};

    void Init(bool active) {
        bw::ResetAiLosKernelHookState(state);
        tracer = {};
        tracer.hook_state = &state;
        FakeKernelTracer::s_active_instance = &tracer;

        auto pmf = &FakeKernelTracer::OrigTraceShotPropability;
        static_assert(sizeof(pmf) == sizeof(bw::TraceShotPropabilityFn));
        bw::TraceShotPropabilityFn trace_fn = nullptr;
        std::memcpy(&trace_fn, &pmf, sizeof(trace_fn));

        state.orig_trace_shot_propability.store(trace_fn, std::memory_order_release);
        state.orig_log_missing_phys_material.store(
            &FakeKernelTracer::OrigLogMissingPhysMaterial, std::memory_order_release);
        state.active.store(active, std::memory_order_release);
    }

    ~KernelLosDetourHarness() {
        if (FakeKernelTracer::s_active_instance == &tracer) {
            FakeKernelTracer::s_active_instance = nullptr;
        }
    }

    float RunTrace(const void* start,
                   const void* end,
                   uint32_t ignore_handle,
                   uint32_t target_handle,
                   int32_t bullet_type) {
        return bw::RunTraceShotPropabilityDetour(
            state, &tracer, start, end, ignore_handle, target_handle, bullet_type);
    }
};

// ---------------------------------------------------------------------------
// Fake TMAI.dll EnemyRelation + IBotObject::Serialize simulator
// ---------------------------------------------------------------------------

struct FakeEnemyRelation {
    bw::EnemyRelationAbi abi{};

    bool simulated_can_shoot = false;
    bool simulated_visible = false;
    bool simulated_detected = false;

    int can_shoot_eval_count = 0;
    int visible_eval_count = 0;
    uint32_t observed_flags_at_can_shoot_entry = 0u;
    uint32_t observed_flags_at_visible_entry = 0u;
    uint32_t observed_next_vis_at_visible_entry = 0u;
    uint32_t observed_next_shot_at_can_shoot_entry = 0u;
    int32_t observed_interval_at_can_shoot_entry = 0;

    // Faithful Win32 x86 __thiscall simulation of TMAI.dll EnemyRelation::UpdateCanShootEnemy
    // (EN 0x10023f90 / RU 0x10023eb0).
    bool __thiscall OrigUpdateCanShootEnemy() {
        observed_flags_at_can_shoot_entry = abi.flags;
        observed_next_shot_at_can_shoot_entry = abi.next_shot_check_time_ms;
        observed_interval_at_can_shoot_entry = abi.shot_check_interval_ms;

        if (abi.next_shot_check_time_ms > abi.cur_time_ms) {
            return ((abi.flags >> 6) & 1u) != 0u;
        }

        abi.next_shot_check_time_ms =
            abi.cur_time_ms + static_cast<uint32_t>(abi.shot_check_interval_ms);
        ++can_shoot_eval_count;

        if (simulated_can_shoot) {
            abi.flags |= bw::kEnemyRelationFlagShotable;
        } else {
            abi.flags &= ~bw::kEnemyRelationFlagShotable;
        }
        return ((abi.flags >> 6) & 1u) != 0u;
    }

    // Faithful Win32 x86 __thiscall simulation of TMAI.dll EnemyRelation::UpdateVisible
    // (EN 0x10024740 / RU 0x10024660).
    bool __thiscall OrigUpdateVisible() {
        observed_flags_at_visible_entry = abi.flags;
        observed_next_vis_at_visible_entry = abi.next_vis_check_time_ms;

        if (abi.next_vis_check_time_ms > abi.cur_time_ms) {
            return (abi.flags & bw::kEnemyRelationFlagVisible) != 0u;
        }

        abi.next_vis_check_time_ms = abi.cur_time_ms + abi.vis_check_interval_ms;
        ++visible_eval_count;

        if (simulated_visible) {
            // Mirrors SetVisible(true) shortening nextShotCheckTimeMs only when cur+100 < next.
            const uint32_t soon = abi.cur_time_ms + 100u;
            if (soon < abi.next_shot_check_time_ms) {
                abi.next_shot_check_time_ms = soon;
            }
            abi.flags |= bw::kEnemyRelationFlagVisible;
            if (simulated_detected) {
                abi.flags |= bw::kEnemyRelationFlagDetected;
            }
        } else {
            abi.flags &= ~bw::kEnemyRelationFlagVisible;
        }
        return (abi.flags & bw::kEnemyRelationFlagVisible) != 0u;
    }
};

static_assert(offsetof(FakeEnemyRelation, abi) == 0u);

struct FakeArchiveOwnershipTracker {
    int32_t live_handle_refcount = 1;
    int serialize_calls = 0;
    int destroy_calls = 0;
    uint8_t last_seen_is_saving = 0xFFu;
    void* last_seen_bot = nullptr;
    void* last_seen_root_chunk = nullptr;
    void* last_seen_cur_chunk = nullptr;
};

struct FakeBotObject {
    uint32_t bot_id = 0u;

    // Faithful Win32 x86 __thiscall simulation of TMAI.dll ai::IBotObject::Serialize
    // (EN 0x10025670 / RU 0x100255d0, ret 0x10): takes 16-byte Archive BY VALUE and
    // destroys its resources + clobbers the stack copy before returning!
    void __thiscall OrigSerialize(bw::AiBotArchiveByValueAbi archive) {
        auto* tracker = reinterpret_cast<FakeArchiveOwnershipTracker*>(archive.file_name_rep);
        if (tracker != nullptr) {
            ++tracker->serialize_calls;
            tracker->last_seen_is_saving = archive.is_saving;
            tracker->last_seen_bot = this;
            tracker->last_seen_root_chunk = archive.root_chunk;
            tracker->last_seen_cur_chunk = archive.cur_chunk;
            // Simulate ~Archive() releasing the refcounted tmstring and clobbering fields.
            --tracker->live_handle_refcount;
            ++tracker->destroy_calls;
        }
        // Aggressively wipe the by-value copy to prove the detour read is_saving BEFORE orig!
        archive.root_chunk = nullptr;
        archive.file_name_rep = nullptr;
        archive.cur_chunk = nullptr;
        archive.is_saving = 0xAAu;
    }
};

struct TmaiLosDetourHarness {
    bw::AiLosTmaiHookState state{};

    void Init(bool active) {
        bw::ResetAiLosTmaiHookState(state);

        auto pmf_shoot = &FakeEnemyRelation::OrigUpdateCanShootEnemy;
        auto pmf_vis = &FakeEnemyRelation::OrigUpdateVisible;
        auto pmf_ser = &FakeBotObject::OrigSerialize;
        static_assert(sizeof(pmf_shoot) == sizeof(bw::EnemyRelationUpdateFn));
        static_assert(sizeof(pmf_vis) == sizeof(bw::EnemyRelationUpdateFn));
        static_assert(sizeof(pmf_ser) == sizeof(bw::BotObjectSerializeFn));

        bw::EnemyRelationUpdateFn shoot_fn = nullptr;
        bw::EnemyRelationUpdateFn vis_fn = nullptr;
        bw::BotObjectSerializeFn ser_fn = nullptr;
        std::memcpy(&shoot_fn, &pmf_shoot, sizeof(shoot_fn));
        std::memcpy(&vis_fn, &pmf_vis, sizeof(vis_fn));
        std::memcpy(&ser_fn, &pmf_ser, sizeof(ser_fn));

        state.orig_update_can_shoot.store(shoot_fn, std::memory_order_release);
        state.orig_update_visible.store(vis_fn, std::memory_order_release);
        state.orig_bot_serialize.store(ser_fn, std::memory_order_release);
        state.active.store(active, std::memory_order_release);
    }

    bool UpdateCanShoot(FakeEnemyRelation& rel) {
        return bw::RunEnemyRelationUpdateCanShootDetour(state, &rel.abi);
    }

    bool UpdateVisible(FakeEnemyRelation& rel) {
        return bw::RunEnemyRelationUpdateVisibleDetour(state, &rel.abi);
    }

    void SerializeBot(FakeBotObject& bot, bw::AiBotArchiveByValueAbi archive) {
        bw::RunBotObjectSerializeDetour(state, &bot, archive);
    }
};

// ---------------------------------------------------------------------------
// PE32 export, AoB & relocation verifier (no LoadLibrary on retail binaries)
// ---------------------------------------------------------------------------

struct Pe32SectionInfo {
    uint32_t rva = 0u;
    uint32_t span = 0u;
    uint32_t raw_ptr = 0u;
    uint32_t raw_size = 0u;
};

struct ParsedPe32 {
    std::vector<uint8_t> bytes;
    uint32_t image_base = 0u;
    uint32_t size_of_headers = 0u;
    std::vector<Pe32SectionInfo> sections;
    std::vector<uint32_t> reloc_rvas;
    std::map<std::string, uint32_t> exports_va;
};

bool Pe32RvaToFileOffset(const ParsedPe32& pe, uint32_t rva, size_t& out_off) noexcept {
    if (rva < pe.size_of_headers && rva < pe.bytes.size()) {
        out_off = rva;
        return true;
    }
    for (const auto& sec : pe.sections) {
        if (rva >= sec.rva && rva < sec.rva + sec.span) {
            const uint32_t delta = rva - sec.rva;
            if (delta < sec.raw_size &&
                static_cast<size_t>(sec.raw_ptr) + delta < pe.bytes.size()) {
                out_off = static_cast<size_t>(sec.raw_ptr) + delta;
                return true;
            }
            return false;
        }
    }
    return false;
}

bool LoadParsedPe32(const std::filesystem::path& pe_path, ParsedPe32& out_pe) {
    out_pe = {};
    std::ifstream in(pe_path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return false;
    }
    const std::streamoff end_pos = in.tellg();
    if (end_pos <= static_cast<std::streamoff>(sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    out_pe.bytes.resize(static_cast<size_t>(end_pos));
    in.seekg(0, std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(out_pe.bytes.data()), end_pos)) {
        return false;
    }

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, out_pe.bytes.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        static_cast<size_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS32) > out_pe.bytes.size()) {
        return false;
    }

    const size_t nt_off = static_cast<size_t>(dos.e_lfanew);
    IMAGE_NT_HEADERS32 nt{};
    std::memcpy(&nt, out_pe.bytes.data() + nt_off, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return false;
    }
    out_pe.image_base = nt.OptionalHeader.ImageBase;
    out_pe.size_of_headers = nt.OptionalHeader.SizeOfHeaders;

    const size_t sec_off =
        nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    const size_t num_sec = nt.FileHeader.NumberOfSections;
    if (sec_off + num_sec * sizeof(IMAGE_SECTION_HEADER) > out_pe.bytes.size()) {
        return false;
    }

    out_pe.sections.reserve(num_sec);
    for (size_t i = 0u; i < num_sec; ++i) {
        IMAGE_SECTION_HEADER sec{};
        std::memcpy(&sec,
                    out_pe.bytes.data() + sec_off + i * sizeof(IMAGE_SECTION_HEADER),
                    sizeof(sec));
        out_pe.sections.push_back(
            {sec.VirtualAddress,
             std::max(sec.Misc.VirtualSize, sec.SizeOfRawData),
             sec.PointerToRawData,
             sec.SizeOfRawData});
    }

    // Parse base relocations (.reloc).
    if (nt.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC) {
        const auto& reloc_dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        size_t reloc_off = 0u;
        if (reloc_dir.VirtualAddress != 0u && reloc_dir.Size != 0u &&
            Pe32RvaToFileOffset(out_pe, reloc_dir.VirtualAddress, reloc_off)) {
            const size_t reloc_end = std::min<size_t>(
                out_pe.bytes.size(), reloc_off + static_cast<size_t>(reloc_dir.Size));
            size_t pos = reloc_off;
            while (pos + sizeof(IMAGE_BASE_RELOCATION) <= reloc_end) {
                IMAGE_BASE_RELOCATION blk{};
                std::memcpy(&blk, out_pe.bytes.data() + pos, sizeof(blk));
                if (blk.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
                    pos + blk.SizeOfBlock > reloc_end) {
                    break;
                }
                const size_t count =
                    (blk.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
                for (size_t k = 0u; k < count; ++k) {
                    uint16_t entry = 0u;
                    std::memcpy(&entry,
                                out_pe.bytes.data() + pos + sizeof(IMAGE_BASE_RELOCATION) +
                                    k * sizeof(uint16_t),
                                sizeof(entry));
                    if ((entry >> 12) == IMAGE_REL_BASED_HIGHLOW) {
                        out_pe.reloc_rvas.push_back(blk.VirtualAddress + (entry & 0x0FFFu));
                    }
                }
                pos += blk.SizeOfBlock;
            }
        }
    }

    // Parse export table.
    if (nt.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
        const auto& exp_dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        size_t exp_off = 0u;
        if (exp_dir.VirtualAddress != 0u &&
            Pe32RvaToFileOffset(out_pe, exp_dir.VirtualAddress, exp_off) &&
            sizeof(IMAGE_EXPORT_DIRECTORY) <= out_pe.bytes.size() - exp_off) {
            IMAGE_EXPORT_DIRECTORY exp{};
            std::memcpy(&exp, out_pe.bytes.data() + exp_off, sizeof(exp));

            size_t names_off = 0u;
            size_t funcs_off = 0u;
            size_t ords_off = 0u;
            if (Pe32RvaToFileOffset(out_pe, exp.AddressOfNames, names_off) &&
                Pe32RvaToFileOffset(out_pe, exp.AddressOfFunctions, funcs_off) &&
                Pe32RvaToFileOffset(out_pe, exp.AddressOfNameOrdinals, ords_off) &&
                exp.NumberOfNames <= (out_pe.bytes.size() - names_off) / sizeof(uint32_t) &&
                exp.NumberOfNames <= (out_pe.bytes.size() - ords_off) / sizeof(uint16_t) &&
                exp.NumberOfFunctions <= (out_pe.bytes.size() - funcs_off) / sizeof(uint32_t)) {
                const auto* name_rvas =
                    reinterpret_cast<const uint32_t*>(out_pe.bytes.data() + names_off);
                const auto* func_rvas =
                    reinterpret_cast<const uint32_t*>(out_pe.bytes.data() + funcs_off);
                const auto* name_ords =
                    reinterpret_cast<const uint16_t*>(out_pe.bytes.data() + ords_off);
                for (uint32_t i = 0u; i < exp.NumberOfNames; ++i) {
                    size_t str_off = 0u;
                    if (!Pe32RvaToFileOffset(out_pe, name_rvas[i], str_off)) {
                        continue;
                    }
                    const char* s = reinterpret_cast<const char*>(out_pe.bytes.data() + str_off);
                    const void* nul = std::memchr(s, '\0', out_pe.bytes.size() - str_off);
                    if (nul == nullptr) {
                        continue;
                    }
                    const uint16_t ord_idx = name_ords[i];
                    if (ord_idx >= exp.NumberOfFunctions) {
                        continue;
                    }
                    std::string sym(s, static_cast<size_t>(static_cast<const char*>(nul) - s));
                    out_pe.exports_va.emplace(std::move(sym),
                                              out_pe.image_base + func_rvas[ord_idx]);
                }
            }
        }
    }

    return true;
}

void VerifyAiLosDepotParity(const char* depot_label,
                            const std::filesystem::path& bin_dir,
                            bool is_en) {
    std::map<std::string, ParsedPe32> pe_cache;
    auto get_pe = [&](const char* dll_name) -> const ParsedPe32* {
        auto it = pe_cache.find(dll_name);
        if (it != pe_cache.end()) {
            return &it->second;
        }
        ParsedPe32 parsed{};
        const bool ok = LoadParsedPe32(bin_dir / dll_name, parsed);
        BW_EXPECT_MSG(ok,
                      std::string(depot_label) + " " + dll_name + ": failed to load PE32 image");
        if (!ok) {
            return nullptr;
        }
        return &pe_cache.emplace(dll_name, std::move(parsed)).first->second;
    };

    // 1. Verify exported C++ symbols & exact VAs on both depots.
    struct ExpectedExport {
        const char* dll;
        const char* symbol;
        uint32_t expected_en_va;
        uint32_t expected_ru_va;
    };
    const std::array<ExpectedExport, 2> expected_exports = {{
        {"TMKernel.dll", bw::kExportTestTracerTraceShotPropability, 0x68008170u, 0x68008200u},
        {"TMAI.dll", bw::kExportBotObjectSerialize, 0x10025670u, 0x100255d0u},
    }};

    for (const auto& exp : expected_exports) {
        const ParsedPe32* pe = get_pe(exp.dll);
        if (pe == nullptr) {
            continue;
        }
        auto it = pe->exports_va.find(exp.symbol);
        BW_EXPECT_MSG(it != pe->exports_va.end(),
                      std::string(depot_label) + " " + exp.dll + ": missing export " + exp.symbol);
        if (it != pe->exports_va.end()) {
            const uint32_t expected_va = is_en ? exp.expected_en_va : exp.expected_ru_va;
            char msg[256]{};
            std::snprintf(msg,
                          sizeof(msg),
                          "%s %s export VA: got 0x%08X expected 0x%08X",
                          depot_label,
                          exp.dll,
                          it->second,
                          expected_va);
            BW_EXPECT_MSG(it->second == expected_va, msg);
        }
    }

    // 2. Verify all 3 AoB signatures match 1:1 with exact VAs and zero unmasked PE relocations.
    for (const auto& sig : bw::kStage2AiLosSignatures) {
        const auto pat = bw::AoBPattern::Parse(sig.pattern);
        BW_EXPECT_MSG(pat.has_value(), std::string(sig.name) + ": pattern failed to parse");
        if (!pat.has_value()) {
            continue;
        }
        const ParsedPe32* pe = get_pe(sig.module_name);
        if (pe == nullptr) {
            continue;
        }

        const bw::PeFileScanResult scan =
            bw::ScanPeFileBytes(pe->bytes.data(), pe->bytes.size(), *pat);
        BW_EXPECT_MSG(scan.ok, std::string(depot_label) + " " + sig.name + ": " + scan.error);
        if (!scan.ok) {
            continue;
        }

        const uint32_t expected_va = is_en ? sig.expected_en_va : sig.expected_ru_va;
        char hit_msg[256]{};
        std::snprintf(hit_msg,
                      sizeof(hit_msg),
                      "%s %s (%s): hits=%zu expected=0x%08X",
                      depot_label,
                      sig.name,
                      sig.module_name,
                      scan.matches.size(),
                      expected_va);
        BW_EXPECT_MSG(scan.matches.size() == 1u, hit_msg);

        if (scan.matches.size() == 1u) {
            char va_msg[256]{};
            std::snprintf(va_msg,
                          sizeof(va_msg),
                          "%s %s: got VA 0x%08X expected 0x%08X",
                          depot_label,
                          sig.name,
                          scan.matches[0].preferred_va,
                          expected_va);
            BW_EXPECT_MSG(scan.matches[0].preferred_va == expected_va, va_msg);

            const uint32_t match_start = scan.matches[0].rva;
            const uint32_t match_end = match_start + static_cast<uint32_t>(pat->Size());
            for (uint32_t reloc_rva : pe->reloc_rvas) {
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
}

} // namespace

BW_TEST(AiLosAbiLayoutsMatchEnAndRu) {
    bw::AiBotArchiveByValueAbi arch{};
    std::memset(&arch, 0, sizeof(arch));
    const auto abase = reinterpret_cast<uintptr_t>(&arch);
    BW_EXPECT(sizeof(bw::AiBotArchiveByValueAbi) == 0x10u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&arch.root_chunk) - abase == 0x00u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&arch.file_name_rep) - abase == 0x04u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&arch.cur_chunk) - abase == 0x08u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&arch.is_saving) - abase == 0x0cu);

    bw::EnemyRelationAbi rel{};
    std::memset(&rel, 0, sizeof(rel));
    const auto rbase = reinterpret_cast<uintptr_t>(&rel);
    BW_EXPECT(sizeof(bw::EnemyRelationAbi) == 0x68u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&rel.vis_check_interval_ms) - rbase == 0x0cu);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&rel.next_vis_check_time_ms) - rbase == 0x10u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&rel.shot_check_interval_ms) - rbase == 0x1cu);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&rel.next_shot_check_time_ms) - rbase == 0x20u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&rel.flags) - rbase == 0x28u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&rel.cur_time_ms) - rbase == 0x2cu);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&rel.self_bot) - rbase == 0x34u);
    BW_EXPECT(reinterpret_cast<uintptr_t>(&rel.target_bot) - rbase == 0x38u);
}

BW_TEST(AiLosTraceShotProbabilityMissingMaterialAndSolidCoverFilter) {
    // 1. Pure probability helper edge cases.
    BW_EXPECT(bw::EvaluateTraceShotProbability(1.0f, true) == 0.0f);
    BW_EXPECT(bw::EvaluateTraceShotProbability(0.95f, true) == 0.0f);
    BW_EXPECT(bw::EvaluateTraceShotProbability(0.0f, false) == 0.0f);
    BW_EXPECT(bw::EvaluateTraceShotProbability(0.01f, false) == 0.0f);
    BW_EXPECT(bw::EvaluateTraceShotProbability(0.499f, false) == 0.0f);
    BW_EXPECT(bw::EvaluateTraceShotProbability(-0.5f, false) == 0.0f);
    BW_EXPECT(bw::EvaluateTraceShotProbability(std::numeric_limits<float>::quiet_NaN(), false) ==
              0.0f);
    BW_EXPECT(bw::EvaluateTraceShotProbability(std::numeric_limits<float>::infinity(), false) ==
              0.0f);
    BW_EXPECT(bw::EvaluateTraceShotProbability(0.5f, false) == 0.5f);
    BW_EXPECT(bw::EvaluateTraceShotProbability(0.75f, false) == 0.75f);
    BW_EXPECT(bw::EvaluateTraceShotProbability(1.0f, false) == 1.0f);

    // 2. Detour integration: verify ObjectReference<Entity> handles pass through untouched
    //    (refCount decremented ONCE by orig, NEVER by detour), missing PHMaterial forces 0.0f,
    //    solid-cover micro-penetration (< 0.5f) forces 0.0f, and transparent glass (>= 0.5f) passes.
    KernelLosDetourHarness h{};
    int dummy_start = 1;
    int dummy_end = 2;
    int dummy_ent_a = 10;
    int dummy_ent_b = 20;

    // 2a. Control check with active == false: vanilla bug returns 1.0f through missing PHMaterial!
    {
        h.Init(/*active=*/false);
        h.tracer.hits = {{/*has_phys_material=*/false, 0.0f}};
        FakeEntityControlBlock ignore_cb{&dummy_ent_a, 3};
        FakeEntityControlBlock target_cb{&dummy_ent_b, 5};
        const uint32_t ignore_h = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&ignore_cb));
        const uint32_t target_h = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&target_cb));

        const float p = h.RunTrace(&dummy_start, &dummy_end, ignore_h, target_h, 2);
        BW_EXPECT(p == 1.0f);
        BW_EXPECT(h.tracer.log_calls == 1);
        BW_EXPECT(ignore_cb.ref_count == 2);
        BW_EXPECT(target_cb.ref_count == 4);
    }

    // 2b. Active fix: missing PHMaterial returns 0.0f even though orig computed 1.0f.
    {
        h.Init(/*active=*/true);
        h.tracer.hits = {{/*has_phys_material=*/false, 0.0f}};
        FakeEntityControlBlock ignore_cb{&dummy_ent_a, 2};
        FakeEntityControlBlock target_cb{&dummy_ent_b, 4};
        const uint32_t ignore_h = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&ignore_cb));
        const uint32_t target_h = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&target_cb));

        const float p = h.RunTrace(&dummy_start, &dummy_end, ignore_h, target_h, 1);
        BW_EXPECT(p == 0.0f);
        BW_EXPECT(h.tracer.trace_calls == 1);
        BW_EXPECT(h.tracer.log_calls == 1);
        BW_EXPECT(h.tracer.last_start == &dummy_start);
        BW_EXPECT(h.tracer.last_end == &dummy_end);
        BW_EXPECT(h.tracer.last_ignore_handle == ignore_h);
        BW_EXPECT(h.tracer.last_target_handle == target_h);
        BW_EXPECT(h.tracer.last_bullet_type == 1);
        // Critical ABI invariant: each ObjectReference decremented strictly ONCE by orig.
        BW_EXPECT(ignore_cb.ref_count == 1);
        BW_EXPECT(target_cb.ref_count == 3);
    }

    // 2c. Active fix: solid-cover micro-penetration (0.99 attenuation -> 0.01f raw) returns 0.0f.
    {
        h.Init(/*active=*/true);
        h.tracer.hits = {{/*has_phys_material=*/true, 0.99f}};
        FakeEntityControlBlock ignore_cb{&dummy_ent_a, 1};
        FakeEntityControlBlock target_cb{&dummy_ent_b, 1};
        const float p = h.RunTrace(
            &dummy_start,
            &dummy_end,
            static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&ignore_cb)),
            static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&target_cb)),
            0);
        BW_EXPECT(p == 0.0f);
        BW_EXPECT(ignore_cb.ref_count == 0);
        BW_EXPECT(target_cb.ref_count == 0);
    }

    // 2d. Active fix: transparent glass/fence (0.25 attenuation -> 0.75f raw; 0.50 -> 0.50f) passes.
    {
        h.Init(/*active=*/true);
        h.tracer.hits = {{/*has_phys_material=*/true, 0.25f}};
        const float p_glass = h.RunTrace(&dummy_start, &dummy_end, 0u, 0u, 0);
        BW_EXPECT(std::fabs(p_glass - 0.75f) < 1e-6f);

        h.tracer.hits = {{/*has_phys_material=*/true, 0.50f}};
        const float p_fence = h.RunTrace(&dummy_start, &dummy_end, 0u, 0u, 0);
        BW_EXPECT(std::fabs(p_fence - 0.50f) < 1e-6f);
    }

    // 2e. Mixed hits: transparent glass PLUS missing PHMaterial wall behind it -> blocked (0.0f).
    {
        h.Init(/*active=*/true);
        h.tracer.hits = {{true, 0.2f}, {false, 0.0f}};
        const float p = h.RunTrace(&dummy_start, &dummy_end, 0u, 0u, 0);
        BW_EXPECT(p == 0.0f);
    }

    // 2f. Nesting & exception unwind safety + out-of-trace LogMissingPhysMaterial safety.
    {
        h.Init(/*active=*/true);
        // LogMissingPhysMaterial called OUTSIDE any active trace must not poison the next trace.
        bw::RunLogMissingPhysMaterialDetour(h.state, nullptr, "outside_trace");
        BW_EXPECT(h.tracer.log_calls == 1);

        h.tracer.hits = {{true, 0.1f}}; // clear 0.9f trace
        BW_EXPECT(std::fabs(h.RunTrace(&dummy_start, &dummy_end, 0u, 0u, 0) - 0.9f) < 1e-6f);

        // Nested inner trace sees missing material, but outer trace has clean glass -> outer stays 0.8f.
        h.tracer.hits = {{true, 0.2f}};
        h.tracer.trigger_nested_missing_material = true;
        BW_EXPECT(std::fabs(h.RunTrace(&dummy_start, &dummy_end, 0u, 0u, 0) - 0.8f) < 1e-6f);

        // Exception inside trace unwinds ScopedActiveTraceFrame cleanly so next trace is clean.
        h.tracer.hits = {{false, 0.0f}};
        h.tracer.throw_mid_trace = true;
        bool caught = false;
        try {
            (void)h.RunTrace(&dummy_start, &dummy_end, 0u, 0u, 0);
        } catch (const std::runtime_error&) {
            caught = true;
        }
        BW_EXPECT(caught);

        h.tracer.throw_mid_trace = false;
        h.tracer.hits = {{true, 0.0f}}; // clear 1.0f trace
        BW_EXPECT(h.RunTrace(&dummy_start, &dummy_end, 0u, 0u, 0) == 1.0f);
    }

    // 2g. Thread isolation: LogMissingPhysMaterial on another thread does not affect our trace.
    {
        h.Init(/*active=*/true);
        std::atomic<bool> other_logged{false};
        std::thread worker([&]() {
            bw::RunLogMissingPhysMaterialDetour(h.state, nullptr, "other_thread");
            other_logged.store(true, std::memory_order_release);
        });
        worker.join();
        BW_EXPECT(other_logged.load(std::memory_order_acquire));
        h.tracer.hits = {{true, 0.0f}};
        BW_EXPECT(h.RunTrace(&dummy_start, &dummy_end, 0u, 0u, 0) == 1.0f);
    }
}

BW_TEST(AiLosShotableCacheIntervalAndDeadlineCap) {
    TmaiLosDetourHarness h{};
    h.Init(/*active=*/true);

    // 1. Large vanilla interval (500ms) and stale cached deadline (+500ms) get clamped to <= 150ms.
    FakeEnemyRelation rel{};
    rel.abi.cur_time_ms = 10000u;
    rel.abi.shot_check_interval_ms = 500;
    rel.abi.next_shot_check_time_ms = 10500u; // cached far ahead
    rel.abi.flags = bw::kEnemyRelationFlagShotable;
    rel.simulated_can_shoot = false; // player stepped behind a wall

    // Still cached at t=10000, but deadline is shortened from 10500 -> 10150 and interval 500 -> 150.
    BW_EXPECT(h.UpdateCanShoot(rel));
    BW_EXPECT(rel.abi.shot_check_interval_ms == bw::kAiLosMaxShotCheckIntervalMs);
    BW_EXPECT(rel.abi.next_shot_check_time_ms == 10150u);
    BW_EXPECT(rel.can_shoot_eval_count == 0);

    // Intermediate frame at t=10080: MUST NOT extend the 10150 deadline forward!
    rel.abi.cur_time_ms = 10080u;
    BW_EXPECT(h.UpdateCanShoot(rel));
    BW_EXPECT(rel.abi.next_shot_check_time_ms == 10150u);
    BW_EXPECT(rel.can_shoot_eval_count == 0);

    // At t=10150 (150ms later): cache expires and bot immediately stops shooting through the wall!
    rel.abi.cur_time_ms = 10150u;
    BW_EXPECT(!h.UpdateCanShoot(rel));
    BW_EXPECT(rel.can_shoot_eval_count == 1);
    BW_EXPECT((rel.abi.flags & bw::kEnemyRelationFlagShotable) == 0u);
    BW_EXPECT(rel.abi.next_shot_check_time_ms == 10300u); // 10150 + 150

    // 2. Intervals already <= 150ms (e.g., 100ms) and shorter deadlines are preserved untouched.
    FakeEnemyRelation short_rel{};
    short_rel.abi.cur_time_ms = 2000u;
    short_rel.abi.shot_check_interval_ms = 100;
    short_rel.abi.next_shot_check_time_ms = 2060u;
    bool clamped = false;
    bool capped = false;
    bw::ClampEnemyRelationShotCache(short_rel.abi, bw::kAiLosMaxShotCheckIntervalMs, clamped, capped);
    BW_EXPECT(!clamped);
    BW_EXPECT(!capped);
    BW_EXPECT(short_rel.abi.shot_check_interval_ms == 100);
    BW_EXPECT(short_rel.abi.next_shot_check_time_ms == 2060u);

    // 3. Negative interval clamps safely to 0; near-UINT32_MAX cur_time_ms never wraps around.
    FakeEnemyRelation edge_rel{};
    edge_rel.abi.cur_time_ms = std::numeric_limits<uint32_t>::max() - 20u;
    edge_rel.abi.shot_check_interval_ms = -50;
    edge_rel.abi.next_shot_check_time_ms = std::numeric_limits<uint32_t>::max();
    bw::ClampEnemyRelationShotCache(edge_rel.abi, bw::kAiLosMaxShotCheckIntervalMs, clamped, capped);
    BW_EXPECT(clamped);
    BW_EXPECT(!capped);
    BW_EXPECT(edge_rel.abi.shot_check_interval_ms == 0);
    BW_EXPECT(edge_rel.abi.next_shot_check_time_ms == std::numeric_limits<uint32_t>::max());

    // 4. UpdateVisible also enforces shotable-cache clamping when invoked before UpdateCanShootEnemy.
    FakeEnemyRelation vis_rel{};
    vis_rel.abi.cur_time_ms = 4000u;
    vis_rel.abi.vis_check_interval_ms = 200u;
    vis_rel.abi.next_vis_check_time_ms = 4200u;
    vis_rel.abi.shot_check_interval_ms = 800;
    vis_rel.abi.next_shot_check_time_ms = 4800u;
    (void)h.UpdateVisible(vis_rel);
    BW_EXPECT(vis_rel.abi.shot_check_interval_ms == bw::kAiLosMaxShotCheckIntervalMs);
    BW_EXPECT(vis_rel.abi.next_shot_check_time_ms == 4150u);
}

BW_TEST(AiLosQuickLoadClairvoyanceResetOrderIndependentAndSingleShot) {
    TmaiLosDetourHarness h{};
    h.Init(/*active=*/true);

    FakeBotObject bot1{1u};
    FakeBotObject bot2{2u};
    int root_chunk_sentinel = 0x1111;
    int cur_chunk_sentinel = 0x2222;

    // 1. SAVE (is_saving == 1): MUST NOT bump QuickLoad epoch or wipe EnemyRelation state,
    //    and Archive ownership is consumed strictly once by orig.
    {
        FakeArchiveOwnershipTracker tracker{};
        bw::AiBotArchiveByValueAbi save_arch{};
        save_arch.root_chunk = &root_chunk_sentinel;
        save_arch.file_name_rep = &tracker;
        save_arch.cur_chunk = &cur_chunk_sentinel;
        save_arch.is_saving = 1u;

        h.SerializeBot(bot1, save_arch);
        BW_EXPECT(tracker.serialize_calls == 1);
        BW_EXPECT(tracker.destroy_calls == 1);
        BW_EXPECT(tracker.live_handle_refcount == 0);
        BW_EXPECT(tracker.last_seen_is_saving == 1u);
        BW_EXPECT(tracker.last_seen_bot == &bot1);
        BW_EXPECT(tracker.last_seen_root_chunk == &root_chunk_sentinel);
        BW_EXPECT(tracker.last_seen_cur_chunk == &cur_chunk_sentinel);
        BW_EXPECT(h.state.quickload_epoch.load(std::memory_order_acquire) == 0u);
        BW_EXPECT(bw::GetTrackedLoadedBotCount(h.state) == 0u);
    }

    // 2. QuickLoad (is_saving == 0) across multiple bots: is_saving is read BEFORE orig
    //    destroys/clobbers the by-value Archive, bumping quickload_epoch cleanly.
    {
        FakeArchiveOwnershipTracker t1{};
        FakeArchiveOwnershipTracker t2{};
        bw::AiBotArchiveByValueAbi load_arch1{&root_chunk_sentinel, &t1, &cur_chunk_sentinel, 0u, {}};
        bw::AiBotArchiveByValueAbi load_arch2{&root_chunk_sentinel, &t2, &cur_chunk_sentinel, 0u, {}};

        h.SerializeBot(bot1, load_arch1);
        h.SerializeBot(bot2, load_arch2);
        BW_EXPECT(t1.destroy_calls == 1);
        BW_EXPECT(t2.destroy_calls == 1);
        BW_EXPECT(t1.live_handle_refcount == 0);
        BW_EXPECT(t2.live_handle_refcount == 0);
        BW_EXPECT(h.state.quickload_epoch.load(std::memory_order_acquire) == 2u);
        BW_EXPECT(bw::GetTrackedLoadedBotCount(h.state) == 2u);
    }

    constexpr uint32_t kPreservedOtherFlags = 0x24u; // bits 2 & 5 must remain untouched!

    // Keep distinct EnemyRelation instances alive simultaneously at distinct addresses
    // (matching TMAI.dll's flat 50x50 EnemyRelation matrix) so compiler stack-slot reuse
    // across lexical blocks cannot alias rel_a / rel_b / rel_hidden.
    FakeEnemyRelation rel_a{};
    FakeEnemyRelation rel_b{};
    FakeEnemyRelation rel_hidden{};

    // 3. Order A: UpdateVisible FIRST, then UpdateCanShootEnemy on the same EnemyRelation.
    //    Bot has genuine LOS after reload -> UpdateVisible resets once, re-acquires 0x01|0x02,
    //    and subsequent UpdateCanShootEnemy MUST NOT wipe 0x01|0x02 while still seeing +0x20 == 0
    //    so it performs a fresh shotable check!
    {
        rel_a.abi.cur_time_ms = 5000u;
        rel_a.abi.vis_check_interval_ms = 300u;
        rel_a.abi.next_vis_check_time_ms = 9999u; // stale future timestamp from pre-load
        rel_a.abi.shot_check_interval_ms = 600;
        rel_a.abi.next_shot_check_time_ms = 9999u; // stale future timestamp from pre-load
        rel_a.abi.flags = bw::kEnemyRelationQuickLoadClearMask | kPreservedOtherFlags;
        rel_a.abi.self_bot = &bot1;
        rel_a.abi.target_bot = &bot2;
        rel_a.simulated_visible = true;
        rel_a.simulated_detected = true;
        rel_a.simulated_can_shoot = true;

        BW_EXPECT(h.UpdateVisible(rel_a));
        // Entry to orig UpdateVisible must have seen cleared 0x01|0x02|0x40 and nextVis == 0!
        BW_EXPECT(rel_a.observed_flags_at_visible_entry == kPreservedOtherFlags);
        BW_EXPECT(rel_a.observed_next_vis_at_visible_entry == 0u);
        BW_EXPECT(rel_a.visible_eval_count == 1);
        BW_EXPECT((rel_a.abi.flags & (bw::kEnemyRelationFlagVisible | bw::kEnemyRelationFlagDetected)) ==
                  (bw::kEnemyRelationFlagVisible | bw::kEnemyRelationFlagDetected));
        BW_EXPECT((rel_a.abi.flags & bw::kEnemyRelationFlagShotable) == 0u);
        BW_EXPECT((rel_a.abi.flags & kPreservedOtherFlags) == kPreservedOtherFlags);
        BW_EXPECT(rel_a.abi.next_shot_check_time_ms == 0u);
        BW_EXPECT(rel_a.abi.shot_check_interval_ms == bw::kAiLosMaxShotCheckIntervalMs);

        // Now UpdateCanShootEnemy runs second: MUST NOT wipe the fresh 0x01|0x02 flags,
        // and MUST still re-evaluate shotable because +0x20 was reset to 0!
        BW_EXPECT(h.UpdateCanShoot(rel_a));
        BW_EXPECT((rel_a.observed_flags_at_can_shoot_entry &
                   (bw::kEnemyRelationFlagVisible | bw::kEnemyRelationFlagDetected)) ==
                  (bw::kEnemyRelationFlagVisible | bw::kEnemyRelationFlagDetected));
        BW_EXPECT(rel_a.observed_next_shot_at_can_shoot_entry == 0u);
        BW_EXPECT(rel_a.can_shoot_eval_count == 1);
        BW_EXPECT(rel_a.abi.flags == (bw::kEnemyRelationQuickLoadClearMask | kPreservedOtherFlags));
        BW_EXPECT(rel_a.abi.next_shot_check_time_ms == 5150u);

        // Subsequent calls in the same epoch do NOT reset again (cache works normally).
        BW_EXPECT(h.UpdateVisible(rel_a));
        BW_EXPECT(rel_a.visible_eval_count == 1);
        BW_EXPECT(h.UpdateCanShoot(rel_a));
        BW_EXPECT(rel_a.can_shoot_eval_count == 1);
    }

    // 4. Order B: UpdateCanShootEnemy FIRST, then UpdateVisible on another EnemyRelation.
    //    Bot has genuine LOS -> UpdateCanShootEnemy resets once, re-acquires 0x40,
    //    and subsequent UpdateVisible MUST NOT wipe 0x40 while still seeing +0x10 == 0!
    {
        rel_b.abi.cur_time_ms = 5000u;
        rel_b.abi.vis_check_interval_ms = 300u;
        rel_b.abi.next_vis_check_time_ms = 9999u;
        rel_b.abi.shot_check_interval_ms = 750;
        rel_b.abi.next_shot_check_time_ms = 9999u;
        rel_b.abi.flags = bw::kEnemyRelationQuickLoadClearMask | kPreservedOtherFlags;
        rel_b.abi.self_bot = &bot2;
        rel_b.abi.target_bot = &bot1;
        rel_b.simulated_visible = true;
        rel_b.simulated_detected = true;
        rel_b.simulated_can_shoot = true;

        BW_EXPECT(h.UpdateCanShoot(rel_b));
        BW_EXPECT(rel_b.observed_flags_at_can_shoot_entry == kPreservedOtherFlags);
        BW_EXPECT(rel_b.observed_next_shot_at_can_shoot_entry == 0u);
        BW_EXPECT(rel_b.observed_interval_at_can_shoot_entry == bw::kAiLosMaxShotCheckIntervalMs);
        BW_EXPECT(rel_b.can_shoot_eval_count == 1);
        BW_EXPECT((rel_b.abi.flags & bw::kEnemyRelationFlagShotable) != 0u);
        BW_EXPECT((rel_b.abi.flags & (bw::kEnemyRelationFlagVisible | bw::kEnemyRelationFlagDetected)) == 0u);
        BW_EXPECT(rel_b.abi.next_vis_check_time_ms == 0u);

        // Now UpdateVisible runs second: MUST NOT wipe the fresh 0x40 flag,
        // and MUST still re-evaluate visibility because +0x10 was reset to 0!
        BW_EXPECT(h.UpdateVisible(rel_b));
        BW_EXPECT((rel_b.observed_flags_at_visible_entry & bw::kEnemyRelationFlagShotable) != 0u);
        BW_EXPECT(rel_b.observed_next_vis_at_visible_entry == 0u);
        BW_EXPECT(rel_b.visible_eval_count == 1);
        BW_EXPECT(rel_b.abi.flags == (bw::kEnemyRelationQuickLoadClearMask | kPreservedOtherFlags));
    }

    // 5. Blocked target after QuickLoad (no LOS behind wall, including cur_time_ms == 0 edge case):
    //    Stale clairvoyant flags are purged and stay 0!
    {
        rel_hidden.abi.cur_time_ms = 0u;
        rel_hidden.abi.vis_check_interval_ms = 250u;
        rel_hidden.abi.next_vis_check_time_ms = 5000u;
        rel_hidden.abi.shot_check_interval_ms = 500;
        rel_hidden.abi.next_shot_check_time_ms = 5000u;
        rel_hidden.abi.flags = bw::kEnemyRelationQuickLoadClearMask | kPreservedOtherFlags;
        rel_hidden.simulated_visible = false;
        rel_hidden.simulated_detected = false;
        rel_hidden.simulated_can_shoot = false;

        BW_EXPECT(!h.UpdateVisible(rel_hidden));
        BW_EXPECT(rel_hidden.visible_eval_count == 1);
        BW_EXPECT(!h.UpdateCanShoot(rel_hidden));
        BW_EXPECT(rel_hidden.can_shoot_eval_count == 1);
        BW_EXPECT(rel_hidden.abi.flags == kPreservedOtherFlags);

        // Second QuickLoad bumps epoch again and forces another single-shot invalidation.
        rel_hidden.abi.flags |= bw::kEnemyRelationQuickLoadClearMask;
        rel_hidden.abi.next_vis_check_time_ms = 9999u;
        rel_hidden.abi.next_shot_check_time_ms = 9999u;
        bw::AiBotArchiveByValueAbi reload_arch{nullptr, nullptr, nullptr, 0u, {}};
        h.SerializeBot(bot1, reload_arch);
        BW_EXPECT(h.state.quickload_epoch.load(std::memory_order_acquire) == 3u);

        BW_EXPECT(!h.UpdateCanShoot(rel_hidden));
        BW_EXPECT(rel_hidden.can_shoot_eval_count == 2);
        BW_EXPECT(!h.UpdateVisible(rel_hidden));
        BW_EXPECT(rel_hidden.visible_eval_count == 2);
        BW_EXPECT(rel_hidden.abi.flags == kPreservedOtherFlags);
    }
}

BW_TEST(AiLosBoundedTrackerMemoryOnManyLoadsAndRelations) {
    bw::AiLosTmaiHookState state{};
    bw::ResetAiLosTmaiHookState(state);

    // 1. Loaded-bot ring stays strictly bounded at <= kAiLosMaxTrackedLoadedBots.
    for (size_t i = 1u; i <= bw::kAiLosMaxTrackedLoadedBots + 200u; ++i) {
        bw::RecordQuickLoadBotSerialized(state, reinterpret_cast<const void*>(i * 16u));
    }
    BW_EXPECT(bw::GetTrackedLoadedBotCount(state) == bw::kAiLosMaxTrackedLoadedBots);
    BW_EXPECT(state.quickload_epoch.load(std::memory_order_acquire) ==
              bw::kAiLosMaxTrackedLoadedBots + 200u);

    // 2. Relation reset tracker stays strictly bounded at <= kAiLosMaxTrackedRelations.
    for (size_t i = 1u; i <= bw::kAiLosMaxTrackedRelations + 300u; ++i) {
        const void* fake_rel = reinterpret_cast<const void*>(0x10000u + i * 0x68u);
        BW_EXPECT(bw::ConsumePendingQuickLoadReset(state, fake_rel));
        BW_EXPECT(bw::GetTrackedResetRelationCount(state) <= bw::kAiLosMaxTrackedRelations);
    }
    BW_EXPECT(bw::GetTrackedResetRelationCount(state) == bw::kAiLosMaxTrackedRelations);

    // Most recent relation is still tracked and will NOT reset a second time in the same epoch.
    const void* last_rel =
        reinterpret_cast<const void*>(0x10000u + (bw::kAiLosMaxTrackedRelations + 300u) * 0x68u);
    BW_EXPECT(!bw::ConsumePendingQuickLoadReset(state, last_rel));

    // Next QuickLoad clears the old epoch table cleanly.
    bw::RecordQuickLoadBotSerialized(state, reinterpret_cast<const void*>(0x1234u));
    BW_EXPECT(bw::ConsumePendingQuickLoadReset(state, last_rel));
    BW_EXPECT(bw::GetTrackedResetRelationCount(state) == 1u);
}

BW_TEST(AiLosSignaturesAndExportsVerifySteamEnAndRuDepots) {
    BW_EXPECT(bw::kStage2AiLosSignatures.size() == 3u);

    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");
    if (en_bin.empty() && ru_bin.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping live depot scan)\n");
        return;
    }

    if (!en_bin.empty()) {
        std::printf("    Scanning Steam EN Bin for VF-27 exports & signatures: %s\n",
                    en_bin.c_str());
        VerifyAiLosDepotParity("EN", en_bin, true);
    }
    if (!ru_bin.empty()) {
        std::printf("    Scanning Steam RU Bin for VF-27 exports & signatures: %s\n",
                    ru_bin.c_str());
        VerifyAiLosDepotParity("RU", ru_bin, false);
    }
}

BW_TEST(AiLosRegistersOnKernelAndTmaiAndShutsDownCleanly) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(bw::RegisterAiLosPatch(hooks));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsInitialized());
    BW_EXPECT(!hooks.HasRequiredPatchFailed());
    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
}
