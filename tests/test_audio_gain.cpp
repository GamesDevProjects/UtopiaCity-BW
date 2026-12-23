#include "test_harness.h"

#include "common/bw_aob.h"
#include "common/bw_signatures.h"
#include "hook/patch_audio_gain.h"

#include <windows.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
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

bool FloatNear(float a, float b, float eps = 1e-6f) noexcept {
    return std::fabs(a - b) <= eps;
}

// ---------------------------------------------------------------------------
// Faithful Win32 x86 ABI fakes for com::tmstring, SoundResource, SoundInstance
// ---------------------------------------------------------------------------

struct FakeTmStringStorage {
    std::vector<uint8_t> raw;

    bw::TmStringRepository* Build(std::string_view text, int32_t initial_ref_count = 1) {
        const uint32_t len = static_cast<uint32_t>(text.size());
        const uint32_t cap = std::max<uint32_t>(len + 1u, 16u);
        raw.assign(static_cast<size_t>(cap) + bw::kTmStringRepositoryHeaderSize, 0u);
        auto* rep = reinterpret_cast<bw::TmStringRepository*>(raw.data());
        rep->ref_count = initial_ref_count;
        rep->capacity = cap;
        rep->length = len;
        if (len > 0u) {
            std::memcpy(rep->data, text.data(), len);
        }
        rep->data[len] = '\0';
        return rep;
    }
};

struct FakeSoundResource {
    alignas(8) uint8_t bytes[0x60]{};
    FakeTmStringStorage file_name_storage{};

    void SetFileName(std::string_view name) {
        bw::TmString s{file_name_storage.Build(name)};
        std::memcpy(bytes + bw::kSoundResourceFileNameOffset, &s, sizeof(s));
    }

    void SetFileNameRep(bw::TmStringRepository* rep) noexcept {
        bw::TmString s{rep};
        std::memcpy(bytes + bw::kSoundResourceFileNameOffset, &s, sizeof(s));
    }
};

static_assert(offsetof(FakeSoundResource, bytes) == 0u);

struct FakeSoundInstance {
    alignas(8) uint8_t bytes[0x80]{};
    float base_gain = 1.0f;
    float sound_volume = 1.0f;
    int orig_calls = 0;

    void SetResource(const void* resource) noexcept {
        std::memcpy(bytes + bw::kSoundInstanceResourceOffset, &resource, sizeof(resource));
    }

    // Faithful Win32 x86 __thiscall ABI of TMSound.dll SoundInstance::CalcEffectiveGain (ret 0,
    // returning effective linear gain in x87 ST(0) including s_soundVolume scaling).
    float __thiscall OrigCalcEffectiveGain() {
        ++orig_calls;
        return base_gain * sound_volume;
    }
};

static_assert(offsetof(FakeSoundInstance, bytes) == 0u);

struct NullSelfSoundSpy {
    static inline int calls = 0;
    static inline float return_value = 0.75f;

    static float __fastcall OrigCalcEffectiveGain(void* /*self*/, void* /*edx*/) {
        ++calls;
        return return_value;
    }
};

struct AudioGainDetourHarness {
    bw::AudioGainHookState state{};

    void Init(bool active = true) {
        bw::ResetAudioGainHookState(state);

        auto pmf = &FakeSoundInstance::OrigCalcEffectiveGain;
        static_assert(sizeof(pmf) == sizeof(bw::SoundCalcEffectiveGainFn));
        bw::SoundCalcEffectiveGainFn fn = nullptr;
        std::memcpy(&fn, &pmf, sizeof(fn));

        state.orig_calc_effective_gain.store(fn, std::memory_order_release);
        state.active.store(active, std::memory_order_release);
    }
};

// ---------------------------------------------------------------------------
// PE32 AoB, relocation & ABI verifier (no LoadLibrary on retail DLLs)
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

    return true;
}

bool ContainsByteSeq(const uint8_t* haystack,
                     size_t haystack_len,
                     const uint8_t* needle,
                     size_t needle_len) {
    if (haystack == nullptr || needle == nullptr || needle_len == 0u ||
        needle_len > haystack_len) {
        return false;
    }
    for (size_t i = 0u; i + needle_len <= haystack_len; ++i) {
        if (std::memcmp(haystack + i, needle, needle_len) == 0) {
            return true;
        }
    }
    return false;
}

void VerifyAudioGainDepotParity(const char* depot_label,
                                const std::filesystem::path& bin_dir,
                                bool is_en) {
    ParsedPe32 sound{};
    const bool loaded = LoadParsedPe32(bin_dir / "TMSound.dll", sound);
    BW_EXPECT_MSG(loaded,
                  std::string(depot_label) + " TMSound.dll: failed to load PE32 image");
    if (!loaded) {
        return;
    }

    for (const auto& sig : bw::kStage2AudioGainSignatures) {
        const auto pat = bw::AoBPattern::Parse(sig.pattern);
        BW_EXPECT_MSG(pat.has_value(), std::string(sig.name) + ": pattern failed to parse");
        if (!pat.has_value()) {
            continue;
        }

        const bw::PeFileScanResult scan =
            bw::ScanPeFileBytes(sound.bytes.data(), sound.bytes.size(), *pat);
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
            for (uint32_t reloc_rva : sound.reloc_rvas) {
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

            // Verify __thiscall ret 0 epilogue (add esp, 8; ret) and x87 ST(0) float return.
            size_t fn_off = 0u;
            const bool mapped = Pe32RvaToFileOffset(sound, match_start, fn_off);
            BW_EXPECT_MSG(mapped, std::string(depot_label) + ": CalcEffectiveGain RVA not mapped");
            if (mapped && fn_off + 0xB8u <= sound.bytes.size()) {
                const uint8_t* fn = sound.bytes.data() + fn_off;
                // fimul dword ptr [esp]; add esp, 8; ret (x87 ST(0) return, ret 0)
                static constexpr uint8_t kFimulAddEspRet0[] = {
                    0xDAu, 0x0Cu, 0x24u, 0x83u, 0xC4u, 0x08u, 0xC3u};
                BW_EXPECT_MSG(
                    ContainsByteSeq(fn, 0xB8u, kFimulAddEspRet0, sizeof(kFimulAddEspRet0)),
                    std::string(depot_label) + ": CalcEffectiveGain missing x87 ST(0) ret 0 epilogue");
            }
        }
    }

    // Cross-check verified struct offsets in TMSound.dll machine code:
    // - SoundResource::GetFileName (0x6140da50): mov ecx, [ecx+0x34]
    // - SoundInstance::PrintDetailed (0x61412b20): mov ecx, [esi+0x40]
    constexpr uint32_t kGetFileNameRva = 0x0000DA50u;
    size_t gfn_off = 0u;
    const bool gfn_ok = Pe32RvaToFileOffset(sound, kGetFileNameRva, gfn_off);
    BW_EXPECT_MSG(gfn_ok, std::string(depot_label) + ": SoundResource::GetFileName RVA not mapped");
    if (gfn_ok && gfn_off + 0x10u <= sound.bytes.size()) {
        static constexpr uint8_t kReadFileName34[] = {0x8Bu, 0x49u, 0x34u};
        BW_EXPECT_MSG(
            ContainsByteSeq(sound.bytes.data() + gfn_off, 0x10u, kReadFileName34, sizeof(kReadFileName34)),
            std::string(depot_label) + ": SoundResource::GetFileName missing +0x34 load");
    }

    constexpr uint32_t kPrintDetailedRva = 0x00012B20u;
    size_t pd_off = 0u;
    const bool pd_ok = Pe32RvaToFileOffset(sound, kPrintDetailedRva, pd_off);
    BW_EXPECT_MSG(pd_ok, std::string(depot_label) + ": SoundInstance::PrintDetailed RVA not mapped");
    if (pd_ok && pd_off + 0x120u <= sound.bytes.size()) {
        static constexpr uint8_t kReadResource40[] = {0x8Bu, 0x4Eu, 0x40u};
        BW_EXPECT_MSG(
            ContainsByteSeq(sound.bytes.data() + pd_off, 0x120u, kReadResource40, sizeof(kReadResource40)),
            std::string(depot_label) + ": SoundInstance::PrintDetailed missing +0x40 load");
    }
}

} // namespace

BW_TEST(AudioGainAbiConstantsSignatureAndPathMatching) {
    BW_EXPECT(bw::kSoundInstanceResourceOffset == 0x40u);
    BW_EXPECT(bw::kSoundResourceFileNameOffset == 0x34u);
    BW_EXPECT(FloatNear(bw::kAudioGainAlarmMultiplier, 0.25f));
    BW_EXPECT(FloatNear(bw::kAudioGainMetalDoorMultiplier, 0.5f));
    BW_EXPECT(bw::kStage2AudioGainSignatures.size() == 1u);

    for (const auto& sig : bw::kStage2AudioGainSignatures) {
        const auto pat = bw::AoBPattern::Parse(sig.pattern);
        BW_EXPECT_MSG(pat.has_value(), sig.name);
        if (!pat.has_value()) {
            continue;
        }
        size_t i = 0u;
        while (i < pat->Size()) {
            if (pat->mask[i] == 0u) {
                size_t run = 0u;
                while (i < pat->Size() && pat->mask[i] == 0u) {
                    ++run;
                    ++i;
                }
                BW_EXPECT_MSG(run >= 4u && (run % 4u) == 0u,
                              std::string(sig.name) + ": wildcard run must mask full 4-byte addresses");
            } else {
                ++i;
            }
        }
    }

    // Basename extraction across '/', '\\', mixed separators, bare names, and trailing slashes.
    BW_EXPECT(bw::ExtractAudioFileBasename("") == "");
    BW_EXPECT(bw::ExtractAudioFileBasename("alarm01.wav") == "alarm01.wav");
    BW_EXPECT(bw::ExtractAudioFileBasename("Sounds/ambient/alarm01.wav") == "alarm01.wav");
    BW_EXPECT(bw::ExtractAudioFileBasename("Sounds\\ambient\\alarm02.wav") == "alarm02.wav");
    BW_EXPECT(bw::ExtractAudioFileBasename("Sounds/actors\\doors/metal_door_open1.wav") ==
              "metal_door_open1.wav");
    BW_EXPECT(bw::ExtractAudioFileBasename("Sounds\\actors/doors\\METAL_DOOR_OPEN2.WAV") ==
              "METAL_DOOR_OPEN2.WAV");
    BW_EXPECT(bw::ExtractAudioFileBasename("Sounds/ambient/") == "");
    BW_EXPECT(bw::ExtractAudioFileBasename("Sounds\\ambient\\") == "");

    // Exact case-insensitive filename matching for alarms (-12 dB = 0.25f).
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("alarm01.wav"), 0.25f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("alarm02.wav"), 0.25f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("Sounds/ambient/alarm01.wav"), 0.25f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("Sounds/ambient/alarm02.wav"), 0.25f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("SOUNDS\\AMBIENT\\ALARM01.WAV"), 0.25f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("Sounds\\Ambient/Alarm02.Wav"), 0.25f));

    // Exact case-insensitive filename matching for Bank metal doors (-6 dB = 0.5f).
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("metal_door_open1.wav"), 0.5f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("metal_door_open2.wav"), 0.5f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("Sounds/actors/doors/metal_door_open1.wav"), 0.5f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("Sounds/actors/doors/metal_door_open2.wav"), 0.5f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("SOUNDS\\ACTORS\\DOORS\\METAL_DOOR_OPEN1.WAV"), 0.5f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("Sounds\\actors/doors\\Metal_Door_Open2.Wav"), 0.5f));

    // Non-matching lookalikes, prefix/suffix mismatches, and unrelated SFX must return 1.0f.
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier(""), 1.0f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("Sounds/ambient/"), 1.0f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("alarm03.wav"), 1.0f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("alarm01.ogg"), 1.0f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("alarm01.wav.bak"), 1.0f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("my_alarm01.wav"), 1.0f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("alarm01.wav "), 1.0f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier(" alarm02.wav"), 1.0f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("metal_door_open3.wav"), 1.0f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("metal_door_open10.wav"), 1.0f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("x_metal_door_open1.wav"), 1.0f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("Sounds/actors/doors/doorWoodSlide01.wav"), 1.0f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("Sounds/actors/doors/glas_door_01.wav"), 1.0f));
    BW_EXPECT(FloatNear(bw::GetAudioGainMultiplier("Sounds/weapons/shotgun_fire.wav"), 1.0f));
}

BW_TEST(AudioGainDetourAttenuationAndSoundVolumeScaling) {
    AudioGainDetourHarness h{};
    h.Init(/*active=*/true);

    FakeSoundResource res{};
    FakeSoundInstance inst{};
    inst.SetResource(&res);

    // 1. Police alarms (alarm01.wav & alarm02.wav) attenuate by 0.25f while preserving s_soundVolume.
    res.SetFileName("Sounds/ambient/alarm01.wav");
    inst.base_gain = 1.0f;
    inst.sound_volume = 1.0f;
    BW_EXPECT(bw::ReadSoundInstanceFileName(&inst) == "Sounds/ambient/alarm01.wav");
    BW_EXPECT(FloatNear(bw::RunCalcEffectiveGainDetour(h.state, &inst), 0.25f));
    BW_EXPECT(h.state.attenuated_alarm_count.load() == 1u);
    BW_EXPECT(h.state.attenuated_door_count.load() == 0u);

    inst.base_gain = 0.8f;
    inst.sound_volume = 0.5f; // orig returns 0.4f -> 0.4f * 0.25f = 0.1f
    BW_EXPECT(FloatNear(bw::RunCalcEffectiveGainDetour(h.state, &inst), 0.10f));
    BW_EXPECT(h.state.attenuated_alarm_count.load() == 2u);

    // Uppercase + backslash path for alarm02.wav, including muted s_soundVolume == 0.0f.
    res.SetFileName("SOUNDS\\AMBIENT\\ALARM02.WAV");
    inst.base_gain = 1.0f;
    inst.sound_volume = 0.6f; // orig returns 0.6f -> 0.15f
    BW_EXPECT(FloatNear(bw::RunCalcEffectiveGainDetour(h.state, &inst), 0.15f));
    inst.sound_volume = 0.0f; // muted s_soundVolume stays 0.0f
    BW_EXPECT(FloatNear(bw::RunCalcEffectiveGainDetour(h.state, &inst), 0.0f));
    BW_EXPECT(h.state.attenuated_alarm_count.load() == 4u);
    BW_EXPECT(h.state.attenuated_door_count.load() == 0u);

    // 2. Bank metal doors (metal_door_open1.wav & metal_door_open2.wav) attenuate by 0.5f.
    res.SetFileName("Sounds/actors/doors/metal_door_open1.wav");
    inst.base_gain = 1.0f;
    inst.sound_volume = 1.0f;
    BW_EXPECT(FloatNear(bw::RunCalcEffectiveGainDetour(h.state, &inst), 0.5f));
    BW_EXPECT(h.state.attenuated_door_count.load() == 1u);

    res.SetFileName("SOUNDS\\ACTORS\\DOORS\\METAL_DOOR_OPEN2.WAV");
    inst.base_gain = 0.75f;
    inst.sound_volume = 0.4f; // orig returns 0.30f -> 0.15f
    BW_EXPECT(FloatNear(bw::RunCalcEffectiveGainDetour(h.state, &inst), 0.15f));
    BW_EXPECT(h.state.attenuated_door_count.load() == 2u);
    BW_EXPECT(h.state.attenuated_alarm_count.load() == 4u);

    // 3. Unrelated SFX pass through completely unmodified while respecting s_soundVolume.
    res.SetFileName("Sounds/actors/doors/doorWoodSlide01.wav");
    inst.base_gain = 0.9f;
    inst.sound_volume = 0.7f;
    const float expected_wood = 0.9f * 0.7f;
    BW_EXPECT(FloatNear(bw::RunCalcEffectiveGainDetour(h.state, &inst), expected_wood));

    res.SetFileName("Sounds/ambient/alarm03.wav");
    inst.base_gain = 0.85f;
    inst.sound_volume = 0.5f;
    BW_EXPECT(FloatNear(bw::RunCalcEffectiveGainDetour(h.state, &inst), 0.85f * 0.5f));

    // Counters remain unchanged after non-matching sounds.
    BW_EXPECT(h.state.attenuated_alarm_count.load() == 4u);
    BW_EXPECT(h.state.attenuated_door_count.load() == 2u);
    BW_EXPECT(inst.orig_calls == 8);
}

BW_TEST(AudioGainNullSafetyAndInactivePassthrough) {
    AudioGainDetourHarness h{};
    h.Init(/*active=*/true);

    // 1. Null SoundResource* at SoundInstance + 0x40 -> safe passthrough of orig gain.
    {
        FakeSoundInstance inst{};
        inst.SetResource(nullptr);
        inst.base_gain = 0.65f;
        inst.sound_volume = 0.8f;

        BW_EXPECT(bw::ReadSoundInstanceFileName(&inst).empty());
        BW_EXPECT(FloatNear(bw::RunCalcEffectiveGainDetour(h.state, &inst), 0.65f * 0.8f));
        BW_EXPECT(inst.orig_calls == 1);
        BW_EXPECT(h.state.attenuated_alarm_count.load() == 0u);
        BW_EXPECT(h.state.attenuated_door_count.load() == 0u);
    }

    // 2. Null tmstring rep and empty tmstring inside SoundResource -> safe passthrough.
    {
        FakeSoundResource res{};
        res.SetFileNameRep(nullptr);
        FakeSoundInstance inst{};
        inst.SetResource(&res);
        inst.base_gain = 0.9f;
        inst.sound_volume = 1.0f;

        BW_EXPECT(bw::ReadSoundInstanceFileName(&inst).empty());
        BW_EXPECT(FloatNear(bw::RunCalcEffectiveGainDetour(h.state, &inst), 0.9f));

        res.SetFileName("");
        BW_EXPECT(bw::ReadSoundInstanceFileName(&inst).empty());
        BW_EXPECT(FloatNear(bw::RunCalcEffectiveGainDetour(h.state, &inst), 0.9f));
        BW_EXPECT(inst.orig_calls == 2);
    }

    // 3. Inactive hook passes even alarm01.wav through untouched without incrementing counters.
    {
        FakeSoundResource res{};
        res.SetFileName("Sounds/ambient/alarm01.wav");
        FakeSoundInstance inst{};
        inst.SetResource(&res);
        inst.base_gain = 1.0f;
        inst.sound_volume = 0.8f;

        h.state.active.store(false, std::memory_order_release);
        BW_EXPECT(FloatNear(bw::RunCalcEffectiveGainDetour(h.state, &inst), 0.8f));
        BW_EXPECT(h.state.attenuated_alarm_count.load() == 0u);
        BW_EXPECT(h.state.attenuated_door_count.load() == 0u);
    }

    // 4. Null self pointer and null orig pointer safety.
    {
        BW_EXPECT(bw::ReadSoundInstanceFileName(nullptr).empty());

        NullSelfSoundSpy::calls = 0;
        NullSelfSoundSpy::return_value = 0.725f;

        bw::AudioGainHookState spy_state{};
        spy_state.orig_calc_effective_gain.store(
            reinterpret_cast<bw::SoundCalcEffectiveGainFn>(&NullSelfSoundSpy::OrigCalcEffectiveGain),
            std::memory_order_release);
        spy_state.active.store(true, std::memory_order_release);

        BW_EXPECT(FloatNear(bw::RunCalcEffectiveGainDetour(spy_state, nullptr), 0.725f));
        BW_EXPECT(NullSelfSoundSpy::calls == 1);

        // Reset state (null orig) returns 0.0f safely without invoking spy.
        bw::ResetAudioGainHookState(spy_state);
        BW_EXPECT(FloatNear(bw::RunCalcEffectiveGainDetour(spy_state, nullptr), 0.0f));
        BW_EXPECT(NullSelfSoundSpy::calls == 1);
    }
}

BW_TEST(AudioGainSignatureVerifiesSteamEnAndRuDepots) {
    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");

    if (en_bin.empty() && ru_bin.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping live depot scan)\n");
        return;
    }

    if (!en_bin.empty()) {
        std::printf("    Scanning Steam EN Bin for VF-35 audio gain: %s\n", en_bin.c_str());
        VerifyAudioGainDepotParity("EN", en_bin, /*is_en=*/true);
    }
    if (!ru_bin.empty()) {
        std::printf("    Scanning Steam RU Bin for VF-35 audio gain: %s\n", ru_bin.c_str());
        VerifyAudioGainDepotParity("RU", ru_bin, /*is_en=*/false);
    }
}

BW_TEST(AudioGainRegistersOnTmSoundAndShutsDownCleanly) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(bw::RegisterAudioGainPatch(hooks));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsInitialized());
    BW_EXPECT(!hooks.HasRequiredPatchFailed());
    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
}
