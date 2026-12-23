#include "test_harness.h"

#include "common/bw_aob.h"
#include "common/bw_signatures.h"
#include "hook/patch_ui_fixes.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <stdexcept>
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

// ---------------------------------------------------------------------------
// Faithful Win32 x86 ABI fakes for com::tmstring, game::Pager, UtopiaGUI, TMGUI, GUILayer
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

    bw::TmStringRepository* Rep() noexcept {
        return raw.empty() ? nullptr : reinterpret_cast<bw::TmStringRepository*>(raw.data());
    }
};

struct FakePager {
    alignas(8) uint8_t bytes[0x500]{};
    int add_message_calls = 0;
    int skipped_by_flag_calls = 0;
    int clear_calls = 0;
    int deallocations = 0;
    bool throw_when_suppressed = false;
    std::vector<std::string> delivered_messages;

    void SetInitializedFlag(uint8_t val) noexcept {
        bytes[bw::kPagerInitializedFlagOffset] = val;
    }

    uint8_t InitializedFlag() const noexcept {
        return bytes[bw::kPagerInitializedFlagOffset];
    }

    // Faithful Win32 x86 __thiscall ABI of TMUtopia.dll game::Pager::AddMessage (ret 4):
    // takes com::tmstring BY VALUE, checks *(uint8_t*)(this + 0x4a1), and ALWAYS decrements
    // msg_key.rep->ref_count (simulating deallocation at 0) before returning.
    void __thiscall OrigAddMessage(bw::TmString msg_key) {
        ++add_message_calls;
        const bool initialized = (bytes[bw::kPagerInitializedFlagOffset] != 0u);
        if (!initialized) {
            ++skipped_by_flag_calls;
        } else {
            const std::string_view key = bw::ReadTmString(&msg_key);
            delivered_messages.emplace_back(key.data(), key.size());
        }

        // Simulate VC++ 7.1 by-value com::tmstring destructor inside AddMessage.
        if (msg_key.rep != nullptr) {
            --msg_key.rep->ref_count;
            if (msg_key.rep->ref_count == 0) {
                ++deallocations;
            }
        }

        if (!initialized && throw_when_suppressed) {
            throw std::runtime_error("simulated_suppressed_add_message_exception");
        }
    }

    // Faithful Win32 x86 __thiscall ABI of TMUtopia.dll game::Pager::Clear (ret 0).
    void __thiscall OrigClear() {
        ++clear_calls;
        delivered_messages.clear();
    }
};

static_assert(offsetof(FakePager, bytes) == 0u);

struct FakeGuiLayer {
    alignas(8) uint8_t bytes[0x60]{};
    FakeTmStringStorage name_storage{};

    void SetName(std::string_view name) {
        bw::TmString s{name_storage.Build(name)};
        std::memcpy(bytes + bw::kUiGuiLayerNameOffset, &s, sizeof(s));
    }

    void SetNameRep(bw::TmStringRepository* rep) noexcept {
        bw::TmString s{rep};
        std::memcpy(bytes + bw::kUiGuiLayerNameOffset, &s, sizeof(s));
    }
};

struct FakeTmGui {
    alignas(8) uint8_t bytes[0x518]{};

    void SetScreenStackRange(const void* begin_ptr, const void* end_ptr) noexcept {
        std::memcpy(bytes + bw::kUiTmGuiScreenStackBeginOffset, &begin_ptr, sizeof(begin_ptr));
        std::memcpy(bytes + bw::kUiTmGuiScreenStackEndOffset, &end_ptr, sizeof(end_ptr));
    }

    void SetScreenStack(const std::vector<const void*>& layers) noexcept {
        if (layers.empty()) {
            SetScreenStackRange(nullptr, nullptr);
            return;
        }
        SetScreenStackRange(layers.data(), layers.data() + layers.size());
    }
};

struct FakeUtopiaGui {
    alignas(8) uint8_t bytes[0x620]{};
    int cmd_prepare_calls = 0;
    std::vector<std::string> received_commands;
    bool saw_null_cmd = false;

    void SetTmGui(void* tm_gui) noexcept {
        std::memcpy(bytes + bw::kUtopiaGuiTmGuiOffset, &tm_gui, sizeof(tm_gui));
    }

    // Faithful Win32 x86 __thiscall ABI of TMUtopia.dll UtopiaGUI::Cmd_GuiPrepare (ret 4).
    void __thiscall OrigCmdGuiPrepare(const char* cmd_line) {
        ++cmd_prepare_calls;
        if (cmd_line == nullptr) {
            saw_null_cmd = true;
            return;
        }
        received_commands.emplace_back(cmd_line);
    }
};

static_assert(offsetof(FakeUtopiaGui, bytes) == 0u);

struct NullSelfSpy {
    static inline int add_calls = 0;
    static inline int clear_calls = 0;
    static inline int prepare_calls = 0;
    static inline int last_ref_after = -1;
    static inline const char* last_cmd = nullptr;

    static void __fastcall OrigAddMessage(void* /*self*/, void* /*edx*/, bw::TmString msg_key) {
        ++add_calls;
        if (msg_key.rep != nullptr) {
            --msg_key.rep->ref_count;
            last_ref_after = msg_key.rep->ref_count;
        }
    }

    static void __fastcall OrigClear(void* /*self*/, void* /*edx*/) {
        ++clear_calls;
    }

    static void __fastcall OrigCmdGuiPrepare(void* /*self*/, void* /*edx*/, const char* cmd) {
        ++prepare_calls;
        last_cmd = cmd;
    }
};

struct UiFixesDetourHarness {
    bw::UiFixesHookState state{};

    void Init(bool active = true) {
        bw::ResetUiFixesHookState(state);

        auto pmf_add = &FakePager::OrigAddMessage;
        static_assert(sizeof(pmf_add) == sizeof(bw::PagerAddMessageFn));
        bw::PagerAddMessageFn add_fn = nullptr;
        std::memcpy(&add_fn, &pmf_add, sizeof(add_fn));

        auto pmf_clear = &FakePager::OrigClear;
        static_assert(sizeof(pmf_clear) == sizeof(bw::PagerClearFn));
        bw::PagerClearFn clear_fn = nullptr;
        std::memcpy(&clear_fn, &pmf_clear, sizeof(clear_fn));

        auto pmf_prepare = &FakeUtopiaGui::OrigCmdGuiPrepare;
        static_assert(sizeof(pmf_prepare) == sizeof(bw::UtopiaGuiCmdGuiPrepareFn));
        bw::UtopiaGuiCmdGuiPrepareFn prepare_fn = nullptr;
        std::memcpy(&prepare_fn, &pmf_prepare, sizeof(prepare_fn));

        state.orig_pager_add_message.store(add_fn, std::memory_order_release);
        state.orig_pager_clear.store(clear_fn, std::memory_order_release);
        state.orig_cmd_gui_prepare.store(prepare_fn, std::memory_order_release);
        state.active.store(active, std::memory_order_release);
    }
};

// ---------------------------------------------------------------------------
// PE32 AoB, relocation & epilogue/offset verifier (no LoadLibrary on retail DLLs)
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

void VerifyUiFixesDepotParity(const char* depot_label,
                              const std::filesystem::path& bin_dir,
                              bool is_en) {
    ParsedPe32 utopia{};
    const bool loaded = LoadParsedPe32(bin_dir / "TMUtopia.dll", utopia);
    BW_EXPECT_MSG(loaded,
                  std::string(depot_label) + " TMUtopia.dll: failed to load PE32 image");
    if (!loaded) {
        return;
    }

    for (const auto& sig : bw::kStage2UiFixesSignatures) {
        const auto pat = bw::AoBPattern::Parse(sig.pattern);
        BW_EXPECT_MSG(pat.has_value(), std::string(sig.name) + ": pattern failed to parse");
        if (!pat.has_value()) {
            continue;
        }

        const bw::PeFileScanResult scan =
            bw::ScanPeFileBytes(utopia.bytes.data(), utopia.bytes.size(), *pat);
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
            for (uint32_t reloc_rva : utopia.reloc_rvas) {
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

            // Verify critical machine-code offsets & __thiscall ret N epilogues in both depots.
            size_t fn_off = 0u;
            BW_EXPECT(Pe32RvaToFileOffset(utopia, match_start, fn_off));
            if (std::string_view(sig.name) == "VF36_PagerAddMessage" &&
                fn_off + 0x500u <= utopia.bytes.size()) {
                const uint8_t* fn = utopia.bytes.data() + fn_off;
                // mov al, [ebx+0x4a1]; test al, al
                static constexpr uint8_t kCheckFlag4A1[] = {
                    0x8Au, 0x83u, 0xA1u, 0x04u, 0x00u, 0x00u, 0x84u, 0xC0u};
                // __thiscall ret 4
                static constexpr uint8_t kRet4[] = {0xC2u, 0x04u, 0x00u};
                BW_EXPECT_MSG(ContainsByteSeq(fn, 0x50u, kCheckFlag4A1, sizeof(kCheckFlag4A1)),
                              std::string(depot_label) + ": Pager::AddMessage missing +0x4A1 check");
                BW_EXPECT_MSG(ContainsByteSeq(fn, 0x500u, kRet4, sizeof(kRet4)),
                              std::string(depot_label) + ": Pager::AddMessage missing ret 4");
            } else if (std::string_view(sig.name) == "VF36_PagerClear" &&
                       fn_off + 0xA0u <= utopia.bytes.size()) {
                const uint8_t* fn = utopia.bytes.data() + fn_off;
                // __thiscall ret 0
                static constexpr uint8_t kRet0[] = {0xC3u};
                BW_EXPECT_MSG(ContainsByteSeq(fn, 0xA0u, kRet0, sizeof(kRet0)),
                              std::string(depot_label) + ": Pager::Clear missing ret 0");
            } else if (std::string_view(sig.name) == "VF36_UtopiaGuiCmdGuiPrepare" &&
                       fn_off + 0x1300u <= utopia.bytes.size()) {
                const uint8_t* fn = utopia.bytes.data() + fn_off;
                // mov ecx, [edi+0x4b8] (m_pGUI)
                static constexpr uint8_t kLoadTmGui4B8[] = {
                    0x8Bu, 0x8Fu, 0xB8u, 0x04u, 0x00u, 0x00u};
                // __thiscall ret 4
                static constexpr uint8_t kRet4[] = {0xC2u, 0x04u, 0x00u};
                BW_EXPECT_MSG(ContainsByteSeq(fn, 0x600u, kLoadTmGui4B8, sizeof(kLoadTmGui4B8)),
                              std::string(depot_label) + ": Cmd_GuiPrepare missing +0x4B8 load");
                BW_EXPECT_MSG(ContainsByteSeq(fn, 0x1300u, kRet4, sizeof(kRet4)),
                              std::string(depot_label) + ": Cmd_GuiPrepare missing ret 4");
            }
        }
    }
}

} // namespace

BW_TEST(UiFixesAbiConstantsSignaturesAndMatchers) {
    BW_EXPECT(bw::kPagerInitializedFlagOffset == 0x4A1u);
    BW_EXPECT(bw::kUtopiaGuiTmGuiOffset == 0x4B8u);
    BW_EXPECT(bw::kUiTmGuiScreenStackBeginOffset == 0x4E0u);
    BW_EXPECT(bw::kUiTmGuiScreenStackEndOffset == 0x4E4u);
    BW_EXPECT(bw::kUiGuiLayerNameOffset == 0x10u);
    BW_EXPECT(bw::kUiMaxSaneScreenStackDepth == 64u);
    BW_EXPECT(bw::kStage2UiFixesSignatures.size() == 3u);

    // Every AoB pattern must parse and mask full 4-byte relocated addresses.
    for (const auto& sig : bw::kStage2UiFixesSignatures) {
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

    // Casino first-energy-field key matching (case-insensitive, exact).
    BW_EXPECT(bw::IsCasinoFirstFieldPagerKey("Message_casino_05"));
    BW_EXPECT(bw::IsCasinoFirstFieldPagerKey("Message_casino_06"));
    BW_EXPECT(bw::IsCasinoFirstFieldPagerKey("Message_casino_07"));
    BW_EXPECT(bw::IsCasinoFirstFieldPagerKey("message_casino_05"));
    BW_EXPECT(bw::IsCasinoFirstFieldPagerKey("MESSAGE_CASINO_07"));

    BW_EXPECT(!bw::IsCasinoFirstFieldPagerKey(""));
    BW_EXPECT(!bw::IsCasinoFirstFieldPagerKey("Message_casino_04"));
    BW_EXPECT(!bw::IsCasinoFirstFieldPagerKey("Message_casino_08"));
    BW_EXPECT(!bw::IsCasinoFirstFieldPagerKey("Message_casino_05 "));
    BW_EXPECT(!bw::IsCasinoFirstFieldPagerKey(" Message_casino_05"));
    BW_EXPECT(!bw::IsCasinoFirstFieldPagerKey("Message_casino_050"));
    BW_EXPECT(!bw::IsCasinoFirstFieldPagerKey("Message_tutorial_01"));

    // Cmd_GuiPrepare load matcher (trimmed, ASCII case-insensitive, exact 2 tokens).
    BW_EXPECT(bw::IsGuiPrepareLoadCommand("gui_prepare load"));
    BW_EXPECT(bw::IsGuiPrepareLoadCommand("  gui_prepare   load  "));
    BW_EXPECT(bw::IsGuiPrepareLoadCommand("\tGUI_PREPARE\tLOAD\r\n"));
    BW_EXPECT(bw::IsGuiPrepareLoadCommand("Gui_Prepare Load"));

    BW_EXPECT(!bw::IsGuiPrepareLoadCommand(""));
    BW_EXPECT(!bw::IsGuiPrepareLoadCommand("   "));
    BW_EXPECT(!bw::IsGuiPrepareLoadCommand("gui_prepare"));
    BW_EXPECT(!bw::IsGuiPrepareLoadCommand("gui_prepare save"));
    BW_EXPECT(!bw::IsGuiPrepareLoadCommand("gui_prepare load extra"));
    BW_EXPECT(!bw::IsGuiPrepareLoadCommand("gui_delete load"));
    BW_EXPECT(!bw::IsGuiPrepareLoadCommand("gui_prepare_load"));
}

BW_TEST(UiFixesCasinoPagerDedupZeroLeakAndClearReset) {
    UiFixesDetourHarness h{};
    h.Init(/*active=*/true);

    FakePager pager{};
    pager.SetInitializedFlag(1u);

    auto send_msg = [&](std::string_view key, int32_t init_ref = 1) -> int32_t {
        FakeTmStringStorage storage{};
        bw::TmString s{storage.Build(key, init_ref)};
        bw::RunPagerAddMessageDetour(h.state, &pager, s);
        return storage.Rep()->ref_count;
    };

    // 1. First Casino message (05) prints normally and releases its by-value tmstring (ref 1 -> 0).
    BW_EXPECT(send_msg("Message_casino_05") == 0);
    BW_EXPECT(pager.delivered_messages.size() == 1u);
    BW_EXPECT(pager.delivered_messages[0] == "Message_casino_05");
    BW_EXPECT(pager.add_message_calls == 1);
    BW_EXPECT(pager.skipped_by_flag_calls == 0);
    BW_EXPECT(pager.deallocations == 1);
    BW_EXPECT(pager.InitializedFlag() == 1u);
    BW_EXPECT(h.state.casino_first_field_msg_shown.load());
    BW_EXPECT(h.state.suppressed_casino_msg_count.load() == 0u);

    // 2. Subsequent Casino messages (06 and 07) are suppressed via the zero-leak +0x4A1=0 trick:
    //    orig IS invoked with +0x4A1==0 so refcount STILL drops to 0 (zero leak!),
    //    nothing is added to delivered_messages, and +0x4A1 is restored to its exact original byte.
    pager.SetInitializedFlag(0x2Au);
    BW_EXPECT(send_msg("Message_casino_06") == 0);
    BW_EXPECT(pager.InitializedFlag() == 0x2Au);
    BW_EXPECT(pager.delivered_messages.size() == 1u);
    BW_EXPECT(pager.add_message_calls == 2);
    BW_EXPECT(pager.skipped_by_flag_calls == 1);
    BW_EXPECT(pager.deallocations == 2);
    BW_EXPECT(h.state.suppressed_casino_msg_count.load() == 1u);

    BW_EXPECT(send_msg("MESSAGE_CASINO_07", 2) == 1); // ref 2 -> 1 (no dealloc, exact decrement!)
    BW_EXPECT(pager.InitializedFlag() == 0x2Au);
    BW_EXPECT(pager.delivered_messages.size() == 1u);
    BW_EXPECT(pager.add_message_calls == 3);
    BW_EXPECT(pager.skipped_by_flag_calls == 2);
    BW_EXPECT(pager.deallocations == 2);
    BW_EXPECT(h.state.suppressed_casino_msg_count.load() == 2u);

    // 3. Unrelated pager messages continue to print normally while Casino dedup is latched.
    pager.SetInitializedFlag(1u);
    BW_EXPECT(send_msg("Message_casino_04") == 0);
    BW_EXPECT(send_msg("Message_casino_08") == 0);
    BW_EXPECT(send_msg("Message_tutorial_01") == 0);
    BW_EXPECT(pager.delivered_messages.size() == 4u);
    BW_EXPECT(pager.delivered_messages[1] == "Message_casino_04");
    BW_EXPECT(pager.delivered_messages[2] == "Message_casino_08");
    BW_EXPECT(pager.delivered_messages[3] == "Message_tutorial_01");
    BW_EXPECT(pager.skipped_by_flag_calls == 2);

    // 4. Pager::Clear resets session state; in the next session, Message_casino_07 arriving first
    //    prints cleanly and suppresses subsequent 05 and 06.
    bw::RunPagerClearDetour(h.state, &pager);
    BW_EXPECT(pager.clear_calls == 1);
    BW_EXPECT(!h.state.casino_first_field_msg_shown.load());
    BW_EXPECT(pager.delivered_messages.empty());

    BW_EXPECT(send_msg("Message_casino_07") == 0);
    BW_EXPECT(send_msg("Message_casino_05") == 0);
    BW_EXPECT(send_msg("Message_casino_06") == 0);
    BW_EXPECT(pager.delivered_messages.size() == 1u);
    BW_EXPECT(pager.delivered_messages[0] == "Message_casino_07");
    BW_EXPECT(pager.skipped_by_flag_calls == 4);
    BW_EXPECT(h.state.suppressed_casino_msg_count.load() == 4u);

    // 5. Exception unwind during suppressed orig still restores +0x4A1 cleanly.
    pager.SetInitializedFlag(1u);
    pager.throw_when_suppressed = true;
    bool caught = false;
    try {
        (void)send_msg("Message_casino_05");
    } catch (const std::runtime_error&) {
        caught = true;
    }
    BW_EXPECT(caught);
    BW_EXPECT(pager.InitializedFlag() == 1u);
    pager.throw_when_suppressed = false;
}

BW_TEST(UiFixesCasinoPagerEdgeCasesAndNullSafety) {
    UiFixesDetourHarness h{};
    h.Init(/*active=*/true);

    // 1. If Pager is NOT initialized (+0x4A1 == 0) when Message_casino_05 arrives,
    //    orig discards it and the dedup flag must NOT latch so the first real delivery prints!
    {
        FakePager pager{};
        pager.SetInitializedFlag(0u);

        FakeTmStringStorage s1{};
        bw::RunPagerAddMessageDetour(h.state, &pager, bw::TmString{s1.Build("Message_casino_05")});
        BW_EXPECT(s1.Rep()->ref_count == 0);
        BW_EXPECT(pager.delivered_messages.empty());
        BW_EXPECT(pager.InitializedFlag() == 0u);
        BW_EXPECT(!h.state.casino_first_field_msg_shown.load());
        BW_EXPECT(h.state.suppressed_casino_msg_count.load() == 0u);

        // Once Pager initializes (+0x4A1 == 1), Message_casino_05 prints normally.
        pager.SetInitializedFlag(1u);
        FakeTmStringStorage s2{};
        bw::RunPagerAddMessageDetour(h.state, &pager, bw::TmString{s2.Build("Message_casino_05")});
        BW_EXPECT(s2.Rep()->ref_count == 0);
        BW_EXPECT(pager.delivered_messages.size() == 1u);
        BW_EXPECT(h.state.casino_first_field_msg_shown.load());
    }

    // 2. Inactive hook forwards all messages untouched without suppressing or resetting.
    {
        FakePager pager{};
        pager.SetInitializedFlag(1u);
        h.state.casino_first_field_msg_shown.store(true, std::memory_order_release);
        h.state.active.store(false, std::memory_order_release);

        FakeTmStringStorage s{};
        bw::RunPagerAddMessageDetour(h.state, &pager, bw::TmString{s.Build("Message_casino_06")});
        BW_EXPECT(s.Rep()->ref_count == 0);
        BW_EXPECT(pager.delivered_messages.size() == 1u);
        BW_EXPECT(pager.skipped_by_flag_calls == 0);

        bw::RunPagerClearDetour(h.state, &pager);
        BW_EXPECT(pager.clear_calls == 1);
        BW_EXPECT(h.state.casino_first_field_msg_shown.load()); // untouched while inactive
    }

    // 3. Null self / null orig safety (no dereference of self when null; tmstring still forwarded to orig).
    {
        NullSelfSpy::add_calls = 0;
        NullSelfSpy::clear_calls = 0;
        NullSelfSpy::prepare_calls = 0;
        NullSelfSpy::last_ref_after = -1;
        NullSelfSpy::last_cmd = nullptr;

        bw::UiFixesHookState spy_state{};
        spy_state.orig_pager_add_message.store(
            reinterpret_cast<bw::PagerAddMessageFn>(&NullSelfSpy::OrigAddMessage),
            std::memory_order_release);
        spy_state.orig_pager_clear.store(
            reinterpret_cast<bw::PagerClearFn>(&NullSelfSpy::OrigClear),
            std::memory_order_release);
        spy_state.orig_cmd_gui_prepare.store(
            reinterpret_cast<bw::UtopiaGuiCmdGuiPrepareFn>(&NullSelfSpy::OrigCmdGuiPrepare),
            std::memory_order_release);
        spy_state.active.store(true, std::memory_order_release);

        FakeTmStringStorage s{};
        bw::RunPagerAddMessageDetour(spy_state, nullptr, bw::TmString{s.Build("Message_casino_05")});
        BW_EXPECT(NullSelfSpy::add_calls == 1);
        BW_EXPECT(NullSelfSpy::last_ref_after == 0);

        bw::RunPagerClearDetour(spy_state, nullptr);
        BW_EXPECT(NullSelfSpy::clear_calls == 1);

        bw::RunUtopiaGuiCmdGuiPrepareDetour(spy_state, nullptr, "gui_prepare load");
        BW_EXPECT(NullSelfSpy::prepare_calls == 1);
        BW_EXPECT(std::string_view(NullSelfSpy::last_cmd) == "gui_prepare load");

        // Reset state (null orig pointers) must be silent no-ops.
        bw::ResetUiFixesHookState(spy_state);
        FakeTmStringStorage s2{};
        bw::RunPagerAddMessageDetour(spy_state, nullptr, bw::TmString{s2.Build("Message_casino_05")});
        bw::RunPagerClearDetour(spy_state, nullptr);
        bw::RunUtopiaGuiCmdGuiPrepareDetour(spy_state, nullptr, "gui_prepare load");
        BW_EXPECT(NullSelfSpy::add_calls == 1);
        BW_EXPECT(NullSelfSpy::clear_calls == 1);
        BW_EXPECT(NullSelfSpy::prepare_calls == 1);
    }
}

BW_TEST(UiFixesCmdGuiPrepareStartSaveRedirectAndPassthrough) {
    UiFixesDetourHarness h{};
    h.Init(/*active=*/true);

    FakeUtopiaGui utopia_gui{};
    FakeTmGui tm_gui{};
    utopia_gui.SetTmGui(&tm_gui);

    FakeGuiLayer start_save{};
    start_save.SetName("start_save");
    FakeGuiLayer start_load{};
    start_load.SetName("start_load");
    FakeGuiLayer start_main{};
    start_main.SetName("start_main");
    FakeGuiLayer start_save_upper{};
    start_save_upper.SetName("START_SAVE");

    // 1. Top screen is "start_save" + "gui_prepare load" -> redirected to "gui_prepare save" (RU fix).
    {
        const std::vector<const void*> stack = {&start_save, &start_main};
        tm_gui.SetScreenStack(stack);

        BW_EXPECT(bw::ReadTopScreenName(&utopia_gui) == "start_save");
        BW_EXPECT(bw::ShouldRedirectGuiPrepareToSave(&utopia_gui, "gui_prepare load"));

        bw::RunUtopiaGuiCmdGuiPrepareDetour(h.state, &utopia_gui, "gui_prepare load");
        BW_EXPECT(utopia_gui.received_commands.size() == 1u);
        BW_EXPECT(utopia_gui.received_commands[0] == "gui_prepare save");
        BW_EXPECT(h.state.redirected_save_prepare_count.load() == 1u);

        // Trimmed / mixed-case command + uppercase screen name also redirects cleanly.
        const std::vector<const void*> upper_stack = {&start_save_upper};
        tm_gui.SetScreenStack(upper_stack);
        bw::RunUtopiaGuiCmdGuiPrepareDetour(h.state, &utopia_gui, "  GUI_PREPARE\tLOAD  ");
        BW_EXPECT(utopia_gui.received_commands.size() == 2u);
        BW_EXPECT(utopia_gui.received_commands[1] == "gui_prepare save");
        BW_EXPECT(h.state.redirected_save_prepare_count.load() == 2u);
    }

    // 2. Top screen is "start_save" + "gui_prepare save" (EN menu.gui) -> untouched passthrough.
    {
        const std::vector<const void*> stack = {&start_save};
        tm_gui.SetScreenStack(stack);

        BW_EXPECT(!bw::ShouldRedirectGuiPrepareToSave(&utopia_gui, "gui_prepare save"));
        bw::RunUtopiaGuiCmdGuiPrepareDetour(h.state, &utopia_gui, "gui_prepare save");
        BW_EXPECT(utopia_gui.received_commands.size() == 3u);
        BW_EXPECT(utopia_gui.received_commands[2] == "gui_prepare save");
        BW_EXPECT(h.state.redirected_save_prepare_count.load() == 2u);
    }

    // 3. Top screen is "start_load" + "gui_prepare load" -> untouched passthrough!
    {
        const std::vector<const void*> stack = {&start_load, &start_main};
        tm_gui.SetScreenStack(stack);

        BW_EXPECT(bw::ReadTopScreenName(&utopia_gui) == "start_load");
        BW_EXPECT(!bw::ShouldRedirectGuiPrepareToSave(&utopia_gui, "gui_prepare load"));
        bw::RunUtopiaGuiCmdGuiPrepareDetour(h.state, &utopia_gui, "gui_prepare load");
        BW_EXPECT(utopia_gui.received_commands.size() == 4u);
        BW_EXPECT(utopia_gui.received_commands[3] == "gui_prepare load");
        BW_EXPECT(h.state.redirected_save_prepare_count.load() == 2u);
    }

    // 4. "start_save" buried beneath another top screen ("start_load" at begin[0]) -> NOT redirected!
    {
        const std::vector<const void*> stack = {&start_load, &start_save};
        tm_gui.SetScreenStack(stack);

        BW_EXPECT(bw::ReadTopScreenName(&utopia_gui) == "start_load");
        BW_EXPECT(!bw::ShouldRedirectGuiPrepareToSave(&utopia_gui, "gui_prepare load"));
        bw::RunUtopiaGuiCmdGuiPrepareDetour(h.state, &utopia_gui, "gui_prepare load");
        BW_EXPECT(utopia_gui.received_commands.size() == 5u);
        BW_EXPECT(utopia_gui.received_commands[4] == "gui_prepare load");
        BW_EXPECT(h.state.redirected_save_prepare_count.load() == 2u);
    }

    // 5. Corrupt/empty stack bounds, null m_pGUI, null layer, null cmdLine, inactive hook -> fail closed.
    {
        std::array<const void*, 65> huge_stack{};
        huge_stack.fill(&start_save);

        // Empty range (begin == end)
        tm_gui.SetScreenStackRange(huge_stack.data(), huge_stack.data());
        BW_EXPECT(bw::ReadTopScreenName(&utopia_gui).empty());

        // Inverted range (end < begin)
        tm_gui.SetScreenStackRange(huge_stack.data() + 2, huge_stack.data());
        BW_EXPECT(bw::ReadTopScreenName(&utopia_gui).empty());

        // Misaligned span
        const auto* raw = reinterpret_cast<const uint8_t*>(huge_stack.data());
        tm_gui.SetScreenStackRange(raw, raw + 6);
        BW_EXPECT(bw::ReadTopScreenName(&utopia_gui).empty());

        // Oversized stack (65 > 64)
        tm_gui.SetScreenStackRange(huge_stack.data(), huge_stack.data() + 65);
        BW_EXPECT(bw::ReadTopScreenName(&utopia_gui).empty());

        // Exact max bound (64) is accepted
        tm_gui.SetScreenStackRange(huge_stack.data(), huge_stack.data() + 64);
        BW_EXPECT(bw::ReadTopScreenName(&utopia_gui) == "start_save");

        // Null top layer or null tmstring rep
        FakeGuiLayer null_rep_layer{};
        null_rep_layer.SetNameRep(nullptr);
        const std::vector<const void*> null_top = {nullptr, &start_save};
        tm_gui.SetScreenStack(null_top);
        BW_EXPECT(bw::ReadTopScreenName(&utopia_gui).empty());

        const std::vector<const void*> null_rep_top = {&null_rep_layer};
        tm_gui.SetScreenStack(null_rep_top);
        BW_EXPECT(bw::ReadTopScreenName(&utopia_gui).empty());

        // Null m_pGUI
        utopia_gui.SetTmGui(nullptr);
        BW_EXPECT(bw::ReadTopScreenName(&utopia_gui).empty());
        BW_EXPECT(!bw::ShouldRedirectGuiPrepareToSave(&utopia_gui, "gui_prepare load"));

        // Restore valid stack + null cmd_line passthrough
        utopia_gui.SetTmGui(&tm_gui);
        const std::vector<const void*> valid_stack = {&start_save};
        tm_gui.SetScreenStack(valid_stack);
        bw::RunUtopiaGuiCmdGuiPrepareDetour(h.state, &utopia_gui, nullptr);
        BW_EXPECT(utopia_gui.saw_null_cmd);

        // Inactive hook passes "gui_prepare load" through even on "start_save"
        h.state.active.store(false, std::memory_order_release);
        bw::RunUtopiaGuiCmdGuiPrepareDetour(h.state, &utopia_gui, "gui_prepare load");
        BW_EXPECT(utopia_gui.received_commands.back() == "gui_prepare load");
        BW_EXPECT(h.state.redirected_save_prepare_count.load() == 2u);
    }
}

BW_TEST(UiFixesSignaturesVerifySteamEnAndRuDepots) {
    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");

    if (en_bin.empty() && ru_bin.empty()) {
        std::printf("    (BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set; skipping live depot scan)\n");
        return;
    }

    if (!en_bin.empty()) {
        std::printf("    Scanning Steam EN Bin for VF-36 UI fixes: %s\n", en_bin.c_str());
        VerifyUiFixesDepotParity("EN", en_bin, /*is_en=*/true);
    }
    if (!ru_bin.empty()) {
        std::printf("    Scanning Steam RU Bin for VF-36 UI fixes: %s\n", ru_bin.c_str());
        VerifyUiFixesDepotParity("RU", ru_bin, /*is_en=*/false);
    }
}

BW_TEST(UiFixesRegistersOnUtopiaAndShutsDownCleanly) {
    auto& hooks = bw::HookManager::Instance();
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(bw::RegisterUiFixesPatch(hooks));

    bw::PatchContext ctx{};
    ctx.settings.mode = bw::LaunchMode::Original;
    BW_EXPECT(hooks.Initialize(ctx));
    BW_EXPECT(hooks.IsInitialized());
    BW_EXPECT(!hooks.HasRequiredPatchFailed());
    BW_EXPECT(hooks.Shutdown());
    BW_EXPECT(!hooks.IsInitialized());
    BW_EXPECT(!hooks.IsTeardownIncomplete());
}
