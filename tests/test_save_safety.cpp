#include "test_harness.h"

#include "common/bw_aob.h"
#include "common/bw_game_env.h"
#include "hook/patch_save_safety.h"
#include "hook/tmrtl_api.h"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <new>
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
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    size_t start = 0u;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t')) {
        ++start;
    }
    return s.substr(start);
}

struct TempDirGuard {
    std::filesystem::path dir;

    explicit TempDirGuard(const wchar_t* tag) {
        std::error_code ec;
        const std::filesystem::path base = std::filesystem::temp_directory_path(ec);
        static std::atomic<uint32_t> counter{0u};
        const uint32_t id = counter.fetch_add(1u, std::memory_order_relaxed);
        dir = base / (std::wstring(L"bw_test_save_safety_") + tag + L"_" +
                      std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(id));
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
    }

    ~TempDirGuard() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

std::string ReadAllBytes(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        return {};
    }
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

bool WriteAllBytes(const std::filesystem::path& path, std::string_view data) {
    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
    }
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        return false;
    }
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
    return out.good();
}

std::string WideToAnsiTest(const std::wstring& w) {
    if (w.empty()) {
        return {};
    }
    const int needed = WideCharToMultiByte(
        CP_ACP, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(
        CP_ACP, 0, w.data(), static_cast<int>(w.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

// ---------------------------------------------------------------------------
// Minimal fake TMRtl.dll com::tmstring runtime + Win32-backed BaseFile mock
// ---------------------------------------------------------------------------

struct FakeTmStringEnv {
    bw::TmStringRepository nilrep{1, 0u, 0u, {'\0'}};
    int alloc_sentinel = 0x53415645;
    int live_allocs = 0;

    static FakeTmStringEnv* s_current;

    static bw::TmString* __fastcall ReplaceFn(bw::TmString* self,
                                              void* /*edx*/,
                                              uint32_t /*pos*/,
                                              uint32_t /*count*/,
                                              const char* text,
                                              uint32_t length) {
        FakeTmStringEnv* env = s_current;
        if (self == nullptr || env == nullptr) {
            return self;
        }
        if (self->rep != nullptr && self->rep != &env->nilrep) {
            --self->rep->ref_count;
            if (self->rep->ref_count == 0) {
                delete[] reinterpret_cast<char*>(self->rep);
                --env->live_allocs;
            }
        }
        if (length == 0u || text == nullptr) {
            ++env->nilrep.ref_count;
            self->rep = &env->nilrep;
            return self;
        }
        const uint32_t cap = length + 1u;
        char* raw = new char[bw::kTmStringRepositoryHeaderSize + cap];
        auto* rep = reinterpret_cast<bw::TmStringRepository*>(raw);
        rep->ref_count = 1;
        rep->capacity = cap;
        rep->length = length;
        std::memcpy(rep->data, text, length);
        rep->data[length] = '\0';
        self->rep = rep;
        ++env->live_allocs;
        return self;
    }

    static void __fastcall DeallocateFn(void* /*allocator*/,
                                        void* /*edx*/,
                                        char* ptr,
                                        uint32_t /*bytes*/) {
        FakeTmStringEnv* env = s_current;
        if (env == nullptr || ptr == nullptr ||
            reinterpret_cast<void*>(ptr) == reinterpret_cast<void*>(&env->nilrep)) {
            return;
        }
        delete[] ptr;
        --env->live_allocs;
    }

    bw::TmRtlApi MakeApi() {
        bw::TmRtlApi api{};
        api.nilrep = &nilrep;
        api.m_alloc = &alloc_sentinel;
        api.replace = reinterpret_cast<bw::TmStringReplaceFn>(&ReplaceFn);
        api.deallocate = reinterpret_cast<bw::TmStringDeallocateFn>(&DeallocateFn);
        return api;
    }
};

FakeTmStringEnv* FakeTmStringEnv::s_current = nullptr;

// Mock Win32-backed io::BaseFile matching TMRtl.dll::TMPlaneFile 12-byte layout & 6-slot vtable.
// Opens files WITHOUT FILE_SHARE_DELETE, matching retail TMRtl.dll::TMPlaneFile::Open.
struct MockBaseFile {
    bw::BaseFileAbi abi{};
    uint32_t max_bytes_before_short_write = 0xFFFFFFFFu;
    uint32_t total_written_so_far = 0u;
    bool closed_handle_in_dtor = false;
    bw::TmRtlApi api{};
};

void* __fastcall MockBaseFileDtor(bw::BaseFileAbi* self, void* /*edx*/, uint32_t flags) {
    auto* mf = reinterpret_cast<MockBaseFile*>(self);
    if (mf->abi.file_handle != INVALID_HANDLE_VALUE && mf->abi.file_handle != nullptr) {
        CloseHandle(mf->abi.file_handle);
        mf->abi.file_handle = INVALID_HANDLE_VALUE;
        mf->closed_handle_in_dtor = true;
    }
    bw::ReleaseTmString(mf->api, mf->abi.resolved_path);
    if ((flags & 1u) != 0u) {
        delete mf;
    }
    return self;
}

uint32_t __fastcall MockBaseFileRead(bw::BaseFileAbi* self,
                                     void* /*edx*/,
                                     void* buf,
                                     uint32_t len) {
    DWORD read = 0u;
    if (ReadFile(self->file_handle, buf, len, &read, nullptr) == FALSE) {
        return 0u;
    }
    return read;
}

uint32_t __fastcall MockBaseFileWrite(bw::BaseFileAbi* self,
                                      void* /*edx*/,
                                      const void* buf,
                                      uint32_t len) {
    auto* mf = reinterpret_cast<MockBaseFile*>(self);
    uint32_t to_write = len;
    bool forced_short = false;
    if (mf->total_written_so_far >= mf->max_bytes_before_short_write) {
        to_write = 0u;
        forced_short = (len > 0u);
    } else if (len > mf->max_bytes_before_short_write - mf->total_written_so_far) {
        to_write = mf->max_bytes_before_short_write - mf->total_written_so_far;
        forced_short = true;
    }

    DWORD written = 0u;
    if (to_write > 0u) {
        if (WriteFile(self->file_handle, buf, to_write, &written, nullptr) == FALSE) {
            return 0u;
        }
        mf->total_written_so_far += written;
    }
    if (forced_short) {
        SetLastError(ERROR_DISK_FULL);
    }
    return written;
}

uint32_t __fastcall MockBaseFileSeek(bw::BaseFileAbi* self,
                                     void* /*edx*/,
                                     int32_t offset,
                                     uint32_t origin) {
    DWORD method = FILE_BEGIN;
    if (origin == 1u) {
        method = FILE_CURRENT;
    } else if (origin == 2u) {
        method = FILE_END;
    }
    return SetFilePointer(self->file_handle, offset, nullptr, method);
}

uint32_t __fastcall MockBaseFileTell(bw::BaseFileAbi* self, void* /*edx*/) {
    return SetFilePointer(self->file_handle, 0, nullptr, FILE_CURRENT);
}

uint32_t __fastcall MockBaseFileSize(bw::BaseFileAbi* self, void* /*edx*/) {
    return GetFileSize(self->file_handle, nullptr);
}

void* g_mock_base_file_vtable[6] = {
    reinterpret_cast<void*>(&MockBaseFileDtor),
    reinterpret_cast<void*>(&MockBaseFileRead),
    reinterpret_cast<void*>(&MockBaseFileWrite),
    reinterpret_cast<void*>(&MockBaseFileSeek),
    reinterpret_cast<void*>(&MockBaseFileTell),
    reinterpret_cast<void*>(&MockBaseFileSize),
};

using BaseFileWriteCall = uint32_t(__thiscall*)(bw::BaseFileAbi*, const void*, uint32_t);
using BaseFileSeekCall = uint32_t(__thiscall*)(bw::BaseFileAbi*, int32_t, uint32_t);
using BaseFileDtorCall = void*(__thiscall*)(bw::BaseFileAbi*, uint32_t);

bw::BaseFileAbi* OpenMockBaseFile(const bw::TmRtlApi& api,
                                  const bw::FileOpenStructAbi* open_struct,
                                  const std::filesystem::path& optional_base_root = {},
                                  uint32_t max_bytes_before_short = 0xFFFFFFFFu) {
    if (open_struct == nullptr) {
        return nullptr;
    }
    const std::string_view req = bw::ReadTmString(&open_struct->file_name);
    std::string resolved_ansi(req);
    if (!optional_base_root.empty()) {
        const std::filesystem::path combined =
            optional_base_root / bw::AnsiEnginePathToWidePath(req);
        resolved_ansi = WideToAnsiTest(combined.wstring());
    }

    // Explicitly NO FILE_SHARE_DELETE (matches retail TMPlaneFile CreateFileA flags).
    HANDLE h = CreateFileA(resolved_ansi.c_str(),
                           GENERIC_WRITE | GENERIC_READ,
                           FILE_SHARE_READ,
                           nullptr,
                           CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return nullptr;
    }

    auto* mf = new MockBaseFile();
    mf->abi.vtable = g_mock_base_file_vtable;
    mf->abi.file_handle = h;
    mf->api = api;
    mf->max_bytes_before_short_write = max_bytes_before_short;

    // Populate resolved_path using TMRtl string allocator (same as TMPlaneFile::Open).
    mf->abi.resolved_path.rep = api.nilrep;
    ++api.nilrep->ref_count;
    api.replace(&mf->abi.resolved_path, 0u, 0xFFFFFFFFu,
                resolved_ansi.data(), static_cast<uint32_t>(resolved_ansi.size()));
    return &mf->abi;
}

void WriteThroughVtable(bw::BaseFileAbi* bf, const void* data, uint32_t len) {
    const auto fn = reinterpret_cast<BaseFileWriteCall>(bf->vtable[2]);
    (void)fn(bf, data, len);
}

void SeekThroughVtable(bw::BaseFileAbi* bf, int32_t offset, uint32_t origin) {
    const auto fn = reinterpret_cast<BaseFileSeekCall>(bf->vtable[3]);
    (void)fn(bf, offset, origin);
}

void DeleteThroughVtable(bw::BaseFileAbi* bf) {
    const auto fn = reinterpret_cast<BaseFileDtorCall>(bf->vtable[0]);
    (void)fn(bf, 1u);
}

BOOL WINAPI FailingFlushBuffers(HANDLE /*h*/) {
    SetLastError(ERROR_WRITE_FAULT);
    return FALSE;
}

// Leaf SEH helpers for deterministic SEH rollback & pre-kernel SEH capture tests.
void RaiseAccessViolationInSave() {
    RaiseException(EXCEPTION_ACCESS_VIOLATION, 0u, 0u, nullptr);
}

bool ExecuteAndCatchSeh(const std::function<void()>& fn, DWORD& out_code) {
    out_code = 0u;
    struct CallBox {
        const std::function<void()>* fn;
    } box{&fn};

    auto invoke = [](CallBox* b, DWORD* code_out) -> bool {
        __try {
            (*b->fn)();
            return false;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            *code_out = GetExceptionCode();
            return true;
        }
    };
    return invoke(&box, &out_code);
}

void RaiseFaultInsidePreSehWrapper(void* /*ctx*/) {
    ULONG_PTR av_info[2] = {0u, 0x12345678u};
    RaiseException(EXCEPTION_ACCESS_VIOLATION, 0u, 2u, av_info);
}

bool SimulateOuterKernelRunSehSwallow(DWORD& out_code) {
    out_code = 0u;
    __try {
        bw::RunWithCrashCaptureBeforeOuterSeh(&RaiseFaultInsidePreSehWrapper, nullptr);
        return false;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        out_code = GetExceptionCode();
        return true;
    }
}

// ---------------------------------------------------------------------------
// PE32 export, import & relocation table inspectors (no LoadLibrary on retail)
// ---------------------------------------------------------------------------

bool Pe32RvaToOffset(const IMAGE_NT_HEADERS32* nt,
                     const IMAGE_SECTION_HEADER* secs,
                     uint32_t rva,
                     size_t file_size,
                     size_t& out_off) {
    if (rva < nt->OptionalHeader.SizeOfHeaders && rva < file_size) {
        out_off = rva;
        return true;
    }
    for (uint16_t i = 0u; i < nt->FileHeader.NumberOfSections; ++i) {
        const uint32_t span = std::max(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
        if (rva >= secs[i].VirtualAddress && (rva - secs[i].VirtualAddress) < span) {
            const uint32_t delta = rva - secs[i].VirtualAddress;
            if (delta < secs[i].SizeOfRawData &&
                static_cast<size_t>(secs[i].PointerToRawData) + delta < file_size) {
                out_off = static_cast<size_t>(secs[i].PointerToRawData) + delta;
                return true;
            }
        }
    }
    return false;
}

bool LoadPe32Bytes(const std::filesystem::path& pe_path,
                   std::vector<uint8_t>& out_buf,
                   const IMAGE_NT_HEADERS32*& out_nt,
                   const IMAGE_SECTION_HEADER*& out_secs) {
    std::ifstream in(pe_path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return false;
    }
    const std::streamoff end_pos = in.tellg();
    if (end_pos <= static_cast<std::streamoff>(sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    out_buf.resize(static_cast<size_t>(end_pos));
    in.seekg(0, std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(out_buf.data()), end_pos)) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(out_buf.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) {
        return false;
    }
    const size_t nt_off = static_cast<size_t>(dos->e_lfanew);
    if (nt_off > out_buf.size() || sizeof(IMAGE_NT_HEADERS32) > out_buf.size() - nt_off) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(out_buf.data() + nt_off);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return false;
    }
    const size_t sec_off = nt_off + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) +
                           nt->FileHeader.SizeOfOptionalHeader;
    if (sec_off > out_buf.size() ||
        static_cast<size_t>(nt->FileHeader.NumberOfSections) >
            (out_buf.size() - sec_off) / sizeof(IMAGE_SECTION_HEADER)) {
        return false;
    }
    out_nt = nt;
    out_secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(out_buf.data() + sec_off);
    return true;
}

bool ExtractPe32RelocationRvas(const std::filesystem::path& pe_path,
                               std::vector<uint32_t>& out_rvas) {
    out_rvas.clear();
    std::vector<uint8_t> buf;
    const IMAGE_NT_HEADERS32* nt = nullptr;
    const IMAGE_SECTION_HEADER* secs = nullptr;
    if (!LoadPe32Bytes(pe_path, buf, nt, secs)) {
        return false;
    }
    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_BASERELOC) {
        return true;
    }
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (dir.VirtualAddress == 0u || dir.Size == 0u) {
        return true;
    }
    size_t reloc_off = 0u;
    if (!Pe32RvaToOffset(nt, secs, dir.VirtualAddress, buf.size(), reloc_off)) {
        return false;
    }
    const size_t reloc_end = std::min<size_t>(buf.size(), reloc_off + dir.Size);
    size_t pos = reloc_off;
    while (pos + sizeof(IMAGE_BASE_RELOCATION) <= reloc_end) {
        IMAGE_BASE_RELOCATION blk{};
        std::memcpy(&blk, buf.data() + pos, sizeof(blk));
        if (blk.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || pos + blk.SizeOfBlock > reloc_end) {
            break;
        }
        const size_t count = (blk.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
        for (size_t k = 0u; k < count; ++k) {
            uint16_t ent = 0u;
            std::memcpy(&ent, buf.data() + pos + sizeof(IMAGE_BASE_RELOCATION) + k * 2u, 2u);
            if ((ent >> 12) == IMAGE_REL_BASED_HIGHLOW) {
                out_rvas.push_back(blk.VirtualAddress + (ent & 0x0FFFu));
            }
        }
        pos += blk.SizeOfBlock;
    }
    return true;
}

bool Pe32ExportsSymbol(const std::filesystem::path& pe_path,
                       std::string_view symbol_name,
                       bool& out_file_ok) {
    out_file_ok = false;
    std::vector<uint8_t> buf;
    const IMAGE_NT_HEADERS32* nt = nullptr;
    const IMAGE_SECTION_HEADER* secs = nullptr;
    if (!LoadPe32Bytes(pe_path, buf, nt, secs)) {
        return false;
    }
    out_file_ok = true;

    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
        return false;
    }
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    size_t exp_off = 0u;
    if (dir.VirtualAddress == 0u ||
        !Pe32RvaToOffset(nt, secs, dir.VirtualAddress, buf.size(), exp_off) ||
        sizeof(IMAGE_EXPORT_DIRECTORY) > buf.size() - exp_off) {
        return false;
    }
    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(buf.data() + exp_off);

    size_t names_off = 0u;
    if (!Pe32RvaToOffset(nt, secs, exp->AddressOfNames, buf.size(), names_off) ||
        exp->NumberOfNames > (buf.size() - names_off) / sizeof(uint32_t)) {
        return false;
    }
    const auto* name_rvas = reinterpret_cast<const uint32_t*>(buf.data() + names_off);
    for (uint32_t i = 0u; i < exp->NumberOfNames; ++i) {
        size_t s_off = 0u;
        if (!Pe32RvaToOffset(nt, secs, name_rvas[i], buf.size(), s_off)) {
            continue;
        }
        const char* s = reinterpret_cast<const char*>(buf.data() + s_off);
        const void* nul = std::memchr(s, '\0', buf.size() - s_off);
        if (nul != nullptr &&
            std::string_view(s, static_cast<size_t>(static_cast<const char*>(nul) - s)) ==
                symbol_name) {
            return true;
        }
    }
    return false;
}

bool Pe32ImportsDll(const std::filesystem::path& pe_path,
                    std::string_view dll_name_lower,
                    bool& out_file_ok) {
    out_file_ok = false;
    std::vector<uint8_t> buf;
    const IMAGE_NT_HEADERS32* nt = nullptr;
    const IMAGE_SECTION_HEADER* secs = nullptr;
    if (!LoadPe32Bytes(pe_path, buf, nt, secs)) {
        return false;
    }
    out_file_ok = true;

    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_IMPORT) {
        return false;
    }
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0u || dir.Size == 0u) {
        return false;
    }
    size_t imp_off = 0u;
    if (!Pe32RvaToOffset(nt, secs, dir.VirtualAddress, buf.size(), imp_off)) {
        return false;
    }

    for (size_t pos = imp_off;
         pos + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= buf.size();
         pos += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(buf.data() + pos);
        if (desc->Name == 0u && desc->FirstThunk == 0u) {
            break;
        }
        size_t name_off = 0u;
        if (!Pe32RvaToOffset(nt, secs, desc->Name, buf.size(), name_off)) {
            continue;
        }
        const char* s = reinterpret_cast<const char*>(buf.data() + name_off);
        const void* nul = std::memchr(s, '\0', buf.size() - name_off);
        if (nul == nullptr) {
            continue;
        }
        std::string name(s, static_cast<size_t>(static_cast<const char*>(nul) - s));
        for (char& ch : name) {
            if (ch >= 'A' && ch <= 'Z') {
                ch = static_cast<char>(ch - 'A' + 'a');
            }
        }
        if (name == dll_name_lower) {
            return true;
        }
    }
    return false;
}

// Test previous-filter state for QA-07 chaining & reentrancy tests.
std::atomic<int> g_prev_filter_calls{0};
std::atomic<bool> g_prev_filter_trigger_recursion{false};
std::atomic<LONG> g_recursive_call_result{0};

LONG WINAPI MockPreviousExceptionFilter(EXCEPTION_POINTERS* ex_ptrs) {
    g_prev_filter_calls.fetch_add(1, std::memory_order_acq_rel);
    if (g_prev_filter_trigger_recursion.exchange(false, std::memory_order_acq_rel)) {
        g_recursive_call_result.store(
            bw::InvokeInstalledCrashFilterForTest(ex_ptrs),
            std::memory_order_release);
    }
    return EXCEPTION_CONTINUE_EXECUTION;
}

// Helper for simulating failing copy on the Nth file in SaveSlot::CopyDataFrom tests.
struct FailingCopyState {
    int calls = 0;
    int fail_on_call = -1;
};
FailingCopyState g_failing_copy_state{};

bool MockFailingCopyFile(const std::filesystem::path& src,
                         const std::filesystem::path& dst_tmp,
                         DWORD& out_error) {
    ++g_failing_copy_state.calls;
    if (g_failing_copy_state.calls == g_failing_copy_state.fail_on_call) {
        // Leave partial non-empty .bwtmp behind to verify caller cleans it up.
        (void)WriteAllBytes(dst_tmp, "PARTIAL_COPY");
        out_error = ERROR_DISK_FULL;
        return false;
    }
    const std::string data = ReadAllBytes(src);
    if (!WriteAllBytes(dst_tmp, data)) {
        out_error = ERROR_WRITE_FAULT;
        return false;
    }
    out_error = ERROR_SUCCESS;
    return true;
}

} // namespace

BW_TEST(SaveSafetyAbiLayoutsMatchEnAndRu) {
    BW_EXPECT(sizeof(bw::ArchiveAbi) == 0x10u);
    BW_EXPECT(offsetof(bw::ArchiveAbi, root_chunk) == 0x00u);
    BW_EXPECT(offsetof(bw::ArchiveAbi, file_name) == 0x04u);
    BW_EXPECT(offsetof(bw::ArchiveAbi, cur_chunk) == 0x08u);
    BW_EXPECT(offsetof(bw::ArchiveAbi, write_mode) == 0x0Cu);

    BW_EXPECT(sizeof(bw::SaveSlotAbi) == 0x1Cu);
    BW_EXPECT(offsetof(bw::SaveSlotAbi, name) == 0x00u);
    BW_EXPECT(offsetof(bw::SaveSlotAbi, current_level) == 0x04u);
    BW_EXPECT(offsetof(bw::SaveSlotAbi, reserved_08) == 0x08u);
    BW_EXPECT(offsetof(bw::SaveSlotAbi, slot_path) == 0x0Cu);
    BW_EXPECT(offsetof(bw::SaveSlotAbi, slot_type) == 0x10u);
    BW_EXPECT(offsetof(bw::SaveSlotAbi, timestamp) == 0x14u);
    BW_EXPECT(offsetof(bw::SaveSlotAbi, date_string) == 0x18u);

    BW_EXPECT(sizeof(bw::FileOpenStructAbi) == 0x14u);
    BW_EXPECT(offsetof(bw::FileOpenStructAbi, file_manager) == 0x00u);
    BW_EXPECT(offsetof(bw::FileOpenStructAbi, file_name) == 0x04u);
    BW_EXPECT(offsetof(bw::FileOpenStructAbi, open_mode) == 0x08u);

    BW_EXPECT(sizeof(bw::BaseFileAbi) == 0x0Cu);
    BW_EXPECT(offsetof(bw::BaseFileAbi, vtable) == 0x00u);
    BW_EXPECT(offsetof(bw::BaseFileAbi, file_handle) == 0x04u);
    BW_EXPECT(offsetof(bw::BaseFileAbi, resolved_path) == 0x08u);
}

BW_TEST(SaveSafetyPathHelpersAndTmFileNameLimits) {
    const std::filesystem::path target = L"C:\\Saves\\QuickSave\\game.ds";
    const std::filesystem::path tmp = bw::MakeAtomicTempPath(target);
    const std::filesystem::path bak = bw::MakeAtomicBackupPath(target);

    BW_EXPECT(tmp == L"C:\\Saves\\QuickSave\\game.ds.bwtmp");
    BW_EXPECT(bak == L"C:\\Saves\\QuickSave\\game.ds.bwbak");
    BW_EXPECT(bw::HasAtomicSaveSuffixPath(tmp));
    BW_EXPECT(bw::HasAtomicSaveSuffixPath(bak));
    BW_EXPECT(!bw::HasAtomicSaveSuffixPath(target));
    BW_EXPECT(bw::HasAtomicSaveSuffix("game.ds.BWTMP"));
    BW_EXPECT(bw::HasAtomicSaveSuffix("game.ds.BwBak"));

    std::filesystem::path stripped;
    BW_EXPECT(bw::StripAtomicTempSuffix(tmp, stripped));
    BW_EXPECT(stripped == target);
    BW_EXPECT(!bw::StripAtomicTempSuffix(target, stripped));
    BW_EXPECT(!bw::StripAtomicTempSuffix(L".bwtmp", stripped));

    BW_EXPECT(bw::SavePathsMatchNormalized("C:\\Saves//QuickSave/info.bin",
                                           "c:/saves/quicksave/INFO.BIN"));
    BW_EXPECT(!bw::SavePathsMatchNormalized("C:/Saves/QuickSave/info.bin",
                                            "C:/Saves/QuickSave/game.ds"));
    BW_EXPECT(bw::BuildExpectedSaveSlotInfoPath("C:/Saves/QuickSave/") ==
              "C:/Saves/QuickSave/info.bin");

    // TMFileName 256-byte capacity boundaries (max 255 chars + NUL).
    BW_EXPECT(bw::FitsInTmFileNameWithTempSuffix(std::string(249u, 'a')));
    BW_EXPECT(!bw::FitsInTmFileNameWithTempSuffix(std::string(250u, 'a')));
    BW_EXPECT(!bw::FitsInTmFileNameWithTempSuffix(std::string(255u, 'a')));
    BW_EXPECT(bw::FitsInTmFileNameWithTempSuffix("Saves/game.ds", std::string(230u, 'r')));
    BW_EXPECT(!bw::FitsInTmFileNameWithTempSuffix("Saves/game.ds", std::string(240u, 'r')));

    BW_EXPECT(bw::GetSteamDepotId(bw::GameEdition::SteamEn2006) == "3341441");
    BW_EXPECT(bw::GetSteamDepotId(bw::GameEdition::SteamRu2005) == "3341442");
    BW_EXPECT(bw::GetSteamDepotId(bw::GameEdition::Unknown) == "unknown");
}

BW_TEST(SaveSafetyAtomicArchiveCommitCreatesAndPreservesBackup) {
    TempDirGuard td(L"archive_commit");
    FakeTmStringEnv env;
    FakeTmStringEnv::s_current = &env;
    const bw::TmRtlApi api = env.MakeApi();

    const std::filesystem::path target = td.dir / L"game.ds";
    const std::filesystem::path tmp = bw::MakeAtomicTempPath(target);
    const std::filesystem::path bak = bw::MakeAtomicBackupPath(target);
    const std::string target_ansi = WideToAnsiTest(target.wstring());

    int dummy_chunk = 1;

    auto run_archive_flush = [&](std::string_view payload) {
        return bw::ExecuteAtomicSaveTransaction(
            bw::AtomicSaveKind::ArchiveFlush,
            target_ansi,
            &dummy_chunk,
            nullptr,
            [&]() {
                bw::ScopedTmString fn(api, target_ansi);
                bw::FileOpenStructAbi open_st{};
                open_st.file_name = *fn.Ptr();
                open_st.open_mode = 2u;

                bw::BaseFileAbi* bf = nullptr;
                const bool redirected = bw::RedirectAndWrapBaseFileIfActive(
                    api, &open_st,
                    [&](const bw::FileOpenStructAbi* st) {
                        return OpenMockBaseFile(api, st);
                    },
                    bf);
                BW_EXPECT(redirected);
                BW_EXPECT(bf != nullptr);
                BW_EXPECT(std::filesystem::exists(tmp));

                bw::RecordActiveChunkSaveResult(&dummy_chunk, 0);
                SeekThroughVtable(bf, 0, 0u);
                WriteThroughVtable(bf, payload.data(), static_cast<uint32_t>(payload.size()));
                DeleteThroughVtable(bf);
            });
    };

    const auto r1 = run_archive_flush("FIRST_VALID_QUICKSAVE_PAYLOAD_12345");
    BW_EXPECT(r1.committed);
    BW_EXPECT(!r1.backup_written);
    BW_EXPECT(!std::filesystem::exists(tmp));
    BW_EXPECT(!std::filesystem::exists(bak));
    BW_EXPECT(ReadAllBytes(target) == "FIRST_VALID_QUICKSAVE_PAYLOAD_12345");

    const auto r2 = run_archive_flush("SECOND_VALID_QUICKSAVE_PAYLOAD_67890_LONGER");
    BW_EXPECT(r2.committed);
    BW_EXPECT(r2.backup_written);
    BW_EXPECT(!std::filesystem::exists(tmp));
    BW_EXPECT(std::filesystem::exists(bak));
    BW_EXPECT(ReadAllBytes(bak) == "FIRST_VALID_QUICKSAVE_PAYLOAD_12345");
    BW_EXPECT(ReadAllBytes(target) == "SECOND_VALID_QUICKSAVE_PAYLOAD_67890_LONGER");

    FakeTmStringEnv::s_current = nullptr;
    BW_EXPECT(env.live_allocs == 0);
}

BW_TEST(SaveSafetyDuplicateArchiveFlushAndStackUnwindSuppression) {
    TempDirGuard td(L"dup_flush_unwind");
    FakeTmStringEnv env;
    FakeTmStringEnv::s_current = &env;
    const bw::TmRtlApi api = env.MakeApi();

    const std::filesystem::path target = td.dir / L"game.ds";
    const std::filesystem::path tmp = bw::MakeAtomicTempPath(target);
    const std::filesystem::path bak = bw::MakeAtomicBackupPath(target);
    const std::string target_ansi = WideToAnsiTest(target.wstring());

    BW_EXPECT(WriteAllBytes(target, "PREVIOUS_GOOD_SAVE_V1"));

    int dummy_chunk = 1;
    int orig_flush_calls = 0;

    auto mock_orig_flush = [&](bw::ArchiveAbi* a, std::string_view payload) {
        ++orig_flush_calls;
        bw::FileOpenStructAbi open_st{};
        open_st.file_name = a->file_name;
        open_st.open_mode = 2u;
        bw::BaseFileAbi* bf = nullptr;
        BW_EXPECT(bw::RedirectAndWrapBaseFileIfActive(
            api, &open_st,
            [&](const bw::FileOpenStructAbi* st) { return OpenMockBaseFile(api, st); },
            bf));
        bw::RecordActiveChunkSaveResult(a->root_chunk, 0);
        WriteThroughVtable(bf, payload.data(), static_cast<uint32_t>(payload.size()));
        DeleteThroughVtable(bf);
    };

    // 1. Normal SaveGame path: explicit Flush() followed immediately by ~Archive()->Flush().
    {
        bw::ScopedTmString fn(api, target_ansi);
        bw::ArchiveAbi arch{};
        arch.root_chunk = &dummy_chunk;
        arch.file_name = *fn.Ptr();
        arch.write_mode = 1u;

        const auto first = bw::ExecuteArchiveFlushProtected(
            &arch,
            [&](bw::ArchiveAbi* a) { mock_orig_flush(a, "NEW_GOOD_SAVE_V2"); });
        BW_EXPECT(!first.skipped_already_flushed);
        BW_EXPECT(!first.skipped_unwinding);
        BW_EXPECT(first.commit.committed);
        BW_EXPECT(first.commit.backup_written);
        BW_EXPECT(arch.write_mode == 0u);

        // ~Archive() calls Flush() a second time -> MUST be skipped so .bwbak keeps V1!
        const auto second = bw::ExecuteArchiveFlushProtected(
            &arch,
            [&](bw::ArchiveAbi* a) { mock_orig_flush(a, "NEW_GOOD_SAVE_V2"); });
        BW_EXPECT(second.skipped_already_flushed);
        BW_EXPECT(orig_flush_calls == 1);
        BW_EXPECT(ReadAllBytes(target) == "NEW_GOOD_SAVE_V2");
        BW_EXPECT(ReadAllBytes(bak) == "PREVIOUS_GOOD_SAVE_V1");
    }

    // 2. Stack-unwind path: exception thrown mid-serialization -> ~Archive() calls Flush().
    //    MUST suppress Flush() completely and never publish a partial Archive!
    orig_flush_calls = 0;
    bool unwind_dtor_skipped = false;
    {
        bw::ScopedTmString fn(api, target_ansi);
        struct MockArchiveGuard {
            bw::ArchiveAbi arch{};
            std::function<void(bw::ArchiveAbi*)> orig_fn;
            bool* skipped_out = nullptr;
            ~MockArchiveGuard() {
                const auto r = bw::ExecuteArchiveFlushProtected(&arch, orig_fn);
                if (skipped_out != nullptr) {
                    *skipped_out = r.skipped_unwinding;
                }
            }
        };

        bool caught = false;
        try {
            MockArchiveGuard g{};
            g.arch.root_chunk = &dummy_chunk;
            g.arch.file_name = *fn.Ptr();
            g.arch.write_mode = 1u;
            g.orig_fn = [&](bw::ArchiveAbi* a) { mock_orig_flush(a, "HALF_SERIALIZED_ARCHIVE"); };
            g.skipped_out = &unwind_dtor_skipped;
            throw std::runtime_error("mid-serialization failure before explicit Flush");
        } catch (const std::runtime_error&) {
            caught = true;
        }
        BW_EXPECT(caught);
    }

    BW_EXPECT(unwind_dtor_skipped);
    BW_EXPECT(orig_flush_calls == 0);
    BW_EXPECT(!std::filesystem::exists(tmp));
    BW_EXPECT(ReadAllBytes(target) == "NEW_GOOD_SAVE_V2");
    BW_EXPECT(ReadAllBytes(bak) == "PREVIOUS_GOOD_SAVE_V1");

    FakeTmStringEnv::s_current = nullptr;
    BW_EXPECT(env.live_allocs == 0);
}

BW_TEST(SaveSafetyMidSaveExceptionsCloseOpenHandleAndCleanTemp) {
    TempDirGuard td(L"mid_save_exc_open");
    FakeTmStringEnv env;
    FakeTmStringEnv::s_current = &env;
    const bw::TmRtlApi api = env.MakeApi();

    const std::filesystem::path target = td.dir / L"game.ds";
    const std::filesystem::path tmp = bw::MakeAtomicTempPath(target);
    const std::filesystem::path bak = bw::MakeAtomicBackupPath(target);
    const std::string target_ansi = WideToAnsiTest(target.wstring());

    BW_EXPECT(WriteAllBytes(target, "ORIGINAL_GOOD_SAVE_CONTENT"));
    BW_EXPECT(WriteAllBytes(bak, "PREVIOUS_GOOD_BACKUP_CONTENT"));

    int dummy_chunk = 1;

    // 1. Mid-save C++ exception thrown WHILE BaseFile handle is STILL OPEN (opened WITHOUT
    //    FILE_SHARE_DELETE, matching retail CreateFileA). Unwind MUST close file_handle first
    //    so DeleteFileW removes .bwtmp cleanly, and calling dtor afterward must be double-close-safe.
    bw::BaseFileAbi* leaked_cxx_bf = nullptr;
    bool caught_cxx = false;
    try {
        (void)bw::ExecuteAtomicSaveTransaction(
            bw::AtomicSaveKind::ArchiveFlush,
            target_ansi,
            &dummy_chunk,
            nullptr,
            [&]() {
                bw::ScopedTmString fn(api, target_ansi);
                bw::FileOpenStructAbi open_st{};
                open_st.file_name = *fn.Ptr();
                open_st.open_mode = 2u;

                bw::BaseFileAbi* bf = nullptr;
                BW_EXPECT(bw::RedirectAndWrapBaseFileIfActive(
                    api, &open_st,
                    [&](const bw::FileOpenStructAbi* st) { return OpenMockBaseFile(api, st); },
                    bf));
                leaked_cxx_bf = bf;
                const char partial[] = "HALF_WRITTEN_WHILE_HANDLE_OPEN";
                WriteThroughVtable(bf, partial, sizeof(partial) - 1u);
                // Deliberately DO NOT close/delete bf before throwing!
                throw std::runtime_error("simulated crash with open BaseFile handle");
            });
    } catch (const std::runtime_error&) {
        caught_cxx = true;
    }

    BW_EXPECT(caught_cxx);
    BW_EXPECT(leaked_cxx_bf != nullptr);
    BW_EXPECT(leaked_cxx_bf->file_handle == INVALID_HANDLE_VALUE);
    BW_EXPECT(!std::filesystem::exists(tmp));
    BW_EXPECT(ReadAllBytes(target) == "ORIGINAL_GOOD_SAVE_CONTENT");
    BW_EXPECT(ReadAllBytes(bak) == "PREVIOUS_GOOD_BACKUP_CONTENT");
    // Free mock object after verifying handle was already invalidated (double-close safe).
    DeleteThroughVtable(leaked_cxx_bf);

    // 2. Mid-save Win32 SEH access violation WHILE BaseFile handle is STILL OPEN.
    bw::BaseFileAbi* leaked_seh_bf = nullptr;
    DWORD seh_code = 0u;
    {
        bw::ScopedTmString seh_fn(api, target_ansi);
        const bool caught_seh = ExecuteAndCatchSeh([&]() {
            (void)bw::ExecuteAtomicSaveTransaction(
                bw::AtomicSaveKind::ArchiveFlush,
                target_ansi,
                &dummy_chunk,
                nullptr,
                [&]() {
                    bw::FileOpenStructAbi open_st{};
                    open_st.file_name = *seh_fn.Ptr();
                    open_st.open_mode = 2u;

                    bw::BaseFileAbi* bf = nullptr;
                    BW_EXPECT(bw::RedirectAndWrapBaseFileIfActive(
                        api, &open_st,
                        [&](const bw::FileOpenStructAbi* st) { return OpenMockBaseFile(api, st); },
                        bf));
                    leaked_seh_bf = bf;
                    const char partial[] = "SEH_WHILE_HANDLE_OPEN";
                    WriteThroughVtable(bf, partial, sizeof(partial) - 1u);
                    // Deliberately DO NOT close/delete bf before raising SEH fault!
                    RaiseAccessViolationInSave();
                });
        }, seh_code);

        BW_EXPECT(caught_seh);
    }

    BW_EXPECT(seh_code == EXCEPTION_ACCESS_VIOLATION);
    BW_EXPECT(leaked_seh_bf != nullptr);
    BW_EXPECT(leaked_seh_bf->file_handle == INVALID_HANDLE_VALUE);
    BW_EXPECT(!std::filesystem::exists(tmp));
    BW_EXPECT(ReadAllBytes(target) == "ORIGINAL_GOOD_SAVE_CONTENT");
    BW_EXPECT(ReadAllBytes(bak) == "PREVIOUS_GOOD_BACKUP_CONTENT");
    DeleteThroughVtable(leaked_seh_bf);

    FakeTmStringEnv::s_current = nullptr;
    BW_EXPECT(env.live_allocs == 0);
}

BW_TEST(SaveSafetyPartialWriteFlushErrorAndPathLimitRejectCommit) {
    TempDirGuard td(L"partial_flush_limit");
    FakeTmStringEnv env;
    FakeTmStringEnv::s_current = &env;
    const bw::TmRtlApi api = env.MakeApi();

    const std::filesystem::path target = td.dir / L"level01.bin";
    const std::filesystem::path tmp = bw::MakeAtomicTempPath(target);
    const std::string target_ansi = WideToAnsiTest(target.wstring());
    BW_EXPECT(WriteAllBytes(target, "KNOWN_GOOD_LEVEL_SAVE_DATA"));

    int dummy_chunk = 1;
    const std::string large_payload(256u, 'Z');

    // 1. Simulated disk-full partial write: 64 of 256 bytes hit disk (non-empty .bwtmp!).
    const auto partial_res = bw::ExecuteAtomicSaveTransaction(
        bw::AtomicSaveKind::ArchiveFlush,
        target_ansi,
        &dummy_chunk,
        nullptr,
        [&]() {
            bw::ScopedTmString fn(api, target_ansi);
            bw::FileOpenStructAbi open_st{};
            open_st.file_name = *fn.Ptr();
            open_st.open_mode = 2u;

            bw::BaseFileAbi* bf = nullptr;
            BW_EXPECT(bw::RedirectAndWrapBaseFileIfActive(
                api, &open_st,
                [&](const bw::FileOpenStructAbi* st) {
                    return OpenMockBaseFile(api, st, {}, /*max_bytes_before_short=*/64u);
                },
                bf));
            bw::RecordActiveChunkSaveResult(&dummy_chunk, 0);
            WriteThroughVtable(bf, large_payload.data(), static_cast<uint32_t>(large_payload.size()));
            DeleteThroughVtable(bf);
            BW_EXPECT(std::filesystem::exists(tmp));
            BW_EXPECT(std::filesystem::file_size(tmp) == 64u);
        });

    BW_EXPECT(!partial_res.committed);
    BW_EXPECT(partial_res.temp_cleaned_up);
    BW_EXPECT(partial_res.win32_error == ERROR_DISK_FULL);
    BW_EXPECT(!std::filesystem::exists(tmp));
    BW_EXPECT(ReadAllBytes(target) == "KNOWN_GOOD_LEVEL_SAVE_DATA");

    // 2. Simulated FlushFileBuffers failure after all 256 bytes were written to non-empty .bwtmp.
    bw::AtomicSaveHooksForTest flush_fail_hooks{};
    flush_fail_hooks.flush_fn = &FailingFlushBuffers;

    const auto flush_res = bw::ExecuteAtomicSaveTransaction(
        bw::AtomicSaveKind::ArchiveFlush,
        target_ansi,
        &dummy_chunk,
        nullptr,
        [&]() {
            bw::ScopedTmString fn(api, target_ansi);
            bw::FileOpenStructAbi open_st{};
            open_st.file_name = *fn.Ptr();
            open_st.open_mode = 2u;

            bw::BaseFileAbi* bf = nullptr;
            BW_EXPECT(bw::RedirectAndWrapBaseFileIfActive(
                api, &open_st,
                [&](const bw::FileOpenStructAbi* st) { return OpenMockBaseFile(api, st); },
                bf));
            bw::RecordActiveChunkSaveResult(&dummy_chunk, 0);
            WriteThroughVtable(bf, large_payload.data(), static_cast<uint32_t>(large_payload.size()));
            DeleteThroughVtable(bf);
            BW_EXPECT(std::filesystem::exists(tmp));
            BW_EXPECT(std::filesystem::file_size(tmp) == 256u);
        },
        &flush_fail_hooks);

    BW_EXPECT(!flush_res.committed);
    BW_EXPECT(flush_res.temp_cleaned_up);
    BW_EXPECT(flush_res.win32_error == ERROR_WRITE_FAULT);
    BW_EXPECT(!std::filesystem::exists(tmp));
    BW_EXPECT(ReadAllBytes(target) == "KNOWN_GOOD_LEVEL_SAVE_DATA");

    // 3. Simulated TMChunk::SaveTo non-zero failure without throwing.
    const auto chunk_res = bw::ExecuteAtomicSaveTransaction(
        bw::AtomicSaveKind::ArchiveFlush,
        target_ansi,
        &dummy_chunk,
        nullptr,
        [&]() {
            bw::ScopedTmString fn(api, target_ansi);
            bw::FileOpenStructAbi open_st{};
            open_st.file_name = *fn.Ptr();
            open_st.open_mode = 2u;

            bw::BaseFileAbi* bf = nullptr;
            BW_EXPECT(bw::RedirectAndWrapBaseFileIfActive(
                api, &open_st,
                [&](const bw::FileOpenStructAbi* st) { return OpenMockBaseFile(api, st); },
                bf));
            bw::RecordActiveChunkSaveResult(&dummy_chunk, -1);
            const char stray[] = "STRAY";
            WriteThroughVtable(bf, stray, 5u);
            DeleteThroughVtable(bf);
        });

    BW_EXPECT(!chunk_res.committed);
    BW_EXPECT(chunk_res.temp_cleaned_up);
    BW_EXPECT(!std::filesystem::exists(tmp));
    BW_EXPECT(ReadAllBytes(target) == "KNOWN_GOOD_LEVEL_SAVE_DATA");

    // 4. Pre-flight 256-byte TMFileName capacity check BEFORE entering original Archive::Flush
    //    or SaveSlot::Save: MUST reject before invoking original serialization so io::RawBuffer
    //    is never entered and never receives nullptr!
    const std::string long_path_255 = "C:/" + std::string(245u, 'x') + "/sav.ds";
    BW_EXPECT(long_path_255.size() == 255u);
    int orig_flush_calls = 0;
    {
        bw::ScopedTmString fn(api, long_path_255);
        bw::ArchiveAbi long_arch{};
        long_arch.root_chunk = &dummy_chunk;
        long_arch.file_name = *fn.Ptr();
        long_arch.write_mode = 1u;

        const auto long_flush_res = bw::ExecuteArchiveFlushProtected(
            &long_arch,
            [&](bw::ArchiveAbi*) { ++orig_flush_calls; });
        BW_EXPECT(orig_flush_calls == 0);
        BW_EXPECT(long_arch.write_mode == 0u);
        BW_EXPECT(!long_flush_res.commit.committed);
        BW_EXPECT(long_flush_res.commit.reason.find("256-byte TMFileName") != std::string::npos);
    }

    int orig_slot_save_calls = 0;
    {
        const std::string long_slot_dir = "C:/" + std::string(238u, 'y') + "/";
        bw::ScopedTmString sp(api, long_slot_dir);
        bw::SaveSlotAbi long_slot{};
        long_slot.slot_path = *sp.Ptr();

        const auto long_slot_res = bw::ExecuteSaveSlotSaveProtected(
            &long_slot,
            [&](bw::SaveSlotAbi*) { ++orig_slot_save_calls; });
        BW_EXPECT(orig_slot_save_calls == 0);
        BW_EXPECT(!long_slot_res.commit.committed);
        BW_EXPECT(long_slot_res.commit.reason.find("256-byte TMFileName") != std::string::npos);
    }

    // Secondary safety belt inside CreateBaseFile (unexpected relative path + write_root):
    // must NEVER return nullptr directly to RawBuffer; must pass an invalid Win32 name to
    // invoke_orig so TMPlaneFile::Open throws its native IOException cleanly.
    std::string observed_invalid_name;
    bool threw_io_exc = false;
    try {
        (void)bw::ExecuteAtomicSaveTransaction(
            bw::AtomicSaveKind::ArchiveFlush,
            "Saves/game.ds",
            &dummy_chunk,
            nullptr,
            [&]() {
                bw::ScopedTmString fn(api, "Saves/game.ds");
                bw::FileOpenStructAbi open_st{};
                open_st.file_name = *fn.Ptr();
                open_st.open_mode = 2u;

                bw::BaseFileAbi* bf = nullptr;
                (void)bw::RedirectAndWrapBaseFileIfActive(
                    api, &open_st,
                    [&](const bw::FileOpenStructAbi* st) -> bw::BaseFileAbi* {
                        observed_invalid_name = std::string(bw::ReadTmString(&st->file_name));
                        // Simulate retail TMPlaneFile::Open throwing when CreateFileA fails.
                        throw std::runtime_error("CreateFileA ERROR_INVALID_NAME");
                    },
                    bf,
                    std::string(240u, 'r'));
            });
    } catch (const std::runtime_error&) {
        threw_io_exc = true;
    }
    BW_EXPECT(threw_io_exc);
    BW_EXPECT(observed_invalid_name == "?:bw_path_limit");

    FakeTmStringEnv::s_current = nullptr;
    BW_EXPECT(env.live_allocs == 0);
}

BW_TEST(SaveSafetyMandatoryBackupFailureAbortsReplacement) {
    TempDirGuard td(L"locked_bwbak");

    const std::filesystem::path target = td.dir / L"game.ds";
    const std::filesystem::path tmp = bw::MakeAtomicTempPath(target);
    const std::filesystem::path bak = bw::MakeAtomicBackupPath(target);
    const std::filesystem::path bak_stage = bw::MakeAtomicTempPath(bak);

    BW_EXPECT(WriteAllBytes(target, "ORIGINAL_SAVE_MUST_SURVIVE"));
    BW_EXPECT(WriteAllBytes(bak, "LOCKED_PREVIOUS_BACKUP"));
    BW_EXPECT(WriteAllBytes(tmp, "NEW_STAGED_SAVE_DATA"));

    // Exclusively lock .bwbak (dwShareMode = 0) so MoveFileExW onto .bwbak fails!
    HANDLE h_lock = CreateFileW(bak.c_str(),
                                GENERIC_READ | GENERIC_WRITE,
                                0u,
                                nullptr,
                                OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL,
                                nullptr);
    BW_EXPECT(h_lock != INVALID_HANDLE_VALUE);

    const bw::AtomicSaveCommitResult res = bw::CommitVerifiedAtomicTempFile(tmp, target);

    CloseHandle(h_lock);

    BW_EXPECT(!res.committed);
    BW_EXPECT(!res.backup_written);
    BW_EXPECT(res.temp_cleaned_up);
    BW_EXPECT(res.win32_error != ERROR_SUCCESS);
    BW_EXPECT(!std::filesystem::exists(tmp));
    BW_EXPECT(!std::filesystem::exists(bak_stage));
    BW_EXPECT(ReadAllBytes(target) == "ORIGINAL_SAVE_MUST_SURVIVE");
    BW_EXPECT(ReadAllBytes(bak) == "LOCKED_PREVIOUS_BACKUP");
}

BW_TEST(SaveSafetySaveSlotInfoBinAndFullSaveGameSessionProtection) {
    TempDirGuard td(L"saveslot_session");
    FakeTmStringEnv env;
    FakeTmStringEnv::s_current = &env;
    const bw::TmRtlApi api = env.MakeApi();

    const std::filesystem::path current_dir = td.dir / L"Current";
    const std::filesystem::path quick_dir = td.dir / L"QuickSave";
    std::filesystem::create_directories(current_dir);
    std::filesystem::create_directories(quick_dir);

    std::string current_path_ansi = WideToAnsiTest(current_dir.wstring()) + "/";
    std::string quick_path_ansi = WideToAnsiTest(quick_dir.wstring()) + "/";

    bw::ScopedTmString s_name(api, "QuickSave");
    bw::ScopedTmString s_level(api, "hotel_02");
    bw::ScopedTmString s_cur_path(api, current_path_ansi);
    bw::ScopedTmString s_quick_path(api, quick_path_ansi);
    bw::ScopedTmString s_date(api, "2026-12-23 13:00");

    bw::SaveSlotAbi cur_slot{};
    cur_slot.name = *s_name.Ptr();
    cur_slot.current_level = *s_level.Ptr();
    cur_slot.slot_path = *s_cur_path.Ptr();
    cur_slot.slot_type = 0u;
    cur_slot.timestamp = 1798030800;
    cur_slot.date_string = *s_date.Ptr();

    bw::SaveSlotAbi quick_slot{};
    quick_slot.name = *s_name.Ptr();
    quick_slot.current_level = *s_level.Ptr();
    quick_slot.slot_path = *s_quick_path.Ptr();
    quick_slot.slot_type = 1u;
    quick_slot.timestamp = 1798030800;
    quick_slot.date_string = *s_date.Ptr();

    const uint64_t expected_info_bytes = bw::ComputeExpectedSaveSlotInfoBytes(&quick_slot);
    BW_EXPECT(expected_info_bytes == 32u + 20u + 16u + 9u + 8u);

    auto write_field = [&](bw::BaseFileAbi* bf, const void* ptr, uint32_t len) {
        WriteThroughVtable(bf, ptr, len);
        bw::RecordActiveRawWrite(len, len);
    };

    auto mock_save_slot_save = [&](bw::SaveSlotAbi* sl) {
        const std::string info_ansi =
            bw::BuildExpectedSaveSlotInfoPath(bw::ReadTmString(&sl->slot_path));
        bw::ScopedTmString fn(api, info_ansi);
        bw::FileOpenStructAbi open_st{};
        open_st.file_name = *fn.Ptr();
        open_st.open_mode = 2u;

        bw::BaseFileAbi* bf = nullptr;
        BW_EXPECT(bw::RedirectAndWrapBaseFileIfActive(
            api, &open_st,
            [&](const bw::FileOpenStructAbi* st) { return OpenMockBaseFile(api, st); },
            bf));

        char hdr[32]{};
        std::memcpy(hdr, "bar ", 4u);
        const std::string_view dv = bw::ReadTmString(&sl->date_string);
        const std::string_view nv = bw::ReadTmString(&sl->name);
        const std::string_view lv = bw::ReadTmString(&sl->current_level);
        const uint32_t dlen = static_cast<uint32_t>(dv.size());
        const uint32_t nlen = static_cast<uint32_t>(nv.size());
        const uint32_t llen = static_cast<uint32_t>(lv.size());

        write_field(bf, hdr, 32u);
        write_field(bf, &dlen, 4u);
        write_field(bf, dv.data(), dlen);
        write_field(bf, &sl->slot_type, 4u);
        write_field(bf, &sl->timestamp, 4u);
        write_field(bf, &nlen, 4u);
        write_field(bf, nv.data(), nlen);
        write_field(bf, &llen, 4u);
        write_field(bf, lv.data(), llen);
        DeleteThroughVtable(bf);
    };

    // Seed existing valid QuickSave slot (game.ds + obsolete level01.bin + info.bin).
    BW_EXPECT(WriteAllBytes(quick_dir / L"game.ds", "OLD_QUICKSAVE_GAME_DS"));
    BW_EXPECT(WriteAllBytes(quick_dir / L"level01.bin", "OLD_LEVEL01_BIN"));
    BW_EXPECT(WriteAllBytes(quick_dir / L"info.bin", "OLD_QUICKSAVE_INFO_BIN"));

    // Seed Current slot with stale data plus a .bwbak artifact that must NOT be copied.
    BW_EXPECT(WriteAllBytes(current_dir / L"game.ds", "STALE_CURRENT_GAME_DS"));
    BW_EXPECT(WriteAllBytes(current_dir / L"level02.bin", "NEW_LEVEL02_BIN"));
    BW_EXPECT(WriteAllBytes(current_dir / L"screen.tga", "NEW_SCREEN_TGA"));
    BW_EXPECT(WriteAllBytes(current_dir / L"game.ds.bwbak", "DO_NOT_COPY_BACKUP"));

    int dummy_chunk = 1;

    // Simulate engine's shared global SaveSlot ID counter with 5 already-loaded slots (IDs 1..5).
    uint32_t engine_slot_id_counter = 5u;
    cur_slot.reserved_08 = 1u;
    quick_slot.reserved_08 = 2u;

    // 1. Simulated SaveGame where Archive::Flush FAILS (chunk save failure):
    //    CopyDataFrom AND SaveSlot::Save MUST both be blocked; QuickSave remains 100% untouched!
    bw::SaveSlotCopyResult blocked_copy{};
    bw::SaveSlotSaveProtectedResult blocked_save{};
    const bool sg_fail = bw::ExecuteSaveGameSessionProtected([&]() -> bool {
        bw::ScopedTmString cur_game(api, current_path_ansi + "game.ds");
        bw::ArchiveAbi arch{};
        arch.root_chunk = &dummy_chunk;
        arch.file_name = *cur_game.Ptr();
        arch.write_mode = 1u;

        (void)bw::ExecuteArchiveFlushProtected(&arch, [&](bw::ArchiveAbi* a) {
            bw::FileOpenStructAbi open_st{};
            open_st.file_name = a->file_name;
            open_st.open_mode = 2u;
            bw::BaseFileAbi* bf = nullptr;
            BW_EXPECT(bw::RedirectAndWrapBaseFileIfActive(
                api, &open_st,
                [&](const bw::FileOpenStructAbi* st) { return OpenMockBaseFile(api, st); },
                bf));
            bw::RecordActiveChunkSaveResult(a->root_chunk, -1); // failure!
            DeleteThroughVtable(bf);
        });

        // Vanilla SaveGame continues blindly to CopyDataFrom + Save():
        blocked_copy = bw::DispatchSaveSlotCopyDataFrom(
            &quick_slot, &cur_slot,
            [](bw::SaveSlotAbi*, const bw::SaveSlotAbi*) { BW_EXPECT(false); },
            [&](bw::SaveSlotAbi* dst) {
                return bw::ExecuteSaveSlotSaveProtected(dst, mock_save_slot_save).commit.committed;
            },
            &engine_slot_id_counter);
        blocked_save = bw::ExecuteSaveSlotSaveProtected(&quick_slot, mock_save_slot_save);
        return true;
    });

    BW_EXPECT(!sg_fail);
    BW_EXPECT(!blocked_copy.succeeded);
    BW_EXPECT(blocked_copy.aborted_prior_failure);
    BW_EXPECT(blocked_save.skipped_prior_failure);
    BW_EXPECT(engine_slot_id_counter == 5u);
    BW_EXPECT(quick_slot.reserved_08 == 2u);
    BW_EXPECT(ReadAllBytes(quick_dir / L"game.ds") == "OLD_QUICKSAVE_GAME_DS");
    BW_EXPECT(ReadAllBytes(quick_dir / L"level01.bin") == "OLD_LEVEL01_BIN");
    BW_EXPECT(ReadAllBytes(quick_dir / L"info.bin") == "OLD_QUICKSAVE_INFO_BIN");
    BW_EXPECT(!std::filesystem::exists(quick_dir / L"level02.bin"));

    // 2. Simulated CopyDataFrom OUTSIDE SaveGame (e.g. GameManager::LoadGame copying
    //    QuickSave -> Current): MUST delegate straight to vanilla orig without touching SaveGame logic!
    int load_game_orig_calls = 0;
    const auto load_dispatch = bw::DispatchSaveSlotCopyDataFrom(
        &cur_slot, &quick_slot,
        [&](bw::SaveSlotAbi* d, const bw::SaveSlotAbi* s) {
            ++load_game_orig_calls;
            BW_EXPECT(d == &cur_slot);
            BW_EXPECT(s == &quick_slot);
        },
        [&](bw::SaveSlotAbi*) -> bool {
            BW_EXPECT(false);
            return false;
        },
        &engine_slot_id_counter);
    BW_EXPECT(load_dispatch.succeeded);
    BW_EXPECT(load_dispatch.delegated_outside_save_game);
    BW_EXPECT(load_game_orig_calls == 1);

    // 3. Simulated CopyDataFrom mid-copy disk-full failure on file #2:
    //    QuickSave must remain 100% untouched with zero leftover .bwtmp files.
    g_failing_copy_state = {0, 2};
    const auto fail_copy = bw::ExecuteAtomicSaveSlotCopy(
        &quick_slot, &cur_slot,
        [&](bw::SaveSlotAbi* dst) {
            return bw::ExecuteSaveSlotSaveProtected(dst, mock_save_slot_save).commit.committed;
        },
        &engine_slot_id_counter,
        &MockFailingCopyFile);
    BW_EXPECT(!fail_copy.succeeded);
    BW_EXPECT(fail_copy.win32_error == ERROR_DISK_FULL);
    BW_EXPECT(engine_slot_id_counter == 5u);
    BW_EXPECT(quick_slot.reserved_08 == 2u);
    BW_EXPECT(ReadAllBytes(quick_dir / L"game.ds") == "OLD_QUICKSAVE_GAME_DS");
    BW_EXPECT(ReadAllBytes(quick_dir / L"level01.bin") == "OLD_LEVEL01_BIN");
    BW_EXPECT(ReadAllBytes(quick_dir / L"info.bin") == "OLD_QUICKSAVE_INFO_BIN");
    BW_EXPECT(!std::filesystem::exists(bw::MakeAtomicTempPath(quick_dir / L"game.ds")));
    BW_EXPECT(!std::filesystem::exists(bw::MakeAtomicTempPath(quick_dir / L"level02.bin")));
    BW_EXPECT(!std::filesystem::exists(bw::MakeAtomicTempPath(quick_dir / L"screen.tga")));

    // 4. Failure AFTER first file replacement (locked .bwbak on second file) AND zero-space
    //    rollback verification: first committed file must be restored cleanly from its backup!
    BW_EXPECT(WriteAllBytes(quick_dir / L"screen.tga", "OLD_SCREEN_TGA"));
    BW_EXPECT(WriteAllBytes(quick_dir / L"screen.tga.bwbak", "LOCKED_SCREEN_BAK"));
    {
        HANDLE h_lock = CreateFileW((quick_dir / L"screen.tga.bwbak").c_str(),
                                    GENERIC_READ | GENERIC_WRITE,
                                    0u,
                                    nullptr,
                                    OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL,
                                    nullptr);
        BW_EXPECT(h_lock != INVALID_HANDLE_VALUE);

        const auto partial_commit_fail = bw::ExecuteAtomicSaveSlotCopy(
            &quick_slot, &cur_slot,
            [&](bw::SaveSlotAbi* dst) {
                return bw::ExecuteSaveSlotSaveProtected(dst, mock_save_slot_save).commit.committed;
            },
            &engine_slot_id_counter,
            nullptr,
            /*force_zero_space_rollback_for_test=*/true);

        CloseHandle(h_lock);

        BW_EXPECT(!partial_commit_fail.succeeded);
        BW_EXPECT(partial_commit_fail.rollback_performed);
        BW_EXPECT(!partial_commit_fail.rollback_failed);
        BW_EXPECT(engine_slot_id_counter == 5u);
        BW_EXPECT(quick_slot.reserved_08 == 2u);
        BW_EXPECT(ReadAllBytes(quick_dir / L"game.ds") == "OLD_QUICKSAVE_GAME_DS");
        BW_EXPECT(ReadAllBytes(quick_dir / L"screen.tga") == "OLD_SCREEN_TGA");
        BW_EXPECT(ReadAllBytes(quick_dir / L"info.bin") == "OLD_QUICKSAVE_INFO_BIN");
        BW_EXPECT(!std::filesystem::exists(quick_dir / L"level02.bin"));
    }
    DeleteFileW((quick_dir / L"screen.tga.bwbak").c_str());

    // 5a. Exception thrown IMMEDIATELY after first file replacement (game.ds, index 0),
    //     e.g. simulated std::bad_alloc before subsequent files or info.bin save:
    //     MUST roll back game.ds, clean all remaining uncommitted .bwtmp files, leave
    //     info.bin and slot ID untouched, and poison the active SaveGame session so a
    //     trailing SaveSlot::Save is also skipped.
    bw::SaveSlotSaveProtectedResult after_exc_save{};
    bool caught_after_first_commit_exc = false;
    (void)bw::ExecuteSaveGameSessionProtected([&]() -> bool {
        try {
            (void)bw::ExecuteAtomicSaveSlotCopy(
                &quick_slot, &cur_slot,
                [&](bw::SaveSlotAbi* dst) {
                    return bw::ExecuteSaveSlotSaveProtected(dst, mock_save_slot_save)
                        .commit.committed;
                },
                &engine_slot_id_counter,
                nullptr,
                /*force_zero_space_rollback_for_test=*/false,
                [](size_t committed_index) {
                    if (committed_index == 0u) {
                        throw std::bad_alloc();
                    }
                });
        } catch (const std::bad_alloc&) {
            caught_after_first_commit_exc = true;
        }
        after_exc_save = bw::ExecuteSaveSlotSaveProtected(&quick_slot, mock_save_slot_save);
        return true;
    });
    BW_EXPECT(caught_after_first_commit_exc);
    BW_EXPECT(after_exc_save.skipped_prior_failure);
    BW_EXPECT(engine_slot_id_counter == 5u);
    BW_EXPECT(quick_slot.reserved_08 == 2u);
    BW_EXPECT(ReadAllBytes(quick_dir / L"game.ds") == "OLD_QUICKSAVE_GAME_DS");
    BW_EXPECT(ReadAllBytes(quick_dir / L"screen.tga") == "OLD_SCREEN_TGA");
    BW_EXPECT(ReadAllBytes(quick_dir / L"info.bin") == "OLD_QUICKSAVE_INFO_BIN");
    BW_EXPECT(!std::filesystem::exists(quick_dir / L"level02.bin"));
    BW_EXPECT(!std::filesystem::exists(bw::MakeAtomicTempPath(quick_dir / L"game.ds")));
    BW_EXPECT(!std::filesystem::exists(bw::MakeAtomicTempPath(quick_dir / L"level02.bin")));
    BW_EXPECT(!std::filesystem::exists(bw::MakeAtomicTempPath(quick_dir / L"screen.tga")));

    // 5b. Exception thrown by invoke_dst_save AFTER all payload files replaced:
    //     MUST roll back every replaced payload file and newly added file AND keep slot ID intact!
    bool caught_save_exc = false;
    try {
        (void)bw::ExecuteAtomicSaveSlotCopy(
            &quick_slot, &cur_slot,
            [&](bw::SaveSlotAbi*) -> bool {
                throw std::runtime_error("simulated metadata save exception");
            },
            &engine_slot_id_counter,
            nullptr,
            /*force_zero_space_rollback_for_test=*/true);
    } catch (const std::runtime_error&) {
        caught_save_exc = true;
    }
    BW_EXPECT(caught_save_exc);
    BW_EXPECT(engine_slot_id_counter == 5u);
    BW_EXPECT(quick_slot.reserved_08 == 2u);
    BW_EXPECT(ReadAllBytes(quick_dir / L"game.ds") == "OLD_QUICKSAVE_GAME_DS");
    BW_EXPECT(ReadAllBytes(quick_dir / L"screen.tga") == "OLD_SCREEN_TGA");
    BW_EXPECT(ReadAllBytes(quick_dir / L"info.bin") == "OLD_QUICKSAVE_INFO_BIN");
    BW_EXPECT(!std::filesystem::exists(quick_dir / L"level02.bin"));

    // 5c. Mandatory non-empty game.ds validation: missing game.ds, 0-byte game.ds, directory
    //     named game.ds, and empty staged game.ds.bwtmp MUST ALL abort before touching QuickSave
    //     (never writing new info.bin or deleting existing QuickSave/game.ds).
    {
        const std::filesystem::path bad_src_dir = td.dir / L"Saves" / L"BadCurrent";
        std::filesystem::create_directories(bad_src_dir);
        const std::string bad_src_ansi = WideToAnsiTest(bad_src_dir.wstring()) + "\\";
        bw::ScopedTmString s_bad_src(api, bad_src_ansi);
        bw::SaveSlotAbi bad_src_slot{};
        bad_src_slot.slot_path = *s_bad_src.Ptr();

        BW_EXPECT(WriteAllBytes(bad_src_dir / L"level02.bin", "ONLY_LEVEL_NO_GAME_DS"));

        // Case A: game.ds missing completely.
        const auto missing_game_res = bw::ExecuteAtomicSaveSlotCopy(
            &quick_slot, &bad_src_slot,
            [&](bw::SaveSlotAbi*) -> bool {
                BW_EXPECT(false);
                return true;
            },
            &engine_slot_id_counter);
        BW_EXPECT(!missing_game_res.succeeded);
        BW_EXPECT(ReadAllBytes(quick_dir / L"game.ds") == "OLD_QUICKSAVE_GAME_DS");
        BW_EXPECT(ReadAllBytes(quick_dir / L"info.bin") == "OLD_QUICKSAVE_INFO_BIN");
        BW_EXPECT(!std::filesystem::exists(quick_dir / L"level02.bin"));
        BW_EXPECT(engine_slot_id_counter == 5u);

        // Case B: game.ds exists with 0 bytes.
        BW_EXPECT(WriteAllBytes(bad_src_dir / L"game.ds", ""));
        const auto empty_game_res = bw::ExecuteAtomicSaveSlotCopy(
            &quick_slot, &bad_src_slot,
            [&](bw::SaveSlotAbi*) -> bool {
                BW_EXPECT(false);
                return true;
            },
            &engine_slot_id_counter);
        BW_EXPECT(!empty_game_res.succeeded);
        BW_EXPECT(ReadAllBytes(quick_dir / L"game.ds") == "OLD_QUICKSAVE_GAME_DS");
        BW_EXPECT(ReadAllBytes(quick_dir / L"info.bin") == "OLD_QUICKSAVE_INFO_BIN");
        BW_EXPECT(!std::filesystem::exists(quick_dir / L"level02.bin"));
        BW_EXPECT(engine_slot_id_counter == 5u);

        // Case C: game.ds is a directory rather than a regular file.
        DeleteFileW((bad_src_dir / L"game.ds").c_str());
        std::filesystem::create_directories(bad_src_dir / L"game.ds");
        const auto dir_game_res = bw::ExecuteAtomicSaveSlotCopy(
            &quick_slot, &bad_src_slot,
            [&](bw::SaveSlotAbi*) -> bool {
                BW_EXPECT(false);
                return true;
            },
            &engine_slot_id_counter);
        BW_EXPECT(!dir_game_res.succeeded);
        BW_EXPECT(ReadAllBytes(quick_dir / L"game.ds") == "OLD_QUICKSAVE_GAME_DS");
        BW_EXPECT(ReadAllBytes(quick_dir / L"info.bin") == "OLD_QUICKSAVE_INFO_BIN");
        BW_EXPECT(engine_slot_id_counter == 5u);

        // Case D: source game.ds is non-empty, but staging copy produces 0-byte .bwtmp.
        std::filesystem::remove_all(bad_src_dir / L"game.ds");
        BW_EXPECT(WriteAllBytes(bad_src_dir / L"game.ds", "NON_EMPTY_SRC_GAME_DS"));
        auto empty_tmp_copy = [](const std::filesystem::path&,
                                 const std::filesystem::path& dst_tmp,
                                 DWORD& out_err) -> bool {
            out_err = ERROR_SUCCESS;
            return WriteAllBytes(dst_tmp, "");
        };
        const auto empty_stage_res = bw::ExecuteAtomicSaveSlotCopy(
            &quick_slot, &bad_src_slot,
            [&](bw::SaveSlotAbi*) -> bool {
                BW_EXPECT(false);
                return true;
            },
            &engine_slot_id_counter,
            empty_tmp_copy);
        BW_EXPECT(!empty_stage_res.succeeded);
        BW_EXPECT(ReadAllBytes(quick_dir / L"game.ds") == "OLD_QUICKSAVE_GAME_DS");
        BW_EXPECT(ReadAllBytes(quick_dir / L"info.bin") == "OLD_QUICKSAVE_INFO_BIN");
        BW_EXPECT(!std::filesystem::exists(bw::MakeAtomicTempPath(quick_dir / L"game.ds")));
        BW_EXPECT(engine_slot_id_counter == 5u);

        // Case E: source slot directory does not exist / cannot be enumerated.
        const std::string missing_dir_ansi =
            WideToAnsiTest((td.dir / L"Saves" / L"DoesNotExist").wstring()) + "\\";
        bw::ScopedTmString s_missing_dir(api, missing_dir_ansi);
        bw::SaveSlotAbi missing_dir_slot{};
        missing_dir_slot.slot_path = *s_missing_dir.Ptr();
        const auto missing_dir_res = bw::ExecuteAtomicSaveSlotCopy(
            &quick_slot, &missing_dir_slot,
            [&](bw::SaveSlotAbi*) -> bool {
                BW_EXPECT(false);
                return true;
            },
            &engine_slot_id_counter);
        BW_EXPECT(!missing_dir_res.succeeded);
        BW_EXPECT(ReadAllBytes(quick_dir / L"game.ds") == "OLD_QUICKSAVE_GAME_DS");
        BW_EXPECT(ReadAllBytes(quick_dir / L"info.bin") == "OLD_QUICKSAVE_INFO_BIN");
        BW_EXPECT(engine_slot_id_counter == 5u);
    }

    // 6. Simulated full successful SaveGame sequence:
    //    Archive::Flush (Current/game.ds) + ~Archive()->Flush() (skipped) +
    //    CopyDataFrom(QuickSave, Current) + redundant SaveSlot::Save(QuickSave) (skipped).
    //    Verifies shared engine_slot_id_counter advances from 5 -> 6 (no duplicate with IDs 1..5!).
    bw::SaveSlotCopyResult ok_copy{};
    bw::SaveSlotSaveProtectedResult redundant_save{};
    const bool sg_ok = bw::ExecuteSaveGameSessionProtected([&]() -> bool {
        bw::ScopedTmString cur_game(api, current_path_ansi + "game.ds");
        bw::ArchiveAbi arch{};
        arch.root_chunk = &dummy_chunk;
        arch.file_name = *cur_game.Ptr();
        arch.write_mode = 1u;

        const auto f1 = bw::ExecuteArchiveFlushProtected(&arch, [&](bw::ArchiveAbi* a) {
            bw::FileOpenStructAbi open_st{};
            open_st.file_name = a->file_name;
            open_st.open_mode = 2u;
            bw::BaseFileAbi* bf = nullptr;
            BW_EXPECT(bw::RedirectAndWrapBaseFileIfActive(
                api, &open_st,
                [&](const bw::FileOpenStructAbi* st) { return OpenMockBaseFile(api, st); },
                bf));
            bw::RecordActiveChunkSaveResult(a->root_chunk, 0);
            const char payload[] = "FRESH_VALID_GAME_DS_V2";
            WriteThroughVtable(bf, payload, sizeof(payload) - 1u);
            DeleteThroughVtable(bf);
        });
        BW_EXPECT(f1.commit.committed);

        // ~Archive() duplicate flush skipped:
        const auto f2 = bw::ExecuteArchiveFlushProtected(&arch, [&](bw::ArchiveAbi*) {
            BW_EXPECT(false);
        });
        BW_EXPECT(f2.skipped_already_flushed);

        ok_copy = bw::DispatchSaveSlotCopyDataFrom(
            &quick_slot, &cur_slot,
            [](bw::SaveSlotAbi*, const bw::SaveSlotAbi*) { BW_EXPECT(false); },
            [&](bw::SaveSlotAbi* dst) {
                const auto sr = bw::ExecuteSaveSlotSaveProtected(dst, mock_save_slot_save);
                return sr.commit.committed;
            },
            &engine_slot_id_counter);

        // Second SaveSlot::Save right after CopyDataFrom in GameManager::SaveGame:
        redundant_save = bw::ExecuteSaveSlotSaveProtected(&quick_slot, mock_save_slot_save);
        return true;
    });

    BW_EXPECT(sg_ok);
    BW_EXPECT(ok_copy.succeeded);
    BW_EXPECT(!ok_copy.delegated_outside_save_game);
    BW_EXPECT(ok_copy.files_copied == 3u); // game.ds, level02.bin, screen.tga (NOT game.ds.bwbak!)
    BW_EXPECT(redundant_save.skipped_redundant_in_session);
    // Shared engine counter advanced from 5 -> 6 (unique against already-loaded IDs 1..5).
    BW_EXPECT(engine_slot_id_counter == 6u);
    BW_EXPECT(quick_slot.reserved_08 == 6u);
    BW_EXPECT(ReadAllBytes(quick_dir / L"game.ds") == "FRESH_VALID_GAME_DS_V2");
    BW_EXPECT(ReadAllBytes(quick_dir / L"game.ds.bwbak") == "OLD_QUICKSAVE_GAME_DS");
    BW_EXPECT(ReadAllBytes(quick_dir / L"level02.bin") == "NEW_LEVEL02_BIN");
    BW_EXPECT(ReadAllBytes(quick_dir / L"screen.tga") == "NEW_SCREEN_TGA");
    BW_EXPECT(!std::filesystem::exists(quick_dir / L"level01.bin")); // obsolete cleaned after commit
    BW_EXPECT(!std::filesystem::exists(quick_dir / L"game.ds.bwbak.bwbak"));
    BW_EXPECT(std::filesystem::file_size(quick_dir / L"info.bin") == expected_info_bytes);
    BW_EXPECT(ReadAllBytes(quick_dir / L"info.bin.bwbak") == "OLD_QUICKSAVE_INFO_BIN");

    // 4. Swallowed exception inside standalone SaveSlot::Save after 4 of 9 RawWrite calls.
    const std::filesystem::path info_tmp = bw::MakeAtomicTempPath(quick_dir / L"info.bin");
    const std::string saved_info_before = ReadAllBytes(quick_dir / L"info.bin");
    const auto half_res = bw::ExecuteAtomicSaveTransaction(
        bw::AtomicSaveKind::SaveSlotInfo,
        bw::BuildExpectedSaveSlotInfoPath(quick_path_ansi),
        nullptr,
        &quick_slot,
        [&]() {
            bw::ScopedTmString fn(api, bw::BuildExpectedSaveSlotInfoPath(quick_path_ansi));
            bw::FileOpenStructAbi open_st{};
            open_st.file_name = *fn.Ptr();
            open_st.open_mode = 2u;
            bw::BaseFileAbi* bf = nullptr;
            BW_EXPECT(bw::RedirectAndWrapBaseFileIfActive(
                api, &open_st,
                [&](const bw::FileOpenStructAbi* st) { return OpenMockBaseFile(api, st); },
                bf));
            const char hdr[32]{};
            const uint32_t dlen = static_cast<uint32_t>(s_date.View().size());
            write_field(bf, hdr, 32u);
            write_field(bf, &dlen, 4u);
            write_field(bf, s_date.View().data(), dlen);
            write_field(bf, &quick_slot.slot_type, 4u);
            DeleteThroughVtable(bf);
            BW_EXPECT(std::filesystem::exists(info_tmp));
            BW_EXPECT(std::filesystem::file_size(info_tmp) > 0u);
        });
    BW_EXPECT(!half_res.committed);
    BW_EXPECT(half_res.temp_cleaned_up);
    BW_EXPECT(!std::filesystem::exists(info_tmp));
    BW_EXPECT(ReadAllBytes(quick_dir / L"info.bin") == saved_info_before);

    // 5. Relative path resolution via TMPackFileManager -> BaseFileAbi::resolved_path.
    const std::filesystem::path rel_root = td.dir / L"write_root";
    std::filesystem::create_directories(rel_root / L"Saves");
    const std::filesystem::path rel_target = rel_root / L"Saves" / L"variables.cfg";
    BW_EXPECT(WriteAllBytes(rel_target, "OLD_VARS"));

    const auto rel_res = bw::ExecuteAtomicSaveTransaction(
        bw::AtomicSaveKind::ArchiveFlush,
        "Saves/variables.cfg",
        &dummy_chunk,
        nullptr,
        [&]() {
            bw::ScopedTmString fn(api, "Saves/variables.cfg");
            bw::FileOpenStructAbi open_st{};
            open_st.file_name = *fn.Ptr();
            open_st.open_mode = 2u;

            bw::BaseFileAbi* bf = nullptr;
            BW_EXPECT(bw::RedirectAndWrapBaseFileIfActive(
                api, &open_st,
                [&](const bw::FileOpenStructAbi* st) {
                    return OpenMockBaseFile(api, st, rel_root);
                },
                bf,
                WideToAnsiTest(rel_root.wstring())));
            bw::RecordActiveChunkSaveResult(&dummy_chunk, 0);
            const char data[] = "NEW_VARS_OK";
            WriteThroughVtable(bf, data, sizeof(data) - 1u);
            DeleteThroughVtable(bf);
        });

    BW_EXPECT(rel_res.committed);
    BW_EXPECT(rel_res.backup_written);
    BW_EXPECT(ReadAllBytes(rel_target) == "NEW_VARS_OK");
    BW_EXPECT(ReadAllBytes(bw::MakeAtomicBackupPath(rel_target)) == "OLD_VARS");
    BW_EXPECT(!std::filesystem::exists(bw::MakeAtomicTempPath(rel_target)));

    FakeTmStringEnv::s_current = nullptr;
}

BW_TEST(SaveSafetyExceptionBeforeProxyRegistrationClosesHandleAndCleansTemp) {
    // Regression test: if an exception (e.g. std::bad_alloc during resolved_path conversion
    // or g_tracked_files insertion) occurs AFTER invoke_orig opens .bwtmp without
    // FILE_SHARE_DELETE and BEFORE proxy registration completes, cleanup MUST close the
    // Win32 file handle once (preventing double-close) BEFORE deleting .bwtmp, leaving the
    // previous save and info.bin completely untouched.
    TempDirGuard td(L"exc_before_proxy_reg");
    const std::filesystem::path current_dir = td.dir / L"Saves" / L"Current";
    const std::filesystem::path quick_dir = td.dir / L"Saves" / L"QuickSave";
    std::filesystem::create_directories(current_dir);
    std::filesystem::create_directories(quick_dir);

    const std::filesystem::path cur_game_path = current_dir / L"game.ds";
    const std::filesystem::path cur_game_tmp = bw::MakeAtomicTempPath(cur_game_path);
    BW_EXPECT(WriteAllBytes(cur_game_path, "VALID_CURRENT_GAME_DS_BEFORE_EXC"));
    BW_EXPECT(WriteAllBytes(quick_dir / L"game.ds", "VALID_QUICKSAVE_GAME_DS"));
    BW_EXPECT(WriteAllBytes(quick_dir / L"info.bin", "VALID_QUICKSAVE_INFO_BIN"));

    FakeTmStringEnv env;
    FakeTmStringEnv::s_current = &env;
    const bw::TmRtlApi api = env.MakeApi();

    const std::string cur_path_ansi = WideToAnsiTest(current_dir.wstring()) + "\\";
    const std::string quick_path_ansi = WideToAnsiTest(quick_dir.wstring()) + "\\";
    bw::ScopedTmString s_cur_path(api, cur_path_ansi);
    bw::ScopedTmString s_quick_path(api, quick_path_ansi);
    bw::ScopedTmString s_cur_game(api, cur_path_ansi + "game.ds");

    bw::SaveSlotAbi cur_slot{};
    cur_slot.slot_path = *s_cur_path.Ptr();
    bw::SaveSlotAbi quick_slot{};
    quick_slot.slot_path = *s_quick_path.Ptr();
    quick_slot.reserved_08 = 4u;
    uint32_t engine_slot_id_counter = 7u;

    int dummy_chunk = 1;
    bw::ArchiveAbi arch{};
    arch.root_chunk = &dummy_chunk;
    arch.file_name = *s_cur_game.Ptr();
    arch.write_mode = 1u;

    bw::BaseFileAbi* captured_bf = nullptr;
    bool hook_saw_open_unproxied_handle = false;
    bool caught_bad_alloc = false;
    bw::SaveSlotCopyResult blocked_copy{};
    bw::SaveSlotSaveProtectedResult blocked_save{};

    const bool sg_res = bw::ExecuteSaveGameSessionProtected([&]() -> bool {
        try {
            (void)bw::ExecuteArchiveFlushProtected(&arch, [&](bw::ArchiveAbi* a) {
                bw::FileOpenStructAbi open_st{};
                open_st.file_name = a->file_name;
                open_st.open_mode = 2u;
                bw::BaseFileAbi* bf = nullptr;
                (void)bw::RedirectAndWrapBaseFileIfActive(
                    api,
                    &open_st,
                    [&](const bw::FileOpenStructAbi* st) {
                        bw::BaseFileAbi* opened = OpenMockBaseFile(api, st);
                        captured_bf = opened;
                        return opened;
                    },
                    bf,
                    {},
                    [&](bw::BaseFileAbi* opened) {
                        hook_saw_open_unproxied_handle =
                            (opened != nullptr &&
                             opened->file_handle != INVALID_HANDLE_VALUE &&
                             opened->vtable == g_mock_base_file_vtable &&
                             std::filesystem::exists(cur_game_tmp));
                        throw std::bad_alloc();
                    });
            });
        } catch (const std::bad_alloc&) {
            caught_bad_alloc = true;
        }

        // Subsequent CopyDataFrom and SaveSlot::Save in the same session must be blocked.
        blocked_copy = bw::DispatchSaveSlotCopyDataFrom(
            &quick_slot,
            &cur_slot,
            [](bw::SaveSlotAbi*, const bw::SaveSlotAbi*) { BW_EXPECT(false); },
            [](bw::SaveSlotAbi*) -> bool {
                BW_EXPECT(false);
                return false;
            },
            &engine_slot_id_counter);
        blocked_save = bw::ExecuteSaveSlotSaveProtected(
            &quick_slot,
            [](bw::SaveSlotAbi*) { BW_EXPECT(false); });
        return true;
    });

    BW_EXPECT(!sg_res);
    BW_EXPECT(hook_saw_open_unproxied_handle);
    BW_EXPECT(caught_bad_alloc);
    BW_EXPECT(arch.write_mode == 0u);
    BW_EXPECT(captured_bf != nullptr);
    if (captured_bf != nullptr) {
        // Handle was closed by unwind cleanup BEFORE DeleteFileW, and vtable was never hijacked.
        BW_EXPECT(captured_bf->file_handle == INVALID_HANDLE_VALUE);
        BW_EXPECT(captured_bf->vtable == g_mock_base_file_vtable);
        auto* mf = reinterpret_cast<MockBaseFile*>(captured_bf);
        // Destroying BaseFile later must NOT close the handle a second time (no double-close).
        using DtorFn = void*(__thiscall*)(bw::BaseFileAbi*, uint32_t);
        auto dtor = reinterpret_cast<DtorFn>(captured_bf->vtable[0]);
        dtor(captured_bf, 0u);
        BW_EXPECT(!mf->closed_handle_in_dtor);
        delete mf;
    }
    // Because MockBaseFile opens without FILE_SHARE_DELETE, non-existence of .bwtmp proves
    // the OS file handle was closed strictly before DeleteFileW executed.
    BW_EXPECT(!std::filesystem::exists(cur_game_tmp));
    BW_EXPECT(ReadAllBytes(cur_game_path) == "VALID_CURRENT_GAME_DS_BEFORE_EXC");
    BW_EXPECT(blocked_copy.aborted_prior_failure);
    BW_EXPECT(blocked_save.skipped_prior_failure);
    BW_EXPECT(engine_slot_id_counter == 7u);
    BW_EXPECT(quick_slot.reserved_08 == 4u);
    BW_EXPECT(ReadAllBytes(quick_dir / L"game.ds") == "VALID_QUICKSAVE_GAME_DS");
    BW_EXPECT(ReadAllBytes(quick_dir / L"info.bin") == "VALID_QUICKSAVE_INFO_BIN");

    FakeTmStringEnv::s_current = nullptr;
}

BW_TEST(SaveSafetyExceptionAfterFirstStagedTempFileCleansAllTempsAndPreservesSlot) {
    // Regression test: if an exception (e.g. std::bad_alloc) is thrown during SaveSlot::CopyDataFrom
    // staging IMMEDIATELY AFTER creating the first .bwtmp file, RunWithAbnormalCleanup MUST delete
    // all created .bwtmp files using pre-allocated pending paths with zero extra allocations,
    // poison the active SaveGame session, and leave the previous save and info.bin untouched.
    TempDirGuard td(L"exc_after_first_staged_tmp");
    const std::filesystem::path current_dir = td.dir / L"Saves" / L"Current";
    const std::filesystem::path quick_dir = td.dir / L"Saves" / L"QuickSave";
    std::filesystem::create_directories(current_dir);
    std::filesystem::create_directories(quick_dir);

    BW_EXPECT(WriteAllBytes(current_dir / L"game.ds", "NEW_STAGED_GAME_DS"));
    BW_EXPECT(WriteAllBytes(current_dir / L"level02.bin", "NEW_STAGED_LEVEL02"));
    BW_EXPECT(WriteAllBytes(current_dir / L"screen.tga", "NEW_STAGED_SCREEN"));

    BW_EXPECT(WriteAllBytes(quick_dir / L"game.ds", "OLD_VALID_GAME_DS"));
    BW_EXPECT(WriteAllBytes(quick_dir / L"level01.bin", "OLD_VALID_LEVEL01"));
    BW_EXPECT(WriteAllBytes(quick_dir / L"info.bin", "OLD_VALID_INFO_BIN"));

    FakeTmStringEnv env;
    FakeTmStringEnv::s_current = &env;
    const bw::TmRtlApi api = env.MakeApi();

    const std::string cur_path_ansi = WideToAnsiTest(current_dir.wstring()) + "\\";
    const std::string quick_path_ansi = WideToAnsiTest(quick_dir.wstring()) + "\\";
    bw::ScopedTmString s_cur_path(api, cur_path_ansi);
    bw::ScopedTmString s_quick_path(api, quick_path_ansi);

    bw::SaveSlotAbi cur_slot{};
    cur_slot.slot_path = *s_cur_path.Ptr();
    bw::SaveSlotAbi quick_slot{};
    quick_slot.slot_path = *s_quick_path.Ptr();
    quick_slot.reserved_08 = 3u;
    uint32_t engine_slot_id_counter = 9u;

    const std::filesystem::path first_tmp = bw::MakeAtomicTempPath(quick_dir / L"game.ds");
    bool hook_saw_first_tmp_on_disk = false;
    bool caught_bad_alloc = false;
    bw::SaveSlotSaveProtectedResult trailing_save{};

    const bool sg_res = bw::ExecuteSaveGameSessionProtected([&]() -> bool {
        try {
            (void)bw::ExecuteAtomicSaveSlotCopy(
                &quick_slot,
                &cur_slot,
                [](bw::SaveSlotAbi*) -> bool {
                    BW_EXPECT(false);
                    return true;
                },
                &engine_slot_id_counter,
                nullptr,
                /*force_zero_space_rollback_for_test=*/false,
                {},
                [&](size_t staged_index) {
                    if (staged_index == 0u) {
                        hook_saw_first_tmp_on_disk =
                            std::filesystem::exists(first_tmp) &&
                            std::filesystem::file_size(first_tmp) > 0u;
                        throw std::bad_alloc();
                    }
                });
        } catch (const std::bad_alloc&) {
            caught_bad_alloc = true;
        }

        trailing_save = bw::ExecuteSaveSlotSaveProtected(
            &quick_slot,
            [](bw::SaveSlotAbi*) { BW_EXPECT(false); });
        return true;
    });

    BW_EXPECT(!sg_res);
    BW_EXPECT(hook_saw_first_tmp_on_disk);
    BW_EXPECT(caught_bad_alloc);
    BW_EXPECT(trailing_save.skipped_prior_failure);
    BW_EXPECT(!std::filesystem::exists(first_tmp));
    BW_EXPECT(!std::filesystem::exists(bw::MakeAtomicTempPath(quick_dir / L"level02.bin")));
    BW_EXPECT(!std::filesystem::exists(bw::MakeAtomicTempPath(quick_dir / L"screen.tga")));
    BW_EXPECT(ReadAllBytes(quick_dir / L"game.ds") == "OLD_VALID_GAME_DS");
    BW_EXPECT(ReadAllBytes(quick_dir / L"level01.bin") == "OLD_VALID_LEVEL01");
    BW_EXPECT(ReadAllBytes(quick_dir / L"info.bin") == "OLD_VALID_INFO_BIN");
    BW_EXPECT(!std::filesystem::exists(quick_dir / L"level02.bin"));
    BW_EXPECT(!std::filesystem::exists(quick_dir / L"screen.tga"));
    BW_EXPECT(engine_slot_id_counter == 9u);
    BW_EXPECT(quick_slot.reserved_08 == 3u);

    FakeTmStringEnv::s_current = nullptr;
}

BW_TEST(SaveSafetyCrashReportFormattingIncludesModeEditionDepotAndRegisters) {
    bw::CrashReportData data{};
    data.timestamp_utc = "2026-12-23T09:15:00Z";
    data.process_id = 4242u;
    data.thread_id = 8484u;
    data.launch_mode = bw::LaunchMode::Original;
    data.edition = bw::GameEdition::SteamEn2006;
    data.depot_id = std::string(bw::GetSteamDepotId(data.edition));
    data.active_save_context = "Archive::Flush Saves/QuickSave/game.ds";
    data.exception_code = EXCEPTION_ACCESS_VIOLATION;
    data.exception_flags = 0u;
    data.exception_address = 0x69089812u;
    data.has_av_details = true;
    data.av_access_type = 0u;
    data.av_target_address = 0x00000018u;
    data.fault_module_name = "TMShooter.dll";
    data.fault_module_rva = 0x00089812u;
    data.eax = 0x11111111u;
    data.ebx = 0x22222222u;
    data.ecx = 0x33333333u;
    data.edx = 0x44444444u;
    data.esi = 0x55555555u;
    data.edi = 0x66666666u;
    data.ebp = 0x77777777u;
    data.esp = 0x88888888u;
    data.eip = 0x69089812u;
    data.eflags = 0x00010246u;
    data.frames.push_back(bw::CrashFrameInfo{0x69089812u, "TMShooter.dll", 0x00089812u, "", 0u});
    data.frames.push_back(bw::CrashFrameInfo{0x68023100u, "TMKernel.dll", 0x00023100u, "", 0u});
    data.minidump_filename = "bw_crash_20261223_091500_000.dmp";
    data.minidump_written = true;

    const std::string text = bw::FormatCrashReport(data);

    BW_EXPECT(text.find("LaunchMode:   original") != std::string::npos);
    BW_EXPECT(text.find("Edition:      Steam EN 2006") != std::string::npos);
    BW_EXPECT(text.find("Depot:        3341441") != std::string::npos);
    BW_EXPECT(text.find("ActiveSave:   Archive::Flush Saves/QuickSave/game.ds") != std::string::npos);
    BW_EXPECT(text.find("0xC0000005 (EXCEPTION_ACCESS_VIOLATION)") != std::string::npos);
    BW_EXPECT(text.find("TMShooter.dll+0x00089812") != std::string::npos);
    BW_EXPECT(text.find("AccessInfo:   READ at 0x00000018") != std::string::npos);
    BW_EXPECT(text.find("EAX=0x11111111 EBX=0x22222222 ECX=0x33333333 EDX=0x44444444") != std::string::npos);
    BW_EXPECT(text.find("EIP=0x69089812 EFLAGS=0x00010246") != std::string::npos);
    BW_EXPECT(text.find("#00 0x69089812 TMShooter.dll+0x00089812") != std::string::npos);
    BW_EXPECT(text.find("#01 0x68023100 TMKernel.dll+0x00023100") != std::string::npos);
    BW_EXPECT(text.find("Minidump:     bw_crash_20261223_091500_000.dmp (ok)") != std::string::npos);
    BW_EXPECT(text.find("\xE2\x80\x94") == std::string::npos);

    bw::CrashReportData ru_data{};
    ru_data.launch_mode = bw::LaunchMode::Edition;
    ru_data.edition = bw::GameEdition::SteamRu2005;
    const std::string ru_text = bw::FormatCrashReport(ru_data);
    BW_EXPECT(ru_text.find("LaunchMode:   edition") != std::string::npos);
    BW_EXPECT(ru_text.find("Edition:      Steam RU 2005") != std::string::npos);
    BW_EXPECT(ru_text.find("Depot:        3341442") != std::string::npos);
}

BW_TEST(SaveSafetyCrashDiagnosticsWritesLogAndDynamicMinidump) {
    TempDirGuard td(L"crash_diag");

    bw::CrashHandlerConfig cfg{};
    cfg.logs_dir = td.dir / L"logs";
    cfg.launch_mode = bw::LaunchMode::Original;
    cfg.edition = bw::GameEdition::SteamRu2005;
    cfg.write_minidump = true;

    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_FULL;
    RtlCaptureContext(&ctx);

    EXCEPTION_RECORD er{};
    er.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
    er.ExceptionFlags = 0u;
    er.ExceptionAddress = reinterpret_cast<PVOID>(static_cast<uintptr_t>(ctx.Eip));
    er.NumberParameters = 2u;
    er.ExceptionInformation[0] = 1u; // WRITE
    er.ExceptionInformation[1] = 0xDEADBEEFu;

    EXCEPTION_POINTERS ep{};
    ep.ExceptionRecord = &er;
    ep.ContextRecord = &ctx;

    const bw::CrashWriteResult res = bw::WriteCrashDiagnostics(cfg, &ep);
    BW_EXPECT(res.log_written);
    BW_EXPECT(res.minidump_written);
    BW_EXPECT(std::filesystem::exists(res.log_path));
    BW_EXPECT(std::filesystem::exists(res.minidump_path));

    const std::string log_text = ReadAllBytes(res.log_path);
    BW_EXPECT(log_text.find("LaunchMode:   original") != std::string::npos);
    BW_EXPECT(log_text.find("Edition:      Steam RU 2005") != std::string::npos);
    BW_EXPECT(log_text.find("Depot:        3341442") != std::string::npos);
    BW_EXPECT(log_text.find("EXCEPTION_ACCESS_VIOLATION") != std::string::npos);
    BW_EXPECT(log_text.find("WRITE at 0xDEADBEEF") != std::string::npos);
    BW_EXPECT(log_text.find("bw_tests.exe+0x") != std::string::npos);
    BW_EXPECT(log_text.find("(ok)") != std::string::npos);

    const std::string dmp = ReadAllBytes(res.minidump_path);
    BW_EXPECT(dmp.size() >= 64u);
    BW_EXPECT(dmp.size() >= 4u && dmp.substr(0u, 4u) == "MDMP");
}

BW_TEST(SaveSafetyCrashCaptureRunsBeforeOuterKernelSehSwallow) {
    // Regression test for TMKernel.dll::kernel::Run's outer __except(EXCEPTION_EXECUTE_HANDLER)
    // which swallows faults on the main game thread and calls TerminateProcess before
    // SetUnhandledExceptionFilter can ever fire.
    TempDirGuard td(L"pre_kernel_seh");

    bw::CrashHandlerConfig cfg{};
    cfg.logs_dir = td.dir / L"logs";
    cfg.launch_mode = bw::LaunchMode::Original;
    cfg.edition = bw::GameEdition::SteamEn2006;
    cfg.write_minidump = true;

    BW_EXPECT(bw::InstallCrashHandler(cfg));

    DWORD outer_code = 0u;
    const bool outer_caught = SimulateOuterKernelRunSehSwallow(outer_code);

    bw::UninstallCrashHandler();

    BW_EXPECT(outer_caught);
    BW_EXPECT(outer_code == EXCEPTION_ACCESS_VIOLATION);

    const std::filesystem::path log_path = cfg.logs_dir / L"bw_crash.log";
    BW_EXPECT(std::filesystem::exists(log_path));
    const std::string log_text = ReadAllBytes(log_path);
    BW_EXPECT(log_text.find("LaunchMode:   original") != std::string::npos);
    BW_EXPECT(log_text.find("Edition:      Steam EN 2006") != std::string::npos);
    BW_EXPECT(log_text.find("Depot:        3341441") != std::string::npos);
    BW_EXPECT(log_text.find("EXCEPTION_ACCESS_VIOLATION") != std::string::npos);
    BW_EXPECT(log_text.find("READ at 0x12345678") != std::string::npos);
    BW_EXPECT(log_text.find("Minidump:") != std::string::npos);
    BW_EXPECT(log_text.find("(ok)") != std::string::npos);

    // Verify a real MDMP minidump was produced before the outer SEH handler swallowed the fault.
    bool found_valid_dmp = false;
    for (const auto& entry : std::filesystem::directory_iterator(cfg.logs_dir)) {
        if (entry.is_regular_file() && entry.path().extension() == L".dmp") {
            const std::string dmp = ReadAllBytes(entry.path());
            if (dmp.size() >= 64u && dmp.substr(0u, 4u) == "MDMP") {
                found_valid_dmp = true;
                break;
            }
        }
    }
    BW_EXPECT(found_valid_dmp);
}

BW_TEST(SaveSafetyCrashFilterChainingAndRecursiveFaultGuard) {
    TempDirGuard td(L"crash_filter");

    g_prev_filter_calls.store(0, std::memory_order_release);
    g_prev_filter_trigger_recursion.store(true, std::memory_order_release);
    g_recursive_call_result.store(-1, std::memory_order_release);

    LPTOP_LEVEL_EXCEPTION_FILTER saved_outer =
        SetUnhandledExceptionFilter(&MockPreviousExceptionFilter);

    bw::CrashHandlerConfig cfg{};
    cfg.logs_dir = td.dir / L"logs";
    cfg.launch_mode = bw::LaunchMode::Edition;
    cfg.edition = bw::GameEdition::SteamEn2006;
    cfg.write_minidump = false;

    BW_EXPECT(bw::InstallCrashHandler(cfg));
    BW_EXPECT(bw::IsCrashHandlerInstalled());

    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_FULL;
    RtlCaptureContext(&ctx);
    EXCEPTION_RECORD er{};
    er.ExceptionCode = EXCEPTION_ILLEGAL_INSTRUCTION;
    er.ExceptionAddress = reinterpret_cast<PVOID>(static_cast<uintptr_t>(ctx.Eip));
    EXCEPTION_POINTERS ep{&er, &ctx};

    const LONG rc = bw::InvokeInstalledCrashFilterForTest(&ep);
    BW_EXPECT(rc == EXCEPTION_CONTINUE_EXECUTION);
    BW_EXPECT(g_prev_filter_calls.load(std::memory_order_acquire) == 1);
    BW_EXPECT(g_recursive_call_result.load(std::memory_order_acquire) == EXCEPTION_CONTINUE_SEARCH);
    BW_EXPECT(std::filesystem::exists(cfg.logs_dir / L"bw_crash.log"));

    bw::UninstallCrashHandler();
    BW_EXPECT(!bw::IsCrashHandlerInstalled());
    SetUnhandledExceptionFilter(saved_outer);
}

BW_TEST(SaveSafetyDllHasZeroStaticDbgHelpImport) {
    const std::filesystem::path exe_dir = bw::GetModuleDirectory(nullptr);
    const std::filesystem::path dll_path = exe_dir / L"UtopiaCityBW.dll";

    bool file_ok = false;
    const bool imports_dbghelp = Pe32ImportsDll(dll_path, "dbghelp.dll", file_ok);
    BW_EXPECT_MSG(file_ok, "Failed to inspect built UtopiaCityBW.dll PE32 import table");
    BW_EXPECT_MSG(!imports_dbghelp,
                  "UtopiaCityBW.dll must load DbgHelp.dll dynamically with zero static import");
}

BW_TEST(SaveSafetyResolveSlotIdCounterDecoderAndDualDepotParity) {
    // 1. Synthetic test of E9 thunk + A1 <ptr> 40 A3 <ptr> 8B CE 89 46 08 decoding.
    //    Buffer is 80 bytes so scanning up to 64 bytes from synth+16 stays strictly in-bounds.
    uint32_t fake_counter = 42u;
    const uint32_t fake_addr = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&fake_counter));
    uint8_t synth[80]{};
    // 5-byte E9 jump from offset 0 to offset 16 (rel = 11).
    synth[0] = 0xE9u;
    const int32_t rel = 11;
    std::memcpy(synth + 1u, &rel, 4u);
    // Body at offset 16 + 23 = 39:
    synth[39] = 0xA1u;
    std::memcpy(synth + 40u, &fake_addr, 4u);
    synth[44] = 0x40u;
    synth[45] = 0xA3u;
    std::memcpy(synth + 46u, &fake_addr, 4u);
    synth[50] = 0x8Bu;
    synth[51] = 0xCEu;
    synth[52] = 0x89u;
    synth[53] = 0x46u;
    synth[54] = 0x08u;

    BW_EXPECT(bw::ResolveSaveSlotIdCounterFromCode(synth, 64u) == &fake_counter);
    BW_EXPECT(bw::ResolveSaveSlotIdCounterFromCode(synth + 16u, 64u) == &fake_counter);
    BW_EXPECT(bw::ResolveSaveSlotIdCounterFromCode(nullptr) == nullptr);

    // Corrupt second address -> must fail closed without out-of-bounds read.
    synth[46] ^= 0xFFu;
    BW_EXPECT(bw::ResolveSaveSlotIdCounterFromCode(synth, 64u) == nullptr);

    // 2. Verify EN & RU TMShooter.dll SaveSlot::CopyDataFrom decode exact counter VA 0x69354EF0.
    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");
    auto verify_counter = [](const char* label, const std::string& bin_dir) {
        if (bin_dir.empty()) {
            return;
        }
        const std::filesystem::path shooter = std::filesystem::path(bin_dir) / "TMShooter.dll";
        std::vector<uint8_t> buf;
        const IMAGE_NT_HEADERS32* nt = nullptr;
        const IMAGE_SECTION_HEADER* secs = nullptr;
        BW_EXPECT_MSG(LoadPe32Bytes(shooter, buf, nt, secs),
                      std::string(label) + " TMShooter.dll unreadable");
        if (!nt) {
            return;
        }
        const auto& exp_dir_entry = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        size_t exp_off = 0u;
        BW_EXPECT(Pe32RvaToOffset(nt, secs, exp_dir_entry.VirtualAddress, buf.size(), exp_off));
        const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(buf.data() + exp_off);
        size_t names_off = 0u, ords_off = 0u, funcs_off = 0u;
        BW_EXPECT(Pe32RvaToOffset(nt, secs, exp->AddressOfNames, buf.size(), names_off));
        BW_EXPECT(Pe32RvaToOffset(nt, secs, exp->AddressOfNameOrdinals, buf.size(), ords_off));
        BW_EXPECT(Pe32RvaToOffset(nt, secs, exp->AddressOfFunctions, buf.size(), funcs_off));

        const auto* name_rvas = reinterpret_cast<const uint32_t*>(buf.data() + names_off);
        const auto* ords = reinterpret_cast<const uint16_t*>(buf.data() + ords_off);
        const auto* func_rvas = reinterpret_cast<const uint32_t*>(buf.data() + funcs_off);

        uint32_t copy_rva = 0u;
        for (uint32_t i = 0u; i < exp->NumberOfNames; ++i) {
            size_t s_off = 0u;
            if (!Pe32RvaToOffset(nt, secs, name_rvas[i], buf.size(), s_off)) {
                continue;
            }
            const char* s = reinterpret_cast<const char*>(buf.data() + s_off);
            const void* nul = std::memchr(s, '\0', buf.size() - s_off);
            if (nul != nullptr &&
                std::string_view(s, static_cast<size_t>(static_cast<const char*>(nul) - s)) ==
                    bw::kExportSaveSlotCopyDataFrom) {
                copy_rva = func_rvas[ords[i]];
                break;
            }
        }
        BW_EXPECT_MSG(copy_rva != 0u, std::string(label) + " CopyDataFrom export RVA not found");
        size_t thunk_off = 0u;
        BW_EXPECT(Pe32RvaToOffset(nt, secs, copy_rva, buf.size(), thunk_off));
        BW_EXPECT(buf[thunk_off] == 0xE9u);
        int32_t jmp_rel = 0;
        std::memcpy(&jmp_rel, buf.data() + thunk_off + 1u, 4u);
        const uint32_t body_rva = copy_rva + 5u + static_cast<uint32_t>(jmp_rel);
        size_t body_off = 0u;
        BW_EXPECT(Pe32RvaToOffset(nt, secs, body_rva, buf.size(), body_off));
        uint32_t* decoded = bw::ResolveSaveSlotIdCounterFromCode(buf.data() + body_off);
        BW_EXPECT_MSG(reinterpret_cast<uintptr_t>(decoded) == 0x69354EF0u,
                      std::string(label) + " CopyDataFrom counter VA mismatch");
    };
    verify_counter("Steam EN 2006", en_bin);
    verify_counter("Steam RU 2005", ru_bin);
}

BW_TEST(SaveSafetyDualDepotPe32ExportsAndAoBSignaturesPresent) {
    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");
    if (en_bin.empty() && ru_bin.empty()) {
        std::printf("  [SKIP] BW_STEAM_EN_BIN / BW_STEAM_RU_BIN not set\n");
        return;
    }

    auto verify_depot = [](const char* label, const std::string& bin_dir, bool is_en) {
        if (bin_dir.empty()) {
            return;
        }
        const std::filesystem::path tmrtl = std::filesystem::path(bin_dir) / "TMRtl.dll";
        for (const char* sym : bw::kSaveSafetyTmRtlExports) {
            bool ok = false;
            const bool found = Pe32ExportsSymbol(tmrtl, sym, ok);
            BW_EXPECT_MSG(ok, std::string(label) + " TMRtl.dll unreadable");
            BW_EXPECT_MSG(found, std::string(label) + " TMRtl.dll missing export: " + sym);
        }

        const std::filesystem::path shooter = std::filesystem::path(bin_dir) / "TMShooter.dll";
        for (const char* sym : bw::kSaveSafetyTmShooterExports) {
            bool ok = false;
            const bool found = Pe32ExportsSymbol(shooter, sym, ok);
            BW_EXPECT_MSG(ok, std::string(label) + " TMShooter.dll unreadable");
            BW_EXPECT_MSG(found, std::string(label) + " TMShooter.dll missing export: " + sym);
        }

        // Verify 1:1 ASLR/.reloc-safe AoB signatures on both depots.
        for (const auto& sig : bw::kStage2SaveSafetySignatures) {
            const std::filesystem::path dll_path = std::filesystem::path(bin_dir) / sig.module_name;
            const auto pat = bw::AoBPattern::Parse(sig.pattern);
            BW_EXPECT_MSG(pat.has_value(), std::string(sig.name) + ": pattern parse failed");
            if (!pat.has_value()) {
                continue;
            }
            const bw::PeFileScanResult scan = bw::ScanPeFile(dll_path, *pat);
            BW_EXPECT_MSG(scan.ok, std::string(label) + " " + sig.name + ": " + scan.error);
            if (!scan.ok) {
                continue;
            }
            const uint32_t expected_va = is_en ? sig.expected_en_va : sig.expected_ru_va;
            BW_EXPECT_MSG(scan.matches.size() == 1u,
                          std::string(label) + " " + sig.name + ": expected 1 hit");
            if (scan.matches.size() == 1u) {
                BW_EXPECT_MSG(scan.matches[0].preferred_va == expected_va,
                              std::string(label) + " " + sig.name + ": VA mismatch");

                std::vector<uint32_t> relocs;
                BW_EXPECT_MSG(ExtractPe32RelocationRvas(dll_path, relocs),
                              std::string(label) + " " + sig.module_name + ": .reloc parse failed");
                const uint32_t m_start = scan.matches[0].rva;
                const uint32_t m_end = m_start + static_cast<uint32_t>(pat->Size());
                for (uint32_t reloc_rva : relocs) {
                    const uint32_t r_end = reloc_rva + 4u;
                    if (r_end <= m_start || reloc_rva >= m_end) {
                        continue;
                    }
                    const uint32_t ov_start = std::max(m_start, reloc_rva);
                    const uint32_t ov_end = std::min(m_end, r_end);
                    for (uint32_t r = ov_start; r < ov_end; ++r) {
                        BW_EXPECT_MSG(pat->mask[static_cast<size_t>(r - m_start)] == 0u,
                                      std::string(label) + " " + sig.name +
                                          ": unmasked PE relocation byte");
                    }
                }
            }
        }
    };

    verify_depot("Steam EN 2006", en_bin, /*is_en=*/true);
    verify_depot("Steam RU 2005", ru_bin, /*is_en=*/false);
}
