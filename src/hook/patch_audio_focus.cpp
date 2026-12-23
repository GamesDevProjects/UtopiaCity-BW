#include "hook/patch_audio_focus.h"

#include "common/bw_aob.h"
#include "common/bw_logger.h"
#include "hook/patch_vfs_profile.h"

#include <audiopolicy.h>
#include <mmdeviceapi.h>
#include <objbase.h>
#include <unknwn.h>
#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace bw {

// ---------------------------------------------------------------------------
// WasapiCallbackContext::Impl (shared lifetime for worker + COM callbacks)
// ---------------------------------------------------------------------------

struct WasapiCallbackContext::Impl {
    DWORD process_id = 0;
    std::atomic<bool> alive{false};
    std::atomic<bool> desired_muted{false};
    std::atomic<bool> sessions_dirty{false};
    std::atomic<bool> device_dirty{false};
    std::atomic<bool> force_sync{false};
    std::atomic<uint64_t> requested_seq{0};
    HANDLE wake_event = nullptr;
    HANDLE stop_event = nullptr;

    // Serializes COM notification callback entry/exit with shutdown draining.
    std::mutex callback_mutex;
    std::condition_variable callback_cv;
    bool callbacks_closed = false;
    uint32_t active_callbacks = 0;
    std::atomic<uint32_t> drain_timeout_ms{2000u};

    // Interruptible serialization lock for SetMute calls (OnSessionCreated fast-path vs
    // worker ApplyMute / final unmute). Unlike a raw std::mutex held across COM SetMute(),
    // mute_apply_mutex is held only for nanoseconds while toggling mute_apply_busy, so
    // RequestStop() immediately wakes any worker or callback waiting on mute_apply_cv even
    // if a hung OnSessionCreated callback is stuck inside COM SetMute(TRUE).
    std::mutex mute_apply_mutex;
    std::condition_variable mute_apply_cv;
    bool mute_apply_busy = false;
    bool stop_requested = false;
    std::atomic<bool> worker_waiting_for_mute_lock{false};
    // Monotonic count of OnSessionCreated fast-path SetMute(TRUE) executions so shutdown
    // still restores unmuted state even if Stop() interrupts the worker before ApplyMute(true).
    std::atomic<uint64_t> callback_mute_seq{0};

    // Tracks confirmed sync progress for Start() / WaitForSync().
    mutable std::mutex sync_mutex;
    std::condition_variable sync_cv;
    uint64_t completed_seq = 0;
    bool worker_exited = false;
    WasapiSyncStatus last_sync_status = WasapiSyncStatus::NotStarted;
    bool confirmed_muted = false;
    bool callbacks_drained_cleanly = true;

    ~Impl() {
        if (wake_event != nullptr) {
            CloseHandle(wake_event);
            wake_event = nullptr;
        }
        if (stop_event != nullptr) {
            CloseHandle(stop_event);
            stop_event = nullptr;
        }
    }

    void RequestStop() noexcept {
        {
            std::lock_guard<std::mutex> lock(mute_apply_mutex);
            stop_requested = true;
        }
        alive.store(false, std::memory_order_release);
        mute_apply_cv.notify_all();
        if (stop_event != nullptr) {
            SetEvent(stop_event);
        }
    }

    bool IsStopRequested() noexcept {
        std::lock_guard<std::mutex> lock(mute_apply_mutex);
        return stop_requested;
    }

    bool AcquireMuteApplyForWorker() noexcept {
        std::unique_lock<std::mutex> lock(mute_apply_mutex);
        if (stop_requested) {
            return false;
        }
        if (mute_apply_busy) {
            worker_waiting_for_mute_lock.store(true, std::memory_order_release);
            mute_apply_cv.wait(lock, [&]() { return !mute_apply_busy || stop_requested; });
            worker_waiting_for_mute_lock.store(false, std::memory_order_release);
        }
        if (stop_requested || mute_apply_busy) {
            return false;
        }
        mute_apply_busy = true;
        return true;
    }

    bool TryAcquireMuteApplyPostDrain() noexcept {
        std::lock_guard<std::mutex> lock(mute_apply_mutex);
        if (mute_apply_busy) {
            return false;
        }
        mute_apply_busy = true;
        return true;
    }

    bool TryAcquireMuteApplyForCallback() noexcept {
        // Strictly non-blocking: OnSessionCreated may fire synchronously on an audiosrv RPC
        // thread while the worker thread is waiting on a COM call or applying mute. Waiting on
        // mute_apply_cv here would deadlock; returning false lets OnSessionCreated fall back to
        // SignalSessionsDirty() immediately so the worker reconciles the new session.
        std::lock_guard<std::mutex> lock(mute_apply_mutex);
        if (stop_requested || mute_apply_busy) {
            return false;
        }
        {
            std::lock_guard<std::mutex> cb_lock(callback_mutex);
            if (callbacks_closed || !alive.load(std::memory_order_acquire)) {
                return false;
            }
        }
        if (!desired_muted.load(std::memory_order_acquire)) {
            return false;
        }
        mute_apply_busy = true;
        callback_mute_seq.fetch_add(1u, std::memory_order_acq_rel);
        return true;
    }

    void ReleaseMuteApply() noexcept {
        {
            std::lock_guard<std::mutex> lock(mute_apply_mutex);
            mute_apply_busy = false;
        }
        mute_apply_cv.notify_all();
    }

    bool CloseAndDrainCallbacks(uint32_t timeout_ms) {
        std::unique_lock<std::mutex> lock(callback_mutex);
        callbacks_closed = true;
        const bool drained = callback_cv.wait_for(
            lock,
            std::chrono::milliseconds(timeout_ms),
            [&]() { return active_callbacks == 0u; });
        callbacks_drained_cleanly = drained;
        return drained;
    }
};

struct ScopedMuteApplyRelease {
    std::shared_ptr<WasapiCallbackContext::Impl> impl;
    explicit ScopedMuteApplyRelease(std::shared_ptr<WasapiCallbackContext::Impl> body) noexcept
        : impl(std::move(body)) {}
    ~ScopedMuteApplyRelease() noexcept {
        if (impl) {
            impl->ReleaseMuteApply();
        }
    }
    ScopedMuteApplyRelease(const ScopedMuteApplyRelease&) = delete;
    ScopedMuteApplyRelease& operator=(const ScopedMuteApplyRelease&) = delete;
};

namespace {

// Exact Win32 x86 MSVC 7.1 ABI layout of TMRtl.dll::com::tmstring (matches patch_vfs_profile.cpp).
struct AudioTmStringRepository {
    int32_t ref_count;  // +0x00
    uint32_t capacity;  // +0x04
    uint32_t length;    // +0x08
    char data[1];       // +0x0C
};

struct AudioTmString {
    AudioTmStringRepository* rep;
};

static_assert(sizeof(AudioTmString) == 4, "com::tmstring must be 4 bytes on Win32 x86");

using TmStringReplaceFn = AudioTmString*(__thiscall*)(AudioTmString* self,
                                                      uint32_t pos,
                                                      uint32_t count,
                                                      const char* text,
                                                      uint32_t length);
using TmStringDeallocateFn = void(__thiscall*)(void* allocator, char* ptr, uint32_t bytes);
using TmBBVarCtorNameFn = void*(__thiscall*)(void* self, const AudioTmString* name);
using TmBBVarDtorFn = void(__thiscall*)(void* self);
using TmBBVarSetIntFn = void(__thiscall*)(void* self, int value);
using TmBBVarSetFloatFn = void(__thiscall*)(void* self, float value);
using ApplicationDataGetInstanceFn = void*(__cdecl*)();

// Hook target calling conventions verified against Steam EN 2006 & Steam RU 2005 binaries.
using KernelLoadStateFn = void(__thiscall*)(void* self);
using GilDevCtorFn = void*(__thiscall*)(void* self,
                                        uint32_t p1,
                                        uint32_t p2,
                                        uint32_t p3,
                                        uint32_t p4,
                                        uint32_t p5,
                                        uint32_t p6,
                                        uint32_t p7);
using TmSoundCreatePlayerFn = void*(__cdecl*)(int use_directsound);
using TmSoundDs8InitFn = void(__thiscall*)(void* self);
using DirectSoundCreate8Fn = HRESULT(WINAPI*)(const GUID* pcGuidDevice,
                                              void** ppDS8,
                                              void* pUnkOuter);
using DirectSoundSetCoopLevelFn = HRESULT(__stdcall*)(void* self, HWND hwnd, DWORD dwLevel);
using InputSetFocusFn = void(__thiscall*)(void* self, void* input_user);
using InputApplyExclusiveModeFn = void(__thiscall*)(void* self, uint8_t force_apply);

constexpr size_t kGilDeviceHwndOffset = 0x34u;       // kGilDeviceWindowOffset (0x08) + offsetof(GilWindowAbi, hwnd) (0x2C)
constexpr size_t kTmSoundDs8HwndOffset = 0x04u;      // TMSound DS8 wrapper: HWND at +0x04
constexpr size_t kTmSoundDs8InterfaceOffset = 0x08u; // TMSound DS8 wrapper: IDirectSound8* at +0x08
constexpr size_t kDs8SetCoopLevelVtblSlot = 6u;      // IDirectSound8::SetCooperativeLevel (+0x18)
constexpr size_t kTmBBVarMasterOffset = 0x10u;       // rtl::TMBBVar::m_pMaster (+0x10, total size 0x14)

constexpr LRESULT kDetachAckOk = static_cast<LRESULT>(0x4257444Fu); // "BWDO"
constexpr LRESULT kDetachAckFailed = 0;

UINT GetDetachSubclassMessage() noexcept {
    static const UINT msg = RegisterWindowMessageA("UtopiaCityBW_DetachWindowSubclass");
    return msg;
}

// Minimal RAII COM smart pointer to guarantee zero COM interface leaks.
template <typename T>
class ComPtr {
public:
    ComPtr() noexcept = default;
    explicit ComPtr(T* ptr) noexcept : ptr_(ptr) {}
    ~ComPtr() noexcept { Reset(); }

    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;

    ComPtr(ComPtr&& other) noexcept : ptr_(other.ptr_) { other.ptr_ = nullptr; }
    ComPtr& operator=(ComPtr&& other) noexcept {
        if (this != &other) {
            Reset();
            ptr_ = other.ptr_;
            other.ptr_ = nullptr;
        }
        return *this;
    }

    void Reset(T* ptr = nullptr) noexcept {
        if (ptr_ != nullptr) {
            ptr_->Release();
        }
        ptr_ = ptr;
    }

    T** Put() noexcept {
        Reset();
        return &ptr_;
    }

    T* Get() const noexcept { return ptr_; }
    T* operator->() const noexcept { return ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

private:
    T* ptr_ = nullptr;
};

struct TmRtlCVarApi {
    AudioTmStringRepository* nilrep = nullptr;
    void* m_alloc = nullptr;
    TmStringReplaceFn replace = nullptr;
    TmStringDeallocateFn deallocate = nullptr;
    TmBBVarCtorNameFn bbvar_ctor = nullptr;
    TmBBVarDtorFn bbvar_dtor = nullptr;
    TmBBVarSetIntFn bbvar_set_int = nullptr;
    TmBBVarSetFloatFn bbvar_set_float = nullptr;
    ApplicationDataGetInstanceFn app_data_get_instance = nullptr;

    bool IsReady() const noexcept {
        return nilrep != nullptr && m_alloc != nullptr &&
               replace != nullptr && deallocate != nullptr &&
               bbvar_ctor != nullptr && bbvar_dtor != nullptr &&
               bbvar_set_int != nullptr && bbvar_set_float != nullptr;
    }
};

class ScopedAudioTmString {
public:
    ScopedAudioTmString(const TmRtlCVarApi& api, std::string_view text) : api_(api) {
        if (api_.nilrep == nullptr || api_.m_alloc == nullptr ||
            api_.replace == nullptr || api_.deallocate == nullptr) {
            return;
        }
        ++api_.nilrep->ref_count;
        str_.rep = api_.nilrep;
        if (!text.empty()) {
            api_.replace(&str_, 0u, 0xFFFFFFFFu, text.data(), static_cast<uint32_t>(text.size()));
        }
    }

    ~ScopedAudioTmString() {
        if (str_.rep != nullptr && api_.nilrep != nullptr &&
            api_.m_alloc != nullptr && api_.deallocate != nullptr) {
            const int32_t remaining = --str_.rep->ref_count;
            if (remaining == 0 && str_.rep != api_.nilrep) {
                api_.deallocate(api_.m_alloc,
                                reinterpret_cast<char*>(str_.rep),
                                str_.rep->capacity + 0x0Cu);
            }
            str_.rep = nullptr;
        }
    }

    ScopedAudioTmString(const ScopedAudioTmString&) = delete;
    ScopedAudioTmString& operator=(const ScopedAudioTmString&) = delete;

    const AudioTmString* Ptr() const noexcept { return &str_; }
    bool Valid() const noexcept { return str_.rep != nullptr; }

private:
    const TmRtlCVarApi& api_;
    AudioTmString str_{nullptr};
};

// Sets an integer engine CVar by name through TMRtl's Blackboard only if the CVar is already
// declared (master pointer at TMBBVar + 0x10 is non-null). Returns true if updated.
bool SetEngineIntCVar(const TmRtlCVarApi& api, std::string_view name, int32_t value) {
    if (!api.IsReady()) {
        return false;
    }
    ScopedAudioTmString tm_name(api, name);
    if (!tm_name.Valid()) {
        return false;
    }

    alignas(8) uint8_t var_storage[64]{};
    api.bbvar_ctor(var_storage, tm_name.Ptr());
    const void* master = *reinterpret_cast<void* const*>(var_storage + kTmBBVarMasterOffset);
    bool updated = false;
    if (master != nullptr) {
        api.bbvar_set_int(var_storage, static_cast<int>(value));
        updated = true;
    }
    api.bbvar_dtor(var_storage);
    return updated;
}

// Sets a float engine CVar by name through TMRtl's Blackboard only if declared.
bool SetEngineFloatCVar(const TmRtlCVarApi& api, std::string_view name, float value) {
    if (!api.IsReady()) {
        return false;
    }
    ScopedAudioTmString tm_name(api, name);
    if (!tm_name.Valid()) {
        return false;
    }

    alignas(8) uint8_t var_storage[64]{};
    api.bbvar_ctor(var_storage, tm_name.Ptr());
    const void* master = *reinterpret_cast<void* const*>(var_storage + kTmBBVarMasterOffset);
    bool updated = false;
    if (master != nullptr) {
        api.bbvar_set_float(var_storage, value);
        updated = true;
    }
    api.bbvar_dtor(var_storage);
    return updated;
}

bool IsReadableMemoryRange(const void* ptr, size_t size) noexcept {
    if (ptr == nullptr || size == 0) {
        return false;
    }
    const uintptr_t start = reinterpret_cast<uintptr_t>(ptr);
    if (start + size < start) {
        return false;
    }
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(ptr, &mbi, sizeof(mbi)) == 0) {
        return false;
    }
    if (mbi.State != MEM_COMMIT) {
        return false;
    }
    const DWORD protect = mbi.Protect & 0xFFu;
    const bool readable =
        protect == PAGE_READONLY || protect == PAGE_READWRITE ||
        protect == PAGE_WRITECOPY || protect == PAGE_EXECUTE_READ ||
        protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY;
    if (!readable || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) {
        return false;
    }
    const uintptr_t region_end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    return (start + size) <= region_end;
}

// Safely reads the MSVC 32-bit x86 RTTI type descriptor name from a polymorphic object pointer
// without invoking __RTtypeid or throwing exceptions.
std::string ReadMsvcRttiNameSafe(const void* obj) {
    if (!IsReadableMemoryRange(obj, sizeof(void*))) {
        return {};
    }
    const auto* vtbl = *reinterpret_cast<void* const* const*>(obj);
    if (vtbl == nullptr || reinterpret_cast<uintptr_t>(vtbl) < sizeof(void*)) {
        return {};
    }
    const void* const* col_slot = vtbl - 1;
    if (!IsReadableMemoryRange(col_slot, sizeof(void*))) {
        return {};
    }
    const auto* col = static_cast<const uint8_t*>(*col_slot);
    if (!IsReadableMemoryRange(col, 0x14u)) {
        return {};
    }
    // Win32 x86 RTTICompleteObjectLocator: signature (+0x00) == 0, pTypeDescriptor at +0x0C.
    const uint32_t signature = *reinterpret_cast<const uint32_t*>(col + 0x00);
    if (signature != 0u) {
        return {};
    }
    const auto* type_desc = *reinterpret_cast<const uint8_t* const*>(col + 0x0C);
    if (!IsReadableMemoryRange(type_desc, 0x10u)) {
        return {};
    }
    const char* name = reinterpret_cast<const char*>(type_desc + 0x08);
    constexpr size_t kMaxRttiChars = 128u;
    std::string out;
    out.reserve(48);
    for (size_t i = 0; i < kMaxRttiChars; ++i) {
        if (!IsReadableMemoryRange(name + i, 1u)) {
            return {};
        }
        const char ch = name[i];
        if (ch == '\0') {
            return out;
        }
        if (static_cast<unsigned char>(ch) < 0x20u || static_cast<unsigned char>(ch) > 0x7Eu) {
            return {};
        }
        out.push_back(ch);
    }
    return {};
}

class Win32CursorClipBackend final : public ICursorClipBackend {
public:
    bool ClipToWindowClient(HWND hwnd) override {
        // Verify the game HWND is still valid, visible, non-minimized, AND the actual OS
        // foreground window before engaging ClipCursor so another process/app window is never trapped.
        if (hwnd == nullptr || !IsWindow(hwnd) || IsIconic(hwnd) || !IsWindowVisible(hwnd) ||
            GetForegroundWindow() != hwnd) {
            return false;
        }
        RECT client{};
        if (!GetClientRect(hwnd, &client)) {
            return false;
        }
        if (client.right <= client.left || client.bottom <= client.top) {
            return false;
        }
        POINT tl{client.left, client.top};
        POINT br{client.right, client.bottom};
        if (!ClientToScreen(hwnd, &tl) || !ClientToScreen(hwnd, &br)) {
            return false;
        }
        RECT screen_rc{tl.x, tl.y, br.x, br.y};
        if (screen_rc.right <= screen_rc.left || screen_rc.bottom <= screen_rc.top) {
            return false;
        }
        return ClipCursor(&screen_rc) != FALSE;
    }

    void ReleaseClip() override {
        ClipCursor(nullptr);
    }
};

// COM IAudioSessionNotification callback owning std::shared_ptr<WasapiCallbackContext>.
// Zero raw pointers to signal state or HANDLEs; all work is gated by ScopedCallbackGuard
// and serialized against shutdown unmute via ExecuteIfStillMuted().
class WasapiSessionNotification final : public IAudioSessionNotification {
public:
    explicit WasapiSessionNotification(std::shared_ptr<WasapiCallbackContext> ctx) noexcept
        : ctx_(std::move(ctx)) {}

    ULONG STDMETHODCALLTYPE AddRef() override {
        return ref_count_.fetch_add(1u, std::memory_order_relaxed) + 1u;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        const ULONG remaining = ref_count_.fetch_sub(1u, std::memory_order_acq_rel) - 1u;
        if (remaining == 0u) {
            delete this;
        }
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (ppv == nullptr) {
            return E_POINTER;
        }
        if (riid == IID_IUnknown || riid == __uuidof(IAudioSessionNotification)) {
            *ppv = static_cast<IAudioSessionNotification*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    HRESULT STDMETHODCALLTYPE OnSessionCreated(IAudioSessionControl* new_session) override {
        if (!ctx_) {
            return S_OK;
        }
        WasapiCallbackContext::ScopedCallbackGuard gate(ctx_);
        if (!gate.Entered()) {
            return S_OK;
        }

        // Non-blocking fast-path: mute our own newly created session synchronously when the
        // mute-apply gate is free so a delayed callback can NEVER call SetMute(TRUE) after final
        // unmute, and a re-entrant callback can NEVER block waiting on the worker thread.
        // SignalSessionsDirty() below always guarantees the worker reconciles the new session.
        if (new_session != nullptr && ctx_->IsDesiredMuted()) {
            ComPtr<IAudioSessionControl2> ctrl2;
            if (SUCCEEDED(new_session->QueryInterface(
                    __uuidof(IAudioSessionControl2), reinterpret_cast<void**>(ctrl2.Put()))) &&
                ctrl2) {
                DWORD pid = 0;
                if (SUCCEEDED(ctrl2->GetProcessId(&pid)) && pid == ctx_->ProcessId()) {
                    ComPtr<ISimpleAudioVolume> vol;
                    if (SUCCEEDED(new_session->QueryInterface(
                            __uuidof(ISimpleAudioVolume), reinterpret_cast<void**>(vol.Put()))) &&
                        vol) {
                        ctx_->ExecuteIfStillMuted([&]() { vol->SetMute(TRUE, nullptr); });
                    }
                }
            }
        }

        ctx_->SignalSessionsDirty();
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_count_{1u};
    std::shared_ptr<WasapiCallbackContext> ctx_;
};

// COM IMMNotificationClient callback owning std::shared_ptr<WasapiCallbackContext>.
class WasapiDeviceNotification final : public IMMNotificationClient {
public:
    explicit WasapiDeviceNotification(std::shared_ptr<WasapiCallbackContext> ctx) noexcept
        : ctx_(std::move(ctx)) {}

    ULONG STDMETHODCALLTYPE AddRef() override {
        return ref_count_.fetch_add(1u, std::memory_order_relaxed) + 1u;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        const ULONG remaining = ref_count_.fetch_sub(1u, std::memory_order_acq_rel) - 1u;
        if (remaining == 0u) {
            delete this;
        }
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (ppv == nullptr) {
            return E_POINTER;
        }
        if (riid == IID_IUnknown || riid == __uuidof(IMMNotificationClient)) {
            *ppv = static_cast<IMMNotificationClient*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    HRESULT STDMETHODCALLTYPE OnDeviceStateChanged(LPCWSTR /*pwstrDeviceId*/,
                                                   DWORD /*dwNewState*/) override {
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE OnDeviceAdded(LPCWSTR /*pwstrDeviceId*/) override {
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE OnDeviceRemoved(LPCWSTR /*pwstrDeviceId*/) override {
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE OnDefaultDeviceChanged(EDataFlow flow,
                                                     ERole role,
                                                     LPCWSTR /*pwstrDefaultDeviceId*/) override {
        if (flow == eRender && (role == eConsole || role == eMultimedia)) {
            if (ctx_) {
                WasapiCallbackContext::ScopedCallbackGuard gate(ctx_);
                if (gate.Entered()) {
                    ctx_->SignalDeviceDirty();
                }
            }
        }
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE OnPropertyValueChanged(LPCWSTR /*pwstrDeviceId*/,
                                                     const PROPERTYKEY /*key*/) override {
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_count_{1u};
    std::shared_ptr<WasapiCallbackContext> ctx_;
};

// Default real Windows Core Audio (WASAPI) worker implementation.
class Win32WasapiWorkerOps final : public IWasapiWorkerOps {
public:
    bool InitializeOnWorker(std::shared_ptr<WasapiCallbackContext> callback_ctx) override {
        if (!callback_ctx) {
            return false;
        }
        callback_ctx_ = std::move(callback_ctx);
        process_id_ = callback_ctx_->ProcessId();

        if (!com_initialized_) {
            const HRESULT hr_com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
            if (SUCCEEDED(hr_com)) {
                need_co_uninit_ = true;
                com_initialized_ = true;
            } else if (hr_com == RPC_E_CHANGED_MODE) {
                com_initialized_ = true;
            } else {
                return false;
            }
        }

        if (!enumerator_) {
            if (FAILED(CoCreateInstance(__uuidof(MMDeviceEnumerator),
                                        nullptr,
                                        CLSCTX_ALL,
                                        __uuidof(IMMDeviceEnumerator),
                                        reinterpret_cast<void**>(enumerator_.Put()))) ||
                !enumerator_) {
                return false;
            }
        }

        if (!device_cb_) {
            device_cb_.Reset(new WasapiDeviceNotification(callback_ctx_));
        }
        if (!session_cb_) {
            session_cb_.Reset(new WasapiSessionNotification(callback_ctx_));
        }
        if (!endpoint_cb_registered_ &&
            SUCCEEDED(enumerator_->RegisterEndpointNotificationCallback(device_cb_.Get()))) {
            endpoint_cb_registered_ = true;
        }
        RebindEndpoints();
        return true;
    }

    void RebindEndpoints() override {
        UnbindEndpoints();
        if (!enumerator_) {
            ++role_bind_failures_;
            return;
        }
        BindRole(eConsole);
        BindRole(eMultimedia);
    }

    void CollectMuteTargets() override {
        pending_volumes_.clear();
        pending_collect_failures_ = 0;

        if (!enumerator_ || endpoints_.empty()) {
            return;
        }

        for (auto& ep : endpoints_) {
            if (!ep.session_mgr) {
                ++pending_collect_failures_;
                continue;
            }

            // 1. Bind / query the current process's default audio session (GUID_NULL) OUTSIDE
            //    mute_apply_busy so any synchronous audiosrv OnSessionCreated callback never
            //    contends with the worker's mute-apply gate.
            ComPtr<ISimpleAudioVolume> default_vol;
            if (SUCCEEDED(ep.session_mgr->GetSimpleAudioVolume(
                    nullptr, 0u, default_vol.Put())) &&
                default_vol) {
                pending_volumes_.push_back(std::move(default_vol));
            } else {
                ++pending_collect_failures_;
            }

            // 2. Enumerate every active session owned by our PID (DirectSound + WinMM) OUTSIDE
            //    mute_apply_busy.
            ComPtr<IAudioSessionEnumerator> sess_enum;
            if (FAILED(ep.session_mgr->GetSessionEnumerator(sess_enum.Put())) || !sess_enum) {
                ++pending_collect_failures_;
                continue;
            }
            int count = 0;
            if (FAILED(sess_enum->GetCount(&count))) {
                ++pending_collect_failures_;
                continue;
            }
            if (count <= 0) {
                continue;
            }
            for (int i = 0; i < count; ++i) {
                ComPtr<IAudioSessionControl> ctrl;
                if (FAILED(sess_enum->GetSession(i, ctrl.Put())) || !ctrl) {
                    continue;
                }
                ComPtr<IAudioSessionControl2> ctrl2;
                if (FAILED(ctrl->QueryInterface(__uuidof(IAudioSessionControl2),
                                                reinterpret_cast<void**>(ctrl2.Put()))) ||
                    !ctrl2) {
                    continue;
                }
                DWORD pid = 0;
                if (FAILED(ctrl2->GetProcessId(&pid)) || pid != process_id_) {
                    continue;
                }
                ComPtr<ISimpleAudioVolume> vol;
                if (SUCCEEDED(ctrl->QueryInterface(__uuidof(ISimpleAudioVolume),
                                                   reinterpret_cast<void**>(vol.Put()))) &&
                    vol) {
                    pending_volumes_.push_back(std::move(vol));
                } else {
                    ++pending_collect_failures_;
                }
            }
        }
    }

    WasapiSyncStatus ApplyMute(bool muted) override {
        if (!enumerator_) {
            return WasapiSyncStatus::Failed;
        }
        if (endpoints_.empty()) {
            return ResolveWasapiApplyMuteStatus(0u, role_bind_failures_, 0u, 0u);
        }

        size_t succeeded_calls = 0;
        size_t failed_calls = pending_collect_failures_;

        for (auto& vol : pending_volumes_) {
            if (vol && SUCCEEDED(vol->SetMute(muted ? TRUE : FALSE, nullptr))) {
                ++succeeded_calls;
            } else {
                ++failed_calls;
            }
        }

        return ResolveWasapiApplyMuteStatus(
            endpoints_.size(), role_bind_failures_, succeeded_calls, failed_calls);
    }

    void ReleaseMuteTargets() override {
        pending_volumes_.clear();
        pending_collect_failures_ = 0;
    }

    void UnregisterNotificationsOnWorker() override {
        for (auto& ep : endpoints_) {
            if (ep.session_mgr && ep.session_notif_registered && session_cb_) {
                ep.session_mgr->UnregisterSessionNotification(session_cb_.Get());
                ep.session_notif_registered = false;
            }
        }
        if (enumerator_ && endpoint_cb_registered_ && device_cb_) {
            enumerator_->UnregisterEndpointNotificationCallback(device_cb_.Get());
            endpoint_cb_registered_ = false;
        }
    }

    void ShutdownOnWorker() override {
        UnregisterNotificationsOnWorker();
        ReleaseMuteTargets();
        endpoints_.clear();
        session_cb_.Reset();
        device_cb_.Reset();
        enumerator_.Reset();
        callback_ctx_.reset();
        if (need_co_uninit_) {
            CoUninitialize();
            need_co_uninit_ = false;
        }
        com_initialized_ = false;
    }

private:
    struct BoundEndpoint {
        std::wstring device_id;
        ComPtr<IAudioSessionManager2> session_mgr;
        ComPtr<ISimpleAudioVolume> prebound_default_vol;
        bool session_notif_registered = false;
    };

    void UnbindEndpoints() {
        ReleaseMuteTargets();
        for (auto& ep : endpoints_) {
            if (ep.session_mgr && ep.session_notif_registered && session_cb_) {
                ep.session_mgr->UnregisterSessionNotification(session_cb_.Get());
                ep.session_notif_registered = false;
            }
        }
        endpoints_.clear();
        role_bind_failures_ = 0;
    }

    void BindRole(ERole role) {
        ComPtr<IMMDevice> device;
        const HRESULT hr_ep = enumerator_->GetDefaultAudioEndpoint(eRender, role, device.Put());
        if (FAILED(hr_ep) || !device) {
            if (ClassifyEndpointRoleBind(hr_ep, static_cast<bool>(device), false, S_OK, false) ==
                EndpointRoleBindResult::Failed) {
                ++role_bind_failures_;
            }
            return;
        }

        std::wstring dev_id;
        LPWSTR raw_id = nullptr;
        if (SUCCEEDED(device->GetId(&raw_id)) && raw_id != nullptr) {
            dev_id = raw_id;
            CoTaskMemFree(raw_id);
        }

        bool is_duplicate = false;
        for (const auto& existing : endpoints_) {
            if (!dev_id.empty() && existing.device_id == dev_id) {
                is_duplicate = true;
                break;
            }
        }
        if (is_duplicate) {
            (void)ClassifyEndpointRoleBind(hr_ep, true, true, S_OK, false);
            return;
        }

        ComPtr<IAudioSessionManager2> mgr;
        const HRESULT hr_act = device->Activate(
            __uuidof(IAudioSessionManager2),
            CLSCTX_ALL,
            nullptr,
            reinterpret_cast<void**>(mgr.Put()));
        if (ClassifyEndpointRoleBind(hr_ep, true, false, hr_act, static_cast<bool>(mgr)) !=
            EndpointRoleBindResult::Bound) {
            ++role_bind_failures_;
            return;
        }

        BoundEndpoint ep{};
        ep.device_id = std::move(dev_id);
        ep.session_mgr = std::move(mgr);

        // Pre-bind the current process's default audio session (GUID_NULL) BEFORE registering
        // IAudioSessionNotification so creating our default session on startup or RebindEndpoints
        // does not spuriously fire a synchronous re-entrant OnSessionCreated notification.
        (void)ep.session_mgr->GetSimpleAudioVolume(nullptr, 0u, ep.prebound_default_vol.Put());

        if (session_cb_ &&
            SUCCEEDED(ep.session_mgr->RegisterSessionNotification(session_cb_.Get()))) {
            ep.session_notif_registered = true;
            // MSDN requirement: GetSessionEnumerator() must be called to prime
            // IAudioSessionNotification so future OnSessionCreated events fire.
            ComPtr<IAudioSessionEnumerator> primer;
            if (SUCCEEDED(ep.session_mgr->GetSessionEnumerator(primer.Put())) && primer) {
                int unused_count = 0;
                primer->GetCount(&unused_count);
            }
        }

        endpoints_.push_back(std::move(ep));
    }

    DWORD process_id_ = 0;
    bool com_initialized_ = false;
    bool need_co_uninit_ = false;
    bool endpoint_cb_registered_ = false;
    size_t role_bind_failures_ = 0;
    std::shared_ptr<WasapiCallbackContext> callback_ctx_;
    ComPtr<IMMDeviceEnumerator> enumerator_;
    ComPtr<WasapiDeviceNotification> device_cb_;
    ComPtr<WasapiSessionNotification> session_cb_;
    std::vector<BoundEndpoint> endpoints_;
    std::vector<ComPtr<ISimpleAudioVolume>> pending_volumes_;
    size_t pending_collect_failures_ = 0;
};

// Process-lifetime retention store for WASAPI state whose in-flight COM callbacks failed to
// drain before shutdown timeout; keeps signal/ops/COM alive until process exit while DLL unload
// is blocked via HookManager::ReportIncompleteTeardown().
struct RetainedUndrainedWasapiState {
    std::shared_ptr<WasapiCallbackContext::Impl> body;
    std::shared_ptr<IWasapiWorkerOps> ops;
};
std::mutex g_retained_wasapi_mutex;
std::vector<RetainedUndrainedWasapiState> g_retained_wasapi_states;

void RetainUndrainedWasapiState(std::shared_ptr<WasapiCallbackContext::Impl> body,
                                std::shared_ptr<IWasapiWorkerOps> ops) {
    std::lock_guard<std::mutex> lock(g_retained_wasapi_mutex);
    g_retained_wasapi_states.push_back(
        RetainedUndrainedWasapiState{std::move(body), std::move(ops)});
}

// Subclass registry keyed by HWND so we never touch GWL_USERDATA (owned by TMD3DGil r_window*).
struct WindowSubclassSlot {
    HWND hwnd = nullptr;
    DWORD owner_thread_id = 0;
    std::atomic<WNDPROC> orig_wndproc{nullptr};
    std::atomic<AudioFocusController*> controller{nullptr};
    std::atomic<bool> active{false};
    std::atomic<uint32_t> in_flight{0u};
};

std::mutex g_subclass_registry_mutex;
std::vector<std::shared_ptr<WindowSubclassSlot>> g_subclass_slots;

// Atomically looks up the subclass slot AND increments in_flight under g_subclass_registry_mutex
// so Detach() can never observe in_flight == 0 while a lookup already succeeded.
std::shared_ptr<WindowSubclassSlot> FindAndEnterSubclassSlot(HWND hwnd) {
    std::lock_guard<std::mutex> lock(g_subclass_registry_mutex);
    for (const auto& s : g_subclass_slots) {
        if (s && s->hwnd == hwnd) {
            s->in_flight.fetch_add(1u, std::memory_order_acq_rel);
            return s;
        }
    }
    return nullptr;
}

void RemoveSubclassSlot(const WindowSubclassSlot* target) {
    std::lock_guard<std::mutex> lock(g_subclass_registry_mutex);
    g_subclass_slots.erase(
        std::remove_if(g_subclass_slots.begin(), g_subclass_slots.end(),
                       [target](const std::shared_ptr<WindowSubclassSlot>& s) {
                           return !s || s.get() == target;
                       }),
        g_subclass_slots.end());
}

struct ScopedLeaveInFlight {
    std::atomic<uint32_t>& counter;
    explicit ScopedLeaveInFlight(std::atomic<uint32_t>& c) noexcept : counter(c) {}
    ~ScopedLeaveInFlight() noexcept {
        counter.fetch_sub(1u, std::memory_order_acq_rel);
    }
    ScopedLeaveInFlight(const ScopedLeaveInFlight&) = delete;
    ScopedLeaveInFlight& operator=(const ScopedLeaveInFlight&) = delete;
};

// Verifies a foreign owner thread (whose HWND is already destroyed) has either exited or has
// its EIP outside our entire module image before allowing DLL unload.
bool VerifyOwnerThreadOutOfOurModule(DWORD owner_tid, uint32_t timeout_ms) noexcept {
    if (owner_tid == 0 || owner_tid == GetCurrentThreadId()) {
        return true;
    }

    uintptr_t img_start = 0;
    uintptr_t img_end = 0;
    if (!HookManager::GetModuleImageRangeForAddress(
            reinterpret_cast<const void*>(&VerifyOwnerThreadOutOfOurModule), img_start, img_end)) {
        return false;
    }

    const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(timeout_ms);
    for (uint32_t iter = 0;; ++iter) {
        HANDLE h_thread = OpenThread(
            THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION,
            FALSE,
            owner_tid);
        if (h_thread == nullptr) {
            // ERROR_INVALID_PARAMETER confirms the thread has already exited.
            if (GetLastError() == ERROR_INVALID_PARAMETER) {
                return true;
            }
            return false;
        }

        bool safe = false;
        if (SuspendThread(h_thread) == static_cast<DWORD>(-1)) {
            DWORD exit_code = 0;
            if (GetExitCodeThread(h_thread, &exit_code) && exit_code != STILL_ACTIVE) {
                safe = true;
            }
        } else {
            CONTEXT ctx{};
            ctx.ContextFlags = CONTEXT_CONTROL;
            if (GetThreadContext(h_thread, &ctx)) {
                const uintptr_t ip = static_cast<uintptr_t>(ctx.Eip);
                safe = !(ip >= img_start && ip < img_end);
            }
            ResumeThread(h_thread);
        }
        CloseHandle(h_thread);

        if (safe) {
            return true;
        }
        if (GetTickCount64() >= deadline) {
            return false;
        }
        if (iter < 16u) {
            SwitchToThread();
        } else {
            Sleep(1);
        }
    }
}

struct AudioFocusGlobalState {
    std::atomic<bool> early_initialized{false};
    std::atomic<bool> rtl_active{false};
    std::atomic<bool> kernel_active{false};
    std::atomic<bool> gil_active{false};
    std::atomic<bool> sound_active{false};
    std::atomic<bool> gui_active{false};
    std::atomic<bool> shooter_active{false};

    std::mutex config_mutex;
    Settings settings{};
    BootCVarSyncPlan cvar_plan{};
    TmRtlCVarApi rtl_api{};

    KernelLoadStateFn orig_kernel_load_state = nullptr;
    GilDevCtorFn orig_gil_dev_ctor = nullptr;
    TmSoundCreatePlayerFn orig_sound_create_player = nullptr;
    TmSoundDs8InitFn orig_sound_ds8_init = nullptr;
    InputSetFocusFn orig_gui_set_focus = nullptr;
    InputApplyExclusiveModeFn orig_gui_exclusive_mode = nullptr;
    const int32_t* gui_exclusive_cvar_int = nullptr;
    InitializeShooterEngineFn orig_shooter_init_engine = nullptr;
    InputSetFocusFn orig_shooter_set_focus = nullptr;
    InputApplyExclusiveModeFn orig_shooter_exclusive_mode = nullptr;
    const int32_t* shooter_exclusive_cvar_int = nullptr;

    WasapiAudioController wasapi{};
    Win32CursorClipBackend cursor_clip{};
    AudioFocusController controller{};
    std::mutex subclass_mutex;
    GameWindowSubclass window_subclass{};
};

AudioFocusGlobalState g_af{};

void ApplyBootCVars(const char* phase_label, bool audio_only = false) {
    TmRtlCVarApi api{};
    BootCVarSyncPlan plan{};
    {
        std::lock_guard<std::mutex> lock(g_af.config_mutex);
        api = g_af.rtl_api;
        plan = g_af.cvar_plan;
    }
    if (!api.IsReady()) {
        return;
    }

    const bool ok_sfx = SetEngineIntCVar(api, "s_soundVolume", plan.sound_volume);
    const bool ok_mus = SetEngineIntCVar(api, "s_musicVolume", plan.music_volume);

    if (audio_only) {
        Logger::Logf(LogLevel::Info, "audio",
                     "Synced audio CVars (%s): s_soundVolume=%d(%s) s_musicVolume=%d(%s)",
                     phase_label,
                     plan.sound_volume, ok_sfx ? "ok" : "pending",
                     plan.music_volume, ok_mus ? "ok" : "pending");
        return;
    }

    const bool ok_sens = SetEngineFloatCVar(api, "in_mouseSensitivity", plan.mouse_sensitivity);
    const bool ok_inv = SetEngineIntCVar(api, "in_mouseInvert", plan.mouse_invert);
    const bool ok_excl = SetEngineIntCVar(api, "in_exclusiveMode", plan.exclusive_mode);
    const bool ok_pause = SetEngineIntCVar(api, "eg_pauseWithoutFocus", plan.pause_without_focus);
    const bool ok_sleep = SetEngineIntCVar(api, "eg_sleepTimeInactive", plan.sleep_time_inactive);

    Logger::Logf(LogLevel::Info, "audio",
                 "Synced CVars (%s): sfx=%d(%s) music=%d(%s) sens=%.2f(%s) invert=%d(%s) "
                 "exclusive=%d(%s) pauseUnfocused=%d(%s) sleepInactive=%d(%s)",
                 phase_label,
                 plan.sound_volume, ok_sfx ? "ok" : "pending",
                 plan.music_volume, ok_mus ? "ok" : "pending",
                 plan.mouse_sensitivity, ok_sens ? "ok" : "pending",
                 plan.mouse_invert, ok_inv ? "ok" : "pending",
                 plan.exclusive_mode, ok_excl ? "ok" : "pending",
                 plan.pause_without_focus, ok_pause ? "ok" : "pending",
                 plan.sleep_time_inactive, ok_sleep ? "ok" : "pending");
}

void EnforceExclusiveModeCVarIfNeeded(const int32_t* local_cvar_int, uint8_t force_apply) {
    // Fast-path: in_exclusiveMode is already 0, avoid per-frame TMBBVar::Set(0) which would
    // mark IsChanged() and force DirectInput Unacquire()+SetCooperativeLevel() every frame.
    if (local_cvar_int != nullptr) {
        if (*local_cvar_int == 0) {
            return;
        }
    } else if (force_apply == 0u) {
        return;
    }

    TmRtlCVarApi api{};
    BootCVarSyncPlan plan{};
    {
        std::lock_guard<std::mutex> lock(g_af.config_mutex);
        api = g_af.rtl_api;
        plan = g_af.cvar_plan;
    }
    if (!api.IsReady()) {
        return;
    }
    if (plan.exclusive_mode == 0) {
        SetEngineIntCVar(api, "in_exclusiveMode", 0);
    }
}

void EnsureGameWindowSubclassed(HWND hwnd, const char* source_label) {
    if (hwnd == nullptr || !IsWindow(hwnd)) {
        return;
    }

    bool newly_attached = false;
    {
        std::lock_guard<std::mutex> lock(g_af.subclass_mutex);
        if (g_af.window_subclass.AttachedHwnd() == hwnd && g_af.window_subclass.IsAttached()) {
            return;
        }
        if (g_af.window_subclass.IsAttached()) {
            if (!g_af.window_subclass.Detach()) {
                Logger::Log(LogLevel::Warn, "audio",
                            "Previous game HWND subclass could not be cleanly detached before re-attach");
            }
        }
        newly_attached = g_af.window_subclass.Attach(hwnd, &g_af.controller);
    }

    if (newly_attached) {
        const bool is_fg = (GetForegroundWindow() == hwnd);
        const bool is_min = (IsIconic(hwnd) != FALSE);
        g_af.controller.OnWindowAttached(hwnd, is_fg, is_min);
        Logger::Logf(LogLevel::Info, "audio",
                     "Subclassed game HWND=0x%p via %s (foreground=%d, minimized=%d)",
                     reinterpret_cast<void*>(hwnd), source_label, is_fg ? 1 : 0, is_min ? 1 : 0);
    } else {
        Logger::Logf(LogLevel::Warn, "audio",
                     "Failed to subclass game HWND=0x%p via %s",
                     reinterpret_cast<void*>(hwnd), source_label);
    }
}

bool DetachGameWindowSubclassSafe() {
    bool detached = true;
    {
        std::lock_guard<std::mutex> lock(g_af.subclass_mutex);
        detached = g_af.window_subclass.Detach();
    }
    g_af.controller.OnWindowDetached();
    if (!detached) {
        HookManager::Instance().ReportIncompleteTeardown(
            "GameWindowSubclass could not confirm WndProc chain removal and owner-thread quiescence");
    }
    return detached;
}

void HandleInputFocusChange(void* input_user) {
    InputFocusOwner owner = InputFocusOwner::None;
    if (input_user != nullptr) {
        const std::string rtti_name = ReadMsvcRttiNameSafe(input_user);
        owner = ClassifyInputFocusOwner(rtti_name);
    }
    HWND hwnd = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_af.subclass_mutex);
        hwnd = g_af.window_subclass.AttachedHwnd();
    }
    const bool visible = (hwnd != nullptr && IsWindow(hwnd) && IsWindowVisible(hwnd));
    const bool is_fg = (hwnd != nullptr && GetForegroundWindow() == hwnd);
    g_af.controller.OnInputFocusOwnerChanged(owner, visible, is_fg);
}

// ---------------------------------------------------------------------------
// MinHook Detours (each protected by ScopedPatchDetourGuard)
// ---------------------------------------------------------------------------

void __fastcall DetourKernelLoadState(void* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const KernelLoadStateFn orig_fn = g_af.orig_kernel_load_state;
    if (orig_fn != nullptr) {
        orig_fn(self);
    }
    if (!g_af.kernel_active.load(std::memory_order_acquire)) {
        return;
    }
    ApplyBootCVars("KernelSystem::LoadState");
}

void* __fastcall DetourGilDevCtor(void* self,
                                  void* /*edx*/,
                                  uint32_t p1,
                                  uint32_t p2,
                                  uint32_t p3,
                                  uint32_t p4,
                                  uint32_t p5,
                                  uint32_t p6,
                                  uint32_t p7) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const GilDevCtorFn orig_fn = g_af.orig_gil_dev_ctor;
    void* const res = (orig_fn != nullptr) ? orig_fn(self, p1, p2, p3, p4, p5, p6, p7) : self;

    if (!g_af.gil_active.load(std::memory_order_acquire) || self == nullptr) {
        return res;
    }

    HWND hwnd = *reinterpret_cast<HWND*>(static_cast<uint8_t*>(self) + kGilDeviceHwndOffset);
    if (hwnd == nullptr) {
        ApplicationDataGetInstanceFn get_app_data = nullptr;
        {
            std::lock_guard<std::mutex> lock(g_af.config_mutex);
            get_app_data = g_af.rtl_api.app_data_get_instance;
        }
        if (get_app_data != nullptr) {
            void* app_data = get_app_data();
            if (app_data != nullptr) {
                hwnd = *reinterpret_cast<HWND*>(app_data);
            }
        }
    }

    if (hwnd != nullptr) {
        EnsureGameWindowSubclassed(hwnd, "TMD3DGil::DevCtor");
    }
    return res;
}

// Defense-in-depth gate before TMSound opens DirectSound8: if AudioMode::Muted could not
// confirm process-level WASAPI silence (even after retry), fall back cleanly to TMSound's
// <Null player> (use_directsound = 0) which keeps Lift_Cabin.lua OnFinish callbacks alive
// without opening an unmuted DirectSound8 stream.
void* __cdecl DetourTmSoundCreatePlayer(int use_directsound) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const TmSoundCreatePlayerFn orig_fn = g_af.orig_sound_create_player;
    int effective_use_ds = use_directsound;

    if (g_af.sound_active.load(std::memory_order_acquire) && use_directsound != 0) {
        AudioMode mode = AudioMode::BackgroundMute;
        {
            std::lock_guard<std::mutex> lock(g_af.config_mutex);
            mode = g_af.settings.audio_mode;
        }
        if (mode == AudioMode::Muted && !g_af.wasapi.IsMuteConfirmed()) {
            g_af.wasapi.SetMuted(true);
            const WasapiSyncStatus st = g_af.wasapi.WaitForSync(500u);
            if (!ShouldOpenDirectSound8(mode, st)) {
                const std::string_view st_str = ToString(st);
                Logger::Logf(LogLevel::Error, "audio",
                             "AudioMode::Muted could not confirm WASAPI mute before DirectSound8 "
                             "(status=%.*s); falling back to <Null player> for guaranteed silence",
                             static_cast<int>(st_str.size()), st_str.data());
                effective_use_ds = 0;
            }
        }
    }

    return (orig_fn != nullptr) ? orig_fn(effective_use_ds) : nullptr;
}

void __fastcall DetourTmSoundDs8Init(void* self, void* /*edx*/) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const TmSoundDs8InitFn orig_fn = g_af.orig_sound_ds8_init;
    if (!g_af.sound_active.load(std::memory_order_acquire) || self == nullptr) {
        if (orig_fn != nullptr) {
            orig_fn(self);
        }
        return;
    }

    auto* base = static_cast<uint8_t*>(self);
    HWND hwnd = *reinterpret_cast<HWND*>(base + kTmSoundDs8HwndOffset);
    auto** ds8_slot = reinterpret_cast<void**>(base + kTmSoundDs8InterfaceOffset);

    if (hwnd != nullptr) {
        EnsureGameWindowSubclassed(hwnd, "TMSound::Ds8Init");
    }

    HMODULE dsound_mod = GetModuleHandleW(L"dsound.dll");
    const auto create_ds8 =
        (dsound_mod != nullptr)
            ? reinterpret_cast<DirectSoundCreate8Fn>(GetProcAddress(dsound_mod, "DirectSoundCreate8"))
            : nullptr;

    if (create_ds8 != nullptr) {
        void* ds8 = nullptr;
        const HRESULT hr_create = create_ds8(nullptr, &ds8, nullptr);
        if (SUCCEEDED(hr_create) && ds8 != nullptr) {
            *ds8_slot = ds8;
            const uint32_t coop_level = DowngradeDirectSoundCoopLevel(kDssclExclusive);
            void** vtbl = *reinterpret_cast<void***>(ds8);
            if (vtbl != nullptr && vtbl[kDs8SetCoopLevelVtblSlot] != nullptr) {
                const auto set_coop =
                    reinterpret_cast<DirectSoundSetCoopLevelFn>(vtbl[kDs8SetCoopLevelVtblSlot]);
                const HRESULT hr_coop = set_coop(ds8, hwnd, static_cast<DWORD>(coop_level));
                Logger::Logf(LogLevel::Info, "audio",
                             "DirectSound8 SetCooperativeLevel downgraded 3 -> %u (hwnd=0x%p, hr=0x%08lX)",
                             coop_level,
                             reinterpret_cast<void*>(hwnd),
                             static_cast<unsigned long>(hr_coop));
            }
            ApplyBootCVars("TMSound::Ds8Init", /*audio_only=*/true);
            g_af.controller.RequestAudioResync();
            return;
        }
    }

    // Fallback to original so TMSound.dll constructs and throws its exact native MSVC 7.1 C++
    // exception on audio device failure.
    if (orig_fn != nullptr) {
        orig_fn(self);
    }
}

void __fastcall DetourGuiSetFocus(void* self, void* /*edx*/, void* input_user) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const InputSetFocusFn orig_fn = g_af.orig_gui_set_focus;
    if (orig_fn != nullptr) {
        orig_fn(self, input_user);
    }
    if (!g_af.gui_active.load(std::memory_order_acquire)) {
        return;
    }
    HandleInputFocusChange(input_user);
}

void __fastcall DetourGuiExclusiveMode(void* self, void* /*edx*/, uint8_t force_apply) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    if (g_af.gui_active.load(std::memory_order_acquire)) {
        EnforceExclusiveModeCVarIfNeeded(g_af.gui_exclusive_cvar_int, force_apply);
    }
    const InputApplyExclusiveModeFn orig_fn = g_af.orig_gui_exclusive_mode;
    if (orig_fn != nullptr) {
        orig_fn(self, force_apply);
    }
}

// Exact Win32 x86 __cdecl ABI matching TMShooter.dll!?InitializeShooterEngine@eg@@YAXABVtmstring@com@@0_N@Z
void __cdecl DetourInitializeShooterEngine(const void* arg0_tmstring,
                                           const void* arg1_tmstring,
                                           bool arg2_flag) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const InitializeShooterEngineFn orig_fn = g_af.orig_shooter_init_engine;
    if (orig_fn != nullptr) {
        orig_fn(arg0_tmstring, arg1_tmstring, arg2_flag);
    }
    if (!g_af.shooter_active.load(std::memory_order_acquire)) {
        return;
    }
    ApplyBootCVars("TMShooter::eg::InitializeShooterEngine");
    g_af.controller.RequestAudioResync();
}

void __fastcall DetourShooterSetFocus(void* self, void* /*edx*/, void* input_user) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    const InputSetFocusFn orig_fn = g_af.orig_shooter_set_focus;
    if (orig_fn != nullptr) {
        orig_fn(self, input_user);
    }
    if (!g_af.shooter_active.load(std::memory_order_acquire)) {
        return;
    }
    HandleInputFocusChange(input_user);
}

void __fastcall DetourShooterExclusiveMode(void* self, void* /*edx*/, uint8_t force_apply) {
    ScopedPatchDetourGuard detour_guard(HookManager::Instance());

    if (g_af.shooter_active.load(std::memory_order_acquire)) {
        EnforceExclusiveModeCVarIfNeeded(g_af.shooter_exclusive_cvar_int, force_apply);
    }
    const InputApplyExclusiveModeFn orig_fn = g_af.orig_shooter_exclusive_mode;
    if (orig_fn != nullptr) {
        orig_fn(self, force_apply);
    }
}

// ---------------------------------------------------------------------------
// Per-DLL Install / Unload Callbacks
// ---------------------------------------------------------------------------

bool InstallAudioFocusOnTmRtl(HMODULE tmrtl, const PatchContext& ctx) {
    g_af.rtl_active.store(false, std::memory_order_release);

    TmRtlCVarApi api{};
    api.nilrep = reinterpret_cast<AudioTmStringRepository*>(
        GetProcAddress(tmrtl, kExportTmStringNilrep));
    api.m_alloc = reinterpret_cast<void*>(
        GetProcAddress(tmrtl, kExportTmStringAlloc));
    api.replace = reinterpret_cast<TmStringReplaceFn>(
        GetProcAddress(tmrtl, kExportTmStringReplace));
    api.deallocate = reinterpret_cast<TmStringDeallocateFn>(
        GetProcAddress(tmrtl, kExportTmStringDeallocate));
    api.bbvar_ctor = reinterpret_cast<TmBBVarCtorNameFn>(
        GetProcAddress(tmrtl, kExportTmBBVarCtorName));
    api.bbvar_dtor = reinterpret_cast<TmBBVarDtorFn>(
        GetProcAddress(tmrtl, kExportTmBBVarDtor));
    api.bbvar_set_int = reinterpret_cast<TmBBVarSetIntFn>(
        GetProcAddress(tmrtl, kExportAudioBBVarSetInt));
    api.bbvar_set_float = reinterpret_cast<TmBBVarSetFloatFn>(
        GetProcAddress(tmrtl, kExportTmBBVarSetFloat));
    api.app_data_get_instance = reinterpret_cast<ApplicationDataGetInstanceFn>(
        GetProcAddress(tmrtl, kExportApplicationDataGetInstance));

    if (!api.IsReady()) {
        Logger::Log(LogLevel::Error, "audio",
                    "Failed to resolve TMRtl.dll TMBBVar/tmstring exports");
        return false;
    }

    Settings sanitized = ctx.settings;
    SanitizeSettings(sanitized);
    const BootCVarSyncPlan plan = BuildBootCVarSyncPlan(sanitized);

    {
        std::lock_guard<std::mutex> lock(g_af.config_mutex);
        g_af.settings = sanitized;
        g_af.cvar_plan = plan;
        g_af.rtl_api = api;
    }

    // Do NOT block waiting for COM/WASAPI inside HookManager::lifecycle_mutex_:
    // InitializeAudioFocusEarly() starts & confirms WASAPI before HookManager::Initialize().
    // If RegisterAudioFocusPatch was used directly without BW_Initialize, start asynchronously
    // (initial_wait_ms = 0) so worker LoadLibraryExW calls never contend with lifecycle_mutex_.
    if (!g_af.wasapi.IsRunning()) {
        const bool start_muted = (sanitized.audio_mode == AudioMode::Muted);
        g_af.wasapi.Start(start_muted, /*restore_unmuted_on_stop=*/true, /*initial_wait_ms=*/0u);
        g_af.controller.Configure(
            sanitized.audio_mode, sanitized.display, &g_af.wasapi, &g_af.cursor_clip);
        g_af.controller.ApplyInitialAudioPolicy();
    }

    g_af.rtl_active.store(true, std::memory_order_release);

    const std::string_view audio_mode_str = ToString(sanitized.audio_mode);
    const std::string_view display_mode_str = ToString(sanitized.display);
    const std::string_view wasapi_str = ToString(g_af.wasapi.LastSyncStatus());
    Logger::Logf(LogLevel::Info, "audio",
                 "REQ-7 audio/focus core ready (audio=%.*s, wasapi=%.*s, display=%.*s, "
                 "sfx=%d, music=%d, sens=%.2f->%.2f, invert=%d, pauseUnfocused=%d, sleepInactive=%d)",
                 static_cast<int>(audio_mode_str.size()), audio_mode_str.data(),
                 static_cast<int>(wasapi_str.size()), wasapi_str.data(),
                 static_cast<int>(display_mode_str.size()), display_mode_str.data(),
                 plan.sound_volume, plan.music_volume,
                 sanitized.mouse_sensitivity, plan.mouse_sensitivity,
                 plan.mouse_invert, plan.pause_without_focus, plan.sleep_time_inactive);
    return true;
}

void UnloadAudioFocusOnTmRtl(HMODULE /*tmrtl*/) {
    g_af.rtl_active.store(false, std::memory_order_release);
    DetachGameWindowSubclassSafe();
    if (!g_af.early_initialized.load(std::memory_order_acquire)) {
        if (!g_af.wasapi.Stop()) {
            HookManager::Instance().ReportIncompleteTeardown(
                "WASAPI notification callbacks did not drain before TmRtl unload");
        }
    }
    {
        std::lock_guard<std::mutex> lock(g_af.config_mutex);
        g_af.rtl_api = TmRtlCVarApi{};
    }
}

bool InstallAudioFocusOnTmKernel(HMODULE kernel_mod, const PatchContext& ctx) {
    g_af.kernel_active.store(false, std::memory_order_release);
    g_af.orig_kernel_load_state = nullptr;

    const bool ok = ctx.hooks->CreateExportHook(
        kernel_mod,
        kExportKernelLoadState,
        reinterpret_cast<void*>(&DetourKernelLoadState),
        reinterpret_cast<void**>(&g_af.orig_kernel_load_state),
        "TMKernel::KernelSystem::LoadState");
    if (ok) {
        g_af.kernel_active.store(true, std::memory_order_release);
    }
    return ok;
}

void UnloadAudioFocusOnTmKernel(HMODULE /*kernel_mod*/) {
    g_af.kernel_active.store(false, std::memory_order_release);
    g_af.orig_kernel_load_state = nullptr;
}

bool InstallAudioFocusOnTmD3DGil(HMODULE gil_mod, const PatchContext& ctx) {
    g_af.gil_active.store(false, std::memory_order_release);
    g_af.orig_gil_dev_ctor = nullptr;

    const bool ok = ctx.hooks->CreateSignatureHook(
        gil_mod,
        kSigGilDevCtor,
        reinterpret_cast<void*>(&DetourGilDevCtor),
        reinterpret_cast<void**>(&g_af.orig_gil_dev_ctor));
    if (ok) {
        g_af.gil_active.store(true, std::memory_order_release);
    }
    return ok;
}

void UnloadAudioFocusOnTmD3DGil(HMODULE /*gil_mod*/) {
    g_af.gil_active.store(false, std::memory_order_release);
    DetachGameWindowSubclassSafe();
    g_af.orig_gil_dev_ctor = nullptr;
}

bool InstallAudioFocusOnTmSound(HMODULE sound_mod, const PatchContext& ctx) {
    g_af.sound_active.store(false, std::memory_order_release);
    g_af.orig_sound_create_player = nullptr;
    g_af.orig_sound_ds8_init = nullptr;

    const bool ok_factory = ctx.hooks->CreateSignatureHook(
        sound_mod,
        kSigTmSoundCreatePlayer,
        reinterpret_cast<void*>(&DetourTmSoundCreatePlayer),
        reinterpret_cast<void**>(&g_af.orig_sound_create_player));
    const bool ok_ds8 = ctx.hooks->CreateSignatureHook(
        sound_mod,
        kSigTmSoundDs8Init,
        reinterpret_cast<void*>(&DetourTmSoundDs8Init),
        reinterpret_cast<void**>(&g_af.orig_sound_ds8_init));
    if (ok_factory && ok_ds8) {
        g_af.sound_active.store(true, std::memory_order_release);
        return true;
    }
    return false;
}

void UnloadAudioFocusOnTmSound(HMODULE /*sound_mod*/) {
    g_af.sound_active.store(false, std::memory_order_release);
    g_af.orig_sound_create_player = nullptr;
    g_af.orig_sound_ds8_init = nullptr;
}

bool InstallAudioFocusOnTmGui(HMODULE gui_mod, const PatchContext& ctx) {
    g_af.gui_active.store(false, std::memory_order_release);
    g_af.orig_gui_set_focus = nullptr;
    g_af.orig_gui_exclusive_mode = nullptr;
    g_af.gui_exclusive_cvar_int = nullptr;

    uintptr_t mod_start = 0;
    uintptr_t mod_end = 0;
    const bool have_bounds = HookManager::GetModuleImageRangeForAddress(gui_mod, mod_start, mod_end);
    if (have_bounds) {
        const auto pat_excl = AoBPattern::Parse(kSigTmGuiExclusiveMode.pattern);
        if (pat_excl.has_value()) {
            const auto excl_addr = FindUniqueInModule(gui_mod, *pat_excl);
            if (excl_addr.has_value() && *excl_addr + 16u <= mod_end) {
                const auto cvar_va = DecodeExclusiveModeCVarAddress(
                    reinterpret_cast<const uint8_t*>(*excl_addr), 16u);
                if (cvar_va.has_value() && *cvar_va >= mod_start && *cvar_va + 4u <= mod_end) {
                    g_af.gui_exclusive_cvar_int = reinterpret_cast<const int32_t*>(*cvar_va);
                }
            }
        }
    }

    const bool ok_focus = ctx.hooks->CreateSignatureHook(
        gui_mod,
        kSigTmGuiSetFocus,
        reinterpret_cast<void*>(&DetourGuiSetFocus),
        reinterpret_cast<void**>(&g_af.orig_gui_set_focus));
    const bool ok_excl = ctx.hooks->CreateSignatureHook(
        gui_mod,
        kSigTmGuiExclusiveMode,
        reinterpret_cast<void*>(&DetourGuiExclusiveMode),
        reinterpret_cast<void**>(&g_af.orig_gui_exclusive_mode));
    if (ok_focus && ok_excl) {
        g_af.gui_active.store(true, std::memory_order_release);
        return true;
    }
    return false;
}

void UnloadAudioFocusOnTmGui(HMODULE /*gui_mod*/) {
    g_af.gui_active.store(false, std::memory_order_release);
    g_af.orig_gui_set_focus = nullptr;
    g_af.orig_gui_exclusive_mode = nullptr;
    g_af.gui_exclusive_cvar_int = nullptr;
}

bool InstallAudioFocusOnTmShooter(HMODULE shooter_mod, const PatchContext& ctx) {
    g_af.shooter_active.store(false, std::memory_order_release);
    g_af.orig_shooter_init_engine = nullptr;
    g_af.orig_shooter_set_focus = nullptr;
    g_af.orig_shooter_exclusive_mode = nullptr;
    g_af.shooter_exclusive_cvar_int = nullptr;

    uintptr_t mod_start = 0;
    uintptr_t mod_end = 0;
    const bool have_bounds = HookManager::GetModuleImageRangeForAddress(shooter_mod, mod_start, mod_end);
    if (have_bounds) {
        const auto pat_excl = AoBPattern::Parse(kSigTmShooterExclusiveMode.pattern);
        if (pat_excl.has_value()) {
            const auto excl_addr = FindUniqueInModule(shooter_mod, *pat_excl);
            if (excl_addr.has_value() && *excl_addr + 16u <= mod_end) {
                const auto cvar_va = DecodeExclusiveModeCVarAddress(
                    reinterpret_cast<const uint8_t*>(*excl_addr), 16u);
                if (cvar_va.has_value() && *cvar_va >= mod_start && *cvar_va + 4u <= mod_end) {
                    g_af.shooter_exclusive_cvar_int = reinterpret_cast<const int32_t*>(*cvar_va);
                }
            }
        }
    }

    const bool ok_start = ctx.hooks->CreateExportHook(
        shooter_mod,
        kExportInitializeShooterEngine,
        reinterpret_cast<void*>(&DetourInitializeShooterEngine),
        reinterpret_cast<void**>(&g_af.orig_shooter_init_engine),
        "TMShooter::eg::InitializeShooterEngine");
    const bool ok_focus = ctx.hooks->CreateSignatureHook(
        shooter_mod,
        kSigTmShooterSetFocus,
        reinterpret_cast<void*>(&DetourShooterSetFocus),
        reinterpret_cast<void**>(&g_af.orig_shooter_set_focus));
    const bool ok_excl = ctx.hooks->CreateSignatureHook(
        shooter_mod,
        kSigTmShooterExclusiveMode,
        reinterpret_cast<void*>(&DetourShooterExclusiveMode),
        reinterpret_cast<void**>(&g_af.orig_shooter_exclusive_mode));
    if (ok_start && ok_focus && ok_excl) {
        g_af.shooter_active.store(true, std::memory_order_release);
        return true;
    }
    return false;
}

void UnloadAudioFocusOnTmShooter(HMODULE /*shooter_mod*/) {
    g_af.shooter_active.store(false, std::memory_order_release);
    g_af.orig_shooter_init_engine = nullptr;
    g_af.orig_shooter_set_focus = nullptr;
    g_af.orig_shooter_exclusive_mode = nullptr;
    g_af.shooter_exclusive_cvar_int = nullptr;
}

} // namespace

// ---------------------------------------------------------------------------
// WasapiCallbackContext
// ---------------------------------------------------------------------------

WasapiCallbackContext::WasapiCallbackContext(std::shared_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}

WasapiCallbackContext::ScopedCallbackGuard::ScopedCallbackGuard(
    const std::shared_ptr<WasapiCallbackContext>& ctx) noexcept
    : ctx_(ctx) {
    if (ctx_) {
        entered_ = ctx_->TryEnterCallback();
    }
}

WasapiCallbackContext::ScopedCallbackGuard::~ScopedCallbackGuard() noexcept {
    if (entered_ && ctx_) {
        ctx_->LeaveCallback();
    }
}

bool WasapiCallbackContext::TryEnterCallback() noexcept {
    if (!impl_) {
        return false;
    }
    std::lock_guard<std::mutex> lock(impl_->callback_mutex);
    if (impl_->callbacks_closed || !impl_->alive.load(std::memory_order_acquire)) {
        return false;
    }
    ++impl_->active_callbacks;
    return true;
}

void WasapiCallbackContext::LeaveCallback() noexcept {
    if (!impl_) {
        return;
    }
    bool notify = false;
    {
        std::lock_guard<std::mutex> lock(impl_->callback_mutex);
        if (impl_->active_callbacks > 0u) {
            --impl_->active_callbacks;
        }
        notify = (impl_->active_callbacks == 0u);
    }
    if (notify) {
        impl_->callback_cv.notify_all();
    }
}

DWORD WasapiCallbackContext::ProcessId() const noexcept {
    return impl_ ? impl_->process_id : 0u;
}

bool WasapiCallbackContext::IsDesiredMuted() const noexcept {
    return impl_ && impl_->desired_muted.load(std::memory_order_acquire);
}

bool WasapiCallbackContext::ExecuteIfStillMuted(const std::function<void()>& fn) noexcept {
    if (!impl_ || !fn) {
        return false;
    }
    if (!impl_->TryAcquireMuteApplyForCallback()) {
        return false;
    }
    ScopedMuteApplyRelease release_guard(impl_);
    try {
        fn();
    } catch (...) {
        return false;
    }
    return true;
}

void WasapiCallbackContext::SignalSessionsDirty() noexcept {
    if (!impl_) {
        return;
    }
    impl_->sessions_dirty.store(true, std::memory_order_release);
    if (impl_->wake_event != nullptr) {
        SetEvent(impl_->wake_event);
    }
}

void WasapiCallbackContext::SignalDeviceDirty() noexcept {
    if (!impl_) {
        return;
    }
    impl_->device_dirty.store(true, std::memory_order_release);
    if (impl_->wake_event != nullptr) {
        SetEvent(impl_->wake_event);
    }
}

// ---------------------------------------------------------------------------
// Pure Policy Functions
// ---------------------------------------------------------------------------

std::string_view ToString(WasapiSyncStatus status) noexcept {
    switch (status) {
        case WasapiSyncStatus::NotStarted:      return "not_started";
        case WasapiSyncStatus::Applied:         return "applied";
        case WasapiSyncStatus::NoAudioEndpoint: return "no_audio_endpoint";
        case WasapiSyncStatus::Failed:          return "failed";
        case WasapiSyncStatus::TimedOut:        return "timed_out";
    }
    return "unknown";
}

EndpointRoleBindResult ClassifyEndpointRoleBind(long hr_get_default_endpoint,
                                                bool has_device,
                                                bool is_duplicate_device,
                                                long hr_activate_session_mgr,
                                                bool has_session_mgr) noexcept {
    if (FAILED(static_cast<HRESULT>(hr_get_default_endpoint))) {
        if (hr_get_default_endpoint == kHresultEndpointNotFound) {
            return EndpointRoleBindResult::NotFound;
        }
        return EndpointRoleBindResult::Failed;
    }
    if (!has_device) {
        return EndpointRoleBindResult::Failed;
    }
    if (is_duplicate_device) {
        return EndpointRoleBindResult::DuplicateDevice;
    }
    if (FAILED(static_cast<HRESULT>(hr_activate_session_mgr)) || !has_session_mgr) {
        return EndpointRoleBindResult::Failed;
    }
    return EndpointRoleBindResult::Bound;
}

WasapiSyncStatus ResolveWasapiApplyMuteStatus(size_t bound_endpoints,
                                              size_t role_bind_failures,
                                              size_t mute_succeeded_calls,
                                              size_t mute_failed_calls) noexcept {
    // Any role-binding or Activate failure on a present device MUST report Failed so Muted
    // startup never mistakes an unconfirmed device for NoAudioEndpoint or a partial Applied.
    if (role_bind_failures > 0u) {
        return WasapiSyncStatus::Failed;
    }
    if (bound_endpoints == 0u) {
        return WasapiSyncStatus::NoAudioEndpoint;
    }
    if (mute_succeeded_calls > 0u && mute_failed_calls == 0u) {
        return WasapiSyncStatus::Applied;
    }
    return WasapiSyncStatus::Failed;
}

bool ComputeDesiredMute(AudioMode mode, const FocusState& focus) noexcept {
    switch (mode) {
        case AudioMode::Muted:
            return true;
        case AudioMode::BackgroundMute:
            return !focus.IsFocused();
        case AudioMode::AlwaysOn:
            return false;
    }
    return false;
}

bool IsFrame0MuteStartupAllowed(AudioMode mode, WasapiSyncStatus status) noexcept {
    if (mode != AudioMode::Muted) {
        return true;
    }
    return status == WasapiSyncStatus::Applied || status == WasapiSyncStatus::NoAudioEndpoint;
}

bool ShouldOpenDirectSound8(AudioMode mode, WasapiSyncStatus status) noexcept {
    return IsFrame0MuteStartupAllowed(mode, status);
}

bool ApplyWindowMessageToFocusState(FocusState& focus,
                                    uint32_t msg,
                                    uintptr_t wparam,
                                    bool is_actual_foreground) noexcept {
    if (msg == WM_ACTIVATE) {
        const WORD active_flag = LOWORD(static_cast<DWORD>(wparam));
        const bool minimized = (HIWORD(static_cast<DWORD>(wparam)) != 0u);
        focus.minimized = minimized;
        if (active_flag == WA_INACTIVE || minimized) {
            focus.window_active = false;
            focus.keyboard_focused = false;
        } else {
            focus.window_active = true;
            focus.app_active = true;
            focus.keyboard_focused = true;
        }
        return true;
    }

    if (msg == WM_ACTIVATEAPP) {
        const bool app_active = (wparam != 0u);
        focus.app_active = app_active;
        if (!app_active) {
            focus.window_active = false;
            focus.keyboard_focused = false;
        } else if (!focus.minimized && is_actual_foreground) {
            // Only activate this specific HWND when it is actually the foreground window;
            // WM_ACTIVATEAPP(TRUE) is broadcast to all top-level windows in the process.
            focus.window_active = true;
            focus.keyboard_focused = true;
        } else {
            focus.window_active = false;
            focus.keyboard_focused = false;
        }
        return true;
    }

    if (msg == WM_KILLFOCUS) {
        focus.keyboard_focused = false;
        return true;
    }

    if (msg == WM_SETFOCUS) {
        if (is_actual_foreground && !focus.minimized) {
            focus.keyboard_focused = true;
            focus.window_active = true;
            focus.app_active = true;
        } else {
            focus.keyboard_focused = false;
        }
        return true;
    }

    if (msg == WM_SIZE) {
        if (wparam == SIZE_MINIMIZED) {
            focus.minimized = true;
            focus.window_active = false;
            focus.keyboard_focused = false;
            return true;
        }
        if (wparam == SIZE_RESTORED || wparam == SIZE_MAXIMIZED) {
            focus.minimized = false;
            return true;
        }
    }

    return false;
}

InputFocusOwner ClassifyInputFocusOwner(std::string_view rtti_name) noexcept {
    if (rtti_name.empty()) {
        return InputFocusOwner::None;
    }
    if (rtti_name.find("TMGameInputManager") != std::string_view::npos) {
        return InputFocusOwner::Gameplay;
    }
    // Menus, GUI managers, consoles, and any unknown non-gameplay users release ClipCursor.
    return InputFocusOwner::MenuOrUi;
}

bool ShouldClipCursor(const FocusState& focus,
                      InputFocusOwner input_owner,
                      DisplayMode display_mode,
                      bool window_ready,
                      bool in_size_move,
                      bool is_actual_foreground) noexcept {
    if (!focus.HasFullInputFocus() || !is_actual_foreground || !window_ready || in_size_move) {
        return false;
    }
    if (input_owner != InputFocusOwner::Gameplay) {
        return false;
    }
    return display_mode != DisplayMode::Fullscreen;
}

uint32_t DowngradeDirectSoundCoopLevel(uint32_t requested_level) noexcept {
    if (requested_level >= kDssclExclusive) {
        return kDssclPriority;
    }
    return requested_level;
}

float ConvertLauncherMouseSensitivity(float launcher_sensitivity) noexcept {
    if (!std::isfinite(launcher_sensitivity)) {
        return kEngineDefaultMouseSensitivity;
    }
    const float clamped =
        std::clamp(launcher_sensitivity, kMinMouseSensitivity, kMaxMouseSensitivity);
    return clamped * kEngineDefaultMouseSensitivity;
}

BootCVarSyncPlan BuildBootCVarSyncPlan(const Settings& settings) noexcept {
    Settings s = settings;
    SanitizeSettings(s);

    BootCVarSyncPlan plan{};
    plan.sound_volume = s.sfx_volume;
    plan.music_volume = s.music_volume;
    plan.mouse_sensitivity = ConvertLauncherMouseSensitivity(s.mouse_sensitivity);
    plan.mouse_invert = s.invert_y ? 1 : 0;
    plan.exclusive_mode = (s.display == DisplayMode::Fullscreen) ? 1 : 0;
    plan.pause_without_focus = s.pause_unfocused ? 1 : 0;
    plan.sleep_time_inactive = kInactiveSleepTimeMs;
    plan.touch_s_disable = false;
    return plan;
}

// ---------------------------------------------------------------------------
// AudioFocusController
// ---------------------------------------------------------------------------

void AudioFocusController::Configure(AudioMode audio_mode,
                                     DisplayMode display_mode,
                                     IAudioMuteBackend* audio_backend,
                                     ICursorClipBackend* cursor_backend) {
    std::lock_guard<std::mutex> lock(mutex_);
    audio_mode_ = audio_mode;
    display_mode_ = display_mode;
    audio_backend_ = audio_backend;
    cursor_backend_ = cursor_backend;
    hwnd_ = nullptr;
    focus_ = FocusState{};
    input_owner_ = InputFocusOwner::None;
    in_size_move_ = false;
    audio_initialized_ = false;
    last_applied_muted_ = false;
    cursor_clipped_by_us_ = false;
}

AudioFocusController::PendingActions AudioFocusController::EvaluateLocked(
    bool force_audio,
    bool force_clip_refresh,
    bool window_visible,
    bool is_actual_foreground) noexcept {
    PendingActions actions{};
    actions.hwnd = hwnd_;
    actions.audio_backend = audio_backend_;
    actions.cursor_backend = cursor_backend_;

    const bool desired_muted = ComputeDesiredMute(audio_mode_, focus_);
    if (audio_backend_ != nullptr &&
        (force_audio || !audio_initialized_ || desired_muted != last_applied_muted_)) {
        actions.update_audio = true;
        actions.desired_muted = desired_muted;
        audio_initialized_ = true;
        last_applied_muted_ = desired_muted;
    }

    const bool window_ready = (hwnd_ != nullptr) && window_visible;
    const bool desired_clip = ShouldClipCursor(
        focus_, input_owner_, display_mode_, window_ready, in_size_move_, is_actual_foreground);
    if (cursor_backend_ != nullptr) {
        if (desired_clip != cursor_clipped_by_us_) {
            actions.update_cursor = true;
            actions.desired_clip = desired_clip;
            cursor_clipped_by_us_ = desired_clip;
        } else if (desired_clip && force_clip_refresh) {
            actions.refresh_clip_rect = true;
        }
    }

    return actions;
}

void AudioFocusController::ExecuteActions(const PendingActions& actions) {
    if (actions.update_audio && actions.audio_backend != nullptr) {
        actions.audio_backend->SetMuted(actions.desired_muted);
    }

    if (actions.cursor_backend != nullptr) {
        if (actions.update_cursor) {
            if (actions.desired_clip) {
                if (!actions.cursor_backend->ClipToWindowClient(actions.hwnd)) {
                    std::lock_guard<std::mutex> lock(mutex_);
                    cursor_clipped_by_us_ = false;
                }
            } else {
                actions.cursor_backend->ReleaseClip();
            }
        } else if (actions.refresh_clip_rect) {
            if (!actions.cursor_backend->ClipToWindowClient(actions.hwnd)) {
                // Release the previously applied OS clip rect immediately so an Alt-Tab or
                // OnWindowDetached later cannot leave a stale ClipCursor trapping the cursor.
                actions.cursor_backend->ReleaseClip();
                std::lock_guard<std::mutex> lock(mutex_);
                cursor_clipped_by_us_ = false;
            }
        }
    }
}

void AudioFocusController::ApplyInitialAudioPolicy() {
    PendingActions actions{};
    {
        std::lock_guard<std::mutex> lock(mutex_);
        actions = EvaluateLocked(/*force_audio=*/true, /*force_clip_refresh=*/false, false, false);
    }
    ExecuteActions(actions);
}

void AudioFocusController::OnWindowAttached(HWND hwnd, bool is_foreground, bool is_minimized) {
    PendingActions actions{};
    {
        std::lock_guard<std::mutex> lock(mutex_);
        hwnd_ = hwnd;
        focus_.minimized = is_minimized;
        focus_.window_active = is_foreground && !is_minimized;
        focus_.app_active = is_foreground;
        focus_.keyboard_focused = is_foreground && !is_minimized;
        in_size_move_ = false;
        actions = EvaluateLocked(
            /*force_audio=*/true,
            /*force_clip_refresh=*/true,
            /*window_visible=*/is_foreground,
            /*is_actual_foreground=*/is_foreground);
    }
    ExecuteActions(actions);
}

void AudioFocusController::OnWindowMessage(HWND hwnd,
                                           uint32_t msg,
                                           uintptr_t wparam,
                                           bool window_visible,
                                           bool is_actual_foreground) {
    PendingActions actions{};
    bool should_execute = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (hwnd_ == nullptr) {
            hwnd_ = hwnd;
        }
        if (hwnd != hwnd_) {
            return;
        }

        bool state_changed =
            ApplyWindowMessageToFocusState(focus_, msg, wparam, is_actual_foreground);
        bool refresh_clip = false;

        if (msg == WM_ENTERSIZEMOVE) {
            in_size_move_ = true;
            state_changed = true;
        } else if (msg == WM_EXITSIZEMOVE) {
            in_size_move_ = false;
            state_changed = true;
            refresh_clip = true;
        } else if (msg == WM_MOVE || (msg == WM_SIZE && wparam != SIZE_MINIMIZED)) {
            refresh_clip = true;
        }

        if (state_changed || refresh_clip) {
            actions = EvaluateLocked(
                /*force_audio=*/false, refresh_clip, window_visible, is_actual_foreground);
            should_execute = true;
        }
    }

    if (should_execute) {
        ExecuteActions(actions);
    }
}

void AudioFocusController::OnInputFocusOwnerChanged(InputFocusOwner owner,
                                                    bool window_visible,
                                                    bool is_actual_foreground) {
    PendingActions actions{};
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (input_owner_ == owner) {
            return;
        }
        input_owner_ = owner;
        actions = EvaluateLocked(
            /*force_audio=*/false, /*force_clip_refresh=*/false, window_visible, is_actual_foreground);
    }
    ExecuteActions(actions);
}

void AudioFocusController::RequestAudioResync() {
    IAudioMuteBackend* backend = nullptr;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        backend = audio_backend_;
    }
    if (backend != nullptr) {
        backend->RequestResync();
    }
}

void AudioFocusController::OnWindowDetached() {
    ICursorClipBackend* cursor_backend = nullptr;
    bool was_clipped = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        was_clipped = cursor_clipped_by_us_;
        cursor_clipped_by_us_ = false;
        cursor_backend = cursor_backend_;
        hwnd_ = nullptr;
        in_size_move_ = false;
    }
    if (was_clipped && cursor_backend != nullptr) {
        cursor_backend->ReleaseClip();
    }
}

FocusState AudioFocusController::CurrentFocusState() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return focus_;
}

InputFocusOwner AudioFocusController::CurrentInputFocusOwner() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return input_owner_;
}

bool AudioFocusController::IsAudioMuted() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return last_applied_muted_;
}

bool AudioFocusController::IsCursorClipped() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return cursor_clipped_by_us_;
}

// ---------------------------------------------------------------------------
// WasapiAudioController
// ---------------------------------------------------------------------------

struct WasapiAudioController::SharedSignal {
    std::shared_ptr<WasapiCallbackContext::Impl> body;
};

WasapiAudioController::~WasapiAudioController() {
    Stop();
}

WasapiSyncStatus WasapiAudioController::Start(bool initial_muted,
                                              bool restore_unmuted_on_stop,
                                              uint32_t initial_wait_ms,
                                              std::shared_ptr<IWasapiWorkerOps> custom_ops) {
    std::shared_ptr<SharedSignal> sig_handle;
    uint64_t wait_seq = 0;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mutex_);
        if (running_) {
            if (signal_ && signal_->body) {
                signal_->body->desired_muted.store(initial_muted, std::memory_order_release);
                signal_->body->force_sync.store(true, std::memory_order_release);
                wait_seq = signal_->body->requested_seq.fetch_add(1u, std::memory_order_acq_rel) + 1u;
                if (signal_->body->wake_event != nullptr) {
                    SetEvent(signal_->body->wake_event);
                }
                sig_handle = signal_;
            } else {
                return WasapiSyncStatus::Failed;
            }
        } else {
            auto body = std::make_shared<WasapiCallbackContext::Impl>();
            body->process_id = GetCurrentProcessId();
            body->desired_muted.store(initial_muted, std::memory_order_release);
            body->alive.store(true, std::memory_order_release);
            body->requested_seq.store(1u, std::memory_order_release);
            body->wake_event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
            body->stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (body->wake_event == nullptr || body->stop_event == nullptr) {
                return WasapiSyncStatus::Failed;
            }

            std::shared_ptr<IWasapiWorkerOps> ops =
                custom_ops ? std::move(custom_ops) : std::make_shared<Win32WasapiWorkerOps>();

            sig_handle = std::make_shared<SharedSignal>();
            sig_handle->body = std::move(body);
            signal_ = sig_handle;
            running_ = true;
            wait_seq = 1u;

            try {
                worker_ = std::thread(&WasapiAudioController::WorkerMain,
                                      this,
                                      sig_handle,
                                      restore_unmuted_on_stop,
                                      std::move(ops));
            } catch (...) {
                running_ = false;
                signal_.reset();
                return WasapiSyncStatus::Failed;
            }
        }
    }

    if (initial_wait_ms == 0u) {
        return LastSyncStatus();
    }

    if (!sig_handle || !sig_handle->body) {
        return WasapiSyncStatus::Failed;
    }

    const auto& body = sig_handle->body;
    std::unique_lock<std::mutex> lock(body->sync_mutex);
    const bool finished = body->sync_cv.wait_for(
        lock,
        std::chrono::milliseconds(initial_wait_ms),
        [&]() { return body->completed_seq >= wait_seq || body->worker_exited; });
    if (!finished) {
        return WasapiSyncStatus::TimedOut;
    }
    if (body->completed_seq < wait_seq) {
        return WasapiSyncStatus::Failed;
    }
    return body->last_sync_status;
}

WasapiSyncStatus WasapiAudioController::WaitForSync(uint32_t timeout_ms) const {
    std::shared_ptr<SharedSignal> sig;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mutex_);
        sig = signal_;
    }
    if (!sig || !sig->body) {
        return WasapiSyncStatus::NotStarted;
    }

    const auto& body = sig->body;
    const uint64_t target_seq = body->requested_seq.load(std::memory_order_acquire);
    std::unique_lock<std::mutex> lock(body->sync_mutex);
    const bool finished = body->sync_cv.wait_for(
        lock,
        std::chrono::milliseconds(timeout_ms),
        [&]() { return body->completed_seq >= target_seq || body->worker_exited; });
    if (!finished) {
        return WasapiSyncStatus::TimedOut;
    }
    if (body->completed_seq < target_seq) {
        return WasapiSyncStatus::Failed;
    }
    return body->last_sync_status;
}

bool WasapiAudioController::Stop(uint32_t callback_drain_timeout_ms) {
    std::thread worker_to_join;
    std::shared_ptr<SharedSignal> sig_to_stop;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mutex_);
        if (!running_) {
            return true;
        }
        running_ = false;
        sig_to_stop = std::move(signal_);
        worker_to_join = std::move(worker_);
    }

    if (sig_to_stop && sig_to_stop->body) {
        sig_to_stop->body->drain_timeout_ms.store(
            callback_drain_timeout_ms, std::memory_order_release);
        sig_to_stop->body->RequestStop();
    }

    if (worker_to_join.joinable()) {
        worker_to_join.join();
    }

    if (sig_to_stop && sig_to_stop->body) {
        std::lock_guard<std::mutex> lock(sig_to_stop->body->callback_mutex);
        return sig_to_stop->body->callbacks_drained_cleanly;
    }
    return true;
}

bool WasapiAudioController::IsRunning() const noexcept {
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    return running_;
}

WasapiSyncStatus WasapiAudioController::LastSyncStatus() const noexcept {
    std::shared_ptr<SharedSignal> sig;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mutex_);
        sig = signal_;
    }
    if (!sig || !sig->body) {
        return WasapiSyncStatus::NotStarted;
    }
    std::lock_guard<std::mutex> lock(sig->body->sync_mutex);
    return sig->body->last_sync_status;
}

bool WasapiAudioController::IsMuteConfirmed() const noexcept {
    std::shared_ptr<SharedSignal> sig;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mutex_);
        sig = signal_;
    }
    if (!sig || !sig->body) {
        return false;
    }
    std::lock_guard<std::mutex> lock(sig->body->sync_mutex);
    return sig->body->confirmed_muted;
}

bool WasapiAudioController::IsWorkerWaitingForMuteLock() const noexcept {
    std::shared_ptr<SharedSignal> sig;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mutex_);
        sig = signal_;
    }
    return sig && sig->body &&
           sig->body->worker_waiting_for_mute_lock.load(std::memory_order_acquire);
}

void WasapiAudioController::SetMuted(bool muted) {
    std::shared_ptr<SharedSignal> sig;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mutex_);
        sig = signal_;
    }
    if (sig && sig->body && sig->body->alive.load(std::memory_order_acquire)) {
        sig->body->desired_muted.store(muted, std::memory_order_release);
        sig->body->force_sync.store(true, std::memory_order_release);
        sig->body->requested_seq.fetch_add(1u, std::memory_order_acq_rel);
        if (sig->body->wake_event != nullptr) {
            SetEvent(sig->body->wake_event);
        }
    }
}

void WasapiAudioController::RequestResync() {
    std::shared_ptr<SharedSignal> sig;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mutex_);
        sig = signal_;
    }
    if (sig && sig->body && sig->body->alive.load(std::memory_order_acquire)) {
        sig->body->sessions_dirty.store(true, std::memory_order_release);
        sig->body->force_sync.store(true, std::memory_order_release);
        sig->body->requested_seq.fetch_add(1u, std::memory_order_acq_rel);
        if (sig->body->wake_event != nullptr) {
            SetEvent(sig->body->wake_event);
        }
    }
}

void WasapiAudioController::WorkerMain(std::shared_ptr<SharedSignal> signal,
                                       bool restore_unmuted_on_stop,
                                       std::shared_ptr<IWasapiWorkerOps> ops) {
    if (!signal || !signal->body || !ops) {
        return;
    }
    const auto& body = signal->body;
    auto callback_ctx = std::make_shared<WasapiCallbackContext>(body);

    bool init_ok = ops->InitializeOnWorker(callback_ctx);

    struct ScopedReleaseMuteTargets {
        IWasapiWorkerOps* target_ops = nullptr;
        explicit ScopedReleaseMuteTargets(IWasapiWorkerOps* ops_ptr) noexcept
            : target_ops(ops_ptr) {}
        ~ScopedReleaseMuteTargets() noexcept {
            if (target_ops != nullptr) {
                target_ops->ReleaseMuteTargets();
            }
        }
        ScopedReleaseMuteTargets(const ScopedReleaseMuteTargets&) = delete;
        ScopedReleaseMuteTargets& operator=(const ScopedReleaseMuteTargets&) = delete;
    };

    // Interruptible SetMute serialization: collects/binds COM session targets OUTSIDE
    // mute_apply_busy so synchronous audiosrv callbacks (OnSessionCreated) can never contend
    // with the worker's mute-apply gate, then acquires mute_apply_busy only around SetMute.
    // Returns std::nullopt immediately if Stop() is requested while waiting for a hung
    // OnSessionCreated callback to release mute_apply_busy.
    auto apply_under_lock = [&](bool muted) -> std::optional<WasapiSyncStatus> {
        if (body->IsStopRequested()) {
            return std::nullopt;
        }
        ops->CollectMuteTargets();
        ScopedReleaseMuteTargets targets_guard{ops.get()};
        if (!body->AcquireMuteApplyForWorker()) {
            return std::nullopt;
        }
        ScopedMuteApplyRelease release_guard(body);
        return ops->ApplyMute(muted);
    };

    auto publish_sync = [&](uint64_t seq, WasapiSyncStatus st, bool desired) {
        {
            std::lock_guard<std::mutex> lock(body->sync_mutex);
            body->last_sync_status = st;
            body->confirmed_muted = (st == WasapiSyncStatus::Applied && desired);
            if (seq > body->completed_seq) {
                body->completed_seq = seq;
            }
        }
        body->sync_cv.notify_all();
    };

    const uint64_t init_seq = body->requested_seq.load(std::memory_order_acquire);
    const bool init_desired = body->desired_muted.load(std::memory_order_acquire);
    bool last_applied_muted = false;
    uint64_t unmuted_callback_seq = 0;
    WasapiSyncStatus last_status = WasapiSyncStatus::Failed;
    bool interrupted_by_stop = false;
    if (init_ok) {
        const uint64_t seq_before_collect =
            body->callback_mute_seq.load(std::memory_order_acquire);
        const auto applied = apply_under_lock(init_desired);
        if (applied.has_value()) {
            last_status = *applied;
            if (init_desired) {
                last_applied_muted = true;
            } else if (*applied == WasapiSyncStatus::Applied ||
                       *applied == WasapiSyncStatus::NoAudioEndpoint) {
                last_applied_muted = false;
                unmuted_callback_seq = seq_before_collect;
            }
        } else {
            interrupted_by_stop = true;
        }
    }
    publish_sync(init_seq, last_status, init_desired);

    const std::array<HANDLE, 2> wait_handles = {body->stop_event, body->wake_event};
    while (!interrupted_by_stop && !body->IsStopRequested()) {
        const DWORD wait_res = WaitForMultipleObjects(
            static_cast<DWORD>(wait_handles.size()), wait_handles.data(), FALSE, INFINITE);
        if (wait_res == WAIT_OBJECT_0 || wait_res == WAIT_FAILED) {
            break;
        }
        if (wait_res == WAIT_OBJECT_0 + 1) {
            const uint64_t target_seq = body->requested_seq.load(std::memory_order_acquire);
            const bool dev_dirty = body->device_dirty.exchange(false, std::memory_order_acq_rel);
            const bool sess_dirty = body->sessions_dirty.exchange(false, std::memory_order_acq_rel);
            const bool forced = body->force_sync.exchange(false, std::memory_order_acq_rel);
            const bool desired = body->desired_muted.load(std::memory_order_acquire);

            // Retry COM/WASAPI initialization or endpoint binding if an earlier pass failed.
            if (!init_ok) {
                init_ok = ops->InitializeOnWorker(callback_ctx);
            } else if (dev_dirty || last_status == WasapiSyncStatus::Failed) {
                ops->RebindEndpoints();
            }

            if (!init_ok) {
                last_status = WasapiSyncStatus::Failed;
            } else if (dev_dirty || sess_dirty || forced || desired != last_applied_muted ||
                       last_status != WasapiSyncStatus::Applied) {
                const uint64_t seq_before_collect =
                    body->callback_mute_seq.load(std::memory_order_acquire);
                const auto applied = apply_under_lock(desired);
                if (!applied.has_value()) {
                    // Interrupted by Stop() while waiting for mute-apply lock: abort pass and drain.
                    break;
                }
                last_status = *applied;
                if (desired) {
                    last_applied_muted = true;
                } else if (*applied == WasapiSyncStatus::Applied ||
                           *applied == WasapiSyncStatus::NoAudioEndpoint) {
                    last_applied_muted = false;
                    unmuted_callback_seq = seq_before_collect;
                }
            }
            publish_sync(target_seq, last_status, desired);
        }
    }

    // 1. Close callback gate FIRST and wait for all active callbacks (e.g. OnSessionCreated) to
    //    finish BEFORE touching COM unregister, mute_apply_busy, or COM shutdown.
    const uint32_t drain_timeout_ms = body->drain_timeout_ms.load(std::memory_order_acquire);
    const bool drained = body->CloseAndDrainCallbacks(drain_timeout_ms);
    if (!drained) {
        // A callback is still hung (and may hold mute_apply_busy inside ExecuteIfStillMuted).
        // Never block on mute_apply_busy or tear down COM/ops underneath it: retain state safely
        // until process exit and return immediately so Stop() returns false and pins the DLL.
        Logger::Log(LogLevel::Error, "audio",
                    "Timed out waiting for in-flight WASAPI notification callbacks to drain; "
                    "retaining WASAPI state until process exit without blocking shutdown");
        RetainUndrainedWasapiState(body, ops);
        {
            std::lock_guard<std::mutex> lock(body->sync_mutex);
            body->worker_exited = true;
        }
        body->sync_cv.notify_all();
        return;
    }

    // 2. Unregister COM notification callbacks cleanly (callbacks_closed is already true so any
    //    racing callback returns S_OK immediately without acquiring mute_apply_busy).
    ops->UnregisterNotificationsOnWorker();

    // 3. Restore unmuted state strictly AFTER all callbacks have closed & drained, and using
    //    non-blocking TryAcquireMuteApplyPostDrain so shutdown can never deadlock. Include any
    //    fast-path SetMute(TRUE) performed by OnSessionCreated since the last confirmed unmute
    //    (e.g. during CollectMuteTargets on BackgroundMute focus loss interrupted by Stop()).
    const bool callback_mute_pending =
        (body->callback_mute_seq.load(std::memory_order_acquire) != unmuted_callback_seq);
    if (init_ok && restore_unmuted_on_stop && (last_applied_muted || callback_mute_pending)) {
        ops->CollectMuteTargets();
        ScopedReleaseMuteTargets targets_guard{ops.get()};
        if (body->TryAcquireMuteApplyPostDrain()) {
            ScopedMuteApplyRelease release_guard(body);
            (void)ops->ApplyMute(false);
        } else {
            Logger::Log(LogLevel::Error, "audio",
                        "WASAPI mute-apply lock remained held after callback drain; "
                        "retaining WASAPI state until process exit");
            {
                std::lock_guard<std::mutex> lock(body->callback_mutex);
                body->callbacks_drained_cleanly = false;
            }
            RetainUndrainedWasapiState(body, ops);
            {
                std::lock_guard<std::mutex> lock(body->sync_mutex);
                body->worker_exited = true;
            }
            body->sync_cv.notify_all();
            return;
        }
    }

    // 4. Release all remaining COM pointers and call CoUninitialize().
    ops->ShutdownOnWorker();

    {
        std::lock_guard<std::mutex> lock(body->sync_mutex);
        body->worker_exited = true;
    }
    body->sync_cv.notify_all();
}

// ---------------------------------------------------------------------------
// GameWindowSubclass
// ---------------------------------------------------------------------------

struct GameWindowSubclass::Slot {
    std::shared_ptr<WindowSubclassSlot> inner;
};

GameWindowSubclass::~GameWindowSubclass() {
    Detach();
}

LRESULT CALLBACK GameWindowSubclass::SubclassWndProc(HWND hwnd,
                                                     UINT msg,
                                                     WPARAM wparam,
                                                     LPARAM lparam) {
    // Atomically resolves slot AND increments in_flight under g_subclass_registry_mutex.
    const std::shared_ptr<WindowSubclassSlot> slot = FindAndEnterSubclassSlot(hwnd);
    if (!slot) {
        return DefWindowProcA(hwnd, msg, wparam, lparam);
    }

    ScopedLeaveInFlight in_flight_guard(slot->in_flight);
    const WNDPROC orig = slot->orig_wndproc.load(std::memory_order_acquire);

    // Synchronous owner-thread detach request serialized from foreign threads via SendMessageTimeoutA.
    const UINT wm_detach = GetDetachSubclassMessage();
    if (wm_detach != 0u && msg == wm_detach &&
        wparam == reinterpret_cast<WPARAM>(slot.get())) {
        slot->active.store(false, std::memory_order_release);
        slot->controller.store(nullptr, std::memory_order_release);
        // Must have zero nested outer SubclassWndProc frames (in_flight == 1 is this call itself)
        // and no outer subclass stacked on top of SubclassWndProc.
        if (slot->in_flight.load(std::memory_order_acquire) == 1u &&
            orig != nullptr &&
            GetWindowLongPtrA(hwnd, GWLP_WNDPROC) == reinterpret_cast<LONG_PTR>(&SubclassWndProc)) {
            SetLastError(0);
            const LONG_PTR prev = SetWindowLongPtrA(
                hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(orig));
            if (prev == reinterpret_cast<LONG_PTR>(&SubclassWndProc)) {
                return kDetachAckOk;
            }
        }
        return kDetachAckFailed;
    }

    if (msg == WM_NCDESTROY) {
        slot->active.store(false, std::memory_order_release);
        AudioFocusController* const ctrl = slot->controller.exchange(nullptr, std::memory_order_acq_rel);
        if (orig != nullptr &&
            GetWindowLongPtrA(hwnd, GWLP_WNDPROC) == reinterpret_cast<LONG_PTR>(&SubclassWndProc)) {
            SetWindowLongPtrA(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(orig));
        }
        RemoveSubclassSlot(slot.get());
        if (ctrl != nullptr) {
            ctrl->OnWindowDetached();
        }
        return (orig != nullptr) ? CallWindowProcA(orig, hwnd, msg, wparam, lparam)
                                 : DefWindowProcA(hwnd, msg, wparam, lparam);
    }

    if (slot->active.load(std::memory_order_acquire)) {
        AudioFocusController* const ctrl = slot->controller.load(std::memory_order_acquire);
        if (ctrl != nullptr) {
            const bool visible = (IsWindowVisible(hwnd) != FALSE);
            const bool is_fg = (GetForegroundWindow() == hwnd);
            ctrl->OnWindowMessage(hwnd, msg, static_cast<uintptr_t>(wparam), visible, is_fg);
        }
    }

    return (orig != nullptr) ? CallWindowProcA(orig, hwnd, msg, wparam, lparam)
                             : DefWindowProcA(hwnd, msg, wparam, lparam);
}

bool GameWindowSubclass::Attach(HWND hwnd, AudioFocusController* controller) {
    if (hwnd == nullptr || !IsWindow(hwnd) || controller == nullptr) {
        return false;
    }

    if (slot_ && !Detach()) {
        return false;
    }

    // Refuse double-subclasses on the same HWND.
    const LONG_PTR current_proc = GetWindowLongPtrA(hwnd, GWLP_WNDPROC);
    if (current_proc == reinterpret_cast<LONG_PTR>(&SubclassWndProc)) {
        return false;
    }

    // Ensure the private detach window message is registered before messages can arrive.
    (void)GetDetachSubclassMessage();

    auto inner = std::make_shared<WindowSubclassSlot>();
    inner->hwnd = hwnd;
    inner->owner_thread_id = GetWindowThreadProcessId(hwnd, nullptr);
    inner->orig_wndproc.store(reinterpret_cast<WNDPROC>(current_proc), std::memory_order_release);
    inner->controller.store(controller, std::memory_order_release);
    inner->active.store(false, std::memory_order_release);

    {
        std::lock_guard<std::mutex> lock(g_subclass_registry_mutex);
        g_subclass_slots.push_back(inner);
    }

    SetLastError(0);
    const LONG_PTR prev = SetWindowLongPtrA(
        hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(&SubclassWndProc));
    if (prev == 0 && GetLastError() != 0) {
        RemoveSubclassSlot(inner.get());
        return false;
    }

    inner->orig_wndproc.store(reinterpret_cast<WNDPROC>(prev), std::memory_order_release);
    inner->active.store(true, std::memory_order_release);

    slot_ = std::make_shared<Slot>();
    slot_->inner = std::move(inner);
    return true;
}

bool GameWindowSubclass::Detach(uint32_t cross_thread_timeout_ms) {
    if (!slot_ || !slot_->inner) {
        return true;
    }

    const std::shared_ptr<WindowSubclassSlot> inner = slot_->inner;
    inner->active.store(false, std::memory_order_release);
    inner->controller.store(nullptr, std::memory_order_release);

    const HWND hwnd = inner->hwnd;
    const WNDPROC orig = inner->orig_wndproc.load(std::memory_order_acquire);
    const bool on_owner_thread = (GetCurrentThreadId() == inner->owner_thread_id);

    if (on_owner_thread) {
        // Because all WndProc invocations for `hwnd` execute exclusively on owner_thread_id,
        // checking in_flight == 0 on owner_thread_id guarantees zero active SubclassWndProc frames.
        if (inner->in_flight.load(std::memory_order_acquire) != 0u) {
            return false;
        }

        bool chain_unhooked = false;
        if (hwnd == nullptr || !IsWindow(hwnd)) {
            chain_unhooked = true;
        } else if (orig != nullptr) {
            const LONG_PTR current_proc = GetWindowLongPtrA(hwnd, GWLP_WNDPROC);
            if (current_proc == reinterpret_cast<LONG_PTR>(&SubclassWndProc)) {
                SetLastError(0);
                const LONG_PTR prev = SetWindowLongPtrA(
                    hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(orig));
                if (prev == reinterpret_cast<LONG_PTR>(&SubclassWndProc)) {
                    chain_unhooked = true;
                }
            } else if (current_proc == reinterpret_cast<LONG_PTR>(orig)) {
                chain_unhooked = true;
            }
        }

        if (!chain_unhooked) {
            return false;
        }

        slot_.reset();
        RemoveSubclassSlot(inner.get());
        return true;
    }

    // Cross-thread path: serialize GWLP_WNDPROC restoration directly onto owner_thread_id via
    // SendMessageTimeoutA(wm_detach) followed by a synchronous WM_NULL barrier directly to `orig`.
    // Eliminates all pre-in_flight++ and post-in_flight-- epilogue races before DLL unload.
    const uint32_t step_timeout = std::max<uint32_t>(50u, cross_thread_timeout_ms / 2u);
    const UINT wm_detach = GetDetachSubclassMessage();

    if (hwnd != nullptr && IsWindow(hwnd)) {
        bool restored_on_owner = false;
        if (orig != nullptr &&
            GetWindowLongPtrA(hwnd, GWLP_WNDPROC) == reinterpret_cast<LONG_PTR>(orig)) {
            restored_on_owner = true;
        } else if (wm_detach != 0u) {
            DWORD_PTR detach_res = 0;
            const LRESULT sent = SendMessageTimeoutA(
                hwnd,
                wm_detach,
                reinterpret_cast<WPARAM>(inner.get()),
                0,
                SMTO_ABORTIFHUNG | SMTO_NORMAL,
                step_timeout,
                &detach_res);
            if (sent != 0 && detach_res == static_cast<DWORD_PTR>(kDetachAckOk)) {
                restored_on_owner = true;
            }
        }

        if (restored_on_owner && IsWindow(hwnd)) {
            // Synchronous WM_NULL barrier is dispatched by USER32 directly to `orig` on
            // owner_thread_id, proving owner_thread_id has completely exited SubclassWndProc
            // (including its RET epilogue) and will never enter SubclassWndProc again.
            DWORD_PTR barrier_res = 0;
            const LRESULT barrier_ok = SendMessageTimeoutA(
                hwnd,
                WM_NULL,
                0,
                0,
                SMTO_ABORTIFHUNG | SMTO_NORMAL,
                step_timeout,
                &barrier_res);
            if (barrier_ok != 0 && inner->in_flight.load(std::memory_order_acquire) == 0u) {
                slot_.reset();
                RemoveSubclassSlot(inner.get());
                return true;
            }
        }

        // If the window still exists and either detach or barrier failed/timed out, fail closed.
        if (IsWindow(hwnd)) {
            return false;
        }
    }

    // Window is already destroyed: confirm in_flight == 0 AND owner_thread_id is not inside our image.
    const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(step_timeout);
    while (inner->in_flight.load(std::memory_order_acquire) != 0u) {
        if (GetTickCount64() >= deadline) {
            return false;
        }
        Sleep(1);
    }

    if (!VerifyOwnerThreadOutOfOurModule(inner->owner_thread_id, step_timeout) ||
        inner->in_flight.load(std::memory_order_acquire) != 0u) {
        return false;
    }

    slot_.reset();
    RemoveSubclassSlot(inner.get());
    return true;
}

bool GameWindowSubclass::IsAttached() const noexcept {
    return slot_ && slot_->inner && slot_->inner->active.load(std::memory_order_acquire);
}

HWND GameWindowSubclass::AttachedHwnd() const noexcept {
    return (slot_ && slot_->inner) ? slot_->inner->hwnd : nullptr;
}

std::optional<uintptr_t> DecodeExclusiveModeCVarAddress(const uint8_t* func_bytes,
                                                        size_t func_size) noexcept {
    constexpr size_t kMovEcxOpcodeOffset = 11u;
    if (func_bytes == nullptr || func_size < kMovEcxOpcodeOffset + 1u + sizeof(uint32_t)) {
        return std::nullopt;
    }
    if (func_bytes[kMovEcxOpcodeOffset] != 0xB9u) {
        return std::nullopt;
    }
    uint32_t addr = 0;
    std::memcpy(&addr, func_bytes + kMovEcxOpcodeOffset + 1u, sizeof(addr));
    if (addr == 0u) {
        return std::nullopt;
    }
    return static_cast<uintptr_t>(addr);
}

// ---------------------------------------------------------------------------
// Early Lifecycle & HookManager Registration
// ---------------------------------------------------------------------------

EarlyAudioInitResult InitializeAudioFocusEarly(const Settings& settings,
                                               std::shared_ptr<IWasapiWorkerOps> custom_ops,
                                               uint32_t initial_wait_ms) {
    Settings sanitized = settings;
    SanitizeSettings(sanitized);
    const BootCVarSyncPlan plan = BuildBootCVarSyncPlan(sanitized);

    {
        std::lock_guard<std::mutex> lock(g_af.config_mutex);
        g_af.settings = sanitized;
        g_af.cvar_plan = plan;
    }

    const bool start_muted = (sanitized.audio_mode == AudioMode::Muted);
    const WasapiSyncStatus st = g_af.wasapi.Start(
        start_muted,
        /*restore_unmuted_on_stop=*/true,
        initial_wait_ms,
        std::move(custom_ops));

    const bool allowed = IsFrame0MuteStartupAllowed(sanitized.audio_mode, st);
    const std::string_view mode_str = ToString(sanitized.audio_mode);
    const std::string_view st_str = ToString(st);

    if (!allowed) {
        Logger::Logf(LogLevel::Error, "audio",
                     "Early WASAPI frame-0 mute failed for AudioMode::Muted (status=%.*s); "
                     "stopping worker and aborting startup before audio streams open",
                     static_cast<int>(st_str.size()), st_str.data());
        ShutdownAudioFocusEarly();
        return EarlyAudioInitResult{false, st};
    }

    g_af.controller.Configure(
        sanitized.audio_mode, sanitized.display, &g_af.wasapi, &g_af.cursor_clip);
    g_af.controller.ApplyInitialAudioPolicy();
    g_af.early_initialized.store(true, std::memory_order_release);

    Logger::Logf(LogLevel::Info, "audio",
                 "Early WASAPI init completed outside loader lock (mode=%.*s, status=%.*s, confirmed_muted=%d)",
                 static_cast<int>(mode_str.size()), mode_str.data(),
                 static_cast<int>(st_str.size()), st_str.data(),
                 g_af.wasapi.IsMuteConfirmed() ? 1 : 0);
    return EarlyAudioInitResult{true, st};
}

bool ShutdownAudioFocusEarly(uint32_t drain_timeout_ms) {
    g_af.early_initialized.store(false, std::memory_order_release);
    if (!g_af.wasapi.Stop(drain_timeout_ms)) {
        HookManager::Instance().ReportIncompleteTeardown(
            "WASAPI notification callbacks did not drain during early audio shutdown");
        return false;
    }
    return true;
}

bool RegisterAudioFocusPatch(HookManager& hooks) {
    return hooks.RegisterModulePatch(
               "audio_focus_rtl",
               "TMRtl.dll",
               &InstallAudioFocusOnTmRtl,
               &UnloadAudioFocusOnTmRtl,
               /*required=*/true) &&
           hooks.RegisterModulePatch(
               "audio_focus_kernel",
               "TMKernel.dll",
               &InstallAudioFocusOnTmKernel,
               &UnloadAudioFocusOnTmKernel,
               /*required=*/true) &&
           hooks.RegisterModulePatch(
               "audio_focus_gil",
               "TMD3DGil.dll",
               &InstallAudioFocusOnTmD3DGil,
               &UnloadAudioFocusOnTmD3DGil,
               /*required=*/true) &&
           hooks.RegisterModulePatch(
               "audio_focus_sound",
               "TMSound.dll",
               &InstallAudioFocusOnTmSound,
               &UnloadAudioFocusOnTmSound,
               /*required=*/true) &&
           hooks.RegisterModulePatch(
               "audio_focus_gui",
               "TMGui.dll",
               &InstallAudioFocusOnTmGui,
               &UnloadAudioFocusOnTmGui,
               /*required=*/true) &&
           hooks.RegisterModulePatch(
               "audio_focus_shooter",
               "TMShooter.dll",
               &InstallAudioFocusOnTmShooter,
               &UnloadAudioFocusOnTmShooter,
               /*required=*/true);
}

} // namespace bw
