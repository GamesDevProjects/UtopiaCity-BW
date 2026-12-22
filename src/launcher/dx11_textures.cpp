#include "launcher/dx11_textures.h"

#include "launcher/resource_ids.h"

#include <objbase.h>
#include <wincodec.h>

#include <algorithm>
#include <cmath>
#include <limits>

namespace bw {

namespace {

template <typename T>
struct ComPtr {
    T* ptr = nullptr;

    ComPtr() = default;
    ~ComPtr() { Reset(); }

    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;

    void Reset() noexcept {
        if (ptr != nullptr) {
            ptr->Release();
            ptr = nullptr;
        }
    }

    T** Put() noexcept {
        Reset();
        return &ptr;
    }

    T* Get() const noexcept { return ptr; }
    T* operator->() const noexcept { return ptr; }
    explicit operator bool() const noexcept { return ptr != nullptr; }
};

struct ScopedComInit {
    bool should_uninit = false;
    bool ok = false;

    ScopedComInit() noexcept {
        const HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        if (SUCCEEDED(hr)) {
            should_uninit = true;
            ok = true;
        } else if (hr == RPC_E_CHANGED_MODE) {
            // Thread already initialized COM in another apartment model; WIC still works.
            ok = true;
        }
    }

    ~ScopedComInit() noexcept {
        if (should_uninit) {
            CoUninitialize();
        }
    }

    ScopedComInit(const ScopedComInit&) = delete;
    ScopedComInit& operator=(const ScopedComInit&) = delete;
};

constexpr UINT kMaxDecodedDimension = 8192u;

bool DecodeFrameToRgba(IWICImagingFactory* factory,
                       IWICBitmapDecoder* decoder,
                       DecodedRgbaImage& out_image) {
    out_image = {};
    if (factory == nullptr || decoder == nullptr) {
        return false;
    }

    ComPtr<IWICBitmapFrameDecode> frame;
    if (FAILED(decoder->GetFrame(0, frame.Put())) || !frame) {
        return false;
    }

    UINT w = 0;
    UINT h = 0;
    if (FAILED(frame->GetSize(&w, &h)) || w == 0 || h == 0 ||
        w > kMaxDecodedDimension || h > kMaxDecodedDimension) {
        return false;
    }

    ComPtr<IWICFormatConverter> converter;
    if (FAILED(factory->CreateFormatConverter(converter.Put())) || !converter) {
        return false;
    }

    if (FAILED(converter->Initialize(frame.Get(),
                                     GUID_WICPixelFormat32bppRGBA,
                                     WICBitmapDitherTypeNone,
                                     nullptr,
                                     0.0,
                                     WICBitmapPaletteTypeCustom))) {
        return false;
    }

    const size_t stride_sz = static_cast<size_t>(w) * 4u;
    const size_t total_bytes = stride_sz * static_cast<size_t>(h);
    if (stride_sz > static_cast<size_t>(std::numeric_limits<UINT>::max()) ||
        total_bytes > static_cast<size_t>(std::numeric_limits<UINT>::max())) {
        return false;
    }

    std::vector<uint8_t> pixels(total_bytes);
    if (FAILED(converter->CopyPixels(nullptr,
                                     static_cast<UINT>(stride_sz),
                                     static_cast<UINT>(total_bytes),
                                     pixels.data()))) {
        return false;
    }

    out_image.width = static_cast<int>(w);
    out_image.height = static_cast<int>(h);
    out_image.rgba = std::move(pixels);
    return true;
}

bool CreateWicFactory(ComPtr<IWICImagingFactory>& out_factory) {
    HRESULT hr = CoCreateInstance(CLSID_WICImagingFactory2,
                                  nullptr,
                                  CLSCTX_INPROC_SERVER,
                                  IID_PPV_ARGS(out_factory.Put()));
    if (SUCCEEDED(hr) && out_factory) {
        return true;
    }
    hr = CoCreateInstance(CLSID_WICImagingFactory,
                          nullptr,
                          CLSCTX_INPROC_SERVER,
                          IID_PPV_ARGS(out_factory.Put()));
    return SUCCEEDED(hr) && static_cast<bool>(out_factory);
}

uint32_t Hash2D(uint32_t x, uint32_t y) noexcept {
    uint32_t h = x * 374761393u + y * 668265263u;
    h = (h ^ (h >> 13)) * 1274126177u;
    return h ^ (h >> 16);
}

uint8_t ClampByte(float v) noexcept {
    return static_cast<uint8_t>(std::clamp(std::lround(v), 0l, 255l));
}

} // namespace

BackdropUvCrop ComputeCoverCropUv(int tex_width,
                                  int tex_height,
                                  float viewport_width,
                                  float viewport_height,
                                  float src_v_min,
                                  float src_v_max) noexcept {
    const float clamped_v_min = std::clamp(src_v_min, 0.0f, 1.0f);
    const float clamped_v_max = std::clamp(src_v_max, clamped_v_min, 1.0f);
    BackdropUvCrop crop{0.0f, clamped_v_min, 1.0f, clamped_v_max};

    if (tex_width <= 0 || tex_height <= 0 ||
        viewport_width <= 0.0f || viewport_height <= 0.0f ||
        clamped_v_max <= clamped_v_min) {
        return crop;
    }

    const float v_span = clamped_v_max - clamped_v_min;
    const float src_w = static_cast<float>(tex_width);
    const float src_h = static_cast<float>(tex_height) * v_span;
    if (src_h <= 0.0f) {
        return crop;
    }

    const float src_aspect = src_w / src_h;
    const float dst_aspect = viewport_width / viewport_height;

    if (src_aspect > dst_aspect) {
        // Source slice is wider than viewport: crop horizontally, centered.
        const float keep_u = std::clamp(dst_aspect / src_aspect, 0.0f, 1.0f);
        const float pad_u = (1.0f - keep_u) * 0.5f;
        crop.u0 = pad_u;
        crop.u1 = 1.0f - pad_u;
    } else if (src_aspect < dst_aspect) {
        // Source slice is taller than viewport: crop vertically inside [clamped_v_min, clamped_v_max].
        const float keep_v_frac = std::clamp(src_aspect / dst_aspect, 0.0f, 1.0f);
        const float keep_v = v_span * keep_v_frac;
        // Favor upper-middle skyline slightly (35% from top) so horizon stays balanced.
        const float pad_top = (v_span - keep_v) * 0.35f;
        crop.v0 = clamped_v_min + pad_top;
        crop.v1 = crop.v0 + keep_v;
    }

    crop.u0 = std::clamp(crop.u0, 0.0f, 1.0f);
    crop.u1 = std::clamp(crop.u1, crop.u0, 1.0f);
    crop.v0 = std::clamp(crop.v0, clamped_v_min, clamped_v_max);
    crop.v1 = std::clamp(crop.v1, crop.v0, clamped_v_max);
    return crop;
}

std::filesystem::path ResolveCityBackdropPath(const ResolvedGamePaths& paths) {
    std::error_code ec;
    if (!paths.game_root.empty()) {
        const std::filesystem::path p =
            paths.game_root / L"data" / L"levels" / L"pictures" / L"city.bmp";
        if (std::filesystem::is_regular_file(p, ec)) {
            return p;
        }
    }
    if (!paths.bin_dir.empty()) {
        const std::filesystem::path p =
            (paths.bin_dir / L".." / L"data" / L"levels" / L"pictures" / L"city.bmp").lexically_normal();
        ec.clear();
        if (std::filesystem::is_regular_file(p, ec)) {
            return p;
        }
    }
    return {};
}

bool DecodeImageFromMemoryWic(const void* data, size_t size_bytes, DecodedRgbaImage& out_image) {
    out_image = {};
    if (data == nullptr || size_bytes == 0 ||
        size_bytes > static_cast<size_t>(std::numeric_limits<DWORD>::max())) {
        return false;
    }

    ScopedComInit com;
    if (!com.ok) {
        return false;
    }

    ComPtr<IWICImagingFactory> factory;
    if (!CreateWicFactory(factory)) {
        return false;
    }

    ComPtr<IWICStream> stream;
    if (FAILED(factory->CreateStream(stream.Put())) || !stream) {
        return false;
    }

    // WIC IWICStream::InitializeFromMemory takes non-const BYTE* though it only reads.
    if (FAILED(stream->InitializeFromMemory(
            reinterpret_cast<WICInProcPointer>(const_cast<void*>(data)),
            static_cast<DWORD>(size_bytes)))) {
        return false;
    }

    ComPtr<IWICBitmapDecoder> decoder;
    if (FAILED(factory->CreateDecoderFromStream(stream.Get(),
                                                nullptr,
                                                WICDecodeMetadataCacheOnDemand,
                                                decoder.Put())) ||
        !decoder) {
        return false;
    }

    return DecodeFrameToRgba(factory.Get(), decoder.Get(), out_image);
}

bool DecodeImageFromFileWic(const std::filesystem::path& file_path, DecodedRgbaImage& out_image) {
    out_image = {};
    if (file_path.empty()) {
        return false;
    }

    ScopedComInit com;
    if (!com.ok) {
        return false;
    }

    ComPtr<IWICImagingFactory> factory;
    if (!CreateWicFactory(factory)) {
        return false;
    }

    ComPtr<IWICBitmapDecoder> decoder;
    if (FAILED(factory->CreateDecoderFromFilename(file_path.c_str(),
                                                  nullptr,
                                                  GENERIC_READ,
                                                  WICDecodeMetadataCacheOnDemand,
                                                  decoder.Put())) ||
        !decoder) {
        return false;
    }

    return DecodeFrameToRgba(factory.Get(), decoder.Get(), out_image);
}

bool DecodeEmbeddedResourceWic(HMODULE module,
                               uint16_t resource_id,
                               const wchar_t* resource_type,
                               DecodedRgbaImage& out_image) {
    out_image = {};
    HRSRC res = FindResourceW(module, MAKEINTRESOURCEW(resource_id), resource_type);
    if (res == nullptr) {
        return false;
    }
    const DWORD byte_size = SizeofResource(module, res);
    if (byte_size == 0) {
        return false;
    }
    HGLOBAL loaded = LoadResource(module, res);
    if (loaded == nullptr) {
        return false;
    }
    const void* raw = LockResource(loaded);
    if (raw == nullptr) {
        return false;
    }
    return DecodeImageFromMemoryWic(raw, static_cast<size_t>(byte_size), out_image);
}

DecodedRgbaImage GenerateForgedIronBackdrop(int width, int height) {
    DecodedRgbaImage img{};
    if (width <= 0 || height <= 0) {
        return img;
    }

    img.width = width;
    img.height = height;
    img.rgba.resize(static_cast<size_t>(width) * static_cast<size_t>(height) * 4u);

    const float fw = static_cast<float>(width);
    const float fh = static_cast<float>(height);

    // Precompute subtle brushed-iron horizontal streak bias per scanline.
    for (int y = 0; y < height; ++y) {
        const float ny = static_cast<float>(y) / fh;
        const float row_grain =
            (static_cast<float>(Hash2D(0u, static_cast<uint32_t>(y)) & 0xFFu) / 255.0f - 0.5f) * 3.2f;

        for (int x = 0; x < width; ++x) {
            const float nx = static_cast<float>(x) / fw;

            // Base forged-iron vertical gradient (#101318 -> #171C24 -> #101318).
            float r = 16.0f + 9.0f * (1.0f - std::fabs(ny - 0.42f) * 1.4f);
            float g = 19.0f + 11.0f * (1.0f - std::fabs(ny - 0.42f) * 1.4f);
            float b = 24.0f + 14.0f * (1.0f - std::fabs(ny - 0.42f) * 1.4f);

            // Subtle cold steel highlight on right side.
            const float dx_s = (nx - 0.72f) * 1.35f;
            const float dy_s = (ny - 0.34f) * 1.6f;
            const float steel_glow = std::exp(-(dx_s * dx_s + dy_s * dy_s) * 2.8f);
            r += steel_glow * 15.0f;
            g += steel_glow * 21.0f;
            b += steel_glow * 31.0f;

            // Subtle warm forge ember glow near right-lower horizon (understated, never loud).
            const float dx_e = (nx - 0.80f) * 1.55f;
            const float dy_e = (ny - 0.64f) * 2.0f;
            const float ember_glow = std::exp(-(dx_e * dx_e + dy_e * dy_e) * 3.4f);
            r += ember_glow * 36.0f;
            g += ember_glow * 19.0f;
            b += ember_glow * 6.0f;

            // Subtle fine hammered-metal micro-grain.
            const float px_noise =
                (static_cast<float>(Hash2D(static_cast<uint32_t>(x), static_cast<uint32_t>(y)) & 0xFFu) /
                     255.0f -
                 0.5f) *
                2.4f;
            const float grain = row_grain + px_noise;

            const size_t idx = (static_cast<size_t>(y) * static_cast<size_t>(width) +
                                static_cast<size_t>(x)) *
                               4u;
            img.rgba[idx + 0] = ClampByte(r + grain);
            img.rgba[idx + 1] = ClampByte(g + grain);
            img.rgba[idx + 2] = ClampByte(b + grain);
            img.rgba[idx + 3] = 255u;
        }
    }

    return img;
}

DecodedRgbaImage CreateBlurredOverlayBackdrop(const DecodedRgbaImage& src,
                                              float src_v_max,
                                              int blur_radius) {
    DecodedRgbaImage out{};
    if (!src.IsValid()) {
        return out;
    }

    const float clamped_v_max = std::clamp(src_v_max, 0.05f, 1.0f);
    const int crop_h = std::clamp(
        static_cast<int>(std::floor(static_cast<float>(src.height) * clamped_v_max)),
        1,
        src.height);

    // Downsample to at most 400px wide for fast, smooth Gaussian-like blur on overlays.
    const int target_w = std::min(src.width, 400);
    const int target_h = std::max(1, static_cast<int>(std::lround(
        static_cast<double>(crop_h) * static_cast<double>(target_w) / static_cast<double>(src.width))));

    std::vector<uint8_t> buf_a(static_cast<size_t>(target_w) * static_cast<size_t>(target_h) * 4u);
    for (int y = 0; y < target_h; ++y) {
        const int sy = std::min(crop_h - 1, (y * crop_h) / target_h);
        for (int x = 0; x < target_w; ++x) {
            const int sx = std::min(src.width - 1, (x * src.width) / target_w);
            const size_t src_idx = (static_cast<size_t>(sy) * static_cast<size_t>(src.width) +
                                    static_cast<size_t>(sx)) *
                                   4u;
            const size_t dst_idx = (static_cast<size_t>(y) * static_cast<size_t>(target_w) +
                                    static_cast<size_t>(x)) *
                                   4u;
            buf_a[dst_idx + 0] = src.rgba[src_idx + 0];
            buf_a[dst_idx + 1] = src.rgba[src_idx + 1];
            buf_a[dst_idx + 2] = src.rgba[src_idx + 2];
            buf_a[dst_idx + 3] = 255u;
        }
    }

    const int r = std::clamp(blur_radius, 0, 32);
    if (r > 0 && target_w > 1 && target_h > 1) {
        std::vector<uint8_t> buf_b(buf_a.size());
        const int span = r * 2 + 1;

        for (int pass = 0; pass < 3; ++pass) {
            // Horizontal box blur pass (buf_a -> buf_b)
            for (int y = 0; y < target_h; ++y) {
                const size_t row_base = static_cast<size_t>(y) * static_cast<size_t>(target_w);
                int sum_r = 0;
                int sum_g = 0;
                int sum_b = 0;
                for (int k = -r; k <= r; ++k) {
                    const int cx = std::clamp(k, 0, target_w - 1);
                    const size_t idx = (row_base + static_cast<size_t>(cx)) * 4u;
                    sum_r += buf_a[idx + 0];
                    sum_g += buf_a[idx + 1];
                    sum_b += buf_a[idx + 2];
                }
                for (int x = 0; x < target_w; ++x) {
                    const size_t dst = (row_base + static_cast<size_t>(x)) * 4u;
                    buf_b[dst + 0] = static_cast<uint8_t>(sum_r / span);
                    buf_b[dst + 1] = static_cast<uint8_t>(sum_g / span);
                    buf_b[dst + 2] = static_cast<uint8_t>(sum_b / span);
                    buf_b[dst + 3] = 255u;

                    const int x_out = std::clamp(x - r, 0, target_w - 1);
                    const int x_in = std::clamp(x + r + 1, 0, target_w - 1);
                    const size_t idx_out = (row_base + static_cast<size_t>(x_out)) * 4u;
                    const size_t idx_in = (row_base + static_cast<size_t>(x_in)) * 4u;
                    sum_r += static_cast<int>(buf_a[idx_in + 0]) - static_cast<int>(buf_a[idx_out + 0]);
                    sum_g += static_cast<int>(buf_a[idx_in + 1]) - static_cast<int>(buf_a[idx_out + 1]);
                    sum_b += static_cast<int>(buf_a[idx_in + 2]) - static_cast<int>(buf_a[idx_out + 2]);
                }
            }

            // Vertical box blur pass (buf_b -> buf_a)
            for (int x = 0; x < target_w; ++x) {
                int sum_r = 0;
                int sum_g = 0;
                int sum_b = 0;
                for (int k = -r; k <= r; ++k) {
                    const int cy = std::clamp(k, 0, target_h - 1);
                    const size_t idx = (static_cast<size_t>(cy) * static_cast<size_t>(target_w) +
                                        static_cast<size_t>(x)) *
                                       4u;
                    sum_r += buf_b[idx + 0];
                    sum_g += buf_b[idx + 1];
                    sum_b += buf_b[idx + 2];
                }
                for (int y = 0; y < target_h; ++y) {
                    const size_t dst = (static_cast<size_t>(y) * static_cast<size_t>(target_w) +
                                        static_cast<size_t>(x)) *
                                       4u;
                    buf_a[dst + 0] = static_cast<uint8_t>(sum_r / span);
                    buf_a[dst + 1] = static_cast<uint8_t>(sum_g / span);
                    buf_a[dst + 2] = static_cast<uint8_t>(sum_b / span);
                    buf_a[dst + 3] = 255u;

                    const int y_out = std::clamp(y - r, 0, target_h - 1);
                    const int y_in = std::clamp(y + r + 1, 0, target_h - 1);
                    const size_t idx_out = (static_cast<size_t>(y_out) * static_cast<size_t>(target_w) +
                                            static_cast<size_t>(x)) *
                                           4u;
                    const size_t idx_in = (static_cast<size_t>(y_in) * static_cast<size_t>(target_w) +
                                           static_cast<size_t>(x)) *
                                          4u;
                    sum_r += static_cast<int>(buf_b[idx_in + 0]) - static_cast<int>(buf_b[idx_out + 0]);
                    sum_g += static_cast<int>(buf_b[idx_in + 1]) - static_cast<int>(buf_b[idx_out + 1]);
                    sum_b += static_cast<int>(buf_b[idx_in + 2]) - static_cast<int>(buf_b[idx_out + 2]);
                }
            }
        }
    }

    out.width = target_w;
    out.height = target_h;
    out.rgba = std::move(buf_a);
    return out;
}

bool CreateDx11TextureFromRgba(ID3D11Device* device,
                               const DecodedRgbaImage& image,
                               Dx11Texture& out_texture) {
    out_texture.Release();
    if (device == nullptr || !image.IsValid()) {
        return false;
    }

    D3D11_TEXTURE2D_DESC desc{};
    desc.Width = static_cast<UINT>(image.width);
    desc.Height = static_cast<UINT>(image.height);
    desc.MipLevels = 1;
    desc.ArraySize = 1;
    desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    desc.SampleDesc.Count = 1;
    desc.Usage = D3D11_USAGE_IMMUTABLE;
    desc.BindFlags = D3D11_BIND_SHADER_RESOURCE;

    D3D11_SUBRESOURCE_DATA init_data{};
    init_data.pSysMem = image.rgba.data();
    init_data.SysMemPitch = static_cast<UINT>(image.width * 4);

    ComPtr<ID3D11Texture2D> tex;
    if (FAILED(device->CreateTexture2D(&desc, &init_data, tex.Put())) || !tex) {
        return false;
    }

    D3D11_SHADER_RESOURCE_VIEW_DESC srv_desc{};
    srv_desc.Format = desc.Format;
    srv_desc.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D;
    srv_desc.Texture2D.MipLevels = 1;

    ID3D11ShaderResourceView* srv = nullptr;
    if (FAILED(device->CreateShaderResourceView(tex.Get(), &srv_desc, &srv)) || srv == nullptr) {
        return false;
    }

    out_texture.srv = srv;
    out_texture.width = image.width;
    out_texture.height = image.height;
    return true;
}

bool LoadMedallionTexture(ID3D11Device* device, HMODULE module, Dx11Texture& out_texture) {
    out_texture.Release();
    DecodedRgbaImage img;
    if (!DecodeEmbeddedResourceWic(module, IDR_BW_MEDALLION_PNG, MAKEINTRESOURCEW(10), img)) {
        return false;
    }
    if (!CreateDx11TextureFromRgba(device, img, out_texture)) {
        return false;
    }
    out_texture.is_procedural_fallback = false;
    return true;
}

bool LoadBackdropTexture(ID3D11Device* device,
                         const ResolvedGamePaths& paths,
                         Dx11Texture& out_texture,
                         Dx11Texture* out_blurred) {
    out_texture.Release();
    if (out_blurred != nullptr) {
        out_blurred->Release();
    }

    const std::filesystem::path city_path = ResolveCityBackdropPath(paths);
    if (!city_path.empty()) {
        DecodedRgbaImage img;
        if (DecodeImageFromFileWic(city_path, img) &&
            CreateDx11TextureFromRgba(device, img, out_texture)) {
            out_texture.is_procedural_fallback = false;
            if (out_blurred != nullptr) {
                const DecodedRgbaImage blurred =
                    CreateBlurredOverlayBackdrop(img, kCityBackdropCropVMax, /*blur_radius=*/6);
                if (CreateDx11TextureFromRgba(device, blurred, *out_blurred)) {
                    out_blurred->is_procedural_fallback = false;
                }
            }
            return true;
        }
    }

    const DecodedRgbaImage fallback = GenerateForgedIronBackdrop(800, 500);
    if (!CreateDx11TextureFromRgba(device, fallback, out_texture)) {
        return false;
    }
    out_texture.is_procedural_fallback = true;
    if (out_blurred != nullptr) {
        const DecodedRgbaImage blurred =
            CreateBlurredOverlayBackdrop(fallback, /*src_v_max=*/1.0f, /*blur_radius=*/6);
        if (CreateDx11TextureFromRgba(device, blurred, *out_blurred)) {
            out_blurred->is_procedural_fallback = true;
        }
    }
    return true;
}

} // namespace bw
