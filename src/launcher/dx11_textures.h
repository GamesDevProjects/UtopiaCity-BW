#pragma once

#include "common/bw_game_env.h"

#include <d3d11.h>
#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <vector>

namespace bw {

// Top 78% vertical crop of installed game backdrop ..\data\levels\pictures\city.bmp,
// excluding the localized loading strip at the bottom.
inline constexpr float kCityBackdropCropVMin = 0.0f;
inline constexpr float kCityBackdropCropVMax = 0.78f;

struct DecodedRgbaImage {
    int width = 0;
    int height = 0;
    std::vector<uint8_t> rgba; // tightly packed width * height * 4 (R, G, B, A)

    bool IsValid() const noexcept {
        return width > 0 && height > 0 &&
               rgba.size() == static_cast<size_t>(width) * static_cast<size_t>(height) * 4u;
    }
};

struct BackdropUvCrop {
    float u0 = 0.0f;
    float v0 = 0.0f;
    float u1 = 1.0f;
    float v1 = kCityBackdropCropVMax;
};

struct Dx11Texture {
    ID3D11ShaderResourceView* srv = nullptr;
    int width = 0;
    int height = 0;
    bool is_procedural_fallback = false;

    Dx11Texture() = default;
    ~Dx11Texture() { Release(); }

    Dx11Texture(const Dx11Texture&) = delete;
    Dx11Texture& operator=(const Dx11Texture&) = delete;

    Dx11Texture(Dx11Texture&& other) noexcept
        : srv(other.srv),
          width(other.width),
          height(other.height),
          is_procedural_fallback(other.is_procedural_fallback) {
        other.srv = nullptr;
        other.width = 0;
        other.height = 0;
        other.is_procedural_fallback = false;
    }

    Dx11Texture& operator=(Dx11Texture&& other) noexcept {
        if (this != &other) {
            Release();
            srv = other.srv;
            width = other.width;
            height = other.height;
            is_procedural_fallback = other.is_procedural_fallback;
            other.srv = nullptr;
            other.width = 0;
            other.height = 0;
            other.is_procedural_fallback = false;
        }
        return *this;
    }

    bool IsValid() const noexcept { return srv != nullptr && width > 0 && height > 0; }

    void Release() noexcept {
        if (srv != nullptr) {
            srv->Release();
            srv = nullptr;
        }
        width = 0;
        height = 0;
        is_procedural_fallback = false;
    }
};

// Computes aspect-preserving "cover" UV coordinates constrained strictly inside
// [src_v_min, src_v_max] vertically and [0.0, 1.0] horizontally.
BackdropUvCrop ComputeCoverCropUv(int tex_width,
                                  int tex_height,
                                  float viewport_width,
                                  float viewport_height,
                                  float src_v_min = kCityBackdropCropVMin,
                                  float src_v_max = kCityBackdropCropVMax) noexcept;

// Resolves the installed game backdrop (..\data\levels\pictures\city.bmp relative to Bin/,
// or data\levels\pictures\city.bmp relative to game_root). Returns empty path if not present.
std::filesystem::path ResolveCityBackdropPath(const ResolvedGamePaths& paths);

// Decodes PNG/BMP/JPEG bytes from memory into 32-bit RGBA via Windows Imaging Component (WIC).
bool DecodeImageFromMemoryWic(const void* data, size_t size_bytes, DecodedRgbaImage& out_image);

// Decodes an image file from disk into 32-bit RGBA via Windows Imaging Component (WIC).
bool DecodeImageFromFileWic(const std::filesystem::path& file_path, DecodedRgbaImage& out_image);

// Loads and decodes a Win32 embedded resource (e.g. RT_RCDATA PNG) via WIC.
bool DecodeEmbeddedResourceWic(HMODULE module,
                               uint16_t resource_id,
                               const wchar_t* resource_type,
                               DecodedRgbaImage& out_image);

// Generates a clean forged-iron atmospheric backdrop (800x500 default) with subtle brushed
// gunmetal grain and warm ember glow for clean-room fallback when city.bmp is absent.
DecodedRgbaImage GenerateForgedIronBackdrop(int width = 800, int height = 500);

// Crops vertically to [0.0, src_v_max] (preventing any bleed from city.bmp's localized bottom
// loading strip) and applies a fast 3-pass separable box blur (Gaussian approximation) for
// dimmed/blurred overlay screens (About, Settings, News).
DecodedRgbaImage CreateBlurredOverlayBackdrop(const DecodedRgbaImage& src,
                                              float src_v_max = kCityBackdropCropVMax,
                                              int blur_radius = 6);

// Uploads a 32-bit RGBA image to a DX11 immutable texture + ShaderResourceView.
bool CreateDx11TextureFromRgba(ID3D11Device* device,
                               const DecodedRgbaImage& image,
                               Dx11Texture& out_texture);

// Decodes the embedded Basov Works medallion PNG (IDR_BW_MEDALLION_PNG) and uploads to DX11.
bool LoadMedallionTexture(ID3D11Device* device, HMODULE module, Dx11Texture& out_texture);

// Loads installed game backdrop city.bmp dynamically via WIC, falling back to procedural
// forged-iron texture when missing or unreadable. Optionally uploads a pre-cropped blurred
// copy to `out_blurred` for overlay screens.
bool LoadBackdropTexture(ID3D11Device* device,
                         const ResolvedGamePaths& paths,
                         Dx11Texture& out_texture,
                         Dx11Texture* out_blurred = nullptr);

} // namespace bw
