cmake_minimum_required(VERSION 3.20)
cmake_policy(SET CMP0091 NEW)

# When configured inside a Visual Studio Developer Prompt
# on a machine that also has 64-bit LLVM/Clang on PATH, select the active MSVC cl.exe
# before project() runs unless the caller explicitly passed a compiler.
if(DEFINED ENV{VCToolsInstallDir} AND NOT CMAKE_C_COMPILER AND NOT CMAKE_CXX_COMPILER
   AND "$ENV{CC}" STREQUAL "" AND "$ENV{CXX}" STREQUAL "")
    find_program(_BW_MSVC_CL NAMES cl.exe cl NO_DEFAULT_PATH PATHS ENV PATH)
    if(_BW_MSVC_CL)
        set(CMAKE_C_COMPILER "${_BW_MSVC_CL}" CACHE FILEPATH "C compiler")
        set(CMAKE_CXX_COMPILER "${_BW_MSVC_CL}" CACHE FILEPATH "C++ compiler")
    endif()
endif()

project(UtopiaCityBW VERSION 0.1.0 LANGUAGES C CXX)

if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 4)
    message(FATAL_ERROR
        "UtopiaCity-BW must be built as 32-bit Win32 x86 (target game is Win32 x86 MSVC 7.1). "
        "Detected CMAKE_SIZEOF_VOID_P=${CMAKE_SIZEOF_VOID_P}.")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Self-contained Win32 x86 binaries with no external VC++ redistributable dependency.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

# Place executables and DLLs directly in the build root for uniform test and staging output.
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
foreach(cfg DEBUG RELEASE RELWITHDEBINFO MINSIZEREL)
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_${cfg} "${CMAKE_BINARY_DIR}")
    set(CMAKE_LIBRARY_OUTPUT_DIRECTORY_${cfg} "${CMAKE_BINARY_DIR}")
    set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY_${cfg} "${CMAKE_BINARY_DIR}/lib")
endforeach()

# ---------------------------------------------------------------------------
# Third-party vendored libraries (offline build, zero network access)
# ---------------------------------------------------------------------------

add_library(minhook STATIC
    third_party/minhook/src/buffer.c
    third_party/minhook/src/hook.c
    third_party/minhook/src/trampoline.c
    third_party/minhook/src/hde/hde32.c
)
target_include_directories(minhook PUBLIC
    third_party/minhook/include
)
if(MSVC)
    target_compile_options(minhook PRIVATE /W0)
endif()

add_library(imgui STATIC
    third_party/imgui/imgui.cpp
    third_party/imgui/imgui_draw.cpp
    third_party/imgui/imgui_tables.cpp
    third_party/imgui/imgui_widgets.cpp
    third_party/imgui/backends/imgui_impl_win32.cpp
    third_party/imgui/backends/imgui_impl_dx11.cpp
)
target_include_directories(imgui PUBLIC
    third_party/imgui
    third_party/imgui/backends
)
target_link_libraries(imgui PUBLIC d3d11 dxgi)
if(MSVC)
    target_compile_options(imgui PRIVATE /W0 /utf-8)
endif()

# ---------------------------------------------------------------------------
# Shared compiler settings for UtopiaCity-BW targets
# ---------------------------------------------------------------------------

function(bw_configure_target target_name)
    target_compile_definitions(${target_name} PRIVATE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        _CRT_SECURE_NO_WARNINGS
    )
    if(MSVC)
        target_compile_options(${target_name} PRIVATE
            /W4
            /permissive-
            /utf-8
        )
    endif()
endfunction()

# ---------------------------------------------------------------------------
# bw_common: config INI, file logger, ASLR-safe PE AoB scanner & signatures
# ---------------------------------------------------------------------------

add_library(bw_common STATIC
    src/common/bw_settings.h
    src/common/bw_settings.cpp
    src/common/bw_logger.h
    src/common/bw_logger.cpp
    src/common/bw_aob.h
    src/common/bw_aob.cpp
    src/common/bw_signatures.h
    src/common/bw_game_env.h
    src/common/bw_game_env.cpp
)
target_include_directories(bw_common PUBLIC src)
bw_configure_target(bw_common)

# ---------------------------------------------------------------------------
# bw_hook_core: LdrRegisterDllNotification manager & per-DLL patch modules
# ---------------------------------------------------------------------------

add_library(bw_hook_core STATIC
    src/hook/hook_manager.h
    src/hook/hook_manager.cpp
    src/hook/tmrtl_api.h
    src/hook/tmrtl_api.cpp
    src/hook/patch_vfs_profile.h
    src/hook/patch_vfs_profile.cpp
    src/hook/patch_video_enum.h
    src/hook/patch_video_enum.cpp
    src/hook/patch_display_mode.h
    src/hook/patch_display_mode.cpp
    src/hook/patch_audio_focus.h
    src/hook/patch_audio_focus.cpp
    src/hook/patch_fov.h
    src/hook/patch_fov.cpp
    src/hook/patch_frame_pacer.h
    src/hook/patch_frame_pacer.cpp
    src/hook/patch_boot_stability.h
    src/hook/patch_boot_stability.cpp
    src/hook/patch_lua_hooks.h
    src/hook/patch_lua_hooks.cpp
    src/hook/patch_tt_overlay.h
    src/hook/patch_tt_overlay.cpp
    src/hook/patch_winmm_exit.h
    src/hook/patch_winmm_exit.cpp
    src/hook/patch_save_safety.h
    src/hook/patch_save_safety.cpp
    src/hook/patch_joystick_clamp.h
    src/hook/patch_joystick_clamp.cpp
    src/hook/patch_crouch_fix.h
    src/hook/patch_crouch_fix.cpp
    src/hook/patch_ai_los.h
    src/hook/patch_ai_los.cpp
    src/hook/patch_timefreeze_fix.h
    src/hook/patch_timefreeze_fix.cpp
    src/hook/patch_thorne_firerate.h
    src/hook/patch_thorne_firerate.cpp
    src/hook/patch_briefing_protect.h
    src/hook/patch_briefing_protect.cpp
    src/hook/patch_ui_fixes.h
    src/hook/patch_ui_fixes.cpp
    src/hook/patch_audio_gain.h
    src/hook/patch_audio_gain.cpp
    src/hook/patch_cafe_eggs.h
    src/hook/patch_cafe_eggs.cpp
)
target_link_libraries(bw_hook_core PUBLIC bw_common minhook shell32 user32 ole32 uuid winmm)
bw_configure_target(bw_hook_core)

# ---------------------------------------------------------------------------
# UtopiaCityBW.dll: runtime hook DLL
# ---------------------------------------------------------------------------

add_library(UtopiaCityBW_dll SHARED
    src/hook/dllmain.cpp
)
set_target_properties(UtopiaCityBW_dll PROPERTIES
    OUTPUT_NAME "UtopiaCityBW"
    PDB_NAME "UtopiaCityBW_dll"
    COMPILE_PDB_NAME "UtopiaCityBW_dll"
)
target_link_libraries(UtopiaCityBW_dll PRIVATE bw_hook_core)
bw_configure_target(UtopiaCityBW_dll)

# ---------------------------------------------------------------------------
# bw_launcher_core: two-process runner, display enum, i18n, state machine, news feed, WIC/DX11 textures
# (strictly independent of bw_hook_core / MinHook)
# ---------------------------------------------------------------------------

add_library(bw_launcher_core STATIC
    src/launcher/news_feed.h
    src/launcher/news_feed.cpp
    src/launcher/game_runner.h
    src/launcher/game_runner.cpp
    src/launcher/display_enum.h
    src/launcher/display_enum.cpp
    src/launcher/launcher_i18n.h
    src/launcher/launcher_i18n.cpp
    src/launcher/launcher_state.h
    src/launcher/launcher_state.cpp
    src/launcher/resource_ids.h
    src/launcher/dx11_textures.h
    src/launcher/dx11_textures.cpp
)
target_link_libraries(bw_launcher_core PUBLIC
    bw_common
    winhttp
    shell32
    user32
    ole32
    windowscodecs
    d3d11
    dxgi
)
bw_configure_target(bw_launcher_core)

# ---------------------------------------------------------------------------
# UtopiaCityBW.exe: flagship 800x500 DX11 Dear ImGui + XInput launcher & clean runner
# ---------------------------------------------------------------------------

set_source_files_properties(src/launcher/resources.rc PROPERTIES
    OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/assets/bw_logo_transparent_512.png"
)

add_executable(UtopiaCityBW_exe WIN32
    src/launcher/main.cpp
    src/launcher/launcher_app.h
    src/launcher/launcher_app.cpp
    src/launcher/resource_ids.h
    src/launcher/resources.rc
)
set_target_properties(UtopiaCityBW_exe PROPERTIES
    OUTPUT_NAME "UtopiaCityBW"
    PDB_NAME "UtopiaCityBW_exe"
    COMPILE_PDB_NAME "UtopiaCityBW_exe"
)
target_compile_definitions(UtopiaCityBW_exe PRIVATE
    BW_LAUNCHER_VERSION_STR="${PROJECT_VERSION}"
)
target_link_libraries(UtopiaCityBW_exe PRIVATE
    bw_common
    bw_launcher_core
    imgui
    user32
    gdi32
    d3d11
    dxgi
    ole32
    windowscodecs
    shell32
    winhttp
)
bw_configure_target(UtopiaCityBW_exe)

# ---------------------------------------------------------------------------
# bw_tests.exe: automated unit & dual-depot AoB verification suite
# ---------------------------------------------------------------------------

add_executable(bw_tests
    tests/test_main.cpp
    tests/test_settings.cpp
    tests/test_aob.cpp
    tests/test_tmrtl_api.cpp
    tests/test_vfs_profile.cpp
    tests/test_video_enum.cpp
    tests/test_display_mode.cpp
    tests/test_audio_focus.cpp
    tests/test_fov.cpp
    tests/test_frame_pacer.cpp
    tests/test_boot_stability.cpp
    tests/test_lua_data_bridge.cpp
    tests/test_lua_hooks_assets.cpp
    tests/test_tt_overrides_assets.cpp
    tests/test_winmm_exit.cpp
    tests/test_save_safety.cpp
    tests/test_joystick_clamp.cpp
    tests/test_crouch_fix.cpp
    tests/test_ai_los.cpp
    tests/test_timefreeze_fix.cpp
    tests/test_thorne_firerate.cpp
    tests/test_briefing_protect.cpp
    tests/test_ui_fixes.cpp
    tests/test_audio_gain.cpp
    tests/test_cafe_eggs.cpp
    tests/test_news_feed.cpp
    tests/test_launcher_core.cpp
)
target_link_libraries(bw_tests PRIVATE bw_common bw_hook_core bw_launcher_core ws2_32)
add_dependencies(bw_tests UtopiaCityBW_dll UtopiaCityBW_exe)
bw_configure_target(bw_tests)

enable_testing()
add_test(NAME bw_tests COMMAND bw_tests)
