# Utopia City: Basov Works

A modern launcher, Windows 10/11 compatibility layer, stability patch, and optional quality-of-life enhancement suite for *Utopia City* (Parallax Arts Studio, 2005).

## Scope

This project works strictly on top of an existing installation of *Utopia City* using a custom launcher, a C++ runtime hook DLL, and a non-destructive script/data overlay. It is **not** a source-code recompilation, decompilation, or standalone engine reimplementation.

*Utopia City: Basov Works* targets the Steam release (AppID `3341440`) as well as English and Russian retail editions, applying clean runtime hooks without modifying or overwriting original game files on disk.

Planned focus areas:

- **Modern launcher:** clean configuration and launch management on modern Windows systems.
- **Windows 10/11 compatibility:** fixing video settings crashes, resolution switching issues, and borderless windowed presentation.
- **Engine stability:** diagnosing and fixing startup, QuickSave, and exit runtime crashes.
- **Display and input improvements:** automatic widescreen FOV scaling, raw mouse input, and configurable frame rate capping.
- **Optional Basov Works enhancements:** toggleable quality-of-life and gameplay softlock fixes.

## Legal Notice

You must own a legal copy of *Utopia City* to use this project. This repository contains only original source code and documentation. No original game binaries, engine DLLs, game data, or third-party patch files are distributed here.

## License

- **Project code and documentation:** Copyright (C) 2026 Alexander Basov (Basov Works). Licensed under the [GNU General Public License v3.0 (GPLv3)](LICENSE).
- **Third-party libraries:** vendored components under `third_party/` remain under their original permissive licenses:
  - **MinHook** (`third_party/minhook/`): [BSD 2-Clause License](third_party/minhook/LICENSE.txt) (Tsuda Kageyu; HDE32/HDE64 by Vyacheslav Patkov).
  - **Dear ImGui** (`third_party/imgui/`): [MIT License](third_party/imgui/LICENSE.txt) (Omar Cornut).
- **Commercial licensing:** if you want to use this project in a commercial release (for example, an official re-release or paid distribution) under terms other than GNU GPLv3, contact [alexander@basov.link](mailto:alexander@basov.link) for a separate commercial license.
- **Contributions (Pull Requests):** by submitting a pull request to this repository, you agree that your contribution is licensed under GNU GPLv3 and grant the repository owner a perpetual, non-exclusive right and license to use, modify, and distribute your contribution, including for commercial purposes and under separate license terms.
