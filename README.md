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

This project is licensed under the [MIT License](LICENSE).
