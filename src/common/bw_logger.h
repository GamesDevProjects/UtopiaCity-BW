#pragma once

#include <filesystem>
#include <string_view>

namespace bw {

enum class LogLevel {
    Debug,
    Info,
    Warn,
    Error
};

class Logger {
public:
    // Opens the log file (creates parent directories if needed).
    static bool Init(const std::filesystem::path& log_path, bool truncate = true);

    // Flushes and closes the log file.
    static void Shutdown();

    static bool IsInitialized();

    static void Log(LogLevel level, std::string_view tag, std::string_view message);
    static void Logf(LogLevel level, const char* tag, const char* fmt, ...);
};

} // namespace bw
