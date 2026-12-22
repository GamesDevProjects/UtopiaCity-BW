#include "common/bw_logger.h"

#include <windows.h>

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <mutex>
#include <string>
#include <vector>

namespace bw {

namespace {

std::mutex g_log_mutex;
std::FILE* g_log_file = nullptr;

const char* LevelToString(LogLevel level) {
    switch (level) {
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info:  return "INFO ";
        case LogLevel::Warn:  return "WARN ";
        case LogLevel::Error: return "ERROR";
    }
    return "INFO ";
}

void WriteLineLocked(LogLevel level, std::string_view tag, std::string_view message) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    const DWORD tid = GetCurrentThreadId();

    char prefix[64]{};
    const int written = std::snprintf(
        prefix,
        sizeof(prefix),
        "%04u-%02u-%02u %02u:%02u:%02u.%03u [%5lu] [%s] ",
        static_cast<unsigned>(st.wYear),
        static_cast<unsigned>(st.wMonth),
        static_cast<unsigned>(st.wDay),
        static_cast<unsigned>(st.wHour),
        static_cast<unsigned>(st.wMinute),
        static_cast<unsigned>(st.wSecond),
        static_cast<unsigned>(st.wMilliseconds),
        static_cast<unsigned long>(tid),
        LevelToString(level));

    const size_t prefix_len = (written > 0)
                                  ? std::min<size_t>(static_cast<size_t>(written), sizeof(prefix) - 1)
                                  : 0;

    if (g_log_file != nullptr) {
        if (prefix_len > 0) {
            std::fwrite(prefix, 1, prefix_len, g_log_file);
        }
        std::fputc('[', g_log_file);
        if (!tag.empty()) {
            std::fwrite(tag.data(), 1, tag.size(), g_log_file);
        }
        std::fwrite("] ", 1, 2, g_log_file);
        if (!message.empty()) {
            std::fwrite(message.data(), 1, message.size(), g_log_file);
        }
        std::fputc('\n', g_log_file);
        std::fflush(g_log_file);
    }

#ifdef _DEBUG
    std::string dbg;
    dbg.reserve(prefix_len + tag.size() + message.size() + 4);
    if (prefix_len > 0) {
        dbg.append(prefix, prefix_len);
    }
    dbg.push_back('[');
    if (!tag.empty()) {
        dbg.append(tag.data(), tag.size());
    }
    dbg.append("] ");
    if (!message.empty()) {
        dbg.append(message.data(), message.size());
    }
    dbg.push_back('\n');
    OutputDebugStringA(dbg.c_str());
#endif
}

} // namespace

bool Logger::Init(const std::filesystem::path& log_path, bool truncate) {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    if (g_log_file != nullptr) {
        std::fclose(g_log_file);
        g_log_file = nullptr;
    }

    std::error_code ec;
    if (log_path.has_parent_path()) {
        std::filesystem::create_directories(log_path.parent_path(), ec);
        if (ec) {
            return false;
        }
    }

    const wchar_t* mode = truncate ? L"wb" : L"ab";
    g_log_file = _wfopen(log_path.c_str(), mode);
    return g_log_file != nullptr;
}

void Logger::Shutdown() {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    if (g_log_file != nullptr) {
        std::fflush(g_log_file);
        std::fclose(g_log_file);
        g_log_file = nullptr;
    }
}

bool Logger::IsInitialized() {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    return g_log_file != nullptr;
}

void Logger::Log(LogLevel level, std::string_view tag, std::string_view message) {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    WriteLineLocked(level, tag, message);
}

void Logger::Logf(LogLevel level, const char* tag, const char* fmt, ...) {
    if (fmt == nullptr) {
        return;
    }

    va_list args;
    va_start(args, fmt);
    va_list args_copy;
    va_copy(args_copy, args);
    const int needed = std::vsnprintf(nullptr, 0, fmt, args);
    va_end(args);

    if (needed < 0) {
        va_end(args_copy);
        return;
    }

    std::vector<char> buf(static_cast<size_t>(needed) + 1);
    std::vsnprintf(buf.data(), buf.size(), fmt, args_copy);
    va_end(args_copy);

    std::lock_guard<std::mutex> lock(g_log_mutex);
    WriteLineLocked(level, tag ? std::string_view(tag) : std::string_view("bw"),
                    std::string_view(buf.data(), static_cast<size_t>(needed)));
}

} // namespace bw
