#include "launcher/news_feed.h"

#include "common/bw_logger.h"

#include <windows.h>
#include <shellapi.h>
#include <winhttp.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <limits>
#include <map>
#include <sstream>
#include <unordered_map>
#include <utility>
#include <variant>

namespace bw {

namespace {

constexpr int kMaxJsonDepth = 32;
constexpr size_t kMaxUrlLength = 2048;

std::string_view TrimAscii(std::string_view sv) {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
        sv.remove_suffix(1);
    }
    return sv;
}

std::string ToLowerAscii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

std::string SanitizeSingleLineText(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (char ch : text) {
        const unsigned char u = static_cast<unsigned char>(ch);
        if (u == '\r' || u == '\n' || u == '\t') {
            out.push_back(' ');
        } else if (u < 0x20 || u == 0x7F) {
            continue;
        } else {
            out.push_back(ch);
        }
    }
    const std::string_view trimmed = TrimAscii(out);
    return std::string(trimmed);
}

std::wstring Utf8ToWide(std::string_view utf8) {
    if (utf8.empty()) {
        return {};
    }
    const int needed = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        utf8.data(),
        static_cast<int>(utf8.size()),
        nullptr,
        0);
    if (needed <= 0) {
        return {};
    }
    std::wstring wide(static_cast<size_t>(needed), L'\0');
    const int written = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        utf8.data(),
        static_cast<int>(utf8.size()),
        wide.data(),
        needed);
    if (written <= 0) {
        return {};
    }
    return wide;
}

std::string WideToUtf8(std::wstring_view wide) {
    if (wide.empty()) {
        return {};
    }
    const int needed = WideCharToMultiByte(
        CP_UTF8,
        0,
        wide.data(),
        static_cast<int>(wide.size()),
        nullptr,
        0,
        nullptr,
        nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string utf8(static_cast<size_t>(needed), '\0');
    const int written = WideCharToMultiByte(
        CP_UTF8,
        0,
        wide.data(),
        static_cast<int>(wide.size()),
        utf8.data(),
        needed,
        nullptr,
        nullptr);
    if (written <= 0) {
        return {};
    }
    return utf8;
}

bool IsLeapYear(int year) {
    return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
}

int DaysInMonth(int year, int month) {
    static constexpr int kDays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (month < 1 || month > 12) {
        return 0;
    }
    if (month == 2 && IsLeapYear(year)) {
        return 29;
    }
    return kDays[month - 1];
}

// ---------------------------------------------------------------------------
// Minimal RFC 8259 JSON parser & serializer (zero external dependencies)
// ---------------------------------------------------------------------------

struct JsonValue;
using JsonArray = std::vector<JsonValue>;
using JsonObject = std::vector<std::pair<std::string, JsonValue>>;

struct JsonValue {
    std::variant<std::nullptr_t, bool, int64_t, double, std::string, JsonArray, JsonObject> data{nullptr};

    bool IsNull() const { return std::holds_alternative<std::nullptr_t>(data); }
    bool IsBool() const { return std::holds_alternative<bool>(data); }
    bool IsInt() const { return std::holds_alternative<int64_t>(data); }
    bool IsString() const { return std::holds_alternative<std::string>(data); }
    bool IsArray() const { return std::holds_alternative<JsonArray>(data); }
    bool IsObject() const { return std::holds_alternative<JsonObject>(data); }

    bool AsBool() const { return std::get<bool>(data); }
    int64_t AsInt() const { return std::get<int64_t>(data); }
    const std::string& AsString() const { return std::get<std::string>(data); }
    const JsonArray& AsArray() const { return std::get<JsonArray>(data); }
    const JsonObject& AsObject() const { return std::get<JsonObject>(data); }

    const JsonValue* Find(std::string_view key) const {
        if (!IsObject()) {
            return nullptr;
        }
        const auto& obj = AsObject();
        // Reverse search so duplicate keys resolve to last occurrence.
        for (auto it = obj.rbegin(); it != obj.rend(); ++it) {
            if (it->first == key) {
                return &it->second;
            }
        }
        return nullptr;
    }
};

void AppendUtf8CodePoint(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0x10FFFF) {
        out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

class JsonParser {
public:
    explicit JsonParser(std::string_view input, size_t max_bytes = kNewsMaxResponseBytes)
        : input_(input), max_bytes_(max_bytes) {
        // Strip UTF-8 BOM if present.
        if (input_.size() >= 3 &&
            static_cast<unsigned char>(input_[0]) == 0xEF &&
            static_cast<unsigned char>(input_[1]) == 0xBB &&
            static_cast<unsigned char>(input_[2]) == 0xBF) {
            input_.remove_prefix(3);
        }
    }

    bool Parse(JsonValue& out) {
        if (input_.size() > max_bytes_) {
            return false;
        }
        SkipWs();
        if (!ParseValue(out, 0)) {
            return false;
        }
        SkipWs();
        return pos_ == input_.size();
    }

private:
    void SkipWs() {
        while (pos_ < input_.size()) {
            const char c = input_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool ParseValue(JsonValue& out, int depth) {
        if (depth > kMaxJsonDepth || pos_ >= input_.size()) {
            return false;
        }
        const char c = input_[pos_];
        if (c == '{') {
            return ParseObject(out, depth + 1);
        }
        if (c == '[') {
            return ParseArray(out, depth + 1);
        }
        if (c == '"') {
            std::string s;
            if (!ParseString(s)) {
                return false;
            }
            out.data = std::move(s);
            return true;
        }
        if (c == 't') {
            return ConsumeLiteral("true") && (out.data = true, true);
        }
        if (c == 'f') {
            return ConsumeLiteral("false") && (out.data = false, true);
        }
        if (c == 'n') {
            return ConsumeLiteral("null") && (out.data = nullptr, true);
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return ParseNumber(out);
        }
        return false;
    }

    bool ConsumeLiteral(std::string_view lit) {
        if (input_.substr(pos_, lit.size()) != lit) {
            return false;
        }
        pos_ += lit.size();
        return true;
    }

    bool ParseHex4(uint32_t& out_val) {
        if (pos_ + 4 > input_.size()) {
            return false;
        }
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = input_[pos_++];
            v <<= 4;
            if (c >= '0' && c <= '9') {
                v |= static_cast<uint32_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                v |= static_cast<uint32_t>(10 + (c - 'a'));
            } else if (c >= 'A' && c <= 'F') {
                v |= static_cast<uint32_t>(10 + (c - 'A'));
            } else {
                return false;
            }
        }
        out_val = v;
        return true;
    }

    bool ParseString(std::string& out) {
        if (pos_ >= input_.size() || input_[pos_] != '"') {
            return false;
        }
        ++pos_;
        out.clear();

        while (pos_ < input_.size()) {
            const unsigned char ch = static_cast<unsigned char>(input_[pos_++]);
            if (ch == '"') {
                return true;
            }
            if (ch < 0x20) {
                return false; // unescaped control character is invalid JSON
            }
            if (ch != '\\') {
                out.push_back(static_cast<char>(ch));
                continue;
            }
            if (pos_ >= input_.size()) {
                return false;
            }
            const char esc = input_[pos_++];
            switch (esc) {
                case '"':  out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/'); break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    uint32_t code = 0;
                    if (!ParseHex4(code)) {
                        return false;
                    }
                    if (code >= 0xD800 && code <= 0xDBFF) {
                        // High surrogate must be followed by low surrogate \uDC00..\uDFFF.
                        if (pos_ + 2 > input_.size() || input_[pos_] != '\\' || input_[pos_ + 1] != 'u') {
                            return false;
                        }
                        pos_ += 2;
                        uint32_t low = 0;
                        if (!ParseHex4(low) || low < 0xDC00 || low > 0xDFFF) {
                            return false;
                        }
                        const uint32_t cp = 0x10000u + (((code - 0xD800u) << 10) | (low - 0xDC00u));
                        AppendUtf8CodePoint(out, cp);
                    } else if (code >= 0xDC00 && code <= 0xDFFF) {
                        return false; // lone low surrogate
                    } else if (code == 0) {
                        return false; // reject embedded NUL
                    } else {
                        AppendUtf8CodePoint(out, code);
                    }
                    break;
                }
                default:
                    return false;
            }
        }
        return false; // unterminated string
    }

    bool ParseNumber(JsonValue& out) {
        const size_t start = pos_;
        if (input_[pos_] == '-') {
            ++pos_;
            if (pos_ >= input_.size()) {
                return false;
            }
        }
        if (input_[pos_] == '0') {
            ++pos_;
            if (pos_ < input_.size() && std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
                return false; // leading zero forbidden by RFC 8259
            }
        } else if (std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
            while (pos_ < input_.size() && std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
                ++pos_;
            }
        } else {
            return false;
        }

        bool is_float = false;
        if (pos_ < input_.size() && input_[pos_] == '.') {
            is_float = true;
            ++pos_;
            if (pos_ >= input_.size() || !std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
                return false;
            }
            while (pos_ < input_.size() && std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
                ++pos_;
            }
        }
        if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < input_.size() && (input_[pos_] == '+' || input_[pos_] == '-')) {
                ++pos_;
            }
            if (pos_ >= input_.size() || !std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
                return false;
            }
            while (pos_ < input_.size() && std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
                ++pos_;
            }
        }

        const std::string_view token = input_.substr(start, pos_ - start);
        if (!is_float) {
            int64_t ival = 0;
            const auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), ival);
            if (ec == std::errc{} && ptr == token.data() + token.size()) {
                out.data = ival;
                return true;
            }
        }

        double dval = 0.0;
        const auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), dval);
        if (ec != std::errc{} || ptr != token.data() + token.size()) {
            return false;
        }
        out.data = dval;
        return true;
    }

    bool ParseArray(JsonValue& out, int depth) {
        ++pos_; // skip '['
        JsonArray arr;
        SkipWs();
        if (pos_ < input_.size() && input_[pos_] == ']') {
            ++pos_;
            out.data = std::move(arr);
            return true;
        }
        while (pos_ < input_.size()) {
            SkipWs();
            JsonValue elem;
            if (!ParseValue(elem, depth)) {
                return false;
            }
            arr.push_back(std::move(elem));
            SkipWs();
            if (pos_ >= input_.size()) {
                return false;
            }
            if (input_[pos_] == ']') {
                ++pos_;
                out.data = std::move(arr);
                return true;
            }
            if (input_[pos_] != ',') {
                return false;
            }
            ++pos_;
        }
        return false;
    }

    bool ParseObject(JsonValue& out, int depth) {
        ++pos_; // skip '{'
        JsonObject obj;
        SkipWs();
        if (pos_ < input_.size() && input_[pos_] == '}') {
            ++pos_;
            out.data = std::move(obj);
            return true;
        }
        while (pos_ < input_.size()) {
            SkipWs();
            std::string key;
            if (!ParseString(key)) {
                return false;
            }
            SkipWs();
            if (pos_ >= input_.size() || input_[pos_] != ':') {
                return false;
            }
            ++pos_;
            SkipWs();
            JsonValue val;
            if (!ParseValue(val, depth)) {
                return false;
            }
            obj.emplace_back(std::move(key), std::move(val));
            SkipWs();
            if (pos_ >= input_.size()) {
                return false;
            }
            if (input_[pos_] == '}') {
                ++pos_;
                out.data = std::move(obj);
                return true;
            }
            if (input_[pos_] != ',') {
                return false;
            }
            ++pos_;
        }
        return false;
    }

    std::string_view input_;
    size_t max_bytes_ = kNewsMaxResponseBytes;
    size_t pos_ = 0;
};

void WriteJsonEscapedString(std::ostringstream& out, std::string_view str) {
    out.put('"');
    for (unsigned char c : str) {
        switch (c) {
            case '"':  out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\b': out << "\\b"; break;
            case '\f': out << "\\f"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8]{};
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out << buf;
                } else {
                    out.put(static_cast<char>(c));
                }
                break;
        }
    }
    out.put('"');
}

std::string ReadOptionalString(const JsonValue& obj, std::string_view key) {
    const JsonValue* v = obj.Find(key);
    if (!v || !v->IsString()) {
        return {};
    }
    return SanitizeSingleLineText(v->AsString());
}

bool ParsePayloadFromObject(const JsonValue& root, FeedPayload& out_payload) {
    if (!root.IsObject()) {
        return false;
    }

    const JsonValue* version_val = root.Find("version");
    const JsonValue* releases_val = root.Find("releases");
    const JsonValue* news_val = root.Find("news");

    if (!version_val && !releases_val && !news_val) {
        return false; // unrelated JSON object
    }

    int version = 1;
    if (version_val) {
        if (!version_val->IsInt() || version_val->AsInt() != 1) {
            return false; // unsupported or malformed schema version
        }
        version = static_cast<int>(version_val->AsInt());
    }

    if (releases_val && !releases_val->IsArray() && !releases_val->IsNull()) {
        return false;
    }
    if (news_val && !news_val->IsArray() && !news_val->IsNull()) {
        return false;
    }

    FeedPayload parsed{};
    parsed.version = version;

    if (releases_val && releases_val->IsArray()) {
        for (const JsonValue& entry : releases_val->AsArray()) {
            if (!entry.IsObject()) {
                continue;
            }
            const JsonValue* url_val = entry.Find("url");
            if (!url_val || !url_val->IsString()) {
                continue;
            }
            const std::string& raw_url = url_val->AsString();
            if (!IsValidHttpsUrl(raw_url)) {
                continue;
            }

            ReleaseItem item{};
            item.id = ReadOptionalString(entry, "id");
            item.title = ReadOptionalString(entry, "title");
            item.subtitle = ReadOptionalString(entry, "subtitle");
            item.url = raw_url;
            item.lang = NormalizeItemLanguage(ReadOptionalString(entry, "lang"));
            item.badge = ReadOptionalString(entry, "badge");

            if (item.id.empty() || item.title.empty()) {
                continue;
            }
            parsed.releases.push_back(std::move(item));
        }
    }

    if (news_val && news_val->IsArray()) {
        for (const JsonValue& entry : news_val->AsArray()) {
            if (!entry.IsObject()) {
                continue;
            }
            const JsonValue* url_val = entry.Find("url");
            if (!url_val || !url_val->IsString()) {
                continue;
            }
            const std::string& raw_url = url_val->AsString();
            if (!IsValidHttpsUrl(raw_url)) {
                continue;
            }

            const std::string date_str = ReadOptionalString(entry, "date");
            CalendarDate parsed_date{};
            if (!ParseIsoDate(date_str, parsed_date)) {
                continue;
            }

            NewsItem item{};
            item.id = ReadOptionalString(entry, "id");
            item.date = date_str;
            item.title = ReadOptionalString(entry, "title");
            item.subtitle = ReadOptionalString(entry, "subtitle");
            item.url = raw_url;
            item.lang = NormalizeItemLanguage(ReadOptionalString(entry, "lang"));
            item.badge = ReadOptionalString(entry, "badge");

            if (item.id.empty() || item.title.empty()) {
                continue;
            }
            parsed.news.push_back(std::move(item));
        }
    }

    out_payload = std::move(parsed);
    return true;
}

template <typename ItemT>
std::vector<ItemT> SelectItemsByLanguage(const std::vector<ItemT>& items,
                                         std::string_view normalized_target_lang) {
    // Keep items whose normalized lang matches exact target language or "all".
    // If both an exact match and an "all" fallback share the same id, prefer the exact match
    // while preserving the position of the first matching entry.
    std::vector<ItemT> selected;
    std::vector<bool> is_exact;
    std::unordered_map<std::string, size_t> id_to_index;

    for (const auto& item : items) {
        const std::string item_lang = NormalizeItemLanguage(item.lang);
        const bool exact_match = (item_lang == normalized_target_lang);
        const bool wildcard_match = (item_lang == "all");
        if (!exact_match && !wildcard_match) {
            continue;
        }

        const auto found = id_to_index.find(item.id);
        if (found == id_to_index.end()) {
            id_to_index.emplace(item.id, selected.size());
            selected.push_back(item);
            is_exact.push_back(exact_match);
        } else if (exact_match && !is_exact[found->second]) {
            selected[found->second] = item;
            is_exact[found->second] = true;
        }
    }

    return selected;
}

bool IsValidHostName(std::string_view host) {
    if (host.empty() || host.size() > 253) {
        return false;
    }
    if (host.front() == '.' || host.back() == '.' || host.front() == '-' || host.back() == '-') {
        return false;
    }

    bool has_dot = false;
    size_t label_len = 0;
    char prev = '\0';

    for (char c : host) {
        if (c == '.') {
            if (label_len == 0 || prev == '-') {
                return false;
            }
            has_dot = true;
            label_len = 0;
        } else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '-') {
            if (label_len == 0 && c == '-') {
                return false;
            }
            ++label_len;
            if (label_len > 63) {
                return false;
            }
        } else {
            return false;
        }
        prev = c;
    }

    return has_dot && label_len > 0 && prev != '-';
}

// ---------------------------------------------------------------------------
// Async WinHTTP context (single-owner handles, safe HANDLE_CLOSING lifetime)
// ---------------------------------------------------------------------------

struct AsyncWinHttpContext {
    std::mutex mutex;
    HINTERNET request_handle = nullptr;
    HANDLE step_event = nullptr;

    DWORD last_status = 0;
    DWORD bytes_available = 0;
    DWORD bytes_read = 0;
    DWORD error_code = 0;
    bool has_error = false;

    std::vector<char> read_buf;
    std::atomic<int> ref_count{1};

    AsyncWinHttpContext() : read_buf(8192) {}

    void AddRef() {
        ref_count.fetch_add(1, std::memory_order_relaxed);
    }

    void Release() {
        if (ref_count.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            if (step_event) {
                CloseHandle(step_event);
            }
            delete this;
        }
    }
};

void CALLBACK WinHttpAsyncStatusCallback(HINTERNET hInternet,
                                         DWORD_PTR dwContext,
                                         DWORD dwInternetStatus,
                                         LPVOID lpvStatusInformation,
                                         DWORD dwStatusInformationLength) {
    auto* ctx = reinterpret_cast<AsyncWinHttpContext*>(dwContext);
    if (!ctx) {
        return;
    }

    if (dwInternetStatus == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) {
        if (hInternet != ctx->request_handle) {
            return;
        }
        // Release WinHTTP's reference to ctx and ctx->read_buf once all async I/O has drained.
        ctx->Release();
        return;
    }

    if (hInternet != ctx->request_handle) {
        return;
    }

    HANDLE step_ev = nullptr;
    {
        std::lock_guard<std::mutex> lock(ctx->mutex);
        switch (dwInternetStatus) {
            case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
            case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
                ctx->last_status = dwInternetStatus;
                step_ev = ctx->step_event;
                break;
            case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE:
                ctx->last_status = dwInternetStatus;
                if (lpvStatusInformation && dwStatusInformationLength >= sizeof(DWORD)) {
                    ctx->bytes_available = *static_cast<const DWORD*>(lpvStatusInformation);
                } else {
                    ctx->bytes_available = 0;
                }
                step_ev = ctx->step_event;
                break;
            case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
                ctx->last_status = dwInternetStatus;
                ctx->bytes_read = dwStatusInformationLength;
                step_ev = ctx->step_event;
                break;
            case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
                ctx->last_status = dwInternetStatus;
                ctx->has_error = true;
                if (lpvStatusInformation && dwStatusInformationLength >= sizeof(WINHTTP_ASYNC_RESULT)) {
                    const auto* async_res = static_cast<const WINHTTP_ASYNC_RESULT*>(lpvStatusInformation);
                    ctx->error_code = async_res->dwError;
                }
                step_ev = ctx->step_event;
                break;
            default:
                break;
        }
    }
    if (step_ev) {
        SetEvent(step_ev);
    }
}

DWORD RemainingTimeoutMs(std::chrono::steady_clock::time_point deadline) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
        return 0;
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    if (ms <= 0) {
        return 0;
    }
    return static_cast<DWORD>(std::min<int64_t>(ms, 60000LL));
}

} // namespace

// ---------------------------------------------------------------------------
// Public pure functions
// ---------------------------------------------------------------------------

bool IsValidHttpsUrl(std::string_view url) {
    constexpr std::string_view kScheme = "https://";
    if (url.size() <= kScheme.size() || url.size() > kMaxUrlLength) {
        return false;
    }
    if (url.substr(0, kScheme.size()) != kScheme) {
        return false;
    }

    // Reject whitespace, control characters, backslashes, and unsafe shell characters anywhere.
    for (char ch : url) {
        const unsigned char u = static_cast<unsigned char>(ch);
        if (u <= 0x20 || u >= 0x7F) {
            return false;
        }
        if (ch == '\\' || ch == '"' || ch == '<' || ch == '>' || ch == '`') {
            return false;
        }
    }

    const std::string_view rest = url.substr(kScheme.size());
    size_t auth_end = rest.find_first_of("/?#");
    if (auth_end == std::string_view::npos) {
        auth_end = rest.size();
    }
    const std::string_view authority = rest.substr(0, auth_end);
    if (authority.empty()) {
        return false;
    }
    // Reject userinfo (user:pass@host) to prevent deceptive authority URLs.
    if (authority.find('@') != std::string_view::npos) {
        return false;
    }

    std::string_view host = authority;
    const size_t colon = authority.find(':');
    if (colon != std::string_view::npos) {
        // Reject multiple colons (e.g. IPv6 literals or malformed ports).
        if (authority.find(':', colon + 1) != std::string_view::npos) {
            return false;
        }
        host = authority.substr(0, colon);
        const std::string_view port_sv = authority.substr(colon + 1);
        if (port_sv.empty() || port_sv.size() > 5) {
            return false;
        }
        int port = 0;
        for (char c : port_sv) {
            if (c < '0' || c > '9') {
                return false;
            }
            port = port * 10 + (c - '0');
        }
        if (port < 1 || port > 65535) {
            return false;
        }
    }

    return IsValidHostName(host);
}

std::string NormalizeTargetLanguage(std::string_view lang) {
    const std::string lower = ToLowerAscii(TrimAscii(lang));
    if (lower == "ru" || lower.starts_with("ru-") || lower.starts_with("ru_")) {
        return "ru";
    }
    if (lower == "en" || lower.starts_with("en-") || lower.starts_with("en_")) {
        return "en";
    }
    return "en";
}

std::string NormalizeItemLanguage(std::string_view lang) {
    const std::string lower = ToLowerAscii(TrimAscii(lang));
    if (lower.empty() || lower == "all" || lower == "*") {
        return "all";
    }
    if (lower == "ru" || lower.starts_with("ru-") || lower.starts_with("ru_")) {
        return "ru";
    }
    if (lower == "en" || lower.starts_with("en-") || lower.starts_with("en_")) {
        return "en";
    }
    return lower;
}

bool ParseIsoDate(std::string_view text, CalendarDate& out) {
    if (text.size() != 10 || text[4] != '-' || text[7] != '-') {
        return false;
    }
    auto parse_digits = [&](size_t offset, size_t count, int& value) -> bool {
        int acc = 0;
        for (size_t i = 0; i < count; ++i) {
            const char c = text[offset + i];
            if (c < '0' || c > '9') {
                return false;
            }
            acc = acc * 10 + (c - '0');
        }
        value = acc;
        return true;
    };

    int year = 0;
    int month = 0;
    int day = 0;
    if (!parse_digits(0, 4, year) || !parse_digits(5, 2, month) || !parse_digits(8, 2, day)) {
        return false;
    }
    if (year < 1970 || year > 9999 || month < 1 || month > 12) {
        return false;
    }
    const int dim = DaysInMonth(year, month);
    if (day < 1 || day > dim) {
        return false;
    }

    out = CalendarDate{year, month, day};
    return true;
}

int64_t DaysFromCivil(const CalendarDate& date) {
    // Howard Hinnant's exact Gregorian civil-to-days algorithm (days since 1970-01-01).
    int64_t y = static_cast<int64_t>(date.year);
    const unsigned m = static_cast<unsigned>(date.month);
    const unsigned d = static_cast<unsigned>(date.day);
    y -= (m <= 2) ? 1 : 0;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153u * (m + (m > 2 ? static_cast<unsigned>(-3) : 9u)) + 2u) / 5u + d - 1u;
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097LL + static_cast<int64_t>(doe) - 719468LL;
}

CalendarDate CivilFromUnixSeconds(int64_t unix_seconds) {
    int64_t z = unix_seconds / 86400LL;
    if (unix_seconds < 0 && (unix_seconds % 86400LL) != 0) {
        --z;
    }
    z += 719468LL;
    const int64_t era = (z >= 0 ? z : z - 146096LL) / 146097LL;
    const unsigned doe = static_cast<unsigned>(z - era * 146097LL);
    const unsigned yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    int64_t y = static_cast<int64_t>(yoe) + era * 400LL;
    const unsigned doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    const unsigned mp = (5u * doy + 2u) / 153u;
    const unsigned d = doy - (153u * mp + 2u) / 5u + 1u;
    const unsigned m = mp + (mp < 10u ? 3u : static_cast<unsigned>(-9));
    y += (m <= 2u) ? 1 : 0;
    return CalendarDate{static_cast<int>(y), static_cast<int>(m), static_cast<int>(d)};
}

bool IsNewsDateWithinWindow(const CalendarDate& item_date,
                            const CalendarDate& today,
                            int max_age_days) {
    if (max_age_days < 0) {
        return false;
    }
    const int64_t item_days = DaysFromCivil(item_date);
    const int64_t today_days = DaysFromCivil(today);
    return item_days >= (today_days - static_cast<int64_t>(max_age_days));
}

int64_t CurrentUnixSeconds() {
    const auto now = std::chrono::system_clock::now();
    return std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
}

std::string SanitizeHttpHeaderValue(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (char ch : value) {
        const unsigned char u = static_cast<unsigned char>(ch);
        if (u < 0x20 || u == 0x7F) {
            continue;
        }
        out.push_back(ch);
    }
    const std::string_view trimmed = TrimAscii(out);
    if (trimmed.size() > 256) {
        return std::string(trimmed.substr(0, 256));
    }
    return std::string(trimmed);
}

bool ParseFeedPayloadJson(std::string_view json_text, FeedPayload& out_payload) {
    JsonParser parser(json_text);
    JsonValue root;
    if (!parser.Parse(root)) {
        return false;
    }
    return ParsePayloadFromObject(root, out_payload);
}

std::string SerializeNewsCacheJson(const NewsCache& cache) {
    std::ostringstream out;
    out << "{\n";
    out << "  \"cache_version\": " << cache.cache_version << ",\n";
    out << "  \"etag\": ";
    WriteJsonEscapedString(out, SanitizeHttpHeaderValue(cache.etag));
    out << ",\n";
    out << "  \"last_success_unix\": " << cache.last_success_unix << ",\n";
    out << "  \"last_attempt_unix\": " << cache.last_attempt_unix << ",\n";
    out << "  \"last_fetch_empty_or_failed\": " << (cache.last_fetch_empty_or_failed ? "true" : "false") << ",\n";
    out << "  \"payload\": {\n";
    out << "    \"version\": " << cache.payload.version << ",\n";

    out << "    \"releases\": [";
    if (!cache.payload.releases.empty()) {
        out << "\n";
        for (size_t i = 0; i < cache.payload.releases.size(); ++i) {
            const auto& r = cache.payload.releases[i];
            out << "      {\n";
            out << "        \"id\": "; WriteJsonEscapedString(out, r.id); out << ",\n";
            out << "        \"lang\": "; WriteJsonEscapedString(out, NormalizeItemLanguage(r.lang)); out << ",\n";
            out << "        \"title\": "; WriteJsonEscapedString(out, r.title); out << ",\n";
            out << "        \"subtitle\": "; WriteJsonEscapedString(out, r.subtitle); out << ",\n";
            out << "        \"badge\": "; WriteJsonEscapedString(out, r.badge); out << ",\n";
            out << "        \"url\": "; WriteJsonEscapedString(out, r.url); out << "\n";
            out << "      }" << (i + 1 < cache.payload.releases.size() ? "," : "") << "\n";
        }
        out << "    ";
    }
    out << "],\n";

    out << "    \"news\": [";
    if (!cache.payload.news.empty()) {
        out << "\n";
        for (size_t i = 0; i < cache.payload.news.size(); ++i) {
            const auto& n = cache.payload.news[i];
            out << "      {\n";
            out << "        \"id\": "; WriteJsonEscapedString(out, n.id); out << ",\n";
            out << "        \"date\": "; WriteJsonEscapedString(out, n.date); out << ",\n";
            out << "        \"lang\": "; WriteJsonEscapedString(out, NormalizeItemLanguage(n.lang)); out << ",\n";
            out << "        \"title\": "; WriteJsonEscapedString(out, n.title); out << ",\n";
            out << "        \"subtitle\": "; WriteJsonEscapedString(out, n.subtitle); out << ",\n";
            out << "        \"badge\": "; WriteJsonEscapedString(out, n.badge); out << ",\n";
            out << "        \"url\": "; WriteJsonEscapedString(out, n.url); out << "\n";
            out << "      }" << (i + 1 < cache.payload.news.size() ? "," : "") << "\n";
        }
        out << "    ";
    }
    out << "]\n";

    out << "  }\n";
    out << "}\n";
    return out.str();
}

bool ParseNewsCacheJson(std::string_view json_text, NewsCache& out_cache) {
    JsonParser parser(json_text, kNewsMaxCacheFileBytes);
    JsonValue root;
    if (!parser.Parse(root) || !root.IsObject()) {
        return false;
    }

    const JsonValue* ver = root.Find("cache_version");
    if (!ver || !ver->IsInt() || ver->AsInt() != 1) {
        return false;
    }

    NewsCache parsed{};
    parsed.cache_version = 1;

    if (const JsonValue* etag = root.Find("etag"); etag && etag->IsString()) {
        parsed.etag = SanitizeHttpHeaderValue(etag->AsString());
    }
    if (const JsonValue* ls = root.Find("last_success_unix"); ls && ls->IsInt() && ls->AsInt() >= 0) {
        parsed.last_success_unix = ls->AsInt();
    }
    if (const JsonValue* la = root.Find("last_attempt_unix"); la && la->IsInt() && la->AsInt() >= 0) {
        parsed.last_attempt_unix = la->AsInt();
    }
    if (const JsonValue* fail = root.Find("last_fetch_empty_or_failed"); fail && fail->IsBool()) {
        parsed.last_fetch_empty_or_failed = fail->AsBool();
    }

    const JsonValue* payload_val = root.Find("payload");
    if (payload_val) {
        if (!ParsePayloadFromObject(*payload_val, parsed.payload)) {
            return false;
        }
    }

    out_cache = std::move(parsed);
    return true;
}

NewsCache LoadNewsCache(const std::filesystem::path& path) {
    if (path.empty()) {
        return NewsCache{};
    }
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        return NewsCache{};
    }

    std::error_code ec;
    const auto file_size = std::filesystem::file_size(path, ec);
    if (!ec && file_size > kNewsMaxCacheFileBytes) {
        if (Logger::IsInitialized()) {
            Logger::Log(LogLevel::Warn, "news", "Ignoring oversized news_cache.json");
        }
        return NewsCache{};
    }

    std::string content;
    if (!ec && file_size > 0) {
        content.reserve(static_cast<size_t>(file_size));
    }

    char chunk[8192];
    while (in.good()) {
        in.read(chunk, sizeof(chunk));
        const std::streamsize got = in.gcount();
        if (got <= 0) {
            break;
        }
        if (content.size() + static_cast<size_t>(got) > kNewsMaxCacheFileBytes) {
            if (Logger::IsInitialized()) {
                Logger::Log(LogLevel::Warn, "news", "Ignoring oversized news_cache.json");
            }
            return NewsCache{};
        }
        content.append(chunk, static_cast<size_t>(got));
    }

    NewsCache cache{};
    if (!ParseNewsCacheJson(content, cache)) {
        if (Logger::IsInitialized()) {
            Logger::Log(LogLevel::Warn, "news", "Ignoring malformed news_cache.json");
        }
        return NewsCache{};
    }
    return cache;
}

bool SaveNewsCache(const std::filesystem::path& path, const NewsCache& cache) {
    if (path.empty()) {
        return false;
    }

    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec) {
            return false;
        }
    }

    static std::atomic<uint64_t> g_tmp_seq{0};
    const uint64_t seq = g_tmp_seq.fetch_add(1, std::memory_order_relaxed);
    const DWORD pid = GetCurrentProcessId();
    const DWORD tid = GetCurrentThreadId();

    const std::string content = SerializeNewsCacheJson(cache);
    const std::filesystem::path tmp_path =
        path.wstring() + L"." + std::to_wstring(pid) + L"." + std::to_wstring(tid) +
        L"." + std::to_wstring(seq) + L".tmp";

    {
        std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
            return false;
        }
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        out.flush();
        if (!out.good()) {
            out.close();
            std::error_code rm_ec;
            std::filesystem::remove(tmp_path, rm_ec);
            return false;
        }
    }

    if (!MoveFileExW(tmp_path.c_str(), path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::error_code rm_ec;
        std::filesystem::remove(tmp_path, rm_ec);
        return false;
    }
    return true;
}

FilteredFeed FilterFeedForDisplay(const FeedPayload& payload,
                                  std::string_view target_lang,
                                  const CalendarDate& today,
                                  int max_age_days) {
    const std::string norm_lang = NormalizeTargetLanguage(target_lang);

    // Defensive re-validation on read in case a payload was constructed directly in memory.
    std::vector<ReleaseItem> valid_releases;
    valid_releases.reserve(payload.releases.size());
    for (const auto& r : payload.releases) {
        if (!r.id.empty() && !r.title.empty() && IsValidHttpsUrl(r.url)) {
            valid_releases.push_back(r);
        }
    }

    std::vector<NewsItem> valid_recent_news;
    valid_recent_news.reserve(payload.news.size());
    for (const auto& n : payload.news) {
        CalendarDate item_date{};
        if (!n.id.empty() && !n.title.empty() && IsValidHttpsUrl(n.url) &&
            ParseIsoDate(n.date, item_date) &&
            IsNewsDateWithinWindow(item_date, today, max_age_days)) {
            valid_recent_news.push_back(n);
        }
    }

    FilteredFeed result{};
    result.releases = SelectItemsByLanguage(valid_releases, norm_lang);
    result.news = SelectItemsByLanguage(valid_recent_news, norm_lang);

    // Sort news newest-first while preserving original feed order on equal dates.
    std::stable_sort(result.news.begin(), result.news.end(),
                     [](const NewsItem& a, const NewsItem& b) {
                         return a.date > b.date;
                     });

    return result;
}

bool ShouldFetchFeed(const NewsCache& cache,
                     int64_t now_unix,
                     bool force_refresh,
                     int64_t cache_ttl_seconds,
                     int64_t backoff_seconds) {
    if (force_refresh) {
        return true;
    }

    if (cache.last_fetch_empty_or_failed) {
        if (cache.last_attempt_unix <= 0 || now_unix < cache.last_attempt_unix) {
            return true;
        }
        return (now_unix - cache.last_attempt_unix) >= backoff_seconds;
    }

    if (cache.payload.IsEmpty() || cache.last_success_unix <= 0) {
        if (cache.last_attempt_unix <= 0 || now_unix < cache.last_attempt_unix) {
            return true;
        }
        return (now_unix - cache.last_attempt_unix) >= backoff_seconds;
    }

    if (now_unix < cache.last_success_unix) {
        return true;
    }
    return (now_unix - cache.last_success_unix) >= cache_ttl_seconds;
}

std::string SelectIfNoneMatchHeader(const NewsCache& cache) {
    if (cache.payload.IsEmpty() || cache.etag.empty()) {
        return {};
    }
    return SanitizeHttpHeaderValue(cache.etag);
}

bool ApplyFetchResult(NewsCache& cache, const HttpFetchResult& result, int64_t now_unix) {
    if (result.outcome == HttpFetchOutcome::Cancelled) {
        return false;
    }

    cache.last_attempt_unix = now_unix;

    if (result.outcome == HttpFetchOutcome::NotModified) {
        if (!cache.payload.IsEmpty()) {
            cache.last_success_unix = now_unix;
            cache.last_fetch_empty_or_failed = false;
            const std::string clean_etag = SanitizeHttpHeaderValue(result.etag);
            if (!clean_etag.empty()) {
                cache.etag = clean_etag;
            }
        } else {
            cache.last_fetch_empty_or_failed = true;
            cache.etag.clear();
        }
        return true;
    }

    if (result.outcome == HttpFetchOutcome::Ok) {
        FeedPayload parsed{};
        if (!ParseFeedPayloadJson(result.body, parsed)) {
            // Malformed payload: preserve any previously valid cached payload and back off 24h.
            cache.last_fetch_empty_or_failed = true;
            return true;
        }

        if (parsed.IsEmpty()) {
            // Valid empty payload: clear items and back off 24h so future launches pick up updates.
            cache.payload = FeedPayload{};
            cache.etag.clear();
            cache.last_success_unix = 0;
            cache.last_fetch_empty_or_failed = true;
            return true;
        }

        cache.payload = std::move(parsed);
        cache.etag = SanitizeHttpHeaderValue(result.etag);
        cache.last_success_unix = now_unix;
        cache.last_fetch_empty_or_failed = false;
        return true;
    }

    // HttpFetchOutcome::Failed: preserve any existing valid payload and back off 24h.
    cache.last_fetch_empty_or_failed = true;
    return true;
}

bool OpenValidatedNewsUrl(std::string_view url) {
    if (!IsValidHttpsUrl(url)) {
        return false;
    }
    const std::wstring wide_url = Utf8ToWide(url);
    if (wide_url.empty()) {
        return false;
    }
    const HINSTANCE result = ShellExecuteW(nullptr, L"open", wide_url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    return reinterpret_cast<INT_PTR>(result) > 32;
}

// ---------------------------------------------------------------------------
// NewsFeedClient (lazy async WinHTTP worker)
// ---------------------------------------------------------------------------

NewsFeedClient::NewsFeedClient(NewsFeedConfig config,
                               FetchFn custom_fetcher,
                               ClockFn clock_fn)
    : config_(std::move(config)),
      custom_fetcher_(std::move(custom_fetcher)),
      clock_fn_(std::move(clock_fn)) {
    config_.language = NormalizeTargetLanguage(config_.language);
    if (config_.timeout_ms == 0) {
        config_.timeout_ms = kNewsHttpTimeoutMs;
    }

    cancel_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    if (!config_.cache_path.empty()) {
        cache_ = LoadNewsCache(config_.cache_path);
    }

    const CalendarDate today = CivilFromUnixSeconds(NowUnix());
    const FilteredFeed filtered = FilterFeedForDisplay(
        cache_.payload, config_.language, today, config_.max_news_age_days);
    if (filtered.HasContent()) {
        state_ = FeedFetchState::Ready;
    } else if (cache_.last_attempt_unix > 0 || cache_.last_fetch_empty_or_failed) {
        state_ = FeedFetchState::OfflineOrEmpty;
    } else {
        state_ = FeedFetchState::Idle;
    }
}

NewsFeedClient::~NewsFeedClient() {
    Shutdown();
    if (cancel_event_) {
        CloseHandle(static_cast<HANDLE>(cancel_event_));
        cancel_event_ = nullptr;
    }
}

void NewsFeedClient::NotifyFirstFrameRendered() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (first_frame_notified_ || shutdown_requested_) {
            return;
        }
        first_frame_notified_ = true;
    }
    StartFetchAsync(/*force_refresh=*/false);
}

bool NewsFeedClient::RequestManualRefresh() {
    return StartFetchAsync(/*force_refresh=*/true);
}

NewsFeedSnapshot NewsFeedClient::GetSnapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    const CalendarDate today = CivilFromUnixSeconds(NowUnix());
    if (!cached_filter_valid_ || cached_filter_date_ != today || cached_filter_revision_ != revision_) {
        cached_filtered_ = FilterFeedForDisplay(
            cache_.payload, config_.language, today, config_.max_news_age_days);
        cached_filter_date_ = today;
        cached_filter_revision_ = revision_;
        cached_filter_valid_ = true;
    }

    NewsFeedSnapshot snap{};
    snap.feed = cached_filtered_;
    snap.is_fetching = is_fetching_;
    snap.revision = revision_;

    if (is_fetching_) {
        snap.state = FeedFetchState::Fetching;
    } else if (snap.feed.HasContent()) {
        snap.state = FeedFetchState::Ready;
    } else if (cache_.last_attempt_unix > 0 || cache_.last_fetch_empty_or_failed) {
        snap.state = FeedFetchState::OfflineOrEmpty;
    } else {
        snap.state = FeedFetchState::Idle;
    }
    return snap;
}

bool NewsFeedClient::IsFetching() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return is_fetching_;
}

void NewsFeedClient::WaitForIdle() {
    std::unique_lock<std::mutex> lock(mutex_);
    idle_cv_.wait(lock, [this]() { return !is_fetching_; });
}

void NewsFeedClient::Shutdown() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        shutdown_requested_ = true;
        cancel_flag_.store(true, std::memory_order_release);
    }

    if (cancel_event_) {
        SetEvent(static_cast<HANDLE>(cancel_event_));
    }

    std::thread worker_to_join;
    {
        std::unique_lock<std::mutex> lock(mutex_);
        idle_cv_.wait(lock, [this]() { return !is_fetching_; });
        worker_to_join = std::move(worker_);
    }

    if (worker_to_join.joinable()) {
        worker_to_join.join();
    }
}

bool NewsFeedClient::StartFetchAsync(bool force_refresh) {
    std::string url;
    std::string if_none_match;
    uint32_t timeout_ms = kNewsHttpTimeoutMs;
    std::thread prev_worker;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (shutdown_requested_ || is_fetching_) {
            return false;
        }
        const int64_t now = NowUnix();
        if (!ShouldFetchFeed(cache_, now, force_refresh,
                             config_.cache_ttl_seconds, config_.backoff_seconds)) {
            return false;
        }
        url = config_.url;
        if_none_match = SelectIfNoneMatchHeader(cache_);
        timeout_ms = config_.timeout_ms;
        is_fetching_ = true;
        state_ = FeedFetchState::Fetching;
        prev_worker = std::move(worker_);
    }

    if (prev_worker.joinable()) {
        prev_worker.join();
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (shutdown_requested_) {
            is_fetching_ = false;
            idle_cv_.notify_all();
            return false;
        }
        try {
            worker_ = std::thread(&NewsFeedClient::WorkerMain,
                                  this,
                                  std::move(url),
                                  std::move(if_none_match),
                                  timeout_ms);
        } catch (...) {
            is_fetching_ = false;
            idle_cv_.notify_all();
            return false;
        }
    }
    return true;
}

void NewsFeedClient::WorkerMain(std::string url,
                                std::string if_none_match,
                                uint32_t timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    HttpFetchResult result{};
    if (!cancel_flag_.load(std::memory_order_acquire)) {
        if (custom_fetcher_) {
            result = custom_fetcher_(url, if_none_match, timeout_ms, cancel_flag_);
        } else {
            result = FetchViaWinHttp(url, if_none_match, timeout_ms);
        }
    } else {
        result.outcome = HttpFetchOutcome::Cancelled;
    }

    // Enforce hard total wall-clock timeout across all fetch stages (rejecting late 200/304).
    if ((result.outcome == HttpFetchOutcome::Ok || result.outcome == HttpFetchOutcome::NotModified) &&
        std::chrono::steady_clock::now() >= deadline) {
        result.outcome = HttpFetchOutcome::Failed;
        result.body.clear();
    }

    bool should_save = false;
    NewsCache cache_copy{};
    std::filesystem::path save_path;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!shutdown_requested_ && !cancel_flag_.load(std::memory_order_acquire)) {
            const int64_t now = NowUnix();
            if (ApplyFetchResult(cache_, result, now)) {
                ++revision_;
                if (!config_.cache_path.empty()) {
                    should_save = true;
                    cache_copy = cache_;
                    save_path = config_.cache_path;
                }
            }
        }
    }

    if (should_save) {
        if (!SaveNewsCache(save_path, cache_copy) && Logger::IsInitialized()) {
            Logger::Log(LogLevel::Warn, "news", "Failed to persist news_cache.json");
        }
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        const CalendarDate today = CivilFromUnixSeconds(NowUnix());
        const FilteredFeed filtered = FilterFeedForDisplay(
            cache_.payload, config_.language, today, config_.max_news_age_days);
        if (filtered.HasContent()) {
            state_ = FeedFetchState::Ready;
        } else if (cache_.last_attempt_unix > 0 || cache_.last_fetch_empty_or_failed) {
            state_ = FeedFetchState::OfflineOrEmpty;
        } else {
            state_ = FeedFetchState::Idle;
        }
        is_fetching_ = false;
    }
    idle_cv_.notify_all();
}

HttpFetchResult NewsFeedClient::FetchViaWinHttp(std::string_view url,
                                                std::string_view if_none_match,
                                                uint32_t timeout_ms) {
    HttpFetchResult result{};
    if (!IsValidHttpsUrl(url)) {
        return result;
    }
    if (cancel_flag_.load(std::memory_order_acquire)) {
        result.outcome = HttpFetchOutcome::Cancelled;
        return result;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

    const std::wstring wide_url = Utf8ToWide(url);
    if (wide_url.empty()) {
        return result;
    }

    URL_COMPONENTSW comps{};
    comps.dwStructSize = sizeof(comps);
    comps.dwHostNameLength = static_cast<DWORD>(-1);
    comps.dwUrlPathLength = static_cast<DWORD>(-1);
    comps.dwExtraInfoLength = static_cast<DWORD>(-1);

    if (!WinHttpCrackUrl(wide_url.c_str(), static_cast<DWORD>(wide_url.size()), 0, &comps)) {
        return result;
    }
    if (comps.nScheme != INTERNET_SCHEME_HTTPS || !comps.lpszHostName || comps.dwHostNameLength == 0) {
        return result;
    }

    const std::wstring host(comps.lpszHostName, comps.dwHostNameLength);
    std::wstring path;
    if (comps.lpszUrlPath && comps.dwUrlPathLength > 0) {
        path.assign(comps.lpszUrlPath, comps.dwUrlPathLength);
    } else {
        path = L"/";
    }
    if (comps.lpszExtraInfo && comps.dwExtraInfoLength > 0) {
        path.append(comps.lpszExtraInfo, comps.dwExtraInfoLength);
    }

    const int winhttp_timeout = static_cast<int>(std::min<uint32_t>(timeout_ms, 60000u));

    // Open an asynchronous WinHTTP session so all HINTERNET handles stay strictly owned
    // and closed by this worker thread (complying with WinHTTP concurrency rules) while
    // every stage (DNS, connect, TLS, headers, body) shares one hard wall-clock deadline.
    // Minimal static user agent with zero machine/OS/user telemetry.
    HINTERNET session = WinHttpOpen(
        L"BasovWorks-Launcher/1.0",
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        WINHTTP_FLAG_ASYNC);
    if (!session && GetLastError() == ERROR_INVALID_PARAMETER) {
        session = WinHttpOpen(
            L"BasovWorks-Launcher/1.0",
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            WINHTTP_NO_PROXY_NAME,
            WINHTTP_NO_PROXY_BYPASS,
            WINHTTP_FLAG_ASYNC);
    }
    if (!session) {
        return result;
    }

    WinHttpSetTimeouts(session, winhttp_timeout, winhttp_timeout, winhttp_timeout, winhttp_timeout);

    HINTERNET connect = WinHttpConnect(session, host.c_str(), comps.nPort, 0);
    if (!connect) {
        WinHttpCloseHandle(session);
        return result;
    }

    LPCWSTR accept_types[] = {L"application/json", nullptr};
    HINTERNET request = WinHttpOpenRequest(
        connect,
        L"GET",
        path.c_str(),
        nullptr,
        WINHTTP_NO_REFERER,
        accept_types,
        WINHTTP_FLAG_SECURE);
    if (!request) {
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return result;
    }

    WinHttpSetTimeouts(request, winhttp_timeout, winhttp_timeout, winhttp_timeout, winhttp_timeout);

    // Enforce zero cookies/auth state and prevent HTTPS -> HTTP redirect downgrade.
    DWORD disable_flags = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &disable_flags, sizeof(disable_flags));

    DWORD redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    WinHttpSetOption(request, WINHTTP_OPTION_REDIRECT_POLICY, &redirect_policy, sizeof(redirect_policy));

#ifdef WINHTTP_OPTION_DECOMPRESSION
    DWORD decompression = WINHTTP_DECOMPRESSION_FLAG_ALL;
    WinHttpSetOption(request, WINHTTP_OPTION_DECOMPRESSION, &decompression, sizeof(decompression));
#endif

    const std::string clean_etag = SanitizeHttpHeaderValue(if_none_match);
    if (!clean_etag.empty()) {
        const std::wstring header = L"If-None-Match: " + Utf8ToWide(clean_etag) + L"\r\n";
        WinHttpAddRequestHeaders(
            request,
            header.c_str(),
            static_cast<DWORD>(-1),
            WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
    }

    auto* ctx = new AsyncWinHttpContext();
    ctx->request_handle = request;
    ctx->step_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ctx->step_event) {
        ctx->Release();
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return result;
    }

    DWORD_PTR ctx_value = reinterpret_cast<DWORD_PTR>(ctx);
    if (!WinHttpSetOption(request, WINHTTP_OPTION_CONTEXT_VALUE, &ctx_value, sizeof(ctx_value))) {
        ctx->Release();
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return result;
    }

    // Transfer one reference to WinHTTP until WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING fires.
    ctx->AddRef();
    const WINHTTP_STATUS_CALLBACK prev_cb = WinHttpSetStatusCallback(
        request,
        &WinHttpAsyncStatusCallback,
        WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES,
        0);
    if (prev_cb == WINHTTP_INVALID_STATUS_CALLBACK) {
        ctx->Release(); // undo WinHTTP ref
        ctx->Release(); // worker ref
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return result;
    }

    // Close handles on the worker thread without blocking on HANDLE_CLOSING:
    // once WinHttpSetStatusCallback succeeds, the worker releases only its own
    // reference while WinHTTP owns the second reference to ctx (including
    // read_buf and step_event) strictly until HANDLE_CLOSING fires asynchronously.
    auto cleanup_all = [&]() {
        WinHttpCloseHandle(request);
        ctx->Release();
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
    };

    enum class StepWait {
        Completed,
        Cancelled,
        TimedOut,
        Failed
    };

    auto prepare_step = [&]() {
        {
            std::lock_guard<std::mutex> lock(ctx->mutex);
            ctx->last_status = 0;
            ctx->bytes_available = 0;
            ctx->bytes_read = 0;
            ctx->error_code = 0;
            ctx->has_error = false;
        }
        ResetEvent(ctx->step_event);
    };

    auto wait_for_step = [&](DWORD expected_status) -> StepWait {
        if (cancel_flag_.load(std::memory_order_acquire)) {
            return StepWait::Cancelled;
        }
        const DWORD remaining = RemainingTimeoutMs(deadline);
        if (remaining == 0) {
            return StepWait::TimedOut;
        }

        DWORD wait_res = WAIT_FAILED;
        if (cancel_event_) {
            HANDLE wait_handles[2] = {ctx->step_event, static_cast<HANDLE>(cancel_event_)};
            wait_res = WaitForMultipleObjects(2, wait_handles, FALSE, remaining);
        } else {
            wait_res = WaitForSingleObject(ctx->step_event, remaining);
        }

        if (wait_res == WAIT_OBJECT_0 + 1 || cancel_flag_.load(std::memory_order_acquire)) {
            return StepWait::Cancelled;
        }
        if (wait_res == WAIT_TIMEOUT) {
            return StepWait::TimedOut;
        }
        if (wait_res != WAIT_OBJECT_0) {
            return StepWait::Failed;
        }

        std::lock_guard<std::mutex> lock(ctx->mutex);
        if (ctx->has_error || ctx->last_status != expected_status) {
            return StepWait::Failed;
        }
        return StepWait::Completed;
    };

    // 1. Send request (covers DNS resolution, TCP connect, TLS handshake, HTTP request write).
    if (cancel_flag_.load(std::memory_order_acquire)) {
        result.outcome = HttpFetchOutcome::Cancelled;
        cleanup_all();
        return result;
    }
    if (RemainingTimeoutMs(deadline) == 0) {
        result.outcome = HttpFetchOutcome::Failed;
        cleanup_all();
        return result;
    }

    prepare_step();
    if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, ctx_value)) {
        result.outcome = cancel_flag_.load(std::memory_order_acquire)
            ? HttpFetchOutcome::Cancelled
            : HttpFetchOutcome::Failed;
        cleanup_all();
        return result;
    }

    StepWait step = wait_for_step(WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE);
    if (step != StepWait::Completed) {
        result.outcome = (step == StepWait::Cancelled)
            ? HttpFetchOutcome::Cancelled
            : HttpFetchOutcome::Failed;
        cleanup_all();
        return result;
    }

    // 2. Receive response headers within the SAME total wall-clock deadline.
    if (RemainingTimeoutMs(deadline) == 0) {
        result.outcome = HttpFetchOutcome::Failed;
        cleanup_all();
        return result;
    }

    prepare_step();
    if (!WinHttpReceiveResponse(request, nullptr)) {
        result.outcome = cancel_flag_.load(std::memory_order_acquire)
            ? HttpFetchOutcome::Cancelled
            : HttpFetchOutcome::Failed;
        cleanup_all();
        return result;
    }

    step = wait_for_step(WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE);
    if (step != StepWait::Completed) {
        result.outcome = (step == StepWait::Cancelled)
            ? HttpFetchOutcome::Cancelled
            : HttpFetchOutcome::Failed;
        cleanup_all();
        return result;
    }

    // Reject late headers (including late 304 Not Modified) if total deadline has already elapsed.
    if (std::chrono::steady_clock::now() >= deadline) {
        result.outcome = HttpFetchOutcome::Failed;
        cleanup_all();
        return result;
    }

    DWORD status_code = 0;
    DWORD status_size = sizeof(status_code);
    if (!WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &status_code,
            &status_size,
            WINHTTP_NO_HEADER_INDEX)) {
        cleanup_all();
        return result;
    }
    result.status_code = static_cast<int>(status_code);

    // Query ETag header if returned by the server.
    DWORD etag_bytes = 0;
    WinHttpQueryHeaders(request, WINHTTP_QUERY_ETAG, WINHTTP_HEADER_NAME_BY_INDEX,
                        WINHTTP_NO_OUTPUT_BUFFER, &etag_bytes, WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && etag_bytes > 0 && etag_bytes <= 1024) {
        std::wstring etag_buf((etag_bytes + sizeof(wchar_t) - 1) / sizeof(wchar_t), L'\0');
        DWORD query_bytes = static_cast<DWORD>(etag_buf.size() * sizeof(wchar_t));
        if (WinHttpQueryHeaders(request, WINHTTP_QUERY_ETAG, WINHTTP_HEADER_NAME_BY_INDEX,
                                etag_buf.data(), &query_bytes, WINHTTP_NO_HEADER_INDEX)) {
            const size_t chars = query_bytes / sizeof(wchar_t);
            etag_buf.resize(chars);
            while (!etag_buf.empty() && etag_buf.back() == L'\0') {
                etag_buf.pop_back();
            }
            result.etag = SanitizeHttpHeaderValue(WideToUtf8(etag_buf));
        }
    }

    if (status_code == HTTP_STATUS_NOT_MODIFIED) {
        result.outcome = HttpFetchOutcome::NotModified;
        cleanup_all();
        return result;
    }

    if (status_code != HTTP_STATUS_OK) {
        result.outcome = HttpFetchOutcome::Failed;
        cleanup_all();
        return result;
    }

    // 3. Read response body chunks within the SAME total wall-clock deadline and size cap.
    std::string body;
    body.reserve(4096);

    while (true) {
        if (cancel_flag_.load(std::memory_order_acquire)) {
            result.outcome = HttpFetchOutcome::Cancelled;
            cleanup_all();
            return result;
        }
        if (RemainingTimeoutMs(deadline) == 0) {
            result.outcome = HttpFetchOutcome::Failed;
            cleanup_all();
            return result;
        }

        prepare_step();
        if (!WinHttpQueryDataAvailable(request, nullptr)) {
            result.outcome = cancel_flag_.load(std::memory_order_acquire)
                ? HttpFetchOutcome::Cancelled
                : HttpFetchOutcome::Failed;
            cleanup_all();
            return result;
        }

        step = wait_for_step(WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE);
        if (step != StepWait::Completed) {
            result.outcome = (step == StepWait::Cancelled)
                ? HttpFetchOutcome::Cancelled
                : HttpFetchOutcome::Failed;
            cleanup_all();
            return result;
        }

        DWORD available = 0;
        {
            std::lock_guard<std::mutex> lock(ctx->mutex);
            available = ctx->bytes_available;
        }
        if (available == 0) {
            break;
        }

        const DWORD chunk_size = static_cast<DWORD>(std::min<size_t>(available, ctx->read_buf.size()));
        prepare_step();
        if (!WinHttpReadData(request, ctx->read_buf.data(), chunk_size, nullptr)) {
            result.outcome = cancel_flag_.load(std::memory_order_acquire)
                ? HttpFetchOutcome::Cancelled
                : HttpFetchOutcome::Failed;
            cleanup_all();
            return result;
        }

        step = wait_for_step(WINHTTP_CALLBACK_STATUS_READ_COMPLETE);
        if (step != StepWait::Completed) {
            result.outcome = (step == StepWait::Cancelled)
                ? HttpFetchOutcome::Cancelled
                : HttpFetchOutcome::Failed;
            cleanup_all();
            return result;
        }

        DWORD bytes_read = 0;
        {
            std::lock_guard<std::mutex> lock(ctx->mutex);
            bytes_read = ctx->bytes_read;
        }
        if (bytes_read == 0) {
            break;
        }
        if (body.size() + bytes_read > kNewsMaxResponseBytes) {
            result.outcome = HttpFetchOutcome::Failed;
            cleanup_all();
            return result;
        }
        body.append(ctx->read_buf.data(), bytes_read);
    }

    if (std::chrono::steady_clock::now() >= deadline) {
        result.outcome = HttpFetchOutcome::Failed;
        cleanup_all();
        return result;
    }

    result.body = std::move(body);
    result.outcome = HttpFetchOutcome::Ok;
    cleanup_all();
    return result;
}

int64_t NewsFeedClient::NowUnix() const {
    return clock_fn_ ? clock_fn_() : CurrentUnixSeconds();
}

} // namespace bw
