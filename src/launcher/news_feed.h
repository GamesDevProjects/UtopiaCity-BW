#pragma once

#include <atomic>
#include <compare>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace bw {

inline constexpr std::string_view kNewsFeedUrl = "https://basov.link/bw-news.json";
inline constexpr int64_t kNewsCacheTtlSeconds = 30LL * 86400LL;   // 30 days
inline constexpr int64_t kNewsBackoffSeconds = 24LL * 3600LL;     // 24 hours
inline constexpr int kNewsMaxAgeDays = 30;                        // 30-day news window
inline constexpr uint32_t kNewsHttpTimeoutMs = 2000;              // 2-second hard total timeout
inline constexpr size_t kNewsMaxResponseBytes = 256 * 1024;       // 256 KiB HTTP response cap
inline constexpr size_t kNewsMaxCacheFileBytes = 1024 * 1024;     // 1 MiB formatted disk cache cap

struct CalendarDate {
    int year = 0;
    int month = 0;
    int day = 0;

    bool operator==(const CalendarDate&) const = default;
    auto operator<=>(const CalendarDate&) const = default;
};

struct ReleaseItem {
    std::string id;
    std::string title;
    std::string subtitle;
    std::string url;
    std::string lang;   // normalized: "ru", "en", "all", or lowercase tag
    std::string badge;

    bool operator==(const ReleaseItem&) const = default;
};

struct NewsItem {
    std::string id;
    std::string date;   // strict validated "YYYY-MM-DD"
    std::string title;
    std::string subtitle;
    std::string url;
    std::string lang;   // normalized: "ru", "en", "all", or lowercase tag
    std::string badge;

    bool operator==(const NewsItem&) const = default;
};

struct FeedPayload {
    int version = 1;
    std::vector<ReleaseItem> releases;
    std::vector<NewsItem> news;

    bool IsEmpty() const { return releases.empty() && news.empty(); }
    bool operator==(const FeedPayload&) const = default;
};

struct FilteredFeed {
    std::vector<NewsItem> news;         // language-matched, within last 30 days, newest first
    std::vector<ReleaseItem> releases;  // language-matched, never expire

    bool HasContent() const { return !news.empty() || !releases.empty(); }
    bool IsEmpty() const { return !HasContent(); }
    bool operator==(const FilteredFeed&) const = default;
};

struct NewsCache {
    int cache_version = 1;
    std::string etag;
    int64_t last_success_unix = 0;
    int64_t last_attempt_unix = 0;
    bool last_fetch_empty_or_failed = false;
    FeedPayload payload;

    bool operator==(const NewsCache&) const = default;
};

enum class HttpFetchOutcome {
    Ok,           // HTTP 200 with response body
    NotModified,  // HTTP 304 (ETag matched)
    Failed,       // Timeout, network/TLS error, or unexpected HTTP status
    Cancelled     // Cancelled during client shutdown
};

struct HttpFetchResult {
    HttpFetchOutcome outcome = HttpFetchOutcome::Failed;
    int status_code = 0;
    std::string etag;
    std::string body;
};

enum class FeedFetchState {
    Idle,
    Fetching,
    Ready,
    OfflineOrEmpty
};

struct NewsFeedSnapshot {
    FilteredFeed feed;
    FeedFetchState state = FeedFetchState::Idle;
    bool is_fetching = false;
    uint64_t revision = 0;

    bool HasContent() const { return feed.HasContent(); }
};

struct NewsFeedConfig {
    std::string url = std::string(kNewsFeedUrl);
    std::filesystem::path cache_path;
    std::string language = "en";
    uint32_t timeout_ms = kNewsHttpTimeoutMs;
    int64_t cache_ttl_seconds = kNewsCacheTtlSeconds;
    int64_t backoff_seconds = kNewsBackoffSeconds;
    int max_news_age_days = kNewsMaxAgeDays;
};

// ---------------------------------------------------------------------------
// Pure validation, date, JSON parsing, filtering, and cache policy functions
// ---------------------------------------------------------------------------

// Strictly accepts only well-formed https:// URLs with a valid public-style host
// and rejects http://, file://, javascript:, control characters, backslashes, and userinfo.
bool IsValidHttpsUrl(std::string_view url);

// Normalizes a target UI language ("ru", "ru-RU" -> "ru"; "en", "en-US" -> "en").
// Unknown or empty values safely fall back to "en".
std::string NormalizeTargetLanguage(std::string_view lang);

// Normalizes an item's language tag (empty / "all" / "*" -> "all"; "ru*" -> "ru"; "en*" -> "en").
std::string NormalizeItemLanguage(std::string_view lang);

// Parses a strict "YYYY-MM-DD" Gregorian calendar date (validating month/day/leap year).
bool ParseIsoDate(std::string_view text, CalendarDate& out);

// Returns exact Gregorian days since 1970-01-01.
int64_t DaysFromCivil(const CalendarDate& date);

// Converts UTC Unix timestamp in seconds to a CalendarDate.
CalendarDate CivilFromUnixSeconds(int64_t unix_seconds);

// Returns true when item_date >= today - max_age_days.
bool IsNewsDateWithinWindow(const CalendarDate& item_date,
                            const CalendarDate& today,
                            int max_age_days = kNewsMaxAgeDays);

// Returns current UTC Unix timestamp in seconds.
int64_t CurrentUnixSeconds();

// Strips CR/LF/control characters so ETag values are safe in HTTP headers.
std::string SanitizeHttpHeaderValue(std::string_view value);

// Parses bw-news.json payload strictly. Skips malformed individual items while keeping valid siblings.
// Returns false on invalid JSON, non-object root, unsupported version, or missing feed structure.
bool ParseFeedPayloadJson(std::string_view json_text, FeedPayload& out_payload);

// Serializes and parses the persistent disk cache file (news_cache.json).
std::string SerializeNewsCacheJson(const NewsCache& cache);
bool ParseNewsCacheJson(std::string_view json_text, NewsCache& out_cache);

// Loads news_cache.json from disk; returns an empty cache if missing or unreadable/corrupt.
NewsCache LoadNewsCache(const std::filesystem::path& path);

// Saves news_cache.json atomically via temp file + MoveFileExW.
bool SaveNewsCache(const std::filesystem::path& path, const NewsCache& cache);

// Projects a raw validated FeedPayload for display:
// - matches target_lang (or "all", preferring exact lang over "all" on duplicate id)
// - expires news[] older than max_age_days relative to today (sorted newest first)
// - never expires releases[]
FilteredFeed FilterFeedForDisplay(const FeedPayload& payload,
                                  std::string_view target_lang,
                                  const CalendarDate& today,
                                  int max_age_days = kNewsMaxAgeDays);

// Determines whether a background HTTP fetch should run according to the 30-day cache TTL
// and 24-hour empty/failure backoff policy. force_refresh bypasses both timers (for [R]).
bool ShouldFetchFeed(const NewsCache& cache,
                     int64_t now_unix,
                     bool force_refresh = false,
                     int64_t cache_ttl_seconds = kNewsCacheTtlSeconds,
                     int64_t backoff_seconds = kNewsBackoffSeconds);

// Returns sanitized ETag to send as If-None-Match, or empty when no non-empty cached payload exists.
std::string SelectIfNoneMatchHeader(const NewsCache& cache);

// Applies an HTTP fetch outcome to the cache state.
// Returns true if the cache state changed and should be persisted to disk.
bool ApplyFetchResult(NewsCache& cache, const HttpFetchResult& result, int64_t now_unix);

// Opens a URL in the system default browser ONLY if IsValidHttpsUrl(url) returns true.
bool OpenValidatedNewsUrl(std::string_view url);

// ---------------------------------------------------------------------------
// Lazy non-blocking WinHTTP news & releases client
// ---------------------------------------------------------------------------

class NewsFeedClient {
public:
    using FetchFn = std::function<HttpFetchResult(
        std::string_view url,
        std::string_view if_none_match,
        uint32_t timeout_ms,
        const std::atomic<bool>& cancel_flag)>;

    using ClockFn = std::function<int64_t()>;

    // Loads any existing news_cache.json from disk without initiating network I/O.
    // Call NotifyFirstFrameRendered() after the first UI frame to trigger lazy background refresh.
    explicit NewsFeedClient(NewsFeedConfig config,
                            FetchFn custom_fetcher = nullptr,
                            ClockFn clock_fn = nullptr);
    ~NewsFeedClient();

    NewsFeedClient(const NewsFeedClient&) = delete;
    NewsFeedClient& operator=(const NewsFeedClient&) = delete;
    NewsFeedClient(NewsFeedClient&&) = delete;
    NewsFeedClient& operator=(NewsFeedClient&&) = delete;

    // Called once after the first UI frame is presented. Starts a background fetch
    // only if ShouldFetchFeed() permits it according to disk cache TTL / backoff.
    void NotifyFirstFrameRendered();

    // Explicit manual refresh hook for [R] inside the News & Releases overlay.
    // Bypasses 30-day TTL and 24-hour failure backoff. Returns false if a fetch is already running.
    bool RequestManualRefresh();

    // Thread-safe snapshot of filtered news & releases for UI rendering.
    // Evaluates date expiry against the current day so cached news expires cleanly at read time.
    NewsFeedSnapshot GetSnapshot() const;

    bool IsFetching() const;

    // Blocks until any active background fetch completes (intended for deterministic tests).
    void WaitForIdle();

    // Cancels any in-flight WinHTTP request and joins the background worker thread cleanly.
    void Shutdown();

private:
    bool StartFetchAsync(bool force_refresh);
    void WorkerMain(std::string url, std::string if_none_match, uint32_t timeout_ms);
    HttpFetchResult FetchViaWinHttp(std::string_view url,
                                    std::string_view if_none_match,
                                    uint32_t timeout_ms);
    int64_t NowUnix() const;

    NewsFeedConfig config_;
    FetchFn custom_fetcher_;
    ClockFn clock_fn_;

    mutable std::mutex mutex_;
    std::condition_variable idle_cv_;
    NewsCache cache_;
    FeedFetchState state_ = FeedFetchState::Idle;
    uint64_t revision_ = 0;
    mutable bool cached_filter_valid_ = false;
    mutable CalendarDate cached_filter_date_{};
    mutable uint64_t cached_filter_revision_ = 0;
    mutable FilteredFeed cached_filtered_;
    bool first_frame_notified_ = false;
    bool is_fetching_ = false;
    bool shutdown_requested_ = false;
    std::atomic<bool> cancel_flag_{false};
    void* cancel_event_ = nullptr; // Win32 manual-reset HANDLE signalled by Shutdown()

    std::thread worker_;
};

} // namespace bw
