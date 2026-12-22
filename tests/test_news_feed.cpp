#include "test_harness.h"

#include "launcher/news_feed.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace {

int64_t UnixForDateUtc(int year, int month, int day, int hour = 12, int min = 0, int sec = 0) {
    const int64_t days = bw::DaysFromCivil(bw::CalendarDate{year, month, day});
    return days * 86400LL + static_cast<int64_t>(hour) * 3600LL +
           static_cast<int64_t>(min) * 60LL + static_cast<int64_t>(sec);
}

std::filesystem::path MakeTempCachePath(const char* name) {
    const std::filesystem::path dir =
        std::filesystem::temp_directory_path() / "utopia_city_bw_news_tests";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    const std::filesystem::path file = dir / name;
    std::filesystem::remove(file, ec);
    return file;
}

bw::FeedPayload MakeSamplePayload() {
    bw::FeedPayload p{};
    p.version = 1;
    p.releases.push_back(bw::ReleaseItem{
        "urban-chaos-bw",
        "Urban Chaos: Basov Works",
        "Win10/11 port and Russian voiceover",
        "https://github.com/GamesDevProjects/OpenChaos/releases/latest",
        "ru",
        "Release"
    });
    p.releases.push_back(bw::ReleaseItem{
        "scorchfront-steam",
        "ScorchFront",
        "Tactical strategy on Steam",
        "https://store.steampowered.com/app/3357320/SCORCHFRONT/",
        "all",
        "Steam"
    });
    p.news.push_back(bw::NewsItem{
        "uc-stage1",
        "2026-12-22",
        "Utopia City: Basov Works",
        "Modern launcher and Win11 crash fixes",
        "https://github.com/GamesDevProjects/UtopiaCity-BW/releases/latest",
        "ru",
        "New"
    });
    return p;
}

} // namespace

BW_TEST(NewsFeedStrictHttpsUrlValidation) {
    // Valid https:// URLs
    BW_EXPECT(bw::IsValidHttpsUrl("https://basov.link"));
    BW_EXPECT(bw::IsValidHttpsUrl("https://basov.link/bw-news.json"));
    BW_EXPECT(bw::IsValidHttpsUrl("https://github.com/GamesDevProjects/UtopiaCity-BW/releases/latest"));
    BW_EXPECT(bw::IsValidHttpsUrl("https://store.steampowered.com/app/3357320/SCORCHFRONT/"));
    BW_EXPECT(bw::IsValidHttpsUrl("https://sub.domain.example.com:8443/path?a=1&b=2#section"));

    // Rejected schemes (http, javascript, file, ftp, data, mailto, protocol-relative, Windows path)
    BW_EXPECT(!bw::IsValidHttpsUrl("http://basov.link/bw-news.json"));
    BW_EXPECT(!bw::IsValidHttpsUrl("HTTP://basov.link/bw-news.json"));
    BW_EXPECT(!bw::IsValidHttpsUrl("HTTPS://basov.link/bw-news.json"));
    BW_EXPECT(!bw::IsValidHttpsUrl("javascript:alert(1)"));
    BW_EXPECT(!bw::IsValidHttpsUrl("JAVASCRIPT:alert(1)"));
    BW_EXPECT(!bw::IsValidHttpsUrl("file:///C:/Windows/System32/calc.exe"));
    BW_EXPECT(!bw::IsValidHttpsUrl("file://server/share/payload.exe"));
    BW_EXPECT(!bw::IsValidHttpsUrl("ftp://basov.link/file.zip"));
    BW_EXPECT(!bw::IsValidHttpsUrl("data:text/html,<script>alert(1)</script>"));
    BW_EXPECT(!bw::IsValidHttpsUrl("mailto:test@basov.link"));
    BW_EXPECT(!bw::IsValidHttpsUrl("//basov.link/bw-news.json"));
    BW_EXPECT(!bw::IsValidHttpsUrl("C:\\Windows\\notepad.exe"));

    // Rejected malformed https:// URLs
    BW_EXPECT(!bw::IsValidHttpsUrl(""));
    BW_EXPECT(!bw::IsValidHttpsUrl("https://"));
    BW_EXPECT(!bw::IsValidHttpsUrl("https:///path"));
    BW_EXPECT(!bw::IsValidHttpsUrl("https://localhost/test"));
    BW_EXPECT(!bw::IsValidHttpsUrl("https://.basov.link"));
    BW_EXPECT(!bw::IsValidHttpsUrl("https://basov..link"));
    BW_EXPECT(!bw::IsValidHttpsUrl("https://-basov.link"));
    BW_EXPECT(!bw::IsValidHttpsUrl("https://user:pass@basov.link"));
    BW_EXPECT(!bw::IsValidHttpsUrl("https://basov.link\\evil"));
    BW_EXPECT(!bw::IsValidHttpsUrl("https://basov.link/a b"));
    BW_EXPECT(!bw::IsValidHttpsUrl("https://basov.link\r\nX-Inject: 1"));
    BW_EXPECT(!bw::IsValidHttpsUrl("https://basov.link:0/"));
    BW_EXPECT(!bw::IsValidHttpsUrl("https://basov.link:99999/"));
    BW_EXPECT(!bw::IsValidHttpsUrl("https://basov.link:abc/"));
    BW_EXPECT(!bw::IsValidHttpsUrl(" https://basov.link"));
    BW_EXPECT(!bw::IsValidHttpsUrl("https://basov.link "));

    // OpenValidatedNewsUrl must refuse invalid URLs immediately without launching anything.
    BW_EXPECT(!bw::OpenValidatedNewsUrl("http://basov.link"));
    BW_EXPECT(!bw::OpenValidatedNewsUrl("javascript:alert(1)"));
    BW_EXPECT(!bw::OpenValidatedNewsUrl("file:///C:/Windows/win.ini"));
}

BW_TEST(NewsFeedDateParsingAnd30DayWindow) {
    bw::CalendarDate d{};
    BW_EXPECT(bw::ParseIsoDate("2026-12-22", d));
    BW_EXPECT(d == (bw::CalendarDate{2026, 12, 22}));

    // Leap year valid vs non-leap year rejected
    BW_EXPECT(bw::ParseIsoDate("2024-02-29", d));
    BW_EXPECT(!bw::ParseIsoDate("2025-02-29", d));
    BW_EXPECT(bw::ParseIsoDate("2000-02-29", d));
    BW_EXPECT(!bw::ParseIsoDate("2100-02-29", d));

    // Invalid calendar dates and formats
    BW_EXPECT(!bw::ParseIsoDate("2026-00-10", d));
    BW_EXPECT(!bw::ParseIsoDate("2026-13-10", d));
    BW_EXPECT(!bw::ParseIsoDate("2026-04-31", d));
    BW_EXPECT(!bw::ParseIsoDate("2026-1-5", d));
    BW_EXPECT(!bw::ParseIsoDate("22-12-2026", d));
    BW_EXPECT(!bw::ParseIsoDate("2026/12/22", d));
    BW_EXPECT(!bw::ParseIsoDate("not-a-date", d));

    // CivilFromUnixSeconds round-trip
    const int64_t ts = UnixForDateUtc(2026, 12, 22, 15, 30, 0);
    BW_EXPECT(bw::CivilFromUnixSeconds(ts) == (bw::CalendarDate{2026, 12, 22}));

    // 30-day window boundary checks across year rollover
    const bw::CalendarDate today{2027, 1, 10};
    BW_EXPECT(bw::IsNewsDateWithinWindow(bw::CalendarDate{2027, 1, 10}, today, 30));  // 0 days old
    BW_EXPECT(bw::IsNewsDateWithinWindow(bw::CalendarDate{2027, 1, 11}, today, 30));  // +1 day timezone skew
    BW_EXPECT(bw::IsNewsDateWithinWindow(bw::CalendarDate{2026, 12, 25}, today, 30)); // 16 days old
    BW_EXPECT(bw::IsNewsDateWithinWindow(bw::CalendarDate{2026, 12, 11}, today, 30)); // exactly 30 days old
    BW_EXPECT(!bw::IsNewsDateWithinWindow(bw::CalendarDate{2026, 12, 10}, today, 30)); // 31 days old
    BW_EXPECT(!bw::IsNewsDateWithinWindow(bw::CalendarDate{2025, 12, 22}, today, 30)); // >1 year old
}

BW_TEST(NewsFeedJsonParsingAndSanitization) {
    const std::string json =
        "\xEF\xBB\xBF"
        "{\n"
        "  \"version\": 1,\n"
        "  \"releases\": [\n"
        "    {\n"
        "      \"id\": \"urban-chaos-bw\",\n"
        "      \"lang\": \"RU\",\n"
        "      \"title\": \"Urban Chaos: Basov Works\",\n"
        "      \"subtitle\": \"\\u041f\\u043e\\u0440\\u0442 \\u0434\\u043b\\u044f Win10/11 \\uD83D\\uDE80\",\n"
        "      \"badge\": \"\\u0420\\u0435\\u043b\\u0438\\u0437\",\n"
        "      \"url\": \"https://github.com/GamesDevProjects/OpenChaos/releases/latest\"\n"
        "    },\n"
        "    {\n"
        "      \"id\": \"bad-http-release\",\n"
        "      \"lang\": \"all\",\n"
        "      \"title\": \"Insecure\",\n"
        "      \"url\": \"http://example.com/bad\"\n"
        "    },\n"
        "    {\n"
        "      \"id\": \"bad-js-release\",\n"
        "      \"lang\": \"all\",\n"
        "      \"title\": \"XSS\",\n"
        "      \"url\": \"javascript:alert(1)\"\n"
        "    },\n"
        "    {\n"
        "      \"id\": \"bad-file-release\",\n"
        "      \"lang\": \"all\",\n"
        "      \"title\": \"LocalFile\",\n"
        "      \"url\": \"file:///C:/Windows/notepad.exe\"\n"
        "    },\n"
        "    {\n"
        "      \"id\": \"\",\n"
        "      \"title\": \"Missing ID\",\n"
        "      \"url\": \"https://basov.link/ok\"\n"
        "    }\n"
        "  ],\n"
        "  \"news\": [\n"
        "    {\n"
        "      \"id\": \"utopia-city-2026-12\",\n"
        "      \"date\": \"2026-12-22\",\n"
        "      \"lang\": \"en-US\",\n"
        "      \"title\": \"Utopia City: Basov Works\",\n"
        "      \"subtitle\": \"Modern launcher released\",\n"
        "      \"url\": \"https://github.com/GamesDevProjects/UtopiaCity-BW/releases/latest\"\n"
        "    },\n"
        "    {\n"
        "      \"id\": \"bad-date-news\",\n"
        "      \"date\": \"2026-02-30\",\n"
        "      \"lang\": \"en\",\n"
        "      \"title\": \"Invalid Date\",\n"
        "      \"url\": \"https://basov.link/news\"\n"
        "    },\n"
        "    {\n"
        "      \"id\": \"bad-url-news\",\n"
        "      \"date\": \"2026-12-22\",\n"
        "      \"lang\": \"en\",\n"
        "      \"title\": \"Bad URL\",\n"
        "      \"url\": \"http://basov.link/news\"\n"
        "    }\n"
        "  ]\n"
        "}\n";

    bw::FeedPayload payload{};
    BW_EXPECT(bw::ParseFeedPayloadJson(json, payload));
    BW_EXPECT(payload.version == 1);
    BW_EXPECT(payload.releases.size() == 1);
    BW_EXPECT(payload.news.size() == 1);

    BW_EXPECT(payload.releases[0].id == "urban-chaos-bw");
    BW_EXPECT(payload.releases[0].lang == "ru");
    // UTF-8 decode of \u041f\u043e\u0440\u0442 \u0434\u043b\u044f Win10/11 \uD83D\uDE80
    BW_EXPECT(payload.releases[0].subtitle == "\xD0\x9F\xD0\xBE\xD1\x80\xD1\x82 \xD0\xB4\xD0\xBB\xD1\x8F Win10/11 \xF0\x9F\x9A\x80");
    BW_EXPECT(payload.releases[0].badge == "\xD0\xA0\xD0\xB5\xD0\xBB\xD0\xB8\xD0\xB7");

    BW_EXPECT(payload.news[0].id == "utopia-city-2026-12");
    BW_EXPECT(payload.news[0].lang == "en");
    BW_EXPECT(payload.news[0].date == "2026-12-22");

    // Valid empty payload parses cleanly as empty.
    bw::FeedPayload empty_payload{};
    BW_EXPECT(bw::ParseFeedPayloadJson("{\"version\": 1, \"releases\": [], \"news\": []}", empty_payload));
    BW_EXPECT(empty_payload.IsEmpty());

    // Malformed / unsupported payloads must fail.
    bw::FeedPayload bad{};
    BW_EXPECT(!bw::ParseFeedPayloadJson("", bad));
    BW_EXPECT(!bw::ParseFeedPayloadJson("{invalid json", bad));
    BW_EXPECT(!bw::ParseFeedPayloadJson("[]", bad));
    BW_EXPECT(!bw::ParseFeedPayloadJson("{}", bad));
    BW_EXPECT(!bw::ParseFeedPayloadJson("{\"version\": 2, \"releases\": []}", bad));
    BW_EXPECT(!bw::ParseFeedPayloadJson("{\"version\": 1, \"releases\": \"oops\"}", bad));
    BW_EXPECT(!bw::ParseFeedPayloadJson("{\"version\": 1, \"releases\": [1,]}", bad));
    BW_EXPECT(!bw::ParseFeedPayloadJson("{\"version\": 1, \"releases\": []} trailing", bad));

    // Security edge cases: lone surrogates, embedded NUL, and deep nesting > 32.
    BW_EXPECT(!bw::ParseFeedPayloadJson("{\"version\":1,\"releases\":[{\"id\":\"x\",\"title\":\"\\uD800\",\"url\":\"https://basov.link\"}]}", bad));
    BW_EXPECT(!bw::ParseFeedPayloadJson("{\"version\":1,\"releases\":[{\"id\":\"x\",\"title\":\"\\uDC00\",\"url\":\"https://basov.link\"}]}", bad));
    BW_EXPECT(!bw::ParseFeedPayloadJson("{\"version\":1,\"releases\":[{\"id\":\"x\",\"title\":\"a\\u0000b\",\"url\":\"https://basov.link\"}]}", bad));
    std::string deeply_nested(64, '[');
    deeply_nested.append(64, ']');
    BW_EXPECT(!bw::ParseFeedPayloadJson(deeply_nested, bad));

    // Header sanitization strips CR/LF/control chars to prevent header injection.
    BW_EXPECT(bw::SanitizeHttpHeaderValue("  \"abc\"\r\nX-Evil: 1  ") == "\"abc\"X-Evil: 1");
    bw::NewsCache etag_cache{};
    etag_cache.etag = "W/\"123\"\r\nInjected: bad";
    etag_cache.payload.releases.push_back(bw::ReleaseItem{
        "r1", "R1", "", "https://basov.link/r1", "all", ""
    });
    const std::string inm = bw::SelectIfNoneMatchHeader(etag_cache);
    BW_EXPECT(inm.find('\r') == std::string::npos);
    BW_EXPECT(inm.find('\n') == std::string::npos);
}

BW_TEST(NewsFeedLanguageSelectionFallbackAndExpiry) {
    bw::FeedPayload payload{};
    payload.version = 1;

    // Releases (never expire)
    payload.releases.push_back(bw::ReleaseItem{
        "rel-shared", "Shared Release (Fallback)", "Universal", "https://basov.link/shared", "all", ""
    });
    payload.releases.push_back(bw::ReleaseItem{
        "rel-shared", "Shared Release (RU Override)", "Russian", "https://basov.link/shared-ru", "ru", ""
    });
    payload.releases.push_back(bw::ReleaseItem{
        "rel-en-only", "English Release", "EN", "https://basov.link/en", "en", ""
    });
    payload.releases.push_back(bw::ReleaseItem{
        "rel-no-lang", "Omitted Lang Release", "Fallback All", "https://basov.link/all", "", ""
    });
    payload.releases.push_back(bw::ReleaseItem{
        "rel-de-only", "German Release", "DE", "https://basov.link/de", "de", ""
    });

    // News (filtered by 30-day window and sorted newest first)
    payload.news.push_back(bw::NewsItem{
        "n-old", "2026-11-20", "Expired News", "32 days old", "https://basov.link/old", "all", ""
    });
    payload.news.push_back(bw::NewsItem{
        "n-edge", "2026-11-22", "Boundary News", "30 days old", "https://basov.link/edge", "all", ""
    });
    payload.news.push_back(bw::NewsItem{
        "n-newest-ru", "2026-12-22", "Newest RU", "Today", "https://basov.link/ru-new", "ru", ""
    });
    payload.news.push_back(bw::NewsItem{
        "n-newest-en", "2026-12-21", "Newest EN", "Yesterday", "https://basov.link/en-new", "en", ""
    });

    const bw::CalendarDate today{2026, 12, 22};

    // RU matching: prefers RU override for duplicate id, includes "all" & omitted lang, excludes EN & DE.
    const bw::FilteredFeed ru = bw::FilterFeedForDisplay(payload, "ru-RU", today);
    BW_EXPECT(ru.releases.size() == 2);
    BW_EXPECT(ru.releases[0].id == "rel-shared");
    BW_EXPECT(ru.releases[0].title == "Shared Release (RU Override)");
    BW_EXPECT(ru.releases[1].id == "rel-no-lang");

    BW_EXPECT(ru.news.size() == 2);
    BW_EXPECT(ru.news[0].id == "n-newest-ru"); // newest first
    BW_EXPECT(ru.news[1].id == "n-edge");      // exactly 30 days old included

    // EN matching: gets "all" fallback for rel-shared, rel-en-only, rel-no-lang.
    const bw::FilteredFeed en = bw::FilterFeedForDisplay(payload, "en", today);
    BW_EXPECT(en.releases.size() == 3);
    BW_EXPECT(en.releases[0].id == "rel-shared");
    BW_EXPECT(en.releases[0].title == "Shared Release (Fallback)");
    BW_EXPECT(en.releases[1].id == "rel-en-only");
    BW_EXPECT(en.releases[2].id == "rel-no-lang");

    BW_EXPECT(en.news.size() == 2);
    BW_EXPECT(en.news[0].id == "n-newest-en");
    BW_EXPECT(en.news[1].id == "n-edge");

    // Unknown/empty target language safely falls back to EN.
    BW_EXPECT(bw::NormalizeTargetLanguage("") == "en");
    BW_EXPECT(bw::NormalizeTargetLanguage("fr-FR") == "en");
    BW_EXPECT(bw::FilterFeedForDisplay(payload, "fr", today) == en);

    // 5 years later: ALL news have expired, but permanent releases[] NEVER expire!
    const bw::CalendarDate far_future{2031, 12, 22};
    const bw::FilteredFeed future_ru = bw::FilterFeedForDisplay(payload, "ru", far_future);
    BW_EXPECT(future_ru.news.empty());
    BW_EXPECT(future_ru.releases.size() == 2);
    BW_EXPECT(future_ru.HasContent());

    // Feed containing only mismatched language yields empty FilteredFeed (UI renders nothing).
    bw::FeedPayload ru_only{};
    ru_only.releases.push_back(bw::ReleaseItem{
        "ru1", "RU Only", "", "https://basov.link/ru", "ru", ""
    });
    const bw::FilteredFeed en_from_ru_only = bw::FilterFeedForDisplay(ru_only, "en", today);
    BW_EXPECT(en_from_ru_only.IsEmpty());
    BW_EXPECT(!en_from_ru_only.HasContent());
}

BW_TEST(NewsFeedCachePolicyTtlAndBackoff) {
    const int64_t t0 = UnixForDateUtc(2026, 12, 22, 12, 0, 0);

    // 1. Fresh empty cache -> must fetch.
    bw::NewsCache cache{};
    BW_EXPECT(bw::ShouldFetchFeed(cache, t0));
    BW_EXPECT(bw::SelectIfNoneMatchHeader(cache).empty());

    // 2. Valid non-empty 200 OK -> 30-day TTL.
    bw::HttpFetchResult ok{};
    ok.outcome = bw::HttpFetchOutcome::Ok;
    ok.status_code = 200;
    ok.etag = "\"etag-v1\"";
    ok.body = R"({"version":1,"releases":[{"id":"r1","lang":"all","title":"R1","url":"https://basov.link/r1"}],"news":[]})";

    BW_EXPECT(bw::ApplyFetchResult(cache, ok, t0));
    BW_EXPECT(cache.etag == "\"etag-v1\"");
    BW_EXPECT(cache.last_success_unix == t0);
    BW_EXPECT(!cache.last_fetch_empty_or_failed);
    BW_EXPECT(bw::SelectIfNoneMatchHeader(cache) == "\"etag-v1\"");

    BW_EXPECT(!bw::ShouldFetchFeed(cache, t0));
    BW_EXPECT(!bw::ShouldFetchFeed(cache, t0 + bw::kNewsCacheTtlSeconds - 1));
    BW_EXPECT(bw::ShouldFetchFeed(cache, t0 + bw::kNewsCacheTtlSeconds));
    // Manual refresh ([R]) always bypasses 30-day TTL.
    BW_EXPECT(bw::ShouldFetchFeed(cache, t0 + 1, /*force_refresh=*/true));

    // 3. 304 Not Modified after 30 days -> renews 30-day TTL and keeps payload.
    const int64_t t_30d = t0 + bw::kNewsCacheTtlSeconds;
    bw::HttpFetchResult not_mod{};
    not_mod.outcome = bw::HttpFetchOutcome::NotModified;
    not_mod.status_code = 304;
    BW_EXPECT(bw::ApplyFetchResult(cache, not_mod, t_30d));
    BW_EXPECT(cache.payload.releases.size() == 1);
    BW_EXPECT(cache.etag == "\"etag-v1\"");
    BW_EXPECT(cache.last_success_unix == t_30d);
    BW_EXPECT(!bw::ShouldFetchFeed(cache, t_30d + bw::kNewsCacheTtlSeconds - 1));
    BW_EXPECT(bw::ShouldFetchFeed(cache, t_30d + bw::kNewsCacheTtlSeconds));

    // 4. Failed fetch after TTL expiry -> preserves cached payload & ETag, backs off for 24h.
    const int64_t t_60d = t_30d + bw::kNewsCacheTtlSeconds;
    bw::HttpFetchResult fail{};
    fail.outcome = bw::HttpFetchOutcome::Failed;
    BW_EXPECT(bw::ApplyFetchResult(cache, fail, t_60d));
    BW_EXPECT(cache.payload.releases.size() == 1); // preserved!
    BW_EXPECT(cache.etag == "\"etag-v1\"");       // preserved!
    BW_EXPECT(cache.last_fetch_empty_or_failed);
    BW_EXPECT(!bw::ShouldFetchFeed(cache, t_60d + bw::kNewsBackoffSeconds - 1));
    BW_EXPECT(bw::ShouldFetchFeed(cache, t_60d + bw::kNewsBackoffSeconds));
    // Manual refresh ([R]) bypasses 24h failure backoff.
    BW_EXPECT(bw::ShouldFetchFeed(cache, t_60d + 10, /*force_refresh=*/true));

    // 5. Empty 200 OK response -> clears items & ETag, backs off for 24h (not 30 days).
    bw::HttpFetchResult empty_ok{};
    empty_ok.outcome = bw::HttpFetchOutcome::Ok;
    empty_ok.status_code = 200;
    empty_ok.etag = "\"etag-empty\"";
    empty_ok.body = R"({"version":1,"releases":[],"news":[]})";
    const int64_t t_empty = t_60d + bw::kNewsBackoffSeconds;
    BW_EXPECT(bw::ApplyFetchResult(cache, empty_ok, t_empty));
    BW_EXPECT(cache.payload.IsEmpty());
    BW_EXPECT(cache.etag.empty());
    BW_EXPECT(cache.last_fetch_empty_or_failed);
    BW_EXPECT(bw::SelectIfNoneMatchHeader(cache).empty());
    BW_EXPECT(!bw::ShouldFetchFeed(cache, t_empty + bw::kNewsBackoffSeconds - 1));
    BW_EXPECT(bw::ShouldFetchFeed(cache, t_empty + bw::kNewsBackoffSeconds));

    // 6. Cancelled fetch must not mutate cache.
    const bw::NewsCache before_cancel = cache;
    bw::HttpFetchResult cancelled{};
    cancelled.outcome = bw::HttpFetchOutcome::Cancelled;
    BW_EXPECT(!bw::ApplyFetchResult(cache, cancelled, t_empty + 100));
    BW_EXPECT(cache == before_cancel);

    // 7. Clock moving backwards never wedges updates permanently.
    BW_EXPECT(bw::ShouldFetchFeed(cache, t_empty - 3600));
}

BW_TEST(NewsFeedCacheDiskRoundTripAndReadTimeExpiry) {
    const std::filesystem::path cache_file = MakeTempCachePath("roundtrip_cache.json");

    bw::NewsCache original{};
    original.etag = "W/\"rev-42\"";
    original.last_success_unix = UnixForDateUtc(2026, 12, 22);
    original.last_attempt_unix = UnixForDateUtc(2026, 12, 22);
    original.last_fetch_empty_or_failed = false;
    original.payload = MakeSamplePayload();
    // Add an older news item (21 days old on 2026-12-22, 35 days old on 2027-01-05).
    original.payload.news.push_back(bw::NewsItem{
        "older-news",
        "2026-12-01",
        "Earlier Update",
        "\xD0\xA0\xD1\x83\xD1\x81\xD1\x81\xD0\xBA\xD0\xB8\xD0\xB9 \xD1\x82\xD0\xB5\xD0\xBA\xD1\x81\xD1\x82",
        "https://basov.link/earlier",
        "ru",
        ""
    });

    BW_EXPECT(bw::SaveNewsCache(cache_file, original));
    const bw::NewsCache loaded = bw::LoadNewsCache(cache_file);
    BW_EXPECT(loaded == original);

    // 14 days later (2027-01-05): cache is STILL fresh (< 30 days TTL, no HTTP fetch needed),
    // yet reading the cache filters out 2026-12-01 (35 days old) while keeping 2026-12-22 (14 days old)
    // and keeping both permanent releases!
    const int64_t t_14d = UnixForDateUtc(2027, 1, 5);
    BW_EXPECT(!bw::ShouldFetchFeed(loaded, t_14d));

    const bw::FilteredFeed display_14d = bw::FilterFeedForDisplay(
        loaded.payload, "ru", bw::CivilFromUnixSeconds(t_14d));
    BW_EXPECT(display_14d.news.size() == 1);
    BW_EXPECT(display_14d.news[0].id == "uc-stage1");
    BW_EXPECT(display_14d.releases.size() == 2);

    // Corrupt cache file falls back cleanly to empty cache.
    {
        std::ofstream bad(cache_file, std::ios::binary | std::ios::trunc);
        bad << "{not valid json";
    }
    const bw::NewsCache corrupt_loaded = bw::LoadNewsCache(cache_file);
    BW_EXPECT(corrupt_loaded.payload.IsEmpty());
    BW_EXPECT(corrupt_loaded.last_attempt_unix == 0);

    std::error_code ec;
    std::filesystem::remove(cache_file, ec);
}

BW_TEST(NewsFeedClientAsyncLifecycleCacheAndManualRefresh) {
    const std::filesystem::path cache_file = MakeTempCachePath("client_lifecycle.json");
    std::atomic<int64_t> fake_now{UnixForDateUtc(2026, 12, 22, 10, 0, 0)};
    std::atomic<int> fetch_calls{0};
    std::string last_url;
    std::string last_if_none_match;
    uint32_t last_timeout_ms = 0;

    auto clock_fn = [&]() { return fake_now.load(); };

    // Phase 1: Initial launch with empty disk cache -> lazy fetch only AFTER NotifyFirstFrameRendered().
    {
        bw::NewsFeedConfig cfg{};
        cfg.cache_path = cache_file;
        cfg.language = "ru";

        auto fetcher = [&](std::string_view url, std::string_view inm,
                           uint32_t timeout_ms, const std::atomic<bool>&) -> bw::HttpFetchResult {
            ++fetch_calls;
            last_url = std::string(url);
            last_if_none_match = std::string(inm);
            last_timeout_ms = timeout_ms;

            bw::HttpFetchResult res{};
            res.outcome = bw::HttpFetchOutcome::Ok;
            res.status_code = 200;
            res.etag = "\"v1-etag\"";
            res.body = R"({
                "version": 1,
                "releases": [
                    {"id": "rel-1", "lang": "ru", "title": "Urban Chaos: BW", "subtitle": "Release", "url": "https://basov.link/uc"}
                ],
                "news": [
                    {"id": "news-old-soon", "date": "2026-12-01", "lang": "ru", "title": "Older", "url": "https://basov.link/n1"},
                    {"id": "news-fresh", "date": "2026-12-22", "lang": "ru", "title": "Fresh", "url": "https://basov.link/n2"}
                ]
            })";
            return res;
        };

        bw::NewsFeedClient client(cfg, fetcher, clock_fn);

        // Before first frame: zero network calls, empty snapshot so UI renders nothing.
        BW_EXPECT(fetch_calls.load() == 0);
        const bw::NewsFeedSnapshot before = client.GetSnapshot();
        BW_EXPECT(!before.HasContent());
        BW_EXPECT(before.state == bw::FeedFetchState::Idle);

        // First frame rendered -> triggers lazy background fetch.
        client.NotifyFirstFrameRendered();
        client.NotifyFirstFrameRendered(); // idempotent
        client.WaitForIdle();

        BW_EXPECT(fetch_calls.load() == 1);
        BW_EXPECT(last_url == bw::kNewsFeedUrl);
        BW_EXPECT(last_if_none_match.empty());
        BW_EXPECT(last_timeout_ms == bw::kNewsHttpTimeoutMs);

        const bw::NewsFeedSnapshot after = client.GetSnapshot();
        BW_EXPECT(after.HasContent());
        BW_EXPECT(after.state == bw::FeedFetchState::Ready);
        BW_EXPECT(after.feed.releases.size() == 1);
        BW_EXPECT(after.feed.news.size() == 2);
        BW_EXPECT(after.feed.news[0].id == "news-fresh");
    }

    // Phase 2: Relaunch 14 days later (2027-01-05) -> cache within 30-day TTL -> ZERO network calls,
    // yet 2026-12-01 (35 days old) is already filtered out at read time!
    fake_now.store(UnixForDateUtc(2027, 1, 5, 10, 0, 0));
    {
        bw::NewsFeedConfig cfg{};
        cfg.cache_path = cache_file;
        cfg.language = "ru";

        auto fetcher = [&](std::string_view, std::string_view inm,
                           uint32_t, const std::atomic<bool>&) -> bw::HttpFetchResult {
            ++fetch_calls;
            last_if_none_match = std::string(inm);
            bw::HttpFetchResult res{};
            res.outcome = bw::HttpFetchOutcome::NotModified;
            res.status_code = 304;
            return res;
        };

        bw::NewsFeedClient client(cfg, fetcher, clock_fn);
        client.NotifyFirstFrameRendered();
        client.WaitForIdle();

        BW_EXPECT(fetch_calls.load() == 1); // no fetch on fresh 30-day cache!

        const bw::NewsFeedSnapshot cached_snap = client.GetSnapshot();
        BW_EXPECT(cached_snap.HasContent());
        BW_EXPECT(cached_snap.feed.releases.size() == 1);
        BW_EXPECT(cached_snap.feed.news.size() == 1);
        BW_EXPECT(cached_snap.feed.news[0].id == "news-fresh");

        // Manual refresh via [R] bypasses 30-day TTL and sends If-None-Match.
        BW_EXPECT(client.RequestManualRefresh());
        client.WaitForIdle();

        BW_EXPECT(fetch_calls.load() == 2);
        BW_EXPECT(last_if_none_match == "\"v1-etag\"");
        const bw::NewsFeedSnapshot after_304 = client.GetSnapshot();
        BW_EXPECT(after_304.feed.releases.size() == 1);
        BW_EXPECT(after_304.feed.news.size() == 1);
    }

    // Phase 3: Offline / failure 24-hour backoff and recovery via manual [R] or after 24h.
    const std::filesystem::path offline_cache = MakeTempCachePath("client_offline.json");
    std::atomic<int> offline_calls{0};
    fake_now.store(UnixForDateUtc(2026, 12, 22, 10, 0, 0));

    {
        bw::NewsFeedConfig cfg{};
        cfg.cache_path = offline_cache;
        cfg.language = "en";

        auto failing_fetcher = [&](std::string_view, std::string_view,
                                   uint32_t, const std::atomic<bool>&) -> bw::HttpFetchResult {
            ++offline_calls;
            bw::HttpFetchResult res{};
            res.outcome = bw::HttpFetchOutcome::Failed;
            return res;
        };

        bw::NewsFeedClient client(cfg, failing_fetcher, clock_fn);
        client.NotifyFirstFrameRendered();
        client.WaitForIdle();

        BW_EXPECT(offline_calls.load() == 1);
        const bw::NewsFeedSnapshot snap = client.GetSnapshot();
        BW_EXPECT(!snap.HasContent());
        BW_EXPECT(snap.state == bw::FeedFetchState::OfflineOrEmpty);
    }

    // 12 hours later: still inside 24h failure backoff -> zero requests on startup.
    fake_now.store(UnixForDateUtc(2026, 12, 22, 22, 0, 0));
    {
        bw::NewsFeedConfig cfg{};
        cfg.cache_path = offline_cache;
        cfg.language = "en";

        auto recovery_fetcher = [&](std::string_view, std::string_view,
                                    uint32_t, const std::atomic<bool>&) -> bw::HttpFetchResult {
            ++offline_calls;
            bw::HttpFetchResult res{};
            res.outcome = bw::HttpFetchOutcome::Ok;
            res.status_code = 200;
            res.etag = "\"v2\"";
            res.body = R"({"version":1,"releases":[{"id":"uc","lang":"en","title":"Utopia City BW","url":"https://basov.link/uc"}],"news":[]})";
            return res;
        };

        bw::NewsFeedClient client(cfg, recovery_fetcher, clock_fn);
        client.NotifyFirstFrameRendered();
        client.WaitForIdle();
        BW_EXPECT(offline_calls.load() == 1); // backoff active!
        BW_EXPECT(!client.GetSnapshot().HasContent());

        // Explicit [R] manual refresh overrides 24h backoff and recovers immediately.
        BW_EXPECT(client.RequestManualRefresh());
        client.WaitForIdle();
        BW_EXPECT(offline_calls.load() == 2);
        const bw::NewsFeedSnapshot recovered = client.GetSnapshot();
        BW_EXPECT(recovered.HasContent());
        BW_EXPECT(recovered.state == bw::FeedFetchState::Ready);
        BW_EXPECT(recovered.feed.releases.size() == 1);
    }

    // Phase 4: Empty 200 OK response persists 24h backoff, then picks up published items after 24h.
    const std::filesystem::path empty_cache = MakeTempCachePath("client_empty.json");
    std::atomic<int> empty_calls{0};
    fake_now.store(UnixForDateUtc(2026, 12, 22, 10, 0, 0));

    {
        bw::NewsFeedConfig cfg{};
        cfg.cache_path = empty_cache;
        cfg.language = "en";

        auto empty_fetcher = [&](std::string_view, std::string_view,
                                 uint32_t, const std::atomic<bool>&) -> bw::HttpFetchResult {
            ++empty_calls;
            bw::HttpFetchResult res{};
            res.outcome = bw::HttpFetchOutcome::Ok;
            res.status_code = 200;
            res.etag = "\"empty-etag\"";
            res.body = R"({"version":1,"releases":[],"news":[]})";
            return res;
        };

        bw::NewsFeedClient client(cfg, empty_fetcher, clock_fn);
        client.NotifyFirstFrameRendered();
        client.WaitForIdle();
        BW_EXPECT(empty_calls.load() == 1);
        BW_EXPECT(!client.GetSnapshot().HasContent());
        BW_EXPECT(client.GetSnapshot().state == bw::FeedFetchState::OfflineOrEmpty);
    }

    // 23h59m later: still inside 24h empty backoff.
    fake_now.store(UnixForDateUtc(2026, 12, 23, 9, 59, 0));
    {
        bw::NewsFeedConfig cfg{};
        cfg.cache_path = empty_cache;
        cfg.language = "en";

        auto should_not_run = [&](std::string_view, std::string_view,
                                  uint32_t, const std::atomic<bool>&) -> bw::HttpFetchResult {
            ++empty_calls;
            return bw::HttpFetchResult{};
        };

        bw::NewsFeedClient client(cfg, should_not_run, clock_fn);
        client.NotifyFirstFrameRendered();
        client.WaitForIdle();
        BW_EXPECT(empty_calls.load() == 1);
    }

    // Exactly 24h later: backoff expired, fetches fresh published release (with empty If-None-Match).
    fake_now.store(UnixForDateUtc(2026, 12, 23, 10, 0, 0));
    {
        bw::NewsFeedConfig cfg{};
        cfg.cache_path = empty_cache;
        cfg.language = "en";

        std::string seen_inm = "sentinel";
        auto published_fetcher = [&](std::string_view, std::string_view inm,
                                     uint32_t, const std::atomic<bool>&) -> bw::HttpFetchResult {
            ++empty_calls;
            seen_inm = std::string(inm);
            bw::HttpFetchResult res{};
            res.outcome = bw::HttpFetchOutcome::Ok;
            res.status_code = 200;
            res.etag = "\"v3\"";
            res.body = R"({"version":1,"releases":[{"id":"r-new","lang":"all","title":"Launch","url":"https://basov.link/launch"}],"news":[{"id":"n-new","date":"2026-12-23","lang":"en","title":"News","url":"https://basov.link/n"}]})";
            return res;
        };

        bw::NewsFeedClient client(cfg, published_fetcher, clock_fn);
        client.NotifyFirstFrameRendered();
        client.WaitForIdle();
        BW_EXPECT(empty_calls.load() == 2);
        BW_EXPECT(seen_inm.empty());
        BW_EXPECT(client.GetSnapshot().feed.releases.size() == 1);
        BW_EXPECT(client.GetSnapshot().feed.news.size() == 1);

        // Live rollover while client stays open: 31 days later, news expires at read time, release stays!
        fake_now.store(UnixForDateUtc(2027, 1, 23, 10, 0, 0));
        const bw::NewsFeedSnapshot rolled = client.GetSnapshot();
        BW_EXPECT(rolled.feed.news.empty());
        BW_EXPECT(rolled.feed.releases.size() == 1);
    }

    // Phase 5: Concurrent manual refresh coalescing + clean Shutdown cancellation while fetch is in flight.
    const std::filesystem::path cancel_cache = MakeTempCachePath("client_cancel.json");
    {
        std::atomic<bool> entered_fetch{false};
        std::atomic<int> cancel_calls{0};
        bw::NewsFeedConfig cfg{};
        cfg.cache_path = cancel_cache;
        cfg.language = "en";

        auto blocking_fetcher = [&](std::string_view, std::string_view,
                                    uint32_t, const std::atomic<bool>& cancel_flag) -> bw::HttpFetchResult {
            ++cancel_calls;
            entered_fetch.store(true, std::memory_order_release);
            while (!cancel_flag.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            bw::HttpFetchResult res{};
            res.outcome = bw::HttpFetchOutcome::Cancelled;
            return res;
        };

        bw::NewsFeedClient client(cfg, blocking_fetcher, clock_fn);
        client.NotifyFirstFrameRendered();
        while (!entered_fetch.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        BW_EXPECT(client.IsFetching());
        // Coalesced: manual refresh while already fetching returns false without spawning a second thread.
        BW_EXPECT(!client.RequestManualRefresh());

        // Shutdown cancels in-flight fetch cleanly without hanging or writing a cache file.
        client.Shutdown();
        BW_EXPECT(!client.IsFetching());
        BW_EXPECT(cancel_calls.load() == 1);
        BW_EXPECT(!std::filesystem::exists(cancel_cache));
    }

    std::error_code ec;
    std::filesystem::remove(cache_file, ec);
    std::filesystem::remove(offline_cache, ec);
    std::filesystem::remove(empty_cache, ec);
    std::filesystem::remove(cancel_cache, ec);
}

BW_TEST(NewsFeedLargePayloadCacheRoundTripAndOversizedRejection) {
    const std::filesystem::path cache_file = MakeTempCachePath("large_cache.json");

    // Construct a valid minified HTTP JSON payload under kNewsMaxResponseBytes (256 KiB)
    // whose pretty-printed news_cache.json exceeds 256 KiB.
    std::string minified = R"({"version":1,"releases":[)";
    constexpr int kCount = 1600;
    for (int i = 0; i < kCount; ++i) {
        if (i > 0) {
            minified.push_back(',');
        }
        minified += R"({"id":"r)";
        minified += std::to_string(i);
        minified += R"(","lang":"all","title":"Release )";
        minified += std::to_string(i);
        minified += R"(","subtitle":"Basov Works entry","url":"https://basov.link/r/)";
        minified += std::to_string(i);
        minified += R"("})";
    }
    minified += R"(],"news":[]})";

    BW_EXPECT(minified.size() < bw::kNewsMaxResponseBytes);

    bw::FeedPayload parsed{};
    BW_EXPECT(bw::ParseFeedPayloadJson(minified, parsed));
    BW_EXPECT(parsed.releases.size() == static_cast<size_t>(kCount));

    bw::NewsCache cache{};
    cache.etag = "\"large-etag\"";
    cache.last_success_unix = UnixForDateUtc(2026, 12, 22);
    cache.last_attempt_unix = cache.last_success_unix;
    cache.payload = std::move(parsed);

    const std::string serialized = bw::SerializeNewsCacheJson(cache);
    // Verify formatted cache really exceeds the 256 KiB HTTP response cap yet stays under cache cap.
    BW_EXPECT(serialized.size() > bw::kNewsMaxResponseBytes);
    BW_EXPECT(serialized.size() < bw::kNewsMaxCacheFileBytes);

    BW_EXPECT(bw::SaveNewsCache(cache_file, cache));
    const bw::NewsCache reloaded = bw::LoadNewsCache(cache_file);
    BW_EXPECT(reloaded == cache);

    // Oversized cache file (> kNewsMaxCacheFileBytes) must be rejected cleanly.
    {
        std::ofstream big(cache_file, std::ios::binary | std::ios::trunc);
        const std::string pad(64 * 1024, ' ');
        for (size_t written = 0; written <= bw::kNewsMaxCacheFileBytes + 64; written += pad.size()) {
            big.write(pad.data(), static_cast<std::streamsize>(pad.size()));
        }
    }
    const bw::NewsCache oversized = bw::LoadNewsCache(cache_file);
    BW_EXPECT(oversized.payload.IsEmpty());
    BW_EXPECT(oversized.last_attempt_unix == 0);

    std::error_code ec;
    std::filesystem::remove(cache_file, ec);
}

namespace {

// Minimal local TCP tarpit server on 127.0.0.1:<ephemeral_port> that accepts connections
// and stalls without completing TLS/HTTP so real WinHTTP timeout & shutdown cancellation
// can be tested deterministically offline.
class LoopbackTarpitServer {
public:
    LoopbackTarpitServer() {
        WSADATA wsa{};
        wsa_ok_ = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
        if (!wsa_ok_) {
            return;
        }
        listen_sock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listen_sock_ == INVALID_SOCKET) {
            return;
        }

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0; // ephemeral port

        if (bind(listen_sock_, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(listen_sock_, 4) != 0) {
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
            return;
        }

        sockaddr_in bound{};
        int bound_len = sizeof(bound);
        if (getsockname(listen_sock_, reinterpret_cast<sockaddr*>(&bound), &bound_len) != 0) {
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
            return;
        }
        port_ = ntohs(bound.sin_port);

        server_thread_ = std::thread([this]() { Run(); });
    }

    ~LoopbackTarpitServer() {
        Stop();
        if (wsa_ok_) {
            WSACleanup();
        }
    }

    bool IsReady() const { return listen_sock_ != INVALID_SOCKET && port_ != 0; }
    uint16_t Port() const { return port_; }
    bool HasAcceptedClient() const { return accepted_.load(std::memory_order_acquire); }

    bool WaitUntilAccepted(int max_wait_ms) const {
        const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(max_wait_ms);
        while (std::chrono::steady_clock::now() < end) {
            if (accepted_.load(std::memory_order_acquire)) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        return accepted_.load(std::memory_order_acquire);
    }

    void Stop() {
        stop_.store(true, std::memory_order_release);
        if (server_thread_.joinable()) {
            server_thread_.join();
        }
        if (listen_sock_ != INVALID_SOCKET) {
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
        }
    }

private:
    void Run() {
        std::vector<SOCKET> held_clients;
        while (!stop_.load(std::memory_order_acquire)) {
            fd_set rfds{};
            FD_ZERO(&rfds);
            const SOCKET s = listen_sock_;
            if (s == INVALID_SOCKET) {
                break;
            }
            FD_SET(s, &rfds);
            timeval tv{};
            tv.tv_sec = 0;
            tv.tv_usec = 20000; // 20 ms
            const int ready = select(0, &rfds, nullptr, nullptr, &tv);
            if (ready > 0 && FD_ISSET(s, &rfds)) {
                SOCKET client = accept(s, nullptr, nullptr);
                if (client != INVALID_SOCKET) {
                    held_clients.push_back(client);
                    accepted_.store(true, std::memory_order_release);
                }
            } else if (ready == SOCKET_ERROR) {
                break;
            }
        }
        for (SOCKET c : held_clients) {
            closesocket(c);
        }
    }

    bool wsa_ok_ = false;
    SOCKET listen_sock_ = INVALID_SOCKET;
    uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::atomic<bool> accepted_{false};
    std::thread server_thread_;
};

} // namespace

BW_TEST(NewsFeedRealWinHttpTotalDeadlineOnHungPeer) {
    LoopbackTarpitServer server;
    BW_EXPECT(server.IsReady());
    if (!server.IsReady()) {
        return;
    }

    const std::filesystem::path cache_file = MakeTempCachePath("real_winhttp_timeout.json");
    bw::NewsFeedConfig cfg{};
    cfg.url = "https://127.0.0.1:" + std::to_string(server.Port()) + "/bw-news.json";
    cfg.cache_path = cache_file;
    cfg.language = "en";
    cfg.timeout_ms = 350;

    // Exercise the real WINHTTP_FLAG_ASYNC transport (custom_fetcher = nullptr).
    bw::NewsFeedClient client(cfg);
    const auto t_start = std::chrono::steady_clock::now();
    client.NotifyFirstFrameRendered();
    client.WaitForIdle();
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t_start).count();

    BW_EXPECT(server.HasAcceptedClient());
    BW_EXPECT(elapsed_ms >= 250);
    BW_EXPECT(elapsed_ms < 850);
    const bw::NewsFeedSnapshot snap = client.GetSnapshot();
    BW_EXPECT(!snap.HasContent());
    BW_EXPECT(snap.state == bw::FeedFetchState::OfflineOrEmpty);

    server.Stop();
    std::error_code ec;
    std::filesystem::remove(cache_file, ec);
}

BW_TEST(NewsFeedRealWinHttpShutdownCancelsInFlightRequest) {
    LoopbackTarpitServer server;
    BW_EXPECT(server.IsReady());
    if (!server.IsReady()) {
        return;
    }

    const std::filesystem::path cache_file = MakeTempCachePath("real_winhttp_shutdown.json");
    bw::NewsFeedConfig cfg{};
    cfg.url = "https://127.0.0.1:" + std::to_string(server.Port()) + "/bw-news.json";
    cfg.cache_path = cache_file;
    cfg.language = "en";
    cfg.timeout_ms = 5000; // long timeout so Shutdown() must actively cancel the in-flight request

    // Exercise the real WINHTTP_FLAG_ASYNC transport (custom_fetcher = nullptr).
    bw::NewsFeedClient client(cfg);
    client.NotifyFirstFrameRendered();
    BW_EXPECT(server.WaitUntilAccepted(2000));
    BW_EXPECT(client.IsFetching());

    const auto t_cancel_start = std::chrono::steady_clock::now();
    client.Shutdown();
    const auto cancel_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t_cancel_start).count();

    BW_EXPECT(!client.IsFetching());
    BW_EXPECT(cancel_ms < 500);
    // Cancelled fetch must not persist a failure backoff cache file.
    BW_EXPECT(!std::filesystem::exists(cache_file));

    server.Stop();
    std::error_code ec;
    std::filesystem::remove(cache_file, ec);
}

BW_TEST(NewsFeedTotalDeadlineRejectsLateMultiStage304AndOk) {
    const std::filesystem::path cache_file = MakeTempCachePath("multi_stage_late_304.json");
    const int64_t t_initial = UnixForDateUtc(2026, 12, 1, 10, 0, 0);
    const int64_t t_expired = t_initial + bw::kNewsCacheTtlSeconds + 60;

    // Seed an expired valid cache with an ETag so a refresh will send If-None-Match.
    bw::NewsCache seeded{};
    seeded.etag = "\"etag-old\"";
    seeded.last_success_unix = t_initial;
    seeded.last_attempt_unix = t_initial;
    seeded.last_fetch_empty_or_failed = false;
    seeded.payload.releases.push_back(bw::ReleaseItem{
        "rel-1", "Urban Chaos BW", "Permanent", "https://basov.link/uc", "en", ""
    });
    BW_EXPECT(bw::SaveNewsCache(cache_file, seeded));

    // Simulate two request stages (e.g. connect + headers) each under timeout_ms (150ms),
    // but whose combined duration (110ms + 110ms = 220ms) exceeds the 150ms total deadline
    // before delivering a late 304 Not Modified.
    {
        bw::NewsFeedConfig cfg{};
        cfg.cache_path = cache_file;
        cfg.language = "en";
        cfg.timeout_ms = 150;

        auto slow_304_fetcher = [](std::string_view, std::string_view,
                                   uint32_t, const std::atomic<bool>&) -> bw::HttpFetchResult {
            std::this_thread::sleep_for(std::chrono::milliseconds(110));
            std::this_thread::sleep_for(std::chrono::milliseconds(110));
            bw::HttpFetchResult res{};
            res.outcome = bw::HttpFetchOutcome::NotModified;
            res.status_code = 304;
            return res;
        };

        bw::NewsFeedClient client(cfg, slow_304_fetcher, [t_expired]() { return t_expired; });
        client.NotifyFirstFrameRendered();
        client.WaitForIdle();

        // Late 304 must be rejected as failure: old payload stays preserved, but last_success_unix
        // must NOT advance and 24h failure backoff must be recorded.
        const bw::NewsCache after = bw::LoadNewsCache(cache_file);
        BW_EXPECT(after.last_success_unix == t_initial);
        BW_EXPECT(after.last_attempt_unix == t_expired);
        BW_EXPECT(after.last_fetch_empty_or_failed);
        BW_EXPECT(after.payload.releases.size() == 1);
    }

    // Same multi-stage cumulative overrun returning a late 200 OK must also be rejected.
    {
        bw::NewsFeedConfig cfg{};
        cfg.cache_path = cache_file;
        cfg.language = "en";
        cfg.timeout_ms = 150;

        auto slow_200_fetcher = [](std::string_view, std::string_view,
                                   uint32_t, const std::atomic<bool>&) -> bw::HttpFetchResult {
            std::this_thread::sleep_for(std::chrono::milliseconds(110));
            std::this_thread::sleep_for(std::chrono::milliseconds(110));
            bw::HttpFetchResult res{};
            res.outcome = bw::HttpFetchOutcome::Ok;
            res.status_code = 200;
            res.etag = "\"etag-late\"";
            res.body = R"({"version":1,"releases":[{"id":"r2","lang":"en","title":"Late","url":"https://basov.link/late"}],"news":[]})";
            return res;
        };

        bw::NewsFeedClient client(cfg, slow_200_fetcher, [t_expired]() { return t_expired + 10; });
        BW_EXPECT(client.RequestManualRefresh());
        client.WaitForIdle();

        const bw::NewsCache after = bw::LoadNewsCache(cache_file);
        BW_EXPECT(after.last_success_unix == t_initial);
        BW_EXPECT(after.etag == "\"etag-old\"");
        BW_EXPECT(after.last_fetch_empty_or_failed);
        BW_EXPECT(after.payload.releases.size() == 1);
        BW_EXPECT(after.payload.releases[0].id == "rel-1");
    }

    std::error_code ec;
    std::filesystem::remove(cache_file, ec);
}
