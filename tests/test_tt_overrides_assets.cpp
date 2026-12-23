#include "test_harness.h"

#include "common/bw_game_env.h"
#include "hook/patch_tt_overlay.h"

#include <windows.h>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

struct TtEntry {
    std::string block;
    std::string key;
    std::string raw_value; // raw inner text between quotes (escape sequences preserved)
    size_t line = 1u;
};

struct TtValidationResult {
    bool ok = true;
    std::vector<std::string> errors;
    std::vector<TtEntry> entries;
};

bool IsIdentStart(char c) noexcept {
    const unsigned char uc = static_cast<unsigned char>(c);
    return (uc >= 'A' && uc <= 'Z') || (uc >= 'a' && uc <= 'z') || uc == '_';
}

bool IsIdentContinue(char c) noexcept {
    const unsigned char uc = static_cast<unsigned char>(c);
    return IsIdentStart(c) || (uc >= '0' && uc <= '9');
}

std::string ToLowerAscii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) {
        if (c >= 'A' && c <= 'Z') {
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            out.push_back(c);
        }
    }
    return out;
}

bool ReadFileBytes(const std::filesystem::path& path, std::string& out) {
    out.clear();
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        return false;
    }
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

std::string GetEnvTrimmed(const char* name) {
    const char* val = std::getenv(name);
    if (!val) {
        return {};
    }
    std::string s(val);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    size_t start = 0u;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t')) {
        ++start;
    }
    return s.substr(start);
}

std::filesystem::path GetRepoRoot() {
    return std::filesystem::path(__FILE__).parent_path().parent_path();
}

std::string JoinErrors(const std::vector<std::string>& errors) {
    std::string joined;
    for (size_t i = 0u; i < errors.size(); ++i) {
        if (i > 0u) {
            joined += "; ";
        }
        joined += errors[i];
    }
    return joined;
}

bool DecodeCp1251Strict(std::string_view bytes, std::wstring& out_wide) {
    out_wide.clear();
    if (bytes.empty()) {
        return true;
    }
    const int needed = MultiByteToWideChar(
        1251u, MB_ERR_INVALID_CHARS, bytes.data(), static_cast<int>(bytes.size()), nullptr, 0);
    if (needed <= 0) {
        return false;
    }
    out_wide.resize(static_cast<size_t>(needed));
    const int written = MultiByteToWideChar(
        1251u, MB_ERR_INVALID_CHARS, bytes.data(), static_cast<int>(bytes.size()),
        out_wide.data(), needed);
    if (written != needed) {
        out_wide.clear();
        return false;
    }
    return true;
}

// Validates strict Windows-1251 ANSI byte hygiene, CRLF line endings, zero em dashes,
// and exact `Top { <Block> { string <Key> = "<Value>"; } }` .tt overlay syntax.
TtValidationResult ValidateTtOverlayContent(std::string_view raw, bool allow_cp1251_cyrillic) {
    TtValidationResult res{};
    auto fail = [&](std::string msg) {
        res.ok = false;
        res.errors.push_back(std::move(msg));
    };

    if (raw.empty()) {
        fail("file is empty");
        return res;
    }

    // 1. Reject UTF-8 and UTF-16 BOMs.
    if (raw.size() >= 3u &&
        static_cast<unsigned char>(raw[0]) == 0xEFu &&
        static_cast<unsigned char>(raw[1]) == 0xBBu &&
        static_cast<unsigned char>(raw[2]) == 0xBFu) {
        fail("UTF-8 BOM is forbidden");
    }
    if (raw.size() >= 2u &&
        ((static_cast<unsigned char>(raw[0]) == 0xFFu && static_cast<unsigned char>(raw[1]) == 0xFEu) ||
         (static_cast<unsigned char>(raw[0]) == 0xFEu && static_cast<unsigned char>(raw[1]) == 0xFFu))) {
        fail("UTF-16 BOM is forbidden");
    }

    // 2. Reject UTF-8 em dash (U+2014 = E2 80 94).
    if (raw.find("\xE2\x80\x94") != std::string_view::npos) {
        fail("UTF-8 em dash (E2 80 94) is forbidden");
    }

    // 3. Scan every byte for CRLF hygiene, control bytes, CP1251 em dash (0x97),
    //    UTF-8 multibyte Cyrillic (D0/D1 + 80..BF), and codepage range.
    size_t crlf_count = 0u;
    size_t line = 1u;
    for (size_t i = 0u; i < raw.size(); ++i) {
        const unsigned char b = static_cast<unsigned char>(raw[i]);
        if (b == 0x00u) {
            fail("embedded NUL byte at offset " + std::to_string(i));
            break;
        }
        if (b == '\r') {
            if (i + 1u >= raw.size() || raw[i + 1u] != '\n') {
                fail("bare CR without LF at line " + std::to_string(line));
            }
            continue;
        }
        if (b == '\n') {
            if (i == 0u || raw[i - 1u] != '\r') {
                fail("bare LF without CR at line " + std::to_string(line));
            } else {
                ++crlf_count;
            }
            ++line;
            continue;
        }
        if ((b < 0x20u && b != '\t') || b == 0x7Fu) {
            fail("disallowed control byte at line " + std::to_string(line));
            continue;
        }
        if (b == 0x97u) {
            fail("CP1251 em dash (0x97) is forbidden at line " + std::to_string(line));
            continue;
        }
        if ((b == 0xD0u || b == 0xD1u) && i + 1u < raw.size()) {
            const unsigned char next = static_cast<unsigned char>(raw[i + 1u]);
            if (next >= 0x80u && next <= 0xBFu) {
                fail("UTF-8 multibyte Cyrillic sequence detected at line " + std::to_string(line));
                ++i;
                continue;
            }
        }
        if (b >= 0x80u) {
            char hex_byte[8]{};
            std::snprintf(hex_byte, sizeof(hex_byte), "0x%02X", static_cast<unsigned int>(b));
            if (!allow_cp1251_cyrillic) {
                fail(std::string("non-ASCII byte ") + hex_byte +
                     " in English .tt file at line " + std::to_string(line));
            } else if (b < 0xC0u) {
                // Disallow 0x80..0xBF (including CP1251 smart quotes 0x91..0x94, en-dash 0x96,
                // em-dash 0x97, and UTF-8 continuation bytes) so only strict CP1251 Russian
                // letters (0xC0..0xFF) appear in non-ASCII positions.
                fail(std::string("unexpected non-Cyrillic high byte ") + hex_byte +
                     " at line " + std::to_string(line));
            }
        }
    }

    if (crlf_count == 0u || raw.size() < 2u ||
        raw[raw.size() - 2u] != '\r' || raw[raw.size() - 1u] != '\n') {
        fail("file must use CRLF line endings and end with CRLF");
    }

    // 4. Tokenize & strictly parse `Top { <Block> { string <Key> = "<Value>"; } }`.
    enum class TokKind { Ident, LBrace, RBrace, Equal, Semi, StringLit };
    struct Tok {
        TokKind kind = TokKind::Ident;
        std::string text;
        size_t line = 1u;
    };

    std::vector<Tok> tokens;
    size_t pos = 0u;
    size_t tok_line = 1u;
    while (pos < raw.size()) {
        const char c = raw[pos];
        if (c == '\n') {
            ++tok_line;
            ++pos;
            continue;
        }
        if (c == ' ' || c == '\t' || c == '\r') {
            ++pos;
            continue;
        }
        if (c == '{') {
            tokens.push_back({TokKind::LBrace, "{", tok_line});
            ++pos;
            continue;
        }
        if (c == '}') {
            tokens.push_back({TokKind::RBrace, "}", tok_line});
            ++pos;
            continue;
        }
        if (c == '=') {
            tokens.push_back({TokKind::Equal, "=", tok_line});
            ++pos;
            continue;
        }
        if (c == ';') {
            tokens.push_back({TokKind::Semi, ";", tok_line});
            ++pos;
            continue;
        }
        if (c == '"') {
            const size_t start_line = tok_line;
            ++pos;
            std::string val;
            bool closed = false;
            while (pos < raw.size()) {
                const char sc = raw[pos];
                if (sc == '\r' || sc == '\n') {
                    fail("raw unescaped newline inside string literal at line " +
                         std::to_string(start_line));
                    break;
                }
                if (sc == '\\') {
                    if (pos + 1u >= raw.size()) {
                        fail("dangling backslash at EOF in string literal at line " +
                             std::to_string(start_line));
                        break;
                    }
                    val.push_back(sc);
                    val.push_back(raw[pos + 1u]);
                    pos += 2u;
                    continue;
                }
                if (sc == '"') {
                    ++pos;
                    closed = true;
                    break;
                }
                val.push_back(sc);
                ++pos;
            }
            if (!closed) {
                fail("unterminated string literal at line " + std::to_string(start_line));
                return res;
            }
            tokens.push_back({TokKind::StringLit, std::move(val), start_line});
            continue;
        }
        if (IsIdentStart(c)) {
            const size_t start = pos;
            while (pos < raw.size() && IsIdentContinue(raw[pos])) {
                ++pos;
            }
            tokens.push_back({TokKind::Ident, std::string(raw.substr(start, pos - start)), tok_line});
            continue;
        }
        fail("unexpected character '" + std::string(1u, c) + "' at line " + std::to_string(tok_line));
        return res;
    }

    size_t idx = 0u;
    auto expect_kind = [&](TokKind k, std::string_view desc) -> const Tok* {
        if (idx >= tokens.size() || tokens[idx].kind != k) {
            const size_t err_line = (idx < tokens.size()) ? tokens[idx].line : tok_line;
            fail("expected " + std::string(desc) + " at line " + std::to_string(err_line));
            return nullptr;
        }
        return &tokens[idx++];
    };

    const Tok* root_ident = expect_kind(TokKind::Ident, "'Top' root identifier");
    if (!root_ident || root_ident->text != "Top") {
        if (root_ident) {
            fail("root block must be 'Top', got '" + root_ident->text + "'");
        }
        return res;
    }
    if (!expect_kind(TokKind::LBrace, "'{' after Top")) {
        return res;
    }

    std::set<std::pair<std::string, std::string>> seen_pairs;
    size_t block_count = 0u;

    while (idx < tokens.size() && tokens[idx].kind != TokKind::RBrace) {
        const Tok* blk_ident = expect_kind(TokKind::Ident, "block identifier");
        if (!blk_ident) {
            return res;
        }
        if (!expect_kind(TokKind::LBrace, "'{' after block name")) {
            return res;
        }
        ++block_count;

        size_t keys_in_block = 0u;
        while (idx < tokens.size() && tokens[idx].kind != TokKind::RBrace) {
            const Tok* type_tok = expect_kind(TokKind::Ident, "'string' type keyword");
            if (!type_tok || type_tok->text != "string") {
                if (type_tok) {
                    fail("expected 'string' keyword at line " + std::to_string(type_tok->line) +
                         ", got '" + type_tok->text + "'");
                }
                return res;
            }
            const Tok* key_tok = expect_kind(TokKind::Ident, "key identifier");
            if (!key_tok) {
                return res;
            }
            if (!expect_kind(TokKind::Equal, "'='")) {
                return res;
            }
            const Tok* val_tok = expect_kind(TokKind::StringLit, "quoted string value");
            if (!val_tok) {
                return res;
            }
            if (!expect_kind(TokKind::Semi, "';'")) {
                return res;
            }

            const std::pair<std::string, std::string> pair_key{blk_ident->text, key_tok->text};
            if (!seen_pairs.insert(pair_key).second) {
                fail("duplicate (block, key) entry '" + blk_ident->text + "." + key_tok->text +
                     "' at line " + std::to_string(key_tok->line));
            }
            res.entries.push_back(TtEntry{
                blk_ident->text,
                key_tok->text,
                val_tok->text,
                key_tok->line
            });
            ++keys_in_block;
        }

        if (keys_in_block == 0u) {
            fail("empty block '" + blk_ident->text + "'");
        }
        if (!expect_kind(TokKind::RBrace, "'}' closing block '" + blk_ident->text + "'")) {
            return res;
        }
    }

    if (block_count == 0u) {
        fail("Top block contains no child blocks");
    }
    if (!expect_kind(TokKind::RBrace, "'}' closing Top")) {
        return res;
    }
    if (idx != tokens.size()) {
        fail("unexpected trailing token '" + tokens[idx].text + "' at line " +
             std::to_string(tokens[idx].line));
    }

    return res;
}

// Lenient scanner for stock retail .tt files (handles retail `#` and `//` comments and
// multi-line string values in stock artefacts.tt) used solely for optional cross-checking
// that every overridden (block, key) exists verbatim in the pristine game depot.
bool ExtractStockRetailTtKeys(const std::filesystem::path& stock_path,
                              std::set<std::pair<std::string, std::string>>& out_pairs) {
    out_pairs.clear();
    std::string raw;
    if (!ReadFileBytes(stock_path, raw)) {
        return false;
    }

    std::vector<std::string> toks;
    size_t pos = 0u;
    while (pos < raw.size()) {
        const char c = raw[pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            ++pos;
            continue;
        }
        if (c == '#' || (c == '/' && pos + 1u < raw.size() && raw[pos + 1u] == '/')) {
            while (pos < raw.size() && raw[pos] != '\n') {
                ++pos;
            }
            continue;
        }
        if (c == '"') {
            ++pos;
            while (pos < raw.size()) {
                if (raw[pos] == '\\' && pos + 1u < raw.size()) {
                    pos += 2u;
                    continue;
                }
                if (raw[pos] == '"') {
                    ++pos;
                    break;
                }
                ++pos;
            }
            toks.push_back("\"\"");
            continue;
        }
        if (c == '{' || c == '}' || c == '=' || c == ';') {
            toks.push_back(std::string(1u, c));
            ++pos;
            continue;
        }
        if (IsIdentStart(c)) {
            const size_t start = pos;
            while (pos < raw.size() && IsIdentContinue(raw[pos])) {
                ++pos;
            }
            toks.push_back(raw.substr(start, pos - start));
            continue;
        }
        ++pos;
    }

    int depth = 0;
    std::string current_block;
    for (size_t i = 0u; i < toks.size(); ++i) {
        if (toks[i] == "{") {
            ++depth;
            if (depth == 2 && i > 0u) {
                current_block = toks[i - 1u];
            }
        } else if (toks[i] == "}") {
            if (depth == 2) {
                current_block.clear();
            }
            --depth;
        } else if (depth == 2 && toks[i] == "string" && i + 2u < toks.size() && toks[i + 2u] == "=") {
            out_pairs.emplace(current_block, toks[i + 1u]);
            i += 2u;
        }
    }
    return !out_pairs.empty();
}

// Returns true if text contains "barret" NOT immediately followed by 't' (the stock typo).
bool ContainsSingleTBarret(std::string_view text) {
    const std::string lower = ToLowerAscii(text);
    size_t pos = 0u;
    while ((pos = lower.find("barret", pos)) != std::string::npos) {
        const size_t after = pos + 6u;
        if (after >= lower.size() || lower[after] != 't') {
            return true;
        }
        pos = after;
    }
    return false;
}

} // namespace

BW_TEST(TtOverridesParserAndHygieneSelfChecks) {
    // 1. Valid ASCII EN overlay passes.
    {
        const auto ok = ValidateTtOverlayContent(
            "Top\r\n{\r\n  Pager\r\n  {\r\n    string k1 = \"Hello\\nWorld\";\r\n  }\r\n}\r\n",
            false);
        BW_EXPECT_MSG(ok.ok, JoinErrors(ok.errors));
        BW_EXPECT(ok.entries.size() == 1u);
        if (ok.entries.size() == 1u) {
            BW_EXPECT(ok.entries[0].block == "Pager");
            BW_EXPECT(ok.entries[0].key == "k1");
            BW_EXPECT(ok.entries[0].raw_value == "Hello\\nWorld");
        }
    }

    // 2. Valid Windows-1251 RU overlay ("Привет" = CF F0 E8 E2 E5 F2) passes.
    {
        const std::string ru_ok =
            "Top\r\n{\r\n  Pager\r\n  {\r\n    string k1 = \"\xCF\xF0\xE8\xE2\xE5\xF2\";\r\n  }\r\n}\r\n";
        const auto ok = ValidateTtOverlayContent(ru_ok, true);
        BW_EXPECT_MSG(ok.ok, JoinErrors(ok.errors));
        BW_EXPECT(ok.entries.size() == 1u);
        if (ok.entries.size() == 1u) {
            std::wstring decoded;
            BW_EXPECT(DecodeCp1251Strict(ok.entries[0].raw_value, decoded));
            BW_EXPECT(decoded == L"Привет");
        }
        // Same CP1251 Cyrillic must be rejected when validating EN ASCII-only files,
        // and error diagnostics must format byte values in true hex (0xCF, not 0x207).
        const auto en_reject = ValidateTtOverlayContent(ru_ok, false);
        BW_EXPECT(!en_reject.ok);
        const std::string en_err = JoinErrors(en_reject.errors);
        BW_EXPECT_MSG(en_err.find("0xCF") != std::string::npos, en_err);
        BW_EXPECT_MSG(en_err.find("0x207") == std::string::npos, en_err);
    }

    // 3. Rejects UTF-8 BOM, UTF-8 multibyte Cyrillic, CP1251 0x97 em dash, UTF-8 em dash, bare LF.
    BW_EXPECT(!ValidateTtOverlayContent(
        "\xEF\xBB\xBFTop\r\n{\r\n  Pager\r\n  {\r\n    string k = \"a\";\r\n  }\r\n}\r\n", false).ok);
    BW_EXPECT(!ValidateTtOverlayContent(
        "Top\r\n{\r\n  Pager\r\n  {\r\n    string k = \"\xD0\x9F\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82\";\r\n  }\r\n}\r\n", true).ok);
    BW_EXPECT(!ValidateTtOverlayContent(
        "Top\r\n{\r\n  Pager\r\n  {\r\n    string k = \"a \x97 b\";\r\n  }\r\n}\r\n", true).ok);
    BW_EXPECT(!ValidateTtOverlayContent(
        "Top\r\n{\r\n  Pager\r\n  {\r\n    string k = \"a \xE2\x80\x94 b\";\r\n  }\r\n}\r\n", true).ok);
    BW_EXPECT(!ValidateTtOverlayContent(
        "Top\n{\n  Pager\n  {\n    string k = \"a\";\n  }\n}\n", false).ok);

    // 4. Rejects syntax errors: unbalanced braces, missing 'string', missing ';', duplicate keys, wrong root.
    BW_EXPECT(!ValidateTtOverlayContent(
        "Top\r\n{\r\n  Pager\r\n  {\r\n    string k = \"a\";\r\n  }\r\n", false).ok);
    BW_EXPECT(!ValidateTtOverlayContent(
        "Top\r\n{\r\n  Pager\r\n  {\r\n    k = \"a\";\r\n  }\r\n}\r\n", false).ok);
    BW_EXPECT(!ValidateTtOverlayContent(
        "Top\r\n{\r\n  Pager\r\n  {\r\n    string k = \"a\"\r\n  }\r\n}\r\n", false).ok);
    BW_EXPECT(!ValidateTtOverlayContent(
        "Top\r\n{\r\n  Pager\r\n  {\r\n    string k = \"a\";\r\n    string k = \"b\";\r\n  }\r\n}\r\n", false).ok);
    BW_EXPECT(!ValidateTtOverlayContent(
        "Root\r\n{\r\n  Pager\r\n  {\r\n    string k = \"a\";\r\n  }\r\n}\r\n", false).ok);
}

BW_TEST(TtOverridesAssetsInventoryAndOverlayResolution) {
    const std::filesystem::path repo_root = GetRepoRoot();
    const std::filesystem::path overrides_dir = repo_root / "bw_data_original" / "tt_overrides";
    BW_EXPECT_MSG(std::filesystem::is_directory(overrides_dir),
                  "Missing bw_data_original/tt_overrides directory");

    // 1. Exact 5-file canonical lowercase inventory on disk (no extra or misnamed files).
    const std::set<std::string> expected_files = {
        "artefacts_en.tt",
        "guimessages_en.tt",
        "guimessages_ru.tt",
        "pager_en.tt",
        "pager_ru.tt",
    };

    std::set<std::string> actual_files;
    for (const auto& entry : std::filesystem::directory_iterator(overrides_dir)) {
        BW_EXPECT_MSG(entry.is_regular_file(),
                      "Unexpected non-regular entry in tt_overrides: " + entry.path().string());
        const std::string fname = entry.path().filename().string();
        BW_EXPECT_MSG(fname == ToLowerAscii(fname),
                      "Overlay filename must be canonical lowercase: " + fname);
        actual_files.insert(fname);
    }
    BW_EXPECT(actual_files == expected_files);

    // 2. Path resolution through patch_tt_overlay for Steam EN and Steam RU depots
    //    across both LaunchMode::Original and LaunchMode::Edition.
    const std::string_view en_loc = bw::EditionToDefaultLocale(bw::GameEdition::SteamEn2006);
    const std::string_view ru_loc = bw::EditionToDefaultLocale(bw::GameEdition::SteamRu2005);
    BW_EXPECT(en_loc == "en");
    BW_EXPECT(ru_loc == "ru");

    struct ResolutionCase {
        std::string_view stock_path;
        std::string_view locale;
        std::string_view expected_filename; // empty => expect 0 overlays
    };

    static constexpr ResolutionCase kCases[] = {
        {"translations/pager.tt", "en", "pager_en.tt"},
        {"translations\\Pager.tt", "en", "pager_en.tt"},
        {"translations/pager.tt", "ru", "pager_ru.tt"},
        {"translations\\PAGER.TT", "ru", "pager_ru.tt"},
        {"translations/GUIMessages.tt", "en", "guimessages_en.tt"},
        {"translations\\guimessages.tt", "en", "guimessages_en.tt"},
        {"translations/GUIMessages.tt", "ru", "guimessages_ru.tt"},
        {"translations\\guimessages.tt", "ru", "guimessages_ru.tt"},
        {"translations/artefacts.tt", "en", "artefacts_en.tt"},
        {"translations\\Artefacts.tt", "en", "artefacts_en.tt"},
        {"translations/artefacts.tt", "ru", ""},
        // Untouched tables must not resolve any overlay.
        {"translations/base.tt", "en", ""},
        {"translations/base.tt", "ru", ""},
        {"translations/gui.tt", "en", ""},
        {"translations/gui.tt", "ru", ""},
        {"translations/ai.tt", "en", ""},
        {"translations/ai.tt", "ru", ""},
        {"translations/interactions.tt", "en", ""},
        {"translations/interactions.tt", "ru", ""},
        {"translations/crosshair.tt", "en", ""},
        {"translations/crosshair.tt", "ru", ""},
        {"translations/game.tt", "en", ""},
        {"translations/game.tt", "ru", ""},
    };

    for (bw::LaunchMode mode : {bw::LaunchMode::Original, bw::LaunchMode::Edition}) {
        for (const auto& c : kCases) {
            const auto cands = bw::ResolveTtOverlayCandidates(
                repo_root, c.stock_path, mode, c.locale, /*check_disk_exists=*/true);
            if (c.expected_filename.empty()) {
                BW_EXPECT_MSG(cands.empty(),
                              "Expected 0 overlays for " + std::string(c.stock_path) +
                                  " (" + std::string(c.locale) + ")");
            } else {
                BW_EXPECT_MSG(cands.size() == 1u,
                              "Expected 1 overlay for " + std::string(c.stock_path) +
                                  " (" + std::string(c.locale) + ")");
                if (cands.size() == 1u) {
                    BW_EXPECT(cands[0].layer == bw::BridgeLayer::Original);
                    BW_EXPECT(cands[0].is_locale_specific);
                    BW_EXPECT(cands[0].disk_path.filename().string() == c.expected_filename);
                    BW_EXPECT(cands[0].engine_tm_path.rfind("$/", 0) == 0);
                    BW_EXPECT(cands[0].engine_tm_path.size() < bw::kTmFileNameCapacity);
                }
            }
        }
    }
}

BW_TEST(TtOverridesAssetsHygieneSyntaxAndCleanRoomContracts) {
    const std::filesystem::path repo_root = GetRepoRoot();
    const std::filesystem::path overrides_dir = repo_root / "bw_data_original" / "tt_overrides";

    auto load_and_validate = [&](const char* filename,
                                 bool allow_cp1251_cyrillic,
                                 size_t expected_key_count,
                                 std::map<std::pair<std::string, std::string>, std::string>& out_map) {
        out_map.clear();
        std::string raw;
        const std::filesystem::path p = overrides_dir / filename;
        BW_EXPECT_MSG(ReadFileBytes(p, raw), "Failed to read " + p.string());
        // Clean-room key-only bound: none of the minimal overlay files may approach full retail size.
        BW_EXPECT_MSG(raw.size() > 0u && raw.size() < 2048u,
                      std::string(filename) + ": unexpected clean-room byte size " + std::to_string(raw.size()));

        const auto v = ValidateTtOverlayContent(raw, allow_cp1251_cyrillic);
        BW_EXPECT_MSG(v.ok, std::string(filename) + ": " + JoinErrors(v.errors));
        BW_EXPECT_MSG(v.entries.size() == expected_key_count,
                      std::string(filename) + ": expected " + std::to_string(expected_key_count) +
                          " keys, got " + std::to_string(v.entries.size()));
        for (const auto& e : v.entries) {
            out_map.emplace(std::make_pair(e.block, e.key), e.raw_value);
        }
    };

    // 1. pager_en.tt: strictly 7 keys in Top { Pager { ... } }
    std::map<std::pair<std::string, std::string>, std::string> pager_en;
    load_and_validate("pager_en.tt", /*allow_cp1251_cyrillic=*/false, 7u, pager_en);
    {
        const std::set<std::pair<std::string, std::string>> expected_keys = {
            {"Pager", "Message_tutorial_01"},
            {"Pager", "weapon3"},
            {"Pager", "weapon4"},
            {"Pager", "Message_lunch_07"},
            {"Pager", "Message_city_02"},
            {"Pager", "GetAccel"},
            {"Pager", "player_got_first_bonus"},
        };
        std::set<std::pair<std::string, std::string>> actual_keys;
        for (const auto& kv : pager_en) {
            actual_keys.insert(kv.first);
        }
        BW_EXPECT(actual_keys == expected_keys);

        if (actual_keys == expected_keys) {
            const std::string& tut = pager_en.at({"Pager", "Message_tutorial_01"});
            BW_EXPECT(tut.rfind("[Tutorial]", 0) == 0);
            BW_EXPECT(tut.find("'E'") != std::string::npos);
            BW_EXPECT(tut.find("Enter") == std::string::npos);

            const std::string& w3 = pager_en.at({"Pager", "weapon3"});
            BW_EXPECT(w3.find("under-barrel grenade launcher") != std::string::npos);
            BW_EXPECT(ToLowerAscii(w3).find("cup discharge") == std::string::npos);

            const std::string& w4 = pager_en.at({"Pager", "weapon4"});
            BW_EXPECT(w4.find("Barrett") != std::string::npos);
            BW_EXPECT(!ContainsSingleTBarret(w4));
            BW_EXPECT(ToLowerAscii(w4).find("barett") == std::string::npos);

            const std::string& lunch = pager_en.at({"Pager", "Message_lunch_07"});
            BW_EXPECT(lunch.rfind("[]", 0) == 0);
            BW_EXPECT(lunch.find(". He might be there.") != std::string::npos);

            const std::string& city = pager_en.at({"Pager", "Message_city_02"});
            BW_EXPECT(city.rfind("[City]", 0) == 0);
            BW_EXPECT(city.find("its base stations,") != std::string::npos);
            BW_EXPECT(city.find("it's base stations") == std::string::npos);

            const std::string& accel = pager_en.at({"Pager", "GetAccel"});
            BW_EXPECT(accel.find("faster than") != std::string::npos);
            BW_EXPECT(accel.find("faster then") == std::string::npos);

            const std::string& bonus = pager_en.at({"Pager", "player_got_first_bonus"});
            BW_EXPECT(bonus.find("  ") == std::string::npos);
        }
    }

    // 2. pager_ru.tt: strictly 5 keys in Top { Pager { ... } }, strict Windows-1251
    std::map<std::pair<std::string, std::string>, std::string> pager_ru;
    load_and_validate("pager_ru.tt", /*allow_cp1251_cyrillic=*/true, 5u, pager_ru);
    {
        const std::set<std::pair<std::string, std::string>> expected_keys = {
            {"Pager", "Message_tutorial_01"},
            {"Pager", "Message_teleport_control"},
            {"Pager", "Message_hotel_06"},
            {"Pager", "Message_bank_08"},
            {"Pager", "player_got_first_bonus"},
        };
        std::set<std::pair<std::string, std::string>> actual_keys;
        for (const auto& kv : pager_ru) {
            actual_keys.insert(kv.first);
        }
        BW_EXPECT(actual_keys == expected_keys);

        if (actual_keys == expected_keys) {
            auto decode = [&](const char* key) -> std::wstring {
                std::wstring w;
                const bool ok = DecodeCp1251Strict(pager_ru.at({"Pager", key}), w);
                BW_EXPECT_MSG(ok, std::string("CP1251 decode failed for ") + key);
                return w;
            };

            const std::wstring tut = decode("Message_tutorial_01");
            BW_EXPECT(tut.rfind(L"[Tutorial]", 0) == 0);
            BW_EXPECT(tut.find(L"'E'") != std::wstring::npos);
            BW_EXPECT(tut.find(L"Enter") == std::wstring::npos);
            BW_EXPECT(tut.find(L"  ") == std::wstring::npos);

            const std::wstring tp = decode("Message_teleport_control");
            BW_EXPECT(tp.rfind(L"[]", 0) == 0);
            BW_EXPECT(tp.find(L"'E'") != std::wstring::npos);
            BW_EXPECT(tp.find(L"Enter") == std::wstring::npos);

            const std::wstring hotel = decode("Message_hotel_06");
            BW_EXPECT(hotel.rfind(L"[Hotel]", 0) == 0);
            BW_EXPECT(hotel.find(L"может не понравиться") != std::wstring::npos);
            BW_EXPECT(hotel.find(L"понравится") == std::wstring::npos);

            const std::wstring bank = decode("Message_bank_08");
            BW_EXPECT(bank.rfind(L"[Bank]", 0) == 0);
            BW_EXPECT(bank.find(L"Поблизости") != std::wstring::npos);
            BW_EXPECT(bank.find(L"По близости") == std::wstring::npos);
            BW_EXPECT(bank.find(L"  ") == std::wstring::npos);

            const std::wstring bonus = decode("player_got_first_bonus");
            BW_EXPECT(bonus.find(L"здоровье") != std::wstring::npos);
            BW_EXPECT(bonus.find(L"оружие") == std::wstring::npos);
        }
    }

    // 3. guimessages_en.tt: strictly 4 keys across 4 distinct blocks
    std::map<std::pair<std::string, std::string>, std::string> gui_en;
    load_and_validate("guimessages_en.tt", /*allow_cp1251_cyrillic=*/false, 4u, gui_en);
    {
        const std::set<std::pair<std::string, std::string>> expected_keys = {
            {"gameover_next", "txt_saving"},
            {"start_video_apply", "txt_apply"},
            {"energy_ammunition", "TXT_Barett"},
            {"wpn_rifle", "txt_wpb_2"},
        };
        std::set<std::pair<std::string, std::string>> actual_keys;
        for (const auto& kv : gui_en) {
            actual_keys.insert(kv.first);
        }
        BW_EXPECT(actual_keys == expected_keys);

        if (actual_keys == expected_keys) {
            BW_EXPECT(gui_en.at({"gameover_next", "txt_saving"}) == "Press Escape\\nto continue");
            BW_EXPECT(gui_en.at({"start_video_apply", "txt_apply"}) ==
                      "Your video settings have been changed. Do you want to keep them?");
            BW_EXPECT(gui_en.at({"energy_ammunition", "TXT_Barett"}) == "BARRETT");
            BW_EXPECT(gui_en.at({"wpn_rifle", "txt_wpb_2"}) == "BARRETT");
        }
    }

    // 4. guimessages_ru.tt: strictly 1 key in Top { start_video_apply { ... } }, strict Windows-1251
    std::map<std::pair<std::string, std::string>, std::string> gui_ru;
    load_and_validate("guimessages_ru.tt", /*allow_cp1251_cyrillic=*/true, 1u, gui_ru);
    {
        const std::set<std::pair<std::string, std::string>> expected_keys = {
            {"start_video_apply", "txt_apply"},
        };
        std::set<std::pair<std::string, std::string>> actual_keys;
        for (const auto& kv : gui_ru) {
            actual_keys.insert(kv.first);
        }
        BW_EXPECT(actual_keys == expected_keys);

        if (actual_keys == expected_keys) {
            std::wstring decoded;
            const bool ok = DecodeCp1251Strict(gui_ru.at({"start_video_apply", "txt_apply"}), decoded);
            BW_EXPECT_MSG(ok, "CP1251 decode failed for guimessages_ru.tt start_video_apply.txt_apply");
            BW_EXPECT(decoded == L"ВАШИ НАСТРОЙКИ БЫЛИ ИЗМЕНЕНЫ. СОХРАНИТЬ ИЗМЕНЕНИЯ?");
            BW_EXPECT(decoded.find(L"ИЗМЕНЕНЫ. СОХРАНИТЬ") != std::wstring::npos);
            BW_EXPECT(decoded.find(L"ИЗМЕНЕНЫ.СОХРАНИТЬ") == std::wstring::npos);
        }
    }

    // 5. artefacts_en.tt: strictly 2 keys in Top { characteristic { ... } }
    std::map<std::pair<std::string, std::string>, std::string> art_en;
    load_and_validate("artefacts_en.tt", /*allow_cp1251_cyrillic=*/false, 2u, art_en);
    {
        const std::set<std::pair<std::string, std::string>> expected_keys = {
            {"characteristic", "BarettName"},
            {"characteristic", "BarettText"},
        };
        std::set<std::pair<std::string, std::string>> actual_keys;
        for (const auto& kv : art_en) {
            actual_keys.insert(kv.first);
        }
        BW_EXPECT(actual_keys == expected_keys);

        if (actual_keys == expected_keys) {
            BW_EXPECT(art_en.at({"characteristic", "BarettName"}) == "Barrett");
            const std::string& desc = art_en.at({"characteristic", "BarettText"});
            BW_EXPECT(desc.rfind("DESCRIPTION\\n", 0) == 0);
            BW_EXPECT(desc.find("Barrett") != std::string::npos);
            BW_EXPECT(desc.find("PRIMARY FIRE") != std::string::npos);
            BW_EXPECT(desc.find("ALTERNATIVE FIRE") != std::string::npos);
            BW_EXPECT(ToLowerAscii(desc).find("barett") == std::string::npos);
            BW_EXPECT(!ContainsSingleTBarret(desc));
            BW_EXPECT(desc.find("targets.The") == std::string::npos);
        }
    }

    // 5. Optional read-only stock depot cross-check when BW_STEAM_EN_BIN / BW_STEAM_RU_BIN are set:
    //    confirms 100% of overridden (block, key) pairs exist verbatim in the stock .tt files
    //    and that our overlays are strictly minimal key-only subsets (never full retail copies).
    auto verify_against_stock = [](const char* label,
                                   const std::filesystem::path& stock_tt,
                                   const std::map<std::pair<std::string, std::string>, std::string>& overlay) {
        std::set<std::pair<std::string, std::string>> stock_keys;
        BW_EXPECT_MSG(ExtractStockRetailTtKeys(stock_tt, stock_keys),
                      std::string(label) + ": failed to parse stock " + stock_tt.string());
        if (stock_keys.empty()) {
            return;
        }
        for (const auto& kv : overlay) {
            BW_EXPECT_MSG(stock_keys.find(kv.first) != stock_keys.end(),
                          std::string(label) + ": missing stock (block, key) " +
                              kv.first.first + "." + kv.first.second + " in " + stock_tt.string());
        }
        // Clean-room ratio check: overlay must cover < 15% of stock keys.
        BW_EXPECT_MSG(overlay.size() * 100u < stock_keys.size() * 15u,
                      std::string(label) + ": overlay key count too large relative to stock");
    };

    const std::string en_bin = GetEnvTrimmed("BW_STEAM_EN_BIN");
    const std::string ru_bin = GetEnvTrimmed("BW_STEAM_RU_BIN");
    if (!en_bin.empty()) {
        const std::filesystem::path en_tr =
            std::filesystem::path(en_bin).parent_path() / "data" / "translations";
        if (std::filesystem::is_directory(en_tr)) {
            verify_against_stock("EN pager.tt", en_tr / "pager.tt", pager_en);
            verify_against_stock("EN GUIMessages.tt", en_tr / "GUIMessages.tt", gui_en);
            verify_against_stock("EN artefacts.tt", en_tr / "artefacts.tt", art_en);
        }
    }
    if (!ru_bin.empty()) {
        const std::filesystem::path ru_tr =
            std::filesystem::path(ru_bin).parent_path() / "data" / "translations";
        if (std::filesystem::is_directory(ru_tr)) {
            verify_against_stock("RU pager.tt", ru_tr / "pager.tt", pager_ru);
            verify_against_stock("RU GUIMessages.tt", ru_tr / "GUIMessages.tt", gui_ru);
        }
    }
}
