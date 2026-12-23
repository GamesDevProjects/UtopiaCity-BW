#include "test_harness.h"

#include "hook/patch_lua_hooks.h"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace {

enum class LuaTokenKind {
    Ident,
    Ellipsis,   // ...
    DoubleDot,  // ..
    Dot,        // .
    Colon,      // :
    DoubleColon,// :: (Lua 5.2+)
    Hash,       // #  (Lua 5.1+)
    IntDiv,     // // (Lua 5.3+)
    LParen,     // (
    RParen,     // )
    LBrace,     // {
    RBrace,     // }
    LBracket,   // [
    RBracket,   // ]
    Comma,      // ,
    StringLit,
    Other
};

struct LuaToken {
    LuaTokenKind kind = LuaTokenKind::Other;
    std::string text;
    size_t line = 1u;
};

struct Lua50LintResult {
    bool ok = true;
    std::vector<std::string> errors;
    size_t vararg_param_decl_count = 0u;
    size_t vararg_funcs_with_unpack_arg = 0u;
    bool uses_unpack_arg = false;
};

bool IsIdentStart(char c) noexcept {
    const unsigned char uc = static_cast<unsigned char>(c);
    return (uc >= 'A' && uc <= 'Z') || (uc >= 'a' && uc <= 'z') || uc == '_';
}

bool IsIdentContinue(char c) noexcept {
    const unsigned char uc = static_cast<unsigned char>(c);
    return IsIdentStart(c) || (uc >= '0' && uc <= '9');
}

std::string ToLowerAsciiStr(std::string_view sv) {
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

// Skips a Lua 5.0 long bracket literal [[ ... ]] (supporting nested [[ ... ]]).
// Expects `pos` pointing at the first '[' of "[[". Advances `pos` past closing "]]".
bool SkipLua50LongBracket(std::string_view src, size_t& pos, size_t& line) noexcept {
    if (pos + 1u >= src.size() || src[pos] != '[' || src[pos + 1u] != '[') {
        return false;
    }
    pos += 2u;
    int depth = 1;
    while (pos < src.size() && depth > 0) {
        if (src[pos] == '\n') {
            ++line;
            ++pos;
            continue;
        }
        if (pos + 1u < src.size() && src[pos] == '[' && src[pos + 1u] == '[') {
            ++depth;
            pos += 2u;
            continue;
        }
        if (pos + 1u < src.size() && src[pos] == ']' && src[pos + 1u] == ']') {
            --depth;
            pos += 2u;
            continue;
        }
        ++pos;
    }
    return depth == 0;
}

// Strips Lua 5.0 single-line (--...) and long (--[[...]]) comments while preserving
// quoted strings ('...', "...") and long strings ([[...]]) verbatim, keeping newlines
// intact so contract assertions inspect executable code without comments (f3).
std::string StripLua50Comments(std::string_view src) {
    std::string out;
    out.reserve(src.size());
    size_t pos = 0u;

    while (pos < src.size()) {
        const char c = src[pos];

        // Comment: --[[...]] or --...
        if (c == '-' && pos + 1u < src.size() && src[pos + 1u] == '-') {
            pos += 2u;
            if (pos + 1u < src.size() && src[pos] == '[' && src[pos + 1u] == '[') {
                size_t dummy_line = 1u;
                const size_t start = pos;
                if (!SkipLua50LongBracket(src, pos, dummy_line)) {
                    break;
                }
                for (size_t k = start; k < pos; ++k) {
                    if (src[k] == '\n') {
                        out.push_back('\n');
                    }
                }
            } else {
                while (pos < src.size() && src[pos] != '\n') {
                    ++pos;
                }
            }
            continue;
        }

        // Long string literal [[ ... ]] preserved verbatim.
        if (c == '[' && pos + 1u < src.size() && src[pos + 1u] == '[') {
            const size_t start = pos;
            size_t dummy_line = 1u;
            if (!SkipLua50LongBracket(src, pos, dummy_line)) {
                out.append(src.substr(start));
                break;
            }
            out.append(src.substr(start, pos - start));
            continue;
        }

        // Quoted string literal ('...' or "...") preserved verbatim.
        if (c == '"' || c == '\'') {
            const char quote = c;
            const size_t start = pos;
            ++pos;
            while (pos < src.size()) {
                const char sc = src[pos];
                if (sc == '\\') {
                    pos = (pos + 2u <= src.size()) ? (pos + 2u) : src.size();
                    continue;
                }
                if (sc == quote) {
                    ++pos;
                    break;
                }
                if (sc == '\n') {
                    break;
                }
                ++pos;
            }
            out.append(src.substr(start, pos - start));
            continue;
        }

        out.push_back(c);
        ++pos;
    }

    return out;
}

bool TokenizeLua50(std::string_view src,
                   std::vector<LuaToken>& out_tokens,
                   std::vector<std::string>& out_errors) {
    out_tokens.clear();
    size_t pos = 0u;
    size_t line = 1u;

    while (pos < src.size()) {
        const char c = src[pos];
        if (c == '\n') {
            ++line;
            ++pos;
            continue;
        }
        if (c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v') {
            ++pos;
            continue;
        }

        // Single-line or multi-line Lua 5.0 comment (-- or --[[...]]).
        if (c == '-' && pos + 1u < src.size() && src[pos + 1u] == '-') {
            pos += 2u;
            if (pos + 1u < src.size() && src[pos] == '[' && src[pos + 1u] == '[') {
                const size_t start_line = line;
                if (!SkipLua50LongBracket(src, pos, line)) {
                    out_errors.push_back("unterminated long comment at line " +
                                         std::to_string(start_line));
                    return false;
                }
            } else {
                while (pos < src.size() && src[pos] != '\n') {
                    ++pos;
                }
            }
            continue;
        }

        // Long string literal [[ ... ]].
        if (c == '[' && pos + 1u < src.size() && src[pos + 1u] == '[') {
            const size_t start_line = line;
            if (!SkipLua50LongBracket(src, pos, line)) {
                out_errors.push_back("unterminated long string at line " +
                                     std::to_string(start_line));
                return false;
            }
            out_tokens.push_back({LuaTokenKind::StringLit, "[[...]]", start_line});
            continue;
        }

        // Quoted string literal ('...' or "...").
        if (c == '"' || c == '\'') {
            const char quote = c;
            const size_t start_line = line;
            ++pos;
            bool closed = false;
            while (pos < src.size()) {
                const char sc = src[pos];
                if (sc == '\\') {
                    pos += 2u;
                    continue;
                }
                if (sc == quote) {
                    ++pos;
                    closed = true;
                    break;
                }
                if (sc == '\n') {
                    break;
                }
                ++pos;
            }
            if (!closed) {
                out_errors.push_back("unterminated string literal at line " +
                                     std::to_string(start_line));
                return false;
            }
            out_tokens.push_back({LuaTokenKind::StringLit, "\"...\"", start_line});
            continue;
        }

        // Identifier or keyword.
        if (IsIdentStart(c)) {
            const size_t start = pos;
            while (pos < src.size() && IsIdentContinue(src[pos])) {
                ++pos;
            }
            out_tokens.push_back({LuaTokenKind::Ident, std::string(src.substr(start, pos - start)), line});
            continue;
        }

        // Dots: ..., .., .
        if (c == '.') {
            if (pos + 2u < src.size() && src[pos + 1u] == '.' && src[pos + 2u] == '.') {
                out_tokens.push_back({LuaTokenKind::Ellipsis, "...", line});
                pos += 3u;
            } else if (pos + 1u < src.size() && src[pos + 1u] == '.') {
                out_tokens.push_back({LuaTokenKind::DoubleDot, "..", line});
                pos += 2u;
            } else {
                out_tokens.push_back({LuaTokenKind::Dot, ".", line});
                ++pos;
            }
            continue;
        }

        // Colon / Lua 5.2+ label delimiter ::
        if (c == ':') {
            if (pos + 1u < src.size() && src[pos + 1u] == ':') {
                out_tokens.push_back({LuaTokenKind::DoubleColon, "::", line});
                pos += 2u;
            } else {
                out_tokens.push_back({LuaTokenKind::Colon, ":", line});
                ++pos;
            }
            continue;
        }

        // Lua 5.3+ integer division //
        if (c == '/' && pos + 1u < src.size() && src[pos + 1u] == '/') {
            out_tokens.push_back({LuaTokenKind::IntDiv, "//", line});
            pos += 2u;
            continue;
        }

        if (c == '#') {
            out_tokens.push_back({LuaTokenKind::Hash, "#", line});
            ++pos;
            continue;
        }
        if (c == '(') {
            out_tokens.push_back({LuaTokenKind::LParen, "(", line});
            ++pos;
            continue;
        }
        if (c == ')') {
            out_tokens.push_back({LuaTokenKind::RParen, ")", line});
            ++pos;
            continue;
        }
        if (c == '{') {
            out_tokens.push_back({LuaTokenKind::LBrace, "{", line});
            ++pos;
            continue;
        }
        if (c == '}') {
            out_tokens.push_back({LuaTokenKind::RBrace, "}", line});
            ++pos;
            continue;
        }
        if (c == '[') {
            out_tokens.push_back({LuaTokenKind::LBracket, "[", line});
            ++pos;
            continue;
        }
        if (c == ']') {
            out_tokens.push_back({LuaTokenKind::RBracket, "]", line});
            ++pos;
            continue;
        }
        if (c == ',') {
            out_tokens.push_back({LuaTokenKind::Comma, ",", line});
            ++pos;
            continue;
        }

        out_tokens.push_back({LuaTokenKind::Other, std::string(1u, c), line});
        ++pos;
    }

    return true;
}

// Lints a clean-room Tier 2 Lua 5.0 hook script:
// - Rejects empty content, UTF-8 BOM, embedded NUL, UTF-8 em dashes, and UnloadPolicelLift
// - Permits '...' ONLY as the final parameter inside a `function` parameter list
// - Rejects '...' anywhere outside function parameter lists (Lua 5.1+ vararg expression)
// - Rejects Lua 5.1+ `#`, `pairs()`, `ipairs()`, Lua 5.2+ `goto`/`::`, Lua 5.3+ `//`
// - Checks balanced parentheses/braces/brackets and block/end counts
Lua50LintResult LintLua50CleanRoomScript(std::string_view src) {
    Lua50LintResult res{};
    auto fail = [&](std::string msg) {
        res.ok = false;
        res.errors.push_back(std::move(msg));
    };

    if (src.empty()) {
        fail("script file is empty");
        return res;
    }

    if (src.size() >= 3u &&
        static_cast<unsigned char>(src[0]) == 0xEFu &&
        static_cast<unsigned char>(src[1]) == 0xBBu &&
        static_cast<unsigned char>(src[2]) == 0xBFu) {
        fail("UTF-8 BOM is forbidden");
    }

    if (src.find('\0') != std::string_view::npos) {
        fail("embedded NUL byte is forbidden");
    }

    if (src.find("\xE2\x80\x94") != std::string_view::npos) {
        fail("UTF-8 em dash is forbidden");
    }

    if (ToLowerAsciiStr(src).find("unloadpolicellift") != std::string::npos) {
        fail("UnloadPolicelLift must never be touched");
    }

    std::vector<LuaToken> tokens;
    std::vector<std::string> lex_errors;
    if (!TokenizeLua50(src, tokens, lex_errors)) {
        for (auto& err : lex_errors) {
            fail(std::move(err));
        }
        return res;
    }

    // Track token indices of `...` that are legal final entries in a `function` parameter list.
    // Also maintain an explicit block frame stack so each vararg `function(...)` wrapper is
    // individually verified to forward via `unpack(arg)` inside its own body (f4).
    struct BlockFrame {
        bool is_function = false;
        bool is_vararg_function = false;
        bool saw_unpack_arg = false;
        size_t start_line = 1u;
    };

    std::set<size_t> allowed_vararg_param_indices;
    std::vector<BlockFrame> block_stack;
    int paren_depth = 0;
    int brace_depth = 0;
    int bracket_depth = 0;
    int block_openers = 0; // `function` + `if` + `do` (covers for/while/do)
    int block_ends = 0;

    for (size_t i = 0u; i < tokens.size(); ++i) {
        const auto& tok = tokens[i];

        if (tok.kind == LuaTokenKind::LParen) {
            ++paren_depth;
        } else if (tok.kind == LuaTokenKind::RParen) {
            --paren_depth;
            if (paren_depth < 0) {
                fail("unmatched ')' at line " + std::to_string(tok.line));
            }
        } else if (tok.kind == LuaTokenKind::LBrace) {
            ++brace_depth;
        } else if (tok.kind == LuaTokenKind::RBrace) {
            --brace_depth;
            if (brace_depth < 0) {
                fail("unmatched '}' at line " + std::to_string(tok.line));
            }
        } else if (tok.kind == LuaTokenKind::LBracket) {
            ++bracket_depth;
        } else if (tok.kind == LuaTokenKind::RBracket) {
            --bracket_depth;
            if (bracket_depth < 0) {
                fail("unmatched ']' at line " + std::to_string(tok.line));
            }
        } else if (tok.kind == LuaTokenKind::Hash) {
            fail("Lua 5.1+ length operator '#' is forbidden at line " + std::to_string(tok.line));
        } else if (tok.kind == LuaTokenKind::DoubleColon) {
            fail("Lua 5.2+ label delimiter '::' is forbidden at line " + std::to_string(tok.line));
        } else if (tok.kind == LuaTokenKind::IntDiv) {
            fail("Lua 5.3+ integer division '//' is forbidden at line " + std::to_string(tok.line));
        } else if (tok.kind == LuaTokenKind::Ident) {
            if (tok.text == "function") {
                ++block_openers;

                // Parse optional function name: ident ('.' ident)* (':' ident)? followed by '(' ... ')'
                size_t j = i + 1u;
                if (j < tokens.size() && tokens[j].kind == LuaTokenKind::Ident) {
                    ++j;
                    while (j + 1u < tokens.size() &&
                           tokens[j].kind == LuaTokenKind::Dot &&
                           tokens[j + 1u].kind == LuaTokenKind::Ident) {
                        j += 2u;
                    }
                    if (j + 1u < tokens.size() &&
                        tokens[j].kind == LuaTokenKind::Colon &&
                        tokens[j + 1u].kind == LuaTokenKind::Ident) {
                        j += 2u;
                    }
                }

                bool is_vararg_fn = false;
                if (j < tokens.size() && tokens[j].kind == LuaTokenKind::LParen) {
                    size_t k = j + 1u;
                    bool expect_param = true;
                    bool saw_ellipsis = false;
                    while (k < tokens.size() && tokens[k].kind != LuaTokenKind::RParen) {
                        if (saw_ellipsis) {
                            fail("'...' must be the last parameter in function declaration at line " +
                                 std::to_string(tokens[k].line));
                            break;
                        }
                        if (expect_param) {
                            if (tokens[k].kind == LuaTokenKind::Ellipsis) {
                                allowed_vararg_param_indices.insert(k);
                                ++res.vararg_param_decl_count;
                                saw_ellipsis = true;
                                is_vararg_fn = true;
                                expect_param = false;
                            } else if (tokens[k].kind == LuaTokenKind::Ident) {
                                expect_param = false;
                            } else {
                                break;
                            }
                        } else {
                            if (tokens[k].kind == LuaTokenKind::Comma) {
                                expect_param = true;
                            } else {
                                break;
                            }
                        }
                        ++k;
                    }
                }
                block_stack.push_back(BlockFrame{true, is_vararg_fn, false, tok.line});
            } else if (tok.text == "if" || tok.text == "do") {
                ++block_openers;
                block_stack.push_back(BlockFrame{false, false, false, tok.line});
            } else if (tok.text == "end") {
                ++block_ends;
                if (block_stack.empty()) {
                    fail("unmatched 'end' at line " + std::to_string(tok.line));
                } else {
                    const BlockFrame closed = block_stack.back();
                    block_stack.pop_back();
                    if (closed.is_function && closed.is_vararg_function) {
                        if (closed.saw_unpack_arg) {
                            ++res.vararg_funcs_with_unpack_arg;
                        } else {
                            fail("vararg function(...) declared at line " +
                                 std::to_string(closed.start_line) +
                                 " must forward arguments via unpack(arg)");
                        }
                    }
                }
            } else if (tok.text == "goto") {
                fail("Lua 5.2+ 'goto' keyword is forbidden at line " + std::to_string(tok.line));
            } else if ((tok.text == "pairs" || tok.text == "ipairs") &&
                       i + 1u < tokens.size() &&
                       tokens[i + 1u].kind == LuaTokenKind::LParen) {
                fail("Lua 5.1+ '" + tok.text + "()' is forbidden in Lua 5.0 at line " +
                     std::to_string(tok.line));
            } else if (tok.text == "unpack" &&
                       i + 3u < tokens.size() &&
                       tokens[i + 1u].kind == LuaTokenKind::LParen &&
                       tokens[i + 2u].kind == LuaTokenKind::Ident &&
                       tokens[i + 2u].text == "arg" &&
                       tokens[i + 3u].kind == LuaTokenKind::RParen) {
                res.uses_unpack_arg = true;
                for (size_t s = block_stack.size(); s > 0u; --s) {
                    if (block_stack[s - 1u].is_function) {
                        block_stack[s - 1u].saw_unpack_arg = true;
                        break;
                    }
                }
            }
        }
    }

    for (size_t i = 0u; i < tokens.size(); ++i) {
        if (tokens[i].kind == LuaTokenKind::Ellipsis &&
            allowed_vararg_param_indices.find(i) == allowed_vararg_param_indices.end()) {
            fail("Lua 5.1+ '...' expression outside function parameter list at line " +
                 std::to_string(tokens[i].line));
        }
    }

    if (paren_depth != 0) {
        fail("unbalanced parentheses in Lua script");
    }
    if (brace_depth != 0) {
        fail("unbalanced braces in Lua script");
    }
    if (bracket_depth != 0) {
        fail("unbalanced brackets in Lua script");
    }
    if (block_openers != block_ends) {
        fail("unbalanced Lua block/end count (" + std::to_string(block_openers) +
             " openers vs " + std::to_string(block_ends) + " ends)");
    }

    return res;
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

} // namespace

BW_TEST(Lua50HookLinterSelfChecks) {
    // 1. Valid Lua 5.0 constructs pass cleanly.
    {
        const auto ok_varargs = LintLua50CleanRoomScript(
            "-- Valid Lua 5.0 varargs wrapper\n"
            "function Obj:Wrap(first, ...)\n"
            "    A_SetPropertyS(\"#\", \"Skin\", \"s\")\n"
            "    for k, v in tbl do\n"
            "        local s = \"string with ... and pairs() and #\"\n"
            "    end\n"
            "    return orig(self, first, unpack(arg))\n"
            "end\n");
        BW_EXPECT_MSG(ok_varargs.ok, JoinErrors(ok_varargs.errors));
        BW_EXPECT(ok_varargs.vararg_param_decl_count == 1u);
        BW_EXPECT(ok_varargs.uses_unpack_arg);
    }

    {
        const auto ok_anon_varargs = LintLua50CleanRoomScript(
            "local wrap = function(...)\n"
            "    return orig(unpack(arg))\n"
            "end\n");
        BW_EXPECT_MSG(ok_anon_varargs.ok, JoinErrors(ok_anon_varargs.errors));
        BW_EXPECT(ok_anon_varargs.vararg_param_decl_count == 1u);
        BW_EXPECT(ok_anon_varargs.uses_unpack_arg);
    }

    // 2. Lua 5.1+ '...' expression inside function body MUST be rejected.
    {
        const auto bad_call = LintLua50CleanRoomScript(
            "function f(...)\n"
            "    return orig(...)\n"
            "end\n");
        BW_EXPECT(!bad_call.ok);
    }
    {
        const auto bad_table = LintLua50CleanRoomScript(
            "function f(...)\n"
            "    local t = { ... }\n"
            "    return unpack(t)\n"
            "end\n");
        BW_EXPECT(!bad_table.ok);
    }
    {
        const auto bad_return = LintLua50CleanRoomScript(
            "function f(...)\n"
            "    return ...\n"
            "end\n");
        BW_EXPECT(!bad_return.ok);
    }
    {
        const auto bad_non_final_param = LintLua50CleanRoomScript(
            "function f(..., tail)\n"
            "    return tail\n"
            "end\n");
        BW_EXPECT(!bad_non_final_param.ok);
    }

    // 3. UTF-8 BOM, pairs(), ipairs(), #, goto, em dashes, and UnloadPolicelLift MUST be rejected.
    BW_EXPECT(!LintLua50CleanRoomScript("\xEF\xBB\xBFlocal x = 1\n").ok);
    BW_EXPECT(!LintLua50CleanRoomScript("for k, v in pairs(t) do end\n").ok);
    BW_EXPECT(!LintLua50CleanRoomScript("for i, v in ipairs(t) do end\n").ok);
    BW_EXPECT(!LintLua50CleanRoomScript("local n = #t\n").ok);
    BW_EXPECT(!LintLua50CleanRoomScript("goto done\n").ok);
    BW_EXPECT(!LintLua50CleanRoomScript("-- em dash \xE2\x80\x94 forbidden\nlocal x = 1\n").ok);
    BW_EXPECT(!LintLua50CleanRoomScript("-- UnloadPolicelLift must stay untouched\nlocal x = 1\n").ok);

    // 4. Per-vararg-function unpack(arg) enforcement (f4) and comment stripping (f3).
    {
        const auto two_valid = LintLua50CleanRoomScript(
            "function a(...)\n"
            "    return orig_a(unpack(arg))\n"
            "end\n"
            "function b(...)\n"
            "    if ok then return orig_b(unpack(arg)) end\n"
            "end\n");
        BW_EXPECT_MSG(two_valid.ok, JoinErrors(two_valid.errors));
        BW_EXPECT(two_valid.vararg_param_decl_count == 2u);
        BW_EXPECT(two_valid.vararg_funcs_with_unpack_arg == 2u);
    }
    {
        // Second vararg wrapper omits unpack(arg): MUST fail even though first wrapper has it.
        const auto second_missing = LintLua50CleanRoomScript(
            "function a(...)\n"
            "    return orig_a(unpack(arg))\n"
            "end\n"
            "function b(...)\n"
            "    return orig_b()\n"
            "end\n");
        BW_EXPECT(!second_missing.ok);
    }
    {
        // Nested non-vararg function calling unpack(arg) does NOT satisfy outer vararg wrapper.
        const auto nested_wrong_scope = LintLua50CleanRoomScript(
            "function outer(...)\n"
            "    local inner = function()\n"
            "        return orig_inner(unpack(arg))\n"
            "    end\n"
            "    return inner()\n"
            "end\n");
        BW_EXPECT(!nested_wrong_scope.ok);
    }
    {
        // Commented-out unpack(arg) MUST fail.
        const auto commented_unpack = LintLua50CleanRoomScript(
            "function a(...)\n"
            "    -- return orig_a(unpack(arg))\n"
            "    return orig_a()\n"
            "end\n");
        BW_EXPECT(!commented_unpack.ok);
    }
    {
        const std::string stripped = StripLua50Comments(
            "-- comment with fake_token()\n"
            "local a = \"-- kept_in_string\"\n"
            "--[[ multi-line\n"
            "  [[ nested comment with fake_nested() ]]\n"
            "  end comment ]]\n"
            "local b = [[-- kept_in_long_string]]\n");
        BW_EXPECT(stripped.find("fake_token") == std::string::npos);
        BW_EXPECT(stripped.find("fake_nested") == std::string::npos);
        BW_EXPECT(stripped.find("\"-- kept_in_string\"") != std::string::npos);
        BW_EXPECT(stripped.find("[[-- kept_in_long_string]]") != std::string::npos);
    }
}

BW_TEST(LuaHooksAssetsInventoryPathResolutionAndNoLoadScript) {
    struct ExpectedHook {
        std::string_view canonical_rel;
        std::string_view retail_mixed_case;
        std::string_view retail_backslash;
    };

    static constexpr ExpectedHook kExpectedHooks[] = {
        {"environment/init.lua", "Environment/Init.lua", "environment\\init.lua"},
        {"lua/player_hooks.lua", "lua/Player_Hooks.lua", "Lua\\Player_Hooks.lua"},
        {"lua/common/playsound.lua", "Lua/Common/PlaySound.lua", "Lua\\common\\PlaySound.lua"},
        {"lua/common/usepostprocess.lua", "Lua/common/UsePostProcess.lua", "Lua\\common\\UsePostProcess.lua"},
        {"lua/common/service/manage_effects.lua", "Lua/common/service/Manage_Effects.lua", "Lua\\common\\Service\\Manage_Effects.lua"},
        {"lua/common/service/hookongameevent.lua", "Lua/common/service/HookOnGameEvent.lua", "Lua\\common\\Service\\HookOnGameEvent.lua"},
        {"lua/common/items/timefreeze.lua", "Lua/common/Items/TimeFreeze.lua", "Lua\\common\\Items\\TimeFreeze.lua"},
        {"lua/common/items/tc.lua", "Lua/common/Items/TC.lua", "Lua\\common\\Items\\TC.lua"},
        {"lua/items.lua", "Lua/items.lua", "lua\\items.lua"},
        {"lua/tutorial.lua", "Lua/tutorial.lua", "lua\\tutorial.lua"},
        {"lua/common/items/camera.lua", "Lua/common/Items/Camera.lua", "Lua\\common\\Items\\Camera.lua"},
        {"lua/bowling.lua", "Lua/Bowling.lua", "Lua\\Bowling.lua"},
        {"lua/lifts/lift.lua", "Lua/Lifts/Lift.lua", "Lua\\Lifts\\Lift.lua"},
        {"lua/lifts/lift_cabin.lua", "Lua/Lifts/Lift_Cabin.lua", "Lua\\Lifts\\Lift_Cabin.lua"},
        {"lua/mastermind.lua", "LUA/MasterMind.lua", "Lua\\MasterMind.lua"},
        {"lua/code_police.lua", "lua/code_police.lua", "Lua\\code_police.lua"},
        {"lua/ai/ai_functions.lua", "lua/AI/AI_functions.lua", "Lua\\AI\\AI_functions.lua"},
        {"lua/rooms.lua", "Lua/Rooms.lua", "LUA\\Rooms.lua"},
        {"lua/bankexterior.lua", "Lua/BankExterior.lua", "Lua\\BankExterior.lua"},
        {"lua/lift_city.lua", "LUA/lift_city.lua", "Lua\\lift_city.lua"},
    };

    const std::filesystem::path repo_root = GetRepoRoot();
    const std::filesystem::path hooks_root = repo_root / "bw_data_original" / "lua_hooks";
    BW_EXPECT_MSG(std::filesystem::is_directory(hooks_root),
                  "Missing bw_data_original/lua_hooks directory");

    // 1. Every expected hook file exists at its exact canonical lowercase path and resolves cleanly.
    std::set<std::string> expected_set;
    for (const auto& entry : kExpectedHooks) {
        expected_set.emplace(entry.canonical_rel);

        const auto norm_self = bw::NormalizeLuaHookRelativePath(entry.canonical_rel);
        BW_EXPECT_MSG(norm_self.has_value() && *norm_self == entry.canonical_rel,
                      "Canonical path failed NormalizeLuaHookRelativePath: " +
                          std::string(entry.canonical_rel));

        const auto norm_mixed = bw::NormalizeLuaHookRelativePath(entry.retail_mixed_case);
        BW_EXPECT_MSG(norm_mixed.has_value() && *norm_mixed == entry.canonical_rel,
                      "Mixed-case retail path failed normalization: " +
                          std::string(entry.retail_mixed_case));

        const auto norm_bs = bw::NormalizeLuaHookRelativePath(entry.retail_backslash);
        BW_EXPECT_MSG(norm_bs.has_value() && *norm_bs == entry.canonical_rel,
                      "Backslash retail path failed normalization: " +
                          std::string(entry.retail_backslash));

        const std::filesystem::path expected_disk = hooks_root / std::filesystem::path(entry.canonical_rel);
        BW_EXPECT_MSG(std::filesystem::is_regular_file(expected_disk),
                      "Missing hook file: " + expected_disk.string());

        const std::string expected_chunk =
            "@bw_data_original/lua_hooks/" + std::string(entry.canonical_rel);

        const auto orig_cands = bw::ResolveLuaHookCandidates(
            repo_root, entry.retail_mixed_case, bw::LaunchMode::Original, true);
        BW_EXPECT_MSG(orig_cands.size() == 1u,
                      "Original mode candidate lookup failed for: " +
                          std::string(entry.retail_mixed_case));
        if (orig_cands.size() == 1u) {
            BW_EXPECT(orig_cands[0].layer == bw::BridgeLayer::Original);
            BW_EXPECT(orig_cands[0].disk_path == expected_disk);
            BW_EXPECT(orig_cands[0].chunk_name == expected_chunk);
        }

        const auto ed_cands = bw::ResolveLuaHookCandidates(
            repo_root, entry.retail_backslash, bw::LaunchMode::Edition, true);
        BW_EXPECT_MSG(!ed_cands.empty(),
                      "Edition mode candidate lookup failed for: " +
                          std::string(entry.retail_backslash));
        if (!ed_cands.empty()) {
            BW_EXPECT(ed_cands[0].layer == bw::BridgeLayer::Original);
            BW_EXPECT(ed_cands[0].disk_path == expected_disk);
            BW_EXPECT(ed_cands[0].chunk_name == expected_chunk);
        }
    }

    // 2. Walk every file under bw_data_original/lua_hooks/: verify exact lowercase canonical paths
    //    and ensure Load_Script.lua is strictly absent everywhere.
    std::set<std::string> discovered_files;
    for (const auto& dir_entry : std::filesystem::recursive_directory_iterator(hooks_root)) {
        if (!dir_entry.is_regular_file()) {
            continue;
        }
        const std::string rel =
            std::filesystem::relative(dir_entry.path(), hooks_root).generic_string();
        const auto norm = bw::NormalizeLuaHookRelativePath(rel);
        BW_EXPECT_MSG(norm.has_value() && *norm == rel,
                      "Hook file path must be exact canonical lowercase: " + rel);

        const std::string filename_lower = ToLowerAsciiStr(dir_entry.path().filename().string());
        BW_EXPECT_MSG(filename_lower != "load_script.lua",
                      "Load_Script.lua must NEVER exist in bw_data_original/lua_hooks/");
        discovered_files.insert(rel);
    }

    BW_EXPECT(discovered_files.size() == expected_set.size());
    for (const auto& req : expected_set) {
        BW_EXPECT_MSG(discovered_files.find(req) != discovered_files.end(),
                      "Expected hook missing from directory walk: " + req);
    }

    // Confirm Load_Script.lua does not resolve in either Original or Edition mode
    // and is not overridden in Tier 3 bw_data_original/lua/ either.
    BW_EXPECT(bw::ResolveLuaHookCandidates(
                  repo_root, "lua/Load_Script.lua", bw::LaunchMode::Original, true)
                  .empty());
    BW_EXPECT(bw::ResolveLuaHookCandidates(
                  repo_root, "Lua\\Load_Script.lua", bw::LaunchMode::Edition, true)
                  .empty());
    BW_EXPECT(!std::filesystem::exists(repo_root / "bw_data_original" / "lua" / "Load_Script.lua"));
    BW_EXPECT(!std::filesystem::exists(repo_root / "bw_data_original" / "lua" / "load_script.lua"));
}

BW_TEST(LuaHooksAssetsLua50CleanRoomLintAllFiles) {
    const std::filesystem::path hooks_root =
        GetRepoRoot() / "bw_data_original" / "lua_hooks";
    BW_EXPECT(std::filesystem::is_directory(hooks_root));

    size_t checked_count = 0u;
    for (const auto& dir_entry : std::filesystem::recursive_directory_iterator(hooks_root)) {
        if (!dir_entry.is_regular_file()) {
            continue;
        }
        ++checked_count;
        const std::string rel =
            std::filesystem::relative(dir_entry.path(), hooks_root).generic_string();

        std::string content;
        BW_EXPECT_MSG(ReadFileBytes(dir_entry.path(), content),
                      "Failed to read hook file: " + rel);

        const auto lint = LintLua50CleanRoomScript(content);
        BW_EXPECT_MSG(lint.ok, rel + ": " + JoinErrors(lint.errors));

        // Every vararg function(...) wrapper must individually forward via unpack(arg) (f4).
        BW_EXPECT_MSG(lint.vararg_funcs_with_unpack_arg == lint.vararg_param_decl_count,
                      rel + ": vararg function(...) count (" +
                          std::to_string(lint.vararg_param_decl_count) +
                          ") != vararg functions forwarding unpack(arg) (" +
                          std::to_string(lint.vararg_funcs_with_unpack_arg) + ")");
    }

    BW_EXPECT(checked_count == 20u);
}

BW_TEST(LuaHooksAssetsContractChecks) {
    const std::filesystem::path hooks_root =
        GetRepoRoot() / "bw_data_original" / "lua_hooks";

    // Inspect comment-stripped executable code so comments cannot satisfy contracts (f3).
    auto read_hook = [&](std::string_view rel) -> std::string {
        std::string content;
        BW_EXPECT_MSG(ReadFileBytes(hooks_root / std::filesystem::path(rel), content),
                      "Failed to read hook: " + std::string(rel));
        return StripLua50Comments(content);
    };

    // 1. environment/init.lua: fix play_cantuse alias to s_play
    {
        const std::string s = read_hook("environment/init.lua");
        BW_EXPECT(s.find("alias play_cantuse \"s_play sounds/menu/click_cant.wav\"") !=
                  std::string::npos);
        BW_EXPECT(s.find("lua_exec sounds/menu/click_cant.wav") == std::string::npos);
    }

    // 2. lua/player_hooks.lua: reset isGameOver, BW_SetCameraBriefingActive(false), and Escape
    //    BEFORE calling original OnPlayerCreated and OnAfterLoad
    {
        const std::string s = read_hook("lua/player_hooks.lua");
        const size_t pos_reset_def = s.find("bw_reset_player_session_state");
        const size_t pos_gameover = s.find("isGameOver = false");
        const size_t pos_briefing = s.find("BW_SetCameraBriefingActive(false)");
        const size_t pos_escape = s.find("bind Escape gui_mainmenu");
        const size_t pos_created_wrap = s.find("_bw_on_player_created_wrapper = function(...)");
        const size_t pos_created_orig = s.find("orig_on_player_created(unpack(arg))");
        const size_t pos_afterload_wrap = s.find("_bw_on_after_load_wrapper = function(...)");
        const size_t pos_afterload_orig = s.find("orig_on_after_load(unpack(arg))");

        BW_EXPECT(pos_reset_def != std::string::npos);
        BW_EXPECT(pos_gameover != std::string::npos);
        BW_EXPECT(pos_briefing != std::string::npos);
        BW_EXPECT(pos_escape != std::string::npos);
        BW_EXPECT(pos_created_wrap != std::string::npos);
        BW_EXPECT(pos_created_orig != std::string::npos);
        BW_EXPECT(pos_afterload_wrap != std::string::npos);
        BW_EXPECT(pos_afterload_orig != std::string::npos);

        // Verify reset helper is invoked BEFORE orig_on_player_created and orig_on_after_load.
        const size_t reset_in_created = s.find("bw_reset_player_session_state()", pos_created_wrap);
        const size_t reset_in_afterload = s.find("bw_reset_player_session_state()", pos_afterload_wrap);
        BW_EXPECT(reset_in_created != std::string::npos && reset_in_created < pos_created_orig);
        BW_EXPECT(reset_in_afterload != std::string::npos && reset_in_afterload < pos_afterload_orig);
    }

    // 3. lua/common/playsound.lua: Map_Sound:SetSound passes self.SceneID
    {
        const std::string s = read_hook("lua/common/playsound.lua");
        BW_EXPECT(s.find("function Map_Sound:SetSound(...)") != std::string::npos);
        BW_EXPECT(s.find("self.SceneID") != std::string::npos);
        BW_EXPECT(s.find("unpack(arg)") != std::string::npos);
    }

    // 4. lua/common/usepostprocess.lua: Call_Release_PP delegates to Call_Kill_PP
    {
        const std::string s = read_hook("lua/common/usepostprocess.lua");
        BW_EXPECT(s.find("function Call_Release_PP(...)") != std::string::npos);
        BW_EXPECT(s.find("Call_Kill_PP(unpack(arg))") != std::string::npos);
    }

    // 5. lua/common/service/manage_effects.lua: Map_Manage:ToggleInUse numeric branch has no inner shadow
    {
        const std::string s = read_hook("lua/common/service/manage_effects.lua");
        BW_EXPECT(s.find("function Map_Manage:ToggleInUse(") != std::string::npos);
        BW_EXPECT(s.find("type(item_key) == \"string\"") != std::string::npos);
        BW_EXPECT(s.find("type(item_key) == \"number\"") != std::string::npos);
        BW_EXPECT(s.find("local iItem") == std::string::npos);
        // Ensure `local item_index` is declared only once (no inner shadowing).
        const size_t first_decl = s.find("local item_index");
        BW_EXPECT(first_decl != std::string::npos);
        BW_EXPECT(s.find("local item_index", first_decl + 1u) == std::string::npos);
    }

    // 6. lua/common/service/hookongameevent.lua: RestoreEffectsDefault resets Skin and WeaponSkin
    {
        const std::string s = read_hook("lua/common/service/hookongameevent.lua");
        BW_EXPECT(s.find("RestoreEffectsDefault") != std::string::npos);
        BW_EXPECT(s.find("A_SetPropertyS(\"#\", \"Skin\", \"s\")") != std::string::npos);
        BW_EXPECT(s.find("A_SetPropertyS(\"#\", \"WeaponSkin\", \"default\")") != std::string::npos);
        BW_EXPECT(s.find("unpack(arg)") != std::string::npos);
    }

    // 7. lua/common/items/timefreeze.lua: TimeFreeze:Activate() + TimeFreeze:Deactivate(displace)
    {
        const std::string s = read_hook("lua/common/items/timefreeze.lua");
        BW_EXPECT(s.find("function TimeFreeze:Activate()") != std::string::npos);
        BW_EXPECT(s.find("function TimeFreeze:Deactivate(displace)") != std::string::npos);
        BW_EXPECT(s.find("console_cmd(\"gui_use\")") != std::string::npos);
    }

    // 8. lua/common/items/tc.lua: TC_Animate distinct stage callback tables
    {
        const std::string s = read_hook("lua/common/items/tc.lua");
        BW_EXPECT(s.find("TC_Animate") != std::string::npos);
        BW_EXPECT(s.find("teleport_face2") != std::string::npos);
        BW_EXPECT(s.find("teleport_face\"") != std::string::npos);
        BW_EXPECT(s.find("teleport_face3") != std::string::npos);
        BW_EXPECT(s.find("Game_SetVar(\"TC_InUse\", false)") != std::string::npos);
        BW_EXPECT(s.find("Deactivate_TC") != std::string::npos);
        BW_EXPECT(s.find("local obj") == std::string::npos);
    }

    // 9. lua/items.lua: OnPickGreatItem forwards (name, origin) to PlayInfodiskBotEffect
    {
        const std::string s = read_hook("lua/items.lua");
        BW_EXPECT(s.find("OnPickGreatItem") != std::string::npos);
        BW_EXPECT(s.find("A_GetPropertyB(name, \"IsPlayer\")") != std::string::npos);
        BW_EXPECT(s.find("PlayInfodiskBotEffect(name, origin)") != std::string::npos);
    }

    // 10. lua/tutorial.lua: Lamp1_Arrow/Lamp2_Arrow sync + RU ShowGUI_Pager_1 quoting parity
    {
        const std::string s = read_hook("lua/tutorial.lua");
        BW_EXPECT(s.find("Show_Daisy_Shoot") != std::string::npos);
        BW_EXPECT(s.find("Hit_Bottle") != std::string::npos);
        BW_EXPECT(s.find("turn_on_sensor") != std::string::npos);
        BW_EXPECT(s.find("ShowGUI_Pager_1") != std::string::npos);
        BW_EXPECT(s.find("Lamp1_Arrow = true") != std::string::npos);
        BW_EXPECT(s.find("Lamp_2Arrow = Lamp2_Arrow") != std::string::npos);
        BW_EXPECT(s.find("bind escape \"game shut_up\"") != std::string::npos);
    }

    // 11. lua/common/items/camera.lua: existing VF-23 briefing hook remains compliant
    {
        const std::string s = read_hook("lua/common/items/camera.lua");
        BW_EXPECT(s.find("function Camera:Activate(...)") != std::string::npos);
        BW_EXPECT(s.find("function Camera:Deactivate(...)") != std::string::npos);
        BW_EXPECT(s.find("unpack(arg)") != std::string::npos);
        BW_EXPECT(s.find("BW_SetCameraBriefingActive(true)") != std::string::npos);
        BW_EXPECT(s.find("BW_SetCameraBriefingActive(false)") != std::string::npos);
    }

    // 12. lua/bowling.lua (VF-20): track 3/4 rack lock, explicit bw_ball_in_play guard,
    //     60s spawn watchdog, >= 2, distinct timers, re-entrancy & watchdog recovery
    {
        const std::string s = read_hook("lua/bowling.lua");
        BW_EXPECT(s.find("function CheckUsed()") != std::string::npos);
        BW_EXPECT(s.find("function Kegly_01_del()") != std::string::npos);
        BW_EXPECT(s.find("function Kegly_02_del()") != std::string::npos);
        BW_EXPECT(s.find("function Kegly_03_del()") != std::string::npos);
        BW_EXPECT(s.find("function Kegly_04_del()") != std::string::npos);
        BW_EXPECT(s.find("function Kegly_01_on()") != std::string::npos);
        BW_EXPECT(s.find("function Kegly_02_on()") != std::string::npos);
        BW_EXPECT(s.find("function Kegly_03_on()") != std::string::npos);
        BW_EXPECT(s.find("function Kegly_04_on()") != std::string::npos);
        BW_EXPECT(s.find("function getOn_01()") != std::string::npos);
        BW_EXPECT(s.find("function getOn_02()") != std::string::npos);
        BW_EXPECT(s.find("function getOn_03()") != std::string::npos);
        BW_EXPECT(s.find("function getOn_04()") != std::string::npos);
        BW_EXPECT(s.find("function LeftTrackSens_01()") != std::string::npos);
        BW_EXPECT(s.find("function LeftTrackSens_02()") != std::string::npos);
        BW_EXPECT(s.find("function LeftTrackSens_03()") != std::string::npos);
        BW_EXPECT(s.find("function LeftTrackSens_04()") != std::string::npos);
        BW_EXPECT(s.find(">= 2") != std::string::npos);
        BW_EXPECT(s.find("Uboxes01_del") != std::string::npos);
        BW_EXPECT(s.find("Uboxes01_on") != std::string::npos);
        BW_EXPECT(s.find("Uboxes02_del") != std::string::npos);
        BW_EXPECT(s.find("Uboxes02_on") != std::string::npos);
        BW_EXPECT(s.find("Uboxes03_del") != std::string::npos);
        BW_EXPECT(s.find("Uboxes03_on") != std::string::npos);
        BW_EXPECT(s.find("Uboxes04_del") != std::string::npos);
        BW_EXPECT(s.find("Uboxes04_on") != std::string::npos);
        BW_EXPECT(s.find("BW_BowlingWatchdog_01") != std::string::npos);
        BW_EXPECT(s.find("BW_BowlingWatchdog_04") != std::string::npos);
        BW_EXPECT(s.find("Usable_balls_01") != std::string::npos);
        BW_EXPECT(s.find("Usable_balls_02") != std::string::npos);
        BW_EXPECT(s.find("Usable_balls_03") != std::string::npos);
        BW_EXPECT(s.find("UsedFrom = \"none\"") != std::string::npos);
        BW_EXPECT(s.find("T01TryCount") != std::string::npos);
        BW_EXPECT(s.find("T04TryCount") != std::string::npos);
        BW_EXPECT(s.find("SetTrack4") != std::string::npos);
        // Polish regression checks (f8): 60s spawn watchdog and explicit bw_ball_in_play tracking
        // so CheckUsed() never clears UsedFrom = "none" while a try-0 ball is active.
        BW_EXPECT(s.find("BW_SPAWN_WATCHDOG_MS = 60000") != std::string::npos);
        BW_EXPECT(s.find("25000") == std::string::npos);
        BW_EXPECT(s.find("local bw_ball_in_play = { false, false, false, false }") !=
                  std::string::npos);
        BW_EXPECT(s.find("bw_ball_in_play[lane_id] = false") != std::string::npos);
        BW_EXPECT(s.find("bw_ball_in_play[active_lane] = true") != std::string::npos);
        BW_EXPECT(s.find("bw_ball_in_play[1] = true") != std::string::npos);
        BW_EXPECT(s.find("bw_ball_in_play[2] = true") != std::string::npos);
        BW_EXPECT(s.find("bw_ball_in_play[3] = true") != std::string::npos);
        BW_EXPECT(s.find("bw_ball_in_play[4] = true") != std::string::npos);
        const size_t pos_check_used = s.find("function CheckUsed()");
        BW_EXPECT(pos_check_used != std::string::npos);
        BW_EXPECT(s.find("(not bw_ball_in_play[3])", pos_check_used) != std::string::npos);
        BW_EXPECT(s.find("(not bw_ball_in_play[4])", pos_check_used) != std::string::npos);
    }

    // 13. lua/lifts/lift.lua (VF-17): floor_1_used parity & already-closed Cabin_Used recovery
    {
        const std::string s = read_hook("lua/lifts/lift.lua");
        BW_EXPECT(s.find("function Cabin_GetTo_1()") != std::string::npos);
        BW_EXPECT(s.find("in_floor_1 or in_cabin or floor_1_used") != std::string::npos);
        BW_EXPECT(s.find("Floor_1_CloseTimer") != std::string::npos);
        BW_EXPECT(s.find("function Cabin_Entered()") != std::string::npos);
        BW_EXPECT(s.find("function Cabin_Used()") != std::string::npos);
        BW_EXPECT(s.find("floor_1_used = false") != std::string::npos);
        BW_EXPECT(s.find("floor_2_used = false") != std::string::npos);
        BW_EXPECT(s.find("A_SendMessage2(cabin_name, \"cmd_goto\", next_floor_cmd)") !=
                  std::string::npos);
    }

    // 14. lua/lifts/lift_cabin.lua (VF-17): Sound_Stop:OnFinish idempotent 3000ms fallback watchdog
    {
        const std::string s = read_hook("lua/lifts/lift_cabin.lua");
        BW_EXPECT(s.find("function GetTo_1()") != std::string::npos);
        BW_EXPECT(s.find("function GetTo_2()") != std::string::npos);
        BW_EXPECT(s.find("function Sound_Stop:OnFinish()") != std::string::npos);
        BW_EXPECT(s.find("BW_CabinArrivalFallback") != std::string::npos);
        BW_EXPECT(s.find("BW_LiftCabin_ArrivalFallback") != std::string::npos);
        BW_EXPECT(s.find("Cabin_GetTo_1()") != std::string::npos);
        BW_EXPECT(s.find("Cabin_GetTo_2()") != std::string::npos);
        BW_EXPECT(s.find("SetTimer(") != std::string::npos);
        BW_EXPECT(s.find("KillTimer(") != std::string::npos);
        // Polish regression check (f9): 3000ms fallback clears longest Sound_Stop sample.
        BW_EXPECT(s.find("BW_ARRIVAL_FALLBACK_MS = 3000") != std::string::npos);
        BW_EXPECT(s.find("1500") == std::string::npos);
    }

    // 15. lua/mastermind.lua (VF-15): idempotent D1Die..D4Die, ChipDie guard, and strict
    //     ammo+energy anti-softlock rescue (never unconditional free energy regen)
    {
        const std::string s = read_hook("lua/mastermind.lua");
        BW_EXPECT(s.find("include(\"player\")") != std::string::npos);
        BW_EXPECT(s.find("include(\"gui\")") != std::string::npos);
        BW_EXPECT(s.find("DeadBotCount = DeadBotCount or 0") != std::string::npos);
        BW_EXPECT(s.find("function D1Die()") != std::string::npos);
        BW_EXPECT(s.find("function D2Die()") != std::string::npos);
        BW_EXPECT(s.find("function D3Die()") != std::string::npos);
        BW_EXPECT(s.find("function D4Die()") != std::string::npos);
        BW_EXPECT(s.find("if not D1Dead then") != std::string::npos);
        BW_EXPECT(s.find("if not D4Dead then") != std::string::npos);
        BW_EXPECT(s.find("function BotRespawner()") != std::string::npos);
        BW_EXPECT(s.find("ChipDie == true") != std::string::npos);
        BW_EXPECT(s.find("Mastermind/Block_MM/D_1") != std::string::npos);
        BW_EXPECT(s.find("Mastermind/Block_MM/D_4") != std::string::npos);
        BW_EXPECT(s.find("A_GetPropertyD(\"#\", \"EnergyAmount\")") != std::string::npos);
        BW_EXPECT(s.find("A_SetPropertyD(\"#\", \"EnergyAmount\"") != std::string::npos);
        // Polish regression checks (f5): must verify BOTH depleted weapon ammo and low energy (< 25),
        // alive check via Player_IsDead(), >= 10s cooldown, and rescue cap at 60 (never 100).
        BW_EXPECT(s.find("GUI_GetIntChunk(\"player/bullets\")") != std::string::npos);
        BW_EXPECT(s.find("GUI_GetIntChunk(\"player/bulletsInCharger\")") != std::string::npos);
        BW_EXPECT(s.find("(bullets + charger) <= 0") != std::string::npos);
        BW_EXPECT(s.find("Player_IsDead()") != std::string::npos);
        BW_EXPECT(s.find("BW_MM_LOW_ENERGY_THRESHOLD = 25") != std::string::npos);
        BW_EXPECT(s.find("BW_MM_RESCUE_ENERGY_CAP = 60") != std::string::npos);
        BW_EXPECT(s.find("BW_MM_RESCUE_COOLDOWN_MS = 10000") != std::string::npos);
        BW_EXPECT(s.find("BW_MM_ENERGY_FLOOR = 100") == std::string::npos);
        BW_EXPECT(s.find("BW_MasterMind_ClearRescueCooldown") != std::string::npos);
        const size_t pos_floor_fn = s.find("local function bw_enforce_survival_floor()");
        const size_t pos_ammo_gate = s.find("if not bw_is_current_weapon_empty() then", pos_floor_fn);
        const size_t pos_energy_gate = s.find("energy >= BW_MM_LOW_ENERGY_THRESHOLD", pos_floor_fn);
        const size_t pos_set_energy =
            s.find("A_SetPropertyD(\"#\", \"EnergyAmount\", BW_MM_RESCUE_ENERGY_CAP)", pos_floor_fn);
        BW_EXPECT(pos_floor_fn != std::string::npos);
        BW_EXPECT(pos_ammo_gate != std::string::npos);
        BW_EXPECT(pos_energy_gate != std::string::npos);
        BW_EXPECT(pos_set_energy != std::string::npos);
        BW_EXPECT(pos_ammo_gate < pos_set_energy);
        BW_EXPECT(pos_energy_gate < pos_set_energy);
    }

    // 16. lua/code_police.lua (VF-18): always re-enable both notebooks & guard 'gui goback'
    {
        const std::string s = read_hook("lua/code_police.lua");
        BW_EXPECT(s.find("function Used(UsedFrom)") != std::string::npos);
        BW_EXPECT(s.find("function goBackGui()") != std::string::npos);
        BW_EXPECT(s.find("OFFICE_LEVEL/office7/Usable_NB_office7") != std::string::npos);
        BW_EXPECT(s.find("OFFICE_LEVEL/big_room/Usable_NB") != std::string::npos);
        BW_EXPECT(s.find("code_police_01") != std::string::npos);
        BW_EXPECT(s.find("code_police_02") != std::string::npos);
        BW_EXPECT(s.find("gui goback") != std::string::npos);
        BW_EXPECT(s.find("bw_can_pop_code_screen") != std::string::npos);
        BW_EXPECT(s.find("UsedFirst") != std::string::npos);
        BW_EXPECT(s.find("UsedTimes") != std::string::npos);
    }

    // 17. lua/ai/ai_functions.lua (VF-29): localized Club check, periodic SetWar disabled
    //     without dead WarTimer loops, while preserving manual console OnGameEvent("War")
    {
        const std::string s = read_hook("lua/ai/ai_functions.lua");
        BW_EXPECT(s.find("Game_Translate(\"Game_Vars\", \"Club\")") != std::string::npos);
        BW_EXPECT(s.find("function SetWar()") != std::string::npos);
        BW_EXPECT(s.find("KillTimer(\"WarTimer\")") != std::string::npos);
        BW_EXPECT(s.find("Game_SetVar(\"War\", false)") != std::string::npos);
        // Must never execute the retail civilian-aggro massacre command in executable code.
        BW_EXPECT(s.find("bot_behavior ") == std::string::npos);
        // Polish regression checks (f6): never arm dead periodic WarTimer loops,
        // while preserving explicit manual debug OnGameEvent("War") -> orig_fwar forwarding.
        BW_EXPECT(s.find("SetTimer(") == std::string::npos);
        BW_EXPECT(s.find("orig_fwar(unpack(arg))") != std::string::npos);
        BW_EXPECT(s.find("orig_on_game_event(unpack(arg))") != std::string::npos);
        BW_EXPECT(s.find("arg[1] == \"War\"") != std::string::npos);
        BW_EXPECT(s.find("if not bw_manual_war_event then") != std::string::npos);
    }

    // 18. lua/rooms.lua (VF-29): bw_was_in_room avoids corridor doorway churn while cleaning
    //     up stale player_team 100 with vanilla visible-aggro parity
    {
        const std::string s = read_hook("lua/rooms.lua");
        BW_EXPECT(s.find("function Player_Sensor(sensorName, left_entered)") != std::string::npos);
        BW_EXPECT(s.find("function PlayerTeleported()") != std::string::npos);
        BW_EXPECT(s.find("sensorRoom = false") != std::string::npos);
        BW_EXPECT(s.find("sensorDoor = false") != std::string::npos);
        BW_EXPECT(s.find("lastsensorRoom = false") != std::string::npos);
        BW_EXPECT(s.find("player_team 100") != std::string::npos);
        BW_EXPECT(s.find("player_team 0") != std::string::npos);
        BW_EXPECT(s.find("player_team 1; player_team 0") != std::string::npos);
        BW_EXPECT(s.find("player_team 100; player_team 0") != std::string::npos);
        // Polish regression checks (f7): track bw_was_in_room, set it ONLY inside the interior
        // `(not sensorDoor) and sensorRoom` branch (never on Door+Room overlap entry), and gate
        // doorway cleanup on it so stepping into a doorway and backing out never causes churn.
        BW_EXPECT(s.find("bw_was_in_room") != std::string::npos);
        BW_EXPECT(s.find("if bw_was_in_room then") != std::string::npos);
        const size_t pos_sensor_room_assign = s.find("sensorRoom = is_inside");
        const size_t pos_interior_branch = s.find("if (not sensorDoor) and sensorRoom then");
        const size_t pos_corridor_branch =
            s.find("elseif (not sensorDoor) and (not sensorRoom) then");
        const size_t pos_set_was_in_room = s.find("bw_was_in_room = true");
        BW_EXPECT(pos_sensor_room_assign != std::string::npos);
        BW_EXPECT(pos_interior_branch != std::string::npos);
        BW_EXPECT(pos_corridor_branch != std::string::npos);
        BW_EXPECT(pos_set_was_in_room != std::string::npos);
        BW_EXPECT(pos_sensor_room_assign < pos_interior_branch);
        BW_EXPECT(pos_set_was_in_room > pos_interior_branch &&
                  pos_set_was_in_room < pos_corridor_branch);
        BW_EXPECT(s.find("bw_was_in_room = true", pos_set_was_in_room + 1u) == std::string::npos);
        const size_t pos_tp = s.find("function PlayerTeleported()");
        BW_EXPECT(pos_tp != std::string::npos);
        BW_EXPECT(s.find("bw_was_in_room = false", pos_tp) != std::string::npos);
    }

    // 19. lua/bankexterior.lua (VF-29): reset player_team 0 when leaving Bank exterior
    {
        const std::string s = read_hook("lua/bankexterior.lua");
        BW_EXPECT(s.find("function Player_Sensor(sensorName, left_entered)") != std::string::npos);
        BW_EXPECT(s.find("sensorExterior") != std::string::npos);
        BW_EXPECT(s.find("sensorDoor") != std::string::npos);
        BW_EXPECT(s.find("if sensorExterior and (not sensorDoor) then") != std::string::npos);
        BW_EXPECT(s.find("console_cmd(\"player_team 100\")") != std::string::npos);
        BW_EXPECT(s.find("console_cmd(\"player_team 0\")") != std::string::npos);
    }

    // 20. lua/lift_city.lua (VF-24): kill stale ShuttleOnBusStop timer on boarding, preserve
    //     10s stop dwell time on exit, and do not force-close doors in Shuttle()
    {
        const std::string s = read_hook("lua/lift_city.lua");
        BW_EXPECT(s.find("function Shuttle()") != std::string::npos);
        BW_EXPECT(s.find("function Teleported()") != std::string::npos);
        BW_EXPECT(s.find("function ShuttleChooseNextBusStop()") != std::string::npos);
        BW_EXPECT(s.find("ShuttleOnBusStop") != std::string::npos);
        BW_EXPECT(s.find("KillTimer(") != std::string::npos);
        BW_EXPECT(s.find("sTeleported == \"In\"") != std::string::npos);
        BW_EXPECT(s.find("City/Shuttle/Frame_newshuttle/F_Door_R") != std::string::npos);
        BW_EXPECT(s.find("City/Shuttle/Frame_newshuttle/F_Door_L") != std::string::npos);
        BW_EXPECT(s.find("for idx = 1, 16 do") != std::string::npos);
        BW_EXPECT(s.find("bShuttleDirectionForward") != std::string::npos);
        // Polish regression checks (f10): full 10s stop dwell on exit (no 2s cut) and no
        // forced door close inside Shuttle() when sTeleported ~= "Out".
        BW_EXPECT(s.find("BW_STOP_WAIT_MS = 10000") != std::string::npos);
        BW_EXPECT(s.find("BW_EXIT_DEPART_MS") == std::string::npos);
        BW_EXPECT(s.find("2000") == std::string::npos);
        const size_t pos_shuttle = s.find("function Shuttle()");
        const size_t pos_teleported = s.find("function Teleported()");
        const size_t pos_choose = s.find("function ShuttleChooseNextBusStop()");
        BW_EXPECT(pos_shuttle != std::string::npos && pos_teleported != std::string::npos &&
                  pos_choose != std::string::npos && pos_shuttle < pos_teleported &&
                  pos_teleported < pos_choose);
        const std::string shuttle_body = s.substr(pos_shuttle, pos_teleported - pos_shuttle);
        BW_EXPECT(shuttle_body.find("bw_set_shuttle_doors(\"Opened\")") != std::string::npos);
        BW_EXPECT(shuttle_body.find("bw_set_shuttle_doors(\"Closed\")") == std::string::npos);
        const std::string teleported_body = s.substr(pos_teleported, pos_choose - pos_teleported);
        const size_t pos_exit_branch = teleported_body.find("sTeleported = \"In\"");
        BW_EXPECT(pos_exit_branch != std::string::npos);
        BW_EXPECT(teleported_body.find("bw_safe_set_stop_timer(BW_STOP_WAIT_MS)", pos_exit_branch) !=
                  std::string::npos);
    }
}
