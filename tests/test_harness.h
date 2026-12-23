#pragma once

#include <cstdio>
#include <functional>
#include <string>
#include <vector>

namespace bw::test {

struct TestCase {
    std::string name;
    std::function<void()> fn;
};

struct TestState {
    int current_failures = 0;
    int total_passed = 0;
    int total_failed = 0;
    std::vector<TestCase> cases;
    std::vector<TestCase> final_cases;
    std::vector<TestCase> isolated_cases;

    static TestState& Instance() {
        static TestState s;
        return s;
    }
};

struct TestRegistrar {
    TestRegistrar(const char* name, std::function<void()> fn, bool run_last = false,
                  bool isolated_only = false) {
        auto& state = TestState::Instance();
        auto& dst = isolated_only ? state.isolated_cases
                                  : (run_last ? state.final_cases : state.cases);
        dst.push_back(TestCase{name, std::move(fn)});
    }
};

inline void RecordFailure(const char* file, int line, const char* expr, const std::string& detail = {}) {
    ++TestState::Instance().current_failures;
    if (detail.empty()) {
        std::fprintf(stderr, "  FAIL %s:%d: %s\n", file, line, expr);
    } else {
        std::fprintf(stderr, "  FAIL %s:%d: %s (%s)\n", file, line, expr, detail.c_str());
    }
}

} // namespace bw::test

#define BW_TEST(name)                                                           \
    static void bw_test_fn_##name();                                            \
    static ::bw::test::TestRegistrar bw_test_reg_##name(#name, bw_test_fn_##name); \
    static void bw_test_fn_##name()

#define BW_TEST_FINAL(name)                                                     \
    static void bw_test_fn_##name();                                            \
    static ::bw::test::TestRegistrar bw_test_reg_##name(#name, bw_test_fn_##name, true); \
    static void bw_test_fn_##name()

#define BW_TEST_ISOLATED(name)                                                  \
    static void bw_test_fn_##name();                                            \
    static ::bw::test::TestRegistrar bw_test_reg_##name(#name, bw_test_fn_##name, false, true); \
    static void bw_test_fn_##name()

#define BW_EXPECT(expr)                                                         \
    do {                                                                        \
        if (!(expr)) {                                                          \
            ::bw::test::RecordFailure(__FILE__, __LINE__, #expr);               \
        }                                                                       \
    } while (false)

#define BW_EXPECT_MSG(expr, msg)                                                \
    do {                                                                        \
        if (!(expr)) {                                                          \
            ::bw::test::RecordFailure(__FILE__, __LINE__, #expr, (msg));        \
        }                                                                       \
    } while (false)
