#include "test_harness.h"

#include <cstdio>

int main() {
    auto& state = bw::test::TestState::Instance();
    const size_t total = state.cases.size() + state.final_cases.size();
    std::printf("[bw_tests] Running %zu test(s)...\n", total);

    auto run_list = [&](const std::vector<bw::test::TestCase>& list) {
        for (const auto& tc : list) {
            state.current_failures = 0;
            tc.fn();
            if (state.current_failures == 0) {
                ++state.total_passed;
                std::printf("  [PASS] %s\n", tc.name.c_str());
            } else {
                ++state.total_failed;
                std::printf("  [FAIL] %s (%d failure(s))\n", tc.name.c_str(), state.current_failures);
            }
        }
    };

    run_list(state.cases);
    run_list(state.final_cases);

    std::printf("[bw_tests] Summary: %d passed, %d failed.\n",
                state.total_passed, state.total_failed);
    return state.total_failed == 0 ? 0 : 1;
}
