#include "test_harness.h"

#include <cstdio>

int main() {
    auto& state = bw::test::TestState::Instance();
    std::printf("[bw_tests] Running %zu test(s)...\n", state.cases.size());

    for (const auto& tc : state.cases) {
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

    std::printf("[bw_tests] Summary: %d passed, %d failed.\n",
                state.total_passed, state.total_failed);
    return state.total_failed == 0 ? 0 : 1;
}
