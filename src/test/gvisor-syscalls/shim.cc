// sotOs · replacements for the two gVisor test/util sources that only build
// under Bazel.  Nothing here changes what the tests ASSERT — that is the whole
// point of using this suite as an oracle — it only removes the build system.
//
//   test/util/test_util_impl.cc   pulls in google/benchmark, which exists in
//                                 gVisor's WORKSPACE and nowhere else.  sotOs
//                                 runs the correctness tests, not the
//                                 benchmarks, so the benchmark half is dropped
//                                 and the gtest half kept verbatim, including
//                                 the SIGPIPE mask the tests rely on.
//   test/util/test_util_runfiles.cc  resolves paths through Bazel's runfiles
//                                 tree.  There is no runfiles tree here, and a
//                                 sotOs guest has no working directory worth
//                                 speaking of, so the path is returned as-is.
//                                 Any test that actually needs a data
//                                 dependency will fail loudly on open(), which
//                                 is the honest outcome — better than a silent
//                                 wrong path.
#include <signal.h>

#include <string>

#include "absl/flags/parse.h"
#include "gtest/gtest.h"
#include "test/util/logging.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

void SetupGvisorDeathTest() {}

void TestInit(int* argc, char*** argv) {
  ::testing::InitGoogleTest(argc, *argv);
  // Load-bearing, not boilerplate: a suite like fcntl re-executes ITSELF with
  // an absl flag (--child_set_lock_on) to get a second process for the
  // file-lock tests.  Drop this and those tests silently test nothing.
  ::absl::ParseCommandLine(*argc, *argv);

  // Kept verbatim from test_util_impl.cc: SIGPIPE is common in these tests and
  // none of them are written to handle it.
  struct sigaction sa = {};
  sa.sa_handler = SIG_IGN;
  TEST_CHECK(sigaction(SIGPIPE, &sa, nullptr) == 0);
}

int RunAllTests() { return RUN_ALL_TESTS(); }

std::string RunfilePath(std::string path) { return path; }

}  // namespace testing
}  // namespace gvisor
