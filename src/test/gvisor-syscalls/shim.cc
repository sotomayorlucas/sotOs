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
#include <stdlib.h>
#include <unistd.h>

#include <string>

#include "absl/flags/parse.h"
#include "skip_default.h"
#include "gtest/gtest.h"
#include "test/util/logging.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

void SetupGvisorDeathTest() {}

void TestInit(int* argc, char*** argv) {
  // Bazel normally launches this harness, and it guarantees two things the
  // suite quietly relies on: TEST_TMPDIR, and a working directory that outlives
  // every test.  Neither exists here, and the guest has no shell to export one.
  //
  // Both matter.  Several suites (stat, open, link, access, symlink, unlink)
  // chdir into a temporary directory and then REMOVE it; the process is then
  // left with no valid cwd, and gtest aborts with "Failed to get the current
  // working directory" — after which the run reports nothing at all.  Anchor
  // the process somewhere writable that no test deletes.
  if (getenv("TEST_TMPDIR") == nullptr) setenv("TEST_TMPDIR", "/tmp", 1);
  (void)chdir("/tmp");

  ::testing::InitGoogleTest(argc, *argv);

  // Apply the default exclusions COMPILED IN from SKIP, unless the caller has
  // already written a negative half of their own.  See build.sh for why this is
  // baked rather than passed: the console that types the filter truncates long
  // lines silently, so an exclusion delivered that way stopped working exactly
  // when the list grew — and the failure looked like the guest ignoring it.
  {
    const std::string skip = SOTOS_ORACLE_DEFAULT_SKIP;
    if (!skip.empty()) {
      std::string f = ::testing::GTEST_FLAG(filter);
      if (f.find('-') == std::string::npos) {
        ::testing::GTEST_FLAG(filter) = (f.empty() ? std::string("*") : f)
                                      + "-" + skip;
      } else {
        ::testing::GTEST_FLAG(filter) = f + ":" + skip;
      }
    }
  }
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
