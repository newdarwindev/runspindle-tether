"""Run the disposable synthetic mirror suite with a fail-closed result."""

import unittest


def main() -> int:
    for module in ("tests.test_mirror_lane", "tests.test_offline_campaign"):
        suite = unittest.defaultTestLoader.loadTestsFromName(module)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        if not result.testsRun or result.skipped or not result.wasSuccessful():
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
