#!/usr/bin/env python3
"""Isolated original-upstream adapter tests; never activates chat or model clients."""

import argparse
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def accepted(result: unittest.TestResult) -> bool:
    return result.testsRun > 0 and not result.skipped and result.wasSuccessful()


def main() -> int:
    from runspindle_tether.source_gate import verify

    parser = argparse.ArgumentParser()
    parser.add_argument("tether", type=Path)
    parser.add_argument("agent_tether", type=Path)
    parser.add_argument("--dependencies", type=Path)
    args = parser.parse_args()
    roots = [args.agent_tether.resolve() / "src", args.tether.resolve() / "agent", ROOT]
    dependency_check = ""
    if args.dependencies is not None:
        dependencies = args.dependencies.resolve(strict=True)
        if not dependencies.is_dir():
            raise ValueError("Upstream dependency path must be a directory")
        roots.append(dependencies)
        dependency_check = (
            "; from tools.check_upstream_ci import verify_dependencies"
            "; from pathlib import Path"
            "; verify_dependencies(Path("
            + repr(str(ROOT / "upstream/requirements.txt"))
            + "))"
        )
    for name, path in [("tether", args.tether), ("agent-tether", args.agent_tether)]:
        verify(path.resolve(), name, ROOT / "upstream/pins.json")
    code = (
        "import sys,unittest; sys.path[:0]="
        + repr([str(p) for p in roots])
        + dependency_check
        + "; suite=unittest.defaultTestLoader.discover("
        + repr(str(ROOT / "upstream/tests"))
        + "); result=unittest.TextTestRunner(verbosity=2).run(suite); from tools.check_upstream_sidecar import accepted; sys.exit(not accepted(result))"
    )
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                *(["-S"] if args.dependencies is not None else []),
                *(["-O"] if sys.flags.optimize else []),
                "-c",
                code,
            ],
            env=env,
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        return 124
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
