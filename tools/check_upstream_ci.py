#!/usr/bin/env python3
"""Mandatory actual-upstream suite: exact sources/dependencies, no fallback."""

from __future__ import annotations

import importlib.metadata
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def verify_dependencies(requirements: Path) -> None:
    for raw in requirements.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)", line)
        if match is None:
            raise ValueError("Unpinned upstream dependency")
        name, version = match.groups()
        if importlib.metadata.version(name) != version:
            raise ValueError("Wrong upstream dependency version")


def run_sidecar(command: list[str]) -> int:
    def report(code: str) -> None:
        print(
            json.dumps(
                {
                    "type": "verification_diagnostic",
                    "version": 1,
                    "stage": "upstream_suite",
                    "code": code,
                },
                separators=(",", ":"),
            ),
            file=sys.stderr,
        )

    try:
        result = subprocess.run(command, timeout=150, check=False)
    except subprocess.TimeoutExpired:
        report("timeout")
        return 1
    if result.returncode == 124:
        report("timeout")
        return 1
    if result.returncode:
        report("child_failed")
    return result.returncode


def main() -> int:
    runner_temp = os.environ.get("RUNNER_TEMP")
    dependency_args = []
    if runner_temp:
        dependencies = (Path(runner_temp) / "tether-upstream").resolve(strict=True)
        dependency_args = ["--dependencies", str(dependencies)]
    else:
        verify_dependencies(ROOT / "upstream/requirements.txt")
    return run_sidecar(
        [
            sys.executable,
            "-B",
            *(["-O"] if sys.flags.optimize else []),
            str(ROOT / "tools/check_upstream_sidecar.py"),
            str(ROOT / ".upstream-tether"),
            str(ROOT / ".upstream-agent-tether"),
            *dependency_args,
        ]
    )


if __name__ == "__main__":
    raise SystemExit(main())
