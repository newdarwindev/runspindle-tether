"""Dependency admission rejects missing or drifted upstream environments."""

from __future__ import annotations

import importlib.metadata
import io
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from tools import check_upstream_ci as ci
from tools import hygiene


class DependencyTests(unittest.TestCase):
    def test_exact_versions_required(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "requirements.txt"
            path.write_text("# comment\nsqlmodel==0.0.27\n")
            with patch.object(importlib.metadata, "version", return_value="0.0.27"):
                ci.verify_dependencies(path)
            with patch.object(importlib.metadata, "version", return_value="0.0.28"):
                with self.assertRaises(ValueError):
                    ci.verify_dependencies(path)
            with patch.object(
                importlib.metadata,
                "version",
                side_effect=importlib.metadata.PackageNotFoundError,
            ):
                with self.assertRaises(importlib.metadata.PackageNotFoundError):
                    ci.verify_dependencies(path)

    def test_unpinned_dependency_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "requirements.txt"
            path.write_text("sqlmodel>=0.0.27\n")
            with patch.object(importlib.metadata, "version") as version:
                with self.assertRaises(ValueError):
                    ci.verify_dependencies(path)
            version.assert_not_called()


class OutcomeTests(unittest.TestCase):
    def test_failed_sidecar_reports_only_finite_outcome(self) -> None:
        cases = (
            (subprocess.TimeoutExpired(["sidecar"], 150), "timeout"),
            (subprocess.CompletedProcess(["sidecar"], 124), "timeout"),
            (subprocess.CompletedProcess(["sidecar"], 1), "child_failed"),
        )
        for outcome, code in cases:
            with self.subTest(code=code, outcome=type(outcome).__name__):
                output = io.StringIO()
                with (
                    patch.object(
                        ci.subprocess,
                        "run",
                        side_effect=outcome if isinstance(outcome, Exception) else None,
                        return_value=outcome if not isinstance(outcome, Exception) else None,
                    ),
                    redirect_stderr(output),
                ):
                    self.assertEqual(ci.run_sidecar(["sidecar"]), 1)
                self.assertEqual(
                    hygiene.reported_failure(output.getvalue()),
                    {
                        "category": "checker_report",
                        "provenance": "child_output_unverified",
                        "stage": "upstream_suite",
                        "code": code,
                    },
                )

    def test_empty_or_skipped_upstream_suite_is_failure(self) -> None:
        from tools.check_upstream_sidecar import accepted

        result = unittest.TestResult()
        self.assertFalse(accepted(result))
        result.testsRun = 1
        self.assertTrue(accepted(result))
        result.skipped.append(
            (unittest.FunctionTestCase(lambda: None), "missing prerequisite")
        )
        self.assertFalse(accepted(result))
