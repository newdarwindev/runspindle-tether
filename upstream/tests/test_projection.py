"""Observe actual SQLite, rendered bytes and independent synthetic provider effects."""

import html
import importlib
import importlib.metadata
import inspect
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CANARIES = (
    "fixture-configured-private",
    "fixture-header-private",
    "fixture-query-private",
    "fixture-bearer-private",
    "fixture-attachment-private",
)


class ProjectionTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.command = [
            sys.executable,
            "-I",
            "-S",
            "-B",
            *(["-O"] if sys.flags.optimize else []),
            str(Path(__file__).resolve()),
            str(self.base),
            str(Path(inspect.getfile(importlib.import_module("tether"))).parents[2]),
            str(
                Path(inspect.getfile(importlib.import_module("agent_tether"))).parents[
                    2
                ]
            ),
            str(importlib.metadata.distribution("pydantic").locate_file("")),
        ]

    def run_probe(self, operation: str) -> str:
        return subprocess.check_output(
            [*self.command, operation], env={}, text=True, timeout=15
        )

    def assert_clean(self, value: bytes) -> None:
        for canary in CANARIES:
            self.assertNotIn(canary.encode(), value)

    def row(self) -> str:
        with closing(sqlite3.connect(self.base / "admission.db")) as db:
            (row,) = db.execute("SELECT body FROM sanitized_projections").fetchall()
            return str(row[0])

    def test_reopen_scan_original_render_and_capabilities(self) -> None:
        original = json.loads(self.run_probe("write"))
        row = self.row()
        self.assert_clean(row.encode())
        self.assertEqual(json.loads(row)["capabilities"], original)
        for file in self.base.iterdir():
            self.assert_clean(file.read_bytes())
        output = self.run_probe("render").strip()
        self.assert_clean(output.encode())
        self.assertNotIn("<script>", output)
        projected = json.loads(html.unescape(output[5:-6]))
        self.assertEqual(projected["capabilities"], original)
        self.assertEqual(original["mode"], "unsupported")
        self.assertEqual(original["availability"], "stale")
        self.assertEqual(original["supported"], [])
        self.assertIs(original["control"], False)
        self.assertEqual(original["live_coverage"], "not_run")
        self.assertIn("• visible <script>", projected["message"])
        self.assertEqual(json.loads(row)["url"], "https://example.test/status")
        self.assertEqual(projected["result"]["list"][0]["visible"], 42)

    def test_unavailable_modes_keep_audited_capabilities(self) -> None:
        examples = json.loads(self.run_probe("capabilities"))
        self.assertEqual(len(examples), 4)
        for before, after in examples:
            self.assertEqual(before, after)
            self.assertEqual(after["availability"], "disconnected")
            self.assertEqual(after["live_coverage"], "not_run")
            self.assertIs(after["control"], False)

    def test_mutated_privacy_boundary_fails_same_durable_scan(self) -> None:
        self.run_probe("mutate")
        row = self.row().encode()
        with self.assertRaises(AssertionError):
            self.assert_clean(row)
        self.assertIn(CANARIES[3].encode(), row)
        # A fresh renderer still applies current policy to historical dirty rows.
        self.assert_clean(self.run_probe("render").encode())

    def test_rejected_input_has_no_provider_or_journal_effect(self) -> None:
        self.run_probe("reject")
        with (
            closing(sqlite3.connect(self.base / "provider.db")) as provider,
            closing(sqlite3.connect(self.base / "journal.db")) as journal,
        ):
            for table in ("calls", "effects"):
                self.assertEqual(
                    provider.execute(f"SELECT * FROM {table}").fetchall(), []
                )
            self.assertEqual(
                journal.execute("SELECT * FROM provider_attempts").fetchall(), []
            )

        self.assertEqual(self.run_probe("allow").strip(), "accepted")
        with closing(sqlite3.connect(self.base / "provider.db")) as provider:
            self.assertEqual(
                provider.execute("SELECT action FROM calls").fetchall(), [("send",)]
            )
            self.assertEqual(
                provider.execute("SELECT COUNT(*) FROM effects").fetchone(), (1,)
            )


def probe() -> None:
    # Run compatibility code in a fresh process; the test driver owns upstream tether.
    sys.path.insert(0, str(ROOT))
    from dataclasses import replace
    from unittest.mock import patch

    from runspindle_tether.signed_parent import OwnerBinding, SignedInputAuthenticator
    from runspindle_tether.upstream_projection import PreparedProjectionSources
    from tests.test_provider_journal import DEST, PAYLOAD, DurableFake, envelope, route
    from tests.test_signed_upstream_parent import authority
    from tests.test_slack_ingress import NOW, ROUTE, SECRET, callback, headers, wire
    from tether.admission import canonical
    from tether.journal import ProviderJournal
    from tether.native_testing import Availability, Binding, Mode, NativeSource
    from tether.sanitization import UnsafeProjection
    from tether.testing import Destination

    base, upstream, agent, dependencies = map(Path, sys.argv[1:5])
    operation = sys.argv[5]
    sources = PreparedProjectionSources(upstream, agent, dependencies, (CANARIES[0],))
    with closing(
        SignedInputAuthenticator.open(
            str(base / "admission.db"),
            SECRET,
            ROUTE,
            lambda: NOW,
            OwnerBinding("session", "host", 7),
            authority,
            sanitizer=sources,
        )
    ) as parent:
        app = parent.admission
        sanitizer = app.sanitizer
        if operation == "render":
            print(app.render_projection("task", 1))
            return
        raw = wire(callback())
        if operation != "allow":
            parent(raw, headers(raw))
        source = NativeSource(
            Binding("task-1", "host-1", "session-1", DEST), Mode.UNSUPPORTED, lambda: 1
        )
        source.set_availability(Availability.STALE)
        projection = {
            "version": "runspindle.projection.v1",
            "kind": "final",
            "message": "- visible <script> " + CANARIES[0],
            "url": "https://example.test/status?auth=" + CANARIES[2],
            "arguments": {"headers": [["Authorization", CANARIES[1]]]},
            "error": {"nested": [{"summary": "Bearer " + CANARIES[3]}]},
            "attachments": [
                {"caption": "Bearer " + CANARIES[4], "filename": "fixture.txt"}
            ],
            "result": {"list": [{"visible": 42}]},
            "capabilities": source.matrix(),
        }
        if operation == "capabilities":
            examples = []
            for mode in Mode:
                observed = NativeSource(
                    Binding("task-1", "host-1", "session-1", DEST), mode, lambda: 1
                )
                observed.set_availability(Availability.DISCONNECTED)
                matrix = observed.matrix()
                projected = sanitizer.project(dict(projection, capabilities=matrix))
                examples.append([matrix, projected["capabilities"]])
            print(json.dumps(examples))
        elif operation == "mutate":
            with patch.object(sanitizer, "_upstream", lambda value, mode: value):
                app.persist_projection("task", 1, projection)
        elif operation == "write":
            app.persist_projection("task", 1, projection)
            print(json.dumps(source.matrix()))
        elif operation in ("reject", "allow"):
            destination = Destination(
                ROUTE.workspace_id, ROUTE.channel_id, ROUTE.thread_ts
            )
            payload = (
                replace(PAYLOAD, text="Bearer " + CANARIES[3])
                if operation == "reject"
                else PAYLOAD
            )
            request = json.loads(envelope())
            request["binding"] = app.envelopes()[0]["binding"]
            bound = canonical(request)
            with (
                closing(
                    ProviderJournal(
                        str(base / "journal.db"),
                        app,
                        lambda raw, digest: raw == bound and digest == payload.digest(),
                        route,
                    )
                ) as journal,
                closing(DurableFake(str(base / "provider.db"))) as provider,
                patch("tests.test_provider_journal.DEST", destination),
            ):
                if operation == "reject":
                    with unittest.TestCase().assertRaises(UnsafeProjection):
                        journal.send(bound, payload, provider)
                else:
                    print(journal.send(bound, payload, provider).state)
        else:
            raise ValueError("unsupported probe")


if __name__ == "__main__":
    probe()
