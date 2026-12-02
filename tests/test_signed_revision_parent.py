"""Signed create/edit into the original callback gate, across real processes."""

from __future__ import annotations

import asyncio
import hashlib
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from runspindle_tether.authority import AuthorityGate, Denied, VerifiedAction
from runspindle_tether.signed_parent import OwnerBinding, SignedRevisionParent
from tests.test_slack_ingress import (
    NOW,
    ROUTE,
    SECRET,
    callback,
    headers,
    normalized,
    wire,
)
from tests.test_slack_revisions import changed
from tether.admission import Grant, Rejected, canonical
from tether.intent import expected_task_id
from tether.semantic_journal import IntentReferences

SOURCE = dict(
    app_id=ROUTE.app_id,
    account_id="acct-synthetic",
    actor_id=ROUTE.actor_id,
    workspace_id=ROUTE.workspace_id,
    channel_id=ROUTE.channel_id,
    thread_id=ROUTE.thread_ts,
    message_id=callback()["event"]["ts"],
)
TASK = expected_task_id(SOURCE)
CREATE = callback()
EDIT = changed()


def open_parent(root: Path) -> SignedRevisionParent:
    grants = {}
    for value, revision, kind in ((CREATE, 1, "create"), (EDIT, 2, "edit")):
        text = (
            value["event"]["text"]
            if revision == 1
            else value["event"]["message"]["text"]
        )
        event = normalized(
            event_id=value["event_id"], revision=revision, kind=kind, text=text
        )
        event_digest = hashlib.sha256(canonical(event)).hexdigest()
        grants[event_digest] = Grant(
            ROUTE.identity,
            event_digest,
            TASK,
            revision,
            f"op-{revision}",
            "policy",
            "host",
            7,
            f"raw-{revision}",
            "slack-install",
        )
    return SignedRevisionParent.open(
        str(root / "revisions.sqlite"),
        SECRET,
        ROUTE,
        lambda: NOW,
        OwnerBinding("session", "host", 7),
        "acct-synthetic",
        lambda envelope: IntentReferences(
            "v3-" + str(envelope["binding"]["revision"]),
            "delivery-" + str(envelope["binding"]["revision"]),
        ),
        lambda identity, event_digest: grants.get(event_digest),
    )


class SignedRevisionParentTests(unittest.IsolatedAsyncioTestCase):
    async def test_duplicate_guard_mutation_fails_independent_effect_count(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            parent = open_parent(Path(directory))
            self.addCleanup(parent.close)
            effects: list[VerifiedAction] = []

            async def execute(action: VerifiedAction, _: object) -> None:
                effects.append(action)

            gate = AuthorityGate(parent, lambda _: True, execute)
            raw = wire(CREATE)
            original = parent.ingress._ingest
            retained = original(raw, headers(raw), parent_policy=True)
            self.assertEqual(retained[0], "admitted")
            with self.assertRaisesRegex(Rejected, "already retained"):
                parent(raw, headers(raw))
            self.assertEqual(effects, [])
            # Mutate only the replay disposition. The independent effect list
            # must detect the otherwise valid callback reaching Core twice.
            with patch.object(
                parent.ingress,
                "_ingest",
                return_value=("admitted", retained[1], retained[2]),
            ):
                for _ in range(2):
                    await gate.dispatch(
                        raw,
                        headers(raw),
                        lambda: gate.effect(
                            "send_input", "session", {"text": CREATE["event"]["text"]}
                        ),
                    )
            with self.assertRaisesRegex(AssertionError, "2 != 1"):
                self.assertEqual(len(effects), 1)

    async def test_create_edit_and_replays_across_fresh_processes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with closing(sqlite3.connect(root / "effects.sqlite")) as db, db:
                db.execute(
                    "CREATE TABLE effects(event TEXT, task TEXT, revision INTEGER, "
                    "actor TEXT, thread TEXT, message TEXT, text TEXT)"
                )
            for mode in ("create", "edit", "replay-create", "replay-edit"):
                result = await asyncio.to_thread(
                    subprocess.run,
                    [
                        sys.executable,
                        "-B",
                        "-m",
                        "unittest",
                        "tests.test_signed_revision_parent."
                        "SignedRevisionParentTests.test_child",
                    ],
                    env={
                        **os.environ,
                        "REVISION_PARENT_ROOT": str(root),
                        "REVISION_PARENT_MODE": mode,
                    },
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
            with closing(sqlite3.connect(root / "effects.sqlite")) as db:
                self.assertEqual(
                    db.execute("SELECT * FROM effects ORDER BY revision").fetchall(),
                    [
                        (
                            CREATE["event_id"],
                            TASK,
                            1,
                            ROUTE.actor_id,
                            ROUTE.thread_ts,
                            SOURCE["message_id"],
                            CREATE["event"]["text"],
                        ),
                        (
                            EDIT["event_id"],
                            TASK,
                            2,
                            ROUTE.actor_id,
                            ROUTE.thread_ts,
                            SOURCE["message_id"],
                            EDIT["event"]["message"]["text"],
                        ),
                    ],
                )

    async def test_child(self) -> None:
        directory = os.environ.get("REVISION_PARENT_ROOT")
        if directory is None:
            return
        root = Path(directory)
        mode = os.environ["REVISION_PARENT_MODE"]
        parent = open_parent(root)
        self.addCleanup(parent.close)

        async def execute(action: VerifiedAction, payload: object) -> None:
            if not isinstance(payload, dict):
                raise AssertionError("expected structured input")
            with closing(sqlite3.connect(root / "effects.sqlite")) as db, db:
                db.execute(
                    "INSERT INTO effects VALUES (?,?,?,?,?,?,?)",
                    (
                        action.event_id,
                        action.task_id,
                        action.revision,
                        action.actor_id,
                        action.thread_id,
                        action.message_id,
                        payload["text"],
                    ),
                )

        gate = AuthorityGate(
            parent,
            lambda action: action.task_id == TASK and action.revision in (1, 2),
            execute,
        )
        value = CREATE if mode.endswith("create") else EDIT
        raw = wire(value)
        text = (value["event"].get("message") or value["event"])["text"].strip()

        async def operation() -> object:
            return await gate.effect("send_input", "session", {"text": text})

        if mode.startswith("replay"):
            with self.assertRaisesRegex(Rejected, "already retained"):
                await gate.dispatch(raw, headers(raw), operation)
        else:
            await gate.dispatch(raw, headers(raw), operation)

    async def test_wrong_scope_and_owner_deny_without_admission(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            parent = open_parent(Path(directory))
            self.addCleanup(parent.close)
            effects: list[object] = []

            async def execute(action: VerifiedAction, payload: object) -> None:
                effects.append((action, payload))

            gate = AuthorityGate(parent, lambda _: True, execute)
            for bad in (
                callback(channel="COTHER"),
                callback(thread_ts="1900000000.999999"),
            ):
                raw = wire(bad)
                with self.assertRaises(Rejected):
                    await gate.dispatch(
                        raw,
                        headers(raw),
                        lambda: gate.effect(
                            "send_input", "session", {"text": bad["event"]["text"]}
                        ),
                    )
            raw = wire(CREATE)
            with self.assertRaises(Rejected):
                await gate.dispatch(
                    raw,
                    headers(raw, secret=b"forged"),
                    lambda: gate.effect(
                        "send_input", "session", {"text": CREATE["event"]["text"]}
                    ),
                )
            for text in ("   ", " !unqualified"):
                command = callback(text=text)
                raw = wire(command)
                with self.assertRaisesRegex(Rejected, "separate hooks"):
                    await gate.dispatch(
                        raw,
                        headers(raw),
                        lambda: gate.effect(
                            "send_input", "session", {"text": text.strip()}
                        ),
                    )
            parent.owner = OwnerBinding("session", "host", 8)
            with self.assertRaises(Denied):
                await gate.dispatch(
                    raw,
                    headers(raw),
                    lambda: gate.effect(
                        "send_input", "session", {"text": CREATE["event"]["text"]}
                    ),
                )
            self.assertEqual(effects, [])
            self.assertEqual(parent.ingress.admission.envelopes(), [])
