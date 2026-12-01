"""First-reservation contention through the original Slack output callback, with a local peer."""

import asyncio
import importlib
import json
import multiprocessing
import os
import sqlite3
import sys
import tempfile
import unittest
from collections.abc import Callable
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from typing import Any
from unittest.mock import patch

from runspindle_tether.authority import VerifiedAction, digest
from runspindle_tether.upstream_outbox import Outbox
from runspindle_tether.upstream_slack_output import SlackOutput

original = importlib.import_module("agent_tether.slack.bot")
config = importlib.import_module("agent_tether").BridgeConfig
upstream_db = importlib.import_module("tether.db")


def rows(path: Path, sql: str) -> list[Any]:
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute(sql).fetchall()


def submit(
    root: Path, action: VerifiedAction, payload: dict[str, str], barrier: Any
) -> None:
    peer = root / "peer.sqlite"
    store = root / "sessions.db"

    def deny_network(event: str, _: tuple[Any, ...]) -> None:
        if event in {
            "socket.connect",
            "socket.getaddrinfo",
            "socket.bind",
            "socket.sendto",
        }:
            (root / "forbidden-network").touch()
            raise RuntimeError("network forbidden")

    sys.addaudithook(deny_network)
    bridge = original.SlackBridge(
        "synthetic-unused-token", action.channel_id, config=config(data_dir=str(root))
    )
    bridge._thread_ts[action.session_id] = action.thread_id
    commitment = {"action": asdict(action), "payload": payload}

    def clean(record: object) -> None:
        if record != commitment:
            raise ValueError("unapproved fixture commitment")

    async def send(channel: str, thread: str, text: str) -> None:
        # No uniqueness constraint or deduplication in the peer: every entry is observable.
        with closing(sqlite3.connect(peer)) as db:
            db.execute(
                "INSERT INTO posts VALUES(?,?,?,?)",
                (os.getpid(), channel, thread, text),
            )
            db.commit()
        raise TimeoutError("synthetic lost acknowledgement")

    observations = []

    async def observe(verified: VerifiedAction, body: object) -> str:
        if verified != action or body != payload:
            raise ValueError("incorrect readback scope")
        seen = rows(
            peer,
            "SELECT channel,thread,text FROM posts WHERE (SELECT visible FROM visibility)=1",
        )
        result = (
            "confirmed"
            if seen == [(action.channel_id, action.thread_id, payload["text"])]
            else "unknown"
        )
        observations.append(result)
        return result

    box = Outbox(lambda verified: verified == action, observe, require_clean=clean)
    client = SlackOutput(bridge, box, lambda verified: verified == action, send)
    reserve: Callable[[VerifiedAction, object, str, str], bool] = box._reserve
    arrivals = []

    def competing(verified: VerifiedAction, body: object, key: str, raw: str) -> bool:
        if barrier is not None:
            if rows(store, "SELECT id FROM bridge_deliveries") or rows(
                peer, "SELECT pid FROM posts"
            ):
                raise AssertionError("reservation or send preceded the initial race")
            arrivals.append(barrier.wait(timeout=10))
        return reserve(verified, body, key, raw)

    async def route() -> None:
        await bridge.on_output(action.session_id, payload["text"], {})

    with patch.object(box, "_reserve", competing):
        outcome = asyncio.run(client.execute(action, payload, route))
    (root / f"{os.getpid()}.json").write_text(
        json.dumps([arrivals, observations, outcome])
    )
    upstream_db.reset_engine()


def submit_fresh(
    root: Path, action: VerifiedAction, payload: dict[str, str], *, contend: bool
) -> list[tuple[int, Any]]:
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(2) if contend else None
    if not upstream_db.__file__:
        raise AssertionError("original SQLModel source path required")
    original_root = str(Path(upstream_db.__file__).resolve().parents[2])
    started = []
    try:
        for _ in range(2 if contend else 1):
            p = ctx.Process(target=submit, args=(root, action, payload, barrier))
            # The compatibility checkout also contains a package named tether.
            # Preserve the verified original SQLModel module in every fresh interpreter.
            with patch.object(sys, "path", [original_root, *sys.path]):
                p.start()
            started.append(p)
        reports = []
        for p in started:
            p.join(15)
            if p.exitcode != 0 or p.pid is None:
                raise AssertionError(f"submission failed or timed out: {p.exitcode}")
            reports.append((p.pid, json.loads((root / f"{p.pid}.json").read_bytes())))
        return reports
    finally:
        for p in started:
            if p.is_alive():
                p.kill()
            p.join(5)
            p.close()


class OriginalOutboxContention(unittest.TestCase):
    def test_original_slack_output_contends_before_first_reservation(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {"TETHER_AGENT_DATA_DIR": tmp}),
        ):
            root = Path(tmp).resolve()
            peer = root / "peer.sqlite"
            upstream_db.reset_engine()
            try:
                upstream_db.init_db()
            finally:
                upstream_db.reset_engine()
            with closing(sqlite3.connect(peer)) as db:
                db.executescript(
                    "CREATE TABLE posts(pid INTEGER,channel TEXT,thread TEXT,text TEXT);"
                    "CREATE TABLE visibility(visible INTEGER); INSERT INTO visibility VALUES(0);"
                )
            payload = {
                "text": "one synthetic output",
                "turn_id": "turn",
                "platform": "slack",
            }
            action = VerifiedAction(
                "event",
                "actor",
                "workspace",
                "channel",
                "thread",
                "message",
                "session",
                "host",
                7,
                "output",
                digest(payload),
            )
            query = "SELECT id,delivery_key,session_id,platform,method,attempts,payload,status FROM bridge_deliveries"
            report = submit_fresh(root, action, payload, contend=True)
            self.assertCountEqual(
                [value for _, value in report],
                [[[0], ["unknown"], "unknown"], [[1], ["unknown"], "unknown"]],
            )
            posts = rows(
                peer, "SELECT pid,channel,thread,text FROM posts ORDER BY rowid"
            )
            self.assertEqual(
                len(posts), 1, "duplicate or absent original Slack callback effect"
            )
            self.assertIn(posts[0][0], [pid for pid, _ in report])
            self.assertEqual(
                posts[0][1:], (action.channel_id, action.thread_id, payload["text"])
            )
            [retained] = rows(root / "sessions.db", query)
            self.assertEqual(
                retained[1:6],
                (
                    "runspindle:" + digest([action.workspace_id, action.event_id]),
                    action.session_id,
                    "runspindle",
                    "exact_output",
                    1,
                ),
            )
            self.assertEqual(
                json.loads(retained[6]), {"action": asdict(action), "payload": payload}
            )
            self.assertEqual(retained[7], "runspindle_unknown")
            with closing(sqlite3.connect(peer)) as db:
                db.execute("UPDATE visibility SET visible=1")
                db.commit()
            [(pid, result)] = submit_fresh(root, action, payload, contend=False)
            self.assertNotIn(pid, [first for first, _ in report])
            self.assertEqual(result, [[], ["confirmed"], "confirmed"])
            self.assertEqual(
                rows(root / "sessions.db", query),
                [(*retained[:7], "runspindle_confirmed")],
            )
            self.assertEqual(
                rows(peer, "SELECT pid,channel,thread,text FROM posts ORDER BY rowid"),
                posts,
            )
            self.assertFalse((root / "forbidden-network").exists())
