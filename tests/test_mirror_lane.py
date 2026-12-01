"""Independent source and destination observations for the synthetic mirror lane."""

import html
import json
import socket
import sqlite3
import tempfile
import unittest
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from tests.offline_destination_peer import StoredFakeSlack
from tether.campaign_testing import OfflineCampaign
from tether.native_testing import Binding, Event, Mode, NativeSource
from tether.sanitization import Sanitizer
from tether.testing import Destination, Fault, Payload


def clock() -> int:
    return 100


class MirrorLaneTests(unittest.TestCase):
    def test_captured_content_and_order_survive_restart_and_duplicate(self) -> None:
        destination = Destination(
            "fixture-workspace", "fixture-channel", "fixture-thread"
        )
        binding = Binding(
            "fixture-task", "fixture-host", "fixture-session", destination
        )
        delivered: list[tuple[str, int, str]] = []
        admissions: list[str] = []

        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        ):
            journal = Path(directory) / "journal.sqlite"
            sink = Path(directory) / "destination.sqlite"

            @contextmanager
            def open_mirror() -> Iterator[tuple[OfflineCampaign, StoredFakeSlack]]:
                campaign = OfflineCampaign(journal, binding, Sanitizer(()), clock)
                try:
                    peer = StoredFakeSlack(sink, destination, clock)
                    try:
                        yield campaign, peer
                    finally:
                        peer.close()
                finally:
                    campaign.close()

            def forward(campaign: OfflineCampaign, event: Event) -> None:
                delivered.append((event.event_id, event.sequence, event.payload.text))
                admissions.append(
                    campaign.enqueue(
                        event,
                        {
                            "version": "runspindle.projection.v1",
                            "kind": event.kind,
                            "message": event.payload.text,
                        },
                    )
                )

            first = Event(
                binding, "first", 1, clock(), "public_summary", Payload("start <✓>")
            )
            second = Event(
                binding, "second", 2, clock(), "final", Payload("finish & retain")
            )
            source = NativeSource(binding, Mode.EVENTS, clock)
            with open_mirror() as (campaign, peer):
                self.assertEqual(
                    source.emit(first, lambda event: forward(campaign, event)).outcome,
                    "submitted",
                )
                peer.inject("send", Fault.LOST_ACK)
                self.assertEqual(campaign.tick(peer), "unknown")
                self.assertEqual(
                    source.emit(first, lambda event: forward(campaign, event)).outcome,
                    "duplicate",
                )

            # Replay through a fresh source so the durable journal also has to reject it.
            source = NativeSource(binding, Mode.EVENTS, clock)
            with open_mirror() as (campaign, peer):
                self.assertEqual(campaign.tick(peer), "confirmed")
                for event in (first, second):
                    self.assertEqual(
                        source.emit(
                            event, lambda item: forward(campaign, item)
                        ).outcome,
                        "submitted",
                    )
                self.assertEqual(admissions, ["queued", "rejected", "queued"])
                self.assertEqual(campaign.tick(peer), "unknown")
                self.assertEqual(campaign.tick(peer), "confirmed")
                self.assertEqual(campaign.tick(peer), "idle")
                self.assertEqual(campaign.counters()["destination_confirmed"], 2)

            # Read the destination's retained transcript without going through journal receipts.
            db = sqlite3.connect(sink.as_uri() + "?mode=ro", uri=True)
            try:
                snapshot = json.loads(
                    db.execute("SELECT snapshot FROM peer WHERE id=1").fetchone()[0]
                )
            finally:
                db.close()

        first_observation = ("first", 1, "start <✓>")
        second_observation = ("second", 2, "finish & retain")
        self.assertEqual(
            delivered, [first_observation, first_observation, second_observation]
        )
        original_events = [delivered[0], delivered[2]]
        self.assertEqual(
            [(row["action"], row["operation_id"]) for row in snapshot["requests"]],
            [
                ("send", "first"),
                ("readback", "first"),
                ("send", "second"),
                ("readback", "second"),
            ],
        )
        actual = []
        for ordinal, record in enumerate(snapshot["records"], start=1):
            self.assertEqual(
                record["destination"],
                {
                    "workspace_id": "fixture-workspace",
                    "channel_id": "fixture-channel",
                    "thread_id": "fixture-thread",
                },
            )
            self.assertFalse(record["deleted"])
            self.assertEqual(record["evidence_class"], "synthetic")
            raw = record["payload"]["text"]
            self.assertTrue(raw.startswith("<pre>") and raw.endswith("</pre>"))
            body = json.loads(html.unescape(raw[5:-6]))
            actual.append((record["operation_id"], ordinal, body["message"]))
        self.assertEqual(actual, original_events)
