"""Synthetic native capabilities and pre-emission redaction only."""

import unittest
from dataclasses import asdict
from itertools import product

from tether.native_testing import Availability, Binding, Event, Mode, NativeSource
from tether.sanitization import Sanitizer, UnsafeProjection
from tether.testing import Destination, FakeSlack, Payload, Request

PUBLIC = (
    "lifecycle",
    "public_summary",
    "tool_start",
    "tool_update",
    "tool_complete",
    "result",
    "error",
    "final",
    "usage",
)
SUPPORT: dict[Mode, tuple[str, ...]] = {
    Mode.EVENTS: PUBLIC,
    Mode.FINAL_ONLY: ("final",),
    Mode.SNAPSHOT_ONLY: ("snapshot",),
    Mode.UNSUPPORTED: (),
}
UNAVAILABLE = (Availability.UNBOUND, Availability.STALE, Availability.DISCONNECTED)
CANARY = "invented-matrix-canary"
CLEAN = "Public update [redacted] complete"


class NativePrivacyMatrix(unittest.TestCase):
    def test_rebind_and_replay(self) -> None:
        self.assertEqual(set(SUPPORT), set(Mode))
        self.assertEqual(set(UNAVAILABLE), set(Availability) - {Availability.BOUND})
        kinds = (*PUBLIC, "snapshot", "unknown", "hidden_reasoning")
        for mode, state, kind in product(Mode, UNAVAILABLE, kinds):
            with self.subTest(mode=mode, state=state, kind=kind):
                self.check_case(mode, state, kind)

    def check_case(self, mode: Mode, state: Availability, kind: str) -> None:
        dest = Destination("w-1", "c-1", "t-1")
        binding = Binding("task-1", "host-1", "session-1", dest)
        source = NativeSource(binding, mode, lambda: 100)
        peer = FakeSlack(dest, lambda: 100, lambda: "message-1")
        seen: list[Event] = []

        def send(item: Event) -> None:
            seen.append(item)
            peer.send(item.binding.destination, item.event_id, item.payload)

        sanitizer = Sanitizer((CANARY,))
        message = f"Public update {CANARY} complete"

        def project(availability: Availability) -> str:
            source.set_availability(availability)
            matrix = source.matrix()
            expected = {
                "mode": mode.value,
                "availability": availability.value,
                "supported": sorted(SUPPORT[mode]),
                "evidence_class": "synthetic",
                "control": False,
                "live_coverage": "not_run",
            }
            self.assertEqual(matrix, expected)
            self.assertNotIn(CANARY, repr(matrix))
            raw = {
                "version": "runspindle.projection.v1",
                "kind": kind,
                "message": message,
                "capabilities": matrix,
            }
            if kind in ("unknown", "hidden_reasoning"):
                with self.assertRaises(UnsafeProjection):
                    sanitizer.project(raw)
                # Independently challenge NativeSource with clean text only.
                text: str = sanitizer.normalize(message)
            else:
                clean = sanitizer.project(raw)
                self.assertEqual(clean["capabilities"], expected)
                self.assertNotIn(CANARY, repr(clean))
                text = clean["message"]
            self.assertEqual(text, CLEAN)
            return text

        payload = Payload(project(state))
        sanitizer.require_payload(payload)
        item = Event(binding, "event-1", 1, 100, kind, payload)
        self.assertEqual(source.emit(item, send).outcome, state.value)
        self.assertEqual((seen, peer.requests, peer.records), ([], [], {}))

        self.assertEqual(project(Availability.BOUND), payload.text)
        allowed = kind in SUPPORT[mode]
        first = "submitted" if allowed else "unsupported"
        replay = "duplicate" if allowed else "unsupported"
        self.assertEqual(source.emit(item, send).outcome, first)
        self.assertEqual(seen, [item] if allowed else [])
        self.assertEqual(source.emit(item, send).outcome, replay)
        self.assertEqual(
            [asdict(o) for o in source.observations],
            [
                {"sequence": 1, "outcome": result, "evidence_class": "synthetic"}
                for result in (state.value, first, replay)
            ],
        )
        self.assertEqual(seen, [item] if allowed else [])
        request = Request("send", dest, "event-1", None, Payload(CLEAN).digest(), 100)
        self.assertEqual(peer.requests, [request] if allowed else [])
        self.assertEqual(len(peer.records), int(allowed))
        if allowed:
            record = peer.records["message-1"]
            self.assertEqual(record.destination, dest)
            self.assertEqual(record.operation_id, "event-1")
            self.assertEqual(record.payload, Payload(CLEAN))
            self.assertFalse(record.deleted)
        for observed in (seen, peer.requests, peer.records, source.observations):
            self.assertNotIn(CANARY, repr(observed))
