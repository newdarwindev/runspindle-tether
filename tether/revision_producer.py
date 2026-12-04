"""Read-only, challenge-bound replay of atomically retained Console v1 records."""

import base64
import json
import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tether.admission import Rejected, canonical, identifier
from tether.intent import digest
from tether.sanitization import Sanitizer

FAMILY = 1413545989
SCHEMA = """
CREATE TABLE console_revisions (
    source TEXT NOT NULL, task TEXT NOT NULL, revision INTEGER NOT NULL,
    payload BLOB NOT NULL, sha256 TEXT NOT NULL, signature TEXT NOT NULL,
    PRIMARY KEY(source,task,revision), UNIQUE(task,revision));
"""
MAX_SAFE = 2**53 - 1


def _wire(value: dict[str, Any]) -> bytes:
    # Console verifies JSON.stringify in field insertion order, including identity.
    wire = json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode()
    if len(wire) > 16384:
        raise Rejected("oversized Console record")
    return wire


def _signature(sign: Callable[[bytes], bytes], wire: bytes) -> str:
    signature = sign(wire)
    if type(signature) is not bytes or len(signature) != 64:
        raise Rejected("invalid Ed25519 signature")
    return base64.b64encode(signature).decode("ascii")


@dataclass(frozen=True)
class ProjectionWriter:
    source: str
    project: Callable[[bytes], tuple[dict[str, Any], dict[str, Any]]]
    sign: Callable[[bytes], bytes]

    def retain(
        self, db: sqlite3.Connection, envelope: dict[str, Any], sanitizer: Sanitizer
    ) -> None:
        identifier(self.source)
        binding = envelope["binding"]
        task, revision = binding["task_id"], binding["revision"]
        identity, projection = self.project(canonical(envelope))
        if set(identity) != {
            "task",
            "host",
            "workspace",
            "leaseEpoch",
            "nativeSession",
            "browser",
        }:
            raise Rejected("invalid Console identity")
        for name in ("task", "host", "workspace", "nativeSession", "browser"):
            identifier(identity[name])
        if (
            (
                identity["task"],
                identity["host"],
                identity["workspace"],
                identity["leaseEpoch"],
            )
            != (
                task,
                binding["host_id"],
                binding["workspace_id"],
                binding["lease_epoch"],
            )
            or type(identity["leaseEpoch"]) is not int
            or identity["leaseEpoch"] > MAX_SAFE
        ):
            raise Rejected("Console binding mismatch")
        # This passive seam accepts only JSON.stringify-stable, approved scalar fields.
        if (
            set(projection)
            != {
                "revision",
                "observedAt",
                "connection",
                "authority",
                "evidenceClass",
                "label",
                "simulated",
                "viewUrl",
            }
            or type(projection["observedAt"]) is not int
            or not 0 <= projection["observedAt"] <= MAX_SAFE
            or projection["authority"] != "denied"
            or projection["viewUrl"] is not None
            or projection["connection"] not in ("online", "offline", "unknown")
            or projection["evidenceClass"] != "synthetic_component"
            or projection["simulated"] is not True
            or type(projection["label"]) is not str
            or len(projection["label"]) > 2048
        ):
            raise Rejected("unsupported passive Console projection")
        if (
            type(projection.get("revision")) is not int
            or projection["revision"] != revision
            or revision > MAX_SAFE
        ):
            raise Rejected("Console projection revision")
        if revision > 1:
            previous = db.execute(
                "SELECT payload FROM console_revisions WHERE source=? AND task=? AND revision=?",
                (self.source, task, revision - 1),
            ).fetchone()
            if previous is None or _wire(json.loads(previous[0])["identity"]) != _wire(
                identity
            ):
                raise Rejected("Console projection predecessor")
        record = dict(
            version=1,
            kind="record",
            source=self.source,
            identity=identity,
            revision=revision,
            projection=projection,
        )
        sanitizer.require_clean(record)
        wire = _wire(record)
        db.execute(
            "INSERT INTO console_revisions VALUES (?,?,?,?,?,?)",
            (
                self.source,
                task,
                revision,
                wire,
                digest(wire),
                _signature(self.sign, wire),
            ),
        )


class RevisionProducer:
    """One disposable reader per subscription. Only admission proofs are signed here."""

    def __init__(
        self,
        path: Path,
        source: str,
        identity: dict[str, Any],
        sign: Callable[[bytes], bytes],
    ):
        self.source = source
        self.identity = dict(identity)
        self.sign = sign
        self.head: int | None = None
        self.db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        if self.db.execute("PRAGMA application_id").fetchone() != (FAMILY,):
            self.close()
            raise Rejected("wrong Console store family")

    def close(self) -> None:
        self.db.close()

    def _records(
        self, identity: dict[str, Any], start: int, end: int
    ) -> list[dict[str, Any]]:
        if _wire(identity) != _wire(self.identity):
            raise Rejected("wrong Console identity")
        rows = self.db.execute(
            "SELECT revision,payload,sha256,signature FROM console_revisions "
            "WHERE source=? AND task=? AND revision BETWEEN ? AND ? ORDER BY revision",
            (self.source, self.identity["task"], start, end),
        )
        records = []
        for revision, wire, sha, signature in rows:
            record = json.loads(wire)
            if (
                digest(wire) != sha
                or _wire(record) != wire
                or record["revision"] != revision
                or record["source"] != self.source
                or _wire(record["identity"]) != _wire(identity)
            ):
                raise Rejected("Console record integrity")
            records.append(dict(payload=record, signature=signature))
        return records

    def open(
        self, identity: dict[str, Any], challenge: str, afterRevision: int | None
    ) -> dict[str, Any]:
        if (
            self.head is not None
            or not re.fullmatch("[0-9a-f]{64}", challenge)
            or (
                afterRevision is not None
                and (
                    type(afterRevision) is not int or not 0 <= afterRevision <= MAX_SAFE
                )
            )
        ):
            raise Rejected("invalid Console admission")
        row = self.db.execute(
            "SELECT revision FROM slack_versions WHERE task=?", (self.identity["task"],)
        ).fetchone()
        if row is None:
            raise Rejected("missing admitted head")
        head = int(row[0])
        records = self._records(identity, head, head)
        if len(records) != 1:
            raise Rejected("missing Console head")
        admission = dict(
            version=1,
            kind="admission",
            source=self.source,
            identity=self.identity,
            challenge=challenge,
            afterRevision=afterRevision,
            headRevision=head,
            headDigest=digest(_wire(records[0]["payload"])),
        )
        signature = _signature(self.sign, _wire(admission))
        self.head = head
        return dict(payload=admission, signature=signature)

    def snapshot(self, identity: dict[str, Any]) -> dict[str, Any]:
        if self.head is None:
            raise Rejected("Console source not open")
        records = self._records(identity, self.head, self.head)
        if len(records) != 1:
            raise Rejected("missing Console snapshot")
        return records[0]

    def range(
        self, identity: dict[str, Any], fromRevision: int, throughRevision: int
    ) -> list[dict[str, Any]]:
        if (
            self.head is None
            or type(throughRevision) is not int
            or type(fromRevision) is not int
            or throughRevision != self.head
            or not 0 <= fromRevision <= throughRevision
            or throughRevision - fromRevision > 256
        ):
            raise Rejected("invalid Console range")
        return self._records(identity, fromRevision, throughRevision)
