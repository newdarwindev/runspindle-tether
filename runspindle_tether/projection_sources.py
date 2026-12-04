"""Pinned upstream privacy and formatting in an isolated original process."""

import json
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from runspindle_tether.source_gate import verify


@dataclass(frozen=True)
class PreparedProjectionSources:
    """Trusted source and dependency roots selected by the signed parent."""

    tether_root: Path
    agent_root: Path
    dependencies: Path
    secrets: tuple[str, ...] = field(default=(), repr=False)


class OriginalProjectionProcessor:
    """A trusted preparation shared by the parent and original bridge processes."""

    def __init__(self, sources: PreparedProjectionSources) -> None:
        self._secrets = sources.secrets
        tether_root, agent_root = sources.tether_root, sources.agent_root
        root = Path(__file__).resolve().parents[1]
        for path, name in ((tether_root, "tether"), (agent_root, "agent-tether")):
            verify(path.resolve(), name, root / "upstream/pins.json")
        self._command = [
            sys.executable,
            "-I",
            "-B",
            "-S",
            *(["-O"] if sys.flags.optimize else []),
            str(root / "runspindle_tether/_projection_worker.py"),
            str(tether_root.resolve() / "agent"),
            str(agent_root.resolve() / "src"),
            str(sources.dependencies.resolve(strict=True)),
        ]

    def apply(self, value: object, mode: str) -> Any:
        try:
            result = subprocess.run(
                [*self._command, mode],
                input=json.dumps(value, allow_nan=False).encode(),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=5,
                env={},
                check=True,
            )
            return json.loads(result.stdout)
        except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
            pass
        raise ValueError("upstream projection unavailable")

    def check_output(self, record: object) -> None:
        # The original outbox process owns the upstream tether namespace.
        # Use the compatibility sanitizer in a separate process before retention.
        root = Path(__file__).resolve().parents[1]
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-S",
                *(["-O"] if sys.flags.optimize else []),
                "-c",
                "import json,sys; sys.path.insert(0,sys.argv[1]); "
                "from tether.sanitization import Sanitizer; "
                "secrets,record=json.load(sys.stdin); "
                "Sanitizer(tuple(secrets)).require_clean(record)",
                str(root),
            ],
            input=json.dumps([self._secrets, record], allow_nan=False).encode(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            env={},
        )
        if result.returncode or self.apply(record, "privacy") != record:
            raise ValueError("immutable output requires prior sanitization")
