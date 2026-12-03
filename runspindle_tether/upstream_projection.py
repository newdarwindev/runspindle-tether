"""Compatibility-side privacy adapter for immutable, pinned upstream checkouts."""

import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from runspindle_tether.source_gate import verify
from tether.sanitization import Limits, Sanitizer, UnsafeProjection


@dataclass(frozen=True)
class PreparedProjectionSources:
    """Trusted source and dependency roots selected by the signed parent."""

    tether_root: Path
    agent_root: Path
    dependencies: Path
    secrets: tuple[str, ...] = ()
    limits: Limits = Limits()


def projection_policy(
    selection: Sanitizer | PreparedProjectionSources | None,
) -> Sanitizer | None:
    if isinstance(selection, PreparedProjectionSources):
        return UpstreamProjectionSanitizer(selection)
    return selection


class UpstreamProjectionSanitizer(Sanitizer):
    """Inject into Admission and ProviderJournal in the compatibility process."""

    def __init__(self, sources: PreparedProjectionSources) -> None:
        super().__init__(sources.secrets, sources.limits)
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

    def _upstream(self, value: object, mode: str) -> Any:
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
        raise UnsafeProjection("upstream projection unavailable")

    def require_clean(self, value: object) -> None:
        super().require_clean(value)
        if self._upstream(value, "privacy") != value:
            raise UnsafeProjection("immutable content requires prior sanitization")

    def _project(self, value: object, mode: str) -> dict[str, Any]:
        # Bound and sanitize the entire envelope before any upstream traversal.
        projected = super().project(value)
        original = self._upstream(projected, mode)
        result = super().project(original)
        for key in ("version", "kind", "capabilities"):
            if result.get(key) != projected.get(key):
                raise UnsafeProjection("immutable projection metadata")
        return result

    def project(self, value: object) -> dict[str, Any]:
        return self._project(value, "privacy")

    def render(self, value: object) -> str:
        return super().render(self._project(value, "render"))
