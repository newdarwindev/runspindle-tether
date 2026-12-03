"""Compatibility-side policy for upstream-prepared signed parents."""

from typing import Any

from runspindle_tether.projection_sources import (
    OriginalProjectionProcessor,
    PreparedProjectionSources,
)
from tether.sanitization import Sanitizer, UnsafeProjection


def projection_policy(
    selection: Sanitizer | PreparedProjectionSources | None,
) -> Sanitizer | None:
    if isinstance(selection, PreparedProjectionSources):
        return UpstreamProjectionSanitizer(selection)
    return selection


class UpstreamProjectionSanitizer(Sanitizer):
    """Inject into Admission and ProviderJournal in the compatibility process."""

    def __init__(self, sources: PreparedProjectionSources) -> None:
        super().__init__(sources.secrets)
        self.original = OriginalProjectionProcessor(sources)

    def _upstream(self, value: object, mode: str) -> Any:
        try:
            return self.original.apply(value, mode)
        except ValueError:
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
