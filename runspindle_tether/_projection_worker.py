"""One bounded invocation in the original package namespace, with empty environment."""

import importlib
import importlib.util
import json
import sys
from pathlib import Path


def main() -> None:
    upstream, agent, dependencies, mode = sys.argv[1:]

    def forbid_socket(event: str, args: tuple[object, ...]) -> None:
        if event.startswith("socket."):
            raise PermissionError("offline formatting worker")

    sys.addaudithook(forbid_socket)
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [upstream, agent, dependencies, str(root)]
    from tools.check_upstream_ci import verify_dependencies

    verify_dependencies(root / "upstream/requirements.txt")
    sys.path.remove(str(root))  # Keep the compatibility package out of the worker.
    # The selected dependency closure uses the original built-in redactor.
    if importlib.util.find_spec("payload_redactor") is not None:
        raise ValueError("unqualified optional upstream dependency")
    redactor = importlib.import_module("tether.log_redaction").make_log_redactor(
        replacement="[redacted]"
    )
    # Wrap arbitrary immutable records (including scalar identifiers) in a dict,
    # the public shape expected by the upstream structlog processor.
    value = redactor(None, "info", {"value": json.load(sys.stdin)})["value"]
    if mode == "render" and value.get("message"):
        render = importlib.import_module(
            "tether.bridges.rich_output"
        ).render_slack_messages
        message = value["message"]
        # Only the public message goes through Slack formatting. Never interpret
        # source metadata as turn segments or collect upstream thinking/history.
        segments = [{"kind": "assistant", "text": message}]
        value["message"] = "\n".join(render(message, {"bridge_segments": segments}))
        value = redactor(None, "info", {"value": value})["value"]
    json.dump(value, sys.stdout, allow_nan=False)


if __name__ == "__main__":
    main()
