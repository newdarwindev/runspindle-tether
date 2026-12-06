#!/usr/bin/env python3
"""Dependency-free structural checks. Passing is not product acceptance."""

import hashlib
import json
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(__file__).resolve().parents[1]
required = [
    "README.md",
    "AGENTS.md",
    "component.json",
    "specs/README.md",
    "provenance.json",
    "STATUS.json",
]
for name in required:
    assert (root / name).is_file(), f"Missing {name}"
c = json.loads((root / "component.json").read_text())
s = json.loads((root / "STATUS.json").read_text())
assert c["stage"] == "scaffold"
assert s["implementation"] == "not_implemented"
assert s["live_acceptance"] == "not_run"
p = json.loads((root / "provenance.json").read_text())
for item in p["sources"]:
    assert re.fullmatch(r"SRC-[0-9]{3}", item["source_id"])
    assert item["status"] in ["adapted_spec", "pending_review", "reference_only"]
for path in (root / ".github/workflows").glob("*.yml"):
    text = path.read_text()
    lanes = re.findall(r"^\s*runs-on:\s*(.+)$", text, re.MULTILINE)
    allowed_lanes = {
        "[self-hosted, linux, x64, runspindle-isolated, strix]",
        "[self-hosted, linux, ARM64, runspindle-isolated, macbook]",
        "[self-hosted, macOS, ARM64, runspindle-isolated, macbook]",
    }
    direct_validation = (
        path.name == "validation.yml"
        and hashlib.sha256(path.read_bytes()).hexdigest()
        == "6f346d2dfccf0756164c798423db0c30936823990be47137337c75f9b234e5ee"
    )
    direct_tether_lanes = {
        "tether-ci.yml": "b271936e3031073493ae8af4a5eed89408cd81fb7f8b58b4657afa37169e58ab",
        "mirror-test.yml": "bf77101f74c5a54d533c1979dac4413a073630a3fa6ed44d01860139d6b6e643",
    }
    direct_tether_lane = hashlib.sha256(
        path.read_bytes()
    ).hexdigest() == direct_tether_lanes.get(path.name)
    direct_strix_lane = (
        path.name == "fleet-qualification.yml"
        and hashlib.sha256(path.read_bytes()).hexdigest()
        == "e0494ef8d2e2621ee1b40e4d3cd8631a0198da749dcb033304f4f3da8b34c6ca"
    )
    assert lanes and (
        direct_validation
        or direct_strix_lane
        or direct_tether_lane
        or all(lane in allowed_lanes for lane in lanes)
    ), path
    assert "pull_request_target:" not in text and "pull_request:" not in text, path
    assert "persist-credentials: false" in text, path
    assert "contents: read" in text, path
    for action in re.findall(r"uses:\s*([^\s]+)", text):
        assert re.fullmatch(r"[A-Za-z0-9_./-]+@[0-9a-f]{40}", action), (path, action)
    assert (
        "ubuntu-latest" not in text
        and "macos-latest" not in text
        and "windows-latest" not in text
    ), path
subprocess.run([sys.executable, str(root / "tools/check_artifacts.py")], check=True)
print(
    json.dumps(
        {
            "status": "passed",
            "evidence_class": "scaffold_structure",
            "repository": c["repository"],
            "product_acceptance": "not_run",
        },
        sort_keys=True,
    )
)
