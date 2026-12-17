# Wire delivery test fixtures for issue #82

The repository-wide type check can see the return types of `canonical()` and
`event()`. The focused check skips their definitions. Explicitly typed local
results keep both checks useful without changing the two calls or any assertion.

## Source history

The [original privacy report](issue-82-privacy-evidence.json) describes the test
file before the casts were added. Its other three source hashes still match.
Replacing the two helper definitions and the typing import on `6c7bd63b9`
with their versions from `2fc99192d` reproduces the recorded test hash.

| Version of `tests/test_wire_delivery.py` | SHA-256 |
| --- | --- |
| Original report | `03c3ea8a7279bcbc100d8a14c79b311ddfdd325ee655384ceb65d605df1c3c27` |
| Draft `6c7bd63b9` | `984e6da94e696df722b765f3f4bdfba137419537d83ccd6efe88d4ed94feb34c` |
| Typed local results | `d39924bedf5e83ec1d8773e778fe4f38c998d4329f082e223a727237d68cbd8a` |

## Local verification

On CPython 3.12.12 with SQLite 3.50.4, the four-file strict mypy check passed
both before and after the change. The repository-wide static check across 112
Python files went from two new redundant casts to zero new diagnostics. The 32
existing findings remain. The same four files passed Ruff lint and formatting.

All 97 tests in `test_slack_ingress`, `test_wire_delivery`, `test_slack_upload`
and `test_sanitization` passed in both normal and optimized modes. They exercise
synthetic inputs, including cancellation and recovery after an uncertain outcome.

This verification covers local fixtures only. Live delivery, native adapters,
deployment and remote CI remain outside its scope.
