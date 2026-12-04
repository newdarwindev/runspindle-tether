# Upstream projection privacy

The signed parent selects this policy when its trusted caller supplies
`PreparedProjectionSources(tether_root, agent_root, dependencies, secrets)`
as the `sanitizer` argument to `SignedInputAuthenticator.open` or
`SignedRevisionParent.open`. The roots must be clean, immutable checkouts
matching `upstream/pins.json`. The dependency directory must contain the
staged Python dependencies in `upstream/requirements.txt`. Configuration
comes from the parent process. Signed events cannot select a policy.

The create-only parent exposes the retained admission via `parent.admission`.
Call `persist_projection(task_id, revision, value)` on that admission.
The existing schema sanitizer bounds and redacts nested fields. A short-lived
Python process applies the original Tether structured log redactor. It runs
with an empty environment, verifies the dependency versions and denies socket
operations. The parent validates the returned projection and its capability
labels before committing SQLite. Missing or unqualified prepared inputs fail
closed. Existing callers can continue to select the compatibility sanitizer.

At read time `render_projection(task_id, revision)` applies current privacy
checks, calls the original Slack formatter on the public message as a single
assistant segment, and checks and escapes the result. Nested event metadata
never supplies renderer segments. No turn history, tool streams or thinking
collection is enabled. Formatting runs at read time so a formatted view does
not replace retained text. A provider journal constructed with that admission
inherits its policy. Explicit journal policies take precedence. Standalone
journals use their existing default. Immutable envelopes and accepted payload
metadata must already be clean. The original BridgeDelivery outbox accepts the same prepared sources through
its existing `require_clean` parameter. It checks the exact immutable record
against both policies before reservation, and again before the original Slack
client can submit it. A disposable original-database test rejects a configured
credential and an unlisted bearer value with zero rows and sends, then
observes one clean reservation and exactly one post to the selected thread.
Configured-secret byte checks on accepted
artifact content continue to use the compatibility sanitizer.

## Reproduce the isolated evidence

Base commit `747d273f621cef7a944fffb88b967330f51b0512`. The original
checkouts are larsderidder/tether at `0a5e8fc89390d383d4f5b4dfb827c5ea3128ad0a`
and larsderidder/agent-tether at `1256d1a260abb10fdf16a9b842b942b2ccac1310`.
Set `TETHER_SOURCE` and `AGENT_SOURCE` to those roots, and `PINNED_DEPS` to
the directory containing the pinned Python packages. The existing isolated
runner stages all three. Use the same Python ABI as the staged packages.
Each invocation verifies both source trees, runs the original suite in a
separate process with a 120-second limit and fails on a skip. Each fresh
projection probe has a 30-second limit; the outer client and partition check
remain bounded at 150 and 180 seconds respectively.

```sh
python3 -B tools/check_upstream_sidecar.py "$TETHER_SOURCE" "$AGENT_SOURCE" --dependencies "$PINNED_DEPS"
python3 -O -B tools/check_upstream_sidecar.py "$TETHER_SOURCE" "$AGENT_SOURCE" --dependencies "$PINNED_DEPS"
```

In `upstream/tests/test_projection.py`, a synthetic signed Slack create goes
through the real parent HMAC verifier. A second process reopens SQLite to render
the stored projection. The test driver reads SQLite rows, files and escaped
render output independently. Five invented canaries cover configured text,
header pairs, URL query, nested errors and attachment metadata. The rendered
list marker also demonstrates that the original formatter ran. Bypassing
upstream privacy leaves the nested bearer canary in SQLite and fails the same
scan. Current read-time policy redacts that historical value on display.
The source fixture retains its stale/unsupported labels and all four audited
modes retain their disconnected labels. All report no control and live
coverage not run.

A separate real SQLite provider fixture records zero calls, effects and journal
reservations on dirty output. Clean output on the same authorized binding
records exactly one send and effect. The provider, identity, authority and
capability observations are synthetic. Live Slack, production adapter
qualification, unknown-secret discovery and root-level closure are outside
these results. Issues #8 and #9 track their respective prerequisites.
