# Synthetic reconnect and privacy checks for issue #82

[The native event fixture](../specs/synthetic-native-events-v1.md) requires
callers to supply already sanitized payloads. [The test](../tests/test_native_privacy_matrix.py)
first passes an invented canary through the projection sanitizer. The expected
text retains both public fragments with a redaction between them.

The comparison covers four modes, three unavailable states and twelve event
kinds. The expected support list is independent of the fixture implementation.
Each of the 144 cases tries one event while unavailable, binds the source, then
submits that same event twice.

| Observation | Expected result across all cases |
| --- | --- |
| Unbound, stale or disconnected | 144 attempts with no sink calls |
| First attempt after binding | 33 submitted, 111 unsupported |
| Replay after binding | 33 duplicates, 111 unsupported |
| Fake destination | 33 requests, each with one matching record |
| Public history | Only sequence, outcome and synthetic evidence class |

Unknown and hidden kinds must fail projection. A separate attempt with
sanitized text checks that the fixture also rejects both kinds. No message in
this test comes from a real session. The in-memory sink cannot establish live
adapter capabilities, delivery confirmation or durable restart behavior.

Run the comparison from the repository root with both interpreter modes.

```sh
python3 -B -m unittest tests.test_native_privacy_matrix
python3 -BO -m unittest tests.test_native_privacy_matrix
```
