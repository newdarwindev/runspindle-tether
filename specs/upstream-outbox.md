# Original upstream output ledger: bounded integration

The `runspindle_tether.upstream_outbox.Outbox` policy uses the pinned original
Tether `BridgeDelivery` SQLModel and `bridge_deliveries` table. It introduces no
second database or delivery service. Upstream owns database creation/migration;
the adapter refuses an absent database and never initializes its schema.

An authenticated `VerifiedAction`, exact payload digest and current authority are
required. The owner-issued workspace/event identity has one immutable reservation,
including actor, destination, session, host and lease epoch. Before any route call,
a SQLite writer transaction records `runspindle_unknown`, attempts=1. There is no
blind retry, even after a lost acknowledgement, cancellation, process reopening,
or a denied callback after reservation. Duplicate calls only perform separately
authorized readback. Conflicting terminal readbacks produce a sticky conflict;
an unknown fresh readback does not reuse historical confirmation as current proof.

Reserved statuses are not eligible for the original pending/sending retry worker.
The original worker remains disabled for protected output. Its automatic retries,
scalar callbacks and logging exception text are **not** adopted. The adapter
consumes original routing through the existing scoped `AuthorityGate`/`Sidecar`
seam, not arbitrary upstream app startup. No original platform SDK send, account,
IPC endpoint, native runner or production transport is qualified here.

## Boundary and privacy

This is a trusted-process integration, not a sandbox against arbitrary code with
access to the original database. Upstream administrative methods can rewrite rows
when called directly; only this policy may own protected rows. Authorization and
readback callbacks must be trusted, side-effect-free authority observations; they
must validate original source, current lease and exact destination. Rechecks catch
observed revocation and mutable payload changes but do not promise a distributed
atomic permission fence. Transport return is never proof of delivery.

The original table retains the authorized final output and its exact binding.
It must have the same private retention/access policy as the original upstream
session store. The outbox requires an explicit trusted `require_clean` callback
before reservation, routing or readback. It passes a detached copy of the full
actor binding and payload that would be retained. The callback can reject that
exact content, never rewrite it or substitute a different commitment. The
original Slack client seam rechecks the same approval immediately before calling
its injected transport. An initial denial leaves no reservation. A denial after
a clean reservation prevents a send and preserves the retained state. Current
authority and the live payload binding are checked again after the privacy
callback. These callbacks must be bounded, side-effect-free checks.

The trusted parent can use `tether.sanitization.Sanitizer.require_clean` with
its configured secret set. The compatibility package and original upstream
package share a Python module name and remain in separate processes. The
fixture verifies the parent sanitizer in a separate interpreter. Authenticated
production transport for approval is still unqualified.

No raw thinking, tool output, credentials or exception strings belong in that
payload. Interrupted sends/readbacks expose only a fixed exception,
without retaining its secret-bearing exception chain. The adapter has a 64 KiB
binding bound and 1,024 protected-row capacity; it denies capacity overflow and
never silently evicts retained uncertainty.

## Evidence and remaining migration

`upstream/tests/test_outbox.py` runs actual original SQLModel models, Alembic
migrations, SQLite transactions, worker claim methods and BridgeManager routing
with synthetic effects. Tests cover exact conflicts, unknown-before-route,
readback-only reopening, sticky conflicting evidence, callback mutation/revocation,
no database bootstrap, capacity and interruption privacy. They are not live Slack
acceptance or full migration proof. Generic upstream singleton startup occurs only
in a temporary synthetic database test of original worker exclusion.

`upstream/tests/test_original_outbox_contention.py` first admits a signed
synthetic request through the compatibility ingress in a fresh process. Each
original-output worker derives its current authority from that retained SQLite
revision/head, including the same actor, workspace, channel, thread, message,
host, lease and owner-issued operation ID. Two fresh original SlackBridge
callbacks then race before the first reservation against the actual original
SQLite table and an independent synthetic peer table. The fixture checks one
task revision, one retained output attempt and one exact original-thread post,
then reopens in a third process for passive readback without reposting. A peer
worker changes only the thread ID, leaving every other output binding identical;
before the first reservation and after restart it makes zero posts or
reservations. The compatibility
admission race in `tests/test_admission.py` independently checks two competing
first revisions and a rejected peer-thread replay after reopening. These
synthetic checks join existing boundaries through a trusted test authority;
they do not establish production ingress-to-output authentication or a
provider-issued Slack receipt.

Do not delete compatibility effect/feedback code yet. Authenticated process IPC,
original platform transport privacy and independent readback, replacement of old
owner paths, supported surface parity, source revocation/feedback consent, process
crash races and full mandatory CI remain separate gates. No production activation
is implied by these component tests.

### Upstream ordinary lifecycle is not admitted

The pinned original `SessionStore.delete_session` and `clear_all_data` delete
associated delivery rows, including protected states. These ordinary deletion /
retention paths must remain disabled for protected sessions, not merely avoided
by convention in a live app. This adapter does not install that lifecycle hook.
An owner retirement/tombstone contract and a regression against the actual deletion
path are prerequisites before enabling the upstream application. If history is
lost, reconciliation denies; a new submission cannot distinguish prior history
loss from a genuinely new event, so the trusted owner must deny retired operations.
The test explicitly demonstrates original clear-all deletion and owner retirement
denial; it does not claim resilience to arbitrary history erasure. No ordinary
upstream lifecycle or production startup is enabled by this slice.


## Legacy status mutation interception

`protect_session_history()` also installs `protect_delivery_status()` on the
actual original SessionStore. The original mark-sent, mark-failed and single-row
cancel methods do not understand the protected statuses: mark-failed can turn an
unknown outcome into pending and retain raw exception text. All three are now
denied for **all rows** when this explicit hook is installed in the isolated
process. There is no query/filter race, duplicate ledger or new retry authority.
Original claim, claim-extension and bulk-cancel predicates already exclude the
protected states and are unchanged. The authoritative Outbox still settles its
original table directly after current authorization and independent readback.

Tests demonstrate the unmodified original APIs overwriting all four protected
statuses, then verify unchanged complete row evidence for existing/new stores
and repeated hook installation. Trusted startup must install before caching
methods or publishing handlers. Cached original methods and arbitrary SQL/Python
mutation remain outside this boundary. This is not live app activation, an
operational retirement policy, or evidence that ordinary upstream retry workers
may safely be started.
