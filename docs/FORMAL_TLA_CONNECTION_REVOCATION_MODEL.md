# Connection Revocation Machine-Checkable Model

> Status: TLC checked with `Keys = {k1, k2, k3}` and the client role
> and a second role under key symmetry; the recorded positive run generated 23,124
> distinct reachable states at depth 18 with no counterexamples, and the
> deep run (`connection_revocation_deep.cfg`, four keys) 250,265 distinct
> states at depth 22. Three expected-failure negative controls must keep
> producing their counterexamples: `connection_revocation_negative_track.cfg`
> (`TrackRechecks = FALSE`) violates `CR2_LiveConnectionsEnrolled` after 295
> distinct states at depth 5, `connection_revocation_negative_flag.cfg`
> (`AdmitChecksFlag = FALSE`) violates `CR1_NoAdmissionAfterRevocation`
> after 721 distinct states at depth 6, and
> `connection_revocation_negative_unregister.cfg` (`UnregisterFlags =
> FALSE`) violates `CR1_NoAdmissionAfterRevocation` after 1,604 distinct
> states at depth 7.

This model checks what revoking an enrolled SSH key does to the key's live
connections. A connection is bound at its handshake to the role whose
registry holds its key; a revocation removes the key from that registry and
then flags the key's connections, and a flagged connection is refused
every store mutation from then on. The question is whether a connection can
slip between those steps: authenticate before the revocation and be
tracked after its flag pass, act in a role its key no longer holds, or have
a mutation admitted after the revocation was answered.

The spec lives at
[formal/connection_revocation.tla](formal/connection_revocation.tla).

## What it covers

| Invariant | Meaning | TLA+ predicate |
|---|---|---|
| CR1 | Once a revocation has run its flag pass, no store mutation is admitted on a connection the revoked enrollment authenticated | `CR1_NoAdmissionAfterRevocation` |
| CR2 | A tracked, unflagged connection's key is in the registry of the role the connection is bound to, unless a revocation of it is still running its flag pass | `CR2_LiveConnectionsEnrolled` |

With the registries disjoint ([enrollment_queue.tla](formal/enrollment_queue.tla),
EQ7), CR2 also means a live connection acts in no role other than the one
that holds its key.

## What TLC actually verifies

- `Handshake` is `sshtunnel.Server.handlePublicKeyAuth`: the key must be
  enrolled now, and the role of the registry that holds it is bound to the
  connection. `Track` is `handleConnection`'s `stillEnrolledAs` re-check,
  made under `sshConnsMu` before the connection is tracked: a key revoked
  while its handshake was in flight, or moved to another role, is refused.
- `Revoke` is `RevokeAuthorizedKey` with `enrollment.Service.Revoke`, which
  publishes and installs the registry before touching any connection.
  `FlagPass` is `Service.endConnections` over
  `Server.RevokeConnectionsForFingerprint`: it sets the flag of every
  tracked connection of the key under the store mutation lock and then
  `sshConnsMu`; under the same hold, after the flags, it retires the revoked
  keys' pending changes (`change_queue.tla`'s `RetirePass`); closing the
  connections follows outside the lock.
  `RevokeAll` and `FlagAll` are `RevokeAllAuthorizedKeys`,
  `Service.RevokeAll` and `Server.RevokeAllConnections`; revoke-all runs no
  flag pass when no registry's publish applied.
- `Admit` is `keyadmin.Service.lockAdmittedMutation`: a store mutation
  (generation, deletion) is admitted only on a connection whose flag is not
  set, checked under the store mutation lock. It also stands for
  `admin.Service.admitClientLocked`, which admits a client's change-queue
  mutation (filing, withdrawal) under the same lock on the same flag, and
  besides requires the signer unlocked and out of recovery, and the key still
  enrolled and allowed to deploy. A mutation admitted before a
  flag pass therefore commits before the revocation is answered, and one
  after it is refused, even when the key has been enrolled again since: the
  flag is never cleared (`auth.Revocation`). A client's deletion
  (`keyadmin.Service.DeleteSessionKey`) is checked further once admitted, under
  the same hold of the lock: the key must be one its own connection generated,
  with no policy or source tokens of its own. Those checks only refuse more, so
  they are not modeled.
- `Unregister` is `handleConnection`'s deferred unregistration. A request
  can outlive its connection, since its HTTP handler runs on after the
  client goes, and once the server stops tracking the connection no later
  flag pass can reach it; so the connection's flag is set as it is
  unregistered, under `sshConnsMu`, and a request still in flight is
  refused at admission. The client is gone, so it loses nothing it would
  see.
- `Enroll` is any approval or import; `Disconnect` is any end of a
  connection and the requests on it; `Crash` ends every connection and every revocation in
  progress, and brings back any registries that keep keys disjoint, which
  covers a revocation the crash took back.

`CR1` is a mutation-sensitive history flag: `staleAdmission` is set by an
admission on a connection whose key is out of its role's registry with no
revocation of it still running its flag pass. The three negative controls
keep the load-bearing guards load-bearing:

- `TrackRechecks = FALSE`: a connection's handshake passes, the key is
  revoked and its flag pass finds nothing tracked, and the connection is
  then tracked live with its key revoked. TLC reports the CR2 violation in
  five steps.
- `AdmitChecksFlag = FALSE`: a tracked connection is flagged by the
  revocation's pass and a mutation is still admitted on it. TLC reports
  the CR1 violation in six steps.
- `UnregisterFlags = FALSE`: a tracked connection's client goes while its
  request is in flight, the key is revoked, the flag pass finds no
  connection to flag, and the request is admitted. TLC reports the CR1
  violation in seven steps. This was a gap in the first implementation,
  found in review: the model admitted only on tracked connections, which
  the code did not enforce.

Validated by mutation: re-checking at `Track` that the key is enrolled in
any role rather than the connection's (the key is revoked as a client and
enrolled in the second role while a client connection's handshake is in
flight)
violates CR2 at depth 6; running the flag pass before the registry publish
violates CR2 at depth 4, since a connection tracked between the two
survives; and a flag pass or revoke-all pass that flags nothing violates
CR2 at depth 5.

## Modeling choices and limits

- One connection per key is modeled. A key's connections are tracked,
  flagged and admitted each on its own, and the flag pass covers all of
  them at once, so a second connection adds no interleaving the first does
  not have.
- The registries' durability is
  [enrollment_queue.tla](FORMAL_TLA_ENROLLMENT_QUEUE_MODEL.md)'s subject.
  Here a revocation is a publish that applied, durable or not: one that
  failed before its rename changes nothing and runs no flag pass, and one
  a crash takes back is covered by `Crash` bringing back any disjoint
  registries.
- The authenticator (`productAuthenticator.Authenticate`) also refuses a
  request whose key is out of its connection's role's registry or whose
  connection is flagged, when the request arrives. It holds no lock, so a
  read authenticated just before a flag pass can finish after it; the model
  leaves that earlier check out, which only adds behaviours, and rests CR1
  on the check under the lock. What a revoked key's in-flight reads may
  still return is outside the model.
- Closing a connection, the revocation notice sent to the client, and the
  SSH server's connection limits are outside the model; the close is a
  `Disconnect` that may come at any time.
- The model is safety-only; nothing here depends on fairness.

## How to check

```sh
make formal-test
make formal-test-deep
```

For the focused runs:

```sh
java -jar tla2tools.jar -config docs/formal/connection_revocation.cfg \
  docs/formal/connection_revocation.tla
java -jar tla2tools.jar -config docs/formal/connection_revocation_negative_track.cfg \
  docs/formal/connection_revocation.tla
java -jar tla2tools.jar -config docs/formal/connection_revocation_negative_flag.cfg \
  docs/formal/connection_revocation.tla
java -jar tla2tools.jar -config docs/formal/connection_revocation_negative_unregister.cfg \
  docs/formal/connection_revocation.tla
```

The negative runs are expected to fail with their counterexamples; the make
harness asserts those expectations.

## Linking back

- Architecture: [ARCH_SECURITY.md](ARCH_SECURITY.md) ("Client Key
  Revocation").
- Traceability: the Client Enrollment section and the Connection revocation
  module section in [FORMAL_TRACEABILITY.md](FORMAL_TRACEABILITY.md).
- Concrete tests: `internal/sshtunnel/api_handoff_test.go`
  (`TestKeyRevokedDuringHandshakeIsRefused`,
  `TestKeyMovedToAnotherRoleDuringHandshakeIsRefused`,
  `TestRevokeConnectionsSetsTheFlagRequestsCarry`),
  `internal/signerapp/enrollment/service_test.go`
  (`TestServiceRevokeFlagsUnderTheLockThenCloses`,
  `TestServiceRevokeAllFlagsUnderTheLockThenCloses`),
  `internal/signerapp/keyadmin/service_test.go`
  (`TestRevokedConnectionIsRefusedAtMutationAdmission`), and
  `internal/signerapp/daemon/http_auth_test.go`
  (`TestProductAuthenticatorChecksTheConnectionsRoleAndFlag`). End to end,
  `test/integration/client_generation_test.go`
  (`TestRevokedClientsPausedGenerationFails`) pauses a client's generation
  before admission, revokes its key or every key, re-enrolls it, and
  finishes the request: it never completes, and a fresh generation takes
  its label. The pause is in the request body, so the connection's end
  refuses it before admission; the flag that refuses a request reaching
  admission is pinned by the keyadmin test.
