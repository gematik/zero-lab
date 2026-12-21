---
id: doc-11
title: 'kv: review of the code''s volume and structure'
type: other
created_date: '2026-12-21T07:40:00Z'
---
# kv: review of the code's volume and structure

Status: analysis of 2026-12-21 at commit a59198b7; nothing of it is decided but what
TASK-552 does. It reviews `go/kv`, `kv/postgres`, `kv/mariadb`, `kv/schema` and
`kv/revoked` for what a human has to read to audit them: lines, dependencies,
structure (principle 8, and the consumers' rule of as few lines as possible, deleting
before abstracting, no option without a present need). Scale, zones and sharding are
[doc-10](<doc-10 - kv-review-for-large-databases-availability-zones-and-sharding.md>)
and not repeated. The plan it is held against is
[doc-7](<doc-7 - kv-durable-store-cache-and-reliable-pub-sub-over-Postgres-and-MariaDB-plan-for-review.md>).

Every non-test file was read whole. "No consumer" was checked by a search of the
non-test code of every Go module of this repository, zeta-authserver, zeta-pep-proxy
and zeta-admin-tools. Lines are raw lines; a saving is an estimate.

## Result

About 30 % of kv's non-test code has no consumer: the feed and the transactions,
about 1,870 of 6,652 lines, and about 2,200 lines of their tests. The bus the feed was
to replace is still there, for one consumer. What every consumer calls (the store, the
sealing, the marks and the walk over them, the two backends' connection policy) is
tight and should stay as it is.

| Package | Non-test | Test |
|---|--:|--:|
| `kv` | 3,001 | 1,956 |
| `kv/postgres` | 1,658 | 3,494 |
| `kv/mariadb` | 1,571 | 2,646 |
| `kv/schema` | 166 | 136 |
| `kv/revoked` | 256 | 306 |
| `kv/kvtest` (contract suites) | 3,542 | |

## Findings

**1. The feed has no consumer (about 1,285 lines; TASK-553).** `feed.go`, `follow.go`,
`memory_feed.go:189-311`, `sealed_feed.go`, `postgres/feed.go:39-90, 242-433`,
`mariadb/feed.go:37-83, 224-387`. Nothing outside kv names `Feed`, `Follower`,
`NumberedFeed`, `Cursor`, `Event`, `NewSealedFeed` or calls `Follow`, `Latest` or
`PublishNumbered`, tests included. doc-7 planned it in place of bus and rescan; the
zeta servers tell a PEP of revocations by signed lists it fetches.

**2. The transactions have no consumer (about 580 lines; TASK-553).** `Transactor`,
`Tx`, `NumberedTx`, `TxOps` in `feed.go`, `memory_feed.go:42-187`, `sealed_tx.go`,
`postgres/feed.go:92-240`, `mariadb/feed.go:85-222`. doc-7 planned them for the
authorization server's set of a user's clients, which it keeps with `Swap` and
`SetMany`. With them goes the subtlest code of the module (the placeholder row of
`pgTx.Get`, `mariaTx.failed`, `lostError`).

**3. The bus and `kv/revoked` serve one consumer (479 lines; TASK-553).**
zero-pep-proxy (`go/pep/proxy/cmd/zero-pep-proxy/main.go:272`, `revocations.go:40-47`);
there is no MariaDB side and `NewMemBus` has no non-test user. Two ways of publishing,
about 1,760 lines, for one consumer: either that consumer moves to the feed, or the
feed goes.

**4. Dead since zeta-authserver's decision-41 (about 110 lines; TASK-552).** A store
there has one name key for its life and seals again where a record is.
`Resealer.Rename` (`sealed.go:309-313, 480-512`), `Resealer.SealedBy` for one key
(`:301-302, 423-431`), `WithKeychainAgreement` and `Keychain.Ready`
(`keychain.go:126, 178-185, 295, 320-333`) have no caller. `NameKeys` orders by the
entry in force for a consumer that takes the one there is. The rule that some entry
must have a name key (`keychain.go:279-281`) is a consumer's policy; with the name key
in a place of its own (zeta-authserver TASK-413) `KeychainName`, `NameKey`, `NameKeys`
and the `names` argument of `Extend` go too.

**5. Locks nothing takes (about 30 lines; TASK-552).** `Keyring` and `Keychain` hold a
`sync.RWMutex` and take its read lock in eight places; since TASK-396 nothing writes
after the constructor. Without it the type shows what the comment says: read once.

**6. Optional interfaces every backend has (TASK-555).** `Swapper`: memory, postgres,
mariadb and the sealed store all swap, so `ErrNotSwapper` can only meet a consumer's
wrapper, at request time. `Classed`: a store that does not say its class counts as
durable, so a wrapper over an ephemeral store that forgets `Durability` passes a
consumer's check of the class. Both as parts of `Store` are compile errors instead.
`Marker` is not such a case: marks are off for the ephemeral and the plain stores.
The class function is given twice, to a backend's `WithMark` and to `WithSealedClass`;
a mismatch marks every record as other and the walk never settles, and nothing checks
it.

**7. What the consumers write themselves (TASK-554).**

| What | Where it is written | In kv |
|---|---|---|
| The ids of a key ring | zeta-pep-proxy `internal/host/store.go:391-409`, a second parse of the file | `Keyring.IDs()` (TASK-549) |
| A memory store with a bound | zeta-pep-proxy `memorystore.go`, 106 lines | an option of `NewMemory` |
| `Reap` with a logger | zeta-pep-proxy `store.go:434, 455-459` | a logger argument; `reap.go`, `secretfile.go`, `follow.go`, `bus.go`, `conn.go` and both `migrate.go` log through the global one, against the Go profile |
| Opening by scheme, about 28 lines each | zeta-authserver `internal/host/database.go:92-128`, zeta-pep-proxy `store.go:144-176`, zero-pep-proxy `database.go` | one struct of options both backends take, in place of two sets of eight functions |
| Waiting while the database starts | the same two, drifted: one asks for `SQLState()`, one imports pgconn | `kv.WhenReachable` |

A prefix wrapper is not for kv: it would have to forward every optional interface, and
zeta-pep-proxy writes its prefix in its key functions, which is the shorter way for
zeta-authserver too (131 lines there). TASK-547 then needs words and tests only.

**8. The two backends.** A shared store over `database/sql` with a dialect would cost
more than it saves: placeholders, key type, the semantics of `SetIfAbsent` and `Swap`,
MariaDB's retry around everything, Galera's locking read sent as text, cleanup and
migration all differ, and postgres needs pgx's own interface for the batch that sends
`SET LOCAL synchronous_commit=off` with its statement. What is the same and is where
TLS is enforced is the DSN and TLS policy (`postgres/conn.go:53-123`,
`mariadb/mariadb.go:162-233`), and it has drifted: one requires a database name, one
`OpenDB` takes `WithPoolSize` and one does not, and both comments say otherwise. One
internal package for it (TASK-554). `mariadb/mariadb.go` is 855 lines of options, DSN,
pool, retry, statements and marks, where postgres has the first three in `conn.go`.

**9. Smaller.** `memoryStore.CountMarkedOther` reads `len(s.items)` without the lock
(TASK-552). No SQL is built from input: fragments are constants, the one value in a
statement's text is a key in hex in `mariadb.lockingRead`, checked for length by its
callers, and the bus's channel goes through `pgx.Identifier.Sanitize`. Options no
non-test consumer sets: `WithFeedPoll`, `WithSealedEvents`, `mariadb.WithSyncWait`,
`WithConnectTimeout`, `postgres.To`, `mariadb.To`, `mariadb.Contract`,
`mariadb.Migrate`, `SplitURL`. No backend has a contract step; the logic for one in
`kv/schema` runs against fake steps (planned, TASK-528). The postgres steps still
migrate jsonb values and make indexes a later step drops, and zero-pep-proxy still
writes sealed format 1, whose expiry is not sealed (TASK-555). Stale: the package
comment of `kv.go`, `sealed.go:126`, `postgres/bus.go:40`, the module's history in
`postgres.go:22-26`.

## To stay as it is

`Store` and the one-statement atomicity of `SetIfAbsent`, `Take` and `Swap` with the
database's clock; the sealing core (`sealed.go:84-295`: a key per record, associated
data that binds version, key id, purpose, class and key, the expiry sealed, a parser
that trusts nothing); the durability classes; the split into a core without
dependencies and a module per driver; `postgres/conn.go`; MariaDB's handling of Galera
with what was observed written beside it; the keychain's format and `Extend` through
any `Wrapper`; the marks; `kvtest` as contract suites.

## Sum

| | Non-test lines |
|---|--:|
| Today | 6,652 |
| TASK-552 (4, 5), no decision | about -140 |
| Feed and transactions (1, 2) | about -1,870, and about -2,200 of tests |
| Bus and `revoked`, if the feed stays (3) | -479 |
| 6, 7, 8 | about -150 in kv, about -250 to -300 in the three consumers |
