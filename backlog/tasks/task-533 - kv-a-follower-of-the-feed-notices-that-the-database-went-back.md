---
id: TASK-533
title: 'kv: a follower of the feed notices that the database went back'
status: Done
assignee: []
created_date: '2026-12-13T11:04:00Z'
updated_date: '2026-12-17T07:16:00Z'
labels:
  - go
  - kv
  - security
dependencies:
  - TASK-531
references:
  - docs/design/servers.md
  - go/kv/docs/hosts.md
priority: high
type: bug
ordinal: 531000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Numbers of a topic count on from the counter in kv_topic. After a failover that lost writes, or a restore, the counter is lower than a follower's cursor and the numbers are given again. Follow reads seq > cursor (eventsAfter in go/kv/postgres/feed.go and go/kv/mariadb/feed.go), so the follower passes over the new events up to its cursor and takes the one after it for the next: no gap shows, although the contract says that a missing event does (go/kv/feed.go). If the events are revocations, that replica goes on accepting what was revoked. Seen with a follower at 5 and a new primary at 3.

TASK-531 makes the failover rare where its check holds; a restore stays. No host uses kv.Feed yet, so no product is affected today.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A follower whose cursor is of a history the database no longer has is told so by an error of its own, before it gets any later event, also when the new numbers have passed the cursor
- [x] #2 A failover or restore that lost nothing the follower has seen does not disturb it
- [x] #3 Releases of before and after the schema step publish and follow side by side without a false report
- [x] #4 The contract tests of kvtest prove it in memory, on PostgreSQL, MariaDB and Galera
- [x] #5 hosts.md says what a host does on that error and after a restore
- [x] #6 A running follower reports the break itself, and a database that went back is told apart from events past their retention
- [x] #7 An event committed while a follower looks never makes a false report
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
DESIGN of 2026-12-13, reviewed the same day and changed after the review; nothing of it is built.

**The idea: each event names the one before it.** The publisher gives every event a random ID of 16 bytes and stores with it the ID of the event before it in the topic. A follower's cursor is the number and the ID of the last event it handled. When the next event is the next number but names another predecessor, the history the follower read is not the one the database has.

Example, tried in SQL: a follower stands at 5/A5. The database goes back to 3 and gets B4, B5, B6. The follower reads 6, whose predecessor is B5 and not A5. Today it takes 6 for the next event and never hears of B4 and B5.

**What a look of a follower decides**, c being its cursor, t the topic's row, n the first event after c:

| Case | Meaning |
|---|---|
| no row t, or t.number < c.number | the history broke |
| t.number = c.number, the IDs differ | broke |
| n.number = c.number + 1 and n names another predecessor than c.ID | broke |
| no n, but t.number > c.number | events after c are gone (retention) |
| n.number > c.number + 1 | a gap, delivered as today |
| one of the two IDs is not known | not decided by the ID: the numbers alone, as today |

The first three are ErrRewound, the fourth is ErrLapsed; the fourth is silent today until another event comes.

**One look is one statement.** The topic's row and the events after the cursor come from one query with a join, so from one snapshot. Read one after the other, an event committed between the two would look like one that is gone, and a follower under load would be told ErrLapsed again and again.

**Interface.** No host uses kv.Feed yet (zero-pep-proxy is on kv.Bus and kv/revoked, searched on 2026-12-13 here and in the ZETA checkouts), so the interface changes now rather than growing an optional one a host can forget:

    // Cursor is a place in a topic: the number of an event and its ID. The zero value is before the first.
    type Cursor struct{ /* number, id */ }

    func NewCursor(number uint64, id EventID) Cursor // for backends
    func (c Cursor) Number() uint64
    func (c Cursor) ID() EventID // zero: not known

    // ErrCursor is a place the topic does not continue from. The two below are its causes.
    var ErrCursor error
    var ErrRewound error // errors.Is(ErrRewound, ErrCursor): the database went back
    var ErrLapsed error  // errors.Is(ErrLapsed, ErrCursor): the events after it are past their retention

    // Stream is what Follow returns. Err says, once Events is closed, why: nil when ctx ended it.
    type Stream interface {
        Events() <-chan Event
        Err() error
    }

- The fields of Cursor are not exported: a literal with the number alone would compile and follow without the check.
- Two causes, because they mean different things to an operator: a database that went back is an incident beyond the feed (used codes and tokens may be valid again, rule 13), a lapsed retention is routine. The host recovers from both in the same way.
- The running stream reports the break itself, through Err. A second look cannot be relied on: with a release of before the step publishing, the next Follow from the same cursor may find nothing (tried in SQL: back to 3, B4, an event without an ID, B6).
- Publish, Latest and Event.Cursor carry the new type. NumberedFeed and NumberedTx hand the event function the whole cursor. The associated data of a sealed event stays topic and number, so the format does not change; binding the ID later needs no second break of the interface.
- Latest gives no ID when the last event came from a release of before the step (last_id_seq is not seq), never the stale one.
- Follow makes a first look before it returns, with a timeout of its own, and returns ErrCursor or the database's error. This look only judges the cursor and delivers nothing: the goroutine then looks again after its LISTEN stands, so no event falls between the two. A database that is down becomes an error of the call; hosts.md says that the host waits and calls again.
- A follower logs a break as an error and a lapse as a warning, in words that tell them apart, and warns once when an event without an ID comes after one that had one.
- No text form of Cursor: no host keeps one. When one does, it comes with its fuzz target.

**What the host does on ErrCursor:** 1. Latest, 2. read its state from the durable records, 3. Follow from that Latest. In this order nothing between the two is missed. A mirror of revocations adds what it reads and drops nothing before its end: a revocation the database lost stays in force where it was heard.

**The same rule holds for a gap and for ErrLapsed.** Retention can hide a break: when the new events are past it, the follower sees a lapse or a plain gap (tried). So neither proves that the database did not go back, and a mirror that replaced its set there would drop a revocation it had heard.

**Schema**, one expand step per backend, every column nullable:

- kv_feed: id, prev_id. kv_topic: last_id, last_id_seq, prev_id.
- The counter's statement sets prev_id to last_id only if last_id_seq is the number before, and NULL otherwise. A release of before the step raises the number and leaves last_id_seq behind, so its events count as not known and never as a break (server rule 22). Tried on PostgreSQL 18 and MariaDB 12.3; MariaDB evaluates the assignments from left to right, so prev_id comes first and seq last.
- The columns are added without rewriting the tables (MariaDB: ALGORITHM=INSTANT, tried). On PostgreSQL the step sets lock_timeout, as step 5 does.
- No contract step in this release. A later one makes kv_feed.id NOT NULL, so that a publisher of before the step fails instead of weakening the check. Until then the blind spot beside such events has no end. No host publishes today, so this release should be out before the first one does; the contract step then has nobody to wait for. It gets its own task when the first host takes the feed.

**Cost:** 32 bytes per event, about 40 per topic, and the join with the topic's row in every look.

**What it does not do**

- A revocation that the restore took from the records is gone for every replica that had not heard it. Rule 13 and TASK-531 are against that, and after a restore the operator's decision on what to revoke.
- A follower that stood at or before the place the database went back to is told nothing: it has seen nothing that was lost.
- The IDs are not a protection against someone who writes to the database: they can take events away as today. Sealing stays what it is.
- While replicas of before the step still publish, a break next to one of their events shows by the numbers alone, and can be missed. A test pins this limit, and hosts.md names it.
- A follower must read from the primary: one that is ahead on one replica and behind on the next looks like a break. The supported topologies do (one name for the PostgreSQL primary, Galera with wsrep_sync_wait); hosts.md says it.

**Considered and not proposed**

- *The counter compared with the cursor, alone* (the first proposal): misses the break as soon as the new numbers have passed the cursor.
- *An identifier of the database's history* (PostgreSQL's system identifier and timeline): every clean failover changes the timeline and would send all followers back to the records; a snapshot of the volume or a pg_restore of the tables changes neither; MariaDB has nothing like it.
- *An epoch the operator raises after a restore*: right only if nobody forgets it, at the worst moment.
- *A hash over the events instead of a random ID*: who writes to the database computes it as well, so it adds nothing but work.

**Tests** (kvtest, so in memory, on PostgreSQL, MariaDB and Galera), named after rule 13. The break is made by putting the feed's two tables back to a copy, through a hook each backend gives kvtest; in memory too, without an exported way to rewind the store. The memory store's undo of a transaction restores the last ID as well.

1. The database goes back and is overtaken: ErrRewound and none of the new events, from a running stream's Err and from a new Follow.
2. It goes back and nothing is published: ErrRewound at the next look.
3. It goes back to before the topic was there.
4. Everything after the cursor is past its retention: ErrLapsed, also from the zero cursor.
5. The database goes back to a place the follower has not passed: the follower goes on.
6. Publishers of the release before and of this one in turns: no false break, Latest without a stale ID, and the pinned limit. The old publisher is the old statements, kept verbatim in the test: RollingMigration's older release is today's code with fewer steps, and its pods do not publish.
7. Sealed events and the sealed store: both errors come through, also with an event that does not open; events of a transaction that ran twice.
8. Many publishers at once, through several writing nodes in Galera: an unbroken chain, read from the tables, since a follower checks only the first event of a look.
9. A publisher that races the look: no false ErrLapsed.
10. A restore to before the schema step, the step applied again: ErrRewound.
11. A cursor without an ID, and one beyond Latest.
12. Follow on a database that does not answer returns within its timeout.
13. The recovery: a revocation the follower heard and the database lost stays in force, after ErrRewound and after a gap.

**Order of work:** kv with memory and kvtest; the two backends with their step; hosts.md (Events: the rule for a gap and for both errors, reading from the primary, publishers of before the step; a paragraph on what the operator does after a restore; the rows of "What proves it"); releases of kv, then the backends. After TASK-530 and TASK-531, on a branch of its own.

**Decided on 2026-12-13**

1. The interface breaks now. No host uses the feed, but it is released since go/kv v0.12.0: kv and both backends are released together.
2. A lapse is an ErrCursor too, with a cause of its own.
3. zero-pep-proxy's revocations (kv.Bus, kv/revoked) do not move to the feed here. They have not got this defect: the set reads all stored revocations anew on an interval and drops none before its end (Reconcile in go/kv/revoked/revoked.go).
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-16: built as planned, in go/kv/follow.go (the judgement and the stream, one for all backends), memory, postgres and mariadb. Differences from the plan: the first look of Follow also delivers what it found, and on PostgreSQL the follower looks again once its LISTEN stands, so no event falls between; MariaDB needs two steps (5 and 6), since a step there is one statement.
Passed: kvtest.Rewound in memory, on PostgreSQL 18 and on MariaDB 10.11 and 12.3, with the whole suites of both backends (race detector); just check-changed. Five deliberate faults in the judgement each fail the suite.
Open: the run through three Galera nodes (criterion 4), just kv-e2e-test, and the contract step for kv_feed.id, which gets its task when the first host takes the feed.

2026-12-16, later: the first run through Galera failed in one test of kvtest.Rewound (276 events for 160). The test's function went on after a lost statement, which MariaDB then ran outside the transaction: a defect of go/kv/mariadb older than this task, now TASK-543. With the function returning the error, the feed suites and Rewound passed three times through three writing nodes.

just kv-e2e-test passed on 2026-12-16 (memory, PostgreSQL, MariaDB, Galera, three times each). Open before the merge: the full just check.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Each event names the one before it, and a cursor is a number and an ID. Follow and a running stream (Stream.Err) return ErrRewound when the database went back and ErrLapsed when the events after the cursor are past their retention, on memory, PostgreSQL (schema step 6) and MariaDB (steps 5 and 6). The interface of kv.Feed breaks; no host uses it yet. hosts.md says what a host does on both errors and after a restore.

Verified on the rebased branch: just kv-postgres-test, just kv-mariadb-test (10.11, 12.3, TLS, three Galera nodes), just kv-e2e-test, and the steps of just check in go/ but for the known go-jose v3 findings in zaddy (TASK-522); api-lint was not run, no contract changed.

Open: the release (kv v0.15.0, then kv/postgres v0.18.0 and kv/mariadb v0.8.0 pinned to it), and the contract step for kv_feed.id, which gets its task when the first host takes the feed.
<!-- SECTION:FINAL_SUMMARY:END -->
