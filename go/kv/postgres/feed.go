// Copyright (Change Date see Readme), gematik GmbH
//
// Licensed under the EUPL, Version 1.2 or - as soon they will be approved by the
// European Commission – subsequent versions of the EUPL (the "Licence").
// You may not use this work except in compliance with the Licence.
//
// You find a copy of the Licence in the "Licence" file or at
// https://joinup.ec.europa.eu/collection/eupl/eupl-text-eupl-12
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the Licence is distributed on an "AS IS" basis,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either expressed or implied.
// In case of changes by gematik find details in the "Readme" file.
//
// See the Licence for the specific language governing permissions and limitations under the Licence.
//
// *******
//
// For additional notes and disclaimer from gematik and in case of changes by gematik,
// find details in the "Readme" file.

package postgres

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/gematik/zero-lab/go/kv"
)

// feedSQL is step 3: the events of the feed, and for each topic the counter its events are numbered by.
// A counter stays when its events are gone: numbers never go back.
const feedSQL = `
CREATE TABLE IF NOT EXISTS kv_topic (
  topic text PRIMARY KEY,
  seq   bigint NOT NULL
);
CREATE TABLE IF NOT EXISTS kv_feed (
  topic      text NOT NULL,
  seq        bigint NOT NULL,
  payload    bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (topic, seq)
);
CREATE INDEX IF NOT EXISTS idx_kv_feed_expires_at ON kv_feed(expires_at);
`

// eventIDSQL is step 6: each event has a random ID and names that of the event before it, and the topic keeps
// the last one, so that a follower notices a database that went back and gives numbers again (kv.ErrRewound).
// last_id_seq is the number last_id belongs to: a release of before this step raises seq and leaves it
// behind, so the ID of before is not taken for that of its event. The columns are added without rewriting
// the tables; lock_timeout bounds how long the step waits behind an open transaction, which would
// otherwise hold every publisher queued behind the step.
const eventIDSQL = `
SET LOCAL lock_timeout = '5s';
ALTER TABLE kv_topic
  ADD COLUMN IF NOT EXISTS last_id     bytea,
  ADD COLUMN IF NOT EXISTS last_id_seq bigint,
  ADD COLUMN IF NOT EXISTS prev_id     bytea;
ALTER TABLE kv_feed
  ADD COLUMN IF NOT EXISTS id      bytea,
  ADD COLUMN IF NOT EXISTS prev_id bytea;
`

// feedChannel is the one NOTIFY channel of the feed. A notification carries the topic and nothing of the
// event: it says that there is something to read, and what there is is read from the table.
const feedChannel = "kv_feed"

// defaultFeedPoll is how often a follower looks without having been told: what a notification that was
// lost costs.
const defaultFeedPoll = 30 * time.Second

// followBatch is how many events a follower reads at a time.
const followBatch = 256

// WithFeedPoll sets how often a follower of the feed looks for events without a notification, 30 seconds
// without it. Notifications are how events arrive at once; the look is what makes a lost one cost time and
// not an event.
func WithFeedPoll(every time.Duration) Option {
	return func(s *store) { s.poll = every }
}

// The SQLSTATEs of a transaction that lost against another and is right to run again.
const (
	serializationFailure = "40001"
	deadlockDetected     = "40P01"
)

// txAttempts bounds how often a transaction is run.
const txAttempts = 8

func lost(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (pg.Code == serializationFailure || pg.Code == deadlockDetected)
}

// jitter is a number below n, uneven enough to keep writers apart.
func jitter(n int) int {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return int(b[0]) % n
}

// Tx implements kv.Transactor.
func (s *store) Tx(ctx context.Context, fn func(tx kv.Tx) error) error {
	var err error
	for try := range txAttempts {
		err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if s.ephemeral {
				if _, err := tx.Exec(ctx, asyncCommitSQL); err != nil {
					return err
				}
			}
			return fn(&pgTx{s: s, tx: tx})
		})
		if !lost(err) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(1+jitter(4*(try+1))) * time.Millisecond):
		}
	}
	if err != nil && !errors.Is(err, kv.ErrTxTooLarge) && !errors.Is(err, kv.ErrEvent) && !errors.Is(err, kv.ErrEphemeralEvent) {
		if _, database := errors.AsType[*pgconn.PgError](err); database {
			return fmt.Errorf("kv/postgres: transaction: %w", err)
		}
	}
	return err
}

type pgTx struct {
	s   *store
	tx  pgx.Tx
	ops kv.TxOps
}

func (t *pgTx) exec(ctx context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	return t.tx.Exec(ctx, t.s.q(query), args...)
}

func (t *pgTx) queryRow(ctx context.Context, query string, args ...any) pgx.Row {
	return t.tx.QueryRow(ctx, t.s.q(query), args...)
}

// Get holds the record until the transaction ends, also a record that is not there. A record that is there
// is locked by FOR UPDATE. One that is not has no row to lock, and an advisory lock would hold only callers
// that take it too, which a write outside a transaction does not; so Get puts a placeholder in its place:
// a row whose time is over, which every read takes for absent and Cleanup removes. Its lock makes every
// writer of the key wait for the transaction, outside it too (an upsert waits on the row of its key), and
// a second transaction that reads the key waits on the placeholder's insert and then finds what the first
// one left. When the transaction ends without writing the key, the placeholder stays behind, absent, until
// Cleanup; when it rolls back, the placeholder goes with it.
func (t *pgTx) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if err := t.ops.Count(); err != nil {
		return nil, false, err
	}
	if _, err := t.exec(ctx, `INSERT INTO @kv(key, value, expires_at) VALUES($1, '', '-infinity') ON CONFLICT(key) DO NOTHING`, key); err != nil {
		return nil, false, err
	}
	var v []byte
	var isLive bool
	err := t.queryRow(ctx, `SELECT value, `+live+` FROM @kv WHERE key=$1 FOR UPDATE`, key).Scan(&v, &isLive)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !isLive {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return nonNil(v), true, nil
}

func (t *pgTx) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if err := t.ops.Count(); err != nil {
		return err
	}
	_, err := t.exec(ctx, upsertSQL, key, nonNil(value), ttlMicroseconds(ttl), t.s.markOf(key, value))
	return err
}

func (t *pgTx) SetIfAbsent(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	if err := t.ops.Count(); err != nil {
		return false, err
	}
	tag, err := t.exec(ctx, upsertSQL+` WHERE @kv.expires_at IS NOT NULL AND @kv.expires_at <= now()`,
		key, nonNil(value), ttlMicroseconds(ttl), t.s.markOf(key, value))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (t *pgTx) Take(ctx context.Context, key string) ([]byte, bool, error) {
	if err := t.ops.Count(); err != nil {
		return nil, false, err
	}
	var v []byte
	err := t.queryRow(ctx, `DELETE FROM @kv WHERE key=$1 AND `+live+` RETURNING value`, key).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return nonNil(v), true, nil
}

func (t *pgTx) Delete(ctx context.Context, key string) error {
	if err := t.ops.Count(); err != nil {
		return err
	}
	_, err := t.exec(ctx, `DELETE FROM @kv WHERE key=$1`, key)
	return err
}

func (t *pgTx) Publish(ctx context.Context, topic string, event []byte, retention time.Duration) error {
	return t.PublishNumbered(ctx, topic, retention, func(kv.Cursor) ([]byte, error) { return event, nil })
}

// PublishNumbered implements kv.NumberedTx.
func (t *pgTx) PublishNumbered(ctx context.Context, topic string, retention time.Duration, event func(kv.Cursor) ([]byte, error)) error {
	if err := t.ops.Count(); err != nil {
		return err
	}
	if t.s.ephemeral {
		return kv.ErrEphemeralEvent
	}
	_, err := publish(ctx, t.tx, topic, retention, event)
	return err
}

// publish numbers the event by the topic's counter and writes it, in the caller's transaction. The update
// of the counter locks its row until the commit, so the publishers of one topic commit one after another:
// the numbers have no gap and become visible in their own order, and a follower that reads the events
// after its cursor steps over none. A sequence would not do: its values become visible in the order of the
// commits, not in their own. The same update puts the event's ID in the place of the one before it, which
// it returns: the IDs so form one chain in the order of the numbers. The notification is sent by the database when the transaction commits.
func publish(ctx context.Context, tx pgx.Tx, topic string, retention time.Duration, event func(kv.Cursor) ([]byte, error)) (kv.Cursor, error) {
	if err := kv.CheckEvent(topic, nil, retention); err != nil {
		return kv.Cursor{}, err
	}
	id := kv.NewEventID()
	var seq int64
	var previous []byte
	if err := tx.QueryRow(ctx, `INSERT INTO kv_topic(topic, seq, last_id, last_id_seq) VALUES($1, 1, $2, 1)
		ON CONFLICT(topic) DO UPDATE SET seq = kv_topic.seq + 1, last_id = $2, last_id_seq = kv_topic.seq + 1,
			prev_id = CASE WHEN kv_topic.last_id_seq = kv_topic.seq THEN kv_topic.last_id END
		RETURNING seq, prev_id`, topic, id[:]).Scan(&seq, &previous); err != nil {
		return kv.Cursor{}, err
	}
	cursor := cursorOf(seq, id)
	// The event is made for its number: a sealed one is bound to it.
	payload, err := event(cursor)
	if err == nil {
		err = kv.CheckEvent(topic, payload, retention)
	}
	if err != nil {
		return kv.Cursor{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO kv_feed(topic, seq, payload, expires_at, id, prev_id)
		VALUES($1, $2, $3, now() + $4::bigint * interval '1 microsecond', $5, $6)`,
		topic, seq, nonNil(payload), retention.Microseconds(), id[:], previous); err != nil {
		return kv.Cursor{}, err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_notify($1, $2)`, feedChannel, topic); err != nil {
		return kv.Cursor{}, err
	}
	return cursor, nil
}

// cursorOf is a counter of the database as a cursor; counters start at 1 and count up.
func cursorOf(seq int64, id kv.EventID) kv.Cursor {
	if seq <= 0 {
		return kv.Cursor{}
	}
	return kv.NewCursor(uint64(seq), id)
}

// numberOf is a cursor as the database's number. A cursor beyond what the database counts to is after
// every event.
func numberOf(cursor kv.Cursor) int64 {
	if cursor.Number() > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(cursor.Number())
}

// Publish implements kv.Feed.
func (s *store) Publish(ctx context.Context, topic string, event []byte, retention time.Duration) (kv.Cursor, error) {
	return s.PublishNumbered(ctx, topic, retention, func(kv.Cursor) ([]byte, error) { return event, nil })
}

// PublishNumbered implements kv.NumberedFeed.
func (s *store) PublishNumbered(ctx context.Context, topic string, retention time.Duration, event func(kv.Cursor) ([]byte, error)) (kv.Cursor, error) {
	if s.ephemeral {
		return kv.Cursor{}, kv.ErrEphemeralEvent
	}
	var cursor kv.Cursor
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		cursor, err = publish(ctx, tx, topic, retention, event)
		return err
	})
	if _, database := errors.AsType[*pgconn.PgError](err); database {
		return kv.Cursor{}, fmt.Errorf("kv/postgres: publish: %w", err)
	}
	return cursor, err
}

// Latest implements kv.Feed.
func (s *store) Latest(ctx context.Context, topic string) (kv.Cursor, error) {
	if s.ephemeral {
		return kv.Cursor{}, kv.ErrEphemeralEvent
	}
	found, err := s.look(ctx, topic, kv.Cursor{}, 0)
	if err != nil {
		return kv.Cursor{}, fmt.Errorf("kv/postgres: latest: %w", err)
	}
	return found.Latest, nil
}

// Follow implements kv.Feed. A follower listens on a connection of its own and looks when it is told and
// every [WithFeedPoll]; while that connection cannot be made it only looks.
func (s *store) Follow(ctx context.Context, topic string, from kv.Cursor) (kv.Stream, error) {
	if s.ephemeral {
		return nil, kv.ErrEphemeralEvent
	}
	l := &listener{s: s}
	return kv.Follower{
		Look: func(ctx context.Context, after kv.Cursor) (kv.Look, error) {
			found, err := s.look(ctx, topic, after, followBatch)
			if err != nil {
				return kv.Look{}, fmt.Errorf("kv/postgres: follow: %w", err)
			}
			return found, nil
		},
		Wait:    l.wait,
		Close:   l.close,
		Timeout: firstLookTimeout,
	}.Follow(ctx, topic, from)
}

// firstLookTimeout is a variable for the tests alone.
var firstLookTimeout = kv.FirstLookTimeout

// listener is the connection on which a follower is told of events.
type listener struct {
	s    *store
	conn *pgx.Conn
}

// wait returns when a notification came or the time to look without one. A connection it makes ends the wait
// at once: what was published before it listened had no one to tell, so the follower looks again, and what
// is published after that look has its notification waiting on the connection.
func (l *listener) wait(ctx context.Context) {
	if l.conn == nil {
		err := l.listen(ctx)
		if err == nil || ctx.Err() != nil {
			return
		}
		slog.WarnContext(ctx, "kv/postgres: the feed's follower does not listen and only looks", "error", err)
	}
	wait, cancel := context.WithTimeout(ctx, l.s.poll)
	defer cancel()
	if l.conn == nil {
		<-wait.Done()
	} else if _, err := l.conn.WaitForNotification(wait); err != nil && wait.Err() == nil {
		// The connection broke; the next wait makes a new one.
		l.close()
	}
}

func (l *listener) listen(ctx context.Context) error {
	conn, err := pgx.ConnectConfig(ctx, l.s.listen.Copy())
	if err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, `LISTEN `+feedChannel); err != nil {
		_ = conn.Close(context.WithoutCancel(ctx))
		return err
	}
	l.conn = conn
	return nil
}

func (l *listener) close() {
	if l.conn != nil {
		_ = l.conn.Close(context.Background())
		l.conn = nil
	}
}

// look reads the topic's row and the events after the cursor in one statement, so from one snapshot.
func (s *store) look(ctx context.Context, topic string, after kv.Cursor, limit int) (kv.Look, error) {
	rows, err := s.pool.Query(ctx, `SELECT t.seq, CASE WHEN t.last_id_seq = t.seq THEN t.last_id END,
			e.seq, e.id, e.prev_id, e.payload, e.created_at
		FROM kv_topic t LEFT JOIN (
			SELECT seq, id, prev_id, payload, created_at FROM kv_feed
			WHERE topic=$1 AND seq > $2 AND expires_at > now() ORDER BY seq LIMIT $3) e ON true
		WHERE t.topic=$1 ORDER BY e.seq`, topic, numberOf(after), limit)
	if err != nil {
		return kv.Look{}, err
	}
	var found kv.Look
	var latest int64
	var seq *int64
	var latestID, id, previous, payload []byte
	var at *time.Time
	_, err = pgx.ForEachRow(rows, []any{&latest, &latestID, &seq, &id, &previous, &payload, &at}, func() error {
		found.Latest = cursorOf(latest, kv.EventIDOf(latestID))
		if seq == nil || at == nil {
			return nil // the topic's row alone: there is no event
		}
		if len(found.Events) == 0 {
			found.Previous = kv.EventIDOf(previous)
		}
		found.Events = append(found.Events, kv.Event{Cursor: cursorOf(*seq, kv.EventIDOf(id)), Payload: nonNil(payload), At: *at})
		payload = nil
		return nil
	})
	found.More = len(found.Events) == limit
	return found, err
}
