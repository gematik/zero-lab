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
package postgres_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gematik/zero-lab/go/kv"
	"github.com/gematik/zero-lab/go/kv/kvtest"
	"github.com/gematik/zero-lab/go/kv/postgres"
)

var copies atomic.Uint64

// keepTopic copies the rows of a topic as they are; back puts the topic back to them, as a restore does.
func keepTopic(t *testing.T, db *sql.DB, topic string) (back func()) {
	t.Helper()
	exec := func(statements ...string) {
		t.Helper()
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		for _, statement := range statements {
			if _, err := tx.Exec(statement); err != nil {
				t.Fatalf("%s: %v", statement, err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	// The topics of the tests have no quote in their names.
	where, n := fmt.Sprintf(" WHERE topic = '%s'", topic), copies.Add(1)
	topics, events := fmt.Sprintf("kept_topic_%d", n), fmt.Sprintf("kept_feed_%d", n)
	exec("CREATE TABLE "+topics+" AS SELECT * FROM kv_topic"+where, "CREATE TABLE "+events+" AS SELECT * FROM kv_feed"+where)
	return func() {
		t.Helper()
		exec("DELETE FROM kv_topic"+where, "DELETE FROM kv_feed"+where,
			"INSERT INTO kv_topic SELECT * FROM "+topics, "INSERT INTO kv_feed SELECT * FROM "+events)
	}
}

// publishBefore has the statements of the release before step 6, as they were.
func publishBefore(t *testing.T, db *sql.DB, topic, payload string) {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var seq int64
	if err := tx.QueryRow(`INSERT INTO kv_topic(topic, seq) VALUES($1, 1)
		ON CONFLICT(topic) DO UPDATE SET seq = kv_topic.seq + 1 RETURNING seq`, topic).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO kv_feed(topic, seq, payload, expires_at)
		VALUES($1, $2, $3, now() + $4::bigint * interval '1 microsecond')`,
		topic, seq, []byte(payload), time.Minute.Microseconds()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`SELECT pg_notify($1, $2)`, "kv_feed", topic); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestPostgres_Rule13AFollowerIsToldThatTheDatabaseWentBack(t *testing.T) {
	dsn, db := migrated(t)
	kvtest.Rewound(t, kvtest.History{
		Open: func(t *testing.T) kv.Store {
			s, err := openKV(context.Background(), dsn, postgres.WithFeedPoll(100*time.Millisecond))
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
		Keep:          func(t *testing.T, topic string) func() { return keepTopic(t, db, topic) },
		PublishBefore: func(t *testing.T, topic, payload string) { publishBefore(t, db, topic, payload) },
		Chain: func(t *testing.T, topic string) (links []kvtest.Link) {
			rows, err := db.Query(`SELECT seq, id, prev_id FROM kv_feed WHERE topic=$1 ORDER BY seq`, topic)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			for rows.Next() {
				var number int64
				var id, previous []byte
				if err := rows.Scan(&number, &id, &previous); err != nil {
					t.Fatal(err)
				}
				links = append(links, kvtest.Link{Number: uint64(number), ID: kv.EventIDOf(id), Previous: kv.EventIDOf(previous)})
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			return links
		},
	})
}

// A backup of before step 6 has no IDs at all: the step is applied again, and what is published after it
// names events the follower has never seen.
func TestPostgres_Rule13ARestoreToBeforeTheIDsIsToldToAFollower(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t)
	db := adminOf(t, dsn)
	if _, err := postgres.Migrate(ctx, db, postgres.To(5)); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		publishBefore(t, db, "restored", "A")
	}
	if _, err := postgres.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	s, err := openKV(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	f := s.(kv.Feed)
	publish := func(n int) (last kv.Cursor) {
		t.Helper()
		for range n {
			if last, err = f.Publish(ctx, "restored", []byte("e"), time.Minute); err != nil {
				t.Fatal(err)
			}
		}
		return last
	}
	seen := publish(2)
	if _, err := db.Exec(`ALTER TABLE kv_topic DROP COLUMN last_id, DROP COLUMN last_id_seq, DROP COLUMN prev_id;
		ALTER TABLE kv_feed DROP COLUMN id, DROP COLUMN prev_id;
		DELETE FROM kv_feed WHERE seq > 3; UPDATE kv_topic SET seq = 3; DELETE FROM kv_schema WHERE version > 5`); err != nil {
		t.Fatal(err)
	}
	if _, err := postgres.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	// A server starts anew after a restore; the connections of before hold statements of the old tables.
	again, err := openKV(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	f = again.(kv.Feed)
	for range 4 {
		if _, err := f.Follow(ctx, "restored", seen); !errors.Is(err, kv.ErrRewound) {
			t.Fatalf("following from event %d of before the restore: %v", seen.Number(), err)
		}
		publish(1)
	}
}

// A database that takes the connection and does not answer must not hold a host at its start.
func TestPostgres_Rule13FollowReturnsWhenTheDatabaseDoesNotAnswer(t *testing.T) {
	ctx := context.Background()
	dsn, db := migrated(t)
	s, err := openKV(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	defer postgres.SetFirstLookTimeout(300 * time.Millisecond)()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`LOCK TABLE kv_topic IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if _, err := s.(kv.Feed).Follow(ctx, "silent", kv.Cursor{}); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, kv.ErrCursor) {
		t.Fatalf("got %v", err)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("Follow returned after %v", took)
	}
}
