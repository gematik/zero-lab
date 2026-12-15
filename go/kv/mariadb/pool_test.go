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
package mariadb_test

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gematik/zero-lab/go/kv/mariadb"
)

// silent is the address of a server that takes a connection and never says a word.
func silent(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var held []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	})
	return l.Addr().String()
}

// TASK-540: a connection is made within its time also under a context without a deadline, which is what
// the pool makes one under for a statement that has none.
func TestMariaDB_Task540AConnectionThatIsNotAnsweredEndsWithinItsTime(t *testing.T) {
	begun := time.Now()
	_, err := mariadb.Open(context.Background(), "mariadb://"+silent(t)+"/kv", "kv", password(t),
		mariadb.WithPlaintextAccepted(), mariadb.WithConnectTimeout(300*time.Millisecond))
	if err == nil {
		t.Fatal("a store was opened on a server that never answered")
	}
	if took := time.Since(begun); took > 5*time.Second {
		t.Fatalf("the attempt took %s, with a connect timeout of 300 ms", took)
	}
}

func TestMariaDB_Task538And540ThePoolAndTheConnectTimeoutAreOptionsWithDefaults(t *testing.T) {
	db, err := mariadb.OpenDB("mariadb://db.example/kv", "kv", password(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got, want := db.Stats().MaxOpenConnections, max(4, runtime.NumCPU()); got != want || mariadb.DefaultPoolSize() != want {
		t.Errorf("the pool opens %d connections at the most, want the larger of 4 and the CPUs, %d", got, want)
	}
	db, err = mariadb.OpenDB("mariadb://db.example/kv", "kv", password(t), mariadb.WithPoolSize(3))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got := db.Stats().MaxOpenConnections; got != 3 {
		t.Errorf("the pool opens %d connections at the most, 3 were asked for", got)
	}
	for _, opt := range []mariadb.Option{mariadb.WithPoolSize(-1), mariadb.WithConnectTimeout(-time.Second)} {
		if _, err := mariadb.OpenDB("mariadb://db.example/kv", "kv", password(t), opt); err == nil {
			t.Error("a pool size or a connect timeout below zero was taken")
		}
	}
}

// sessions are the connection IDs of the sessions on a database.
func sessions(t *testing.T, db *sql.DB, database string) []int64 {
	t.Helper()
	rows, err := db.Query(`SELECT id FROM information_schema.processlist WHERE db = ? ORDER BY id`, database)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return ids
}

// TASK-538: with more statements in flight than the pool holds, no connection is made beyond the bound,
// and none is closed and dialled again between statements.
func TestMariaDB_Task538ThePoolIsBoundedAndKeepsItsConnections(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t, testDSN(t))
	admin := adminOf(t, testDSN(t))
	database := dsn[strings.LastIndexByte(dsn, '/')+1:]
	s, err := openKV(ctx, dsn, mariadb.WithMigrate(), mariadb.WithPoolSize(3))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	burst := func() {
		var wg sync.WaitGroup
		for i := range 60 {
			wg.Go(func() {
				if _, err := s.SetIfAbsent(ctx, fmt.Sprintf("k%d-%d", i, time.Now().UnixNano()), []byte("v"), time.Minute); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
	}
	burst()
	first := sessions(t, admin, database)
	if len(first) != 3 {
		t.Fatalf("%d sessions on the database after 60 statements at once, with a pool of 3", len(first))
	}
	for range 5 {
		burst()
	}
	if again := sessions(t, admin, database); !slices.Equal(first, again) {
		t.Fatalf("the sessions were %v and are %v: connections were closed and made again between statements", first, again)
	}
}

// TASK-539: a backlog of expired records is deleted in batches, each a statement of its own, and all of
// it; what has not expired stays.
func TestMariaDB_Task539CleanupDeletesABacklogInBatches(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t, testDSN(t))
	s, err := openKV(ctx, dsn, mariadb.WithMigrate())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	db := adminOf(t, dsn)
	defer mariadb.SetCleanupBatch(10)()
	if _, err := db.Exec("INSERT INTO kv(`key`, value, created_at, expires_at) SELECT CONCAT('gone:', seq), 'v', NOW(6), NOW(6) - INTERVAL 1 SECOND FROM seq_1_to_95"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO kv(`key`, value, created_at, expires_at) VALUES('stays', 'v', NOW(6), NULL), ('later', 'v', NOW(6), NOW(6) + INTERVAL 1 HOUR)"); err != nil {
		t.Fatal(err)
	}
	removed, err := s.Cleanup(ctx)
	if err != nil || removed != 95 {
		t.Fatalf("removed %d, err %v", removed, err)
	}
	var left int
	if err := db.QueryRow(`SELECT count(*) FROM kv`).Scan(&left); err != nil || left != 2 {
		t.Fatalf("%d records are left, of the two that have not expired: %v", left, err)
	}
}

// TASK-539: inserts beside a Cleanup of a backlog are not held up by it. The bound is wide, for a test
// that shares its machine: one statement for the whole backlog held inserts for seconds.
func TestMariaDB_Task539InsertsAreNotHeldUpByACleanupOfABacklog(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t, testDSN(t))
	s, err := openKV(ctx, dsn, mariadb.WithMigrate())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	db := adminOf(t, dsn)
	for range 4 {
		if _, err := db.Exec("INSERT INTO kv(`key`, value, created_at, expires_at) SELECT CONCAT('gone:', UUID(), seq), 'v', NOW(6), NOW(6) - INTERVAL 1 SECOND FROM seq_1_to_50000"); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	var removed int
	go func() {
		var err error
		removed, err = s.Cleanup(ctx)
		done <- err
	}()
	var worst time.Duration
	inserts := 0
	for cleaning := true; cleaning; {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			cleaning = false
		default:
			begun := time.Now()
			if _, err := s.SetIfAbsent(ctx, fmt.Sprintf("new:%d", inserts), []byte("v"), time.Hour); err != nil {
				t.Fatal(err)
			}
			worst = max(worst, time.Since(begun))
			inserts++
		}
	}
	if removed != 200_000 {
		t.Fatalf("Cleanup removed %d records of 200 000", removed)
	}
	if inserts == 0 || worst > time.Second {
		t.Fatalf("%d inserts beside the Cleanup, the slowest took %s", inserts, worst)
	}
	t.Logf("%d inserts beside a Cleanup of 200 000 records, the slowest took %s", inserts, worst)
}
