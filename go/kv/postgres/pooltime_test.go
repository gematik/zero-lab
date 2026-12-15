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
	"fmt"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/gematik/zero-lab/go/kv/postgres"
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
// the pool makes one under: the caller's deadline does not end it.
func TestPostgres_Task540AConnectionThatIsNotAnsweredEndsWithinItsTime(t *testing.T) {
	begun := time.Now()
	_, err := postgres.Open(context.Background(), "postgres://"+silent(t)+"/kv", "kv", secretOf(t),
		postgres.WithPlaintextAccepted(), postgres.WithConnectTimeout(300*time.Millisecond))
	if err == nil {
		t.Fatal("a store was opened on a server that never answered")
	}
	if took := time.Since(begun); took > 5*time.Second {
		t.Fatalf("the attempt took %s, with a connect timeout of 300 ms", took)
	}
}

func TestPostgres_Task538And540ThePoolAndTheConnectTimeoutAreOptionsWithDefaults(t *testing.T) {
	size, timeout, err := postgres.Pool("postgres://db.example/kv")
	if err != nil || timeout != postgres.DefaultConnectTimeout || timeout <= 0 {
		t.Fatalf("a connection may take %s to be made, want the default %s: %v", timeout, postgres.DefaultConnectTimeout, err)
	}
	if size < 4 {
		t.Errorf("the pool opens %d connections at the most, want the driver's number, 4 or more", size)
	}
	size, timeout, err = postgres.Pool("postgres://db.example/kv", postgres.WithPoolSize(3), postgres.WithConnectTimeout(time.Second))
	if err != nil || size != 3 || timeout != time.Second {
		t.Fatalf("a pool of %d and a connect timeout of %s, 3 and 1 s were asked for: %v", size, timeout, err)
	}
	for _, opt := range []postgres.Option{postgres.WithPoolSize(-1), postgres.WithConnectTimeout(-time.Second)} {
		if _, _, err := postgres.Pool("postgres://db.example/kv", opt); err == nil {
			t.Error("a pool size or a connect timeout below zero was taken")
		}
	}
}

// TASK-538: with more statements in flight than the pool holds, no connection is made beyond the bound.
func TestPostgres_Task538ThePoolIsBounded(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t)
	db := adminOf(t, dsn)
	if _, err := postgres.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	s, err := openKV(ctx, dsn, postgres.WithPoolSize(3))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var wg sync.WaitGroup
	for i := range 60 {
		wg.Go(func() {
			if _, err := s.SetIfAbsent(ctx, fmt.Sprintf("k%d", i), []byte("v"), time.Minute); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`, u.Path[1:]).Scan(&n); err != nil {
		t.Fatal(err)
	}
	// The test's own connections are on the same database; the one that asks is not counted.
	if n > 3+db.Stats().OpenConnections-1 {
		t.Fatalf("%d sessions on the database after 60 statements at once, with a pool of 3", n)
	}
}
