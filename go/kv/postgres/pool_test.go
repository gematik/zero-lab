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
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gematik/zero-lab/go/kv/postgres"
)

func secretOf(t *testing.T) string {
	t.Helper()
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func TestConfig_UserAndPasswordAreTakenBesideTheDSN(t *testing.T) {
	secret := secretOf(t)
	// What the driver would take from the environment is not what it logs in with.
	t.Setenv("PGUSER", "from-the-environment")
	t.Setenv("PGPASSWORD", "from-the-environment")
	host, database, user, with, err := postgres.Config("postgres://db.example:5433/store", "kv", secret)
	if err != nil || host != "db.example" || database != "store" {
		t.Fatalf("host %q, database %q, err %v", host, database, err)
	}
	if user != "kv" || with != secret {
		t.Errorf("the driver logs in as %q, not with the user and the password given beside the DSN", user)
	}
	for _, as := range []string{"p@ss:w/rd#?%41", " leading and trailing ", ""} {
		if _, _, _, with, err := postgres.Config("postgresql://db.example/store", "kv", as); err != nil || with != as {
			t.Errorf("a password of %d bytes was changed or refused: %v", len(as), err)
		}
	}
}

// A DSN is an address. One that carries a user or a password, in the URL or as a parameter, is refused,
// and the error does not repeat it.
func TestConfig_ADSNWithAUserOrAPasswordIsRefused(t *testing.T) {
	secret := secretOf(t)
	for name, dsn := range map[string]string{
		"a user and a password":  "postgres://kv:" + secret + "@db.example/store",
		"a user alone":           "postgres://" + secret + "@db.example/store",
		"a password parameter":   "postgres://db.example/store?password=" + secret,
		"a user parameter":       "postgres://db.example/store?user=" + secret,
		"a password file":        "postgres://db.example/store?passfile=/" + secret,
		"a service":              "postgres://db.example/store?service=" + secret,
		"keywords, not a URL":    "host=db.example user=kv password=" + secret,
		"another scheme":         "mariadb://db.example/store",
		"a port that is no port": "postgres://db.example:port/store",
	} {
		if _, _, _, _, err := postgres.Config(dsn, "kv", "beside"); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the error repeats what the DSN carried: %v", name, err)
		}
	}
	if _, _, _, _, err := postgres.Config("postgres://db.example/store", "", "beside"); err == nil {
		t.Error("no user: accepted")
	}
}

func TestSplitURL_TakesAConnectionURLApart(t *testing.T) {
	address, user, password, err := postgres.SplitURL("postgres://kv:p%40ss@db.example:5433/store")
	if err != nil || address != "postgres://db.example:5433/store" || user != "kv" || password != "p@ss" {
		t.Fatalf("address %q, user %q, password of %d bytes, err %v", address, user, len(password), err)
	}
	if _, _, _, _, err := postgres.Config(address, user, password); err != nil {
		t.Errorf("what SplitURL returns is not what Open takes: %v", err)
	}
	address, user, _, err = postgres.SplitURL("postgres://db.example/store")
	if err != nil || address != "postgres://db.example/store" || user != "" {
		t.Errorf("a URL without a user: address %q, user %q, err %v", address, user, err)
	}
}

// plan asks the database how it would run a statement with sequential scans made as dear as they can be:
// what it then still scans in sequence, no index can serve.
func plan(t *testing.T, db *sql.DB, query string, args ...any) string {
	t.Helper()
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SET enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	rows, err := conn.QueryContext(ctx, `EXPLAIN `+query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// keyRange reports whether a plan bounds its reading of an index by the keys of a prefix: a condition of an
// index, not a filter over rows already read, that holds the prefix and the first key after it.
func keyRange(plan string) bool {
	for line := range strings.SplitSeq(plan, "\n") {
		if strings.Contains(line, "Index Cond") && strings.Contains(line, "'session:'") && strings.Contains(line, "< 'session;'") {
			return true
		}
	}
	return false
}

// Keys and the walk of the marks read a range of an index, not the table. Before step 2 the only index of
// the keys is in the database's collation, which serves neither a prefix nor the order by bytes: the
// prefix is then a filter over every record. With the step it bounds a range of the keys' index.
func TestPostgres_Task430KeysAndMarksByPrefixReadARangeOfAnIndex(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t)
	db := adminOf(t, dsn)
	statements := map[string][]any{
		postgres.KeysSQL:        {"session:", "session;"},
		postgres.MarkedOtherSQL: {"session:", "session;", "mark", "session:m", 200},
	}

	if _, err := postgres.Migrate(ctx, db, postgres.To(1)); err != nil {
		t.Fatal(err)
	}
	for query, args := range statements {
		if got := plan(t, db, query, args...); keyRange(got) {
			t.Errorf("before step 2 no index was expected to serve the prefix:\n%s", got)
		}
	}

	if _, err := postgres.Migrate(ctx, db, postgres.To(4)); err != nil {
		t.Fatal(err)
	}
	for query, args := range statements {
		got := plan(t, db, query, args...)
		if !keyRange(got) || !strings.Contains(got, "idx_kv_key_c") || strings.Contains(got, "Seq Scan") {
			t.Errorf("the prefix does not bound a range of the keys' index:\n%s", got)
		}
	}
}

// keyIndexes are the indexes of a table that begin with its key.
func keyIndexes(t *testing.T, db *sql.DB, table string) []string {
	t.Helper()
	rows, err := db.Query(`SELECT indexname FROM pg_indexes WHERE tablename = $1 AND indexdef LIKE '%(key%' ORDER BY indexname`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	return names
}

// After step 5 the primary key is the one index over the keys of kv and of kv_cache, on a database of the
// collation C and on ones of others: a prefix is a range of it, a walk in order reads it in order, with no
// sort of the prefix, and the keys come in the order of their bytes also where the database's collation
// orders them otherwise (ICU's de-DE puts "other" before "SESSION", and "ß" among the s). Dropping the second index without the column's collation would keep the range on
// a C database but sort every page of a walk; the records are many enough that the planner walks an index
// where it can.
func TestPostgres_Task485OneIndexOverTheKeysServesPrefixAndOrder(t *testing.T) {
	for name, clauses := range map[string]string{
		"collation C":           `TEMPLATE template0 LC_COLLATE 'C' LC_CTYPE 'C'`,
		"the image's collation": ``,
		"ICU de-DE":             `TEMPLATE template0 LOCALE_PROVIDER icu ICU_LOCALE 'de-DE' LOCALE 'C.UTF-8'`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			db := adminOf(t, freshDatabaseWith(t, clauses))
			if _, err := postgres.Migrate(ctx, db); err != nil {
				t.Fatal(err)
			}
			for _, c := range []struct {
				table, insertOne, insertMany, keys, markedOther string
			}{
				{
					"kv", `INSERT INTO kv(key, value) VALUES ($1, 'v')`,
					`INSERT INTO kv(key, value) SELECT p || i, 'v' FROM unnest(ARRAY['session:', 'other:']) AS p, generate_series(1, 20000) AS i; ANALYZE kv`,
					postgres.KeysSQL, postgres.MarkedOtherSQL,
				},
				{
					"kv_cache", `INSERT INTO kv_cache(key, value) VALUES ($1, 'v')`,
					`INSERT INTO kv_cache(key, value) SELECT p || i, 'v' FROM unnest(ARRAY['session:', 'other:']) AS p, generate_series(1, 20000) AS i; ANALYZE kv_cache`,
					postgres.CacheKeysSQL, postgres.CacheMarkedOtherSQL,
				},
			} {
				table := c.table
				statements := map[string][]any{
					c.keys:        {"session:", "session;"},
					c.markedOther: {"session:", "session;", "mark", "session:m", 200},
				}
				if got := keyIndexes(t, db, table); len(got) != 1 || got[0] != table+"_pkey" {
					t.Errorf("%s: the indexes over the key are %v, want only %s_pkey", table, got, table)
				}
				mixed := []string{"o:ß", "o:session", "o:SESSION", "o:other", "o:Session"}
				for _, key := range mixed {
					if _, err := db.Exec(c.insertOne, key); err != nil {
						t.Fatal(err)
					}
				}
				got, err := keysOf(db, c.keys, "o:", "o;")
				if err != nil {
					t.Fatal(err)
				}
				slices.Sort(mixed)
				if !slices.Equal(got, mixed) {
					t.Errorf("%s: the keys come as %q, want the order of their bytes %q", table, got, mixed)
				}
				if _, err := db.Exec(c.insertMany); err != nil {
					t.Fatal(err)
				}
				for query, args := range statements {
					got := plan(t, db, query, args...)
					if !keyRange(got) || !strings.Contains(got, table+"_pkey") || strings.Contains(got, "Seq Scan") {
						t.Errorf("%s: the prefix does not bound a range of the primary key:\n%s", table, got)
					}
					if strings.Contains(query, "LIMIT") && strings.Contains(got, "Sort") {
						t.Errorf("%s: a page of the walk sorts the prefix instead of reading the primary key in order:\n%s", table, got)
					}
				}
			}
		})
	}
}

// TASK-486: a walk reads only its prefix's range of the primary key also under a generic plan, which does
// not see the values of the parameters: both bounds of the range are parameters of the index's condition.
func TestPostgres_Task486AGenericPlanReadsOnlyThePrefixsRange(t *testing.T) {
	ctx := context.Background()
	db := adminOf(t, freshDatabase(t))
	if _, err := postgres.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO kv(key, value) SELECT p || i, 'v' FROM unnest(ARRAY['a:', 'session:', 'z:']) AS p, generate_series(1, 20000) AS i; ANALYZE kv`); err != nil {
		t.Fatal(err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for name, statement := range map[string]string{
		"keys(text, text)":                       postgres.KeysSQL,
		"marked(text, text, text, text, bigint)": postgres.MarkedOtherSQL,
	} {
		name, args, _ := strings.Cut(name, "(")
		if _, err := conn.ExecContext(ctx, `SET plan_cache_mode = force_generic_plan; PREPARE `+name+`(`+args+` AS `+statement); err != nil {
			t.Fatal(err)
		}
		values := "'session:', 'session;'"
		if name == "marked" {
			values += ", 'mark', 'session:m', 200"
		}
		rows, err := conn.QueryContext(ctx, `EXPLAIN EXECUTE `+name+`(`+values+`)`)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, line)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		got := strings.Join(lines, "\n")
		bounded := false
		for _, line := range lines {
			if strings.Contains(line, "Index Cond") && strings.Contains(line, ">= $1") && strings.Contains(line, "< $2") {
				bounded = true
			}
		}
		if !bounded || !strings.Contains(got, "kv_pkey") || strings.Contains(got, "Seq Scan") {
			t.Errorf("%s: the generic plan does not bound the primary key by both parameters:\n%s", name, got)
		}
	}
}

// TASK-486: the successor of a prefix is the first string after every key under it, by code point as the
// "C" collation orders UTF-8; a prefix of U+10FFFF alone, or the empty one, has none.
func TestPostgres_Task486TheSuccessorOfAPrefix(t *testing.T) {
	for prefix, want := range map[string]string{
		"session:":              "session;",
		"o:\u00ff":              "o:\u0100",
		"a\ud7ff":               "a\ue000",
		"a\U0010ffff":           "b",
		"a\U0010ffff\U0010ffff": "b",
		"\u007f":                "\u0080",
	} {
		if got, ok := postgres.Successor(prefix); !ok || got != want {
			t.Errorf("successor of %q: %q, %v; want %q", prefix, got, ok, want)
		}
	}
	for _, prefix := range []string{"", "\U0010ffff", "\U0010ffff\U0010ffff"} {
		if got, ok := postgres.Successor(prefix); ok {
			t.Errorf("successor of %q: %q, want none", prefix, got)
		}
	}
}

func keysOf(db *sql.DB, query string, args ...any) ([]string, error) {
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

// expire writes n records under a prefix that are expired when it returns.
func expire(t *testing.T, db *sql.DB, prefix string, n int) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO kv(key, value, expires_at)
		SELECT $1 || i, 'v', now() - interval '1 second' FROM generate_series(1, $2) AS i`, prefix, n); err != nil {
		t.Fatal(err)
	}
}

func countUnder(t *testing.T, db *sql.DB, prefix string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM kv WHERE starts_with(key, $1)`, prefix).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A backlog of expired records is deleted in batches, each a transaction of its own, and all of it.
func TestPostgres_Task430CleanupDeletesABacklogInBatches(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t)
	db := adminOf(t, dsn)
	if _, err := postgres.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	defer postgres.SetCleanupBatch(10)()
	expire(t, db, "gone:", 95)
	if _, err := db.Exec(`INSERT INTO kv(key, value, expires_at) VALUES('stays', 'v', NULL), ('later', 'v', now() + interval '1 hour')`); err != nil {
		t.Fatal(err)
	}
	s, err := openKV(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	removed, err := s.Cleanup(ctx)
	if err != nil || removed != 95 {
		t.Fatalf("removed %d, err %v", removed, err)
	}
	if left := countUnder(t, db, ""); left != 2 {
		t.Fatalf("%d records are left, of the two that have not expired", left)
	}
}

// Every replica calls Cleanup; one at a time deletes. A replica that finds another at it leaves the
// records to that one and returns.
func TestPostgres_Task430OnlyOneReplicaCleansAtATime(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t)
	db := adminOf(t, dsn)
	if _, err := postgres.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	expire(t, db, "gone:", 20)
	s, err := openKV(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	other, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Exec(`SELECT pg_advisory_xact_lock($1)`, postgres.CleanupLock); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var removed int
	go func() {
		defer close(done)
		removed, err = s.Cleanup(ctx)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Cleanup waits for the replica that is cleaning")
	}
	if err != nil || removed != 0 || countUnder(t, db, "gone:") != 20 {
		t.Fatalf("while another replica cleans: removed %d, err %v, %d left", removed, err, countUnder(t, db, "gone:"))
	}
	if err := other.Rollback(); err != nil {
		t.Fatal(err)
	}
	if removed, err := s.Cleanup(ctx); err != nil || removed != 20 {
		t.Fatalf("after it: removed %d, err %v", removed, err)
	}
}
