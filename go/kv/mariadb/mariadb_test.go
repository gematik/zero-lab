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
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gematik/zero-lab/go/kv"
	"github.com/gematik/zero-lab/go/kv/kvtest"
	"github.com/gematik/zero-lab/go/kv/mariadb"
	"github.com/gematik/zero-lab/go/kv/schema"
)

// The database of the tests is named by three variables, as a deployment has it: the address, and the user
// and the password beside it.
const (
	dsnEnv       = "TEST_MARIADB_DSN"
	userEnv      = "TEST_MARIADB_USER"
	passwordEnv  = "TEST_MARIADB_PASSWORD"
	plaintextEnv = "TEST_MARIADB_PLAINTEXT_ACCEPTED"
)

// plain is the acceptance of plaintext as an option, where the tests' database has no TLS and the one who
// runs them says so.
func plain(opts ...mariadb.Option) []mariadb.Option {
	if os.Getenv(plaintextEnv) == "true" {
		opts = append(opts, mariadb.WithPlaintextAccepted())
	}
	return opts
}

func openDB(dsn string) (*sql.DB, error) {
	return mariadb.OpenDB(dsn, os.Getenv(userEnv), os.Getenv(passwordEnv), plain()...)
}

func openKV(ctx context.Context, dsn string, opts ...mariadb.Option) (kv.Store, error) {
	return mariadb.Open(ctx, dsn, os.Getenv(userEnv), os.Getenv(passwordEnv), plain(opts...)...)
}

func openSteps(ctx context.Context, dsn string, steps []mariadb.Step, opts ...mariadb.Option) (kv.Store, error) {
	return mariadb.OpenSteps(ctx, dsn, os.Getenv(userEnv), os.Getenv(passwordEnv), steps, plain(opts...)...)
}

// The tests share the database of TEST_MARIADB_DSN, which a migrator has to have prepared: Open applies no
// schema. A test binary that was started as a pod of a deployment test serves as that pod instead.
func TestMain(m *testing.M) {
	if kvtest.IsPod() {
		os.Exit(kvtest.ServePod(openPod))
	}
	if dsn := os.Getenv(dsnEnv); dsn != "" {
		db, err := openDB(dsn)
		if err == nil {
			_, err = mariadb.Migrate(context.Background(), db)
			_ = db.Close()
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, dsnEnv+":", err)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

func testDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skip(dsnEnv + " not set: skipping the MariaDB kv tests (go/docs/development.md, gated tests)")
	}
	return dsn
}

func adminOf(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := openDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// freshDatabase creates an empty database beside the one of the DSN, drops it afterwards, and returns its
// DSN: the schema is created once per database, so a test of its creation needs one of its own.
func freshDatabase(t *testing.T, dsn string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal("the DSN is not a URL")
	}
	admin := adminOf(t, dsn)
	name := fmt.Sprintf("kv_fresh_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() { _, _ = admin.Exec("DROP DATABASE IF EXISTS " + name) })
	u.Path = "/" + name
	return u.String()
}

func TestMariaDB_Contract(t *testing.T) {
	dsn := testDSN(t)
	kvtest.Store(t, func(t *testing.T) kv.Store {
		s, err := openKV(context.Background(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}

// The followers of the tests look often, so that the suite does not wait a second for each event.
const testPoll = 50 * time.Millisecond

func TestMariaDB_FeedContract(t *testing.T) {
	dsn := testDSN(t)
	kvtest.Feed(t, func(t *testing.T) kv.Store {
		s, err := openKV(context.Background(), dsn, mariadb.WithFeedPoll(testPoll))
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}

func TestMariaDB_TxContract(t *testing.T) {
	dsn := testDSN(t)
	kvtest.Tx(t, func(t *testing.T) kv.Store {
		s, err := openKV(context.Background(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}

func TestMariaDB_MarkerContract(t *testing.T) {
	dsn := testDSN(t)
	kvtest.Marker(t, func(t *testing.T, mark func(string, []byte) string) kv.Store {
		s, err := openKV(context.Background(), dsn, mariadb.WithMark(mark))
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}

// A key is the primary key of the table and the database bounds it. A longer key is refused: cut short, two
// keys that differ after the bound would be one record.
func TestMariaDB_AKeyLongerThanTheBoundIsRefusedNotCutShort(t *testing.T) {
	ctx := context.Background()
	s, err := openKV(ctx, testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	base := fmt.Sprintf("long:%d:", time.Now().UnixNano())
	atBound := base + strings.Repeat("k", mariadb.MaxKeyLen-len(base))
	over := atBound + "x"
	defer func() { _ = s.Delete(ctx, atBound) }()
	if err := s.Set(ctx, atBound, []byte("at the bound"), time.Minute); err != nil {
		t.Fatalf("a key of the bound: %v", err)
	}
	if err := s.Set(ctx, over, []byte("over"), time.Minute); !errors.Is(err, mariadb.ErrKeyTooLong) {
		t.Fatalf("Set of a key over the bound: %v", err)
	}
	if set, err := s.SetIfAbsent(ctx, over, []byte("over"), time.Minute); !errors.Is(err, mariadb.ErrKeyTooLong) || set {
		t.Fatalf("SetIfAbsent of a key over the bound: set %v, err %v", set, err)
	}
	if err := s.SetMany(ctx, kv.Entry{Key: over, Value: []byte("over")}); !errors.Is(err, mariadb.ErrKeyTooLong) {
		t.Fatalf("SetMany of a key over the bound: %v", err)
	}
	if _, found, err := s.Get(ctx, over); err != nil || found {
		t.Fatalf("Get of a key over the bound: found %v, err %v", found, err)
	}
	if _, found, err := s.Take(ctx, over); err != nil || found {
		t.Fatalf("Take of a key over the bound: found %v, err %v", found, err)
	}
	if got, _, _ := s.Get(ctx, atBound); string(got) != "at the bound" {
		t.Fatalf("the record at the bound: %q", got)
	}
}

// An empty value is a value: it is found, and is not NULL to the database.
func TestMariaDB_AnEmptyValueIsStoredAndFound(t *testing.T) {
	ctx := context.Background()
	s, err := openKV(ctx, testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	key := fmt.Sprintf("empty:%d", time.Now().UnixNano())
	defer func() { _ = s.Delete(ctx, key) }()
	if err := s.Set(ctx, key, nil, time.Minute); err != nil {
		t.Fatal(err)
	}
	if got, found, err := s.Get(ctx, key); err != nil || !found || len(got) != 0 {
		t.Fatalf("got %v, found %v, err %v", got, found, err)
	}
}

// The expiry is the database's clock plus the TTL, whatever the client's clock says.
func TestMariaDB_ExpiryFromTheDatabaseClock(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	s, err := openKV(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	key := fmt.Sprintf("clock:%d", time.Now().UnixNano())
	defer func() { _ = s.Delete(ctx, key) }()
	if err := s.Set(ctx, key, []byte("v"), time.Hour); err != nil {
		t.Fatal(err)
	}
	var left float64
	if err := adminOf(t, dsn).QueryRow("SELECT TIMESTAMPDIFF(MICROSECOND, NOW(6), expires_at) / 1e6 FROM kv WHERE `key`=?",
		[]byte(key)).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left < 3590 || left > 3600 {
		t.Fatalf("an hour of TTL leaves %.1f seconds by the database's clock", left)
	}
}

// ahead are the steps of releases to come, after the one of this release: an expand step, a contract step
// that undoes it, and an expand step after that. Each is one statement that can run again.
func ahead() []mariadb.Step {
	return slices.Concat(mariadb.ReleasedSteps(), []mariadb.Step{
		mariadb.NewStep(released+1, "a probe column", false, `ALTER TABLE kv ADD COLUMN IF NOT EXISTS probe TEXT`),
		mariadb.NewStep(released+2, "the probe column goes", true, `ALTER TABLE kv DROP COLUMN IF EXISTS probe`),
		mariadb.NewStep(released+3, "a probe table", false, `CREATE TABLE IF NOT EXISTS kv_probe (id INT PRIMARY KEY)`),
	})
}

// released is how many steps this release has; the steps of ahead come after them.
var released = len(mariadb.ReleasedSteps())

// upTo is the versions 1 to n as appliedVersions prints them.
func upTo(n int) string {
	versions := make([]int, n)
	for i := range versions {
		versions[i] = i + 1
	}
	return fmt.Sprint(versions)
}

func appliedVersions(t *testing.T, db *sql.DB) []int {
	t.Helper()
	rows, err := db.Query(`SELECT version FROM kv_schema ORDER BY version`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

// hasProbe reports whether kv has the column the steps of ahead add and remove.
func hasProbe(t *testing.T, db *sql.DB) bool {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema=DATABASE() AND table_name='kv' AND column_name='probe'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// migrateTogether runs migrators at once, one per DSN and round robin over them, and reports their errors.
func migrateTogether(t *testing.T, dsns []string, migrators int) {
	t.Helper()
	ctx := context.Background()
	start := make(chan struct{})
	errs := make(chan error, migrators)
	for i := range migrators {
		go func() {
			<-start
			db, err := openDB(dsns[i%len(dsns)])
			if err == nil {
				var version int
				version, err = mariadb.MigrateSteps(ctx, db, ahead(), mariadb.Contract())
				if err == nil && version != released+3 {
					err = fmt.Errorf("at version %d", version)
				}
				_ = db.Close()
			}
			errs <- err
		}()
	}
	close(start)
	for range migrators {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

// Several migration jobs, or replicas that apply the schema themselves, start together: every one of them
// succeeds and each step is recorded once. No lock makes that so: a step run twice changes nothing.
func TestMigrate_Task429ByManyAtOnceSucceedsForAll(t *testing.T) {
	admin := testDSN(t)
	for range 5 {
		dsn := freshDatabase(t, admin)
		migrateTogether(t, []string{dsn}, 8)
		if got := appliedVersions(t, adminOf(t, dsn)); fmt.Sprint(got) != upTo(released+3) {
			t.Errorf("applied %v", got)
		}
	}
}

// MariaDB commits at every DDL statement, so a migrator can die between a step's statement and its record,
// and two can run the same step. Every released step must therefore be right to run again.
func TestMigrate_Task429EveryReleasedStepCanRunAgain(t *testing.T) {
	db := adminOf(t, freshDatabase(t, testDSN(t)))
	for _, s := range mariadb.ReleasedSteps() {
		for run := range 2 {
			if _, err := db.Exec(mariadb.StepSQL(s)); err != nil {
				t.Fatalf("step %d, run %d: %v", s.Version, run+1, err)
			}
		}
	}
	if version, err := mariadb.Migrate(context.Background(), db); err != nil || version != len(mariadb.ReleasedSteps()) {
		t.Fatalf("migrating a database whose steps ran without a record: version %d, err %v", version, err)
	}
}

// A server's user has no right to change the schema: Open and every operation work with SELECT, INSERT,
// UPDATE and DELETE on kv and SELECT on kv_schema, and the user cannot create, alter or drop a table.
func TestOpen_Task429RunsNoDDLAndWorksWithAUserThatMayNotChangeTheSchema(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t, testDSN(t))
	db := adminOf(t, dsn)
	if _, err := mariadb.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal("the DSN is not a URL")
	}
	database := strings.TrimPrefix(u.Path, "/")
	user := fmt.Sprintf("kv_server_%d", time.Now().UnixNano()%1e12)
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(secret)
	for _, stmt := range []string{
		"CREATE USER '" + user + "'@'%' IDENTIFIED BY '" + password + "'",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON " + database + ".kv TO '" + user + "'@'%'",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON " + database + ".kv_feed TO '" + user + "'@'%'",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON " + database + ".kv_topic TO '" + user + "'@'%'",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON " + database + ".kv_cache TO '" + user + "'@'%'",
		"GRANT SELECT ON " + database + ".kv_schema TO '" + user + "'@'%'",
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = db.Exec("DROP USER IF EXISTS '" + user + "'@'%'") })

	asUser, err := mariadb.OpenDB(dsn, user, password, plain()...)
	if err != nil {
		t.Fatal(err)
	}
	defer asUser.Close()
	for _, ddl := range []string{`CREATE TABLE made_by_the_server (id INT)`, `ALTER TABLE kv ADD COLUMN made_by_the_server TEXT`, `DROP TABLE kv`} {
		if _, err := asUser.Exec(ddl); err == nil {
			t.Fatalf("the user may run: %s", ddl)
		}
	}

	s, err := mariadb.Open(ctx, dsn, user, password, plain(mariadb.WithMark(func(string, []byte) string { return "m" }))...)
	if err != nil {
		t.Fatalf("Open with a user without schema rights: %v", err)
	}
	defer s.Close()
	if err := s.Set(ctx, "k", []byte("v"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if set, err := s.SetIfAbsent(ctx, "k", []byte("w"), 0); err != nil || set {
		t.Fatalf("SetIfAbsent: set %v, err %v", set, err)
	}
	if swapped, err := s.(kv.Swapper).Swap(ctx, "k", []byte("v"), []byte("x"), time.Minute); err != nil || !swapped {
		t.Fatalf("Swap: swapped %v, err %v", swapped, err)
	}
	if err := s.SetMany(ctx, kv.Entry{Key: "a", Value: []byte("1")}, kv.Entry{Key: "b", Value: []byte("2")}); err != nil {
		t.Fatalf("SetMany: %v", err)
	}
	if keys, err := s.Keys(ctx, ""); err != nil || len(keys) != 3 {
		t.Fatalf("Keys: %v, err %v", keys, err)
	}
	if marks, err := s.(kv.Marker).Marks(ctx, ""); err != nil || marks["m"] != 3 {
		t.Fatalf("Marks: %v, err %v", marks, err)
	}
	if got, found, err := s.Take(ctx, "k"); err != nil || !found || string(got) != "x" {
		t.Fatalf("Take: %q, found %v, err %v", got, found, err)
	}
	if _, err := s.Cleanup(ctx); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if err := s.(kv.Transactor).Tx(ctx, func(tx kv.Tx) error {
		if _, _, err := tx.Get(ctx, "root"); err != nil {
			return err
		}
		if err := tx.Set(ctx, "root", []byte("r"), time.Minute); err != nil {
			return err
		}
		return tx.Publish(ctx, "changes", []byte("e"), time.Minute)
	}); err != nil {
		t.Fatalf("a transaction that reads, writes and publishes: %v", err)
	}
	if latest, err := s.(kv.Feed).Latest(ctx, "changes"); err != nil || latest.Number() != 1 {
		t.Fatalf("Latest: %d, err %v", latest.Number(), err)
	}
	cache, err := mariadb.Open(ctx, dsn, user, password, plain(mariadb.WithEphemeral())...)
	if err != nil {
		t.Fatalf("the ephemeral store with a user without schema rights: %v", err)
	}
	defer cache.Close()
	if err := cache.Set(ctx, "document", []byte("d"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if got, found, err := cache.Take(ctx, "document"); err != nil || !found || string(got) != "d" {
		t.Fatalf("the ephemeral store: %q, found %v, err %v", got, found, err)
	}
}

// Server rule 17: a release that needs a step the database lacks does not start, and says both versions.
func TestOpen_Rule17RefusesADatabaseThatLacksAStepItNeeds(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t, testDSN(t))
	_, err := openKV(ctx, dsn)
	var v *schema.VersionError
	if !errors.As(err, &v) || v.Found != 0 || v.Needs != released {
		t.Fatalf("an empty database: %v", err)
	}
	steps := ahead()[:released+1]
	if _, err := mariadb.MigrateSteps(ctx, adminOf(t, dsn), steps, mariadb.To(released)); err != nil {
		t.Fatal(err)
	}
	_, err = openSteps(ctx, dsn, steps)
	if !errors.As(err, &v) || !errors.Is(err, schema.ErrVersion) || v.Found != released || v.Needs != released+1 {
		t.Fatalf("got %v", err)
	}
}

// Server rule 22: during a rollout the next release's expand steps are applied while replicas of this one
// still start. They work on such a database.
func TestOpen_Rule22StartsOnExpandStepsOfANewerRelease(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t, testDSN(t))
	if _, err := mariadb.MigrateSteps(ctx, adminOf(t, dsn), ahead()[:released+1]); err != nil {
		t.Fatal(err)
	}
	s, err := openKV(ctx, dsn)
	if err != nil {
		t.Fatalf("this release on a database one expand step ahead: %v", err)
	}
	defer s.Close()
	if err := s.Set(ctx, "k", []byte("v"), 0); err != nil {
		t.Fatal(err)
	}
}

// Server rule 17: a contract step this release does not know removed something it may use. It does not
// start, and says which step.
func TestOpen_Rule17RefusesADatabaseWithAContractStepItDoesNotKnow(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t, testDSN(t))
	if _, err := mariadb.MigrateSteps(ctx, adminOf(t, dsn), ahead(), mariadb.Contract()); err != nil {
		t.Fatal(err)
	}
	_, err := openKV(ctx, dsn)
	var v *schema.VersionError
	if !errors.As(err, &v) || v.Contract != released+2 || v.Found != released+3 || v.Knows != released {
		t.Fatalf("got %v", err)
	}
}

// WithMigrate applies the expand steps the database lacks and stops before a contract step, which only a
// migrator that was told to applies.
func TestOpen_Task429WithMigrateAppliesExpandStepsAndNeverAContractStep(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t, testDSN(t))
	db := adminOf(t, dsn)

	s, err := openSteps(ctx, dsn, ahead()[:released+2], mariadb.WithMigrate())
	if err != nil {
		t.Fatalf("a release whose last step is a contract step: %v", err)
	}
	_ = s.Close()
	if got := appliedVersions(t, db); fmt.Sprint(got) != upTo(released+1) {
		t.Fatalf("applied %v", got)
	}
	if !hasProbe(t, db) {
		t.Fatal("the contract step ran: the column it removes is gone")
	}

	_, err = openSteps(ctx, dsn, ahead(), mariadb.WithMigrate())
	var v *schema.VersionError
	if !errors.As(err, &v) || v.Found != released+1 || v.Needs != released+3 {
		t.Fatalf("got %v", err)
	}
	if !hasProbe(t, db) {
		t.Fatal("the contract step ran")
	}
}

// Migrate stops before a contract step unless told, and at the step it is told to stop at.
func TestMigrate_Task429AppliesAContractStepOnlyWhenAsked(t *testing.T) {
	ctx := context.Background()
	db := adminOf(t, freshDatabase(t, testDSN(t)))
	if version, err := mariadb.MigrateSteps(ctx, db, ahead(), mariadb.To(released)); err != nil || version != released {
		t.Fatalf("to 1: version %d, err %v", version, err)
	}
	if version, err := mariadb.MigrateSteps(ctx, db, ahead()); err != nil || version != released+1 {
		t.Fatalf("without contract: version %d, err %v", version, err)
	}
	if version, err := mariadb.MigrateSteps(ctx, db, ahead(), mariadb.Contract()); err != nil || version != released+3 {
		t.Fatalf("with contract: version %d, err %v", version, err)
	}
	if hasProbe(t, db) {
		t.Fatal("the contract step did not run")
	}
}

// A step that fails is not recorded, and the error names it.
func TestMigrate_Task429AFailedStepIsNotRecorded(t *testing.T) {
	ctx := context.Background()
	db := adminOf(t, freshDatabase(t, testDSN(t)))
	steps := slices.Concat(mariadb.ReleasedSteps(), []mariadb.Step{
		mariadb.NewStep(released+1, "a step that fails", false, `ALTER TABLE no_such_table ADD COLUMN probe TEXT`),
	})
	version, err := mariadb.MigrateSteps(ctx, db, steps)
	if err == nil || version != released || !strings.Contains(err.Error(), fmt.Sprintf("step %d (a step that fails)", released+1)) {
		t.Fatalf("version %d, err %v", version, err)
	}
	if got := appliedVersions(t, db); fmt.Sprint(got) != upTo(released) {
		t.Fatalf("applied %v", got)
	}
}

func TestMariaDB_EphemeralContract(t *testing.T) {
	dsn := testDSN(t)
	open := func(t *testing.T) kv.Store {
		s, err := openKV(context.Background(), dsn, mariadb.WithEphemeral())
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	kvtest.Store(t, open)
	kvtest.Ephemeral(t, open)
	kvtest.Marker(t, func(t *testing.T, mark func(string, []byte) string) kv.Store {
		s, err := openKV(context.Background(), dsn, mariadb.WithEphemeral(), mariadb.WithMark(mark))
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}

// The two classes are two tables: a record of one is not a record of the other.
func TestMariaDB_Task431TheClassesKeepTheirRecordsApart(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t, testDSN(t))
	db := adminOf(t, dsn)
	if _, err := mariadb.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	durable, err := openKV(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer durable.Close()
	ephemeral, err := openKV(ctx, dsn, mariadb.WithEphemeral())
	if err != nil {
		t.Fatal(err)
	}
	defer ephemeral.Close()
	if kv.DurabilityOf(durable) != kv.Durable || kv.DurabilityOf(ephemeral) != kv.Ephemeral {
		t.Fatalf("the stores say they are %v and %v", kv.DurabilityOf(durable), kv.DurabilityOf(ephemeral))
	}
	if err := durable.Set(ctx, "k", []byte("a session"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := ephemeral.Set(ctx, "k", []byte("a document"), time.Minute); err != nil {
		t.Fatal(err)
	}
	for table, want := range map[string]string{"kv": "a session", "kv_cache": "a document"} {
		var got []byte
		if err := db.QueryRow("SELECT value FROM " + table + " WHERE `key`='k'").Scan(&got); err != nil || string(got) != want {
			t.Errorf("table %s holds %q, err %v", table, got, err)
		}
	}
	if err := ephemeral.Delete(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	if got, found, _ := durable.Get(ctx, "k"); !found || string(got) != "a session" {
		t.Error("deleting the ephemeral record changed the durable one")
	}
}

// Measured, not asserted: what a write costs in each class on this database. MariaDB has no cheaper table
// for the ephemeral class, so the two are expected to cost the same.
func TestMariaDB_Task431WhatAWriteCostsInEachClass(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t, testDSN(t))
	if _, err := mariadb.Migrate(ctx, adminOf(t, dsn)); err != nil {
		t.Fatal(err)
	}
	const writes = 2000
	value := make([]byte, 512)
	for _, class := range []string{"durable", "ephemeral"} {
		var opts []mariadb.Option
		if class == "ephemeral" {
			opts = append(opts, mariadb.WithEphemeral())
		}
		s, err := openKV(ctx, dsn, opts...)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		for i := range writes {
			if err := s.Set(ctx, "k"+string(rune('a'+i%26)), value, time.Minute); err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("%s: %v per write of %d bytes, one after another", class, time.Since(start)/writes, len(value))
		_ = s.Close()
	}
}

func TestMariaDB_SealedFeedContract(t *testing.T) {
	dsn := testDSN(t)
	kvtest.SealedFeed(t, func(t *testing.T) kv.Store {
		s, err := openKV(context.Background(), dsn, mariadb.WithFeedPoll(testPoll))
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}

// After the keys changed, the records of the key of before are found by their marks and taken along, in
// the table of each class.
func TestMariaDB_ResealerContractOverBothTables(t *testing.T) {
	dsn := testDSN(t)
	for class, opts := range map[string][]mariadb.Option{"durable": nil, "ephemeral": {mariadb.WithEphemeral()}} {
		t.Run(class, func(t *testing.T) {
			kvtest.Resealer(t, func(t *testing.T, mark func(string, []byte) string) kv.Store {
				s, err := openKV(context.Background(), dsn, append([]mariadb.Option{mariadb.WithMark(mark)}, opts...)...)
				if err != nil {
					t.Fatal(err)
				}
				return s
			})
		})
	}
}

// Server rule 5: with a sealed store the tables hold neither what was stored nor what was published.
func TestMariaDB_Rule5TheDatabaseHoldsNoRecordAndNoEventInTheClear(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t, testDSN(t))
	db := adminOf(t, dsn)
	if _, err := mariadb.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	const secret = "Mustermann"
	keys, err := kv.ParseKeyring([]byte("k1 " + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))))
	if err != nil {
		t.Fatal(err)
	}
	for _, opts := range [][]mariadb.Option{nil, {mariadb.WithEphemeral()}} {
		raw, err := openKV(ctx, dsn, opts...)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		sealed := kv.NewSealed(raw, keys, "test")
		if err := sealed.Set(ctx, "session", []byte("the session of Erika "+secret), time.Minute); err != nil {
			t.Fatal(err)
		}
		if kv.DurabilityOf(raw) == kv.Ephemeral {
			continue
		}
		if err := sealed.(kv.Transactor).Tx(ctx, func(tx kv.Tx) error {
			if err := tx.Set(ctx, "revoked", []byte("revoked: Erika "+secret), time.Minute); err != nil {
				return err
			}
			return tx.Publish(ctx, "revocations", []byte("revoked: Erika "+secret), time.Minute)
		}); err != nil {
			t.Fatal(err)
		}
	}
	for table, column := range map[string]string{"kv": "value", "kv_cache": "value", "kv_feed": "payload"} {
		var rows, inClear int
		if err := db.QueryRow("SELECT COUNT(*), COALESCE(SUM(LOCATE(?, "+column+") > 0), 0) FROM "+table,
			[]byte(secret)).Scan(&rows, &inClear); err != nil {
			t.Fatal(err)
		}
		if rows == 0 || inClear != 0 {
			t.Errorf("table %s: %d rows, %d of them hold the secret in the clear", table, rows, inClear)
		}
	}
}

// explain is the plan MariaDB gives for query with args, each row as its columns joined by spaces.
func explain(t *testing.T, db *sql.DB, query string, args ...any) string {
	t.Helper()
	rows, err := db.Query("EXPLAIN "+query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for rows.Next() {
		cells := make([]sql.NullString, len(columns))
		dest := make([]any, len(cells))
		for i := range cells {
			dest[i] = &cells[i]
		}
		if err := rows.Scan(dest...); err != nil {
			t.Fatal(err)
		}
		var line []string
		for i, c := range cells {
			line = append(line, columns[i]+"="+c.String)
		}
		lines = append(lines, strings.Join(line, " "))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}

// The binary key's primary key is the one index over the keys of kv and of kv_cache: a prefix is a range of
// it, and a walk in order reads it in order, with no sort. The records are many enough that the optimizer
// reads an index where it can.
func TestMariaDB_Task485OneIndexOverTheKeysServesPrefixAndOrder(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t, testDSN(t))
	db := adminOf(t, dsn)
	if _, err := mariadb.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	const many = "(`key`, value, created_at)" + `
		SELECT CONCAT(p.p, s.seq), 'v', NOW(6) FROM (SELECT 'session:' AS p UNION ALL SELECT 'other:') AS p,
		seq_1_to_20000 AS s`
	for _, c := range []struct {
		table, insertMany, analyze, keys, markedOther, all string
	}{
		{"kv", "INSERT INTO kv" + many, "ANALYZE TABLE kv", mariadb.KeysSQL, mariadb.MarkedOtherSQL, mariadb.AllKeysSQL},
		{"kv_cache", "INSERT INTO kv_cache" + many, "ANALYZE TABLE kv_cache", mariadb.CacheKeysSQL, mariadb.CacheMarkedOtherSQL, mariadb.CacheAllKeysSQL},
	} {
		table := c.table
		statements := map[string][]any{
			c.keys:        {[]byte("session:"), []byte("session;")},
			c.markedOther: {[]byte("session:"), []byte("session;"), []byte("mark"), []byte("session:m"), 200},
		}
		var indexes []string
		rows, err := db.Query(`SELECT DISTINCT index_name FROM information_schema.statistics
			WHERE table_schema = DATABASE() AND table_name = ? AND column_name = 'key'`, table)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			indexes = append(indexes, name)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(indexes, []string{"PRIMARY"}) {
			t.Errorf("%s: the indexes over the key are %v, want only PRIMARY", table, indexes)
		}
		if _, err := db.Exec(c.insertMany); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(c.analyze); err != nil {
			t.Fatal(err)
		}
		for query, args := range statements {
			got := explain(t, db, query, args...)
			if !strings.Contains(got, "type=range") || !strings.Contains(got, "key=PRIMARY") {
				t.Errorf("%s: the prefix does not bound a range of the primary key:\n%s", table, got)
			}
			if strings.Contains(got, "filesort") {
				t.Errorf("%s: the walk sorts instead of reading the primary key in order:\n%s", table, got)
			}
		}
		// TASK-486: the empty prefix reads the primary key in order, not the expiry's index and a sort.
		if got := explain(t, db, c.all, []byte("")); !strings.Contains(got, "key=PRIMARY") || strings.Contains(got, "filesort") {
			t.Errorf("%s: the empty prefix does not read the primary key in order:\n%s", table, got)
		}
	}
}

// TASK-486: the successor of a prefix is the first byte string after every key under it; the empty prefix
// and one of 0xFF bytes alone have none.
func TestMariaDB_Task486TheSuccessorOfAPrefix(t *testing.T) {
	for prefix, want := range map[string]string{
		"session:":   "session;",
		"a\xff":      "b",
		"a\xff\xff":  "b",
		"\U0010ffff": "\xf4\x8f\xbf\xc0",
		"\u007f":     "\x80",
	} {
		if got, ok := mariadb.Successor(prefix); !ok || string(got) != want {
			t.Errorf("successor of %q: %q, %v; want %q", prefix, got, ok, want)
		}
	}
	for _, prefix := range []string{"", "\xff", "\xff\xff"} {
		if got, ok := mariadb.Successor(prefix); ok {
			t.Errorf("successor of %q: %q, want none", prefix, got)
		}
	}
}

// TASK-487: a locking read takes no parameter. Sent as a prepared statement it does not protect its record
// in a Galera cluster, so every statement of the package with FOR UPDATE is a call with the statement alone,
// its key in the text. The sources are read rather than a list kept, so that a new locking read is found.
func TestMariaDB_Task487ALockingReadTakesNoParameter(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			for i, arg := range call.Args {
				if !strings.Contains(literalText(arg), "FOR UPDATE") {
					continue
				}
				if len(call.Args) > i+1 {
					t.Errorf("%s: a locking read with %d parameters", fset.Position(call.Pos()), len(call.Args)-i-1)
				}
			}
			return true
		})
	}
	statement := mariadb.LockingRead("x' OR '1'='1")
	if !strings.Contains(statement, "`key`=X'7827204f52202731273d2731'") || strings.Count(statement, "'") != 2 {
		t.Errorf("the key is not in the statement as hex digits alone: %s", statement)
	}
}

// literalText is the text of the string literals in an expression, joined: enough to find a statement.
func literalText(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.BasicLit:
		return e.Value
	case *ast.BinaryExpr:
		return literalText(e.X) + literalText(e.Y)
	case *ast.ParenExpr:
		return literalText(e.X)
	}
	return ""
}
