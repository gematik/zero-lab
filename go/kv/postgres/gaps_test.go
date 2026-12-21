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
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gematik/zero-lab/go/kv"
	"github.com/gematik/zero-lab/go/kv/postgres"
)

// The tests of this file prove statements of the guide for hosts and of the doc comments that the other
// tests passed without: each of them fails when the code it guards is taken away.

// migrated is a database of its own with the schema of this release.
func migrated(t *testing.T) (dsn string, db *sql.DB) {
	t.Helper()
	dsn = freshDatabase(t)
	db = adminOf(t, dsn)
	if _, err := postgres.Migrate(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	return dsn, db
}

// Server rule 17, and the guide for hosts: the DSN is the address and nothing else. A parameter that
// sets something of the session, or names another host than the one of the address, is not part of an
// address: with synchronous_commit=off in it, the writes of the durable class would no longer wait for
// the flush.
func TestConfig_Rule17ADSNThatSetsTheSessionOrNamesAnotherHostIsRefused(t *testing.T) {
	for _, parameter := range []string{
		"synchronous_commit=off",
		"search_path=elsewhere",
		"default_transaction_read_only=on",
		"options=-c%20synchronous_commit%3Doff",
		"host=another.example",
		"port=6432",
		"no_such_parameter=1",
	} {
		if _, _, _, _, err := postgres.Config("postgres://db.example:5432/kv?"+parameter, "kv", ""); err == nil {
			t.Errorf("a DSN with %s is taken", parameter)
		}
	}
}

// Server rule 11: a write of the durable class waits for the flush, by every way of writing; a write of the
// ephemeral class waits by none. The database is asked: a trigger on each table notes the setting each
// statement that changes it runs under.
func TestPostgres_Rule11EveryWriteOfTheDurableClassWaitsForTheFlushAndNoneOfTheEphemeral(t *testing.T) {
	ctx := context.Background()
	dsn, db := migrated(t)
	if _, err := db.Exec(`
		CREATE TABLE commit_seen (tbl text, op text, setting text);
		CREATE FUNCTION note_commit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			INSERT INTO commit_seen VALUES (TG_TABLE_NAME, TG_OP, current_setting('synchronous_commit'));
			RETURN NULL;
		END $$;
		CREATE TRIGGER note_commit AFTER INSERT OR UPDATE OR DELETE ON kv FOR EACH STATEMENT EXECUTE FUNCTION note_commit();
		CREATE TRIGGER note_commit AFTER INSERT OR UPDATE OR DELETE ON kv_cache FOR EACH STATEMENT EXECUTE FUNCTION note_commit();
	`); err != nil {
		t.Fatal(err)
	}
	for table, class := range map[string]struct {
		opts []postgres.Option
		want string
	}{
		"kv":       {nil, "on"},
		"kv_cache": {[]postgres.Option{postgres.WithEphemeral()}, "off"},
	} {
		s, err := openKV(ctx, dsn, class.opts...)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		writes := map[string]func() error{
			"Set": func() error { return s.Set(ctx, "set", []byte("v"), time.Minute) },
			"SetIfAbsent": func() error {
				_, err := s.SetIfAbsent(ctx, "set-if-absent", []byte("v"), time.Minute)
				return err
			},
			"SetMany": func() error { return s.SetMany(ctx, kv.Entry{Key: "many", Value: []byte("v")}) },
			"Swap": func() error {
				_, err := s.(kv.Swapper).Swap(ctx, "set", []byte("v"), []byte("w"), time.Minute)
				return err
			},
			"Take": func() error {
				_, _, err := s.Take(ctx, "set-if-absent")
				return err
			},
			"Delete": func() error { return s.Delete(ctx, "many") },
		}
		for _, way := range []string{"Set", "SetIfAbsent", "SetMany", "Swap", "Take", "Delete"} {
			if _, err := db.Exec(`DELETE FROM commit_seen`); err != nil {
				t.Fatal(err)
			}
			if err := writes[way](); err != nil {
				t.Fatalf("%s: %v", way, err)
			}
			var statements, other int
			if err := db.QueryRow(`SELECT count(*), count(*) FILTER (WHERE setting <> $2) FROM commit_seen WHERE tbl = $1`,
				table, class.want).Scan(&statements, &other); err != nil {
				t.Fatal(err)
			}
			if statements == 0 || other != 0 {
				t.Errorf("%s on %s: %d statements changed the table, %d of them not with synchronous_commit %s", way, table, statements, other, class.want)
			}
		}
	}
}

// Server rule 11, and the guide for hosts: the DSN is the address and nothing else, so an address that
// sets synchronous_commit cannot take the flush from the writes of the durable class. The store is either
// refused or writes durably as without the parameter.
func TestPostgres_Rule11AnAddressCannotTakeTheFlushFromTheDurableClass(t *testing.T) {
	ctx := context.Background()
	dsn, _ := migrated(t)
	address, user, password, opts, err := apart(dsn, nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	query := u.Query()
	query.Set("synchronous_commit", "off")
	u.RawQuery = query.Encode()
	s, err := postgres.Open(ctx, u.String(), user, password, opts...)
	if err != nil {
		return
	}
	defer s.Close()
	if got, err := postgres.CommitOfWrites(ctx, s); err != nil || got != "on" {
		t.Errorf("a write of the durable class runs with synchronous_commit %q, set by the address: %v", got, err)
	}
}

// Server rule 11: what the driver reads from the environment of the process, or from a service file the
// environment names, sets nothing of a session.
func TestConfig_Rule11TheEnvironmentSetsNothingOfTheSession(t *testing.T) {
	service := filepath.Join(t.TempDir(), "pg_service.conf")
	if err := os.WriteFile(service, []byte("[kv]\nsynchronous_commit=off\nsearch_path=elsewhere\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, environment := range map[string]map[string]string{
		"PGOPTIONS":      {"PGOPTIONS": "-c synchronous_commit=off"},
		"PGTZ":           {"PGTZ": "Asia/Tokyo"},
		"PGAPPNAME":      {"PGAPPNAME": "another"},
		"a service file": {"PGSERVICEFILE": service, "PGSERVICE": "kv"},
	} {
		t.Run(name, func(t *testing.T) {
			for key, value := range environment {
				t.Setenv(key, value)
			}
			set, err := postgres.SessionParameters("postgres://db.example:5432/kv")
			if err != nil || len(set) != 0 {
				t.Errorf("the session is set by the environment: %v, err %v", set, err)
			}
		})
	}
}

// Server rule 11: PGOPTIONS in the environment does not take the flush from the writes of the durable class.
func TestPostgres_Rule11TheEnvironmentCannotTakeTheFlushFromTheDurableClass(t *testing.T) {
	ctx := context.Background()
	dsn, _ := migrated(t)
	t.Setenv("PGOPTIONS", "-c synchronous_commit=off")
	s, err := openKV(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got, err := postgres.CommitOfWrites(ctx, s); err != nil || got != "on" {
		t.Errorf("a write of the durable class runs with synchronous_commit %q, set by the environment: %v", got, err)
	}
}

// Server rules 11 and 17: a database whose own setting lets a commit return before it is flushed, here or on
// a synchronous standby, is refused for the durable class and not for the ephemeral one, which waits for
// neither. A stricter setting than the default stays in force.
func TestOpen_Rule11RefusesADatabaseThatDoesNotWaitForTheFlush(t *testing.T) {
	ctx := context.Background()
	dsn, db := migrated(t)
	var database string
	if err := db.QueryRow(`SELECT current_database()`).Scan(&database); err != nil {
		t.Fatal(err)
	}
	for setting, taken := range map[string]bool{
		"off": false, "local": false, "remote_write": false, "on": true, "remote_apply": true,
	} {
		t.Run(setting, func(t *testing.T) {
			if _, err := db.Exec(`ALTER DATABASE ` + database + ` SET synchronous_commit = ` + setting); err != nil {
				t.Fatal(err)
			}
			ephemeral, err := openKV(ctx, dsn, postgres.WithEphemeral())
			if err != nil {
				t.Fatalf("the ephemeral class is refused: %v", err)
			}
			_ = ephemeral.Close()
			s, err := openKV(ctx, dsn)
			if !taken {
				if err == nil {
					_ = s.Close()
					t.Fatal("the durable class opens")
				}
				if !strings.Contains(err.Error(), "synchronous_commit is "+setting) {
					t.Errorf("the error does not name the setting: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if got, err := postgres.CommitOfWrites(ctx, s); err != nil || got != setting {
				t.Errorf("a write runs with synchronous_commit %q, err %v", got, err)
			}
		})
	}
}

// Server rules 13 and 17: a database that confirms a write alone is refused for the durable class unless the
// operator accepts it; the ephemeral class does not ask.
func TestOpen_Rule13RefusesADatabaseWithoutASynchronousStandbyUnlessAccepted(t *testing.T) {
	ctx := context.Background()
	dsn, _ := migrated(t)
	address, user, password, err := postgres.SplitURL(strings.TrimSuffix(dsn, "?sslmode=disable"))
	if err != nil {
		t.Fatal(err)
	}
	if s, err := postgres.Open(ctx, address, user, password, postgres.WithPlaintextAccepted()); !errors.Is(err, postgres.ErrNoSyncStandby) {
		if err == nil {
			_ = s.Close()
		}
		t.Fatalf("without the acceptance: %v", err)
	}
	for name, option := range map[string]postgres.Option{
		"accepted": postgres.WithNoSyncStandbyAccepted(), "ephemeral": postgres.WithEphemeral(),
	} {
		s, err := postgres.Open(ctx, address, user, password, postgres.WithPlaintextAccepted(), option)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		_ = s.Close()
	}
}

// A backlog of expired records is deleted in statements of at most a batch each, so that no statement
// holds the locks of all of it: the database is asked how many rows each deleting statement removed.
func TestPostgres_Task430NoStatementOfCleanupDeletesMoreThanABatch(t *testing.T) {
	ctx := context.Background()
	dsn, db := migrated(t)
	if _, err := db.Exec(`
		CREATE TABLE deleted_at_once (n integer);
		CREATE FUNCTION note_deleted() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			INSERT INTO deleted_at_once SELECT count(*) FROM gone;
			RETURN NULL;
		END $$;
		CREATE TRIGGER note_deleted AFTER DELETE ON kv REFERENCING OLD TABLE AS gone FOR EACH STATEMENT EXECUTE FUNCTION note_deleted();
	`); err != nil {
		t.Fatal(err)
	}
	defer postgres.SetCleanupBatch(10)()
	expire(t, db, "gone:", 95)
	s, err := openKV(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if removed, err := s.Cleanup(ctx); err != nil || removed != 95 {
		t.Fatalf("removed %d, err %v", removed, err)
	}
	var statements, most, sum int
	if err := db.QueryRow(`SELECT count(*), max(n), sum(n) FROM deleted_at_once WHERE n > 0`).Scan(&statements, &most, &sum); err != nil {
		t.Fatal(err)
	}
	if most > 10 || sum != 95 || statements != 10 {
		t.Errorf("%d statements deleted %d records, the largest %d at once: a batch is 10", statements, sum, most)
	}
}
