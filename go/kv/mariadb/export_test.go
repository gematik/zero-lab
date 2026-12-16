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

package mariadb

import (
	"context"
	"database/sql"
	"time"

	"github.com/gematik/zero-lab/go/kv"
	"github.com/gematik/zero-lab/go/kv/schema"
)

// Step is a schema step for tests that need steps of their own: a contract step, a release ahead.
type Step = step

func NewStep(version int, name string, contract bool, sql string) Step {
	return step{schema.Step{Version: version, Name: name, Contract: contract}, sql}
}

// ReleasedSteps are the steps of this release.
func ReleasedSteps() []Step { return steps }

// The statements that list keys under a prefix with a successor, for their plans, on each table, and those of
// the empty prefix.
var (
	KeysSQL             = forTable(keysSQL(underPrefix), "kv")
	MarkedOtherSQL      = forTable(markedOtherSQL(underPrefix), "kv")
	CacheKeysSQL        = forTable(keysSQL(underPrefix), "kv_cache")
	CacheMarkedOtherSQL = forTable(markedOtherSQL(underPrefix), "kv_cache")
	AllKeysSQL          = forTable(keysSQL(fromPrefix), "kv")
	CacheAllKeysSQL     = forTable(keysSQL(fromPrefix), "kv_cache")
)

// Successor is the first byte string after every one that starts with the prefix, if there is one.
func Successor(prefix string) ([]byte, bool) { return successor(prefix) }

func LockingRead(key string) string { return lockingRead(key) }

// StepSQL is the statement of a step.
func StepSQL(s Step) string { return s.sql }

func MigrateSteps(ctx context.Context, db *sql.DB, steps []Step, opts ...MigrateOption) (int, error) {
	var o migrateOptions
	for _, opt := range opts {
		opt(&o)
	}
	return migrate(ctx, db, steps, o)
}

func OpenSteps(ctx context.Context, dsn, user, password string, steps []Step, opts ...Option) (kv.Store, error) {
	return open(ctx, dsn, user, password, steps, opts...)
}

// Config is what a DSN and the credentials beside it become: the address, the database, the user and the
// password the driver logs in with, whether TLS is on, and the session parameters.
func Config(dsn, user, password string, opts ...Option) (addr, database, asUser, withPassword string, tlsOn bool, params map[string]string, err error) {
	s := &store{}
	for _, opt := range opts {
		opt(s)
	}
	cfg, err := s.config(dsn, user, password)
	if err != nil {
		return "", "", "", "", false, nil, err
	}
	return cfg.Addr, cfg.DBName, cfg.User, cfg.Passwd, cfg.TLS != nil, cfg.Params, nil
}

// ServerName is the name a DSN's certificate is verified for.
func ServerName(dsn string, opts ...Option) (string, error) {
	s := &store{}
	for _, opt := range opts {
		opt(s)
	}
	cfg, err := s.config(dsn, "kv", "")
	if err != nil || cfg.TLS == nil {
		return "", err
	}
	return cfg.TLS.ServerName, nil
}

// SetCleanupBatch sets how many records a statement of Cleanup deletes and returns what to call to set it
// back.
func SetCleanupBatch(n int) (restore func()) {
	old := cleanupBatch
	cleanupBatch = n
	return func() { cleanupBatch = old }
}

// SetFirstLookTimeout sets how long Follow waits for its first look.
func SetFirstLookTimeout(d time.Duration) (restore func()) {
	old := firstLookTimeout
	firstLookTimeout = d
	return func() { firstLookTimeout = old }
}
