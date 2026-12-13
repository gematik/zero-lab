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

package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/gematik/zero-lab/go/kv/postgres"
)

// The variables of the connection to the database (servers.md rule 29, naming-and-config.md), beside
// PEP_DATABASE_URL.
const (
	databaseUserEnv         = "PEP_DATABASE_USER"
	databasePasswordPathEnv = "PEP_DATABASE_PASSWORD_PATH" //nolint:gosec // the name of the variable, not a password
	databasePlaintextEnv    = "PEP_DATABASE_PLAINTEXT_ACCEPTED"
	databaseCAPathEnv       = "PEP_DATABASE_TLS_CA_PATH"
	databaseMigrateEnv      = "PEP_DATABASE_MIGRATE"
	databaseNoStandbyEnv    = "PEP_DATABASE_NO_SYNC_STANDBY_ACCEPTED"
)

// database is where the store and the revocation bus are and how they are reached.
type database struct {
	address, user, password string
	// transport is how the connection is protected: TLS under the system's roots when it is empty.
	transport []postgres.Option
	// migrate lets the server apply the schema's expand steps itself at start (PEP_DATABASE_MIGRATE).
	migrate bool
	// noSyncStandby is the operator's acceptance of a database without a synchronous standby
	// (PEP_DATABASE_NO_SYNC_STANDBY_ACCEPTED).
	noSyncStandby bool
}

// storeOptions are the options the store is opened with.
func (d database) storeOptions() []postgres.Option {
	opts := slices.Clone(d.transport)
	if d.migrate {
		opts = append(opts, postgres.WithMigrate())
	}
	if d.noSyncStandby {
		opts = append(opts, postgres.WithNoSyncStandbyAccepted())
	}
	return opts
}

// databaseOfEnv reads the peer from PEP_DATABASE_URL, the address alone, its user from PEP_DATABASE_USER and
// its password from the file PEP_DATABASE_PASSWORD_PATH names (kv/docs/hosts.md: a password is no variable),
// and how the connection is protected from the variables beside them. The connection is
// TLS with the server's certificate verified: under the system's roots, or under the CA bundle of
// PEP_DATABASE_TLS_CA_PATH. Plaintext is the operator's acceptance, PEP_DATABASE_PLAINTEXT_ACCEPTED=true, as
// for the listener; the URL itself says nothing of it, and one that names sslmode is refused by the store.
// PEP_DATABASE_MIGRATE=true lets the server apply the schema itself (servers.md rule 22: off unless set).
// PEP_DATABASE_NO_SYNC_STANDBY_ACCEPTED=true accepts a database without a synchronous standby (rule 13).
func databaseOfEnv(getenv func(string) string) (database, error) {
	dsn, err := databaseURL(getenv)
	if err != nil || dsn == "" {
		return database{}, err
	}
	if path := getenv(databasePasswordPathEnv); path != "" {
		if err := checkSecretPath(path); err != nil {
			return database{}, fmt.Errorf("%s: %w", databasePasswordPathEnv, err)
		}
	}
	return databaseOf(dsn, getenv, readOperatorFile)
}

// databaseOf is databaseOfEnv for an address already read.
func databaseOf(address string, getenv func(string) string, readFile func(string) ([]byte, error)) (database, error) {
	if parsed, err := url.Parse(address); err != nil || parsed.User != nil {
		// The error of url.Parse would repeat the URL, and with it a password.
		return database{}, fmt.Errorf("%s is the address alone, postgres://host:port/database; the user is %s and the password the file of %s",
			databaseURLEnv, databaseUserEnv, databasePasswordPathEnv)
	}
	user, passwordPath := getenv(databaseUserEnv), getenv(databasePasswordPathEnv)
	if user == "" || passwordPath == "" {
		return database{}, fmt.Errorf("%s needs %s and %s", databaseURLEnv, databaseUserEnv, databasePasswordPathEnv)
	}
	password, err := readFile(passwordPath)
	if err != nil {
		return database{}, fmt.Errorf("%s: %w", databasePasswordPathEnv, err)
	}
	// A file written by an editor or echo ends with a newline that is no part of the password.
	db := database{address: address, user: user, password: strings.TrimRight(string(password), "\r\n")}
	clear(password)
	if db.password == "" {
		return database{}, fmt.Errorf("%s: the file is empty", databasePasswordPathEnv)
	}
	switch getenv(databaseMigrateEnv) {
	case "":
	case "true":
		db.migrate = true
	default:
		return database{}, fmt.Errorf("%s: true, or not set", databaseMigrateEnv)
	}
	switch getenv(databaseNoStandbyEnv) {
	case "":
	case "true":
		db.noSyncStandby = true
	default:
		return database{}, fmt.Errorf("%s: true, or not set", databaseNoStandbyEnv)
	}
	accepted, caPath := getenv(databasePlaintextEnv), getenv(databaseCAPathEnv)
	switch {
	case accepted != "" && accepted != "true":
		return database{}, fmt.Errorf("%s: true, or not set", databasePlaintextEnv)
	case accepted == "true" && caPath != "":
		return database{}, fmt.Errorf("%s accepts plaintext and %s names a CA for TLS: unset one", databasePlaintextEnv, databaseCAPathEnv)
	case accepted == "true":
		db.transport = []postgres.Option{postgres.WithPlaintextAccepted()}
	case caPath != "":
		pem, err := readFile(caPath)
		if err != nil {
			return database{}, fmt.Errorf("%s: %w", databaseCAPathEnv, err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return database{}, errors.New(databaseCAPathEnv + ": the file holds no certificate")
		}
		db.transport = []postgres.Option{postgres.WithTLS(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})}
	}
	return db, nil
}

// readOperatorFile reads a file the operator's configuration names.
func readOperatorFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}
