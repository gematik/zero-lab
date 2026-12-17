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

package proxy

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// testdata/legacy_session.json was made by the code of commit a11372a, the last one built on the previous JOSE
// library, from its minting path for snapshots.
type legacySession struct {
	SnapshotKey string         `json:"snapshot_key_b64"`
	Snapshot    string         `json:"snapshot"`
	SID         string         `json:"sid"`
	Identity    map[string]any `json:"identity"`
}

func readLegacySession(t *testing.T) legacySession {
	t.Helper()
	raw, err := os.ReadFile("testdata/legacy_session.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture legacySession
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func TestLegacySnapshotFromOldMintStillOpens(t *testing.T) {
	fixture := readLegacySession(t)
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(fixture.SnapshotKey), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := newSnapshotter(path, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	claims, ok := snap.open(fixture.Snapshot)
	if !ok {
		t.Fatal("a snapshot sealed by the old code does not open")
	}
	if claims.SID != fixture.SID || !reflect.DeepEqual(claims.Identity, fixture.Identity) {
		t.Fatalf("claims = %+v", claims)
	}
}

// RFC 7516 Section 7.1: the compact header of a snapshot is the old one, so a verifier not yet upgraded opens it.
func TestSnapshotHeaderIsTheOldOne(t *testing.T) {
	fixture := readLegacySession(t)
	snap, err := newSnapshotter(writeKeyFile(t, "key"), "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	minted, err := snap.mint("s", map[string]any{"sub": "u"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Split(minted, ".")[0], strings.Split(fixture.Snapshot, ".")[0]; got != want {
		t.Fatalf("header = %q, want %q", got, want)
	}
}
