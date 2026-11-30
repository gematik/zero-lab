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

package fetch

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/gematik/zero-lab/go/tipki"
	"github.com/gematik/zero-lab/go/tipki/bundlefile"
)

// TASK-455: one fetch hands out the bundle it verified, as it was downloaded, with nothing left running.
func TestIDPV007FetchHandsOutTheVerifiedBundle(t *testing.T) {
	pub := newPublisher(t)
	bundle, err := pub.trust(t).fetchOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][]byte{
		"roots": pub.files["/roots.json"], "list": pub.files["/list.xml"],
		"signature": pub.files["/list.sig"], "status": pub.files["/list.ocsp"],
	} {
		got := map[string][]byte{"roots": bundle.Roots, "list": bundle.TSL, "signature": bundle.TSLSignature, "status": bundle.TSLSignerStatus}[name]
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s is not what was downloaded", name)
		}
	}
	if bundle.AnchorSHA256 != sha256.Sum256(tipki.AnchorNonProd) {
		t.Error("not the reference environment's anchor")
	}
	if !bundle.FetchedAt.Equal(captured) || bundle.FetchedAt.Location() != time.UTC {
		t.Errorf("fetched at %s", bundle.FetchedAt)
	}
}

// TASK-455: a list the HTTPS hash does not name gives no bundle, as it gives no store.
func TestIDPV007FetchGivesNoBundleForAListTheHashDoesNotName(t *testing.T) {
	pub := newPublisher(t)
	pub.set("/list.sha2", []byte(hex.EncodeToString(make([]byte, sha256.Size))))
	if bundle, err := pub.trust(t).fetchOnce(t.Context()); err == nil {
		t.Errorf("a bundle: %+v", bundle.Label)
	}
}

// TASK-455: Fetch takes only a named environment and a client.
func TestIDPV007FetchNeedsAnEnvironmentAndAClient(t *testing.T) {
	if _, err := Fetch(t.Context(), "nowhere", http.DefaultClient); err == nil {
		t.Error("an unknown environment")
	}
	if _, err := Fetch(t.Context(), Reference, nil); err == nil {
		t.Error("no client")
	}
}

// TASK-455: a bundle written from a fetch loads in bundlefile exactly as the same material written by
// ti pki trust export does.
func TestBUNDLE001AFetchedBundleLoadsAsTiWritesIt(t *testing.T) {
	pub := newPublisher(t)
	bundle, err := pub.trust(t).fetchOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	written, err := bundle.Encode()
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	meta := map[string]any{"etag": nil, "last_modified": nil, "fetched_at": captured.Unix(), "max_age_secs": nil, "source": "http"}
	byTi, err := json.Marshal(map[string]any{
		"format_version": 2, "label": "ref " + captured.Format(time.RFC3339), "anchor_sha256": hex.EncodeToString(bundle.AnchorSHA256[:]),
		"roots": b64(bundle.Roots), "roots_meta": meta, "tsl": b64(bundle.TSL), "tsl_meta": meta,
		"tsl_sig": b64(bundle.TSLSignature), "tsl_sig_meta": meta, "tsl_ocsp": b64(bundle.TSLSignerStatus), "tsl_ocsp_meta": meta,
	}, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	ours, theirs := mounted(t, written), mounted(t, byTi)
	if !sameTrust(ours, theirs) || ours.TSL.TSL.SequenceNumber != theirs.TSL.TSL.SequenceNumber || !ours.TSL.TSL.NextUpdate.Equal(theirs.TSL.TSL.NextUpdate) {
		t.Error("the fetched bundle loads to another store than ti's")
	}
}

func mounted(t *testing.T, data []byte) *tipki.TrustStore {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	anchor, signerAnchors, err := anchorsFor(Reference)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := bundlefile.New(t.Context(), bundlefile.Config{
		Path: path, Anchor: anchor, SignerAnchors: signerAnchors,
		Checker: answering(tipki.RevocationGood), Clock: func() time.Time { return captured },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(trust.Close)
	store, err := trust.Current()
	if err != nil {
		t.Fatal(err)
	}
	return store
}
