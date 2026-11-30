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

package tipki

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// writtenBundles are the bundles whose encoding spec/pki-path/testdata/bundle-go.json holds, for ti-pki to read.
func writtenBundles() map[string]*Bundle {
	at := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	return map[string]*Bundle{
		"with the signer's status": {
			Label: "ref " + at.Format(time.RFC3339), AnchorSHA256: sha256.Sum256(AnchorNonProd),
			Roots: []byte(`{"roots":[]}`), TSL: []byte(`<?xml version="1.0" encoding="UTF-8"?><TrustServiceStatusList/>`),
			TSLSignature: []byte{0x30, 0x82, 0x01, 0x00}, TSLSignerStatus: []byte{0x30, 0x03, 0x0a, 0x01, 0x00},
			FetchedAt: at,
		},
		"without the signer's status": {
			Label: "prod", AnchorSHA256: sha256.Sum256(AnchorProd),
			Roots: []byte("r"), TSL: []byte("t"), TSLSignature: []byte("s"), FetchedAt: at.Add(time.Hour),
		},
		"a label with quotes and umlauts": {
			Label: `"Prüfung" <ref>`, AnchorSHA256: sha256.Sum256(AnchorNonProd),
			Roots: []byte("r"), TSL: []byte("t"), TSLSignature: []byte("s"), FetchedAt: at,
		},
	}
}

// BUNDLE-001: a bundle tipki writes reads back as it was.
func TestBUNDLE001ABundleWrittenReadsBackAsItWas(t *testing.T) {
	for name, bundle := range writtenBundles() {
		t.Run(name, func(t *testing.T) {
			encoded, err := bundle.Encode()
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParseBundle(encoded)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, bundle) {
				t.Errorf("read back %+v\nwritten   %+v", got, bundle)
			}
		})
	}
}

// BUNDLE-001: the fetch time is written in whole seconds, and the age counts from it.
func TestBUNDLE001TheFetchTimeIsWrittenInWholeSeconds(t *testing.T) {
	bundle := writtenBundles()["without the signer's status"]
	bundle.FetchedAt = bundle.FetchedAt.Add(900 * time.Millisecond)
	encoded, err := bundle.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseBundle(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if want := bundle.FetchedAt.Truncate(time.Second); !got.FetchedAt.Equal(want) {
		t.Errorf("fetched at %s, want %s", got.FetchedAt, want)
	}
}

// BUNDLE-001: what a reader refuses is not written.
func TestBUNDLE001ABundleThatCannotBeReadIsNotWritten(t *testing.T) {
	for name, change := range map[string]func(*Bundle){
		"no roots":     func(b *Bundle) { b.Roots = nil },
		"no list":      func(b *Bundle) { b.TSL = nil },
		"no signature": func(b *Bundle) { b.TSLSignature = nil },
		"no time":      func(b *Bundle) { b.FetchedAt = time.Time{} },
		"before 1970":  func(b *Bundle) { b.FetchedAt = time.Unix(-1, 0) },
	} {
		t.Run(name, func(t *testing.T) {
			bundle := writtenBundles()["with the signer's status"]
			change(bundle)
			if encoded, err := bundle.Encode(); err == nil {
				t.Errorf("written: %s", encoded)
			}
		})
	}
}

// BUNDLE-001: bundle-go.json is what tipki writes, in the shape of bundle.json, and ti-pki's path_corpus reads every
// entry to the same values. TIPKI_BLESS=1 writes it again after a deliberate change.
func TestBUNDLE001TiPkiReadsWhatTipkiWrites(t *testing.T) {
	type vector struct {
		Name      string  `json:"name"`
		JSON      string  `json:"json"`
		Accept    bool    `json:"accept"`
		Roots     string  `json:"roots"`
		TSL       string  `json:"tsl"`
		Signature string  `json:"signature"`
		Status    *string `json:"status"`
		FetchedAt int64   `json:"fetched_at"`
		Anchor    string  `json:"anchor"`
	}
	b64 := base64.StdEncoding.EncodeToString
	bundles := writtenBundles()
	names := make([]string, 0, len(bundles))
	for name := range bundles {
		names = append(names, name)
	}
	slices.Sort(names)
	vectors := make([]vector, 0, len(names))
	for _, name := range names {
		bundle := bundles[name]
		encoded, err := bundle.Encode()
		if err != nil {
			t.Fatal(err)
		}
		v := vector{
			Name: name, JSON: string(encoded), Accept: true, Roots: b64(bundle.Roots), TSL: b64(bundle.TSL),
			Signature: b64(bundle.TSLSignature), FetchedAt: bundle.FetchedAt.Unix(), Anchor: hex.EncodeToString(bundle.AnchorSHA256[:]),
		}
		if bundle.TSLSignerStatus != nil {
			status := b64(bundle.TSLSignerStatus)
			v.Status = &status
		}
		vectors = append(vectors, v)
	}
	written, err := json.Marshal(vectors, json.Deterministic(true), jsontext.WithIndent(" "))
	if err != nil {
		t.Fatal(err)
	}
	written = append(written, '\n')
	path := pathCorpusDir + "bundle-go.json"
	if os.Getenv("TIPKI_BLESS") != "" {
		if err := os.WriteFile(path, written, 0o644); err != nil { //nolint:gosec // a corpus in the repository, read by everyone
			t.Fatal(err)
		}
		return
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("TIPKI_BLESS=1 writes the corpus: %v", err)
	}
	if !bytes.Equal(stored, written) {
		t.Error("bundle-go.json differs from what tipki writes: TIPKI_BLESS=1 after a deliberate change")
	}
	if strings.Contains(string(stored), `"accept":false`) {
		t.Error("every bundle tipki writes is one it accepts")
	}
}
