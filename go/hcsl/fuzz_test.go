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

package hcsl

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

// FuzzParse asserts of every input that Parse takes: it is written back as
// the bytes it was read from, its entries are sorted between the two bounds,
// the bounds are not on it, and no method panics on it.
func FuzzParse(f *testing.F) {
	k := key(f)
	f.Add(signed(f, k, 100, 12, "a", "b").Bytes())
	f.Add(signed(f, k, 1, 1).Bytes())
	f.Add(signed(f, k, 1<<63, 32, "a").Bytes())
	f.Add([]byte("hnl1"))
	f.Add([]byte("hpl1"))
	f.Fuzz(func(t *testing.T, data []byte) {
		read, err := Parse(data)
		if err != nil {
			if read != nil {
				t.Fatal("a list is made of what is refused")
			}
			return
		}
		if !bytes.Equal(read.Bytes(), data) {
			t.Fatal("a list that was read is written differently")
		}
		if read.bounded() != nil || read.Len() < 0 || read.Length < 1 || read.Length > MostLength {
			t.Fatal("a list was read that is none")
		}
		var lowest, highest [sha256.Size]byte
		for i := range highest {
			highest[i] = 0xff
		}
		if read.Contains(lowest) || read.Contains(highest) {
			t.Fatal("a bound of the list is on it")
		}
		read.Contains(sha256.Sum256(data))
		_ = read.Verify(&k.PublicKey)
		_ = read.Name()
	})
}

// FuzzApply applies a delta to a list that was read and to one that was
// made here, and asserts of every delta that is taken: it leads to a list
// (sorted, bounded, of the same length and issuer, with the delta's
// signatures) that Parse reads back, and the delta made between the two
// lists leads to the same list.
func FuzzApply(f *testing.F) {
	k := key(f)
	list := signed(f, k, 100, 12, "a", "b")
	delta, err := list.Delta(signed(f, k, 105, 12, "b", "c"))
	if err != nil {
		f.Fatal(err)
	}
	same, err := list.Delta(signed(f, k, 110, 12, "a", "b"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(list.Bytes(), delta)
	f.Add(list.Bytes(), same)
	f.Add([]byte("hnl1"), []byte("d"))
	f.Add(list.Bytes(), []byte("dhnl1"))
	f.Fuzz(func(t *testing.T, data, delta []byte) {
		sources := []*List{list}
		if read, err := Parse(data); err == nil {
			sources = append(sources, read)
		}
		for _, source := range sources {
			made, err := source.Apply(delta)
			if err != nil {
				if made != nil {
					t.Fatal("a list is made of a delta that is refused")
				}
				continue
			}
			if made.bounded() != nil || made.Length != source.Length || made.AKI != source.AKI {
				t.Fatal("a delta led to a list that is none")
			}
			if !bytes.Equal(made.trailer[:], delta[len(delta)-trailerLen:]) {
				t.Fatal("a delta led to a list without its signatures")
			}
			again, err := Parse(made.Bytes())
			if err != nil || !bytes.Equal(again.Bytes(), made.Bytes()) {
				t.Fatalf("the list a delta led to is not read back: %v", err)
			}
			_ = made.Verify(&k.PublicKey)
			between, err := source.Delta(made)
			if err != nil {
				t.Fatalf("no delta to the list a delta led to: %v", err)
			}
			if !bytes.Equal(between, delta) {
				t.Fatal("a delta that is taken is not the delta between the two lists")
			}
		}
	})
}
