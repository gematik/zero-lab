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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"slices"
	"strconv"
	"testing"
)

var (
	aki = [20]byte{1, 2, 3}
	ski = [20]byte{9, 8, 7}
)

func key(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func hashes(names ...string) [][sha256.Size]byte {
	var all [][sha256.Size]byte
	for _, name := range names {
		all = append(all, sha256.Sum256([]byte(name)))
	}
	return all
}

func signed(t testing.TB, k *ecdsa.PrivateKey, time uint64, length int, names ...string) *List {
	t.Helper()
	l, err := New(time, aki, ski, length, hashes(names...))
	if err != nil {
		t.Fatal(err)
	}
	if l, err = l.Sign(k); err != nil {
		t.Fatal(err)
	}
	return l
}

func rootOf(t testing.TB, l *List) []byte {
	t.Helper()
	n, ok := l.count()
	if !ok {
		t.Fatal("no list")
	}
	return l.root(n)
}

func TestA_28695_AListIsHeaderBodyAndTwoSignatures(t *testing.T) {
	l := signed(t, key(t), 1_800_000_000, 12, "a", "b", "c")
	data := l.Bytes()
	if want := 53 + 8 + 5*12 + 64 + 64; len(data) != want {
		t.Fatalf("a list of three hashes of 12 bytes is %d bytes, want %d", len(data), want)
	}
	// A_28696: magic, time, AKI, SKI, length.
	if string(data[:4]) != "hnl1" || binary.BigEndian.Uint64(data[4:]) != 1_800_000_000 ||
		!bytes.Equal(data[12:32], aki[:]) || !bytes.Equal(data[32:52], ski[:]) || data[52] != 12 {
		t.Fatalf("header % x", data[:53])
	}
	// A_28714: the count, then the entries sorted, between the lowest and
	// the highest value.
	if binary.BigEndian.Uint64(data[53:]) != 5 {
		t.Fatalf("count %d", binary.BigEndian.Uint64(data[53:]))
	}
	body := data[61 : 61+5*12]
	if !bytes.Equal(body[:12], make([]byte, 12)) || !bytes.Equal(body[48:], bytes.Repeat([]byte{0xff}, 12)) {
		t.Fatal("the list is not bounded by the lowest and the highest value")
	}
	for i := 12; i < len(body); i += 12 {
		if bytes.Compare(body[i-12:i], body[i:i+12]) >= 0 {
			t.Fatal("the entries are not sorted")
		}
	}
	if l.Name() != "hnl-1800000000-0102030000000000000000000000000000000000" {
		t.Fatalf("name %s", l.Name())
	}
}

func TestA_23191_AListIsNamedByItsTimeAndItsIssuerInLowercaseHex(t *testing.T) {
	issuer := [20]byte{0xAB, 0xCD, 0xEF, 19: 0x0F}
	if got, want := Name(0, issuer), "hnl-0-abcdef000000000000000000000000000000000f"; got != want {
		t.Errorf("name %s, want %s", got, want)
	}
	if got, want := Name(1<<64-1, issuer), "hnl-18446744073709551615-abcdef000000000000000000000000000000000f"; got != want {
		t.Errorf("name %s, want %s", got, want)
	}
	l, err := New(1_800_000_600, issuer, ski, 12, nil)
	if err != nil {
		t.Fatal(err)
	}
	if l.Name() != Name(1_800_000_600, issuer) {
		t.Errorf("a list is named %s", l.Name())
	}
}

func TestA_28714_AHashIsOnTheListOrNot(t *testing.T) {
	l := signed(t, key(t), 1, 12, "a", "b", "b")
	if l.Len() != 2 {
		t.Fatalf("%d entries, want 2: a double is one entry", l.Len())
	}
	for name, want := range map[string]bool{"a": true, "b": true, "c": false} {
		if got := l.Contains(sha256.Sum256([]byte(name))); got != want {
			t.Errorf("%s on the list: %v, want %v", name, got, want)
		}
	}
	var lowest, highest [sha256.Size]byte
	for i := range highest {
		highest[i] = 0xff
	}
	if l.Contains(lowest) || l.Contains(highest) {
		t.Error("the values that bound the list are taken for entries")
	}
	if empty := signed(t, key(t), 1, 12); empty.Len() != 0 || empty.Contains(sha256.Sum256([]byte("a"))) {
		t.Error("an empty list has an entry")
	}
}

// A hash that is a bound of the list, cut to its length, is one entry with
// the bound and is not on the list: New and Parse agree on it.
func TestA_28714_AHashThatIsABoundIsNotASecondEntry(t *testing.T) {
	var lowest, highest [sha256.Size]byte
	for i := range highest {
		highest[i] = 0xff
	}
	l, err := New(1, aki, ski, 4, [][sha256.Size]byte{lowest, highest, sha256.Sum256([]byte("a"))})
	if err != nil {
		t.Fatal(err)
	}
	if l.Len() != 1 || l.Contains(lowest) || l.Contains(highest) {
		t.Fatalf("%d entries, the bounds among them", l.Len())
	}
	if l, err = l.Sign(key(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(l.Bytes()); err != nil {
		t.Fatalf("the list is not read back: %v", err)
	}
}

func TestA_28722_BothSignaturesAreOfTheKey(t *testing.T) {
	k := key(t)
	l := signed(t, k, 1, 12, "a", "b", "c")
	read, err := Parse(l.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := read.Verify(&k.PublicKey); err != nil {
		t.Fatalf("a list read back: %v", err)
	}
	if err := read.Verify(&key(t).PublicKey); !errors.Is(err, ErrSignature) {
		t.Errorf("another key: %v", err)
	}
	data := l.Bytes()
	for name, at := range map[string]int{
		"the time": 11, "the AKI": 12, "the SKI": 32, "an entry": 61 + 12,
		"the first signature": len(data) - 128, "the second signature": len(data) - 1,
	} {
		changed := bytes.Clone(data)
		changed[at] ^= 1
		read, err := Parse(changed)
		if err == nil {
			err = read.Verify(&k.PublicKey)
		}
		if err == nil {
			t.Errorf("a list with %s changed is taken", name)
		}
	}
	// The second signature is over the header and the root alone
	// (A_28723): a list with the first signature of another list fails.
	other := signed(t, k, 1, 12, "a", "b", "d").Bytes()
	mixed := append(bytes.Clone(data[:len(data)-128]), other[len(other)-128:]...)
	if read, err := Parse(mixed); err != nil || read.Verify(&k.PublicKey) == nil {
		t.Error("signatures of another list are taken")
	}
	// Each signature alone is held: a list with one of its own and one of
	// another list fails, whichever of the two it is.
	for name, from := range map[string]int{"the first": len(data) - 128, "the second": len(data) - 64} {
		half := bytes.Clone(data)
		copy(half[from:from+64], other[len(other)-len(data)+from:])
		if read, err := Parse(half); err != nil || !errors.Is(read.Verify(&k.PublicKey), ErrSignature) {
			t.Errorf("a list with %s signature of another list is taken", name)
		}
	}
}

// The signatures are checked here without the package's own digests: r and
// s as 32 bytes each (TR-03111 5.2.1), the first over header and body, the
// second over header and root, both with SHA-256.
func TestA_28717_TheSignaturesArePlainOverHeaderAndBodyAndOverHeaderAndRoot(t *testing.T) {
	k := key(t)
	data := signed(t, k, 1_800_000_000, 12, "a").Bytes()
	header, body, trailer := data[:53], data[53:len(data)-128], data[len(data)-128:]
	if len(body) != 8+3*12 {
		t.Fatalf("a body of %d bytes", len(body))
	}
	e := body[8:]
	first, second := sha256.Sum256(e[:24]), sha256.Sum256(e[12:])
	root := sha256.Sum256(append(first[:], second[:]...))
	for i, message := range [][]byte{
		append(bytes.Clone(header), body...),
		append(bytes.Clone(header), root[:]...),
	} {
		digest := sha256.Sum256(message)
		sig := trailer[i*64 : (i+1)*64]
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(&k.PublicKey, digest[:], r, s) {
			t.Errorf("signature %d is not r and s over what gemF_HCSL has it over", i+1)
		}
	}
}

type fakeSigner struct {
	public    crypto.PublicKey
	signature []byte
	err       error
}

func (s fakeSigner) Public() crypto.PublicKey { return s.public }

func (s fakeSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return s.signature, s.err
}

func TestA_28717_OnlyAnECDSASignatureOnP256SignsAList(t *testing.T) {
	l, err := New(1, aki, ski, 12, hashes("a"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := key(t)
	failed := errors.New("the HSM is away")
	// r of 33 bytes, s of 1: what a key on a longer curve returns.
	long := append([]byte{0x30, 0x26, 0x02, 0x21, 0x01}, append(make([]byte, 32), 0x02, 0x01, 0x01)...)
	for name, s := range map[string]crypto.Signer{
		"no key":                    nil,
		"a key on P-384":            other,
		"a key that is no ECDSA":    fakeSigner{public: "a key"},
		"a public key that is nil":  fakeSigner{public: (*ecdsa.PublicKey)(nil)},
		"a signer that fails":       fakeSigner{public: &k.PublicKey, err: failed},
		"a signature that is none":  fakeSigner{public: &k.PublicKey, signature: []byte("signature")},
		"no signature":              fakeSigner{public: &k.PublicKey},
		"bytes after the signature": fakeSigner{public: &k.PublicKey, signature: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00}},
		"r of zero":                 fakeSigner{public: &k.PublicKey, signature: []byte{0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01}},
		"s below zero":              fakeSigner{public: &k.PublicKey, signature: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0xff}},
		"r longer than the curve":   fakeSigner{public: &k.PublicKey, signature: long},
	} {
		if _, err := l.Sign(s); err == nil {
			t.Errorf("%s signs a list", name)
		} else if name == "a signer that fails" && !errors.Is(err, failed) {
			t.Errorf("%s: its reason is lost: %v", name, err)
		}
	}
	list := signed(t, k, 1, 12, "a")
	if err := list.Verify(&other.PublicKey); !errors.Is(err, ErrSignature) {
		t.Errorf("a key on P-384: %v", err)
	}
	if err := list.Verify(nil); !errors.Is(err, ErrSignature) {
		t.Errorf("no key: %v", err)
	}
	if err := l.Verify(&k.PublicKey); !errors.Is(err, ErrSignature) {
		t.Errorf("a list that is not signed: %v", err)
	}
}

func TestA_28723_TheRootIsOverNeighbours(t *testing.T) {
	l := signed(t, key(t), 1, 2)
	// An empty list is its two bounds: one leaf, which is the root.
	want := sha256.Sum256([]byte{0, 0, 0xff, 0xff})
	if got := rootOf(t, l); !bytes.Equal(got, want[:]) {
		t.Fatalf("root of an empty list %x", got)
	}
	// Three leaves: the first two are joined, the third goes up as it is.
	l = signed(t, key(t), 1, 12, "a", "b")
	leaf := func(i int) []byte { h := sha256.Sum256(l.entries[i*12 : (i+2)*12]); return h[:] }
	node := sha256.Sum256(append(leaf(0), leaf(1)...))
	root := sha256.Sum256(append(node[:], leaf(2)...))
	if got := rootOf(t, l); !bytes.Equal(got, root[:]) {
		t.Fatalf("root %x, want %x", got, root)
	}
	// Five leaves: the fifth goes up twice before it has a partner.
	l = signed(t, key(t), 1, 12, "a", "b", "c", "d")
	left := sha256.Sum256(append(leaf(0), leaf(1)...))
	right := sha256.Sum256(append(leaf(2), leaf(3)...))
	four := sha256.Sum256(append(left[:], right[:]...))
	root = sha256.Sum256(append(four[:], leaf(4)...))
	if got := rootOf(t, l); !bytes.Equal(got, root[:]) {
		t.Fatalf("root of five leaves %x, want %x", got, root)
	}
}

func TestA_28947_ADeltaMakesTheNextListOutOfTheOneBefore(t *testing.T) {
	k := key(t)
	source := signed(t, k, 100, 12, "a", "b", "c")
	target := signed(t, k, 105, 12, "b", "c", "d", "e")
	delta, err := source.Delta(target)
	if err != nil {
		t.Fatal(err)
	}
	if want := 206 + 3*12; len(delta) != want || delta[0] != 'd' {
		t.Fatalf("a delta of two added and one removed is %d bytes, want %d", len(delta), want)
	}
	if binary.BigEndian.Uint64(delta[54:]) != 100 || binary.BigEndian.Uint64(delta[62:]) != 2 {
		t.Fatal("source time or number of added entries")
	}
	whole := target.Bytes()
	if !bytes.Equal(delta[1:54], whole[:53]) || !bytes.Equal(delta[len(delta)-128:], whole[len(whole)-128:]) {
		t.Fatal("a delta carries the header and the signatures of its target")
	}
	added, removed := delta[70:70+2*12], delta[70+2*12+8:len(delta)-128]
	if binary.BigEndian.Uint64(delta[70+2*12:]) != 1 || len(removed) != 12 {
		t.Fatal("number of removed entries")
	}
	a, d, e := sha256.Sum256([]byte("a")), sha256.Sum256([]byte("d")), sha256.Sum256([]byte("e"))
	wantAdded := [][]byte{d[:12], e[:12]}
	if bytes.Compare(wantAdded[0], wantAdded[1]) > 0 {
		wantAdded[0], wantAdded[1] = wantAdded[1], wantAdded[0]
	}
	if !bytes.Equal(added, bytes.Join(wantAdded, nil)) || !bytes.Equal(removed, a[:12]) {
		t.Fatalf("added % x, removed % x", added, removed)
	}
	if got, want := DeltaName(100, 105, aki), "d-hnl-100-105-0102030000000000000000000000000000000000"; got != want {
		t.Fatalf("name %s, want %s", got, want)
	}
	made, err := source.Apply(delta)
	if err != nil {
		t.Fatal(err)
	}
	if err := made.Verify(&k.PublicKey); err != nil {
		t.Fatalf("the list a delta leads to: %v", err)
	}
	if !bytes.Equal(made.Bytes(), target.Bytes()) {
		t.Fatal("the list a delta leads to is not the target")
	}

	same := signed(t, k, 110, 12, "b", "c", "d", "e")
	if delta, _ = target.Delta(same); len(delta) != 206 {
		t.Fatalf("a delta between lists of the same entries is %d bytes, want 206", len(delta))
	}
	if made, err = target.Apply(delta); err != nil || made.Verify(&k.PublicKey) != nil || made.Time != 110 {
		t.Fatalf("an empty delta: %v", err)
	}
}

func TestA_28947_ADeltaOfAnotherListIsNotApplied(t *testing.T) {
	k := key(t)
	source := signed(t, k, 100, 12, "a", "b")
	target := signed(t, k, 105, 12, "b", "c")
	delta, _ := source.Delta(target)

	other := signed(t, k, 95, 12, "a", "b")
	if _, err := other.Apply(delta); !errors.Is(err, ErrSource) {
		t.Errorf("a list of another time: %v", err)
	}
	// A list of the right time and other entries: the delta removes what is
	// not there, or its result is not what was signed.
	for _, names := range [][]string{{"b"}, {"a", "b", "x"}, {"a", "b", "c"}} {
		wrong := signed(t, k, 100, 12, names...)
		made, err := wrong.Apply(delta)
		if err == nil {
			err = made.Verify(&k.PublicKey)
		}
		if err == nil {
			t.Errorf("the delta is applied to a list of %v", names)
		}
	}
	if _, err := signed(t, k, 100, 8, "a", "b").Apply(delta); !errors.Is(err, ErrSource) {
		t.Errorf("a list of another length: %v", err)
	}
	if _, err := source.Delta(signed(t, k, 105, 8, "b")); err == nil {
		t.Error("a delta between lists of different lengths is made")
	}
	issuer, err := New(100, [20]byte{4}, ski, 12, hashes("a", "b"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.Apply(delta); !errors.Is(err, ErrSource) {
		t.Errorf("a list of another issuer: %v", err)
	}
}

func TestA_28947_WhatIsNoDeltaIsRefused(t *testing.T) {
	k := key(t)
	source := signed(t, k, 100, 12, "a", "b")
	delta, err := source.Delta(signed(t, k, 105, 12, "b", "c", "d"))
	if err != nil {
		t.Fatal(err)
	}
	if len(delta) != 206+3*12 {
		t.Fatalf("a delta of %d bytes", len(delta))
	}
	const removedCount = 70 + 2*12
	change := func(f func(d []byte) []byte) []byte { return f(bytes.Clone(delta)) }
	for name, d := range map[string][]byte{
		"nothing":                   nil,
		"a list":                    source.Bytes(),
		"a delta of positive lists": change(func(d []byte) []byte { copy(d[1:], "hpl1"); return d }),
		"a length of 0":             change(func(d []byte) []byte { d[53] = 0; return d }),
		"a length of 33":            change(func(d []byte) []byte { d[53] = 33; return d }),
		"cut short":                 delta[:len(delta)-1],
		"cut below its least":       delta[:205],
		"a byte more":               append(bytes.Clone(delta), 0),
		"more added than there are": change(func(d []byte) []byte { d[69] = 0xff; return d }),
		"added 2^61 entries":        change(func(d []byte) []byte { d[62] = 0x20; return d }),
		"added 2^64-1 entries":      change(func(d []byte) []byte { copy(d[62:], bytes.Repeat([]byte{0xff}, 8)); return d }),
		"removed 2^61 entries":      change(func(d []byte) []byte { d[removedCount] = 0x20; return d }),
		"more removed than there":   change(func(d []byte) []byte { d[removedCount+7]++; return d }),
		"fewer removed than there":  change(func(d []byte) []byte { d[removedCount+7]--; return d }),
		"added entries unsorted": change(func(d []byte) []byte {
			first := bytes.Clone(d[70:82])
			copy(d[70:], d[82:94])
			copy(d[82:], first)
			return d
		}),
		"the highest value added": change(func(d []byte) []byte { copy(d[82:94], bytes.Repeat([]byte{0xff}, 12)); return d }),
	} {
		made, err := source.Apply(d)
		if !errors.Is(err, ErrFormat) && !errors.Is(err, ErrSource) {
			t.Errorf("%s: %v", name, err)
		}
		if made != nil {
			t.Errorf("%s: a list is made of it", name)
		}
	}
	// Added entries that reach into the count of the removed ones leave no
	// count to read.
	short := signed(t, k, 100, 1)
	empty, err := short.Delta(signed(t, k, 105, 1))
	if err != nil || len(empty) != 206 {
		t.Fatalf("an empty delta of %d bytes: %v", len(empty), err)
	}
	empty[69] = 1
	if _, err := short.Apply(empty); !errors.Is(err, ErrFormat) {
		t.Errorf("added entries in place of the count of the removed: %v", err)
	}
}

// Parse refuses what A_28695 (three parts), A_28696 (magic, a length of 1
// to 32) and A_28714 (the count, sorted, bounded, no doubles) do not
// describe, the positive list among it.
func TestA_28696_WhatIsNoListIsRefused(t *testing.T) {
	data := signed(t, key(t), 1, 12, "a", "b").Bytes()
	change := func(f func(d []byte) []byte) []byte { return f(bytes.Clone(data)) }
	for name, d := range map[string][]byte{
		"nothing":            nil,
		"a positive list":    change(func(d []byte) []byte { copy(d, "hpl1"); return d }),
		"a length of 0":      change(func(d []byte) []byte { d[52] = 0; return d }),
		"a length of 33":     change(func(d []byte) []byte { d[52] = 33; return d }),
		"a count too high":   change(func(d []byte) []byte { d[60]++; return d }),
		"a count of 2^61":    change(func(d []byte) []byte { d[53] = 0x20; return d }),
		"a count of 2^64-1":  change(func(d []byte) []byte { copy(d[53:], bytes.Repeat([]byte{0xff}, 8)); return d }),
		"cut short":          data[:len(data)-1],
		"a byte more":        append(bytes.Clone(data), 0),
		"entries unsorted":   change(func(d []byte) []byte { copy(d[61+12:], d[61+24:61+36]); return d }),
		"an entry twice":     change(func(d []byte) []byte { copy(d[61+24:61+36], d[61+12:]); return d }),
		"no lowest value":    change(func(d []byte) []byte { d[61] = 1; return d }),
		"no highest value":   change(func(d []byte) []byte { d[61+4*12-1] = 0xfe; return d }),
		"only the signature": data[len(data)-128:],
		"one bound alone": append(append([]byte("hnl1"), make([]byte, 8+20+20)...),
			append([]byte{1, 0, 0, 0, 0, 0, 0, 0, 1, 0}, make([]byte, 128)...)...),
		"no entry at all": append(append([]byte("hnl1"), make([]byte, 8+20+20)...),
			append([]byte{1, 0, 0, 0, 0, 0, 0, 0, 0}, make([]byte, 128)...)...),
	} {
		if _, err := Parse(d); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := New(1, aki, ski, 0, nil); err == nil {
		t.Error("a list of entries of no length is made")
	}
	if _, err := New(1, aki, ski, 33, nil); err == nil {
		t.Error("a list of entries longer than a hash is made")
	}
	for _, length := range []int{1, 32} {
		l, err := New(1, aki, ski, length, hashes("a"))
		if err != nil {
			t.Fatalf("a list of entries of %d bytes: %v", length, err)
		}
		if l, err = l.Sign(key(t)); err != nil {
			t.Fatal(err)
		}
		if read, err := Parse(l.Bytes()); err != nil || read.Length != length || read.Len() != 1 {
			t.Errorf("a list of entries of %d bytes is not read back: %v", length, err)
		}
	}
}

// A_28958 has a certificate revoked when there is no list for it. A List
// that New, Parse or Apply did not make (the zero List, one whose Length
// was set, nil) is none: it holds every hash, and no method panics on it or
// makes something of it.
func TestA_28958_WhatIsNoListHoldsEveryHash(t *testing.T) {
	k := key(t)
	good := signed(t, k, 100, 12, "a", "b")
	delta, err := good.Delta(signed(t, k, 105, 12, "b"))
	if err != nil {
		t.Fatal(err)
	}
	resized := func(length int) *List { l := *good; l.Length = length; return &l }
	for name, l := range map[string]*List{
		"nil":                       nil,
		"the zero List":             {},
		"a length of 0":             resized(0),
		"a length below 0":          resized(-12),
		"a length of 33":            resized(33),
		"a length the entries lack": resized(7),
		"a length of all entries":   resized(4 * 12),
		"a length beyond them":      {Length: 12},
	} {
		if !l.Contains(sha256.Sum256([]byte("c"))) {
			t.Errorf("%s clears a hash", name)
		}
		if l.Len() != 0 || l.Bytes() != nil {
			t.Errorf("%s has %d entries and is written as % x", name, l.Len(), l.Bytes())
		}
		if _, err := l.Sign(k); !errors.Is(err, ErrFormat) {
			t.Errorf("%s is signed: %v", name, err)
		}
		if err := l.Verify(&k.PublicKey); !errors.Is(err, ErrFormat) {
			t.Errorf("%s is verified: %v", name, err)
		}
		if _, err := l.Delta(good); !errors.Is(err, ErrFormat) {
			t.Errorf("a delta from %s: %v", name, err)
		}
		if _, err := good.Delta(l); !errors.Is(err, ErrFormat) {
			t.Errorf("a delta to %s: %v", name, err)
		}
		if _, err := l.Apply(delta); !errors.Is(err, ErrFormat) {
			t.Errorf("a delta is applied to %s: %v", name, err)
		}
	}
	// A length the entries divide by reads them as other entries: nothing
	// panics, and the signatures no longer hold.
	halved := resized(6)
	halved.Contains(sha256.Sum256([]byte("a")))
	if err := halved.Verify(&k.PublicKey); !errors.Is(err, ErrSignature) {
		t.Errorf("a list whose length was halved: %v", err)
	}
	if _, err := halved.Apply(delta); err == nil {
		t.Error("a delta is applied to a list whose length was halved")
	}
}

func TestA_28696_TheHeaderCarriesTimeIssuerKeyAndLength(t *testing.T) {
	full := [20]byte{}
	for i := range full {
		full[i] = 0xff
	}
	for name, c := range map[string]struct {
		time     uint64
		aki, ski [20]byte
		length   int
	}{
		"the least":           {0, [20]byte{}, [20]byte{}, 1},
		"the most":            {1<<64 - 1, full, full, 32},
		"a time of 2^32":      {1 << 32, aki, ski, 12},
		"a length of 31":      {1_800_000_000, aki, ski, 31},
		"a length of 2":       {1_800_000_000, ski, aki, 2},
		"AKI and SKI swapped": {7, ski, aki, 16},
	} {
		l, err := New(c.time, c.aki, c.ski, c.length, hashes("a"))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if l, err = l.Sign(key(t)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		data := l.Bytes()
		want := append([]byte("hnl1"), binary.BigEndian.AppendUint64(nil, c.time)...)
		want = append(append(append(want, c.aki[:]...), c.ski[:]...), byte(c.length))
		if !bytes.Equal(data[:53], want) {
			t.Errorf("%s: header % x, want % x", name, data[:53], want)
		}
		read, err := Parse(data)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if read.Time != c.time || read.AKI != c.aki || read.SKI != c.ski || read.Length != c.length {
			t.Errorf("%s: read as time %d, AKI %x, SKI %x, length %d", name, read.Time, read.AKI, read.SKI, read.Length)
		}
	}
	// Every magic but hnl1 is refused, the positive list and other
	// versions among them.
	data := signed(t, key(t), 1, 12, "a").Bytes()
	for _, other := range []string{"hpl1", "hnl0", "hnl2", "HNL1", "hnl\x00", "\x00nl1", "dhnl"} {
		changed := bytes.Clone(data)
		copy(changed, other)
		if _, err := Parse(changed); !errors.Is(err, ErrFormat) {
			t.Errorf("a list that starts with %q: %v", other, err)
		}
	}
	for length := range 256 {
		changed := bytes.Clone(data)
		changed[52] = byte(length)
		if _, err := Parse(changed); length != 12 && !errors.Is(err, ErrFormat) {
			t.Errorf("a list of 12 bytes an entry that says %d: %v", length, err)
		}
	}
}

func manyNames() []string {
	many := make([]string, 1000)
	for i := range many {
		many[i] = "certificate " + strconv.Itoa(i)
	}
	return many
}

// Lists at the bounds of the format are written, read back and written
// again as the same bytes, with the same entries, and still verify.
func TestA_28695_AListThatIsWrittenIsReadBackTheSame(t *testing.T) {
	k := key(t)
	many := manyNames()
	for name, c := range map[string]struct {
		length int
		names  []string
	}{
		"an empty list":                   {12, nil},
		"an empty list of 1 byte":         {1, nil},
		"an empty list of 32 bytes":       {32, nil},
		"one entry":                       {12, []string{"a"}},
		"one entry of 1 byte":             {1, []string{"a"}},
		"one entry of 32 bytes":           {32, []string{"a"}},
		"two entries":                     {12, []string{"a", "b"}},
		"a thousand entries":              {12, many},
		"a thousand entries of 32 bytes":  {32, many},
		"a thousand entries of 2 bytes":   {2, many},
		"a thousand entries, all doubles": {12, append(slices.Clone(many), many...)},
	} {
		l := signed(t, k, 1_800_000_000, c.length, c.names...)
		data := l.Bytes()
		if want := 53 + 8 + (l.Len()+2)*c.length + 128; len(data) != want {
			t.Errorf("%s: %d bytes, want %d", name, len(data), want)
		}
		if got := binary.BigEndian.Uint64(data[53:]); got != uint64(l.Len()+2) {
			t.Errorf("%s: a count of %d for %d entries and two bounds", name, got, l.Len())
		}
		read, err := Parse(data)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !bytes.Equal(read.Bytes(), data) || read.Len() != l.Len() || read.Name() != l.Name() {
			t.Errorf("%s: read back as another list", name)
		}
		if err := read.Verify(&k.PublicKey); err != nil {
			t.Errorf("%s: read back, %v", name, err)
		}
		for _, hash := range hashes(c.names...) {
			if !read.Contains(hash) {
				t.Errorf("%s: an entry is lost", name)
				break
			}
		}
		if c.length >= 12 && read.Contains(sha256.Sum256([]byte("no certificate"))) {
			t.Errorf("%s: a hash that is not on the list is", name)
		}
	}
	if l := signed(t, k, 1, 12, many...); l.Len() != 1000 {
		t.Errorf("%d entries of a thousand hashes", l.Len())
	}
	// Entries of 1 byte have 254 values between the bounds, however many
	// hashes there are.
	if l := signed(t, k, 1, 1, many...); l.Len() > 254 {
		t.Errorf("%d entries of 1 byte", l.Len())
	}
}

// A_28695: a list is three whole parts. Every cut of a list and every list
// with bytes after it is refused, whatever the part the cut falls in.
func TestA_28695_EveryCutOfAListIsRefused(t *testing.T) {
	for _, names := range [][]string{nil, {"a"}, {"a", "b", "c"}} {
		data := signed(t, key(t), 1, 12, names...).Bytes()
		for cut := range len(data) {
			if _, err := Parse(data[:cut]); !errors.Is(err, ErrFormat) {
				t.Errorf("a list of %d bytes cut to %d: %v", len(data), cut, err)
			}
			if _, err := Parse(data[len(data)-cut:]); !errors.Is(err, ErrFormat) {
				t.Errorf("the last %d bytes of a list of %d: %v", cut, len(data), err)
			}
		}
		for _, more := range []int{1, 11, 12, 64, 128} {
			if _, err := Parse(append(bytes.Clone(data), make([]byte, more)...)); !errors.Is(err, ErrFormat) {
				t.Errorf("a list with %d bytes after it: %v", more, err)
			}
		}
		// An entry more or less than the count says, the bytes being there.
		for _, by := range []int{-1, 1} {
			changed := bytes.Clone(data)
			binary.BigEndian.PutUint64(changed[53:], uint64(len(names)+2+by))
			if _, err := Parse(changed); !errors.Is(err, ErrFormat) {
				t.Errorf("a count off by %d: %v", by, err)
			}
		}
	}
}

func TestA_28714_ABodyThatIsNotSortedAndBoundedIsRefused(t *testing.T) {
	// Entries of 2 bytes, written by hand.
	list := func(entries ...string) []byte {
		data := append([]byte("hnl1"), make([]byte, 8+20+20)...)
		data = append(data, 2)
		data = binary.BigEndian.AppendUint64(data, uint64(len(entries)))
		for _, e := range entries {
			data = append(data, e...)
		}
		return append(data, make([]byte, 128)...)
	}
	const low, high, a, b = "\x00\x00", "\xff\xff", "\x11\x11", "\x22\x22"
	if l, err := Parse(list(low, a, b, high)); err != nil || l.Len() != 2 {
		t.Fatalf("a sorted, bounded body: %v", err)
	}
	if l, err := Parse(list(low, high)); err != nil || l.Len() != 0 {
		t.Fatalf("the two bounds alone: %v", err)
	}
	for name, data := range map[string][]byte{
		"no entry":                      list(),
		"the lowest value alone":        list(low),
		"the highest value alone":       list(high),
		"no lowest value":               list(a, b, high),
		"no highest value":              list(low, a, b),
		"the bounds the wrong way":      list(high, low),
		"entries the wrong way":         list(low, b, a, high),
		"an entry twice":                list(low, a, a, high),
		"the lowest value twice":        list(low, low, a, high),
		"the highest value twice":       list(low, a, high, high),
		"an entry after the highest":    list(low, high, a),
		"an entry before the lowest":    list(a, low, high),
		"sorted as little-endian":       list(low, "\x02\x01", "\x01\x02", high),
		"a lowest value that is not 0":  list("\x00\x01", a, high),
		"a highest value that is not f": list(low, a, "\xff\xfe"),
	} {
		if _, err := Parse(data); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A_28723 against A_28718: a second signature of the right key over the
// root of the tree a positive list has, the hashes of the entries
// themselves, is not the signature of a negative list.
func TestA_28723_ASignatureOverAnotherRootIsRefused(t *testing.T) {
	k := key(t)
	data := signed(t, k, 1, 12, "a").Bytes()
	e := data[61 : len(data)-128]
	sign := func(root []byte) []byte {
		digest := sha256.Sum256(append(bytes.Clone(data[:53]), root...))
		r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}
	with := func(second []byte) error {
		read, err := Parse(append(bytes.Clone(data[:len(data)-64]), second...))
		if err != nil {
			return err
		}
		return read.Verify(&k.PublicKey)
	}
	first, second := sha256.Sum256(e[:24]), sha256.Sum256(e[12:])
	neighbours := sha256.Sum256(append(first[:], second[:]...))
	if err := with(sign(neighbours[:])); err != nil {
		t.Fatalf("a second signature over the root over neighbours: %v", err)
	}
	h0, h1, h2 := sha256.Sum256(e[:12]), sha256.Sum256(e[12:24]), sha256.Sum256(e[24:])
	pair := sha256.Sum256(append(h0[:], h1[:]...))
	single := sha256.Sum256(append(pair[:], h2[:]...))
	flat := sha256.Sum256(e)
	swapped := sha256.Sum256(append(second[:], first[:]...))
	for name, root := range map[string][]byte{
		"the root over the entries themselves": single[:],
		"the hash of the body":                 flat[:],
		"the leaves the wrong way":             swapped[:],
		"the first leaf alone":                 first[:],
		"no root":                              nil,
	} {
		if err := with(sign(root)); !errors.Is(err, ErrSignature) {
			t.Errorf("a second signature over %s: %v", name, err)
		}
	}
}

func TestA_29029_AListIsUsedOnlyWithBothSignatures(t *testing.T) {
	k := key(t)
	before := signed(t, k, 100, 12, "a", "b")
	data := signed(t, k, 105, 12, "b", "c").Bytes()
	fetched, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	delta, err := before.Delta(fetched)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := before.Apply(delta)
	if err != nil {
		t.Fatal(err)
	}
	for name, list := range map[string]*List{"a list that was fetched": fetched, "a list brought up to date": updated} {
		if err := list.Verify(&k.PublicKey); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := list.Verify(&key(t).PublicKey); !errors.Is(err, ErrSignature) {
			t.Errorf("%s under another key: %v", name, err)
		}
	}
	at := len(data) - 128
	other := signed(t, k, 105, 12, "b", "c", "d").Bytes()
	other = other[len(other)-128:]
	swap := func(d []byte, from, half int) {
		first := bytes.Clone(d[from : from+half])
		copy(d[from:], d[from+half:from+2*half])
		copy(d[from+half:], first)
	}
	for name, change := range map[string]func(d []byte){
		"no signatures":                       func(d []byte) { clear(d[at:]) },
		"no first signature":                  func(d []byte) { clear(d[at : at+64]) },
		"no second signature":                 func(d []byte) { clear(d[at+64:]) },
		"the signatures the wrong way":        func(d []byte) { swap(d, at, 64) },
		"the first signature twice":           func(d []byte) { copy(d[at+64:], d[at:at+64]) },
		"r and s of the first the wrong way":  func(d []byte) { swap(d, at, 32) },
		"r and s of the second the wrong way": func(d []byte) { swap(d, at+64, 32) },
		"a bit of r of the first":             func(d []byte) { d[at+31] ^= 1 },
		"a bit of s of the first":             func(d []byte) { d[at+63] ^= 1 },
		"a bit of r of the second":            func(d []byte) { d[at+64] ^= 0x80 },
		"a bit of s of the second":            func(d []byte) { d[at+127] ^= 1 },
		"the first signature of another list": func(d []byte) { copy(d[at:at+64], other) },
		"the second signature of another":     func(d []byte) { copy(d[at+64:], other[64:]) },
		"signatures of all ff":                func(d []byte) { copy(d[at:], bytes.Repeat([]byte{0xff}, 128)) },
	} {
		changed := bytes.Clone(data)
		change(changed)
		read, err := Parse(changed)
		if err != nil {
			t.Errorf("%s: the list is not read: %v", name, err)
			continue
		}
		if err := read.Verify(&k.PublicKey); !errors.Is(err, ErrSignature) {
			t.Errorf("a list with %s: %v", name, err)
		}
		// The same trailer on the delta: the list it leads to fails alike.
		made, err := before.Apply(append(bytes.Clone(delta[:len(delta)-128]), changed[at:]...))
		if err != nil {
			t.Errorf("%s: the delta is not applied: %v", name, err)
			continue
		}
		if err := made.Verify(&k.PublicKey); !errors.Is(err, ErrSignature) {
			t.Errorf("a delta with %s: %v", name, err)
		}
	}
}

// The list a delta leads to is the list itself, byte for byte, for every
// pair of lists, the empty one and one of a thousand entries among them.
func TestA_28947_TheListADeltaLeadsToIsTheWholeList(t *testing.T) {
	k := key(t)
	many := manyNames()
	sets := map[string][]string{
		"none": nil, "one": {"a"}, "another": {"b"}, "two": {"a", "b"}, "three": {"a", "b", "c"},
		"many": many, "half of many": many[:500], "the other half": many[500:], "many and one": append(slices.Clone(many), "a"),
	}
	for _, length := range []int{1, 2, 12, 32} {
		lists := map[string][2]*List{}
		for name, names := range sets {
			lists[name] = [2]*List{signed(t, k, 100, length, names...), signed(t, k, 105, length, names...)}
		}
		for from, source := range lists {
			for to, target := range lists {
				before, after := source[0], target[1]
				delta, err := before.Delta(after)
				if err != nil {
					t.Fatalf("%s to %s: %v", from, to, err)
				}
				added := int(binary.BigEndian.Uint64(delta[62:]))
				removed := int(binary.BigEndian.Uint64(delta[70+added*length:]))
				if want := 206 + (added+removed)*length; len(delta) != want {
					t.Errorf("%s to %s: a delta of %d bytes, want %d", from, to, len(delta), want)
				}
				if added-removed != after.Len()-before.Len() {
					t.Errorf("%s to %s: %d added and %d removed between %d and %d entries", from, to, added, removed, before.Len(), after.Len())
				}
				made, err := before.Apply(delta)
				if err != nil {
					t.Errorf("%s to %s, entries of %d bytes: %v", from, to, length, err)
					continue
				}
				if !bytes.Equal(made.Bytes(), after.Bytes()) || made.Verify(&k.PublicKey) != nil {
					t.Errorf("%s to %s, entries of %d bytes: the delta leads to another list", from, to, length)
				}
			}
		}
	}
}
