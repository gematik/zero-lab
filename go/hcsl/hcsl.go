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

// Package hcsl reads and writes gematik's Hash based Certificate Status List
// (gemF_HCSL 1.0.0) in its negative form, the HNL: a signed, sorted list of
// hashes cut to one length, which says of a hash that it is on the list or
// that it is not, and the delta that makes one list out of the one before.
//
// The package knows the format and nothing of what is hashed, who issues a
// list or how it is fetched. It reads no clock and does no I/O. What of
// gemF_HCSL it keeps, and what it leaves to whom, is in TRACEABILITY.md.
package hcsl

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sort"
	"strconv"
)

const (
	magic = "hnl1"
	// gemF_HCSL A_28696: the header is magic, time, AKI, SKI and the length
	// of an entry.
	headerLen = 4 + 8 + 20 + 20 + 1
	// gemF_HCSL A_28717: a signature is r and s of 32 bytes each, as
	// TR-03111 5.2.1 writes them, not DER.
	signatureLen = 64
	trailerLen   = 2 * signatureLen
	// MostLength is the longest an entry can be: a whole SHA-256 hash.
	MostLength = sha256.Size
)

// ErrFormat is a list or a delta that is not what gemF_HCSL describes.
var ErrFormat = errors.New("hcsl: not a list of gemF_HCSL")

// ErrSignature is a list whose signatures are not the key's.
var ErrSignature = errors.New("hcsl: the list is not signed by this key")

// ErrSource is a delta that was not made from the list it is applied to.
var ErrSource = errors.New("hcsl: the delta is not from this list")

// List is a negative list. It does not change: a list comes from [New],
// [Parse] or [List.Apply], and its fields are there to be read. The zero
// List is none: it holds every hash, and nothing is made of it. A list whose
// Length was set is none either, or no longer verifies.
type List struct {
	// Time is when the list was made, in Unix seconds.
	Time uint64
	// AKI names whose objects the list speaks of, SKI the key that signed
	// it.
	AKI, SKI [20]byte
	// Length is the bytes of an entry, 1 to 32.
	Length int

	// gemF_HCSL A_28714: the entries are sorted, without doubles, with the
	// lowest and the highest value of the length as first and last.
	entries []byte
	trailer [trailerLen]byte
}

// New makes the list of the hashes, cut to length bytes. It is not signed.
func New(time uint64, aki, ski [20]byte, length int, hashes [][sha256.Size]byte) (*List, error) {
	if length < 1 || length > MostLength {
		return nil, fmt.Errorf("hcsl: an entry of %d bytes", length)
	}
	cut := make([][]byte, 0, len(hashes)+2)
	cut = append(cut, make([]byte, length), bytes.Repeat([]byte{0xff}, length))
	for i := range hashes {
		cut = append(cut, hashes[i][:length])
	}
	slices.SortFunc(cut, bytes.Compare)
	cut = slices.CompactFunc(cut, bytes.Equal)
	return &List{Time: time, AKI: aki, SKI: ski, Length: length, entries: bytes.Join(cut, nil)}, nil
}

// count is the number of entries, the two that bound the list among them,
// and whether l is a list at all. Length is a field anyone can set and the
// zero List has none, so every method asks here before it divides or slices
// by it.
func (l *List) count() (int, bool) {
	if l == nil || l.Length < 1 || l.Length > MostLength || len(l.entries)%l.Length != 0 || len(l.entries) < 2*l.Length {
		return 0, false
	}
	return len(l.entries) / l.Length, true
}

// Len is the number of hashes on the list, without the two that bound it.
func (l *List) Len() int {
	n, ok := l.count()
	if !ok {
		return 0
	}
	return n - 2
}

// Contains says whether the hash is on the list. The two values that bound
// the list are not on it.
func (l *List) Contains(hash [sha256.Size]byte) bool {
	n, ok := l.count()
	if !ok {
		// gemF_HCSL A_28958: without a list a certificate counts as
		// revoked, so what is no list never clears a hash.
		return true
	}
	want := hash[:l.Length]
	i := sort.Search(n, func(i int) bool { return bytes.Compare(l.entry(i), want) >= 0 })
	return i > 0 && i < n-1 && bytes.Equal(l.entry(i), want)
}

func (l *List) entry(i int) []byte { return l.entries[i*l.Length : (i+1)*l.Length] }

func (l *List) header() []byte {
	h := make([]byte, 0, headerLen)
	h = append(h, magic...)
	h = binary.BigEndian.AppendUint64(h, l.Time)
	h = append(h, l.AKI[:]...)
	h = append(h, l.SKI[:]...)
	return append(h, byte(l.Length))
}

func (l *List) body(n int) []byte {
	b := binary.BigEndian.AppendUint64(make([]byte, 0, 8+len(l.entries)), uint64(n))
	return append(b, l.entries...)
}

// root is the root of the hash tree over the n entries of the list.
// gemF_HCSL A_28723: its leaves are the hashes of each entry joined with
// the next, so that two neighbours show that nothing lies between them; a
// node without a partner goes up as it is.
func (l *List) root(n int) []byte {
	level := make([][]byte, 0, n-1)
	for i := range n - 1 {
		leaf := sha256.Sum256(l.entries[i*l.Length : (i+2)*l.Length])
		level = append(level, leaf[:])
	}
	for len(level) > 1 {
		next := level[:0]
		for i := 0; i+1 < len(level); i += 2 {
			node := sha256.Sum256(append(slices.Clone(level[i]), level[i+1]...))
			next = append(next, node[:])
		}
		if len(level)%2 == 1 {
			next = append(next, level[len(level)-1])
		}
		level = next
	}
	return level[0]
}

// digests are what the two signatures are made over. gemF_HCSL A_28722:
// header and body, and header and root.
func (l *List) digests(n int) [2][sha256.Size]byte {
	header := l.header()
	return [2][sha256.Size]byte{
		sha256.Sum256(append(slices.Clone(header), l.body(n)...)),
		sha256.Sum256(append(header, l.root(n)...)),
	}
}

// Sign signs the list with a P-256 key and returns the signed list.
func (l *List) Sign(signer crypto.Signer) (*List, error) {
	n, ok := l.count()
	if !ok {
		return nil, ErrFormat
	}
	if signer == nil {
		return nil, errors.New("hcsl: no key to sign the list with")
	}
	if public, ok := signer.Public().(*ecdsa.PublicKey); !ok || public == nil || public.Curve != elliptic.P256() {
		return nil, errors.New("hcsl: the key that signs a list is an ECDSA key on P-256")
	}
	signed := *l
	for i, digest := range l.digests(n) {
		der, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("hcsl: signing: %w", err)
		}
		// The signer is the caller's, an HSM as well, so its answer is
		// read as strictly as a stranger's.
		var sig struct{ R, S *big.Int }
		if rest, err := asn1.Unmarshal(der, &sig); err != nil || len(rest) != 0 || sig.R == nil || sig.S == nil ||
			sig.R.Sign() <= 0 || sig.S.Sign() <= 0 || sig.R.BitLen() > 256 || sig.S.BitLen() > 256 {
			return nil, errors.New("hcsl: the signer's signature is not an ECDSA signature on P-256")
		}
		at := i * signatureLen
		sig.R.FillBytes(signed.trailer[at : at+signatureLen/2])
		sig.S.FillBytes(signed.trailer[at+signatureLen/2 : at+signatureLen])
	}
	return &signed, nil
}

// Verify checks both signatures of the list.
func (l *List) Verify(key *ecdsa.PublicKey) error {
	n, ok := l.count()
	if !ok {
		return ErrFormat
	}
	if key == nil || key.Curve != elliptic.P256() {
		return ErrSignature
	}
	for i, digest := range l.digests(n) {
		at := i * signatureLen
		r := new(big.Int).SetBytes(l.trailer[at : at+signatureLen/2])
		s := new(big.Int).SetBytes(l.trailer[at+signatureLen/2 : at+signatureLen])
		if !ecdsa.Verify(key, digest[:], r, s) {
			return ErrSignature
		}
	}
	return nil
}

// Bytes is the list as gemF_HCSL has it: header, body and the two
// signatures (A_28695). Of what is no list it is nil.
func (l *List) Bytes() []byte {
	n, ok := l.count()
	if !ok {
		return nil
	}
	return append(append(l.header(), l.body(n)...), l.trailer[:]...)
}

// Name is the name a list is published under (A_23191).
func (l *List) Name() string { return Name(l.Time, l.AKI) }

// Name is the name of the list of an issuer made at a time.
func Name(time uint64, aki [20]byte) string {
	return "hnl-" + strconv.FormatUint(time, 10) + "-" + hex.EncodeToString(aki[:])
}

// DeltaName is the name of the delta from the list made at one time to the
// list made at another (A_28947).
func DeltaName(source, target uint64, aki [20]byte) string {
	return "d-hnl-" + strconv.FormatUint(source, 10) + "-" + strconv.FormatUint(target, 10) + "-" + hex.EncodeToString(aki[:])
}

// Parse reads a list. Its signatures are the caller's to check, with the
// key the list's SKI names.
func Parse(data []byte) (*List, error) {
	if len(data) < headerLen+8+trailerLen {
		return nil, ErrFormat
	}
	l, err := parseHeader(data[:headerLen])
	if err != nil {
		return nil, err
	}
	body := data[headerLen : len(data)-trailerLen]
	// The count is the sender's: it is held against the bytes that are
	// there before anything is multiplied with it.
	n := binary.BigEndian.Uint64(body)
	if n > uint64(len(body)) || uint64(len(body)-8) != n*uint64(l.Length) {
		return nil, ErrFormat
	}
	l.entries = slices.Clone(body[8:])
	if err := l.bounded(); err != nil {
		return nil, err
	}
	copy(l.trailer[:], data[len(data)-trailerLen:])
	return l, nil
}

func parseHeader(h []byte) (*List, error) {
	if len(h) != headerLen || string(h[:4]) != magic {
		return nil, ErrFormat
	}
	l := &List{Time: binary.BigEndian.Uint64(h[4:12]), Length: int(h[52])}
	copy(l.AKI[:], h[12:32])
	copy(l.SKI[:], h[32:52])
	if l.Length < 1 || l.Length > MostLength {
		return nil, ErrFormat
	}
	return l, nil
}

// bounded holds that the entries are sorted without doubles between the
// lowest and the highest value, without which Contains and the tree mean
// nothing.
func (l *List) bounded() error {
	n, ok := l.count()
	if !ok || !bytes.Equal(l.entry(0), make([]byte, l.Length)) || !bytes.Equal(l.entry(n-1), bytes.Repeat([]byte{0xff}, l.Length)) {
		return ErrFormat
	}
	for i := 1; i < n; i++ {
		if bytes.Compare(l.entry(i-1), l.entry(i)) >= 0 {
			return ErrFormat
		}
	}
	return nil
}

// Delta is the delta that makes target out of l (A_28947).
func (l *List) Delta(target *List) ([]byte, error) {
	n, ok := l.count()
	m, targetOK := target.count()
	if !ok || !targetOK {
		return nil, ErrFormat
	}
	if l.Length != target.Length {
		return nil, errors.New("hcsl: no delta between lists of different lengths")
	}
	var added, removed []byte
	i, j := 0, 0
	for i < n || j < m {
		switch c := compare(l, i, n, target, j, m); {
		case c == 0:
			i, j = i+1, j+1
		case c < 0:
			removed = append(removed, l.entry(i)...)
			i++
		default:
			added = append(added, target.entry(j)...)
			j++
		}
	}
	d := append([]byte{'d'}, target.header()...)
	d = binary.BigEndian.AppendUint64(d, l.Time)
	d = binary.BigEndian.AppendUint64(d, uint64(len(added)/l.Length))
	d = append(d, added...)
	d = binary.BigEndian.AppendUint64(d, uint64(len(removed)/l.Length))
	d = append(d, removed...)
	return append(d, target.trailer[:]...), nil
}

// compare orders the entry i of a and the entry j of b; a list that has run
// out comes after everything.
func compare(a *List, i, n int, b *List, j, m int) int {
	switch {
	case i == n:
		return 1
	case j == m:
		return -1
	}
	return bytes.Compare(a.entry(i), b.entry(j))
}

// Apply makes the list a delta leads to. The delta has to be made from l:
// what it adds is not on l, what it removes is. The result carries the
// signatures of the delta's target and is the caller's to verify, which is
// what shows that the delta was true.
func (l *List) Apply(delta []byte) (*List, error) {
	const fixed = 1 + headerLen + 8 + 8 + 8 + trailerLen
	n, ok := l.count()
	if !ok || len(delta) < fixed || delta[0] != 'd' {
		return nil, ErrFormat
	}
	target, err := parseHeader(delta[1 : 1+headerLen])
	if err != nil {
		return nil, err
	}
	rest := delta[1+headerLen : len(delta)-trailerLen]
	if binary.BigEndian.Uint64(rest) != l.Time || target.Length != l.Length || target.AKI != l.AKI {
		return nil, ErrSource
	}
	added, rest, err := entries(rest[8:], l.Length)
	if err != nil {
		return nil, err
	}
	removed, rest, err := entries(rest, l.Length)
	if err != nil || len(rest) != 0 {
		return nil, ErrFormat
	}
	target.entries = make([]byte, 0, len(l.entries)+len(added))
	i, a, r := 0, 0, 0
	for i < n || a < len(added) {
		switch {
		case a < len(added) && (i == n || bytes.Compare(added[a:a+l.Length], l.entry(i)) < 0):
			target.entries = append(target.entries, added[a:a+l.Length]...)
			a += l.Length
		case a < len(added) && bytes.Equal(added[a:a+l.Length], l.entry(i)):
			return nil, ErrSource
		case r < len(removed) && bytes.Equal(removed[r:r+l.Length], l.entry(i)):
			r, i = r+l.Length, i+1
		default:
			target.entries = append(target.entries, l.entry(i)...)
			i++
		}
	}
	if r != len(removed) {
		return nil, ErrSource
	}
	if err := target.bounded(); err != nil {
		return nil, err
	}
	copy(target.trailer[:], delta[len(delta)-trailerLen:])
	return target, nil
}

// entries reads a count and that many entries, and returns what follows.
// The count is held against the bytes that are there before it is
// multiplied, so a count near 2^64 neither overflows nor allocates.
func entries(data []byte, length int) (list, rest []byte, err error) {
	if len(data) < 8 || length < 1 {
		return nil, nil, ErrFormat
	}
	n := binary.BigEndian.Uint64(data)
	if n > uint64(len(data)-8)/uint64(length) {
		return nil, nil, ErrFormat
	}
	end := 8 + int(n)*length
	return data[8:end], data[end:], nil
}
