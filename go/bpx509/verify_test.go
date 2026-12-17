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

package bpx509

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json/v2"
	"math/big"
	"os"
	"testing"
)

type wycheproofFile struct {
	NumberOfTests int `json:"numberOfTests"`
	TestGroups    []struct {
		PublicKey struct {
			Uncompressed string `json:"uncompressed"`
		} `json:"publicKey"`
		Tests []struct {
			TcID    int    `json:"tcId"`
			Comment string `json:"comment"`
			Msg     string `json:"msg"`
			Sig     string `json:"sig"`
			Result  string `json:"result"`
		} `json:"tests"`
	} `json:"testGroups"`
}

// Project Wycheproof's signatures, valid and manipulated, against what a user
// of this package calls: ecdsa.VerifyASN1 with a key on one of its curves.
func TestWycheproof(t *testing.T) {
	for _, suite := range []struct {
		file  string
		curve elliptic.Curve
		hash  func([]byte) []byte
	}{
		{"ecdsa_brainpoolP256r1_sha256_test.json", P256r1(), func(b []byte) []byte { h := sha256.Sum256(b); return h[:] }},
		{"ecdsa_brainpoolP384r1_sha384_test.json", P384r1(), func(b []byte) []byte { h := sha512.Sum384(b); return h[:] }},
		{"ecdsa_brainpoolP512r1_sha512_test.json", P512r1(), func(b []byte) []byte { h := sha512.Sum512(b); return h[:] }},
	} {
		t.Run(suite.curve.Params().Name, func(t *testing.T) {
			raw, err := os.ReadFile("testdata/wycheproof/" + suite.file)
			if err != nil {
				t.Fatal(err)
			}
			var file wycheproofFile
			if err := json.Unmarshal(raw, &file); err != nil {
				t.Fatal(err)
			}
			count := map[string]int{}
			for _, group := range file.TestGroups {
				pub, err := parsePoint(suite.curve, decodeHex(t, group.PublicKey.Uncompressed))
				if err != nil {
					t.Fatal(err)
				}
				for _, tc := range group.Tests {
					count[tc.Result]++
					got := ecdsa.VerifyASN1(pub, suite.hash(decodeHex(t, tc.Msg)), decodeHex(t, tc.Sig))
					if tc.Result != "acceptable" && got != (tc.Result == "valid") {
						t.Errorf("tcId %d (%s): verified = %v, want %s", tc.TcID, tc.Comment, got, tc.Result)
					}
				}
			}
			if count["valid"] == 0 || count["invalid"] == 0 || count["valid"]+count["invalid"]+count["acceptable"] != file.NumberOfTests {
				t.Errorf("ran %v of %d tests", count, file.NumberOfTests)
			}
		})
	}
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// verify is BSI TR-03111 §4.2.1.2 step by step on the reference arithmetic.
func (r reference) verify(qx, qy *big.Int, hash []byte, sr, ss *big.Int) bool {
	params := r.curve.Params()
	if sr.Sign() <= 0 || ss.Sign() <= 0 || sr.Cmp(params.N) >= 0 || ss.Cmp(params.N) >= 0 {
		return false
	}
	e := new(big.Int).SetBytes(hash[:min(len(hash), params.BitSize/8)])
	inverse := new(big.Int).ModInverse(ss, params.N)
	u1 := e.Mul(e, inverse).Mod(e, params.N)
	u2 := new(big.Int).Mul(sr, inverse)
	u2.Mod(u2, params.N)
	x1, y1 := r.mult(params.Gx, params.Gy, u1.Bytes())
	x2, y2 := r.mult(qx, qy, u2.Bytes())
	x, _ := r.add(x1, y1, x2, y2)
	return x != nil && x.Mod(x, params.N).Cmp(sr) == 0
}

// FuzzVerify compares the standard library's verification on these curves
// with TR-03111's on the reference arithmetic. A random signature is all but
// never valid, so the fuzzer gets to choose u1 and u2 and the test makes the
// signature that belongs to them: with Q = [u1]G + [u2]P and r = x(Q), s =
// r/u2 and e = u1·s verify, without a private key.
func FuzzVerify(f *testing.F) {
	f.Add(uint8(0), []byte{1}, []byte{2}, []byte{3}, uint8(0))
	f.Add(uint8(1), []byte{0}, []byte{1}, []byte{1}, uint8(1))
	f.Add(uint8(2), []byte("u1"), []byte("u2"), []byte("key"), uint8(2))
	f.Fuzz(func(t *testing.T, which uint8, u1, u2, k []byte, change uint8) {
		r := references[int(which)%len(references)]
		n, size := r.curve.Params().N, r.curve.Params().BitSize/8
		if max(len(u1), len(u2), len(k)) > size {
			t.Skip()
		}
		v := new(big.Int).Mod(new(big.Int).SetBytes(u2), n)
		px, py := r.curve.ScalarBaseMult(k)
		if v.Sign() == 0 || px.Sign() == 0 && py.Sign() == 0 {
			t.Skip()
		}
		x1, y1 := r.mult(r.curve.Params().Gx, r.curve.Params().Gy, u1)
		x2, y2 := r.mult(px, py, v.Bytes())
		x, _ := r.add(x1, y1, x2, y2)
		if x == nil || new(big.Int).Mod(x, n).Sign() == 0 {
			t.Skip()
		}
		sr := new(big.Int).Mod(x, n)
		ss := new(big.Int).Mul(sr, v.ModInverse(v, n))
		ss.Mod(ss, n)
		e := new(big.Int).Mul(new(big.Int).SetBytes(u1), ss)
		hash := e.Mod(e, n).FillBytes(make([]byte, size))

		want := true
		switch change % 4 {
		case 1:
			hash[size-1] ^= 1
			want = false
		case 2:
			sr.Add(sr, big.NewInt(1))
			want = false
		case 3:
			ss.Add(ss, n)
			want = false
		}
		pub := &ecdsa.PublicKey{Curve: r.curve, X: px, Y: py}
		if err := ValidatePublicKey(pub); err != nil {
			t.Fatal(err)
		}
		got, reference := ecdsa.Verify(pub, hash, sr, ss), r.verify(px, py, hash, sr, ss)
		if got != reference || want && !got {
			t.Errorf("verified = %v, the reference %v, untouched %v", got, reference, want)
		}
	})
}
