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
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func readCertificate(t testing.TB, path string) []byte {
	t.Helper()
	der, err := os.ReadFile(filepath.Join("testdata", path))
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func parse(t testing.TB, path string) *x509.Certificate {
	t.Helper()
	cert, err := ParseCertificate(readCertificate(t, path))
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return cert
}

// The certificates of two PKIs in operation, the Smart Metering PKI of the BSI
// (TR-03109-4) and gematik's test PKI: each parses, has the key of its curve
// and verifies under its issuer with the standard library.
func TestCertificatesOfTheBSIAndGematik(t *testing.T) {
	for _, tc := range []struct {
		path, issuer string
		curve        elliptic.Curve
		subject      string
		algorithm    x509.SignatureAlgorithm
	}{
		{"bsi/SM-Root.CA_SN2.der", "bsi/SM-Root.CA_SN2.der", P384r1(), "SERIALNUMBER=2,CN=SM-Root.CA,O=SM-PKI-DE,C=DE", x509.ECDSAWithSHA384},
		{"bsi/SM-Root.CA_SN3_Link.der", "bsi/SM-Root.CA_SN2.der", P384r1(), "SERIALNUMBER=3,CN=SM-Root.CA,O=SM-PKI-DE,C=DE", x509.ECDSAWithSHA384},
		{"bsi/SM-Root.CA_SN3.der", "bsi/SM-Root.CA_SN3.der", P384r1(), "SERIALNUMBER=3,CN=SM-Root.CA,O=SM-PKI-DE,C=DE", x509.ECDSAWithSHA384},
		{"bsi/SM-Root.CA_SN4_Link.der", "bsi/SM-Root.CA_SN3.der", P512r1(), "SERIALNUMBER=4,CN=SM-Root.CA,O=SM-PKI-DE,C=DE", x509.ECDSAWithSHA384},
		{"bsi/SM-Root.CA_SN4.der", "bsi/SM-Root.CA_SN4.der", P512r1(), "SERIALNUMBER=4,CN=SM-Root.CA,O=SM-PKI-DE,C=DE", x509.ECDSAWithSHA512},
		{"bsi/SM-Root.CA_TLS-S_SN6.der", "bsi/SM-Root.CA_SN4.der", P512r1(), "SERIALNUMBER=6,CN=SM-Root.CA.TLS-S,O=SM-PKI-DE,C=DE", x509.ECDSAWithSHA512},
		{"bsi/SM-Root.CA_TLS_SN8.der", "bsi/SM-Root.CA_TLS-S_SN6.der", P256r1(), "SERIALNUMBER=8,CN=SM-Root.CA.TLS,O=SM-PKI-DE,C=DE", x509.ECDSAWithSHA512},
		{"gematik/GEM.RCA5.der", "gematik/GEM.RCA5.der", P256r1(), "CN=GEM.RCA5 TEST-ONLY,OU=Zentrale Root-CA der Telematikinfrastruktur,O=gematik GmbH NOT-VALID,C=DE", x509.ECDSAWithSHA256},
		{"gematik/GEM.SMCB-CA51.der", "gematik/GEM.RCA5.der", P256r1(), "CN=GEM.SMCB-CA51 TEST-ONLY,OU=Institution des Gesundheitswesens-CA der Telematikinfrastruktur,O=gematik GmbH NOT-VALID,C=DE", x509.ECDSAWithSHA256},
		{"gematik/smcb.der", "gematik/GEM.SMCB-CA51.der", P256r1(), "", x509.ECDSAWithSHA256},
	} {
		t.Run(filepath.Base(tc.path), func(t *testing.T) {
			cert, issuer := parse(t, tc.path), parse(t, tc.issuer)
			if key, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || key.Curve != tc.curve {
				t.Errorf("PublicKey = %T, want a key on %s", cert.PublicKey, tc.curve.Params().Name)
			}
			if cert.PublicKeyAlgorithm != x509.ECDSA || cert.SignatureAlgorithm != tc.algorithm {
				t.Errorf("algorithms %v and %v", cert.PublicKeyAlgorithm, cert.SignatureAlgorithm)
			}
			if tc.subject != "" && cert.Subject.String() != tc.subject {
				t.Errorf("Subject = %s", cert.Subject)
			}
			if err := cert.CheckSignatureFrom(issuer); err != nil {
				t.Errorf("signature: %v", err)
			}
			pool, intermediates := x509.NewCertPool(), x509.NewCertPool()
			pool.AddCert(issuer)
			if _, err := cert.Verify(x509.VerifyOptions{
				Roots: pool, Intermediates: intermediates, CurrentTime: cert.NotBefore.Add(time.Hour),
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
			}); err != nil {
				t.Errorf("Verify: %v", err)
			}

			changed := bytes.Clone(cert.Raw)
			changed[bytes.Index(changed, cert.Signature)+len(cert.Signature)-1] ^= 1
			if other, err := ParseCertificate(changed); err != nil || other.CheckSignatureFrom(issuer) == nil {
				t.Errorf("a changed signature: parsed with %v, and verified if that is nil", err)
			}
		})
	}
	if parse(t, "bsi/SM-Root.CA_SN4.der").CheckSignatureFrom(parse(t, "bsi/SM-Root.CA_SN3.der")) == nil {
		t.Error("a self-signed root verifies under another root of the same name")
	}
}

// allCertificates returns every certificate of testdata by its path.
func allCertificates(t testing.TB) map[string][]byte {
	t.Helper()
	paths, err := filepath.Glob("testdata/*/*.der")
	if err != nil || len(paths) != 10 {
		t.Fatalf("%d certificates, %v", len(paths), err)
	}
	certs := map[string][]byte{}
	for _, path := range paths {
		if certs[path], err = os.ReadFile(path); err != nil {
			t.Fatal(err)
		}
	}
	return certs
}

// checkParsed is what holds for every certificate ParseCertificate returns.
func checkParsed(t testing.TB, der []byte, cert *x509.Certificate) {
	t.Helper()
	if want, err := x509.ParseCertificate(der); err == nil {
		if !reflect.DeepEqual(cert, want) {
			t.Error("a certificate the standard library parses came out differently")
		}
		return
	}
	key, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != P256r1() && key.Curve != P384r1() && key.Curve != P512r1() {
		t.Fatalf("PublicKey = %T, refused by the standard library and on no Brainpool curve", cert.PublicKey)
	}
	if err := ValidatePublicKey(key); err != nil {
		t.Error(err)
	}
	if !bytes.Equal(cert.Raw, der) {
		t.Error("Raw is not the input")
	}
	// Read again from the input with encoding/asn1 alone.
	var outer struct {
		TBS       asn1.RawValue
		Algorithm asn1.RawValue
		Signature asn1.BitString
	}
	var tbs struct {
		Version                              int `asn1:"optional,explicit,default:0,tag:0"`
		Serial                               *big.Int
		Algorithm, Issuer, Validity, Subject asn1.RawValue
		Key                                  struct {
			Raw       asn1.RawContent
			Algorithm struct{ Algorithm, Curve asn1.ObjectIdentifier }
			Point     asn1.BitString
		}
	}
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		t.Fatal(err)
	}
	if _, err := asn1.Unmarshal(outer.TBS.FullBytes, &tbs); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][2][]byte{
		"RawTBSCertificate":       {cert.RawTBSCertificate, outer.TBS.FullBytes},
		"RawIssuer":               {cert.RawIssuer, tbs.Issuer.FullBytes},
		"RawSubject":              {cert.RawSubject, tbs.Subject.FullBytes},
		"RawSubjectPublicKeyInfo": {cert.RawSubjectPublicKeyInfo, tbs.Key.Raw},
		"Signature":               {cert.Signature, outer.Signature.RightAlign()},
	} {
		if !bytes.Equal(raw[0], raw[1]) {
			t.Errorf("%s = %x, the input has %x", name, raw[0], raw[1])
		}
	}
	if !bytes.Equal(elliptic.Marshal(key.Curve, key.X, key.Y), tbs.Key.Point.RightAlign()) {
		t.Error("the key is not the point of the input")
	}
	if !tbs.Key.Algorithm.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}) {
		t.Errorf("the input's key algorithm is %v", tbs.Key.Algorithm.Algorithm)
	}
}

func TestRawFieldsAreTheInput(t *testing.T) {
	for path, der := range allCertificates(t) {
		before := bytes.Clone(der)
		cert, err := ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		checkParsed(t, der, cert)
		if !bytes.Equal(der, before) {
			t.Errorf("%s: the input was changed", path)
		}
	}
}

type testKey struct {
	Algorithm struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue
	}
	Point asn1.BitString
}

type testTBS struct {
	Version   int `asn1:"explicit,tag:0"`
	Serial    int
	Algorithm pkix.AlgorithmIdentifier
	Issuer    asn1.RawValue
	Validity  struct{ NotBefore, NotAfter time.Time }
	Subject   asn1.RawValue
	Key       testKey
}

// certificateWith is a certificate with a public key of the test's making.
// Its signature is none: parsing does not look at it.
func certificateWith(t testing.TB, algorithm asn1.ObjectIdentifier, parameters any, point []byte) []byte {
	t.Helper()
	marshal := func(v any) asn1.RawValue {
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return asn1.RawValue{FullBytes: der}
	}
	tbs := testTBS{Version: 2, Serial: 1}
	tbs.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	tbs.Issuer = marshal(pkix.Name{CommonName: "TEST-ONLY"}.ToRDNSequence())
	tbs.Subject = tbs.Issuer
	tbs.Validity.NotBefore = time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	tbs.Validity.NotAfter = time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC)
	tbs.Key.Algorithm.Algorithm = algorithm
	tbs.Key.Algorithm.Parameters = marshal(parameters)
	tbs.Key.Point = asn1.BitString{Bytes: point, BitLength: 8 * len(point)}
	return marshal(struct {
		TBS       testTBS
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{tbs, tbs.Algorithm, asn1.BitString{Bytes: []byte{0x30, 0}, BitLength: 16}}).FullBytes
}

var (
	oidEC      = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	versionOne = asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1}
)

// brainpoolOID is the object identifier of BSI TR-03111 §6 with this number.
func brainpoolOID(n int) asn1.ObjectIdentifier {
	return append(versionOne[:len(versionOne):len(versionOne)], n)
}

// BSI TR-03111 §3.2.1: a point in uncompressed encoding, and before its use
// it MUST be validated that it is on the curve.
func TestTR03111PublicKeys(t *testing.T) {
	for _, c := range []struct {
		number int
		curve  elliptic.Curve
	}{{7, P256r1()}, {11, P384r1()}, {13, P512r1()}} {
		params := c.curve.Params()
		size := params.BitSize / 8
		g := elliptic.Marshal(c.curve, params.Gx, params.Gy)
		withFirst := func(b byte) []byte { p := bytes.Clone(g); p[0] = b; return p }
		at := func(x, y *big.Int) []byte {
			p := make([]byte, 1+2*size)
			p[0] = 4
			x.FillBytes(p[1 : 1+size])
			y.FillBytes(p[1+size:])
			return p
		}
		other := elliptic.P256().Params()

		for _, tc := range []struct {
			name  string
			point []byte
			want  string
		}{
			{"the generator", g, ""},
			{"its negative", at(params.Gx, new(big.Int).Sub(params.P, params.Gy)), ""},
			{"the point at infinity", []byte{0}, "not an uncompressed"},
			{"infinity padded to length", make([]byte, 1+2*size), "not an uncompressed"},
			{"(0, 0)", at(new(big.Int), new(big.Int)), "not on"},
			{"compressed, even y", append([]byte{2}, g[1:1+size]...), "not an uncompressed"},
			{"compressed, odd y", append([]byte{3}, g[1:1+size]...), "not an uncompressed"},
			{"hybrid, even y", withFirst(6), "not an uncompressed"},
			{"hybrid, odd y", withFirst(7), "not an uncompressed"},
			{"an unknown encoding", withFirst(5), "not an uncompressed"},
			{"no octets", nil, "not an uncompressed"},
			{"one octet short", g[:len(g)-1], "not an uncompressed"},
			{"one octet too many", append(bytes.Clone(g), 0), "not an uncompressed"},
			{"y changed", at(params.Gx, new(big.Int).Xor(params.Gy, big.NewInt(1))), "not on"},
			{"x and y swapped", at(params.Gy, params.Gx), "not on"},
			{"a point of NIST P-256", at(other.Gx, other.Gy), "not on"},
			{"x = p", at(params.P, params.Gy), "out of range"},
			{"y = p", at(params.Gx, params.P), "out of range"},
			{"all bits set", append([]byte{4}, bytes.Repeat([]byte{0xFF}, 2*size)...), "out of range"},
		} {
			t.Run(params.Name+"/"+tc.name, func(t *testing.T) {
				der := certificateWith(t, oidEC, brainpoolOID(c.number), tc.point)
				cert, err := ParseCertificate(der)
				if tc.want == "" {
					if err != nil {
						t.Fatal(err)
					}
					checkParsed(t, der, cert)
					return
				}
				if err == nil || !strings.Contains(err.Error(), tc.want) || cert != nil {
					t.Errorf("ParseCertificate = %v, %v, want an error with %q", cert != nil, err, tc.want)
				}
			})
		}
	}
}

// BSI TR-03111 §6 lists fourteen curves. The three of the r1 series this
// package has are taken, under their own identifier only; every other key is
// the standard library's to judge, which refuses them.
func TestTR03111CurveIdentifiers(t *testing.T) {
	for n := range 16 {
		for _, curve := range []elliptic.Curve{P256r1(), P384r1(), P512r1()} {
			params := curve.Params()
			der := certificateWith(t, oidEC, brainpoolOID(n), elliptic.Marshal(curve, params.Gx, params.Gy))
			_, err := ParseCertificate(der)
			named := map[int]string{7: "brainpoolP256r1", 11: "brainpoolP384r1", 13: "brainpoolP512r1"}[n]
			if (err == nil) != (named == params.Name) {
				t.Errorf("versionOne %d with a point of %s: %v", n, params.Name, err)
			}
		}
	}
}

func TestOtherKeyParametersAreRefused(t *testing.T) {
	params := P256r1().Params()
	g := elliptic.Marshal(P256r1(), params.Gx, params.Gy)
	for name, der := range map[string][]byte{
		"explicit curve parameters": certificateWith(t, oidEC, struct {
			Version int
			Field   struct {
				Type asn1.ObjectIdentifier
				P    *big.Int
			}
			Curve struct{ A, B []byte }
			Base  []byte
			Order *big.Int
		}{
			1,
			struct {
				Type asn1.ObjectIdentifier
				P    *big.Int
			}{asn1.ObjectIdentifier{1, 2, 840, 10045, 1, 1}, params.P},
			struct{ A, B []byte }{references[0].a.Bytes(), references[0].b.Bytes()},
			g, params.N,
		}, g),
		"NULL parameters": certificateWith(t, oidEC, asn1.NullRawValue, g),
		"a longer OID":    certificateWith(t, oidEC, append(brainpoolOID(7), 1), g),
	} {
		if _, err := ParseCertificate(der); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// The unassigned identifier the parser swaps in gives no key of its own.
	cert, err := ParseCertificate(certificateWith(t, asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 2}, brainpoolOID(7), g))
	if err == nil && cert.PublicKey != nil {
		t.Error("a key under 1.2.840.10045.2.2 was decoded")
	}
}

func TestOtherCertificatesAreTheStandardLibrarys(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []crypto.Signer{p256, p521, ed, rsaKey} {
		template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"host.example"}}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		checkParsed(t, der, cert)
	}
	for _, der := range [][]byte{nil, {}, {0x30}, {0x30, 0}, []byte("-----BEGIN CERTIFICATE-----")} {
		_, err := ParseCertificate(der)
		_, want := x509.ParseCertificate(der)
		if err == nil || err.Error() != want.Error() {
			t.Errorf("%q: %v, the standard library: %v", der, err, want)
		}
	}
}

func TestDamagedCertificates(t *testing.T) {
	for path, der := range allCertificates(t) {
		for n := range der {
			if _, err := ParseCertificate(der[:n]); err == nil {
				t.Errorf("%s: cut to %d of %d octets and accepted", path, n, len(der))
			}
		}
		if _, err := ParseCertificate(append(bytes.Clone(der), 0)); err == nil {
			t.Errorf("%s: accepted with an octet after its end", path)
		}
		for i := range der {
			for _, flip := range []byte{0x01, 0x80, 0xFF} {
				changed := bytes.Clone(der)
				changed[i] ^= flip
				if cert, err := ParseCertificate(changed); err == nil {
					checkParsed(t, changed, cert)
				}
			}
		}
	}
}

func TestValidatePublicKey(t *testing.T) {
	for _, curve := range []elliptic.Curve{P256r1(), P384r1(), P512r1(), elliptic.P256()} {
		x, y, p := curve.Params().Gx, curve.Params().Gy, curve.Params().P
		if err := ValidatePublicKey(&ecdsa.PublicKey{Curve: curve, X: x, Y: y}); err != nil {
			t.Errorf("%s: %v", curve.Params().Name, err)
		}
		for name, pub := range map[string]*ecdsa.PublicKey{
			"no key":       nil,
			"no curve":     {X: x, Y: y},
			"no x":         {Curve: curve, Y: y},
			"no y":         {Curve: curve, X: x},
			"infinity":     {Curve: curve, X: new(big.Int), Y: new(big.Int)},
			"not on curve": {Curve: curve, X: x, Y: new(big.Int).Xor(y, big.NewInt(1))},
			"x + p":        {Curve: curve, X: new(big.Int).Add(x, p), Y: y},
			"y + p":        {Curve: curve, X: x, Y: new(big.Int).Add(y, p)},
			"x - p":        {Curve: curve, X: new(big.Int).Sub(x, p), Y: y},
			"y - p":        {Curve: curve, X: x, Y: new(big.Int).Sub(y, p)},
		} {
			if ValidatePublicKey(pub) == nil {
				t.Errorf("%s: %s accepted", curve.Params().Name, name)
			}
		}
	}
}

func FuzzParseCertificate(f *testing.F) {
	for _, der := range allCertificates(f) {
		f.Add(der)
	}
	f.Add([]byte{})
	f.Add([]byte{0x30, 0})
	f.Fuzz(func(t *testing.T, der []byte) {
		before := bytes.Clone(der)
		cert, err := ParseCertificate(der)
		if !bytes.Equal(der, before) {
			t.Error("the input was changed")
		}
		if _, standard := x509.ParseCertificate(der); standard == nil && err != nil {
			t.Errorf("refused what the standard library parses: %v", err)
		}
		if err == nil {
			checkParsed(t, der, cert)
		}
	})
}

// FuzzPublicKey puts any identifier and any octets into the key of an
// otherwise good certificate, where mutating a whole one seldom gets to.
func FuzzPublicKey(f *testing.F) {
	for i, curve := range []elliptic.Curve{P256r1(), P384r1(), P512r1()} {
		params := curve.Params()
		f.Add(uint8([]int{7, 11, 13}[i]), elliptic.Marshal(curve, params.Gx, params.Gy))
		f.Add(uint8(7), elliptic.MarshalCompressed(elliptic.P256(), elliptic.P256().Params().Gx, elliptic.P256().Params().Gy))
	}
	f.Fuzz(func(t *testing.T, number uint8, point []byte) {
		der := certificateWith(t, oidEC, brainpoolOID(int(number)), point)
		cert, err := ParseCertificate(der)
		onCurve := false
		for i, n := range []uint8{7, 11, 13} {
			r := references[i]
			p, size := r.curve.Params().P, r.curve.Params().BitSize/8
			if number == n && len(point) == 1+2*size && point[0] == 4 {
				x, y := new(big.Int).SetBytes(point[1:1+size]), new(big.Int).SetBytes(point[1+size:])
				onCurve = x.Cmp(p) < 0 && y.Cmp(p) < 0 && r.isOnCurve(x, y)
			}
		}
		if (err == nil) != onCurve {
			t.Fatalf("versionOne %d, %x: %v, on the curve: %v", number, point, err, onCurve)
		}
		if err == nil {
			checkParsed(t, der, cert)
		}
	})
}
