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

package egress

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

const corpusDir = "../../spec/pki-validation/testdata/"

// at is 2026-01-01T00:00:00Z, the reference time of every corpus case.
var at = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

type manifest struct {
	Trust map[string]struct {
		Profile string   `json:"profile"`
		Roots   []string `json:"roots"`
		TSLCAs  *[]struct {
			Cert  string   `json:"cert"`
			Types []string `json:"types"`
		} `json:"tsl_cas"`
	} `json:"trust"`
	Cases []corpusCase `json:"cases"`
}

type corpusCase struct {
	Name          string   `json:"name"`
	Trust         string   `json:"trust"`
	Chain         []string `json:"chain"`
	Host          string   `json:"host"`
	At            string   `json:"at"`
	StapledOCSP   *string  `json:"stapled_ocsp"`
	ResponderOCSP *string  `json:"responder_ocsp"`
	CRL           *string  `json:"crl"`
	Expect        string   `json:"expect"`
	Warnings      []string `json:"warnings"`
}

func corpusFile(t testing.TB, name string) []byte {
	t.Helper()
	body, err := os.ReadFile(corpusDir + name)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func optionalFile(t testing.TB, name *string) []byte {
	t.Helper()
	if name == nil {
		return nil
	}
	return corpusFile(t, *name)
}

func corpusDER(t testing.TB, name string) []byte {
	t.Helper()
	block, _ := pem.Decode(corpusFile(t, name))
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("%s: no certificate", name)
	}
	return block.Bytes
}

func corpusCert(t testing.TB, name string) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(corpusDER(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func readManifest(t testing.TB) manifest {
	t.Helper()
	var m manifest
	if err := json.Unmarshal(corpusFile(t, "manifest.json"), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// network answers OCSP and CRL requests with fixed bytes, nil for a source that does not answer, and counts
// what it is asked.
type network struct {
	ocsp, crl []byte
	asked     atomic.Int64
}

var errDown = errors.New("down")

func (n *network) OCSP(context.Context, string, []byte) ([]byte, error) {
	n.asked.Add(1)
	if n.ocsp == nil {
		return nil, errDown
	}
	return n.ocsp, nil
}

func (n *network) CRL(context.Context, string) ([]byte, error) {
	n.asked.Add(1)
	if n.crl == nil {
		return nil, errDown
	}
	return n.crl, nil
}

// issued is a test certificate with its key; keys exist only for the test's run.
type issued struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// issue signs template with parent's key, or self-signs it when parent is nil.
func issue(t testing.TB, template *x509.Certificate, parent *issued) *issued {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = serial
	signerCert, signerKey := template, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &issued{cert: cert, key: key}
}

func caTemplate(name string, notBefore time.Time) *x509.Certificate {
	return &x509.Certificate{
		Subject:               pkix.Name{Country: []string{"DE"}, Organization: []string{"TEST-ONLY"}, CommonName: name},
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(5 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

func serverTemplate(host string, notBefore time.Time) *x509.Certificate {
	return &x509.Certificate{
		Subject:      pkix.Name{Country: []string{"DE"}, Organization: []string{"TEST-ONLY"}, CommonName: host},
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
		SubjectKeyId: []byte{1, 2, 3, 4},
	}
}

var (
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidECDSAWithSHA2 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidSHA256WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidOCSPBasic     = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
)

type ocspCertID struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	NameHash      []byte
	KeyHash       []byte
	Serial        *big.Int
}

type ocspSingle struct {
	CertID     ocspCertID
	Good       asn1.Flag        `asn1:"tag:0"`
	ThisUpdate time.Time        `asn1:"generalized"`
	NextUpdate time.Time        `asn1:"generalized,explicit,tag:0"`
	Extensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

type ocspSingleNoNext struct {
	CertID     ocspCertID
	Good       asn1.Flag        `asn1:"tag:0"`
	ThisUpdate time.Time        `asn1:"generalized"`
	Extensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

type ocspData struct {
	Responder  asn1.RawValue
	ProducedAt time.Time `asn1:"generalized"`
	Responses  []asn1.RawValue
}

type ocspBasic struct {
	TBS       asn1.RawValue
	Algorithm pkix.AlgorithmIdentifier
	Signature asn1.BitString
}

type ocspBasicWithCerts struct {
	TBS       asn1.RawValue
	Algorithm pkix.AlgorithmIdentifier
	Signature asn1.BitString
	Certs     []asn1.RawValue `asn1:"explicit,tag:0"`
}

type ocspBytes struct {
	Type     asn1.ObjectIdentifier
	Response []byte
}

type ocspResponse struct {
	Status asn1.Enumerated
	Bytes  ocspBytes `asn1:"explicit,tag:0"`
}

// goodOCSP is a "good" response about cert, signed by its issuer itself, produced at produced and valid
// for an hour; withCertHash adds the TI's certHash extension.
func goodOCSP(t testing.TB, cert *x509.Certificate, issuer *issued, produced time.Time, withCertHash bool) []byte {
	t.Helper()
	next := produced.Add(time.Hour)
	return buildOCSP(t, ocspSpec{cert: cert, named: issuer.cert, signer: issuer, produced: produced, next: &next, certHash: withCertHash})
}

// ocspSpec is a "good" response about cert whose CertID names the issuer named, signed by signer (embedded
// unless it is named itself), with thisUpdate and producedAt at produced and nextUpdate at next, or none.
type ocspSpec struct {
	cert     *x509.Certificate
	named    *x509.Certificate
	signer   *issued
	rsa      *rsa.PrivateKey
	produced time.Time
	next     *time.Time
	certHash bool
}

func buildOCSP(t testing.TB, spec ocspSpec) []byte {
	t.Helper()
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(spec.named.RawSubjectPublicKeyInfo, &spki); err != nil {
		t.Fatal(err)
	}
	nameHash, keyHash := sha256.Sum256(spec.named.RawSubject), sha256.Sum256(spki.Key.Bytes)
	single := ocspSingle{
		CertID: ocspCertID{
			HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidSHA256, Parameters: asn1.NullRawValue},
			NameHash:      nameHash[:], KeyHash: keyHash[:], Serial: spec.cert.SerialNumber,
		},
		ThisUpdate: spec.produced.UTC().Truncate(time.Second),
	}
	if spec.next != nil {
		single.NextUpdate = spec.next.UTC().Truncate(time.Second)
	}
	if spec.certHash {
		certHash := sha256.Sum256(spec.cert.Raw)
		value, err := asn1.Marshal(struct {
			Algorithm pkix.AlgorithmIdentifier
			Hash      []byte
		}{pkix.AlgorithmIdentifier{Algorithm: oidSHA256, Parameters: asn1.NullRawValue}, certHash[:]})
		if err != nil {
			t.Fatal(err)
		}
		single.Extensions = []pkix.Extension{{Id: oidCertHash, Value: value}}
	}
	var singleDER []byte
	var err error
	if spec.next != nil {
		singleDER, err = asn1.Marshal(single)
	} else {
		singleDER, err = asn1.Marshal(ocspSingleNoNext{single.CertID, single.Good, single.ThisUpdate, single.Extensions})
	}
	if err != nil {
		t.Fatal(err)
	}
	tbs, err := asn1.Marshal(ocspData{
		Responder:  asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: spec.signer.cert.RawSubject},
		ProducedAt: spec.produced.UTC().Truncate(time.Second),
		Responses:  []asn1.RawValue{{FullBytes: singleDER}},
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(tbs)
	algorithm := oidECDSAWithSHA2
	var signature []byte
	if spec.rsa != nil {
		algorithm = oidSHA256WithRSA
		signature, err = spec.rsa.Sign(rand.Reader, digest[:], crypto.SHA256)
	} else {
		signature, err = spec.signer.key.Sign(rand.Reader, digest[:], crypto.SHA256)
	}
	if err != nil {
		t.Fatal(err)
	}
	basic := ocspBasic{
		TBS:       asn1.RawValue{FullBytes: tbs},
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: algorithm},
		Signature: asn1.BitString{Bytes: signature, BitLength: 8 * len(signature)},
	}
	var basicDER []byte
	if spec.signer.cert.Equal(spec.named) {
		basicDER, err = asn1.Marshal(basic)
	} else {
		basicDER, err = asn1.Marshal(ocspBasicWithCerts{basic.TBS, basic.Algorithm, basic.Signature, []asn1.RawValue{{FullBytes: spec.signer.cert.Raw}}})
	}
	if err != nil {
		t.Fatal(err)
	}
	response, err := asn1.Marshal(ocspResponse{Bytes: ocspBytes{Type: oidOCSPBasic, Response: basicDER}})
	if err != nil {
		t.Fatal(err)
	}
	return response
}
