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

package brainpool_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"slices"
	"testing"

	"github.com/gematik/zero-lab/go/brainpool"
)

// Sample certificates from https://github.com/gematik/erp-e2e-testsuite. The
// first is a file because package private's tests pair it with its key.
//
//go:embed testdata/smcb.pem
var testCertBytes []byte

var testCaCertBytes = []byte(`-----BEGIN CERTIFICATE-----
MIIDCTCCAq+gAwIBAgIBFTAKBggqhkjOPQQDAjCBgTELMAkGA1UEBhMCREUxHzAd
BgNVBAoMFmdlbWF0aWsgR21iSCBOT1QtVkFMSUQxNDAyBgNVBAsMK1plbnRyYWxl
IFJvb3QtQ0EgZGVyIFRlbGVtYXRpa2luZnJhc3RydWt0dXIxGzAZBgNVBAMMEkdF
TS5SQ0E1IFRFU1QtT05MWTAeFw0yMTExMDgxNDM1MjBaFw0yOTExMDYxNDM1MTla
MIGaMQswCQYDVQQGEwJERTEfMB0GA1UECgwWZ2VtYXRpayBHbWJIIE5PVC1WQUxJ
RDFIMEYGA1UECww/SW5zdGl0dXRpb24gZGVzIEdlc3VuZGhlaXRzd2VzZW5zLUNB
IGRlciBUZWxlbWF0aWtpbmZyYXN0cnVrdHVyMSAwHgYDVQQDDBdHRU0uU01DQi1D
QTUxIFRFU1QtT05MWTBaMBQGByqGSM49AgEGCSskAwMCCAEBBwNCAARyL9gf/BnU
XVDBnaMY+8ekrslFzS6kXZ83xnxcBWFQVqmWUMNbCLFO4JaFBLqQMyg1QOh6EIhm
8S2JD4BblLHFo4H7MIH4MB0GA1UdDgQWBBQGmOkCVf/Jn1yjZQ7xXeIg9YT7kzAf
BgNVHSMEGDAWgBThreAH/NIgeST03Je9MmTNaxSFCTBKBggrBgEFBQcBAQQ+MDww
OgYIKwYBBQUHMAGGLmh0dHA6Ly9vY3NwLXRlc3RyZWYucm9vdC1jYS50aS1kaWVu
c3RlLmRlL29jc3AwDgYDVR0PAQH/BAQDAgEGMEYGA1UdIAQ/MD0wOwYIKoIUAEwE
gSMwLzAtBggrBgEFBQcCARYhaHR0cDovL3d3dy5nZW1hdGlrLmRlL2dvL3BvbGlj
aWVzMBIGA1UdEwEB/wQIMAYBAf8CAQAwCgYIKoZIzj0EAwIDSAAwRQIgDvK1qhUF
h2gLvPo+A5v8kufzXbix/F/vMFAyHKFZp6ECIQCPbcZbur8+zM+3vdidr1KH+x7O
M2VUJBbT0gYAHiqjAA==
-----END CERTIFICATE-----`)

var testRootCaCertBytes = []byte(`-----BEGIN CERTIFICATE-----
MIICyzCCAnKgAwIBAgIBATAKBggqhkjOPQQDAjCBgTELMAkGA1UEBhMCREUxHzAd
BgNVBAoMFmdlbWF0aWsgR21iSCBOT1QtVkFMSUQxNDAyBgNVBAsMK1plbnRyYWxl
IFJvb3QtQ0EgZGVyIFRlbGVtYXRpa2luZnJhc3RydWt0dXIxGzAZBgNVBAMMEkdF
TS5SQ0E1IFRFU1QtT05MWTAeFw0yMTA3MjIxMjU0MTFaFw0zMTA3MjAxMjU0MTFa
MIGBMQswCQYDVQQGEwJERTEfMB0GA1UECgwWZ2VtYXRpayBHbWJIIE5PVC1WQUxJ
RDE0MDIGA1UECwwrWmVudHJhbGUgUm9vdC1DQSBkZXIgVGVsZW1hdGlraW5mcmFz
dHJ1a3R1cjEbMBkGA1UEAwwSR0VNLlJDQTUgVEVTVC1PTkxZMFowFAYHKoZIzj0C
AQYJKyQDAwIIAQEHA0IABJukjjeYlo6B3WTeNVof861qQRIa3ZcAkUyj1zMER6I+
aley7K/U1XCFQ72ADk9qoRAYNspYA1dVQiFsXML32PWjgdcwgdQwHQYDVR0OBBYE
FOGt4Af80iB5JPTcl70yZM1rFIUJMEoGCCsGAQUFBwEBBD4wPDA6BggrBgEFBQcw
AYYuaHR0cDovL29jc3AtdGVzdHJlZi5yb290LWNhLnRpLWRpZW5zdGUuZGUvb2Nz
cDAOBgNVHQ8BAf8EBAMCAQYwRgYDVR0gBD8wPTA7BggqghQATASBIzAvMC0GCCsG
AQUFBwIBFiFodHRwOi8vd3d3LmdlbWF0aWsuZGUvZ28vcG9saWNpZXMwDwYDVR0T
AQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiAGnycg02dlaa1JGjN2g2NGc28j
j4yuHQZrOb0yDWrgVQIgBRqGkgNF8R2HTjHZpW/ImKbvHoO6iV1AwzfFl1uzdG0=
-----END CERTIFICATE-----`)

func TestParseCertificatePEM(t *testing.T) {
	cert, err := brainpool.ParseCertificatePEM(testCertBytes)
	if err != nil {
		t.Fatalf("ParseCertificatePEM failed: %v", err)
	}
	if cert == nil {
		t.Fatal("ParseCertificatePEM returned a nil certificate")
	}
}

func TestParseCertificateFields(t *testing.T) {
	cert, err := brainpool.ParseCertificatePEM(testCertBytes)
	if err != nil {
		t.Fatalf("ParseCertificatePEM failed: %v", err)
	}

	for name, raw := range map[string][]byte{
		"Raw":                     cert.Raw,
		"RawTBSCertificate":       cert.RawTBSCertificate,
		"RawSubjectPublicKeyInfo": cert.RawSubjectPublicKeyInfo,
		"RawSubject":              cert.RawSubject,
		"RawIssuer":               cert.RawIssuer,
		"Signature":               cert.Signature,
	} {
		if len(raw) == 0 {
			t.Errorf("%s should not be empty", name)
		}
	}
	if cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		t.Error("SignatureAlgorithm should be known")
	}
	if cert.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		t.Error("PublicKeyAlgorithm should be known")
	}
	if cert.PublicKey == nil {
		t.Fatal("PublicKey should not be nil")
	}
	if cert.Version < 1 || cert.Version > 3 {
		t.Errorf("Version = %d, want 1..3", cert.Version)
	}
	if cert.SerialNumber == nil {
		t.Fatal("SerialNumber should not be nil")
	}
	if cert.SerialNumber.Sign() <= 0 {
		t.Error("SerialNumber should be positive")
	}

	if cert.Issuer.String() == "" {
		t.Error("Issuer should not be empty")
	}
	if len(cert.Issuer.OrganizationalUnit) == 0 {
		t.Fatal("Issuer OrganizationalUnit should not be empty")
	}
	if got, want := cert.Issuer.OrganizationalUnit[0], "Institution des Gesundheitswesens-CA der Telematikinfrastruktur"; got != want {
		t.Errorf("Issuer OrganizationalUnit = %q, want %q", got, want)
	}
	if cert.Subject.String() == "" {
		t.Error("Subject should not be empty")
	}
	if got, want := cert.Subject.CommonName, "Arztpraxis Bernd Rosenstrauch TEST-ONLY"; got != want {
		t.Errorf("Subject CommonName = %q, want %q", got, want)
	}

	if cert.NotBefore.IsZero() || cert.NotAfter.IsZero() {
		t.Error("NotBefore and NotAfter should be set")
	}
	if !cert.NotAfter.After(cert.NotBefore) {
		t.Error("NotAfter should be after NotBefore")
	}

	if len(cert.Extensions) == 0 {
		t.Error("Extensions should not be empty")
	}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		t.Errorf("KeyUsage = %v, should contain DigitalSignature", cert.KeyUsage)
	}
	if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		t.Errorf("ExtKeyUsage = %v, should contain ClientAuth", cert.ExtKeyUsage)
	}

	wantSKID := []byte{0xB2, 0x12, 0xAB, 0xCE, 0x5A, 0xF9, 0x0C, 0xD4, 0xA2, 0x37, 0x3B, 0x04, 0x5D, 0x62, 0xEE, 0x49, 0xC6, 0x40, 0x37, 0x6C}
	if !bytes.Equal(cert.SubjectKeyId, wantSKID) {
		t.Errorf("SubjectKeyId = %X, want %X", cert.SubjectKeyId, wantSKID)
	}

	if cert.IsCA {
		t.Error("IsCA should be false")
	}
	if cert.MaxPathLen != -1 {
		t.Errorf("MaxPathLen = %d, want -1 when no pathLenConstraint is present", cert.MaxPathLen)
	}

	if !slices.Equal(cert.OCSPServer, []string{"http://ehca.gematik.de/ecc-ocsp"}) {
		t.Errorf("OCSPServer = %v", cert.OCSPServer)
	}

	for _, oid := range []asn1.ObjectIdentifier{{1, 2, 276, 0, 76, 4, 163}, {1, 2, 276, 0, 76, 4, 77}} {
		if !slices.ContainsFunc(cert.PolicyIdentifiers, oid.Equal) {
			t.Errorf("PolicyIdentifiers = %v, should contain %v", cert.PolicyIdentifiers, oid)
		}
	}
}

// TestRawSubjectPublicKeyInfo_FullEncoding pins the on-disk shape of
// cert.RawSubjectPublicKeyInfo. Stdlib and x/crypto consumers (notably
// ocsp.CreateRequest) feed this field directly to asn1.Unmarshal with a
// struct{Algorithm; PublicKey BitString}, which requires the outer
// SubjectPublicKeyInfo SEQUENCE wrapping to be present. A prior bug
// stored only the content bytes here, which broke OCSP request building
// for any brainpool-keyed issuer.
func TestRawSubjectPublicKeyInfo_FullEncoding(t *testing.T) {
	cert, err := brainpool.ParseCertificatePEM(testCertBytes)
	if err != nil {
		t.Fatalf("parse test cert: %v", err)
	}
	raw := cert.RawSubjectPublicKeyInfo
	if len(raw) < 2 {
		t.Fatalf("RawSubjectPublicKeyInfo too short: %d bytes", len(raw))
	}
	if raw[0] != 0x30 {
		t.Errorf("RawSubjectPublicKeyInfo must start with SEQUENCE tag 0x30, got 0x%02x", raw[0])
	}

	var spki struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(raw, &spki)
	if err != nil {
		t.Fatalf("asn1.Unmarshal of RawSubjectPublicKeyInfo must succeed: %v", err)
	}
	if len(rest) != 0 {
		t.Errorf("%d trailing bytes after asn1.Unmarshal", len(rest))
	}
	if len(spki.PublicKey.Bytes) == 0 {
		t.Error("BIT STRING content must be present")
	}
}

func TestParseCACertificatePEM(t *testing.T) {
	cert := parseCA(t, testCaCertBytes)
	if cert.MaxPathLen != 0 {
		t.Errorf("MaxPathLen = %d, want 0 for CA certificate", cert.MaxPathLen)
	}
}

func TestParseRootCACertificatePEM(t *testing.T) {
	parseCA(t, testRootCaCertBytes)
}

// parseCA parses a Brainpool CA certificate and checks what every TI CA
// carries: CA basic constraints, a brainpoolP256r1 key, certSign and cRLSign.
func parseCA(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	cert, err := brainpool.ParseCertificatePEM(pemBytes)
	if err != nil {
		t.Fatalf("ParseCertificatePEM failed: %v", err)
	}
	if !cert.IsCA {
		t.Error("IsCA should be true")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("public key is %T, want *ecdsa.PublicKey", cert.PublicKey)
	}
	if got := pub.Curve.Params().Name; got != "brainpoolP256r1" {
		t.Errorf("curve = %s, want brainpoolP256r1", got)
	}
	if want := x509.KeyUsageCertSign | x509.KeyUsageCRLSign; cert.KeyUsage&want != want {
		t.Errorf("KeyUsage = %v, should contain CertSign and CRLSign", cert.KeyUsage)
	}
	return cert
}

func TestNilInput(t *testing.T) {
	_, err := brainpool.ParseCertificatePEM(nil)
	if err == nil {
		t.Fatalf("Expected error for nil input in ParseCertificatePEM, got nil")
	}

	_, err = brainpool.ParseCertificate(nil)
	if err == nil {
		t.Fatalf("Expected error for nil input in ParseCertificate, got nil")
	}
}

func TestSubjectParsing(t *testing.T) {
	certBase64 := `MIIDijCCAzGgAwIBAgIHAK4aqPhmlDAKBggqhkjOPQQDAjCBiDELMAkGA1UEBhMCREUxHzAdBgNVBAoMFmdlbWF0aWsgR21iSCBOT1QtVkFMSUQxNjA0BgNVBAsMLVF1YWxpZml6aWVydGVyIFZEQSBkZXIgVGVsZW1hdGlraW5mcmFzdHJ1a3R1cjEgMB4GA1UEAwwXR0VNLkhCQS1xQ0E1MSBURVNULU9OTFkwHhcNMjQxMjAzMDAwMDAwWhcNMjkxMjAzMjM1OTU5WjBzMQswCQYDVQQGEwJERTFkMA4GA1UEKgwHVWxscmljaDARBgNVBAQMCkFuZ2VybcOkbm4wGwYDVQQFExQ4MDI3Njg4MzExMDAwMDE2Mzk3NDAiBgNVBAMMG1VsbHJpY2ggQW5nZXJtw6RublRFU1QtT05MWTBaMBQGByqGSM49AgEGCSskAwMCCAEBBwNCAARZ3Wv87oBjWg/plcaHVtMMJIyhxxSBJhtGycd/OuDxvRDf48s+/5+/UJOuJMbFzuJYcuJKzNplZr6XqCqICYNbo4IBlzCCAZMwIgYIKwYBBQUHAQMEFjAUMAgGBgQAjkYBATAIBgYEAI5GAQQwGwYJKwYBBAHAbQMFBA4wDAYKKwYBBAHAbQMFATAMBgNVHRMBAf8EAjAAMDkGA1UdIAQyMDAwCQYHKoIUAEwESDAJBgcEAIvsQAECMAoGCCqCFABMBIERMAwGCisGAQQBgs0zAQEwPAYIKwYBBQUHAQEEMDAuMCwGCCsGAQUFBzABhiBodHRwOi8vZWhjYS5nZW1hdGlrLmRlL2VjYy1xb2NzcDAOBgNVHQ8BAf8EBAMCBkAwHQYDVR0OBBYEFJjLsEp9jJQWFCgq0sZxS4SnU+RoMB8GA1UdIwQYMBaAFFztN5TdWlaBgLcpVEEcxrkFvuu8MHkGBSskCAMDBHAwbqQoMCYxCzAJBgNVBAYTAkRFMRcwFQYDVQQKDA5nZW1hdGlrIEJlcmxpbjBCMEAwPjA8MA4MDMOEcnp0aW4vQXJ6dDAJBgcqghQATAQeEx8xLUhCQS1UZXN0a2FydGUtODgzMTEwMDAwMTYzOTc0MAoGCCqGSM49BAMCA0cAMEQCIHijw1NSTSQYrZ7vWzCOOl5NawkcsWof3t6vN7uZTZguAiAyZW8q1tSOzdQnMUH03mAbRdiYlQ6AkhE/UemL18v/7Q==`
	certBytes, err := base64.StdEncoding.DecodeString(certBase64)
	if err != nil {
		t.Fatalf("Failed to decode base64 certificate: %v", err)
	}
	cert, err := brainpool.ParseCertificate(certBytes)
	if err != nil {
		t.Fatalf("ParseCertificate failed: %v", err)
	}

	if !slices.Equal(cert.Subject.Country, []string{"DE"}) {
		t.Errorf("Country = %v, want [DE]", cert.Subject.Country)
	}
	if got, want := cert.Subject.CommonName, "Ullrich Angerm\u00e4nnTEST-ONLY"; got != want {
		t.Errorf("CommonName = %q, want %q", got, want)
	}
	if got, want := cert.Subject.SerialNumber, "80276883110000163974"; got != want {
		t.Errorf("SerialNumber = %q, want %q", got, want)
	}

	// GivenName (2.5.4.42) and Surname (2.5.4.4) are stored in Names
	var givenName, surname string
	for _, name := range cert.Subject.Names {
		switch {
		case name.Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 42}):
			givenName = name.Value.(string)
		case name.Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 4}):
			surname = name.Value.(string)
		}
	}
	if givenName != "Ullrich" || surname != "Angerm\u00e4nn" {
		t.Errorf("GivenName, Surname = %q, %q, want Ullrich, Angerm\u00e4nn", givenName, surname)
	}
}

func TestCrossCertificateVerification(t *testing.T) {
	anchorPEM := `-----BEGIN CERTIFICATE-----
MIICzTCCAnOgAwIBAgIBATAKBggqhkjOPQQDAjCBgjELMAkGA1UEBhMCREUxHzAd
BgNVBAoMFmdlbWF0aWsgR21iSCBOT1QtVkFMSUQxNDAyBgNVBAsMK1plbnRyYWxl
IFJvb3QtQ0EgZGVyIFRlbGVtYXRpa2luZnJhc3RydWt0dXIxHDAaBgNVBAMME0dF
TS5SQ0ExMCBURVNULU9OTFkwHhcNMjUwNTA4MTIwODA0WhcNMzUwNTA2MTIwODA0
WjCBgjELMAkGA1UEBhMCREUxHzAdBgNVBAoMFmdlbWF0aWsgR21iSCBOT1QtVkFM
SUQxNDAyBgNVBAsMK1plbnRyYWxlIFJvb3QtQ0EgZGVyIFRlbGVtYXRpa2luZnJh
c3RydWt0dXIxHDAaBgNVBAMME0dFTS5SQ0ExMCBURVNULU9OTFkwWTATBgcqhkjO
PQIBBggqhkjOPQMBBwNCAATnZExIrTwptz9EJUY/T9n8n10aY++5T2JQKarANPCm
PSo9nv2vwvePXbe7tB+6QQj0jwDniWrOwd5PtTFjMXDio4HXMIHUMB0GA1UdDgQW
BBS0QNvJwfb7eHYiztH7eSbzWIqRCjBKBggrBgEFBQcBAQQ+MDwwOgYIKwYBBQUH
MAGGLmh0dHA6Ly9vY3NwLXRlc3RyZWYucm9vdC1jYS50aS1kaWVuc3RlLmRlL29j
c3AwDgYDVR0PAQH/BAQDAgEGMEYGA1UdIAQ/MD0wOwYIKoIUAEwEgSMwLzAtBggr
BgEFBQcCARYhaHR0cDovL3d3dy5nZW1hdGlrLmRlL2dvL3BvbGljaWVzMA8GA1Ud
EwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAKmNBIGUeu2PFH6hD2mGyGSx
rvVY8gsiooXO+gwODNfiAiByRfTY1l2QB3UGWrgyDZs8SAkKPAltj0zNKuuhj8uF
DQ==
-----END CERTIFICATE-----`

	crossCertPEM := `-----BEGIN CERTIFICATE-----
MIIC7jCCApWgAwIBAgIBBjAKBggqhkjOPQQDAjCBgjELMAkGA1UEBhMCREUxHzAd
BgNVBAoMFmdlbWF0aWsgR21iSCBOT1QtVkFMSUQxNDAyBgNVBAsMK1plbnRyYWxl
IFJvb3QtQ0EgZGVyIFRlbGVtYXRpa2luZnJhc3RydWt0dXIxHDAaBgNVBAMME0dF
TS5SQ0ExMCBURVNULU9OTFkwHhcNMjUwNzMxMDkzNzU0WhcNMzUwNTA2MDkzNzUz
WjCBgjELMAkGA1UEBhMCREUxHzAdBgNVBAoMFmdlbWF0aWsgR21iSCBOT1QtVkFM
SUQxNDAyBgNVBAsMK1plbnRyYWxlIFJvb3QtQ0EgZGVyIFRlbGVtYXRpa2luZnJh
c3RydWt0dXIxHDAaBgNVBAMME0dFTS5SQ0ExMSBURVNULU9OTFkwWjAUBgcqhkjO
PQIBBgkrJAMDAggBAQcDQgAEM+tXRqOS0Fak7/qZdiZQwlKmm+3OspytaRA1OdrO
4sUO3JoeLSTUDUAJoOtchwDwiq9jrbsVbaQDU4VqB3BcQKOB+DCB9TAdBgNVHQ4E
FgQUAgoWJunzX0JiKe6ckosFM5fechQwHwYDVR0jBBgwFoAUtEDbycH2+3h2Is7R
+3km81iKkQowSgYIKwYBBQUHAQEEPjA8MDoGCCsGAQUFBzABhi5odHRwOi8vb2Nz
cC10ZXN0cmVmLnJvb3QtY2EudGktZGllbnN0ZS5kZS9vY3NwMA4GA1UdDwEB/wQE
AwIBBjBGBgNVHSAEPzA9MDsGCCqCFABMBIEjMC8wLQYIKwYBBQUHAgEWIWh0dHA6
Ly93d3cuZ2VtYXRpay5kZS9nby9wb2xpY2llczAPBgNVHRMBAf8EBTADAQH/MAoG
CCqGSM49BAMCA0cAMEQCIGJzLNFtIM9MMMkFWkUv+Z5xzhCmR/CCjIbzwQCbkVgJ
AiA8IFHJslZ76EpSSgKQkDdsFTOHeDXzjeDd+xBcm5IrIg==
-----END CERTIFICATE-----`

	anchorCert, err := brainpool.ParseCertificatePEM([]byte(anchorPEM))
	if err != nil {
		t.Fatalf("Failed to parse root certificate: %v", err)
	}

	crossCert, err := brainpool.ParseCertificatePEM([]byte(crossCertPEM))
	if err != nil {
		t.Fatalf("Failed to parse cross certificate: %v", err)
	}

	if got := len(crossCert.RawTBSCertificate); got != 665 {
		t.Errorf("len(RawTBSCertificate) = %d, want 665", got)
	}

	err = crossCert.CheckSignatureFrom(anchorCert)
	if err != nil {
		t.Fatalf("Cross certificate signature verification failed: %v", err)
	}
}
