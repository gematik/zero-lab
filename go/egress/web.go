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
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

var oidKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}

// WebCheck is spec/pki-validation's web profile over one set of roots: a server on the internet, verified
// against the host system's roots with the requirements gematik and the ZETA SDK add (TLSV-040 to 045). It
// holds no mutable state and may be used concurrently.
type WebCheck struct {
	roots *x509.CertPool
}

// NewWebCheck is the check over roots and only those: a bundle the host declares as its trust source, or a
// test's own root in place of the system's (TLSV-040).
func NewWebCheck(roots []*x509.Certificate) *WebCheck {
	pool := x509.NewCertPool()
	for _, root := range roots {
		pool.AddCert(root)
	}
	return &WebCheck{roots: pool}
}

// SystemWebCheck is the check over the host system's default roots, as crypto/x509 reads them
// (TLSV-040); in a container, the distribution's bundle.
func SystemWebCheck() (*WebCheck, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("egress: system roots: %w", err)
	}
	return &WebCheck{roots: pool}, nil
}

// verify judges the server that presented chain (DER, end entity first) for a connection to host, at now,
// with the OCSP response it stapled, nil if none; fetch reaches its responder and CRL host, asked only about
// a server that passed everything else.
func (c *WebCheck) verify(ctx context.Context, chain [][]byte, host string, stapled []byte, now time.Time, fetch Fetcher) Verdict {
	if len(chain) == 0 {
		return refuse(ChainIncomplete, "the server sent no certificate")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return refuse(Invalid, "the end entity does not parse: "+err.Error())
	}
	intermediates := x509.NewCertPool()
	var sent []*x509.Certificate
	for _, der := range chain[1:] {
		// TLSV-020: a certificate the path does not need is ignored, one that does not parse too.
		if cert, err := x509.ParseCertificate(der); err == nil {
			intermediates.AddCert(cert)
			sent = append(sent, cert)
		}
	}
	paths, err := leaf.Verify(x509.VerifyOptions{
		Roots:         c.roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return pathRefusal(err, leaf, sent, c.roots, now)
	}
	return judgePaths(ctx, leaf, paths, host, stapled, now, fetch)
}

// judgePaths judges leaf over the paths crypto/x509 built for it, each from leaf to an anchor.
//
// TLSV-023 and TLSV-042 depend on the path, the other rules on the end entity alone: the first path without
// a weak signature and whose CAs' keys are admissible is taken, and its first CA below the anchor is the
// issuer revocation asks about. When no path qualifies, the first path's finding is the result. crypto/x509
// refuses a weak signature while it builds a path, but over SystemWebCheck's roots on macOS and Windows it
// takes the platform verifier's paths, whose policy on signatures is the platform's.
func judgePaths(ctx context.Context, leaf *x509.Certificate, paths [][]*x509.Certificate, host string, stapled []byte, now time.Time, fetch Fetcher) Verdict {
	firstWeak := ""
	paths = slices.DeleteFunc(paths, func(path []*x509.Certificate) bool {
		weak := weakIn(path)
		if firstWeak == "" {
			firstWeak = weak
		}
		return weak != ""
	})
	if len(paths) == 0 {
		return refuse(SignatureAlgorithmNotAllowed, firstWeak)
	}
	if !signs(leaf) {
		return refuse(KeyUsageMismatch, "keyUsage without digitalSignature")
	}
	key := keyOf(leaf)
	if !key.admissible() {
		return refuse(KeyNotAdmissible, "end entity key "+key.String())
	}
	index := slices.IndexFunc(paths, func(path []*x509.Certificate) bool { return inadmissibleCA(path) == nil })
	if index < 0 {
		ca := inadmissibleCA(paths[0])
		return refuse(KeyNotAdmissible, fmt.Sprintf("CA %q key %s", ca.Subject.CommonName, keyOf(ca)))
	}
	path := paths[index]
	if !namesHost(leaf, host) {
		return refuse(NameMismatch, host+" is not a dNSName or iPAddress of the certificate")
	}
	if len(path) < 2 {
		return refuse(Invalid, "the end entity is itself an anchor; no issuer vouches for its status")
	}
	verdict := revocation(ctx, leaf, path[1], stapled, now, fetch)
	if key.phasedOut() {
		verdict.Warnings = append([]string{WarningKeyPhasedOut}, verdict.Warnings...)
	}
	return verdict
}

// weakIn names the first weak signature below the anchor of path.
func weakIn(path []*x509.Certificate) string {
	for _, cert := range path[:max(len(path)-1, 0)] {
		if weak := weakSignature(cert); weak != "" {
			return weak
		}
	}
	return ""
}

// inadmissibleCA is the first CA between the end entity and the anchor whose key TLSV-042 does not admit.
func inadmissibleCA(path []*x509.Certificate) *x509.Certificate {
	if len(path) < 3 {
		return nil
	}
	for _, ca := range path[1 : len(path)-1] {
		if !keyOf(ca).admissible() {
			return ca
		}
	}
	return nil
}

// pathRefusal names what kept crypto/x509 from building a path. An unknown authority hides why each
// candidate failed, so the presented certificates are walked by name from the end entity to find it.
// A weak signature on the way decides only once the walk reaches an anchor (TLSV-020 before TLSV-023);
// crypto/x509 refuses the weak link itself, so the anchor is asked of the first certificate above it.
func pathRefusal(err error, leaf *x509.Certificate, sent []*x509.Certificate, roots *x509.CertPool, now time.Time) Verdict {
	if invalid, ok := errors.AsType[x509.CertificateInvalidError](err); ok {
		switch invalid.Reason {
		case x509.Expired:
			return validityRefusal(invalid.Cert, now, err)
		case x509.IncompatibleUsage:
			return refuse(KeyUsageMismatch, err.Error())
		}
		return refuse(Invalid, err.Error())
	}
	if _, ok := errors.AsType[x509.UnhandledCriticalExtension](err); ok {
		return refuse(UnrecognizedCriticalExtension, err.Error())
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); !ok {
		return refuse(Invalid, err.Error())
	}
	visited := []*x509.Certificate{leaf}
	weakLink := ""
	for cert := leaf; ; {
		weak := weakSignature(cert)
		if weakLink == "" {
			weakLink = weak
		}
		index := slices.IndexFunc(sent, func(candidate *x509.Certificate) bool {
			return string(candidate.RawSubject) == string(cert.RawIssuer) && !slices.Contains(visited, candidate)
		})
		if index < 0 {
			if weakLink != "" && weak == "" && reachesAnchor(cert, roots, now) {
				return refuse(SignatureAlgorithmNotAllowed, weakLink)
			}
			return refuse(ChainIncomplete, err.Error())
		}
		parent := sent[index]
		if weak == "" {
			if signatureErr := cert.CheckSignatureFrom(parent); signatureErr != nil {
				return signatureRefusal(signatureErr, parent)
			}
			if now.Before(parent.NotBefore) || now.After(parent.NotAfter) {
				return validityRefusal(parent, now, err)
			}
		}
		visited = append(visited, parent)
		cert = parent
	}
}

// signatureRefusal names why parent's signature on a certificate below it does not hold.
func signatureRefusal(err error, parent *x509.Certificate) Verdict {
	switch {
	case errors.Is(err, x509.ErrUnsupportedAlgorithm):
		return refuse(SignatureAlgorithmNotAllowed, err.Error())
	case !keyOf(parent).admissible():
		return refuse(KeyNotAdmissible, fmt.Sprintf("CA %q key %s", parent.Subject.CommonName, keyOf(parent)))
	}
	if _, insecure := errors.AsType[x509.InsecureAlgorithmError](err); insecure {
		return refuse(SignatureAlgorithmNotAllowed, err.Error())
	}
	if _, constraint := errors.AsType[x509.ConstraintViolationError](err); constraint {
		return refuse(Invalid, err.Error())
	}
	return refuse(SignatureInvalid, err.Error())
}

// reachesAnchor reports whether crypto/x509 builds a path from cert to one of roots.
func reachesAnchor(cert *x509.Certificate, roots *x509.CertPool, now time.Time) bool {
	_, err := cert.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err == nil
}

func validityRefusal(cert *x509.Certificate, now time.Time, err error) Verdict {
	if cert != nil && now.Before(cert.NotBefore) {
		return refuse(NotYetValid, err.Error())
	}
	return refuse(Expired, err.Error())
}

// signs is TLSV-022's key usage, where present, with digitalSignature.
func signs(cert *x509.Certificate) bool {
	present := slices.ContainsFunc(cert.Extensions, func(ext pkix.Extension) bool { return ext.Id.Equal(oidKeyUsage) })
	return !present || cert.KeyUsage&x509.KeyUsageDigitalSignature != 0
}

// namesHost is TLSV-043: a dNSName as TLSV-024 compares it, the commonName unread; an IP address only an
// iPAddress of the same bytes.
func namesHost(cert *x509.Certificate, host string) bool {
	host = strings.TrimSuffix(host, ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && slices.ContainsFunc(cert.IPAddresses, func(named net.IP) bool {
			addr, ok := netip.AddrFromSlice(named)
			return ok && addr == ip
		})
	}
	return slices.ContainsFunc(cert.DNSNames, func(presented string) bool { return dnsNameMatches(presented, host) })
}

// key is a public key as the web profile judges it: an ECDSA curve by name, or an RSA modulus by length.
type key struct {
	curve string
	bits  int
}

func keyOf(cert *x509.Certificate) key {
	switch public := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return key{curve: public.Params().Name}
	case *rsa.PublicKey:
		return key{bits: public.N.BitLen()}
	}
	return key{}
}

// admissible is TLSV-041 for an end entity and TLSV-042 for a CA, which share a floor: P-256, P-384, or RSA
// from 2048 bits.
func (k key) admissible() bool { return k.curve == "P-256" || k.curve == "P-384" || k.bits >= 2048 }

// phasedOut is TLSV-041: an RSA key below A_28976's 3000 bits, admitted with [WarningKeyPhasedOut].
func (k key) phasedOut() bool { return k.bits > 0 && k.bits < 3000 }

func (k key) String() string {
	switch {
	case k.curve != "":
		return "ECDSA " + k.curve
	case k.bits > 0:
		return fmt.Sprintf("RSA %d", k.bits)
	}
	return "of a type not admitted"
}

// weakSignatures are TLSV-023's SHA-1, MD5 and SHA-224 signatures, by algorithm OID.
var weakSignatures = map[string]string{
	"1.2.840.113549.1.1.5":  "SHA-1 with RSA",
	"1.2.840.113549.1.1.4":  "MD5 with RSA",
	"1.2.840.113549.1.1.14": "SHA-224 with RSA",
	"1.2.840.10045.4.1":     "ECDSA with SHA-1",
	"1.2.840.10045.4.3.1":   "ECDSA with SHA-224",
}

// weakSignature says that cert is signed with one of TLSV-023's weak algorithms, read from the certificate's
// outer signature algorithm; empty when it is not.
func weakSignature(cert *x509.Certificate) string {
	var outer struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	name, weak := "an algorithm that does not decode", true
	// Parsed certificates were DER already; an outer structure that does not decode is no certificate to
	// trust.
	if _, err := asn1.Unmarshal(cert.Raw, &outer); err == nil {
		name, weak = weakSignatures[outer.Algorithm.Algorithm.String()]
	}
	if !weak {
		return ""
	}
	return fmt.Sprintf("%q is signed with %s", cert.Subject.CommonName, name)
}

// dnsNameMatches compares a presented name with the reference host case-insensitively in ASCII (TLSV-024):
// a wildcard is "*" as the whole leftmost label and stands for exactly one label, under at least two.
func dnsNameMatches(presented, host string) bool {
	presented = strings.TrimSuffix(presented, ".")
	notASCII := func(r rune) bool { return r >= utf8.RuneSelf }
	if presented == "" || strings.ContainsFunc(presented, notASCII) || strings.ContainsFunc(host, notASCII) {
		return false
	}
	rest, wildcard := strings.CutPrefix(presented, "*.")
	if !wildcard {
		return !strings.Contains(presented, "*") && strings.EqualFold(presented, host)
	}
	if strings.Contains(rest, "*") || !strings.Contains(rest, ".") {
		return false
	}
	first, parent, ok := strings.Cut(host, ".")
	return ok && first != "" && strings.EqualFold(parent, rest)
}
