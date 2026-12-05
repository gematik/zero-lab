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

// Package egress is the client side of a server's connections to the internet (servers.md rule 30): the web
// profile of spec/pki-validation for TLS, and the egress client that carries every outbound fetch to an
// external host. The TI's own PKI is tipki's; this package depends on none of it, as the internet profile is
// hardened apart from the TI's.
//
// A server builds its options from its configuration and hands the client to every library that fetches
// from the internet:
//
//	opts, err := egress.OptionsFromHost(os.Getenv, os.ReadFile, egress.HostVariables("PEP"), logger)
//	logger.Info("egress", "options", opts)
//	client, err := egress.NewClient(30*time.Second, opts)
//
// The egress client ([NewClient]) goes out over https, and over plain http only for a request marked
// [SelfVerifying]: OCSP, CRLs and the TSL, which prove themselves by their signatures; such a request follows
// no redirect. A forward proxy comes from HTTPS_PROXY, HTTP_PROXY and NO_PROXY, its credentials from a file;
// https passes it by CONNECT, so TLS ends at the origin and no CA of the proxy is accepted. [NewTransport] is
// the same verification without the rule for plain http and without the proxy, for a peer of the deployment
// the host configured itself.
//
// The host owns the transport and this package owns trust: the host dials and chooses the profile of each
// endpoint (TLSV-001); the package builds the tls.Config whose VerifyConnection decides. crypto/tls verifies
// the path against the system's roots, and VerifyConnection adds the profile's keys, name, validity period
// and revocation: the stapled OCSP response, the OCSP responder, the CRL. The OCSP and the CRL fetches of a
// handshake each have their share of time ([Options.OCSPTimeout], [Options.CRLTimeout]); the transport's TLS
// handshake timeout covers both.
//
// Two rules deviate from gemSpec_Krypt, as spec/pki-validation's Deviations record: an end entity with RSA
// 2048 to 2999 bits is accepted with the warning [WarningKeyPhasedOut] (A_28976 asks for 3000), and a server
// whose revocation status no source gives is accepted with [WarningRevocationUnavailable] (A_27857-02
// requires one); a revoked status still refuses. [Options.Observe] hears every verdict with its warnings, and
// the options of [OptionsFromHost] log them. A host that needs the strict rules builds a [WebVerifier] of its
// own ([SystemWebCheck], [NewHTTPFetcher]), calls [WebVerifier.Verify] from its VerifyConnection after the one
// of [WebVerifier.ClientConfig], and refuses a verdict with either warning.
//
// Accepted verdicts are reused for the same chain and host until the earliest of notAfter, the status's
// nextUpdate and 24 hours (TLSV-050, TLSV-051), at most 1024 of them, with their warnings; refusals never,
// nor a verdict that rests on no revocation status.
//
// Where crypto/tls cannot do what spec/pki-validation/testdata/handshake.json lists:
//
//   - TLS 1.3 cipher suites are not configurable: TLS_CHACHA20_POLY1305_SHA256 is offered as well. A
//     connection that negotiates it is refused in VerifyConnection, so it is offered but never accepted
//     (TLSV-011).
//   - The client's signature_algorithms are not configurable. crypto/tls also offers Ed25519, ML-DSA and
//     ecdsa_secp521r1_sha512, and the SHA-1 schemes when the process runs with GODEBUG=tlssha1=1. The
//     server signs with its certificate's key, which the profile admits only on P-256, P-384 or RSA, so
//     Ed25519, ML-DSA and P-521 signatures cannot be accepted; in TLS 1.2 a P-256 key may sign with
//     SHA-384 or SHA-512, a pairing TLSV-013 does not list but whose hashes it allows (TLSV-013).
//   - An IP-address host is refused: crypto/tls sends no SNI for it and reports no server name to
//     VerifyConnection, so there is no reference identity to check (TLSV-024).
//
// The configuration sets no ClientSessionCache, so the client never resumes (TLSV-014). A host that adds
// one still has every resumed handshake checked, as crypto/tls calls VerifyConnection on resumption too.
// Go cannot make a tls.Config immutable: no option of this package turns a rule off, but a host that
// clears VerifyConnection or RootCAs on the returned configuration does.
package egress
