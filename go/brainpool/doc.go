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

// Package brainpool implements the Brainpool elliptic curves (RFC 5639) as
// the gematik Telematikinfrastruktur uses them, for public data: the curves
// themselves, and the certificates and public keys on them that the standard
// library refuses. Nothing here takes a private key, and the package builds
// none of the code that does; a test holds it to that.
//
// Everything that takes a private key is in package private: signing, ECDH,
// key generation and the parsing of private keys. Package josebp is the JOSE
// layer over both.
//
// # What an audit reads
//
// A program that only verifies builds this package alone: curves.go and
// x509.go, 488 lines with this file left out. Verification itself is the
// standard library's crypto/ecdsa.Verify over these curves.
//
// A program that signs, agrees on a key or reads a private key also builds
// package private (300 lines beside its doc.go) and the constant-time core:
// internal/bp256, 765 lines written by hand, and its fields in
// internal/bp256/fiat, 284 lines by hand around 3637 generated ones.
//
// # Arithmetic
//
// The curves run on the deprecated big.Int arithmetic of crypto/elliptic,
// reached through an isomorphism onto the twisted t1 curves. It is not
// constant-time, which is fine for public data. Package private keeps a
// brainpoolP256r1 secret away from it.
//
// # Where to look
//
//	curves.go   P256r1/P384r1/P512r1, the curve table, the rcurve isomorphism
//	x509.go     ParseCertificate, ValidatePublicKey, MarshalPKIXPublicKey
//	private/    private keys: SignFunc, ECDH, GenerateKey, the key parsers
//	josebp/     JWS, JWE (ECDH-ES), JWK over these curves
//	internal/bp256/  the constant-time brainpoolP256r1 core and its fiat fields
//
// README.md carries the full security posture and references.
package brainpool
