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

// Package private holds every operation of go/brainpool that takes a private
// key: signing, ECDH, key generation and the parsing of private keys. It is
// apart from the root package so that a program that only verifies builds
// none of it.
//
// # Constant-time posture
//
// Only operations on a secret scalar need a constant-time implementation,
// and only brainpoolP256r1 — the curve gematik issues software-held keys
// on — has one, the formally-verified core in internal/bp256:
//
//	operation                              secret   implementation
//	ECDSA sign (SignFuncPrivateKey)        k, d     internal/bp256, RFC 6979 nonce, low-s
//	ECDH                                   d        internal/bp256
//	public key from private (parse, GenerateKey)  d  internal/bp256
//	brainpoolP384r1 / P512r1, everything   —        standard library generic path
//
// The generic path is the root package's curves over the big.Int arithmetic
// of crypto/elliptic; it is fine for the curves that never hold a software
// key. A peer's public key passes the root package's ValidatePublicKey
// before any arithmetic.
//
// # Where to look
//
//	keys.go     ParsePrivateKeyPEM, ParsePKCS8PrivateKey, ParseECPrivateKey
//	sign.go     SignFunc, SignFuncPrivateKey, ECDH, GenerateKey; the only callers of internal/bp256
//
// The module's README.md carries the full security posture and references.
package private
