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

package oidf

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"github.com/go-jose/go-jose/v4"
)

// Keys are the relying party's private keys, as functions: a key in an HSM serves as well as one in memory, and no
// private key part passes through this package (keys.md rule 1). gemSpec_IDP_FD A_23196 allows only P-256 keys for
// TLS authentication, ID token encryption and the entity statement's signature. A_28208 asks for kids in the UUIDv7
// format for newly created keys; the kids are taken as the host gives them.
type Keys struct {
	// Sign signs the entity statement and the signed JWKS, ES256 only. A crypto.Signer takes no context, so Sign
	// bounds its own operations (an HSM client's timeouts): a Sign that hangs holds up every signing after it.
	Sign    crypto.Signer
	SignKID string
	// SignBeside are the public keys the statement's jwks names beside Sign while the key changes: the next one at
	// least 24 hours before it signs (gemSpec_IDP_FedMaster A_28859), the last one for as long as another replica may
	// sign with it. The federation master has to know a key before a statement is signed with it.
	SignBeside []PublicKey
	// Decrypt agrees the content key of the ID token, ECDH-ES with A256GCM only (A_23194, A_23195).
	Decrypt    KeyAgreement
	DecryptKID string
	// DecryptBeside are ID token keys that are not published and decrypt all the same, by their kids: the next one
	// before any replica publishes it, the last one until the exp of the last statement that named it
	// (gemSpec_IDP_FD A_28209).
	DecryptBeside []DecryptionKey
	// Client authenticates the relying party at the IDP by self_signed_tls_client_auth. Its PrivateKey is a
	// crypto.Signer, and its Leaf is published as x5c (A_23183).
	Client    tls.Certificate
	ClientKID string
	// ClientBeside are the certificates published beside Client's: the next one before it is presented, for as long
	// as an IDP may keep a statement without it, the last one for as long as another replica may present it. An IDP
	// takes any certificate registered for the client (RFC 8705 section 2.2).
	ClientBeside []ClientCertificate
	// Master is the federation master's signing key as the host read it from [KeyFiles.MasterJWKPath]: the trust
	// anchor of a master the built-in table does not know. It is public, and nil for a master of the table.
	Master *Jwk
}

// PublicKey is a public key under its kid.
type PublicKey struct {
	Key crypto.PublicKey
	KID string
}

// DecryptionKey is an ID token key under its kid.
type DecryptionKey struct {
	Key KeyAgreement
	KID string
}

// ClientCertificate is a certificate for self_signed_tls_client_auth under the kid of its key.
type ClientCertificate struct {
	Leaf *x509.Certificate
	KID  string
}

// KeyAgreement is the ID token key: an elliptic-curve Diffie-Hellman key agreement, which ECDH-ES is. It is
// satisfied by *ecdh.PrivateKey and by an HSM wrapper.
type KeyAgreement interface {
	Public() crypto.PublicKey
	ECDH(remote *ecdh.PublicKey) ([]byte, error)
}

// ErrKeys is a set of keys New refuses.
var ErrKeys = errors.New("keys refused")

// check refuses keys the relying party cannot use as A_23196 requires, so that a wrong key stops the start instead
// of the first login (servers.md rule 17).
func (k Keys) check() error {
	kids := []string{k.SignKID, k.DecryptKID, k.ClientKID}
	for _, key := range k.SignBeside {
		kids = append(kids, key.KID)
	}
	for _, key := range k.DecryptBeside {
		kids = append(kids, key.KID)
	}
	for _, certificate := range k.ClientBeside {
		kids = append(kids, certificate.KID)
	}
	if slices.Contains(kids, "") {
		return fmt.Errorf("%w: every key needs its kid", ErrKeys)
	}
	// A kid selects one key (A_23195): two keys under one kid would leave the IDP to guess.
	slices.Sort(kids)
	if len(slices.Compact(kids)) != 3+len(k.SignBeside)+len(k.DecryptBeside)+len(k.ClientBeside) {
		return fmt.Errorf("%w: two keys share a kid", ErrKeys)
	}
	if err := k.checkKeys(); err != nil {
		return err
	}
	return k.checkBeside()
}

// checkBeside holds the keys of a change to what the ones in use are held to.
func (k Keys) checkBeside() error {
	for _, key := range k.SignBeside {
		if !isP256(key.Key) {
			return fmt.Errorf("%w: a key beside the signing key is no P-256 key", ErrKeys)
		}
	}
	for _, key := range k.DecryptBeside {
		if isNil(key.Key) {
			return fmt.Errorf("%w: a kid beside the ID token key has no key", ErrKeys)
		}
		if _, err := decryptionPublicKey(key.Key); err != nil {
			return err
		}
	}
	for _, certificate := range k.ClientBeside {
		if certificate.Leaf == nil || !isP256(certificate.Leaf.PublicKey) {
			return fmt.Errorf("%w: a certificate beside the client certificate is missing or not of a P-256 key", ErrKeys)
		}
	}
	return nil
}

// decrypts is the ID token key a kid names, the published one or one beside it (A_23195). A token without kid can
// only mean the published one.
func (k Keys) decrypts(kid string) (opaqueDecrypter, bool) {
	if kid == "" || kid == k.DecryptKID {
		return opaqueDecrypter{agreement: k.Decrypt, kid: k.DecryptKID}, true
	}
	for _, key := range k.DecryptBeside {
		if key.KID == kid {
			return opaqueDecrypter{agreement: key.Key, kid: key.KID}, true
		}
	}
	return opaqueDecrypter{}, false
}

// checkKeys is check without the kids.
func (k Keys) checkKeys() error {
	if isNil(k.Sign) {
		return fmt.Errorf("%w: no signing key", ErrKeys)
	}
	if !isP256(k.Sign.Public()) {
		return fmt.Errorf("%w: the signing key is no P-256 key", ErrKeys)
	}
	if isNil(k.Decrypt) {
		return fmt.Errorf("%w: no ID token key", ErrKeys)
	}
	if _, err := decryptionPublicKey(k.Decrypt); err != nil {
		return err
	}
	return checkClientCertificate(k.Client)
}

// checkClientCertificate takes a certificate whose key signs as a crypto.Signer, is P-256 and is the key of the
// Leaf that is presented and published.
func checkClientCertificate(certificate tls.Certificate) error {
	if certificate.Leaf == nil || len(certificate.Certificate) == 0 {
		return fmt.Errorf("%w: the client certificate has no parsed Leaf", ErrKeys)
	}
	if !bytes.Equal(certificate.Certificate[0], certificate.Leaf.Raw) {
		return fmt.Errorf("%w: the client certificate's Leaf is not the certificate it presents", ErrKeys)
	}
	signer, ok := certificate.PrivateKey.(crypto.Signer)
	if !ok || isNil(signer) {
		return fmt.Errorf("%w: the client certificate's key is no crypto.Signer", ErrKeys)
	}
	public, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || public.Curve != elliptic.P256() {
		return fmt.Errorf("%w: the client certificate's key is no P-256 key", ErrKeys)
	}
	if !public.Equal(certificate.Leaf.PublicKey) {
		return fmt.Errorf("%w: the client certificate is not of its key", ErrKeys)
	}
	return nil
}

// isNil reports a key that is missing, also as a nil pointer of a key type, whose Public would panic.
func isNil(key any) bool {
	if key == nil {
		return true
	}
	value := reflect.ValueOf(key)
	return value.Kind() == reflect.Pointer && value.IsNil()
}

func isP256(public crypto.PublicKey) bool {
	key, ok := public.(*ecdsa.PublicKey)
	return ok && key.Curve == elliptic.P256()
}

// decryptionPublicKey is the public half of the ID token key as a P-256 ECDH key; an HSM wrapper may give it as an
// ECDSA key of the same curve.
func decryptionPublicKey(agreement KeyAgreement) (*ecdh.PublicKey, error) {
	switch public := agreement.Public().(type) {
	case *ecdh.PublicKey:
		if public.Curve() == ecdh.P256() {
			return public, nil
		}
	case *ecdsa.PublicKey:
		if public.Curve == elliptic.P256() {
			return public.ECDH()
		}
	}
	return nil, fmt.Errorf("%w: the ID token key is no P-256 key", ErrKeys)
}

// encryptionPublicKey is the public half of the ID token key as the ECDSA key a JWK is made of.
func encryptionPublicKey(agreement KeyAgreement) (*ecdsa.PublicKey, error) {
	public, err := decryptionPublicKey(agreement)
	if err != nil {
		return nil, err
	}
	encryption, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), public.Bytes())
	if err != nil {
		return nil, fmt.Errorf("%w: the ID token key: %w", ErrKeys, err)
	}
	return encryption, nil
}

// thumbprint is the RFC 7638 SHA-256 thumbprint of public, base64url without padding: the kid of a key whose
// configuration names none. A registered relying party's kid is what the master knows it by, so it must not change
// with the library behind it.
func thumbprint(public crypto.PublicKey) (string, error) {
	sum, err := (&jose.JSONWebKey{Key: public}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("%w: thumbprint: %w", ErrKeys, err)
	}
	return base64.RawURLEncoding.EncodeToString(sum), nil
}

// publishedKeys are the public keys the entity statement names: the signing key in its jwks, and in the
// openid_relying_party jwks the ID token key (A_23194) and the client certificate as x5c (A_23183), each followed by
// those beside it. The ID token key is the only one to encrypt to: an IDP takes any key of use enc it finds
// (gemSpec_IDP_Sek A_23193-01), and one that is on its way in or out is not to be chosen.
func (k Keys) publishedKeys() (statement, relyingParty *jose.JSONWebKeySet, err error) {
	encryption, err := encryptionPublicKey(k.Decrypt)
	if err != nil {
		return nil, nil, err
	}
	statement = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: k.Sign.Public(), KeyID: k.SignKID, Use: "sig", Algorithm: string(jose.ES256)},
	}}
	relyingParty = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: encryption, KeyID: k.DecryptKID, Use: "enc", Algorithm: string(jose.ECDH_ES)},
		{
			Key: k.Client.Leaf.PublicKey, KeyID: k.ClientKID, Use: "sig", Algorithm: string(jose.ES256),
			Certificates: []*x509.Certificate{k.Client.Leaf},
		},
	}}
	for _, key := range k.SignBeside {
		statement.Keys = append(statement.Keys, jose.JSONWebKey{Key: key.Key, KeyID: key.KID, Use: "sig", Algorithm: string(jose.ES256)})
	}
	for _, certificate := range k.ClientBeside {
		relyingParty.Keys = append(relyingParty.Keys, jose.JSONWebKey{
			Key: certificate.Leaf.PublicKey, KeyID: certificate.KID, Use: "sig", Algorithm: string(jose.ES256),
			Certificates: []*x509.Certificate{certificate.Leaf},
		})
	}
	return statement, relyingParty, nil
}
