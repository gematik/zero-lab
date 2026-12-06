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

package hsm

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
)

type publicKeyResponse struct {
	PublicKeyPEM string `json:"publicKeyPem"`
	PublicKeyDER []byte `json:"publicKeyDer"`
	JWKJSON      string `json:"jwkJson"`
}

type signRequest struct {
	KeyID     string `json:"keyId"`
	Data      []byte `json:"data"`
	Algorithm string `json:"algorithm"`
}

type signResponse struct {
	Signature []byte `json:"signature"`
	KeyID     string `json:"keyId"`
}

// Signer returns a [crypto.Signer] for the ECDSA key keyID, P-256 or P-384, with its public
// key fetched now. Sign takes a digest and returns an ASN.1 DER signature, as crypto.Signer
// has it; each signature is verified against the public key before it is returned.
func (c *Client) Signer(ctx context.Context, keyID string) (crypto.Signer, error) {
	if err := servable("GetPublicKey", keyID); err != nil {
		return nil, err
	}
	var resp publicKeyResponse
	if err := c.call(ctx, "GetPublicKey", keyID, http.MethodGet, "/v1/keys/"+keyID, nil, &resp); err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKIXPublicKey(resp.PublicKeyDER)
	if err != nil {
		return nil, fmt.Errorf("hsm: GetPublicKey with %s: %w", keyID, err)
	}
	public, ok := parsed.(*ecdsa.PublicKey)
	if !ok || (public.Curve != elliptic.P256() && public.Curve != elliptic.P384()) {
		return nil, fmt.Errorf("hsm: GetPublicKey with %s: not an ECDSA key on P-256 or P-384", keyID)
	}
	return &signer{client: c, keyID: keyID, public: public}, nil
}

type signer struct {
	client *Client
	keyID  string
	public *ecdsa.PublicKey
}

func (s *signer) Public() crypto.PublicKey { return s.public }

// Sign signs digest, which opts names the hash of; rand is not used, the HSM draws its own.
// crypto.Signer carries no context, so the call is bounded by the client's CallTimeout.
func (s *signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() == 0 || len(digest) != opts.HashFunc().Size() {
		return nil, fmt.Errorf("hsm: Sign with %s: a digest of the hash opts names is needed", s.keyID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.client.timeout)
	defer cancel()
	var resp signResponse
	err := s.client.call(ctx, "Sign", s.keyID, http.MethodPost, "/v1/sign", signRequest{
		KeyID:     s.keyID,
		Data:      digest,
		Algorithm: "NONE",
	}, &resp)
	if err != nil {
		return nil, err
	}
	if resp.KeyID != "" && resp.KeyID != s.keyID {
		return nil, fmt.Errorf("hsm: Sign with %s: the answer names another key", s.keyID)
	}
	der, err := fromP1363(resp.Signature, (s.public.Curve.Params().BitSize+7)/8)
	if err != nil {
		return nil, fmt.Errorf("hsm: Sign with %s: %w", s.keyID, err)
	}
	if !ecdsa.VerifyASN1(s.public, digest, der) {
		return nil, fmt.Errorf("hsm: Sign with %s: the signature does not verify under the key", s.keyID)
	}
	return der, nil
}

// fromP1363 turns r||s, each size bytes, into the DER SEQUENCE of two INTEGERs.
func fromP1363(raw []byte, size int) ([]byte, error) {
	if len(raw) != 2*size {
		return nil, errors.New("the signature is not r||s of the curve's size")
	}
	r, s := new(big.Int).SetBytes(raw[:size]), new(big.Int).SetBytes(raw[size:])
	if r.Sign() == 0 || s.Sign() == 0 {
		return nil, errors.New("the signature has a zero component")
	}
	return asn1.Marshal(struct{ R, S *big.Int }{r, s})
}
