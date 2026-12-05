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

import "time"

// Code is a result code of spec/pki-validation's web profile, by its snake_case name.
type Code string

// The codes, each with the rule that gives it.
const (
	Valid                         Code = "valid"
	ChainIncomplete               Code = "chain_incomplete"                // TLSV-020
	NotYetValid                   Code = "not_yet_valid"                   // TLSV-021
	Expired                       Code = "expired"                         // TLSV-021
	KeyUsageMismatch              Code = "key_usage_mismatch"              // TLSV-022
	SignatureAlgorithmNotAllowed  Code = "signature_algorithm_not_allowed" // TLSV-023
	SignatureInvalid              Code = "signature_invalid"               // TLSV-023
	NameMismatch                  Code = "name_mismatch"                   // TLSV-024, TLSV-043
	KeyNotAdmissible              Code = "key_not_admissible"              // TLSV-041, TLSV-042
	UnrecognizedCriticalExtension Code = "unrecognized_critical_extension" // PATH-004
	Revoked                       Code = "revoked"                         // TLSV-044
	ValidityTooLong               Code = "validity_too_long"               // TLSV-045
	// Invalid is a finding the spec has no code of its own for.
	Invalid Code = "invalid"
)

// The warnings of the web profile's deviations (spec/pki-validation, Deviations).
const (
	// WarningKeyPhasedOut (TLSV-041): an end-entity RSA key of 2048 to 2999 bits, accepted though below
	// A_28976's 3000.
	WarningKeyPhasedOut = "key_phased_out"
	// WarningRevocationUnavailable (TLSV-044): no source gave the end entity's revocation status, and the
	// server was accepted without one (A_27857-02).
	WarningRevocationUnavailable = "revocation_unavailable"
)

// Verdict is what a check concluded about a server.
type Verdict struct {
	// Code is [Valid] when the server may be trusted.
	Code Code
	// Detail says why, in words.
	Detail string
	// Warnings never decide.
	Warnings []string
	// ReusableUntil is the instant from which an accepted verdict may no longer be reused (TLSV-050,
	// TLSV-051); zero for a refusal, which is never reused, and for a verdict that rests on no revocation
	// status.
	ReusableUntil time.Time
}

// Valid says whether the server may be trusted.
func (v Verdict) Valid() bool { return v.Code == Valid }

func refuse(code Code, detail string) Verdict {
	return Verdict{Code: code, Detail: detail}
}

// refusedError ends a handshake whose server was refused; crypto/tls sends the fatal alert (TLSV-002).
type refusedError struct {
	verdict Verdict
}

func (e *refusedError) Error() string {
	return "egress: server refused: " + string(e.verdict.Code) + ": " + e.verdict.Detail
}
