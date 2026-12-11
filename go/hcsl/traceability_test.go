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

package hcsl

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// specification is the version the registry was read from; a requirement's
// permalink is this address with its identifier as the fragment.
const (
	specification     = "gemF_HCSL 1.0.0"
	specificationLink = "https://gemspec.gematik.de/docs/gemF/gemF_HCSL/gemF_HCSL_V1.0.0/"
)

// requirement is one requirement of gemF_HCSL: what it asks in a sentence of
// our own, the tests that prove what the package keeps of it, and what is
// not kept with the reason. A requirement without tests is not kept at all.
type requirement struct {
	id    string
	asks  string
	tests []string
	left  string
}

const (
	issuer   = "the issuer's: the package makes the list it is asked for and knows no certificate, schedule or store"
	positive = "the positive list (hpl1) is not built, no user of the module reads one yet; Parse refuses it"
	document = "the CBOR documents are not built, no user of the module reads them yet, and the standard library has no CBOR"
	fetching = "the client's: the package does no I/O and reads no clock"
)

// requirements are all requirements of gemF_HCSL 1.0.0, in the order of the
// document. TRACEABILITY.md is generated from them; TestTraceability keeps
// both in step with the tests.
var requirements = []requirement{
	{id: "A_30289", asks: "A TSP may place its HCSL duties in components of its own, as long as clients see the same HTTP interface.", left: issuer},
	{id: "A_28953", asks: "The SKI of a CA, which its certificates name as AKI, is 160 bits long.", left: "the TSP's PKI; the header's AKI and SKI are 20 bytes by their type (A_28696)"},
	{
		id: "A_23191", asks: "A TSP makes both lists of each CA every ten minutes and publishes them as hpl- or hnl-, the time and the AKI in lowercase hex.",
		tests: []string{"TestA_23191_AListIsNamedByItsTimeAndItsIssuerInLowercaseHex", "TestA_28695_AListIsHeaderBodyAndTwoSignatures"},
		left:  "making and serving lists on a schedule is " + issuer + "; the positive list's name comes with the positive list",
	},
	{id: "A_28972", asks: "Lists and their deltas stay available to clients for at least a week.", left: issuer},
	{id: "A_28694", asks: "A TSP publishes the CA and OCSP signer certificates as a CBOR array in hcsl-certs.cbor.", left: document},
	{id: "A_28952", asks: "A TSP publishes per CA a CBOR map `hcsl-config-<aki>.cbor` with the start, delay and period of its lists.", left: document},
	{
		id: "A_28695", asks: "A list is its header, its body and a trailer of two signatures, one after the other.",
		tests: []string{
			"TestA_28695_AListIsHeaderBodyAndTwoSignatures", "TestA_28695_AListThatIsWrittenIsReadBackTheSame",
			"TestA_28695_EveryCutOfAListIsRefused", "TestA_28696_WhatIsNoListIsRefused", "FuzzParse",
		},
	},
	{
		id: "A_28696", asks: "The header is the magic bytes of the kind of list, the time as 64 bits big-endian, AKI and SKI of the signing certificate and the length of an entry from 1 to 32.",
		tests: []string{
			"TestA_28696_TheHeaderCarriesTimeIssuerKeyAndLength", "TestA_28696_WhatIsNoListIsRefused",
			"TestA_28695_AListIsHeaderBodyAndTwoSignatures", "FuzzParse",
		},
		left: positive + "; that AKI and SKI are those of the signing certificate is the issuer's to fill in and the caller's to compare",
	},
	{id: "A_28702", asks: "The body of a positive list is the count and the sorted, shortened hashes of the valid certificates, at the shortest length at which they part from the revoked ones.", left: positive},
	{
		id: "A_28714", asks: "The body of a negative list is the count and the sorted hashes of the revoked certificates without doubles, shortened and bounded by the lowest and the highest value.",
		tests: []string{
			"TestA_28714_AHashIsOnTheListOrNot", "TestA_28714_AHashThatIsABoundIsNotASecondEntry",
			"TestA_28714_ABodyThatIsNotSortedAndBoundedIsRefused",
			"TestA_28695_AListIsHeaderBodyAndTwoSignatures", "TestA_28696_WhatIsNoListIsRefused", "FuzzParse",
		},
		left: "which certificates are revoked and the shortest length at which their hashes part from the valid ones are " + issuer + "; New takes the hashes and the length",
	},
	{
		id: "A_28717", asks: "The trailer is two ECDSA signatures with SHA-256 by the OCSP identity, each r and s as 64 bytes: over header and body, and over header and root.",
		tests: []string{"TestA_28717_TheSignaturesArePlainOverHeaderAndBodyAndOverHeaderAndRoot", "TestA_28717_OnlyAnECDSASignatureOnP256SignsAList"},
		left:  "kept as far as A_28722 takes it over for the negative list; the root of the positive list (A_28718) is not built",
	},
	{id: "A_28718", asks: "The root of a positive list is that of a hash tree over the hashes of its entries, an odd node going up unchanged.", left: positive},
	{
		id: "A_28722", asks: "The trailer of a negative list is made like that of a positive list, with the root of A_28723.",
		tests: []string{"TestA_28722_BothSignaturesAreOfTheKey", "TestA_28717_TheSignaturesArePlainOverHeaderAndBodyAndOverHeaderAndRoot"},
	},
	{
		id: "A_28723", asks: "The root of a negative list is that of a hash tree whose leaves are the hashes of each entry joined with the next, an odd node going up unchanged.",
		tests: []string{"TestA_28723_TheRootIsOverNeighbours", "TestA_28723_ASignatureOverAnotherRootIsRefused", "TestA_28717_TheSignaturesArePlainOverHeaderAndBodyAndOverHeaderAndRoot"},
	},
	{id: "A_28946", asks: "A TSP makes the delta from the list before after every new list and may make further ones.", left: "when deltas are made and served is " + issuer + "; List.Delta makes the one between any two lists (A_28947)"},
	{
		id: "A_28947", asks: "A delta between two lists of one kind and length is a byte d, the target's header, the source's time, the added and the removed entries each after their count, and the target's signatures, named `d-<kind>-<source time>-<target time>-<aki>`.",
		tests: []string{
			"TestA_28947_ADeltaMakesTheNextListOutOfTheOneBefore", "TestA_28947_ADeltaOfAnotherListIsNotApplied",
			"TestA_28947_WhatIsNoDeltaIsRefused", "TestA_28947_TheListADeltaLeadsToIsTheWholeList", "FuzzApply",
		},
		left: "deltas of positive lists (d-hpl-): " + positive,
	},
	{id: "A_28706", asks: "A TSP keeps per CA the greatest entry length it has used and starts the search for the next list's length there.", left: issuer},
	{id: "A_29028", asks: "When the entry length of a CA grows, the TSP starts over with a new configuration document and a new start time.", left: issuer},
	{id: "A_30389", asks: "The new start time is chosen so that no list of the new series falls on a time of the old one within a month.", left: issuer},
	{id: "A_30293", asks: "A certificate that is valid in time and answered neither good nor revoked belongs on the negative list until it is answered good.", left: issuer},
	{id: "A_28711", asks: "A client finds out whether a CA offers lists by fetching its `hcsl-config-<aki>.cbor`.", left: fetching + "; " + document},
	{id: "A_30287", asks: "A client reads the configuration document and ignores pairs it does not know.", left: document},
	{id: "A_30288", asks: "A client checks type, AKI, delay and period of the configuration document, discards it with an alarm when one fails, and raises an alarm when the start lies ahead.", left: document},
	{id: "A_28954", asks: "A client fetches the list of the latest period first and then brings it up to date with a delta every period.", left: fetching + "; Name and DeltaName give the names to fetch, List.Apply the update"},
	{id: "A_30330", asks: "After a downtime a client catches up through the deltas, on one connection, or fetches the whole list after more than 48 hours.", left: fetching},
	{id: "A_30331", asks: "A client tells a download that failed below HTTP, with an HTTP error and with 404 apart, and after repeated 404s reads the configuration anew.", left: fetching},
	{id: "A_30386", asks: "The provider of a service that is a client has measures in place that follow up its local alarms.", left: "the operator's organisation"},
	{id: "A_28959", asks: "A client may fetch hcsl-certs.cbor and uses a certificate from it only after validating it against the TI's PKI and its validity in time.", left: document + "; List.Verify takes the public key, and which certificate it is from, validated with the TI's PKI, is the caller's"},
	{
		id: "A_29029", asks: "A client verifies the first signature of a list it fetched or brought up to date, in a restricted runtime the second as well, and does not use a list that fails.",
		tests: []string{"TestA_29029_AListIsUsedOnlyWithBothSignatures", "TestA_28722_BothSignaturesAreOfTheKey", "TestA_28947_ADeltaMakesTheNextListOutOfTheOneBefore"},
		left:  "List.Verify checks both signatures; calling it on what Parse and List.Apply return, the alarm and keeping a list that fails out of use are the caller's",
	},
	{id: "A_29030", asks: "A client does not use a list older than an hour and raises an alarm for one from the future, which it still uses.", left: fetching + "; the caller compares List.Time with its clock"},
	{id: "A_29031", asks: "After both checks a client makes the list's data available for status checks and uses none older than 60 minutes.", left: fetching + "; List.Contains searches the sorted body as it is"},
	{id: "A_30387", asks: "A certificate's chain to the TI's PKI is verified before its status is looked up in a list.", left: "the caller's certificate validation; the package sees hashes, no certificates"},
	{id: "A_28957", asks: "On a positive list a certificate counts as revoked unless a list of its CA no older than 60 minutes holds its shortened hash.", left: positive},
	{
		id: "A_28958", asks: "On a negative list a certificate counts as revoked unless a list of its CA no older than 60 minutes is there and does not hold its shortened hash.",
		tests: []string{"TestA_28714_AHashIsOnTheListOrNot", "TestA_28958_WhatIsNoListHoldsEveryHash"},
		left:  "List.Contains answers for the hash; picking the list of the certificate's CA and its age are the caller's",
	},
	{id: "A_28955", asks: "A client in a restricted runtime takes a certificate, a header, a path through the hash tree and the second signature, and checks path, age and signature of a positive list.", left: positive + "; no path through the tree is made or checked"},
	{id: "A_28956", asks: "For a negative list the path shows two neighbouring entries between which the certificate's shortened hash lies.", left: "no path through the tree is made or checked, no user of the module runs in a restricted runtime yet; the package computes the root for the second signature only"},
}

const traceabilityFile = "TRACEABILITY.md"

// TestTraceability checks that the registry names each requirement once,
// that every test it names exists, that every test is listed with the
// requirement it is named after and every fuzz target with one, that a
// requirement that is kept has a test named after it and one that is not
// says why, and that TRACEABILITY.md is the table generated
// from it. HCSL_BLESS=1 rewrites it.
func TestTraceability(t *testing.T) {
	tests := testFunctions(t)
	listed := map[string]bool{}
	byID := map[string]requirement{}
	identifier := regexp.MustCompile(`^A_[0-9]{5}$`)
	for _, r := range requirements {
		if _, twice := byID[r.id]; twice || !identifier.MatchString(r.id) {
			t.Errorf("%s is no identifier or is listed twice", r.id)
		}
		byID[r.id] = r
		if r.asks == "" {
			t.Errorf("%s does not say what it asks", r.id)
		}
		if len(r.tests) == 0 && r.left == "" {
			t.Errorf("%s has no test and does not say why it is not kept", r.id)
		}
		if len(r.tests) > 0 && !slices.ContainsFunc(r.tests, func(name string) bool { return strings.HasPrefix(name, "Test"+r.id+"_") }) {
			t.Errorf("%s is kept and has no test named after it", r.id)
		}
		for _, name := range r.tests {
			if !slices.Contains(tests, name) {
				t.Errorf("%s names %s, which does not exist", r.id, name)
			}
			listed[name] = true
		}
	}
	for _, name := range tests {
		if strings.HasPrefix(name, "Fuzz") && !listed[name] {
			t.Errorf("%s proves no listed requirement", name)
		}
		after, ok := strings.CutPrefix(name, "TestA_")
		if !ok {
			continue
		}
		id := "A_" + after[:min(5, len(after))]
		if !slices.Contains(byID[id].tests, name) {
			t.Errorf("%s is not listed with %s, the requirement it is named after", name, id)
		}
	}
	want := renderTraceability()
	if os.Getenv("HCSL_BLESS") == "1" {
		if err := os.WriteFile(traceabilityFile, []byte(want), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(traceabilityFile)
	if err != nil || string(got) != want {
		t.Fatalf("%s is stale: run HCSL_BLESS=1 go test -run TestTraceability ./hcsl", traceabilityFile)
	}
}

// testFunctions are the names of the Test and Fuzz functions in the package's test files.
func testFunctions(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	fset := token.NewFileSet()
	for _, file := range files {
		parsed, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil &&
				(strings.HasPrefix(fn.Name.Name, "Test") || strings.HasPrefix(fn.Name.Name, "Fuzz")) {
				names = append(names, fn.Name.Name)
			}
		}
	}
	slices.Sort(names)
	return names
}

func renderTraceability() string {
	link := func(id string) string { return "[" + id + "](" + specificationLink + "#" + id + ")" }
	var kept, left strings.Builder
	keptCount := 0
	for _, r := range requirements {
		if len(r.tests) == 0 {
			fmt.Fprintf(&left, "| %s | %s | %s |\n", link(r.id), escapeCell(r.asks), escapeCell(r.left))
			continue
		}
		keptCount++
		fmt.Fprintf(&kept, "| %s | %s | %s | %s |\n", link(r.id), escapeCell(r.asks), "`"+strings.Join(r.tests, "`<br>`")+"`", escapeCell(r.left))
	}
	var b strings.Builder
	b.WriteString("# gemF_HCSL traceability of go/hcsl\n\n")
	b.WriteString("Generated by `TestTraceability` from `traceability_test.go`; do not edit. ")
	fmt.Fprintf(&b, "It lists the %d requirements of [%s](%s): each in a sentence of our own, never the specification's text, ", len(requirements), specification, specificationLink)
	b.WriteString("which the link leads to. ")
	fmt.Fprintf(&b, "The package keeps %d of them, some in part, and leaves %d to others.\n\n", keptCount, len(requirements)-keptCount)
	b.WriteString("## Kept\n\n| Requirement | What it asks | Tests | Not kept of it |\n|---|---|---|---|\n")
	b.WriteString(kept.String())
	b.WriteString("\n## Not kept\n\n| Requirement | What it asks | Why not here |\n|---|---|---|\n")
	b.WriteString(left.String())
	return b.String()
}

func escapeCell(s string) string { return strings.ReplaceAll(s, "|", `\|`) }
