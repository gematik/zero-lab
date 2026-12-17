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

package proxy

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// AccessRule admits the identities that match each of its fields that is set; of the values of one field one is
// enough. Kind is always set. A rule states a condition, or says with Any that it admits every login of its Kind
// and Issuer.
type AccessRule struct {
	Kind Kind `yaml:"kind"`
	// Issuer is required for a plain provider, whose subjects, groups and addresses mean something under its own
	// issuer only.
	Issuer string `yaml:"issuer"`
	Any    bool   `yaml:"any"`

	Subject []string `yaml:"subject"`

	// Of the IDP-Dienst and the federation.
	TIID         []string `yaml:"ti_id"`
	Profession   []string `yaml:"profession"`
	Organization []string `yaml:"organization"`

	// Of a plain provider.
	Email       []string `yaml:"email"`
	EmailDomain []string `yaml:"email_domain"`
	Group       []string `yaml:"group"`
}

// Access is who may enter: named lists of rules. A list admits an identity when one of its rules does.
type Access map[string][]AccessRule

var errNoAccess = errors.New("no access rules: without one nobody may enter, and who wants to admit every login of a provider says so with a rule that has any: true")

// Validate reports a set of rules that admits nobody or does not say what it seems to.
func (a Access) Validate() error {
	if len(a) == 0 {
		return errNoAccess
	}
	for _, name := range slices.Sorted(maps.Keys(a)) {
		if !isAccessName(name) {
			return fmt.Errorf("access %q: a name is letters, digits, - and _", name)
		}
		if len(a[name]) == 0 {
			return fmt.Errorf("access %q has no rules", name)
		}
		for i, rule := range a[name] {
			if err := rule.validate(); err != nil {
				return fmt.Errorf("access %q, rule %d: %w", name, i+1, err)
			}
		}
	}
	return nil
}

func isAccessName(name string) bool {
	return name != "" && !strings.ContainsFunc(name, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_'
	})
}

func (r AccessRule) validate() error {
	fields := map[string][]string{
		"subject": r.Subject, "ti_id": r.TIID, "profession": r.Profession, "organization": r.Organization,
		"email": r.Email, "email_domain": r.EmailDomain, "group": r.Group,
	}
	ofKind := map[Kind][]string{
		KindIDPD: {"subject", "ti_id", "profession", "organization"},
		KindOIDF: {"subject", "ti_id", "profession", "organization"},
		KindOIDC: {"subject", "email", "email_domain", "group"},
	}
	allowed, ok := ofKind[r.Kind]
	if !ok {
		return fmt.Errorf("kind %q: %s, %s or %s", r.Kind, KindIDPD, KindOIDF, KindOIDC)
	}
	if r.Kind == KindOIDC && r.Issuer == "" {
		return errors.New("kind oidc needs an issuer")
	}
	conditions := 0
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		values := fields[name]
		if values == nil {
			continue
		}
		if !slices.Contains(allowed, name) {
			return fmt.Errorf("a login of kind %s has no %s", r.Kind, name)
		}
		if len(values) == 0 || slices.Contains(values, "") {
			return fmt.Errorf("%s has no value, or an empty one", name)
		}
		conditions++
	}
	if len(r.Subject) > 0 && r.Issuer == "" {
		return errors.New("subject needs an issuer: it is unique under its issuer only")
	}
	for _, domain := range r.EmailDomain {
		if strings.ContainsAny(domain, "@* ") || strings.HasPrefix(domain, ".") {
			return fmt.Errorf("email_domain %q: a domain such as example.org, whose subdomains are named themselves", domain)
		}
	}
	for _, address := range r.Email {
		if emailDomain(address) == "" {
			return fmt.Errorf("email %q is no address", address)
		}
	}
	if r.Any == (conditions > 0) {
		return errors.New("either conditions, or any: true for every login of the kind and issuer")
	}
	return nil
}

func (r AccessRule) admits(id Identity) bool {
	if r.Kind != id.Kind || r.Issuer != "" && r.Issuer != id.Issuer {
		return false
	}
	matches := func(values []string, value string) bool {
		return values == nil || value != "" && slices.Contains(values, value)
	}
	if !r.Any && len(r.Subject)+len(r.TIID)+len(r.Profession)+len(r.Organization)+len(r.Email)+len(r.EmailDomain)+len(r.Group) == 0 {
		return false
	}
	return matches(r.Subject, id.Subject) &&
		matches(r.TIID, id.TIID) &&
		matches(r.Profession, id.Profession) &&
		matches(r.Organization, id.Organization) &&
		(r.Email == nil || id.Email != "" && slices.ContainsFunc(r.Email, func(e string) bool { return lowerASCII(e) == lowerASCII(id.Email) })) &&
		(r.EmailDomain == nil || slices.ContainsFunc(r.EmailDomain, func(d string) bool { return lowerASCII(d) == emailDomain(id.Email) })) &&
		(r.Group == nil || slices.ContainsFunc(id.Groups, func(g string) bool { return slices.Contains(r.Group, g) }))
}

// admits reports whether one of the lists of rules that names holds admits id; no names stand for all lists. A name
// that a does not have admits nobody.
func (a Access) admits(id Identity, names []string) bool {
	if len(names) == 0 {
		for _, rules := range a {
			if slices.ContainsFunc(rules, func(r AccessRule) bool { return r.admits(id) }) {
				return true
			}
		}
		return false
	}
	return slices.ContainsFunc(names, func(name string) bool {
		return slices.ContainsFunc(a[name], func(r AccessRule) bool { return r.admits(id) })
	})
}

// unknown returns the first of names that a does not have, or "".
func (a Access) unknown(names []string) string {
	for _, name := range names {
		if _, ok := a[name]; !ok {
			return name
		}
	}
	return ""
}
