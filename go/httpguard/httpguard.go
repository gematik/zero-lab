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

// Package httpguard holds the request checks of server rule 28 that every Go server adapter calls before its
// logic sees a request, so that each check exists once and is fuzzed once: the path as received, a parameter
// that occurs once, and the Host. Each check refuses; none repairs. Errors name what was refused, never the
// value, which is the peer's (server rule 14).
//
// The proxy headers of server rule 1 are read here too: the client's address behind trusted proxies
// (Proxies.Client), and the element a proxy appends to Forwarded (AppendForwarded).
package httpguard

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

var (
	// ErrPath refuses a path that is not canonical as received.
	ErrPath = errors.New("httpguard: the path is not canonical")
	// ErrRepeated refuses a parameter that occurs more than once (RFC 6749 Section 3.1).
	ErrRepeated = errors.New("httpguard: a parameter occurs more than once")
	// ErrQuery refuses a query that does not parse, or a name or value that is not text: an empty name, a
	// control character or invalid UTF-8, after decoding.
	ErrQuery = errors.New("httpguard: the query is malformed")
	// ErrHost refuses a Host that is not one of the configured names.
	ErrHost = errors.New("httpguard: the host is not a configured name")
)

// Path checks the path of r as it was received (r.URL.EscapedPath), before any routing cleans it.
func Path(r *http.Request) error {
	return CheckPath(r.URL.EscapedPath())
}

// CheckPath checks an escaped path, as a request line or X-Forwarded-Uri carries it, without its query. It
// refuses, never cleans up into a match (server rule 28, "Method and path"):
//   - a path that does not start with "/", or holds a byte outside visible ASCII, a literal "\", or a "?" or
//     "#", which would end the path;
//   - a percent-encoding that is malformed, or encodes "/", "\", "%" (double encoding), a control character
//     or an unreserved character (RFC 3986 Section 2.3 says those are never encoded, so "%2e" is a dot in
//     disguise);
//   - a "." or ".." segment, and an empty segment ("//") anywhere but at the end.
func CheckPath(escaped string) error {
	if !strings.HasPrefix(escaped, "/") {
		return ErrPath
	}
	for i := 0; i < len(escaped); i++ {
		switch c := escaped[i]; {
		case c == '%':
			if i+2 >= len(escaped) {
				return ErrPath
			}
			b, err := url.PathUnescape(escaped[i : i+3])
			if err != nil || b[0] < ' ' || b[0] == 0x7f || isAlnum(b[0]) || strings.IndexByte(`/\%-._~`, b[0]) >= 0 {
				return ErrPath
			}
			i += 2
		case c <= ' ' || c >= 0x7f || c == '\\' || c == '?' || c == '#':
			return ErrPath
		}
	}
	segments := strings.Split(escaped[1:], "/")
	for i, segment := range segments {
		if segment == "." || segment == ".." || (segment == "" && i < len(segments)-1) {
			return ErrPath
		}
	}
	return nil
}

func isAlnum(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

// HasPrefix says path lies under prefix on a segment boundary: "/pub" holds "/pub" and "/pub/x", never
// "/public". A prefix that ends in "/" holds what starts with it. Both are compared as received, so the
// path is checked (CheckPath) first.
func HasPrefix(path, prefix string) bool {
	return strings.HasPrefix(path, prefix) &&
		(len(path) == len(prefix) || strings.HasSuffix(prefix, "/") || path[len(prefix)] == '/')
}

// ParameterError names the parameter a check refused. The name is the endpoint's own when it asked for it
// (Value); otherwise it is the peer's, so a caller that writes it into a response bounds and encodes it.
type ParameterError struct {
	Name string
	Err  error
}

func (e *ParameterError) Error() string { return e.Err.Error() + ": " + e.Name }

func (e *ParameterError) Unwrap() error { return e.Err }

// Value returns the one value of key: "" when it is absent, ErrRepeated, wrapped with the key, when it occurs
// more than once. Whether an empty value counts as absent is the endpoint's to say.
func Value(values url.Values, key string) (string, error) {
	if len(values[key]) > 1 {
		return "", &ParameterError{Name: key, Err: ErrRepeated}
	}
	return values.Get(key), nil
}

// Single refuses values in which any key occurs more than once, for endpoints that read none twice.
func Single(values url.Values) error {
	for key, v := range values {
		if len(v) > 1 {
			return &ParameterError{Name: key, Err: ErrRepeated}
		}
	}
	return nil
}

// Query parses a raw query for an endpoint that reads each parameter once. A malformed escape or a ';' separator
// is ErrQuery; so is an empty name, or a name or value that decodes to a control character or invalid UTF-8.
// A repeated name is ErrRepeated. Both come wrapped in a ParameterError once a name is known.
func Query(raw string) (url.Values, error) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return nil, ErrQuery
	}
	for key, v := range values {
		switch {
		case key == "" || !isText(key):
			return nil, ErrQuery
		case len(v) > 1:
			return nil, &ParameterError{Name: key, Err: ErrRepeated}
		case !isText(v[0]):
			return nil, &ParameterError{Name: key, Err: ErrQuery}
		}
	}
	return values, nil
}

// isText reports whether s is valid UTF-8 without C0 controls or DEL.
func isText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f })
}

// Host checks that r was sent to one of the configured names (server rule 28, "Headers"). r.Host is the Host
// header, or :authority under HTTP/2, and is compared byte for byte, port included: a name in another case
// or with a trailing dot is refused, not folded into a match.
func Host(r *http.Request, names []string) error {
	if r.Host == "" || !slices.Contains(names, r.Host) {
		return ErrHost
	}
	return nil
}
