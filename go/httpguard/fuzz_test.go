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

package httpguard_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/gematik/zero-lab/go/httpguard"
)

// FuzzCheckPath asserts what an accepted path is: it starts with "/", is visible ASCII, decodes to no
// separator, NUL or further escape, and has no dot segment, decoded or not. A refusal never quotes the input.
func FuzzCheckPath(f *testing.F) {
	for _, path := range hostilePaths {
		f.Add(path)
	}
	for _, path := range []string{"/", "/pub/x", "/a%20b", "/a%C3%A4", "/\u202ex", "/a\u200bb", "/%c0%ae%c0%ae/x", "/a%E2%80%AEb"} {
		f.Add(path)
	}
	f.Fuzz(func(t *testing.T, path string) {
		err := httpguard.CheckPath(path)
		if err != nil {
			// The sentinel itself, so the refusal carries nothing of the input.
			if err != httpguard.ErrPath { //nolint:errorlint // identity, not wrapping, is the property

				t.Fatalf("refusal %v", err)
			}
			return
		}
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\\ \x00") {
			t.Fatalf("accepted %q", path)
		}
		decoded, derr := url.PathUnescape(path)
		if derr != nil || strings.ContainsAny(decoded, "\\\x00%") {
			t.Fatalf("accepted %q, decoded %q", path, decoded)
		}
		for segment := range strings.SplitSeq(path, "/") {
			plain, _ := url.PathUnescape(segment)
			if plain == "." || plain == ".." || strings.Contains(plain, "/") {
				t.Fatalf("accepted %q with segment %q", path, segment)
			}
		}
		// What net/http routes on is the same path, decoded, with nothing for ServeMux to clean.
		r := httptest.NewRequest(http.MethodGet, "http://x"+path, nil)
		if err := httpguard.Path(r); err != nil {
			t.Fatalf("Path(%q) = %v, CheckPath accepted it", path, err)
		}
	})
}

// FuzzQuery asserts what an accepted query is: every name non-empty and occurring once, every name and value
// text, and its encoding parsing back to the same values. A refusal is one of the sentinels.
func FuzzQuery(f *testing.F) {
	f.Add("a=1&b=2")
	f.Add("a=1&a=2")
	f.Add("a=%00")
	f.Add("a=1;b=2")
	f.Add("=x&&y")
	f.Add("a=%C3%A4+b")
	f.Fuzz(func(t *testing.T, raw string) {
		values, err := httpguard.Query(raw)
		if err != nil {
			if !errors.Is(err, httpguard.ErrQuery) && !errors.Is(err, httpguard.ErrRepeated) {
				t.Fatalf("Query(%q) = %v", raw, err)
			}
			return
		}
		for key, v := range values {
			if key == "" || len(v) != 1 || !utf8.ValidString(key) || !utf8.ValidString(v[0]) ||
				strings.ContainsFunc(key+v[0], func(r rune) bool { return r < ' ' || r == 0x7f }) {
				t.Fatalf("Query(%q) accepted %q=%q", raw, key, v)
			}
		}
		again, err := httpguard.Query(values.Encode())
		if err != nil || len(again) != len(values) {
			t.Fatalf("Query(%q): its encoding %q parses to %v, %v", raw, values.Encode(), again, err)
		}
		for key, v := range values {
			if again.Get(key) != v[0] {
				t.Fatalf("Query(%q): %q changed to %q", raw, v[0], again.Get(key))
			}
		}
	})
}

// FuzzHost asserts that only a configured name passes, byte for byte.
func FuzzHost(f *testing.F) {
	for _, host := range []string{"pep.example", "PEP.EXAMPLE", "pep.example.", "pep.example:443", "pep.example\x00", "pep.example\r\nX: y", "xn--pp-yla.example"} {
		f.Add(host)
	}
	names := []string{"pep.example", "pep.example:8443"}
	f.Fuzz(func(t *testing.T, host string) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Host = host
		err := httpguard.Host(r, names)
		if (err == nil) != (host == names[0] || host == names[1]) {
			t.Fatalf("Host(%q) = %v", host, err)
		}
		if err != nil && err != httpguard.ErrHost { //nolint:errorlint // identity, not wrapping: the refusal carries nothing of the input
			t.Fatalf("refusal %v", err)
		}
	})
}

// FuzzClient asserts what the client address of a request from a trusted peer is, whatever its proxy headers hold:
// an address without zone or IPv4 mapping, and never a trusted proxy, the peer aside. A field line a client sent
// before the proxies' lines, or a list it began, changes nothing of an address a header names.
func FuzzClient(f *testing.F) {
	f.Add(`for=198.51.100.7`, "", "", "")
	f.Add(`by=_zetapep;for="198.51.100.7:4711";proto=https`, "198.51.100.7, 10.42.0.5", "", `for="`)
	f.Add(`For="[2001:db8::7]:4711", for=1.2.3.4`, "203.0.113.9, 10.0.0.1", "::ffff:203.0.113.10", "unknown")
	f.Add(`for=`, `;;=,`, "fe80::1%eth0", ",")
	f.Add(`for="[2001:db8:42::1]", for="[fd00::1]:80"`, "[2001:db8::7]:4711", "2001:db8:42::9", `\`)
	proxies, err := httpguard.ParseProxies("10.42.0.0/16, 2001:db8:42::/48")
	if err != nil {
		f.Fatal(err)
	}
	peer := netip.MustParseAddr("10.42.0.11")
	client := func(header http.Header) netip.Addr {
		r := httptest.NewRequest(http.MethodPost, "/token", nil)
		r.RemoteAddr = "10.42.0.11:50000"
		for name, lines := range header {
			r.Header[http.CanonicalHeaderKey(name)] = lines
		}
		return proxies.Client(r).Addr
	}
	f.Fuzz(func(t *testing.T, forwarded, xff, realIP, began string) {
		all := http.Header{"Forwarded": {forwarded}, "X-Forwarded-For": {xff}, "X-Real-IP": {realIP}}
		for name, lines := range all {
			alone := client(http.Header{name: lines})
			if alone == peer {
				continue
			}
			if got := client(http.Header{name: {began, lines[0]}}); got != alone {
				t.Fatalf("%s %q after a line %q: %v, alone %v", name, lines, began, got, alone)
			}
			if got := client(http.Header{name: {began + "," + lines[0]}}); name != "X-Real-IP" && got != alone {
				t.Fatalf("%s %q in a list begun with %q: %v, alone %v", name, lines, began, got, alone)
			}
		}
		if got := client(all); !got.IsValid() || got.Zone() != "" || got.Is4In6() || (got != peer && proxies.Trusts(got)) {
			t.Fatalf("client address %v", got)
		}
	})
}

// FuzzAppendForwarded asserts that a proxy's element goes behind the received lines, which stay as they were, in
// one field line; that the address it names is read back as the client's; and that a refusal changes nothing.
func FuzzAppendForwarded(f *testing.F) {
	f.Add(`for=203.0.113.9;proto=http`, "", []byte{198, 51, 100, 7}, uint16(4711), "zeta.example", "https")
	f.Add(`For="[2001:db8::7]" ;By=x`, `for=_hidden`, []byte{0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7}, uint16(0), "[2001:db8::1]:443", "")
	f.Add(`for="a,b\"c"`, `for="`, []byte{}, uint16(1), "zeta.example:8443", "h2c")
	f.Add(``, `,,`, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1}, uint16(0), `a"b`, "1x")
	proxies, err := httpguard.ParseProxies("10.42.0.0/16")
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, line1, line2 string, ip []byte, port uint16, host, proto string) {
		addr, _ := netip.AddrFromSlice(ip)
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "10.42.0.11:50000"
		r.Header = http.Header{"Forwarded": {line1, line2}}
		err := httpguard.AppendForwarded(r.Header, httpguard.ForwardedElement{For: netip.AddrPortFrom(addr, port), Host: host, Proto: proto})
		got := r.Header["Forwarded"]
		if err != nil {
			if !errors.Is(err, httpguard.ErrForwardedElement) || host+proto == "" || !slices.Equal(got, []string{line1, line2}) {
				t.Fatalf("refused with %v, Forwarded now %q", err, got)
			}
			return
		}
		if len(got) != 1 || !strings.HasPrefix(got[0], line1+", "+line2+", for=") {
			t.Fatalf("%q and %q became %q", line1, line2, got)
		}
		if addr = addr.Unmap(); addr.IsValid() && !proxies.Trusts(addr) && proxies.Client(r).Addr != addr {
			t.Fatalf("%q read back as %v, want %v", got, proxies.Client(r).Addr, addr)
		}
	})
}
