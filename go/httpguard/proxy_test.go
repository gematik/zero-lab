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
	"slices"
	"strings"
	"testing"

	"github.com/gematik/zero-lab/go/httpguard"
)

// The peer is the PEP, and before it stands the ingress, both in the trusted network.
const pep, ingress = "10.42.0.11", "10.42.0.5"

type proxyCase struct {
	forwarded, xff, realIP, want string
	disagree                     bool
	missing                      string
}

// wantClients asks for the client of a request from the PEP with each case's headers; an empty value sets none.
func wantClients(t *testing.T, cases []proxyCase) {
	t.Helper()
	proxies, err := httpguard.ParseProxies("10.42.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodPost, "/token", nil)
		r.RemoteAddr = pep + ":50000"
		for name, value := range map[string]string{"Forwarded": tc.forwarded, "X-Forwarded-For": tc.xff, "X-Real-IP": tc.realIP} {
			if value != "" {
				r.Header[http.CanonicalHeaderKey(name)] = strings.Split(value, "\n")
			}
		}
		got := proxies.Client(r)
		missing := ""
		if got.MissingProxy.IsValid() {
			missing = got.MissingProxy.String()
		}
		if got.Addr.String() != tc.want || got.HeadersDisagree != tc.disagree || missing != tc.missing {
			t.Errorf("%+v: got %+v", tc, got)
		}
	}
}

// gemSpec_ZETA A_28440, A_28828, A_28803: the client address is what the trusted proxies say in Forwarded,
// X-Forwarded-For or X-Real-IP, read from the right: the first address that is no trusted proxy.
func TestA_28440_TheClientIsTheNearestAddressThatIsNoTrustedProxy(t *testing.T) {
	wantClients(t, []proxyCase{
		{want: pep},
		{forwarded: `for=198.51.100.7`, want: "198.51.100.7"},
		{forwarded: `by=_zetapep;for="198.51.100.7:4711";proto=https`, want: "198.51.100.7"},
		{forwarded: `For="[2001:db8::7]:4711"`, want: "2001:db8::7"},
		{forwarded: `FOR="[::ffff:203.0.113.10]"`, want: "203.0.113.10"},
		{xff: "2001:db8::7", want: "2001:db8::7"},
		{xff: "[2001:db8::7]:4711", want: "2001:db8::7"},
		{xff: "fe80::7%eth0", want: "fe80::7"},
		{realIP: "::ffff:203.0.113.10", want: "203.0.113.10"},
		// The chain the specification has: each proxy adds whom it heard from (A_28439).
		{forwarded: `for=198.51.100.7, for=` + ingress + `;host=zeta.example;proto=https`, want: "198.51.100.7"},
		{xff: "198.51.100.7," + ingress, want: "198.51.100.7"},
		{xff: "203.0.113.9\n198.51.100.7, " + ingress, forwarded: "for=203.0.113.9\nfor=198.51.100.7\nfor=" + ingress, want: "198.51.100.7"},
		// Only proxies are named: the request is the peer's.
		{forwarded: `for=` + ingress, want: pep},
		{forwarded: `for=` + ingress, xff: "198.51.100.7", want: "198.51.100.7"},
		{xff: "198.51.100.7, " + ingress, realIP: ingress, want: "198.51.100.7"},
		// The headers agree.
		{forwarded: `for="[2001:db8::7]:1"`, xff: "2001:db8:0:0::7, " + ingress, realIP: "2001:db8::7", want: "2001:db8::7"},
	})
}

// RFC 7239 section 8.1: what a client wrote before the proxies added to it is not read, however it is spelled and
// however long it is, and neither is anything before an entry that is no address (section 6: unknown, an
// obfuscated node), since who is behind a hop that hides itself is not known.
func TestRFC7239_8_1_WhatAClientWroteIsNotRead(t *testing.T) {
	wantClients(t, []proxyCase{
		{forwarded: `for=203.0.113.9, for=198.51.100.7, for=` + ingress, want: "198.51.100.7"},
		{forwarded: `for="203.0.113.9, for=203.0.113.8", for=198.51.100.7`, want: "198.51.100.7"},
		{forwarded: `garbage;;==, for=198.51.100.7`, want: "198.51.100.7"},
		{forwarded: "for=\"[2001:db8::bad]\"\nfor=198.51.100.7", want: "198.51.100.7"},
		{xff: "203.0.113.9, 198.51.100.7, " + ingress, want: "198.51.100.7"},
		{xff: ingress + ", 198.51.100.7", want: "198.51.100.7"},
		{xff: strings.Repeat("203.0.113.9, ", 100_000) + "198.51.100.7", want: "198.51.100.7"},
		{forwarded: `for=198.51.100.7, for=_hidden`, want: pep},
		{forwarded: `for=198.51.100.7, for=unknown`, want: pep},
		{forwarded: `for=198.51.100.7, proto=https`, want: pep},
		{forwarded: `for=198.51.100.7;host="a, b"`, want: pep},
		{forwarded: `for=_hidden`, xff: "198.51.100.7", want: "198.51.100.7"},
		{xff: "198.51.100.7, unknown", want: pep},
		{xff: "198.51.100.7, , " + ingress, want: pep},
		{xff: "unknown", realIP: "203.0.113.10", want: "203.0.113.10"},
		{realIP: "not an address", want: pep},
		{realIP: "198.51.100.7, 203.0.113.10", want: pep},
		// Server rule 28, "Limits before work": 32 entries of a header are read, in one line or many.
		{xff: "198.51.100.7" + strings.Repeat(", "+ingress, 31), want: "198.51.100.7"},
		{xff: "198.51.100.7" + strings.Repeat(", "+ingress, 32), want: pep},
		{forwarded: "for=198.51.100.7" + strings.Repeat("\nfor="+ingress, 100_000), want: pep},
		{realIP: "198.51.100.7" + strings.Repeat("\n"+ingress, 32), want: pep},
	})
}

// gemSpec_ZETA A_28828: headers that name different clients are believed in neither, since a proxy that writes one
// may pass on what a client wrote in another: the request is the peer's. An address of a private network taken as
// a client's though others are named before it is more likely a proxy missing from the list. The caller learns of
// both.
func TestA_28828_HeadersThatDisagreeGiveThePeerAndAMissingProxyIsNamed(t *testing.T) {
	wantClients(t, []proxyCase{
		{forwarded: `for=203.0.113.9`, xff: "198.51.100.7", want: pep, disagree: true},
		{xff: "198.51.100.7", realIP: "203.0.113.9", want: pep, disagree: true},
		{forwarded: `for=198.51.100.7`, realIP: "203.0.113.9", want: pep, disagree: true},
		{forwarded: `for=198.51.100.7, for=` + ingress, xff: "198.51.100.7, 203.0.113.9", want: pep, disagree: true},
		{forwarded: "for=unknown", xff: "198.51.100.7", realIP: ingress, want: "198.51.100.7"},
		{xff: "198.51.100.7, 192.168.1.4", want: "192.168.1.4", missing: "192.168.1.4"},
		{forwarded: `for=198.51.100.7, for="[fd00::4]:80"`, want: "fd00::4", missing: "fd00::4"},
		{xff: "unknown, 127.0.0.1", want: "127.0.0.1", missing: "127.0.0.1"},
		{xff: "198.51.100.7, fe80::4, " + ingress, want: "fe80::4", missing: "fe80::4"},
		{xff: "198.51.100.7, 192.168.1.4", realIP: "203.0.113.9", want: pep, disagree: true, missing: "192.168.1.4"},
		// Alone in its header a private address is a client of the same network, and a public address with
		// others before it a client behind a proxy of its own.
		{xff: "192.168.1.4, " + ingress, want: "192.168.1.4"},
		{xff: "192.168.1.4, 198.51.100.7", want: "198.51.100.7"},
	})
}

// Server rule 1 and RFC 7239 section 8.1: a header of a peer that is no trusted proxy is the client's claim about
// itself and is not read. The trusted proxies are addresses or CIDR prefixes; anything else refuses the
// configuration.
func TestServerRule1_OnlyATrustedProxyIsRead(t *testing.T) {
	proxies, err := httpguard.ParseProxies("10.42.0.7/16, 2001:db8::1 192.0.2.9,,")
	want := httpguard.Proxies{netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("2001:db8::1/128"), netip.MustParsePrefix("192.0.2.9/32")}
	if err != nil || !slices.Equal(proxies, want) {
		t.Fatalf("ParseProxies = %v, %v", proxies, err)
	}
	for _, bad := range []string{"10.42.0.0/33", "proxy.example", "10.42.0.0/16;10.0.0.1", "fe80::1%eth0", "::ffff:10.0.0.1", "::ffff:10.0.0.0/104"} {
		if _, err := httpguard.ParseProxies(bad); !errors.Is(err, httpguard.ErrProxy) {
			t.Errorf("ParseProxies(%q) = %v", bad, err)
		}
	}
	for peer, want := range map[string]string{
		"10.42.0.11:4711":       "198.51.100.7",
		"[2001:db8::1]:4711":    "198.51.100.7",
		"[::ffff:10.42.0.11]:1": "198.51.100.7",
		"192.0.2.1:4711":        "192.0.2.1",
		"[2001:db8::2]:4711":    "2001:db8::2",
		"[::ffff:192.0.2.1]:1":  "192.0.2.1",
		"[fe80::1%eth0]:1":      "fe80::1",
		"pipe":                  "invalid IP",
	} {
		for name, value := range map[string]string{"Forwarded": "for=198.51.100.7", "X-Forwarded-For": "198.51.100.7", "X-Real-IP": "198.51.100.7"} {
			r := httptest.NewRequest(http.MethodPost, "/token", nil)
			r.RemoteAddr = peer
			r.Header.Set(name, value)
			if got := proxies.Client(r); got.Addr.String() != want || got.HeadersDisagree {
				t.Errorf("%s from %s: got %+v, want %q", name, peer, got, want)
			}
		}
	}
	if got := httpguard.Proxies(nil).Client(httptest.NewRequest(http.MethodGet, "/nonce", nil)); got.Addr.String() != "192.0.2.1" {
		t.Errorf("no proxies: got %+v", got)
	}
}

// gemSpec_ZETA A_28439: a proxy updates Forwarded by adding its own element behind the ones it received, which stay
// as they were and in their order. RFC 7239 sections 4 to 6: an IPv6 address goes in brackets, and it, a port or a
// host that is no token in quotes; a peer without an address is "unknown"; a host or proto outside its grammar is
// refused rather than escaped.
func TestA_28439_AProxyAppendsItsElementAndKeepsTheOthers(t *testing.T) {
	addr := func(s string) netip.AddrPort { return netip.AddrPortFrom(netip.MustParseAddr(s), 0) }
	for _, tc := range []struct {
		received []string
		element  httpguard.ForwardedElement
		want     string
	}{
		{nil, httpguard.ForwardedElement{For: addr("192.0.2.43")}, `for=192.0.2.43`},
		{nil, httpguard.ForwardedElement{For: netip.MustParseAddrPort("192.0.2.43:47011")}, `for="192.0.2.43:47011"`},
		{nil, httpguard.ForwardedElement{For: addr("2001:db8:cafe::17")}, `for="[2001:db8:cafe::17]"`},
		{nil, httpguard.ForwardedElement{For: netip.MustParseAddrPort("[fe80::1%eth0]:4711")}, `for="[fe80::1]:4711"`},
		{nil, httpguard.ForwardedElement{For: addr("::ffff:192.0.2.43")}, `for=192.0.2.43`},
		{nil, httpguard.ForwardedElement{Host: "[2001:db8::1]:443", Proto: "https"}, `for=unknown;host="[2001:db8::1]:443";proto=https`},
		{
			[]string{`for=203.0.113.9;proto=http`},
			httpguard.ForwardedElement{For: addr("192.0.2.43"), Host: "zeta.example", Proto: "h2c"},
			`for=203.0.113.9;proto=http, for=192.0.2.43;host=zeta.example;proto=h2c`,
		},
		{
			[]string{`For="[2001:db8::7]" ;By=x`, `for=_hidden,for="a,b\"c`, ``},
			httpguard.ForwardedElement{},
			`For="[2001:db8::7]" ;By=x, for=_hidden,for="a,b\"c, , for=unknown`,
		},
	} {
		h := http.Header{"Forwarded": tc.received, "X-Other": {"kept"}}
		if err := httpguard.AppendForwarded(h, tc.element); err != nil || !slices.Equal(h["Forwarded"], []string{tc.want}) || h.Get("X-Other") != "kept" {
			t.Errorf("%q and %+v: got %q, %v; want %q", tc.received, tc.element, h["Forwarded"], err, tc.want)
		}
	}
	for _, bad := range []httpguard.ForwardedElement{
		{Host: `zeta.example"`},
		{Host: `zeta\example`},
		{Host: "zeta example"},
		{Host: "zeta.example,for=1.2.3.4"},
		{Host: "zeta.example\r\nX: y"},
		{Proto: "1http"},
		{Proto: "https;for=1.2.3.4"},
		{Proto: "ht tp"},
	} {
		h := http.Header{"Forwarded": {"for=203.0.113.9"}}
		if err := httpguard.AppendForwarded(h, bad); !errors.Is(err, httpguard.ErrForwardedElement) || h.Get("Forwarded") != "for=203.0.113.9" {
			t.Errorf("%+v: %v, Forwarded %q", bad, err, h.Get("Forwarded"))
		}
	}
}
