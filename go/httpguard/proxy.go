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

package httpguard

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// A chain of proxies is a handful of hops. What lies beyond, read from the right, is not read, so a hostile
// header costs no more than this.
const maxHops = 32

var (
	// ErrProxy refuses a trusted proxy that is neither an address nor a CIDR prefix.
	ErrProxy = errors.New("httpguard: a trusted proxy is neither an address nor a CIDR prefix")
	// ErrForwardedElement refuses an element to append whose host or proto is not what RFC 7239 section 5 names.
	ErrForwardedElement = errors.New("httpguard: the Forwarded element is malformed")
)

// Proxies are the networks of the peers that are taken at their word on where a request came from: the load
// balancer, the ingress, the PEP in front. A header of any other peer is the client's claim about itself and is not
// read (RFC 7239 section 8.1, server rule 1).
type Proxies []netip.Prefix

// ParseProxies reads the networks as a configuration writes them: addresses or CIDR prefixes, separated by commas
// or spaces. A zone or an IPv4-mapped IPv6 prefix is refused, since a peer is compared without its zone and as IPv4
// where it is one, and such an entry would never match.
func ParseProxies(s string) (Proxies, error) {
	var proxies Proxies
	for field := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		prefix, err := netip.ParsePrefix(field)
		if addr, addrErr := netip.ParseAddr(field); addrErr == nil && addr.Zone() == "" {
			prefix, err = netip.PrefixFrom(addr, addr.BitLen()), nil
		}
		if err != nil || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("%w: %q", ErrProxy, field)
		}
		proxies = append(proxies, prefix.Masked())
	}
	return proxies, nil
}

// Trusts says addr is one of the proxies.
func (p Proxies) Trusts(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	return slices.ContainsFunc(p, func(prefix netip.Prefix) bool { return prefix.Contains(addr) })
}

// Client is where a request came from, and what the headers that said so give an operator to look at.
type Client struct {
	// Addr is the client's address: the one the trusted proxies name, else the peer's. It is never zoned or
	// IPv4-mapped, and invalid only where the request's RemoteAddr holds no address.
	Addr netip.Addr
	// HeadersDisagree says the headers of a trusted proxy named different clients, so Addr is the peer's: a
	// component in front passes on a header a client sent (gemSpec_ZETA A_28828).
	HeadersDisagree bool
	// MissingProxy, when valid, is an address of a private network that was taken as a client's though the header
	// names others before it: more likely a proxy in front that is not among the trusted ones, which then makes
	// every client behind it look the same.
	MissingProxy netip.Addr
}

// Client is the address r came from: what the trusted proxies say in Forwarded (RFC 7239, gemSpec_ZETA A_28440),
// X-Forwarded-For or X-Real-IP (A_28828), else the peer. The address is what the check of impossible travel
// compares (A_28803) and what a rate limit counts, so it is read in the one way a client has no say in:
//   - A header is read only from a trusted peer, and from the right, the end the proxies write at; the client is
//     the first address that is no trusted proxy (RFC 7239 section 8.1). What is left of it is the word of somebody
//     unknown, so a proxy that adds to a list a client began (A_28439 has the PEP do so) changes nothing.
//   - An entry that is no address (unknown, an obfuscated node) ends the reading of its header: who is behind a
//     hop that hides itself is not known.
//   - Headers that name different clients are not chosen between, since a proxy that writes one of them may pass
//     on what a client wrote in another. The request is then the peer's.
//
// Nothing is logged here; the caller is told in HeadersDisagree and MissingProxy what looks misconfigured.
func (p Proxies) Client(r *http.Request) Client {
	var c Client
	if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		c.Addr = peer.Addr().Unmap().WithZone("")
	}
	if !p.Trusts(c.Addr) {
		return c
	}
	var client netip.Addr
	for _, name := range [...]string{"Forwarded", "X-Forwarded-For", "X-Real-IP"} {
		named, others := p.named(name, r.Header.Values(name))
		if !named.IsValid() {
			continue
		}
		if others && !c.MissingProxy.IsValid() && (named.IsPrivate() || named.IsLoopback() || named.IsLinkLocalUnicast()) {
			c.MissingProxy = named
		}
		c.HeadersDisagree = c.HeadersDisagree || client.IsValid() && client != named
		client = named
	}
	if client.IsValid() && !c.HeadersDisagree {
		c.Addr = client
	}
	return c
}

// named is the client the field lines of one header name, and whether the header holds entries before it. A line
// is split at every comma, quoted or not, and from the right, entry by entry: a comma inside quotes makes entries
// that are no address, which end the reading as any other does.
func (p Proxies) named(name string, lines []string) (client netip.Addr, others bool) {
	line, inLine := "", false
	for range maxHops {
		if !inLine {
			if len(lines) == 0 {
				break
			}
			line, lines, inLine = lines[len(lines)-1], lines[:len(lines)-1], true
		}
		entry := line
		if cut := strings.LastIndexByte(line, ','); cut >= 0 && name != "X-Real-IP" {
			entry, line = line[cut+1:], line[:cut]
		} else {
			inLine = false
		}
		if name == "Forwarded" {
			element := entry
			entry = ""
			for pair := range strings.SplitSeq(element, ";") {
				if key, value, _ := strings.Cut(strings.TrimSpace(pair), "="); strings.EqualFold(key, "for") {
					entry = value
				}
			}
		}
		addr, ok := node(entry)
		if !ok {
			break
		}
		if !p.Trusts(addr) {
			return addr, inLine || len(lines) > 0
		}
	}
	return netip.Addr{}, false
}

// node is the address of a value as the three headers write it: bare, in brackets, with a port, quoted. A zone
// means something to the sender only.
func node(value string) (netip.Addr, bool) {
	value = strings.Trim(strings.TrimSpace(value), `"`)
	if addrPort, err := netip.ParseAddrPort(value); err == nil {
		return addrPort.Addr().Unmap().WithZone(""), true
	}
	addr, err := netip.ParseAddr(strings.Trim(value, "[]"))
	return addr.Unmap().WithZone(""), err == nil
}

// ForwardedElement is what a proxy says in Forwarded of a request it passes on (RFC 7239 section 5).
type ForwardedElement struct {
	// For is the peer the proxy heard from; an invalid address is written as "unknown", port 0 as none.
	For netip.AddrPort
	// Host is the Host header as the proxy received it, Proto the scheme it was reached over; empty is left out.
	Host, Proto string
}

// AppendForwarded adds e to the Forwarded header of h, a request to be passed on, behind the elements it holds:
// those are kept unchanged and in order (gemSpec_ZETA A_28439), as one field line, so that a reader of the last
// line alone sees them all. A host or proto outside its grammar is ErrForwardedElement, and h stays as it was.
func AppendForwarded(h http.Header, e ForwardedElement) error {
	element := "for=unknown"
	switch addr := e.For.Addr().Unmap().WithZone(""); {
	case !addr.IsValid():
	case e.For.Port() != 0:
		element = `for="` + netip.AddrPortFrom(addr, e.For.Port()).String() + `"`
	case addr.Is6():
		element = `for="[` + addr.String() + `]"`
	default:
		element = "for=" + addr.String()
	}
	if e.Host != "" {
		// RFC 7239 section 4: a value with a colon or a bracket is no token and goes in quotes. Nothing that
		// would need escaping there, or that a reader splitting at commas would trip over, is a host.
		quote := ""
		for i := range len(e.Host) {
			switch c := e.Host[i]; {
			case c == ':' || c == '[' || c == ']':
				quote = `"`
			case !isAlnum(c) && strings.IndexByte("-._~%", c) < 0:
				return ErrForwardedElement
			}
		}
		element += ";host=" + quote + e.Host + quote
	}
	if e.Proto != "" {
		// RFC 3986 section 3.1: a scheme starts with a letter.
		for i := range len(e.Proto) {
			if c := e.Proto[i]; !isAlnum(c) && strings.IndexByte("+-.", c) < 0 || i == 0 && c <= '9' {
				return ErrForwardedElement
			}
		}
		element += ";proto=" + e.Proto
	}
	h.Set("Forwarded", strings.Join(append(slices.Clone(h.Values("Forwarded")), element), ", "))
	return nil
}
