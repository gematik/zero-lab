# httpguard

The request checks that every Go server of zero-lab runs before its logic sees a request
([server rules](../../docs/design/servers.md) 1 and 28), so that each exists once and is fuzzed once. Standard
library only; no clock, no logger, no `ResponseWriter`: each check is a function of the request and its
configuration, and refuses rather than repairs.

| Check | API | Rule |
|---|---|---|
| the path as received | `Path`, `CheckPath`, `HasPrefix` | rule 28, "Method and path" |
| a parameter that occurs once | `Value`, `Single`, `Query`, `ParameterError` | rule 28, "Parameters"; RFC 6749 3.1 |
| the Host | `Host` | rule 28, "Headers" |
| the client's address behind trusted proxies | `ParseProxies`, `Proxies.Client`, `Proxies.Trusts`, `Client` | rule 1; RFC 7239 8.1; gemSpec_ZETA A_28440, A_28828, A_28803 |
| the proxy's own `Forwarded` element | `AppendForwarded`, `ForwardedElement` | RFC 7239 4 to 6; gemSpec_ZETA A_28439 |

## The address of a client

Behind proxies the address a request comes from is in `Forwarded`
([RFC 7239](https://www.rfc-editor.org/rfc/rfc7239), [A_28440](https://gemspec.gematik.de/docs/gemSpec/gemSpec_ZETA/gemSpec_ZETA_V1.3.2/#A_28440)), `X-Forwarded-For` or `X-Real-IP`
([A_28828](https://gemspec.gematik.de/docs/gemSpec/gemSpec_ZETA/gemSpec_ZETA_V1.3.2/#A_28828)). It is what the check of impossible travel compares ([A_28803](https://gemspec.gematik.de/docs/gemSpec/gemSpec_ZETA/gemSpec_ZETA_V1.3.2/#A_28803)) and what a
rate limit counts, so `Proxies.Client` reads it in the one way a client has no say in:

- **Only a trusted peer is read** (`ParseProxies`: addresses and CIDR prefixes). A header of any other peer is
  the client's claim about itself.
- **From the right.** The client is the first address that is no trusted proxy; what stands left of it is not
  read, so a proxy that adds to a header a client sent (nginx's `$proxy_add_x_forwarded_for`, and what
  [A_28439](https://gemspec.gematik.de/docs/gemSpec/gemSpec_ZETA/gemSpec_ZETA_V1.3.2/#A_28439) has a PEP do) changes nothing. The first address of a list is the client's own word.
- **An entry that is no address ends the reading** of its header (`unknown`, an obfuscated node), and so does
  the 32nd entry. A header is split at every comma and `;`, quoted or not; what that breaks is no address.
- **Headers that name different clients are believed in neither**: `Addr` is the peer's and `HeadersDisagree`
  says so. `MissingProxy` names an address of a private network that was taken as a client's with others named
  before it: more likely a proxy that is not in the list. Nothing is logged here; the caller logs both,
  rate-limited, since a client can cause either at will.

`AppendForwarded` puts the proxy's own element (`for`, `host`, `proto`) behind the ones it received, which stay
unchanged and in order, in one field line (A_28439). What was received is not validated.

```sh
go test ./...                                   # every check, named after the rule it proves
GO_MODULES=./httpguard just fuzz 60             # every fuzz target, from go/
```
