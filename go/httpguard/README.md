# httpguard

The request checks that every Go server of zero-lab runs before its logic sees a request
([server rules](../../docs/design/servers.md) 1 and 28), so that each exists once and is fuzzed once. Standard
library only; no logger, no `ResponseWriter`: each check is a function of the request and its configuration,
and refuses rather than repairs. The rate limiter alone has state and takes a clock.

| Check | API | Rule |
|---|---|---|
| the path as received | `Path`, `CheckPath`, `HasPrefix` | rule 28, "Method and path" |
| a parameter that occurs once | `Value`, `Single`, `Query`, `ParameterError` | rule 28, "Parameters"; RFC 6749 3.1 |
| the Host | `Host` | rule 28, "Headers" |
| the client's address behind trusted proxies | `ParseProxies`, `Proxies.Client`, `Proxies.Trusts`, `Client` | rule 1; RFC 7239 8.1; gemSpec_ZETA A_28440, A_28828, A_28803 |
| the proxy's own `Forwarded` element | `AppendForwarded`, `ForwardedElement` | RFC 7239 4 to 6; gemSpec_ZETA A_28439 |
| a rate limit per client, counted by all replicas | `NewLimiter`, `Limiter.Allow`, `LimitDecision.SetHeaders`, `ParseLimit`, `LimitStore` | rules 2 and 3; gemSpec_ZETA A_26668-03, A_30224, A_30225, A_30510; RFC 6585 4 |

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

## Rate limit

`Limiter` counts a limit ([A_26668-03](https://gemspec.gematik.de/search?A_26668-03)) for all replicas together, and yet not with a round trip
per request:

- **Fixed windows**, aligned to multiples of their length, so every replica has the same.
- **Shares.** The quota of a window is cut into shares, a tenth of the limit each. A replica takes the next free
  share from the `LimitStore` and lets that many requests through from memory; with none left it refuses until the
  window ends without asking again. A request within the limit costs a tenth of a round trip, one over it none,
  so the limiter cannot be turned against the store.
- **More than the limit never passes.** Less can: what a replica took and did not use is lost to the client for
  that window, at most a share less one per replica. `Remaining` is what the answering replica knows.
- **Without the store** a replica counts for itself and `LimitDecision.StoreErr` says why.
- **Bounded memory**: a limiter remembers at most 100 000 keys; beyond that it drops what is over, or starts anew.

The key is the caller's: an address from `Proxies.Client`, or an identity such as a DPoP key's thumbprint or a
`client_id`: a limit tied to an identity belongs in the Guard, not in a component in front ([A_30224](https://gemspec.gematik.de/search?A_30224)). So is the store: `Take` is an insert if absent of key and share, expiring with the window, which a
server implements on `kv` and may seal or hash. `LimitDecision.SetHeaders` sets `RateLimit-Policy`, `RateLimit` and, when refused,
`Retry-After` ([A_30510](https://gemspec.gematik.de/search?A_30510)); the body of a 429 is the caller's. `FirstRefusal` marks the first
refusal of a key in a window on this replica, for the security event of a limit reached ([A_30225](https://gemspec.gematik.de/search?A_30225)) without one per
request. Nothing is logged
here. Users: zeta-authserver and zeta-pep-proxy.

The headers are those of [draft-ietf-httpapi-ratelimit-headers](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/),
which A_26668-03 names without a version. A limit of 3 a minute called `token`, with 2 left and 40 seconds to go:

```
RateLimit-Policy: "token";q=3;w=60
RateLimit: "token";r=2;t=40;a=2;w=40
```

`r` and `t` are the names up to -11, `a` and `w` those from -12 on; a recipient ignores what it does not know. The
name is the limiter's, so clients see it. A request that several limits count calls `SetHeaders` for each
decision, and each adds its item. The `X-Rate-Limit-` headers of A_26668-02 (1.3.2) are no longer set.

A_26668-03, A_30224, A_30225 and A_30510 come with the next release of gemSpec_ZETA; their links take the version once it
is published.

```sh
go test ./...                                   # every check, named after the rule it proves
GO_MODULES=./httpguard just fuzz 60             # every fuzz target, from go/
```
