# Gateway mode

With routes configured, zero-pep-proxy stands in front of the application alone and is its reverse proxy. Without
them an edge (Caddy, nginx, Traefik) asks it at `/oauth2/auth`. Both judge a request in the same way.

## A request

1. The path is checked as received (`httpguard.Path`): an encoded `/`, `\` or NUL, a `.` or `..` segment, double
   encoding or an empty segment gets 400 before a route is matched.
2. The route with the longest prefix holds the path, on a segment boundary only: `/pub` holds `/pub/x`, never
   `/public`. `/oauth2/*` and the federation's entity statement always win.
3. The gate resolves the user. Nobody signed in: a browser goes to the sign-in page, anything else gets 401 as JSON.
4. The access rules the route names judge the user, all of them when it names none. No rule admits: 403, with a page
   for a browser.
5. What the client sent as identity headers, `Authorization` and zero-pep-proxy's own cookies is removed, the identity
   is set, and the request goes to the upstream. An unreachable upstream is 502.

## Gates

| `gate` | Reads | For |
| --- | --- | --- |
| `snapshot` | the encrypted cookie and the revocations, no store | the default of a route with a user; needs `PEP_SESSION_KEY_PATH` |
| `session` | the stored session | a deployment without a snapshot key |
| `none` | nothing | what everybody may read; has neither access rules nor an identity |

A revocation that cannot be checked denies.

## Refused at the start

A prefix that is not a canonical path or occurs twice; an upstream that is no URL, or is `https` without the host's
transport; an unknown gate, inject mode, header or list of rules; access rules or an identity on an open route;
`gate: snapshot` without the key.

The settings are in [CONFIG.md](../cmd/zero-pep-proxy/CONFIG.md#the-gateway).
