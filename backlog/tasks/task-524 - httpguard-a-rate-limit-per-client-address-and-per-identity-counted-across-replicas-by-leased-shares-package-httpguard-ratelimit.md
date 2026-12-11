---
id: TASK-524
title: >-
  httpguard: a rate limit per client address and per identity, counted across
  replicas by leased shares (package httpguard/ratelimit)
status: In Progress
assignee: []
created_date: '2026-12-11 20:49'
updated_date: '2026-12-11 20:53'
labels:
  - go
  - httpguard
  - security
dependencies: []
priority: medium
ordinal: 522000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Asked by zeta-authserver and zeta-pep-proxy (maintainer, 2026-12-11). servers.md rules 2 and 3 ask for rate limits per client and per key, kept in shared storage and correct with any number of replicas; no module of zero-lab has one. gemSpec_ZETA asks for them in the Guard: A_26668-02 (x-rate-limit headers, 429), A_30510 (Retry-After), and in 2.0.0_CC2 A_30224 (limits tied to an identity, per client_id, DPoP key or subject, MUST be in the Guard and not in components in front) and A_30225 (reaching a limit is a security event). Both components need the same thing, and they never import each other (zeta-guard decision-32), so it belongs here.

Where (maintainer, 2026-12-11): a package ratelimit in the module httpguard, beside its checks and versioned with them, and not a function of package httpguard itself: httpguard's checks stay functions of the request without clock, logger, state or ResponseWriter, while a limit has state and a clock and decides on every answer. A module of its own (go/ratelimit) was the alternative.

The model is zeta-authserver api/limit.go (its TASK-61 and TASK-62, README 'Rate limit'): fixed windows aligned to multiples of their length, so every replica has the same; the quota of a window cut into shares of a tenth of the limit; a replica takes the next free share from the store (insert-if-absent of key and share, expiring with the window) and lets that many requests through from memory; with no share left it refuses until the window ends without asking again. A request within the limit costs a tenth of a round trip, one over it none, so the limiter cannot be turned against the store; more than the limit never passes. Without the store a replica counts for itself and says so. The addresses remembered are bounded (100 000 there).

Shape: standard library only, like httpguard. The store is an interface of the package's own (take the next free share of a key from a given share on, until a time), which a caller implements on kv (zeta-authserver seals the records and names the client by HMAC); the clock is passed in. The key is the caller's: an address from Proxies.Client, or an identity (a DPoP key thumbprint, a client_id). A decision says allowed or not, limit, remaining, reset and Retry-After, and whether it is the first refusal of the window (for A_30225's event), and whether the store was away; a helper sets the headers of A_26668-02, while the body of a 429 stays the caller's. Nothing is logged here.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Package httpguard/ratelimit, standard library only, with store and clock passed in and no logger
- [ ] #2 Replicas that share one store never let more than the limit through in a window, shown by a test with several limiters on one fake store; without the store each counts for itself and the decision says so
- [ ] #3 A decision carries limit, remaining, reset and Retry-After (A_26668-02, A_30510) and marks the first refusal of a window (A_30225); a helper sets the headers
- [ ] #4 Keys by address and by identity; the memory a limiter holds is bounded; a fuzz or property test over keys and times
- [ ] #5 Tagged as a release of go/httpguard with a README section; zeta-authserver and zeta-pep-proxy named as its users
<!-- AC:END -->
