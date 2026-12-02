---
id: TASK-460
title: >-
  tipki, ti-pki: OCSP time window from the profile; GS-A_5215 (37.5 s) by
  default, A_23225 per profile, a warning beyond 37.5 s
status: To Do
assignee: []
created_date: '2026-11-30 07:56'
updated_date: '2026-12-02 20:51'
labels:
  - go
  - ti-pki
  - spec
  - blocked
dependencies:
  - TASK-461
references:
  - docs/design/testing.md
  - spec/pki-path
  - >-
    https://gemspec.gematik.de/docs/gemSpec/gemSpec_PKI/gemSpec_PKI_V2.28.0/#GS-A_5215
  - >-
    https://gemspec.gematik.de/docs/gemSpec/gemSpec_PKI/gemSpec_PKI_V2.28.0/#A_23225
priority: high
ordinal: 463000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Follows TASK-448 (2026-11-30, maintainer): the time behaviour of OCSP queries changes again.
- Default is GS-A_5215: tolerance t exactly 37.5 s for producedAt, thisUpdate and nextUpdate, for every certificate, when no profile and no call says otherwise.
- The time can be set per profile and per call (call before profile before default).
- A_23225 (D one hour, producedAt up to 5 min ahead, thisUpdate/nextUpdate not read, cache until producedAt + D), built in TASK-448 as the rule for every nonQES certificate, applies only through a profile: every profile in the registry carries it for nonQES certificates (maintainer: all profiles, tsl-sig and epa-vau-aut included). QES certificates stay under GS-A_5215.
- A response accepted under a wider window (A_23225 or a time raised per call) whose producedAt is more than 37.5 s old yields a non-critical warning, not an error. Under the default, beyond 37.5 s stays a refusal, as GS-A_5215 demands.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Without a profile and without a per-call setting, tipki and ti-pki judge every fetched response by GS-A_5215 with 37.5 s; a response 38 s old is refused (test cites GS-A_5215)
- [ ] #2 Every registry profile in tipki and ti-pki carries A_23225 for nonQES certificates; validating through a profile accepts a nonQES response 50 s and 59 min old, refuses 61 min old and 6 min ahead, and a QES response 38 s old stays refused (tests cite A_23225 and GS-A_5215)
- [ ] #3 Rule and maximum age can be set per call (ResponseCheck, checker option, ti pki verify), and a call's setting wins over the profile's; tests show call over profile over default
- [ ] #4 A response accepted while its producedAt is more than 37.5 s old yields a warning with its own stable code (Go and Rust alike), cached results included; the verdict stays valid; ti pki verify shows it among the warnings
- [ ] #5 spec/pki-path, the shared corpus, traceability, READMEs and release notes describe the new default and the profile rule; hosts that need A_23225 (idpd, zero-epa trust, zaddy/ZETA paths, ti-client) get it through their profile or set it explicitly
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Scope: go/tipki and rust ti-pki, same design in both; ti-client/ti-cli and the Go hosts follow. Builds on TASK-448's TimeRule.

1. Rule and default (ocsp.go, ocsp.rs)
   - TimeRule: GsA5215 becomes the default (zero value in Go, Default in Rust); RuleByCertificate is renamed A23225: A_23225 for a nonQES certificate, GS-A_5215 for C.CH.QES/C.HP.QES.
   - Maximum age per rule: GS-A_5215 uses ClockTolerance (37.5 s) unless a call raises it; A_23225 uses D (A23225MaxResponseAge, 1 h). DefaultMaxResponseAge no longer means D; renamed so the two cannot be confused.
   - New type ResponsePolicy {Rule, MaxResponseAge (zero = the rule's default)}; ResponseCheck takes it.
2. Profile carries the policy (profile.go, profile.rs)
   - Profile gets an OCSP field (ResponsePolicy); every registry profile sets A_23225. Validator takes it from the profile like RevocationMode.
   - Precedence: call > profile > default. A call that names GS-A_5215 for its own reason (TUC_PKI_018 stapling, TSLDET-020 signer status, epa/vau A_24624) keeps it, whatever the profile.
3. Policy reaches the checker
   - RevocationChecker.Check / check gets the ResponsePolicy as a parameter (explicit, no context value; sans-I/O stays). Implementers: OCSPChecker/OcspChecker, StapledOcsp, Unchecked and the test doubles.
   - OCSPChecker/OcspChecker keep an option (WithTimeRule/with_time_rule, WithMaxResponseAge/with_max_response_age) as the call setting; it wins over what the validator passes.
   - Cache: an entry stores producedAt; on a hit the window is judged again under the asking policy. Outside it, the responder is asked anew (an A_23225 entry is not reused for a GS-A_5215 caller). Lifetime: A_23225 until producedAt + D, GS-A_5215 as today for QES (CacheTTL, nextUpdate).
4. Warning beyond 37.5 s
   - RevocationResult gets the age it was accepted with; the validator adds a warning when the policy was wider than GS-A_5215 and the age exceeds ClockTolerance: Go CodeOCSPResponseAged, Rust ErrorCode::OcspResponseAged, message names the age, 37.5 s and the rule that accepted it. Cache hits measured at now.
   - Under the default the response beyond 37.5 s is refused as today (OCSP-005).
5. Callers
   - ti-client/ti-cli: the chosen profile's policy applies; --ocsp-max-age stays the call setting; new --ocsp-time-rule gs-a-5215|a-23225; with --profile none the default GS-A_5215 applies. Report shows rule, max age and the warning.
   - Go hosts: idpd, zero-epa trust, epatest, zaddy/pep paths checked: validation through a profile gets A_23225; where a host validates without a profile and needs A_23225 (the TASK-448 trigger: a responder 50 s behind), it names it explicitly. epa/vau unchanged (GS-A_5215, 24 h).
6. Spec, tests, documents
   - spec/pki-path: OCSP-005 (default GS-A_5215), OCSP-006 (A_23225 only by profile or call), new OCSP-007 (warning beyond 37.5 s); corpus with the policy as an input, blessed; Go matches it.
   - Tests in Go and Rust named after GS-A_5215/A_23225: default 38 s refused; profile 50 s and 59 min accepted with warning, 61 min and 6 min ahead refused; QES under profile 38 s refused; call over profile over default; cache hit under a stricter caller asks anew; 30 s under profile no warning.
   - TRACE_BLESS traceability, tipki and ti-pki READMEs, release notes (behaviour change: the default tightens back to 37.5 s; minor versions).
7. Checks and release: just check-changed in rust/ and go/; go/tipki minor, hosts pinned; ti-pki with the next ti release; zeta-authserver-go told (its default tightens unless it validates through a profile).

No commit without the maintainer's go-ahead.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-11-30: on hold until TASK-461; the maintainer clarifies with gematik's PKI team whether A_23225 covers fresh responses or only the cache. If only the cache: fresh responses always GS-A_5215, cache hits under the profile's A_23225 up to D, the warning applies to cache hits.

2026-12-02: blocked on the gematik PKI team's answer (TASK-461).
<!-- SECTION:NOTES:END -->
