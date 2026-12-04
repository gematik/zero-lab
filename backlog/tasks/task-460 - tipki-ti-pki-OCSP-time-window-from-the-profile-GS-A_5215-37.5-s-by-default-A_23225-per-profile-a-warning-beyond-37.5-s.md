---
id: TASK-460
title: >-
  tipki, ti-pki: OCSP time window from the profile; GS-A_5215 (37.5 s) by
  default, A_23225 per profile, a warning beyond 37.5 s
status: Done
assignee: []
created_date: '2026-11-30 07:56'
updated_date: '2026-12-04 09:52'
labels:
  - go
  - ti-pki
  - spec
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
- [x] #1 Without a profile and without a per-call setting, tipki and ti-pki judge every fetched response by GS-A_5215 with 37.5 s; a response 38 s old is refused (test cites GS-A_5215)
- [x] #2 Every registry profile in tipki and ti-pki carries A_23225 for nonQES certificates; validating through a profile accepts a nonQES response 50 s and 59 min old, refuses 61 min old and 6 min ahead, and a QES response 38 s old stays refused (tests cite A_23225 and GS-A_5215)
- [x] #3 Rule and maximum age can be set per call (ResponseCheck, checker option, ti pki verify), and a call's setting wins over the profile's; tests show call over profile over default
- [x] #4 A response accepted while its producedAt is more than 37.5 s old yields a warning with its own stable code (Go and Rust alike), cached results included; the verdict stays valid; ti pki verify shows it among the warnings
- [x] #5 spec/pki-path, the shared corpus, traceability, READMEs and release notes describe the new default and the profile rule; hosts that need A_23225 (idpd, zero-epa trust, zaddy/ZETA paths, ti-client) get it through their profile or set it explicitly
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Branch feat/ocsp-time-window. TASK-461 answered: A_23225 covers fetched responses too.

1. ti-pki core (ocsp.rs, revocation.rs, validate.rs, profile.rs, error.rs)
   - TimeRule: GsA5215 { max_age } (default, max_age 37.5 s: producedAt within [now - max_age, now + 37.5 s], thisUpdate at most 37.5 s ahead, nextUpdate at most 37.5 s past) and A23225 { max_age } (D, default 1 h: now - D <= producedAt <= now + 5 min, thisUpdate and nextUpdate not read). ResponseCheck.rule replaces max_response_age.
   - RevocationResult.aged: accepted while producedAt was more than 37.5 s old when checked; kept by the memory cache and the store (verified again as of the fetch).
   - RevocationChecker::check_for(cert, issuer, store, profile_rule) with a default that calls check; OcspChecker: the call's rule (with_time_rule; with_max_response_age keeps GS-A_5215 with a raised age) before the profile's before GS-A_5215.
   - Validator.ocsp_time_rule; Profile::validator sets A_23225 (1 h) for every type but C.CH.QES and C.HP.QES; validate passes it; an accepted aged result adds the warning ocsp_response_old (new ErrorCode, Go alike).
   - Tests named after GS-A_5215 and A_23225: default refuses 38 s; through a profile nonQES 50 s and 59 min accepted with the warning, 61 min and 6 min ahead refused, QES 38 s refused; call over profile over default; cached result keeps the warning.
2. spec/pki-path: OCSP-004 (the window: rule by call, profile, default), OCSP-005 unchanged, VALID rule for the warning; corpus: a window section (good response at offsets under both rules), blessed; traceability.
3. go/tipki: the same (TimeRule, check option, profile, warning code, corpus reader); go hosts (idpd, epa trust, zaddy) checked: through a profile or set explicitly.
4. ti-client and ti-cli: ti pki verify --ocsp-time-rule gs-a-5215|a-23225 with --ocsp-max-age; report names rule and max age; schema enum for ocsp_response_old.
5. READMEs, release notes (Rust, Go section when tagged), traceability blessed; just check-changed in rust/ and go/.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-11-30: on hold until TASK-461; the maintainer clarifies with gematik's PKI team whether A_23225 covers fresh responses or only the cache. If only the cache: fresh responses always GS-A_5215, cache hits under the profile's A_23225 up to D, the warning applies to cache hits.

2026-12-02: blocked on the gematik PKI team's answer (TASK-461).

2026-12-04: implemented on feat/ocsp-time-window.
- The spec rule is OCSP-006 (the plan's OCSP-004 is taken by the Go test of real responses); the warning is VALID-010. Under A_23225 a result is also reused until producedAt + D at most (OCSP-005), since A_23225 bounds cached responses as it does fetched ones.
- ResponseCheck keeps rule and max_response_age as two fields; with_max_response_age raises the age under whichever rule applies.
- Hosts: ti-client and idpd (idpd-sig, C.FD.SIG) get A_23225 through their profile. TLS-server verification (ti-pki tls.rs; tipki tls.go used by zero-epa and pep through titls) and the TSL signer's status build no profile validator and stay on GS-A_5215 in both languages; a host can set OcspChecker's rule. zaddy does not use tipki.
- Corpus: spec/pki-path/testdata/ocsp.json has a windows section (good by a delegate and by the CA, 14 offsets, both rules) and aged in every outcome; Go reads both. The profile corpus lists ocsp_response_old.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
OCSP responses are judged by GS-A_5215 by default and by A_23225 for nonQES certificates through every profile (QES stays GS-A_5215); a call's rule wins (OcspChecker::with_time_rule, OCSPChecker.TimeRule, ti pki verify --ocsp-time-rule). Under A_23225 a cached result is reused until producedAt + D at most. A response accepted while more than 37.5 s old is marked aged and reported as the warning ocsp_response_old, cached results included. spec/pki-path OCSP-006 and VALID-010, the ocsp.json windows section, Go parity, schema, READMEs and release notes.
<!-- SECTION:FINAL_SUMMARY:END -->
