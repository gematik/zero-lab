---
id: TASK-557
title: >-
  jwz: a string header parameter of another JSON type is refused, not read as
  absent
status: Done
assignee: []
created_date: '2026-12-31T12:00:00Z'
updated_date: '2026-12-31T15:05:00Z'
labels:
  - jwz
  - security
dependencies: []
references:
  - https://github.com/gematik/zero-lab/issues/104
  - rust/jwz/src/header.rs
  - rust/jwz/src/profile/mod.rs
  - rust/jwz/src/x5c.rs
priority: medium
ordinal: 554000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Reported in issue #104. Header::str (rust/jwz/src/header.rs) returns None for a member that is present but not a string, so every caller of typ(), x5t_s256(), kid() and cty() treats a malformed value as a missing one. Policy::check_common (src/profile/mod.rs) passes {"typ":123} to TypRule::IfPresent as absent and accepts it. x5c::chain (src/x5c.rs) skips the leaf thumbprint comparison for "x5t#S256":123 next to x5c. Found while checking the report: a non-string kid skips the kid comparison in jws/mod.rs and jwe/mod.rs (check_kid) and makes JwkSet::resolve (src/jwk.rs) offer every key of the algorithm. In each case the result equals that of a token without the member, so no check is bypassed that omission would not bypass; the defect is that a malformed header is accepted. What RFC 7515 says: §4.1.4 requires kid to be a case-sensitive string; §4.1.8 defines x5t#S256 as a base64url-encoded digest; §4.1.9 and §4.1.10 define typ and cty as media types and leave their processing to the application. No section requires a recipient to reject a wrong JSON type in these members (§5.2 step 3 and §10.12 demand valid JSON, not member types), so refusing them is jwz's own strictness, in line with x5c and jwk, which already answer ErrorCode::InvalidMember for a wrong type. A change to src/profile/mod.rs needs just jwz-recheck for the verification stamp and the traceability table.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 a header whose typ is present and not a string is refused with ErrorCode::InvalidMember under every TypRule, with a test named after RFC 7515 §4.1.9
- [x] #2 x5c::chain refuses a non-string x5t#S256 with ErrorCode::InvalidMember instead of skipping the thumbprint check, with a test named after RFC 7515 §4.1.8
- [x] #3 a non-string kid or cty is refused with ErrorCode::InvalidMember on JWS and JWE, with tests named after RFC 7515 §4.1.4 and §4.1.10
- [x] #4 the header fuzz target and the verification stamps (just jwz-recheck) cover the change
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Policy::check_common refuses typ, cty, kid and x5t#S256 of another JSON type through the new Header::string, before every other check, so the code is InvalidMember also where TypRule::Required answered PolicyViolation before. x5c::chain checks x5t#S256 itself, because a host may call it with a header that no policy has seen (Header::parse). The public accessors typ(), kid(), cty(), x5t_s256() keep their signature. No new fuzz target: no parser was added, and jws_compact, jws_json, jwe_compact and jwe_json already run the policy on every header. alg and enc of another type were already refused as MissingMember and stay so.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Policy::check_common refuses typ, cty, kid and x5t#S256 of another JSON type with ErrorCode::InvalidMember, on JWS and JWE, read and produced; x5c::chain does the same for x5t#S256 on a header no policy has seen. Four tests named after RFC 7515 §4.1.4, §4.1.8, §4.1.9 and §4.1.10 failed before the change. Verified with just check-changed in rust/ and just jwz-recheck (Kani, 7 of 7 harnesses); the full just check is due before the merge. No fuzz target was added: no parser is new and the four header targets already run the policy. Release notes are left to the release.
<!-- SECTION:FINAL_SUMMARY:END -->
