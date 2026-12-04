---
id: TASK-495
title: >-
  OCSP time window: A_23225 by default, GS-A_5215 only for QES and no longer
  selectable
status: Done
assignee: []
created_date: '2026-12-04 17:06'
updated_date: '2026-12-04 17:36'
labels:
  - ti-pki
  - tipki
  - ocsp
dependencies: []
ordinal: 494000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
PKI team, 2026-12-04: the target is A_23225 alone, i.e. revocation information at most an hour old and at most five minutes from the future by default. TASK-460 made GS-A_5215 the default and A_23225 a profile option for nonQES. Maintainer's decisions (2026-12-04): (1) QES stays under GS-A_5215, A_23225 covering nonQES by its text; (2) GS-A_5215 is no longer selectable (no --ocsp-time-rule value, no API to choose it), it remains only as QES's fixed rule; (3) ocsp_response_old stays only where GS-A_5215 applies, i.e. QES.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Every nonQES path (end entities, TLS servers, the TSL signer's status) uses A_23225 by default in ti-pki and tipki, shown by tests named after A_23225
- [x] #2 QES uses GS-A_5215, and nothing selects GS-A_5215 for a nonQES certificate
- [x] #3 ocsp_response_old is reported only under GS-A_5215 (QES)
- [x] #4 Spec rules OCSP-006 and VALID-010, ocsp.json, ti-cli and the release notes follow; traceability reblessed; just check green in rust/ and go/
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-04: Rust ti-pki: TimeRule::for_certificate/for_type (QES -> GS-A_5215, else A_23225); ResponseCheck::new is A_23225's (TLS stapled, TSL signer status); with_time_rule, Validator::ocsp_time_rule, Profile::ocsp_time_rule and RevocationChecker::check_for removed; aged only under GS-A_5215. ti-client: Request::ocsp_time_rule removed, OcspSettings.time_rule is the end entity's. ti-cli: --ocsp-time-rule removed (a test shows it is refused). Go tipki: TimeRuleA23225 is the zero value, TimeRuleForType/TimeRuleFor, NewResponseCheck A_23225, OCSPChecker.TimeRule, ProfileRevocationChecker/CheckFor, Validator.OCSPTimeRule and OCSPTimeRule(t) removed; epa/vau's literal ResponseCheck now A_23225 (nonQES). Corpus reblessed (57 matrix cases, the A_23225 windows no longer aged); traceability reblessed; spec pki-path OCSP-006/VALID-010, READMEs, rust release notes (the unreleased TASK-460 entries rewritten). TSLSIG-042's too-old test now 61 min.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
The certificate decides the OCSP time rule: A_23225 for every certificate but C.CH.QES and C.HP.QES (end entities, TLS servers, the TSL signer's status, unknown types), GS-A_5215 for QES. The selection API is gone in ti-pki, ti-client, ti-cli (--ocsp-time-rule refused) and tipki; ocsp_response_old only under GS-A_5215. Corpus and traceability regenerated; spec pki-path OCSP-006/VALID-010, READMEs and release notes follow. just check green in rust/ and go/.
<!-- SECTION:FINAL_SUMMARY:END -->
