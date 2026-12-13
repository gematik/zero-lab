---
id: TASK-529
title: 'tipki: the README says of soft-fail what the code does'
status: Done
assignee: []
created_date: '2026-12-13T09:38:00Z'
updated_date: '2026-12-13T09:55:00Z'
labels:
  - go
  - tipki
dependencies: []
references:
  - go/tipki/README.md
  - spec/pki-path/README.md
priority: low
type: docs
ordinal: 527000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
go/tipki/README.md, Revocation modes, says soft-fail accepts an unknown status with a warning and applies only to a validator configured without a profile. Since TASK-462, ApplyRevocation refuses unknown in every mode (VALID-009 of spec/pki-path), and a caller may loosen the mode for one check by setting Validator.Revocation after Profile.Validator.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The table and the text of README.md agree with ApplyRevocation and VALID-009
- [x] #2 The README says how a caller tolerates an unavailable responder, with and without a profile
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
README only. The table and text follow ApplyRevocation, OCSPChecker.Check (no responder URL is unknown) and verifyResponse (outside the time window is unknown); TestVALID009TolerateOCSPFailureToleratesNoAnswerNeverUnknown passes.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
go/tipki/README.md, Revocation modes: unknown is an error under soft-fail too, an unavailable responder has a row of its own, and a caller loosens the mode for one check by setting Validator.Revocation, with or without a profile. No code changed; the VALID-009 test passes.
<!-- SECTION:FINAL_SUMMARY:END -->
