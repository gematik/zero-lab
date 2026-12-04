---
id: TASK-500
title: 'dpop: an Error says which check of Section 4.3 refused the proof'
status: Done
assignee: []
created_date: '2026-12-04 21:10'
updated_date: '2026-12-04 21:27'
labels: []
dependencies: []
ordinal: 499000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
zeta-pep-proxy-go (its TASK-14) checks proofs with Verifier.Verify. gemSpec_ZETA A_29676 asks a PEP for 403 where htu is not the URL it was called at, while every other fault of a proof is 401 (RFC 9449 7.1). An *Error has the code and a description; a caller that has to tell the htu check from the others can only compare the description's text. Asked for: the check as a value of the Error (htu, htm, binding, replay, age, form), stable across releases. Also met there: the comparison of htu normalizes dot segments on both sides, so a proof for /b covers a request for /a/../b; the proxy refuses such paths before it asks, and the documentation of Request.URI could say that the caller owes this where the path is handed on as it was sent.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 An Error names the check that refused
- [x] #2 Request.URI says what the caller owes for paths with dot segments
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Error.Check with eight stable values (form, signature, htm, htu, nonce, age, binding, replay); every refusal sets one, and every refusal test asserts it through requireRefused. Request.URI documents dot-segment removal on both sides and the caller's duty. Tests TestTASK500ARefusalNamesItsCheck, TestTASK500DotSegmentsAreRemovedOnBothSides; just check-changed green (dpop and its dependents).
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
go/dpop v1.0.0-beta.5: Error.Check names the refusing check with stable values (form, signature, htm, htu, nonce, age, binding, replay), so zeta-pep-proxy-go answers a wrong htu with 403 (A_29676) and the rest with 401 without reading text; Request.URI documents dot-segment removal and the caller's duty. Merged to main, tagged go/dpop/v1.0.0-beta.5.
<!-- SECTION:FINAL_SUMMARY:END -->
