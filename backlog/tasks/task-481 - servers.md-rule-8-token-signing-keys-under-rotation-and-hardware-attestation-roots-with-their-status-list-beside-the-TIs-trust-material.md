---
id: TASK-481
title: >-
  servers.md rule 8: token signing keys under rotation, and hardware attestation
  roots with their status list, beside the TI's trust material
status: Done
assignee: []
created_date: '2026-12-03 14:39'
updated_date: '2026-12-04 20:13'
labels:
  - docs
dependencies: []
references:
  - docs/design/servers.md
priority: medium
ordinal: 478000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Asked by zeta-authserver-go (TASK-159). Rule 8 (TASK-395) lets only the TI's trust material be refreshed at run time; every other file is read at start and changed by a rollout. Two kinds of material in zeta-authserver-go are read at run time on purpose and are not TI trust material: (1) the token signing key and the public keys beside it (gemSpec_ZETA A_26281-01, rotation at a configurable interval with the old key in the key set while its tokens live), followed every 30 s (internal/host/keys.go); the maintainer kept this for the HSM too (zeta-authserver-go TASK-141, 2026-11-27: the signing key ids in a file read every 30 s, rollover without a restart). A rotation is three steps, each on every replica before the next, and a rollout per step works too, but costs a rolling restart per step and the PEP's key-set cache dictates the wait anyway. (2) The hardware attestation roots of Apple and Google and Google's attestation status list (gemSpec_ZETA 5.6.4, A_29737 to A_29740, A_29743), written by a producer Job from gematik's signed provisioning image and from Google, mounted, and read at each registration (internal/host/attest.go). Google's status list revokes attestation keys and changes daily: it is revocation data with a validity shorter than a rollout, like OCSP. Decide for each whether rule 8 names it beside the TI's trust material (with the reason and the conditions: verified before use, replaced as a whole, failure keeps the old one, age as a metric), or whether the consumer reads it at start and a change is a rollout.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Rule 8 says for the signing key set under rotation whether it is refreshed at run time, with the reason
- [x] #2 Rule 8 says for attestation roots and revocation status lists whether they are refreshed at run time, with the reason
- [x] #3 zeta-authserver-go TASK-159 is told the outcome
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Rule 8: hardware attestation roots with their status lists (2) and a token signing key set under rotation (3) are refreshed at run time under the same conditions as the TI's trust material (verified before use, swapped whole, failure keeps the old set, age as a metric, reported as it changes).

2026-12-04: rule 8 merged to main. #3 open: zeta-authserver-go TASK-159 is to be told; the maintainer leaves that repository alone for now.

2026-12-04: #3 by the maintainer's decision: the outcome is on main (servers.md rule 8, 8d63af98); zeta-authserver-go reads it when TASK-159 is next worked on.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
servers.md rule 8 names, beside the TI's trust material, a token signing key set under rotation (A_26281-01) and hardware attestation roots with their status lists as material refreshed at run time, under the same conditions: verified before use, replaced as a whole, a failure keeps the old, age as a metric. zeta-authserver-go's 30 s key rotation and its attestation reads stay as they are. Merged to main (8d63af98).
<!-- SECTION:FINAL_SUMMARY:END -->
