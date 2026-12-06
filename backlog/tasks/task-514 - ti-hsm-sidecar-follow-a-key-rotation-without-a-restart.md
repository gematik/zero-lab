---
id: TASK-514
title: >-
  ti-hsm-sidecar: key rotation by announcement, role key_ids switched while
  serving
status: Done
assignee: []
created_date: '2026-12-06 09:32'
updated_date: '2026-12-06 15:43'
labels:
  - hsm
dependencies:
  - TASK-511
priority: low
ordinal: 512000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Maintainer, 2026-12-06: a rotation announces the new key first, so for a while two or three key identifiers are served, then the instances switch. The standard pattern, and gemSpec_ZETA 2.0.0 (draft) plans it for a KEK: three key_ids by role, Future (announced, no operation), Active (encrypts and decrypts), Deprecated (decrypts the holdings only, during a switch); every instance switches Active and Deprecated in one step, the operator sees whether all have switched, and a key_id never names a generation. For the sidecar the key_id stays what callers name; what changes is the key behind it on the HSM (its label). servers.md rule 8 allows refreshing a key set under rotation at run time where only identifiers change in an HSM (point 3, token signing keys); the KEK under the same pattern joins it.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A changed keys file is taken while serving, outside the request path; a set with a key that fails its checks leaves the old set in force, is logged and counted
- [x] #2 Calls in flight are not refused during the switch; a test proves it
- [x] #3 Role key_ids (future, active, deprecated) map to labels on the token, operations per role enforced, the set in force reported as it changes
- [x] #4 servers.md rule 8 names the sidecar's key set as refreshed at run time, with the reason
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. Keys file: an entry may name the label of the key on the token apart from its key_id, and a role (future, active, deprecated); operations per role are enforced (encrypt only active; decrypt active and deprecated; future none), refusals as FAILED_PRECONDITION in the HTTP profile.
2. The keys file is read again when it changes, in the background (no request path): parsed, every key found and checked on the token, then the set replaces the old one as a whole; a failure keeps the old set, is logged and counted. Calls in flight finish on the set they started with.
3. Rule 7: the set in force is reported as it changes (key_id to label and role, a hash of the file), so the operator sees whether every instance switched.
4. servers.md rule 8, point 3: the HSM-held key set under rotation covers the sidecar's keys file (signing keys and KEKs), with the reason.
5. Tests: a switch under load drops no call; a set with a missing or wrong-kind key is refused and the old stays; the role table. Test HSM recipe: provision a new generation, announce, switch, retire, sidecars without restart (TASK-513 AC3).
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-06, maintainer: confirmed, reload in the sidecar as key services (Vault Transit, cloud KMS) rotate behind a stable key_id; a rollout stays the operator's fallback.

2026-12-06: KeySet (keys_file.rs) maps key_id to label and role; HsmProxy holds it as Arc behind a RwLock, replace() opens every key before the swap; the caller restriction moved from the TLS listener to the set in force. main.rs reads the file every HSM_SIDECAR_KEYS_INTERVAL_MS outside the request path, logs keys in force (SHA-256, key_id=label (role)) or keys file not taken with a refused count. The sidecar exports no metrics (TASK-405), so the count is in the log line. Tests: four task_514 unit tests in service.rs (role table, switch, refused set keeps the old, calls in flight under 200+ switches); shared_pkcs11 task_514 drives a rotation against the running test-HSM sidecars, run by just hsm-sidecar-test-hsm.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Keys file entries name a label and a role (future, active, deprecated); the file is read again every HSM_SIDECAR_KEYS_INTERVAL_MS and a changed set taken as a whole once every key is fit, calls in flight finishing on their set; the set in force logged with its SHA-256.
<!-- SECTION:FINAL_SUMMARY:END -->
