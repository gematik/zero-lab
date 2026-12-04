---
id: TASK-402
title: 'hsm-proxy: access by calling component and key_id (A_28830)'
status: Done
assignee: []
created_date: '2026-11-19 15:42'
updated_date: '2026-12-04 19:36'
labels:
  - rust
  - hsm
  - security
dependencies:
  - TASK-401
references:
  - rust/ti-hsm-proxy
priority: medium
ordinal: 415000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
gemSpec_ZETA A_28830: the HSM proxy must be able to restrict the operations by calling component and key_id, the components authenticated by mTLS. After TASK-401: on a Unix socket the sidecar does not ask who calls and serves the configured keys (maintainer, 2026-11-19); over its own mTLS the listener admits the identities of HSM_PROXY_LISTEN_TLS_PEER_NAME to every key; behind a declared mesh the mesh's policy decides who calls. Missing: per key, which identities may use it, e.g. a list of callers per entry of the keys file, honoured over mTLS and refused at start where the mode cannot tell callers apart.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Over mTLS a key can be restricted to named identities, and a call by another identity is refused with PERMISSION_DENIED
- [x] #2 A keys file that restricts keys under a mode that cannot tell callers apart does not start
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Keys file entries take callers (identities of the mTLS allowlist); each keyed call is held to them and refused with PERMISSION_DENIED (a_28830_a_key_restricted_to_its_callers_refuses_another_with_permission_denied, SoftHSM2). Callers under unix://, TLS without client certificates or accepted plaintext, or naming an identity the listener does not admit, stop the start (a_28830_restricted_keys_need_a_listener_that_tells_callers_apart). just hsm-proxy-softhsm2 and just check-changed green.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
hsm-proxy restricts a key to named mTLS callers (A_28830): callers in the keys file, PERMISSION_DENIED for another identity, a start refusal when the listener cannot tell callers apart or does not admit a named caller. Unit and SoftHSM2 tests, README and release notes. Merged to main.
<!-- SECTION:FINAL_SUMMARY:END -->
