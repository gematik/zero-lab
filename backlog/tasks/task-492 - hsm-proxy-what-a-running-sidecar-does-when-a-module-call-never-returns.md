---
id: TASK-492
title: 'hsm-proxy: what a running sidecar does when a module call never returns'
status: Done
assignee: []
created_date: '2026-12-04 07:01'
updated_date: '2026-12-04 07:58'
labels:
  - hsm-proxy
dependencies: []
priority: medium
ordinal: 491000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Split from TASK-491. A PKCS#11 call of a running sidecar that blocks in the module (p11-kit-client.so or a vendor's module waiting on its HSM without a bound) holds its session for good; health reports NOT_SERVING once the background check times out, but liveness stays green, so nothing restarts the sidecar. A blocked call cannot be cancelled and the module cannot be initialised again beside it. TASK-491 removed the cause seen in the test HSM (socat's lost request); the question stays for vendors' modules.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Decided and recorded what a running sidecar does when a module call never returns (e.g. liveness fails after the check has timed out repeatedly, so the platform restarts it)
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Decided 2026-12-04 (maintainer agreed): a check that stays without an answer ends the sidecar, so the platform starts it again. Built as the process ending rather than the liveness probe failing: the same restart, without a new probe state, and it also holds under Docker's restart policy. serve() ends with an error once one background check has not answered for STUCK_ROUNDS = 3 rounds (3 s, then two intervals: about 13 s at the default 5 s), without the graceful end, which would wait for a request blocked in the module; main shuts the runtime down in the background, since dropping it waits for the blocked thread. A token that answers with an error (HSM away) keeps the sidecar up, NOT_SERVING, as before. Shown: unit test task_492_a_check_blocked_for_three_rounds_ends_the_sidecar (20 runs with the TASK-426 hang test, no flake); live, the test HSM paused under running sidecars: NOT_SERVING after 3 s, exit 1 after 16 s with the reason; just hsm-proxy-test-hsm and tcp pass (HSM restart included).
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
hsm-proxy ends with exit 1 once one background check has stayed without an answer for three rounds (about 13 s by default), without waiting for the calls in flight or for the thread blocked in the module, and the platform starts it again; a token that answers with an error keeps the sidecar up. Test, live check with a paused HSM, README, operating guide and release notes.
<!-- SECTION:FINAL_SUMMARY:END -->
