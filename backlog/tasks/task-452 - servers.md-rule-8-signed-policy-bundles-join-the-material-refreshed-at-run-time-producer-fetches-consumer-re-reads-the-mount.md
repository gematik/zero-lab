---
id: TASK-452
title: >-
  servers.md rule 8: signed policy bundles become a second kind of material
  refreshed at run time, beside the TI's trust material
status: Done
assignee: []
created_date: '2026-11-28T16:45:00Z'
updated_date: '2026-12-04 19:36'
labels:
  - docs
dependencies: []
ordinal: 460000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Asked by zeta-authserver-go (TASK-239, its decision-22, proposed). gemSpec_ZETA 2.0.0_CC A_25739-02 requires the policy engine to take a new bundle from the registry every 60 s, and A_28832 requires the author and release signatures to be checked before a bundle is taken in. Rule 8 lets only the TI's trust material be refreshed at run time, and says policies are configuration read at start and changed by a rollout. A policy is not trust material in the sense of PKI CAs or a TSL; it only shares the delivery mechanism. The maintainer said (2026-11-28): a producer Job (zeta-admin-tools, a subcommand 'policy' apart from 'trust') pulls the active and the simulation bundle from the local registry cache and puts each into a ConfigMap of its own, and the policy engine's image verifies the signature. The engine reads the mounted bundle again when it changes, verifies it, and swaps it as a whole; a failed reading keeps the bundle in force and raises a metric, and the age of the bundle in force is a metric. Change rule 8 so that signed policy bundles are a second kind of material refreshed at run time, beside the TI's trust material and not part of it, with the specification's 60 s as the reason; settle decision-22 (proposed) with this third option; and check rules 7 (measurement: the policy hash is reported, as rule 21 already has it per decision) and 22 (replicas disagreeing for the kubelet's refresh delay).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Rule 8 names signed policy bundles beside the TI's trust material, with the reason and the conditions (verified before use, swapped as a whole, failure keeps the old one, age as a metric)
- [x] #2 decision-22 decided, naming the producer-and-re-read option
- [x] #3 Rules 7, 21 and 22 checked for consequences; rule numbers unchanged
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Rule 8 lists four kinds of material refreshed at run time; signed policy bundles are the fourth, read from a mount (decision-22 accepted, option 3). Rules 7 and 22 got a sentence each; rule 21 already carries the policy hash per decision. Rule numbers unchanged.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
servers.md rule 8 names the four kinds of material refreshed at run time and the conditions they share; decision-22 accepted with option 3. Merged to main.
<!-- SECTION:FINAL_SUMMARY:END -->
