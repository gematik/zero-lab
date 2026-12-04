---
id: decision-22
title: Whether a policy decision point fetches its own policy bundles
date: '2026-11-18 21:34'
status: accepted
---
## Context

Rule 8 says a policy engine's policies are configuration under rule 7, mounted at start and never loaded at run time. Rule 30 makes every fetch from an external host egress through one client. A policy bundle that comes from elsewhere is, under both rules, the work of a producer: a CronJob from the same image that fetches, verifies and exports, as rule 8 has it for trust material.

Some deployments expect the policy decision point to fetch its policy bundles itself, as a standalone image downloads its own trust material (decision-12).

## Decision

Three options were weighed:

1. **The producer fetches, a new start takes it in.** The policy decision point never downloads policies. A new bundle arrives as a mounted file and takes effect with a new start, so the measurement of rule 7 covers it.
2. **The policy decision point fetches** signed bundles through the egress client of rule 30, verifies them and takes them into use at run time.
3. **The producer fetches, the policy decision point re-reads.** A producer Job (zeta-admin-tools, a subcommand `policy` apart from `trust`) pulls the active and the simulation bundle from the local registry cache and puts each into a ConfigMap of its own. The policy engine reads the mounted bundle again when it changes, verifies its author and release signatures (A_28832) and swaps it as a whole; a failed reading keeps the bundle in force and raises a metric, and the age of the bundle in force is a metric.

Decided 2026-12-04: option 3. gemSpec_ZETA A_25739-02 asks for a new bundle every 60 s, which a rollout per bundle cannot keep; the engine still opens no connection of its own. Rule 8 names signed policy bundles as the fourth kind of material refreshed at run time (TASK-452).

## Consequences

- Option 3 changes rule 8 (signed policy bundles are refreshed at run time, from a mount), rule 7 (the hash of the bundle in force is reported each time it changes) and rule 22 (replicas hold different bundles for as long as the mounted file takes to reach them all). The audit record of rule 21 already carries the policy hash per decision.
- Option 1 changes no rule. A policy change is a rollout, and a standalone image without a producer has only the policies it was started with.
- Option 2 changes rule 8 ("never loaded at run time") and rule 7 (configuration that changes behaviour is measured or hashed and reported): the bundle's signer becomes a trust source of rule 29, the hash of the policies in force has to be reported as they change, and the audit record of rule 21 already carries it per decision. Replicas can disagree on the policy in force for the time of a download, which rule 22 has to cover.
