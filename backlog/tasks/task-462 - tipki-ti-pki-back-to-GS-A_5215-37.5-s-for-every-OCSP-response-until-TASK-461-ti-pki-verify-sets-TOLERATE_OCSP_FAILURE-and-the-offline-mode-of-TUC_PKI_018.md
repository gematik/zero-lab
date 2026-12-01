---
id: TASK-462
title: >-
  tipki, ti-pki: back to GS-A_5215 (37.5 s) for every OCSP response until
  TASK-461; ti pki verify sets TOLERATE_OCSP_FAILURE and the offline mode of
  TUC_PKI_018
status: Done
assignee: []
created_date: '2026-12-01 07:41'
updated_date: '2026-12-01 16:55'
labels:
  - go
  - ti-pki
  - ti-cli
  - spec
dependencies:
  - TASK-448
references:
  - >-
    https://gemspec.gematik.de/docs/gemSpec/gemSpec_PKI/gemSpec_PKI_V2.28.0/#8.3.1.1
  - >-
    https://gemspec.gematik.de/docs/gemSpec/gemSpec_PKI/gemSpec_PKI_V2.28.0/#GS-A_5215
priority: high
ordinal: 468000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Maintainer, 2026-12-01: until gematik's PKI team answers TASK-461, the behaviour before TASK-448 is restored: every fetched OCSP response is judged by GS-A_5215 (producedAt, thisUpdate, nextUpdate within 37.5 s), the cache as before. TASK-460 (A_23225 per profile) waits for the answer.

TUC_PKI_018 (gemSpec_PKI V2.28.0, 8.3.1.1) names caller parameters ti pki verify must offer:
- TOLERATE_OCSP_FAILURE (default false): a check that could not be carried out, e.g. the responder unreachable, does not refuse the certificate. Step 7 still refuses revoked, unknown and a missing or wrong certHash.
- Offline-Modus (ja/nein): no status information is fetched (6a).
Decisions: the flag is the caller's parameter and also holds in production (the report says so; production otherwise stays HardFail); SoftFail in ti-pki and tipki gets exactly TOLERATE_OCSP_FAILURE's meaning, so unknown is an error under it too; --no-ocsp is the offline mode while trust material is still fetched, --offline stays 'no network at all'.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 go/tipki and ti-pki judge every fetched OCSP response by GS-A_5215 with 37.5 s again, as before TASK-448 (code, tests, spec/pki-path, corpus, traceability); the hosts keep their current pins until the release
- [x] #2 SoftFail tolerates only a check that could not be carried out (transport, timeout, status error); revoked, unknown, an untrusted responder and certHash errors refuse; tests in Go and Rust cite TUC_PKI_018
- [x] #3 spec/pki-validation, ti-cli README and release notes describe both flags and the restored window; just check-changed green in rust/ and go/
- [x] #4 ti pki verify --ocsp tolerate-failure sets SoftFail over the profile's HardFail, in production too; the report names the mode and each tolerated failure as a warning
- [x] #5 ti pki verify --ocsp off skips the status query (TUC_PKI_018 6a) while trust material is fetched; revocation_checked false in the report
- [ ] #6 --offline and --ocsp off add the warning revocation_not_checked to the findings, so a valid verdict without a status query is never warning-free
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Branch fix/ocsp-gs-a-5215-interim from main.
1. Revert TASK-448 in code (git revert -n of cc48cd8c and c72daa26): go/tipki ocsp.go, tls.go, ocsp_test.go, README; ti-pki ocsp.rs, tls.rs, tsl_signature.rs, tests, fixtures qes-good/short-next-update, traceability; ti-cli cli.rs/README; spec/pki-path OCSP-005/006 and corpus; go/epa/vau. Kept: go.mod/go.sum pins, backlog files, ReleaseNotes history (a new entry says the window is back). Resolve overlaps with TASK-455 (bundle) by hand.
2. SoftFail = TOLERATE_OCSP_FAILURE (TUC_PKI_018): ti-pki apply_revocation and tipki's mode table: unknown refuses under every mode; only OcspUnavailable from a failed check becomes a warning. Tests cite TUC_PKI_018.
3. ti-client VerifyRequest: tolerate_ocsp_failure and no_ocsp; validator.revocation set after the profile (SoftFail resp. Disabled), not through TrustConfig, so production's HardFail rule for configuration stays and only the explicit call loosens it. ti-cli: --tolerate-ocsp-failure, --no-ocsp (conflicts with --offline), report names the mode; --ocsp-max-age wording back to GS-A_5215.
4. Docs: spec/pki-validation (the caller's parameters), ti-cli README, rust and go ReleaseNotes, ti-pki traceability (TRACE_BLESS), task notes.
5. just check-changed in rust/ and go/. No commit until the maintainer says so.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-01 on fix/ocsp-gs-a-5215-interim, not committed:
- Revert of cc48cd8c and c72daa26 (git revert -n), pins, backlog and ReleaseNotes history kept; ocsp.json and validate.json re-blessed (TI_PKI_BLESS, all features), traceability re-blessed (ti-pki, ti-cli, ti-client).
- SoftFail = TOLERATE_OCSP_FAILURE in ti-pki apply_revocation and tipki ApplyRevocation: unknown refuses in every mode; new rule VALID-009 in spec/pki-path, tests valid_009_* / TestVALID009*.
- CLI: one option instead of two flags (clippy struct_excessive_bools, not allowed away): ti pki verify --ocsp check|tolerate-failure|off; ti-client Request.ocsp_check (OcspCheck AsProfile/TolerateFailure/Skip), set after the profile, production too. --ocsp is TI-only (refused with --validation-profile web) and conflicts with --offline.
- Go ReleaseNotes get their section when go/tipki is tagged (convention); Rust Unreleased updated for ti-pki and ti-cli.
- just check-changed green in rust/ and go/ (jwz unused-import warning is pre-existing).
- AC 3 and 4: built and covered by unit tests and CLI argument tests; not yet run against a live unreachable responder.

AC 3/4 named --tolerate-ocsp-failure/--no-ocsp, implemented as --ocsp tolerate-failure|off (clippy struct_excessive_bools); reworded. Live run 2026-12-01, smcb-ee-test-only.pem --env ref --ocsp-responder http://127.0.0.1:9: check exit 1 ocsp_unavailable error; tolerate-failure exit 0, warning, revocation_mode soft-fail; off exit 0, revocation_checked false, mode disabled, TSL still loaded. The text line said 'not checked (no chain to check)' for a tolerated failure and '(offline)' for --ocsp off: now 'no OCSP answer (tolerated, see findings)' and '(OCSP off)'.

Maintainer, 2026-12-01: --offline warns like --ocsp off. ti-client adds revocation_not_checked (REVOCATION_NOT_CHECKED) for both; schema enum extended.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Every fetched OCSP response is judged by GS-A_5215 (37.5 s) again in go/tipki and ti-pki until TASK-461; SoftFail is TOLERATE_OCSP_FAILURE (unknown always refuses); ti pki verify --ocsp check|tolerate-failure|off; --offline and --ocsp off warn revocation_not_checked. Live run against an unreachable responder recorded in the notes.
<!-- SECTION:FINAL_SUMMARY:END -->
