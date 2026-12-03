---
id: TASK-477
title: >-
  ti-hsm-proxy: a core without cryptoki, one generic PKCS#11 adapter,
  provisioning as its own binary
status: Done
assignee: []
created_date: '2026-12-03 10:04'
updated_date: '2026-12-03 10:35'
labels:
  - rust
  - security
  - keys
  - architecture
dependencies:
  - TASK-389
references:
  - rust/ti-hsm-proxy
  - docs/principles.md
priority: medium
ordinal: 477000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Comparison of SoftHSM2 and Utimaco CryptoServer SDK 4.40 (2026-12-03): both are PKCS#11 modules the sidecar reaches with the same calls; what differs is what PKCS#11 leaves open (mechanisms, curves, who makes the GCM IV, return codes on a lost connection) and what lies outside it (configuration file, network, how a token is initialised). The adapter has no vendor branches, but HsmProxy imports cryptoki (RvError, a concrete Pool of Token), so the core's logic (key list, input checks, P1363, failure kinds, health) is tested only against a real token in gated suites (principles 1 and 6); Module::provision (C_InitToken with an SO PIN) is a development path inside the production adapter; the mechanisms the keys need are not checked at start; the suites are named after SoftHSM2. And the simulator mode makes two builds of one sidecar with different behaviour, though provisioning is the token's business (SoftHSM2: C_InitToken; Utimaco: a CryptoServer administrator). Decided with the maintainer 2026-12-03: no per-vendor profiles, one generic PKCS#11 adapter; a vendor's detail that cannot be handled generically is a finding for documentation or configuration; the core behind a small backend trait, a test-only in-memory backend from crates of the workspace; provisioning moves into its own binary hsm-provision (development and tests only, rule 17), the simulator image runs it before hsm-proxy.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 HsmProxy and its failure mapping use no cryptoki type; the PKCS#11 adapter is the only user of cryptoki
- [x] #2 The core's logic (key list, input checks, signature form, failure kinds, health) is tested without a token, through a test-only in-memory backend made of crates already in the workspace
- [x] #3 At start hsm-proxy refuses a key list whose mechanisms the token does not offer, naming key and mechanism
- [x] #4 hsm-proxy has no simulator mode and makes or imports no key; token initialisation, keys from the keys file and keys derived from a seed are hsm-provision's, checked by just nonprod-absent
- [x] #5 One command still starts the simulator (TASK-389 #3), and the suites against a token carry neutral names (*_pkcs11) and pass against SoftHSM2
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. Core: a trait KeyBackend (sign, public point, encrypt, decrypt, certificate, check, mechanisms) with a backend-neutral error; HsmProxy<B> on it; the cryptoki mapping in the adapter. 2. Test-only in-memory backend (p256, p384, aes-gcm of the workspace) and the core's tests ungated. 3. Mechanism check at start. 4. hsm-provision binary: token init, keys of the keys file, seed-derived keys; hsm-proxy without simulator mode; Dockerfile.simulator and just hsm-proxy-simulator run both; nonprod-absent on hsm-provision. 5. Suites renamed, docs (README, operating.md, AGENTS.md row), ReleaseNotes.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-03, on refactor/hsm-proxy-core. Core: src/service.rs (HsmProxy on a Box<dyn KeyBackend>) and src/backend/mod.rs (KeyBackend, BackendError with its kinds, KeyKind, KeySpec, Sealed) use no cryptoki type; src/backend/pkcs11.rs (Pkcs11Backend) holds the pool, the handle cache, the retry after a lost session and the mapping of return codes, CKR_AEAD_DECRYPT_FAILED among them. Decided on the way: the sidecar hashes a message itself (sha2) and fits the hash to the curve (leftmost bytes, or zeros in front), so a token is asked for CKM_ECDSA and CKM_AES_GCM only; Pkcs11Backend::open refuses a key whose mechanism the token does not list (Unsupported, StartError::Backend). SignInput::Message and MessageDigest left the adapter. Test-only MemoryBackend (src/backend/memory.rs, cfg(test); p256, p384, aes-gcm of the workspace as dev-dependencies, no new crate) holds the trait's contract (a digest of the curve's length); 11 core tests without a token, the fitting checked by mutation (a missing fit fails task_477_a_message_is_hashed_by_the_sidecar_and_fitted_to_the_curve). Keys file parser moved into the library (keys_file::parse_keys, also for the fuzz target of TASK-397). Provisioning: module provision (feature simulator; TEST-ONLY PINs, Make::Random or Make::Derived(seed)) and binary hsm-provision (required-features simulator): initialises the token, puts the listed keys on it, writes the user PIN (0600) to HSM_PROXY_USER_PIN_PATH, and with -- <command> execs it, giving HSM_PROXY_PKCS11_MODULE_SHA256 of the module unless set. HSM_PROXY_SIMULATOR_SEED_PATH became HSM_PROVISION_SEED_PATH. hsm-proxy now always needs the module hash, a PIN file and HSM_PROXY_GCM_IV; HSM_PROXY_SIMULATOR is gone. conformance implies simulator. Suites renamed *_softhsm2 -> *_pkcs11 (simulator_softhsm2 -> provision_pkcs11); they provision through provision:: and serve through Pkcs11Backend; the token suite's message test went, task_477_a_shorter_hash_fitted_with_zeros_verifies_over_the_hash came. just nonprod-absent: hsm-proxy holds no TEST-ONLY with or without simulator, hsm-provision does (not blind); the release binaries of the simulator image too (0 and 4 hits). Verified: just hsm-proxy-softhsm2 26 tests green on SoftHSM2 2.7.0 macOS arm64; just hsm-proxy-simulator provisions and serves, health ready 0; Dockerfile.simulator (entrypoint hsm-provision -- hsm-proxy, PIN in the token tmpfs, GCM IV random) built and run read-only as 65532: ready 0, live 0, exit 0 on SIGTERM. Not run as an arbitrary UID: the active Docker runtime here (Kiri) does not start any container with a UID outside the image ('working directory: Permission denied'), unrelated to the change. just check-changed in rust/ green. Docs: README (layers, features, hsm-provision), docs/softhsm2.md, docs/operating.md, docs/development.md, ReleaseNotes (unreleased), AGENTS.md row.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
ti-hsm-proxy's core (HsmProxy) runs on a KeyBackend trait without cryptoki and is tested on keys in memory; Pkcs11Backend is the one generic way to a key. The sidecar hashes messages itself and asks a token for CKM_ECDSA and CKM_AES_GCM only, refusing to start without them. Provisioning moved to hsm-provision (feature simulator), which the simulator image and just hsm-proxy-simulator run before hsm-proxy; hsm-proxy has no simulator mode and holds no TEST-ONLY material in any build. Suites renamed *_pkcs11, 26 green on SoftHSM2 2.7.0; just check green.
<!-- SECTION:FINAL_SUMMARY:END -->
