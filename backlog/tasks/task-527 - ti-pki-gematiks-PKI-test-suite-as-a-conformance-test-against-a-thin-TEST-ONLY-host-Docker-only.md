---
id: TASK-527
title: >-
  ti-pki: gematik's PKI test suite as a conformance test, against a thin
  TEST-ONLY host, Docker only
status: To Do
assignee: []
created_date: '2026-12-12 08:39'
labels:
  - ti-pki
  - tests
  - blocked
dependencies: []
references:
  - 'https://github.com/gematik/app-PkiTestsuite'
  - docs/design/testing.md
  - spec/tsl-detached/README.md
  - spec/pki-validation
priority: medium
type: feature
ordinal: 525000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
gematik's PKI test suite (github.com/gematik/app-PkiTestsuite) as an external conformance test of ti-pki (TUC_PKI_001, 018, 006), run in containers only: no Java or Maven on the host machine. It replaces TASK-436 (spike), TASK-438 (gematik's side) and TASK-439 (the host), merged on 2026-12-12.

The suite tests a host: a server that loads the TSL from the suite's TSL provider, asks OCSP and accepts or refuses the suite's client certificate in a TLS handshake. Conformance is tested on the core, so the host is thin and TEST-ONLY: blocking std, a rustls server, every trust decision (TSL, chain, OCSP, CertificateVerify, brainpool included) by ti-pki. The OCSP address comes from the AIA of the suite's certificates; the core keeps the AIA as its source (maintainer, 2026-11-26).

Blocked on gematik's next suite release:
- .sig next to the TSL (gemSpec_TSL 6.3.1.3; ti-pki authenticates the TSL by .sig and .ocsp, TASK-166, spec/tsl-detached). 8.1.1 still serves XMLDSig TSLs only. In gematik's repository the change is merged to main (2026-12-02), in no tag yet.
- The AIA of the internet test certificates pointing at the suite's responder (/ocsp/internet). In 8.1.1 the ecc-internet SMC-B certificates carry http://127.0.0.1:8083/ocsp/, which the responder (POST /ocsp/{seqNr} only) does not serve, and the address is fixed to 127.0.0.1. The change is prepared at gematik, not merged; the maintainer takes it up with gematik.
- Open questions to gematik: the SUT simulator jar in the release zip (missing in 8.1.0), and published images (none on Docker Hub or GHCR; the image is built from the release zip).

Suite versions seen: 8.1.0 (zip sha256 0cfadd8446d689faa62291b995d982dbdad2f01a26f0f218eccb2ce59404c031), 8.1.1 of 2026-11-24 (zip sha256 7b5186c0d208d29d3dee7007f42029e8e55fd85045891076ba155e948832ee71; new test object type IntermediaerServerInternet, WIP). Work so far, the spike's document, Dockerfile and compose, is on branch spike/pkits; its document is doc-8 there, a number main has since given to another document, so it takes a new one when it merges.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 gematik's suite release that carries the .sig next to the TSL and the AIA to its own responder is recorded with its version, with gematik's answers on the SUT simulator in the release and on published images
- [ ] #2 The suite runs with docker compose against gematik's SUT simulator, with no Java or Maven on the host machine
- [ ] #3 The host (and the TSL service emulation, if still needed) run with docker compose next to the suite; the host holds no trust logic: TSL, chain, OCSP and CertificateVerify are decided by ti-pki
- [ ] #4 InitialStateTest#checkInitialState passes against the host, and each approval test's result is in a compatibility matrix (test, requirement, status, reason), the script-mode attempt with ti pki verify included; every gap found has its own task
- [ ] #5 A gated recipe runs the suite and is listed in the development guide's gated-test table
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. When gematik releases a suite with .sig and the AIA to its responder: record the version and the answers on the SUT simulator and images; rebase spike/pkits.
2. Baseline: the suite with docker compose against gematik's SUT simulator.
3. ti-tls: a rustls ClientCertVerifier over the core, the counterpart of TiVerifier (ti-tls/src/verifier.rs): Validator::validate with the HCI_AUT profile, OcspChecker, TLS 1.2 CertificateVerify through TI_SCHEMES. Reusable, so the host keeps no trust code.
4. Host: an unpublished workspace crate, TEST-ONLY, blocking std, workspace dependencies only (ti-pki, ti-tls, ti-client's transport, rustls). I/O only: config from the environment, a thread that ticks the Reloader at the suite's download interval, a transport that appends ?activeTslSeqNr=<loaded number>, a TcpListener with one thread per connection. Server key and certificate made at image build, never committed.
5. Only if the suite still serves no .sig: a TEST-ONLY TSL service emulation (alpine pinned by digest, python3 stdlib, openssl) that passes tsl.xml and tsl.sha2 through unchanged and publishes the .sig over the exact bytes with the suite's TEST-ONLY signer key and the signer's .ocsp. Test material from the suite's image, never from the repository. TrustConfig requires an https TSL URL: served with a TEST-ONLY CA made at image build, no check relaxed.
6. compose with the suite (IntermediaerServer or IntermediaerServerInternet), simulators and host; one gated just recipe.
7. Run allTests.txt; record each result in a compatibility matrix, every failure with its reason (core finding, decision, host limitation), each gap as its own task.
<!-- SECTION:PLAN:END -->
