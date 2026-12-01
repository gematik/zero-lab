---
id: TASK-454
title: >-
  rust: just generate-connector fails since wsdl2openapi renamed
  Konnektor-OPB6.json, and deletes the bindings before it fails
status: Done
assignee: []
created_date: '2026-11-29T15:04:00Z'
updated_date: '2026-12-01 16:55'
labels:
  - rust
  - connector
dependencies: []
ordinal: 462000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
wsdl2openapi 61f0df7 renamed Konnektor-OPB6.json to konnektor-6.0.1.json, and ac30c4c moved to the ebk_6.0.1 WSDLs with other CardService and CertificateService versions. rust/Justfile generate-connector still names Konnektor-OPB6.json and rm -rf's ti-connector-client/src/api first, so a run leaves the tree without bindings. TASK-453 generated from the old file (git show 61f0df7^:Konnektor-OPB6.json) with the current generator.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 generate-connector writes to a temporary directory and replaces src/api only when the generator succeeded
- [x] #2 It reads konnektor-6.0.1.json; the diff of the new WSDL versions is reviewed and the module names (cardservice812 and others) follow or are kept on purpose
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. wsdl2openapi tagged v0.1.0 (a80adef). 2. rust/ti-connector-client/generate/Dockerfile: rust:1.99.0 by digest, clone of the tag, HEAD checked against the pinned commit, cargo build --locked. 3. just generate-connector: build the image, generate into a temp dir, replace src/api only on success, cargo fmt. 4. Generate from konnektor-6.0.1.json, review the diff of the new WSDL versions, adjust or keep module names.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
wsdl2openapi tagged v0.1.0 = a80adef (pushed). rust/ti-connector-client/generate/Dockerfile: rust:1.99.0 by digest, shallow clone of the tag, HEAD checked against the commit, cargo build --release --locked. just generate-connector builds it, generates into target/generate-connector.*, replaces src/api only after success, cargo fmt. Run on 2026-12-01: identical to the committed bindings (TASK-453 already generated from the ebk_6.0.1 WSDLs of ac30c4c, which v0.1.0 contains), so the module names (cardservice821, certificateservice602 and others) stay. generate/ excluded from the crate package.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
wsdl2openapi pinned as v0.1.0 (a80adef) in ti-connector-client/generate/Dockerfile; just generate-connector generates in Docker into a temp dir and replaces src/api only on success; output identical to the committed bindings.
<!-- SECTION:FINAL_SUMMARY:END -->
