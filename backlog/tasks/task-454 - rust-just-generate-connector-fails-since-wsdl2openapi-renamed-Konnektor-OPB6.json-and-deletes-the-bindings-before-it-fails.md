---
id: TASK-454
title: >-
  rust: just generate-connector fails since wsdl2openapi renamed
  Konnektor-OPB6.json, and deletes the bindings before it fails
status: To Do
assignee: []
created_date: '2026-11-29T15:04:00Z'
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
- [ ] #1 generate-connector writes to a temporary directory and replaces src/api only when the generator succeeded
- [ ] #2 It reads konnektor-6.0.1.json; the diff of the new WSDL versions is reviewed and the module names (cardservice812 and others) follow or are kept on purpose
<!-- AC:END -->
