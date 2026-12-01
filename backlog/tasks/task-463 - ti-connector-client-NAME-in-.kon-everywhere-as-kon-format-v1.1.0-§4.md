---
id: TASK-463
title: 'ti-connector-client: ${NAME} in .kon everywhere, as kon-format v1.1.0 §4'
status: Done
assignee: []
created_date: '2026-12-01 11:21'
updated_date: '2026-12-01 12:10'
labels:
  - ti-connector-client
  - ti-cli
dependencies: []
priority: high
ordinal: 469000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
ti-cli 0.6.4 refuses ${…} outside credentials (e.g. "url": "https://${KONNEKTOR_HOST}:${KONNEKTOR_PORT}"), which the .kon format (zeta-cli docs/kon-format.md v1.1.0 §4) and the former Go client allow. Maintainer's decision: expand on the raw text in any position like the spec, but an unset variable and a value that would change the JSON structure are errors (deviations from §4: unset is empty there, unsafe values are the author's problem).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 ${NAME} is expanded in any string value, including url and env
- [x] #2 An unset variable is an error naming the variable, never its value
- [x] #3 A value that would change the JSON structure (", \\, control character inside a string; anything but true, false, null or a number outside one) is an error
- [x] #4 config new/set/edit judge a file with placeholders without the environment, as before
- [x] #5 Docs (crate README, ti-cli README and AGENTS.md, module doc) and ReleaseNotes updated; tests named after the rule
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. dotkon.rs: lex the raw text (in/out of strings), expand each ${NAME} once; unset, bad name, unsafe value → problem with line number. 2. Template mode for edit::validate: placeholders kept, string fields holding one skip their format check. 3. Tests, fuzz target still valid. 4. Docs + ReleaseNotes.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Raw-text expansion with a lexer (in/out of strings) in dotkon.rs; problems carry the line, never the value. edit::validate uses Dotkon::parse_template: placeholders kept, a string holding one is only required (url, env, credentials.data, trustStore not format-checked; a templated env is None, so the pu refusals of config set/edit do not apply to it). Known regression vs 0.6.4: a credentials.data from wrapped base64 (Linux base64 without -w0) is now refused (line break), where the MIME-tolerant decode accepted it. Also cargo fmt of ti-cli/tests/cli.rs left unformatted by TASK-462. just check-changed in rust/ green; fuzz target builds; manual run: url/env templated reach the Konnektor, unset and unsafe values are refused.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
${NAME} in .kon expanded in the raw text in any position (kon-format v1.1.0 §4); unset variables and structure-changing values are errors; config new/set/edit judge templates without the environment.
<!-- SECTION:FINAL_SUMMARY:END -->
