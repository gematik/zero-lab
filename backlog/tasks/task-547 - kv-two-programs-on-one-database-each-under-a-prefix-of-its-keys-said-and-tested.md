---
id: TASK-547
title: >-
  kv: two programs on one database, each under a prefix of its keys, said and
  tested
status: To Do
assignee: []
created_date: '2026-12-18T11:27:00Z'
labels:
  - go
dependencies: []
ordinal: 544000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
From zeta-guard decision-34 (maintainer, 2026-12-18): the authorization server of ZETA Guard and its PEP share one PostgreSQL or MariaDB where they are installed together. kv's docs/hosts.md has a database for one program: the tables have fixed names (kv, kv_cache, kv_feed, kv_topic, kv_schema), and kv_schema has one record of the applied steps, which each program compiles in with its version of kv. The two programs separate their records by a prefix of the key (as: and pep:, zeta-authserver decision-39) and by class: the PEP writes into the ephemeral table alone. To say and to hold by tests: that two hosts on different versions of kv start on one database as far as the steps allow (an expand step of the newer one, a contract step, WithMigrate in both at once); which rights a user needs that works in one class alone, so that a program can be kept from the other class's table; that Cleanup and Keys of one program leave the other's records as its prefix has them; and what docs/hosts.md says to a host that shares a database. Not asked: a namespace of tables or a schema per program.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 docs/hosts.md says how two programs share a database, what they have to agree on and what each user needs
- [ ] #2 A test starts two stores of different schema versions on one database, in each backend, and holds what the document says
- [ ] #3 A user with rights on the ephemeral table alone opens a store of the ephemeral class, or the document says why not
<!-- AC:END -->
