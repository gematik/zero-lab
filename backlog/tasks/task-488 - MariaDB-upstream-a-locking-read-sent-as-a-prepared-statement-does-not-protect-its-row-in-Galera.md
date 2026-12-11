---
id: TASK-488
title: >-
  MariaDB upstream: a locking read sent as a prepared statement does not protect
  its row in Galera
status: In Progress
assignee: []
created_date: '2026-12-03 19:51'
updated_date: '2026-12-11 15:39'
labels:
  - external
  - kv
  - mariadb
dependencies: []
priority: low
ordinal: 487000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found under TASK-487 (2026-12-03). On MariaDB Galera 10.11, 11.4 and 12.3 with three writing nodes, transactions at REPEATABLE READ that read two rows with SELECT ... FOR UPDATE as a prepared statement (COM_STMT_EXECUTE, a bound key) and then update both lose updates: of 180 increments of a counter by 9 clients through the three nodes, up to 10 are lost in about half the runs, every transaction committing without error; wsrep_sync_wait 7 or 0 makes no difference. The same reads as text (COM_QUERY, key as a literal) never lost one. One row alone did not lose. Table shape does not matter. kv/mariadb sends its locking reads as text since TASK-487. Report to MariaDB's Jira (MDEV) with the reproduction: raw database/sql test of TASK-487's investigation (two rows 'c' and 's', VARBINARY key; read both FOR UPDATE by parameter, update both, commit; retry on 1213). Ask whether prepared locking reads are expected to be BF-abortable by appliers. Once a fixed version is known, kv/mariadb may go back to parameters for them.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 An MDEV issue is filed with the reproduction, linked here
- [ ] #2 MariaDB's answer is recorded, and whether kv/mariadb can return to bound parameters for locking reads
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. A reproduction that needs nothing of zero-lab: done, one Go program with three modes, measured on 10.11.20, 11.4.14 and 12.3.4 (Galera 26.4.29). 2. The issue text: drafted in the notes. 3. The maintainer files it in MariaDB's Jira (an account of theirs) and links it here (AC 1). 4. Their answer is recorded (AC 2).
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Draft for MariaDB Jira (project MDEV, component Galera), 2026-12-03:

Title: Galera: SELECT ... FOR UPDATE executed as a binary prepared statement does not protect the row; concurrent read-modify-write transactions through different nodes lose updates

Affects: 10.11.20, 11.4.14, 12.3.4 (official Docker images), Galera 26.4.29; three nodes, all writing; binlog_format=ROW, innodb_autoinc_lock_mode=2, default isolation (REPEATABLE READ), wsrep_sync_wait 0 (also seen with 7).

Description:
Nine clients, three per node, each run 20 transactions:
  BEGIN
  SELECT v FROM t WHERE k='c' FOR UPDATE   -- a counter
  SELECT v FROM t WHERE k='s' FOR UPDATE   -- a second row
  UPDATE t SET v=<s+1> WHERE k='s'
  UPDATE t SET v=<c+1> WHERE k='c'
  COMMIT
and retry the whole transaction on ER_LOCK_DEADLOCK (1213). Expected: the counter ends at 180. Every transaction that is not retried commits without an error.

When the two SELECTs are sent through the binary protocol (COM_STMT_PREPARE / COM_STMT_EXECUTE with the key bound), the counter ends below 180 in nearly every round: updates are lost, so a transaction committed after writing a value derived from a row version that another node's committed transaction had already replaced. The same SELECTs sent as COM_QUERY, with the key as a literal or through SQL-level PREPARE/EXECUTE, never lose an update.

Results, 10 rounds of 180 increments each (1800 in all):
  version   text (COM_QUERY)   SQL PREPARE/EXECUTE   binary (COM_STMT_EXECUTE)
  12.3.4    0 lost             0 lost                85 lost, 9 of 10 rounds
  11.4.14   0 lost             0 lost                73 lost, 10 of 10 rounds
  10.11.20  0 lost             0 lost                65 lost, 10 of 10 rounds
With one row read and written per transaction instead of two, no update was lost in any mode.

Expected: a locking read holds its row lock regardless of the protocol; an applier that needs the row brute-force aborts the local transaction (it then fails with 1213), or certification refuses its write set. Observed: with the binary protocol the local transaction commits from a stale read.

How to repeat: a three-node cluster (compose file below or any equivalent), a database named test, and the Go program below: go run . host1:3306 host2:3306 host3:3306 with MARIADB_PASSWORD set. It prints one line per mode. Client: Go database/sql with github.com/go-sql-driver/mysql (interpolateParams off, so bound arguments go through COM_STMT_EXECUTE).

Our workaround: locking reads are sent as text with the key as a hex literal.

Reproduction program (main.go; go.mod: module galera-for-update-repro, go 1.25, require github.com/go-sql-driver/mysql of go/kv/mariadb):
```go
// Lost updates on MariaDB Galera when SELECT ... FOR UPDATE is sent as a prepared statement.
//
// Nine clients, spread over three writing nodes, each run 20 transactions at REPEATABLE READ:
//
//	SELECT v FROM t WHERE k='c' FOR UPDATE   -- the counter
//	SELECT v FROM t WHERE k='s' FOR UPDATE   -- a second row
//	UPDATE t SET v=? WHERE k='s'
//	UPDATE t SET v=<counter+1> WHERE k='c'
//	COMMIT
//
// and run a transaction again when it fails with 1213. Afterwards the counter must be 180. The two
// SELECTs are sent in one of three ways:
//
//	text      as COM_QUERY with the key as a literal
//	sql       as PREPARE/EXECUTE statements of SQL, sent as COM_QUERY
//	binary    as COM_STMT_PREPARE/COM_STMT_EXECUTE with the key bound
//
// Usage: go run . host:port host:port host:port   (user root, password in MARIADB_PASSWORD, database test)
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/go-sql-driver/mysql"
)

const workers, each, rounds = 9, 20, 10

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: go run . host:port [host:port ...]")
		os.Exit(2)
	}
	var dbs []*sql.DB
	for _, addr := range os.Args[1:] {
		cfg := mysql.NewConfig()
		cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.DBName = "root", os.Getenv("MARIADB_PASSWORD"), "tcp", addr, "test"
		c, err := mysql.NewConnector(cfg)
		if err != nil {
			panic(err)
		}
		dbs = append(dbs, sql.OpenDB(c))
	}
	ctx := context.Background()
	must(dbs[0].Exec(`CREATE TABLE IF NOT EXISTS t (k VARCHAR(8) PRIMARY KEY, v INT NOT NULL) ENGINE=InnoDB`))
	for _, mode := range []string{"text", "sql", "binary"} {
		lossy, lost := 0, 0
		for range rounds {
			must(dbs[0].Exec(`REPLACE INTO t VALUES ('c', 0), ('s', 0)`))
			var wg sync.WaitGroup
			for w := range workers {
				db := dbs[w%len(dbs)]
				wg.Go(func() {
					for range each {
						for {
							err := increment(ctx, db, mode)
							var my *mysql.MySQLError
							if errors.As(err, &my) && my.Number == 1213 {
								continue
							}
							if err != nil {
								panic(err)
							}
							break
						}
					}
				})
			}
			wg.Wait()
			var v int
			for _, db := range dbs {
				if err := db.QueryRow(`SELECT v FROM t WHERE k='c'`).Scan(&v); err != nil {
					panic(err)
				}
			}
			if v != workers*each {
				lossy++
				lost += workers*each - v
			}
		}
		fmt.Printf("%-6s: %d of %d rounds lost updates, %d of %d increments in all\n", mode, lossy, rounds, lost, rounds*workers*each)
	}
}

func increment(ctx context.Context, db *sql.DB, mode string) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ"); err != nil {
		return err
	}
	if mode == "sql" {
		if _, err := conn.ExecContext(ctx, "PREPARE r FROM 'SELECT v FROM t WHERE k=? FOR UPDATE'"); err != nil {
			return err
		}
	}
	if _, err := conn.ExecContext(ctx, "BEGIN"); err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	read := func(key string) (int, error) {
		var v int
		switch mode {
		case "text":
			return v, conn.QueryRowContext(ctx, "SELECT v FROM t WHERE k='"+key+"' FOR UPDATE").Scan(&v)
		case "sql":
			if _, err := conn.ExecContext(ctx, "SET @k='"+key+"'"); err != nil {
				return 0, err
			}
			return v, conn.QueryRowContext(ctx, "EXECUTE r USING @k").Scan(&v)
		default:
			return v, conn.QueryRowContext(ctx, "SELECT v FROM t WHERE k=? FOR UPDATE", key).Scan(&v)
		}
	}
	c, err := read("c")
	if err != nil {
		return err
	}
	s, err := read("s")
	if err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("UPDATE t SET v=%d WHERE k='s'", s+1)); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("UPDATE t SET v=%d WHERE k='c'", c+1)); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	ok = true
	return nil
}

func must(_ sql.Result, err error) {
	if err != nil {
		panic(err)
	}
}
```

Cluster: go/kv/mariadb/testdata/galera.compose.yaml (MARIADB_VERSION, GALERA_PORT1..3), then CREATE DATABASE test.

2026-12-06: back to To Do: the issue waits on the maintainer filing it in MariaDB's Jira (plan step 3).

2026-12-11: filed by the maintainer as https://jira.mariadb.org/browse/MCOL-6776 (open). It landed in the project MariaDB ColumnStore (MCOL), not MariaDB Server (MDEV), where Galera bugs are triaged; to be moved to MDEV, component Galera.
<!-- SECTION:NOTES:END -->
