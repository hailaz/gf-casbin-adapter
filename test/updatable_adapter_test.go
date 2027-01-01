package test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/persist"
	"github.com/gogf/gf/v2/database/gdb"
	adapter "github.com/hailaz/gf-casbin-adapter/v2"
)

func newTempSQLiteEnforcer(t *testing.T) (*casbin.Enforcer, *adapter.Adapter) {
	t.Helper()
	dbFile := filepath.Join(t.TempDir(), "casbin_updatable.db")
	db, err := gdb.New(gdb.ConfigNode{
		Type: "sqlite",
		Link: "sqlite::@file(" + dbFile + ")",
	})
	if err != nil {
		t.Fatalf("init sqlite db failed: %v", err)
	}
	initSQL := `CREATE TABLE IF NOT EXISTS casbin_rule_updatable (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ptype VARCHAR(255) NOT NULL DEFAULT '',
		v0 VARCHAR(255) NOT NULL DEFAULT '',
		v1 VARCHAR(255) NOT NULL DEFAULT '',
		v2 VARCHAR(255) NOT NULL DEFAULT '',
		v3 VARCHAR(255) NOT NULL DEFAULT '',
		v4 VARCHAR(255) NOT NULL DEFAULT '',
		v5 VARCHAR(255) NOT NULL DEFAULT ''
	)`
	if _, err := db.Exec(context.Background(), initSQL); err != nil {
		t.Fatalf("create table failed: %v", err)
	}
	a := adapter.NewAdapter(adapter.Options{
		GDB:       db,
		TableName: "casbin_rule_updatable",
	})
	e, err := casbin.NewEnforcer("conf/rbac.conf", a)
	if err != nil {
		t.Fatalf("new enforcer failed: %v", err)
	}
	return e, a
}

func TestUpdatableAdapter(t *testing.T) {
	e, a := newTempSQLiteEnforcer(t)

	if _, ok := interface{}(a).(persist.UpdatableAdapter); !ok {
		t.Fatalf("*adapter.Adapter does not implement persist.UpdatableAdapter")
	}

	if _, err := e.AddPolicies([][]string{
		{"alice", "/data1", "GET"},
		{"bob", "/data2", "GET"},
		{"bob", "/data3", "POST"},
	}); err != nil {
		t.Fatalf("AddPolicies failed: %v", err)
	}

	// 1. UpdatePolicy
	updated, err := e.UpdatePolicy([]string{"alice", "/data1", "GET"}, []string{"alice", "/data1", "POST"})
	if err != nil || !updated {
		t.Fatalf("UpdatePolicy failed: updated=%v err=%v", updated, err)
	}

	// 2. UpdatePolicies
	updated, err = e.UpdatePolicies(
		[][]string{{"bob", "/data2", "GET"}, {"bob", "/data3", "POST"}},
		[][]string{{"bob", "/data2", "PUT"}, {"bob", "/data3", "DELETE"}},
	)
	if err != nil || !updated {
		t.Fatalf("UpdatePolicies failed: updated=%v err=%v", updated, err)
	}

	// 3. UpdateFilteredPolicies
	updated, err = e.UpdateFilteredPolicies(
		[][]string{{"bob", "/data4", "GET"}},
		0, "bob",
	)
	if err != nil || !updated {
		t.Fatalf("UpdateFilteredPolicies failed: updated=%v err=%v", updated, err)
	}

	// Reload from DB to verify persistence
	if err := e.LoadPolicy(); err != nil {
		t.Fatalf("LoadPolicy failed: %v", err)
	}

	ok, err := e.Enforce("alice", "/data1", "POST")
	if err != nil || !ok {
		t.Fatalf("expected alice POST /data1 allowed after reload, got ok=%v err=%v", ok, err)
	}
	ok, err = e.Enforce("alice", "/data1", "GET")
	if err != nil || ok {
		t.Fatalf("expected alice GET /data1 denied after reload, got ok=%v err=%v", ok, err)
	}
	ok, err = e.Enforce("bob", "/data4", "GET")
	if err != nil || !ok {
		t.Fatalf("expected bob GET /data4 allowed after UpdateFilteredPolicies reload, got ok=%v err=%v", ok, err)
	}
	ok, err = e.Enforce("bob", "/data2", "PUT")
	if err != nil || ok {
		t.Fatalf("expected old bob PUT /data2 removed by UpdateFilteredPolicies, got ok=%v err=%v", ok, err)
	}
}
