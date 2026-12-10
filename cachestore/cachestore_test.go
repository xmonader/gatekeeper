package cachestore_test

import (
	"path/filepath"
	"testing"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/cachestore"
	"github.com/xmonader/gatekeeper/memstore"
	"github.com/xmonader/gatekeeper/sqlitestore"
	"github.com/xmonader/gatekeeper/storetest"
)

func TestConformanceOverMemstore(t *testing.T) {
	storetest.Run(t, func(t *testing.T) gk.Store { return cachestore.New(memstore.New()) })
}

func TestConformanceOverSqlite(t *testing.T) {
	storetest.Run(t, func(t *testing.T) gk.Store {
		s, err := sqlitestore.Open(filepath.Join(t.TempDir(), "gk.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return cachestore.New(s)
	})
}

// A tiny entry bound forces constant overflow; results must not change.
func TestConformanceWithTinyBound(t *testing.T) {
	storetest.Run(t, func(t *testing.T) gk.Store { return cachestore.New(memstore.New(), cachestore.MaxEntries(2)) })
}
