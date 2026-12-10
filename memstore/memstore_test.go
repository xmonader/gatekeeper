package memstore_test

import (
	"testing"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/memstore"
	"github.com/xmonader/gatekeeper/storetest"
)

func TestConformance(t *testing.T) {
	storetest.Run(t, func(*testing.T) gk.Store { return memstore.New() })
}
