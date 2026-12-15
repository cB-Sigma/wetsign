package storetest_test

import (
	"testing"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/internal/storetest"
)

func TestMemoryStore(t *testing.T) {
	t.Parallel()
	storetest.Run(t, func(*testing.T) gate.Store { return gate.NewMemoryStore() })
}
