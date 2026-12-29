package flowtable

import (
	"testing"
	"time"

	"github.com/pouriyajamshidi/flat/internal/timer"
	"github.com/stretchr/testify/require"
)

func TestPruneOnlyRemovesStaleEntries(t *testing.T) {
	now := timer.GetNanosecSinceBoot()

	stale := Flow{SrcPort: 1}
	fresh := Flow{SrcPort: 2}
	newer := Flow{SrcPort: 3} // Arrived after Prune read the clock

	table := FlowTable{
		stale: now - uint64(11*time.Second),
		fresh: now - uint64(time.Second),
		newer: now + uint64(time.Minute),
	}

	table.Prune()

	require.NotContains(t, table, stale)
	require.Contains(t, table, fresh)
	require.Contains(t, table, newer)
}
