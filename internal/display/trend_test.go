package display

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBarGoesUpWhenLatencyDoubles(t *testing.T) {
	var bars []rune

	for _, ms := range []float64{0, 1.9, 2, 4, 8, 16, 32, 64, 127.9, 128, 5_000} {
		bars = append(bars, bar(ms))
	}

	require.Equal(t, "▁▁▂▃▄▅▆▇▇██", string(bars))
}

func TestTrendKeepsTheLatestLatenciesOfEachServer(t *testing.T) {
	trends := Trends{}
	tcp := endpoint{netip.MustParseAddrPort("1.1.1.1:443"), 6}
	udp := endpoint{netip.MustParseAddrPort("1.1.1.1:443"), 17}

	trends.add(tcp, 200, 57, now)
	for range trendLength - 1 {
		trends.add(tcp, 1, 57, now)
	}

	trends.add(tcp, 100, 57, now)
	trends.add(udp, 200, 57, now)

	require.Equal(t, "▁▁▁▁▁▁▁▁▁▇", string(trends[tcp].bars)) // The first one is gone
	require.Equal(t, "█", string(trends[udp].bars))
}

func TestPruneForgetsQuietServers(t *testing.T) {
	trends := Trends{}
	quiet := endpoint{netip.MustParseAddrPort("1.1.1.1:443"), 6}
	active := endpoint{netip.MustParseAddrPort("9.9.9.9:53"), 17}

	trends.add(quiet, 1, 57, now)
	trends.add(active, 1, 57, now.Add(trendMaxAge))
	trends.Prune(now.Add(trendMaxAge + time.Second))

	require.NotContains(t, trends, quiet)
	require.Contains(t, trends, active)
}
