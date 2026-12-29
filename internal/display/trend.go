package display

import (
	"math/bits"
	"net/netip"
	"time"
)

const (
	trendLength = 10
	trendMaxAge = 10 * time.Minute
)

// endpoint is the server side of a flow. TCP and UDP have their own trends.
type endpoint struct {
	addr     netip.AddrPort
	protocol uint8
}

type trend struct {
	bars     []rune
	lastSeen time.Time
}

// Trends remembers the latest latencies of each server as small bars.
// It has no lock, so use it from one goroutine only.
type Trends map[endpoint]trend

// add puts the latency at the end of the server's trend and returns the trend
func (trends Trends) add(server endpoint, ms float64, now time.Time) string {
	bars := append(trends[server].bars, bar(ms))
	if len(bars) > trendLength {
		bars = bars[1:]
	}

	trends[server] = trend{bars: bars, lastSeen: now}

	return string(bars)
}

// bar goes one step up each time the latency doubles:
// ▁ is under 2 ms, ▂ is under 4 ms, and so on until █, which is 128 ms or more
func bar(ms float64) rune {
	steps := []rune("▁▂▃▄▅▆▇█")

	return steps[min(bits.Len(uint(ms/2)), len(steps)-1)]
}

// Prune forgets the servers that have not replied for a while
func (trends Trends) Prune(now time.Time) {
	for server, trend := range trends {
		if now.Sub(trend.lastSeen) > trendMaxAge {
			delete(trends, server)
		}
	}
}
