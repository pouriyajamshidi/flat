package display

import (
	"math/bits"
	"net/netip"
	"time"

	"github.com/pouriyajamshidi/flat/internal/packet"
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

// trend holds what we know about one server. The latencies are in milliseconds.
type trend struct {
	bars                   []rune
	count                  int
	last, low, high, total float64
	ttl                    uint8 // Of the last reply
	lastSeen               time.Time
}

// Trends remembers the latencies of each server, the latest ones as small bars.
// It has no lock, so use it from one goroutine only.
type Trends map[endpoint]trend

// Add remembers how long a reply took
func (trends Trends) Add(reply packet.Packet, latency time.Duration) {
	trends.add(serverOf(reply), toMs(latency), reply.TTL, time.Now())
}

func (trends Trends) add(server endpoint, ms float64, ttl uint8, now time.Time) {
	trend, seen := trends[server]
	if !seen {
		trend.low, trend.high = ms, ms
	}

	trend.bars = append(trend.bars, bar(ms))
	if len(trend.bars) > trendLength {
		trend.bars = trend.bars[1:]
	}

	trend.count++
	trend.last = ms
	trend.low = min(trend.low, ms)
	trend.high = max(trend.high, ms)
	trend.total += ms
	trend.ttl = ttl
	trend.lastSeen = now

	trends[server] = trend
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
