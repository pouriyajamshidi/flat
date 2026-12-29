package flowtable

import (
	"log"
	"net/netip"
	"time"

	"github.com/pouriyajamshidi/flat/internal/timer"
)

const maxAge = uint64(10 * time.Second)

// Flow identifies packets going one way between two endpoints
type Flow struct {
	SrcIP    netip.Addr
	DstIP    netip.Addr
	SrcPort  uint16
	DstPort  uint16
	Protocol uint8
}

// Reverse returns the same flow going the other way
func (flow Flow) Reverse() Flow {
	return Flow{
		SrcIP:    flow.DstIP,
		DstIP:    flow.SrcIP,
		SrcPort:  flow.DstPort,
		DstPort:  flow.SrcPort,
		Protocol: flow.Protocol,
	}
}

// FlowTable stores the time of the latest request of each flow that is waiting for a reply.
// It has no lock, so use it from one goroutine only.
type FlowTable map[Flow]uint64

// Prune clears the stale entries (older than 10 seconds) from the FlowTable
func (table FlowTable) Prune() {
	now := timer.GetNanosecSinceBoot()
	pruned := 0

	for flow, timestamp := range table {
		// Add to the timestamp instead of subtracting it from now,
		// which would wrap around when the packet is newer than now
		if timestamp+maxAge < now {
			delete(table, flow)
			pruned++
		}
	}

	if pruned > 0 {
		log.Printf("Pruned %d stale entries from flow table", pruned)
	}
}
