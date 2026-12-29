package flowtable

import (
	"log"
	"net/netip"

	"github.com/pouriyajamshidi/flat/internal/timer"
)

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

	for flow, timestamp := range table {
		if (now-timestamp)/1000000 > 10000 {
			log.Printf("Pruning stale entry from flow table: %v", flow)

			delete(table, flow)
		}
	}
}
