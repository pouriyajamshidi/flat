package packet

import (
	"encoding/binary"
	"log"
	"net/netip"
	"time"

	"github.com/pouriyajamshidi/flat/internal/flowtable"
)

// Packet represents a TCP or UDP packet
type Packet struct {
	flowtable.Flow
	TTL       uint8
	Syn       bool
	Ack       bool
	TimeStamp uint64
}

// UnmarshalBinary builds and fills up the Packet struct coming from eBPF map.
// It copies everything it needs, so the caller can reuse the buffer.
func UnmarshalBinary(in []byte) (Packet, bool) {
	if len(in) < 48 {
		return Packet{}, false
	}

	return Packet{
		Flow: flowtable.Flow{
			SrcIP:    netip.AddrFrom16([16]byte(in[0:16])),
			DstIP:    netip.AddrFrom16([16]byte(in[16:32])),
			SrcPort:  binary.BigEndian.Uint16(in[32:34]),
			DstPort:  binary.BigEndian.Uint16(in[34:36]),
			Protocol: in[36],
		},
		TTL:       in[37],
		Syn:       in[38] == 1,
		Ack:       in[39] == 1,
		TimeStamp: binary.LittleEndian.Uint64(in[40:48]),
	}, true
}

var ipProtoNums = map[uint8]string{
	6:  "TCP",
	17: "UDP",
}

// CalcLatency returns how long the reply took.
// It returns false when the packet is not a reply to a request in the table.
func CalcLatency(pkt Packet, table flowtable.FlowTable) (time.Duration, bool) {
	proto, ok := ipProtoNums[pkt.Protocol]

	if !ok {
		log.Print("Failed fetching protocol number: ", pkt.Protocol)
		return 0, false
	}

	// A SYN starts the measurement. A retransmitted SYN restarts it,
	// so the retransmission wait is not counted as latency.
	if pkt.Syn && !pkt.Ack {
		table[pkt.Flow] = pkt.TimeStamp
		return 0, false
	}

	// Only a packet going the other way can be a reply
	request := pkt.Flow.Reverse()
	ts, ok := table[request]

	if !ok {
		// UDP has no SYN, so a packet that answers nothing is a new request
		if proto == "UDP" {
			table[pkt.Flow] = pkt.TimeStamp
		}
		return 0, false
	}

	delete(table, request)

	return time.Duration(pkt.TimeStamp - ts), true
}
