package packet

import (
	"encoding/binary"
	"log"
	"net/netip"

	"github.com/gookit/color"
	"github.com/pouriyajamshidi/flat/internal/flowtable"
)

var (
	colorLightYellow = color.LightYellow.Printf
	colorCyan        = color.Cyan.Printf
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

// CalcLatency calculates and displays flow latencies
func CalcLatency(pkt Packet, table flowtable.FlowTable) {
	proto, ok := ipProtoNums[pkt.Protocol]

	if !ok {
		log.Print("Failed fetching protocol number: ", pkt.Protocol)
		return
	}

	// A SYN starts the measurement. A retransmitted SYN restarts it,
	// so the retransmission wait is not counted as latency.
	if pkt.Syn && !pkt.Ack {
		table[pkt.Flow] = pkt.TimeStamp
		return
	}

	// Only a packet going the other way can be a reply
	request := pkt.Flow.Reverse()
	ts, ok := table[request]

	if !ok {
		// UDP has no SYN, so a packet that answers nothing is a new request
		if proto == "UDP" {
			table[pkt.Flow] = pkt.TimeStamp
		}
		return
	}

	delete(table, request)

	printLatency := colorCyan
	if proto == "UDP" {
		printLatency = colorLightYellow
	}

	printLatency("(%v) | src: %v:%-7v\tdst: %v:%-9v\tTTL: %-4v\tlatency: %.3f ms\n",
		proto,
		pkt.DstIP.Unmap().String(),
		pkt.DstPort,
		pkt.SrcIP.Unmap().String(),
		pkt.SrcPort,
		pkt.TTL,
		(float64(pkt.TimeStamp)-float64(ts))/1_000_000,
	)
}
