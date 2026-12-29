package packet

import (
	"net/netip"
	"testing"

	"github.com/pouriyajamshidi/flat/internal/flowtable"
	"github.com/stretchr/testify/require"
)

func newRequest(protocol uint8, timestamp uint64) Packet {
	return Packet{
		Flow: flowtable.Flow{
			SrcIP:    netip.MustParseAddr("192.168.0.156"),
			DstIP:    netip.MustParseAddr("1.1.1.1"),
			SrcPort:  53264,
			DstPort:  443,
			Protocol: protocol,
		},
		TimeStamp: timestamp,
	}
}

func TestSameDirectionUDPIsNotAReply(t *testing.T) {
	table := flowtable.FlowTable{}

	first := newRequest(17, 1_000)
	second := newRequest(17, 2_000)

	CalcLatency(first, table)
	CalcLatency(second, table)

	// The latest request is still waiting for its reply
	require.Equal(t, flowtable.FlowTable{first.Flow: 2_000}, table)
}

func TestUDPReplyMatches(t *testing.T) {
	table := flowtable.FlowTable{}

	request := newRequest(17, 1_000)
	reply := Packet{Flow: request.Flow.Reverse(), TimeStamp: 2_000}

	CalcLatency(request, table)
	CalcLatency(reply, table)

	require.Empty(t, table)
}

func TestRetransmittedSYNRestartsMeasurement(t *testing.T) {
	table := flowtable.FlowTable{}

	syn := newRequest(6, 1_000)
	syn.Syn = true

	CalcLatency(syn, table)

	syn.TimeStamp = 2_000
	CalcLatency(syn, table)

	require.Equal(t, flowtable.FlowTable{syn.Flow: 2_000}, table)

	synAck := Packet{Flow: syn.Flow.Reverse(), Syn: true, Ack: true, TimeStamp: 2_500}

	CalcLatency(synAck, table)

	require.Empty(t, table)
}
