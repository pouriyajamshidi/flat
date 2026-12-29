package probe

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/pouriyajamshidi/flat/internal/flowtable"
	"github.com/pouriyajamshidi/flat/internal/packet"
	"github.com/pouriyajamshidi/flat/internal/packets"
	"github.com/pouriyajamshidi/flat/internal/types"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// TC_ACT_UNSPEC (-1) lets the tc filters after ours see the packet too
const tcActUnspec = ^uint32(0)

// readPackets returns the packets that the eBPF program has sent to user space so far
func readPackets(t *testing.T, prbe *probe) []packet.Packet {
	reader, err := ringbuf.NewReader(prbe.bpfObjects.Pipe)
	require.NoError(t, err)
	defer reader.Close()

	reader.SetDeadline(time.Now().Add(10 * time.Millisecond))

	var pkts []packet.Packet

	for {
		event, err := reader.Read()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return pkts
		}
		require.NoError(t, err)

		pkt, ok := packet.UnmarshalBinary(event.RawSample)
		require.True(t, ok)
		require.NotZero(t, pkt.TimeStamp)

		pkt.TimeStamp = 0 // Different on every run, so leave it out of the comparison
		pkts = append(pkts, pkt)
	}
}

func TestSentPackets(t *testing.T) {
	syn := packet.Packet{
		Flow: flowtable.Flow{
			SrcIP:    netip.MustParseAddr("::ffff:1.1.1.1"),
			DstIP:    netip.MustParseAddr("::ffff:2.2.2.2"),
			SrcPort:  123,
			DstPort:  456,
			Protocol: unix.IPPROTO_TCP,
		},
		Syn: true,
	}

	synAck := syn
	synAck.Ack = true

	udp := syn
	udp.Protocol = unix.IPPROTO_UDP
	udp.Syn = false

	synV6 := syn
	synV6.SrcIP = netip.MustParseAddr("2001:db8::1")
	synV6.DstIP = netip.MustParseAddr("2001:db8::2")

	tests := []struct {
		name string
		in   []byte
		ip   string
		port uint16
		want []packet.Packet
	}{
		{name: "SYN", in: packets.TCPv4SYN(), want: []packet.Packet{syn}},
		{name: "ACK", in: packets.TCPv4ACK()},
		{name: "SYN/ACK", in: packets.TCPv4SYNACK(), want: []packet.Packet{synAck}},
		{name: "UDP", in: packets.UDPv4(), want: []packet.Packet{udp}},
		{name: "IPv6 SYN", in: packets.TCPv6SYN(), want: []packet.Packet{synV6}},

		{name: "first fragment", in: packets.FirstFragment(packets.UDPv4()), want: []packet.Packet{udp}},
		{name: "later fragment", in: packets.LaterFragment(packets.UDPv4())},

		{name: "source IP", in: packets.TCPv4SYN(), ip: "1.1.1.1", want: []packet.Packet{syn}},
		{name: "destination IP", in: packets.TCPv4SYN(), ip: "2.2.2.2", want: []packet.Packet{syn}},
		{name: "other IP", in: packets.TCPv4SYN(), ip: "3.3.3.3"},
		{name: "source IPv6", in: packets.TCPv6SYN(), ip: "2001:db8::1", want: []packet.Packet{synV6}},
		{name: "destination IPv6", in: packets.TCPv6SYN(), ip: "2001:db8::2", want: []packet.Packet{synV6}},
		{name: "other IPv6", in: packets.TCPv6SYN(), ip: "2001:db8::3"},

		{name: "source port", in: packets.TCPv4SYN(), port: 123, want: []packet.Packet{syn}},
		{name: "destination port", in: packets.UDPv4(), port: 456, want: []packet.Packet{udp}},
		{name: "other port TCP", in: packets.TCPv4SYN(), port: 789},
		{name: "other port UDP", in: packets.UDPv4(), port: 789},

		{name: "IP and port", in: packets.TCPv4SYN(), ip: "1.1.1.1", port: 456, want: []packet.Packet{syn}},
		{name: "IP and other port", in: packets.TCPv4SYN(), ip: "1.1.1.1", port: 789},
		{name: "other IP and port", in: packets.TCPv4SYN(), ip: "3.3.3.3", port: 456},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userInput := types.UserInput{Port: tt.port}
			if tt.ip != "" {
				userInput.IP = netip.MustParseAddr(tt.ip)
			}

			prbe := probe{}
			err := prbe.loadObjects(userInput)
			require.NoError(t, err)
			defer prbe.bpfObjects.Close()

			res, out, err := prbe.bpfObjects.Flat.Test(tt.in)
			require.NoError(t, err)
			require.Equal(t, tcActUnspec, res)
			require.Equal(t, tt.in, out)

			require.Equal(t, tt.want, readPackets(t, &prbe))
		})
	}
}

// Drivers often leave only part of a packet directly readable. The program has to pull in the rest.
func TestHeadersOutsideTheReadablePart(t *testing.T) {
	for _, readable := range []uint32{34, 40} {
		t.Run(fmt.Sprintf("%d bytes readable", readable), func(t *testing.T) {
			prbe := probe{}
			err := prbe.loadObjects(types.UserInput{})
			require.NoError(t, err)
			defer prbe.bpfObjects.Close()

			var skb [21]uint32 // struct __sk_buff up to and including data_end
			skb[20] = readable

			_, err = prbe.bpfObjects.Flat.Run(&ebpf.RunOptions{
				Data:    append(packets.TCPv4SYN(), make([]byte, 100)...),
				Context: skb,
			})
			if errors.Is(err, unix.EINVAL) {
				t.Skip("this kernel cannot build such packets in tests")
			}
			require.NoError(t, err)

			require.Len(t, readPackets(t, &prbe), 1)
		})
	}
}

func TestDroppedPacketsWhenRingBufferIsFull(t *testing.T) {
	prbe := probe{}
	err := prbe.loadObjects(types.UserInput{})
	require.NoError(t, err)
	defer prbe.bpfObjects.Close()

	dropped, err := prbe.droppedPackets()
	require.NoError(t, err)
	require.Equal(t, uint64(0), dropped)

	// Nothing reads the ring buffer here, so it fills up after about 9000 SYN packets
	_, err = prbe.bpfObjects.Flat.Run(&ebpf.RunOptions{Data: packets.TCPv4SYN(), Repeat: 20_000})
	require.NoError(t, err)

	dropped, err = prbe.droppedPackets()
	require.NoError(t, err)
	require.Greater(t, dropped, uint64(0))
}

// privateLoopback moves the test to a new network namespace and returns its lo,
// so the tc tests never touch the network of the host
func privateLoopback(t *testing.T) netlink.Link {
	runtime.LockOSThread()

	oldNS, err := netns.Get()
	require.NoError(t, err)

	newNS, err := netns.New()
	require.NoError(t, err, "creating a network namespace needs CAP_SYS_ADMIN")

	t.Cleanup(func() {
		// On failure the thread stays locked, so no other test can run in the wrong namespace
		require.NoError(t, netns.Set(oldNS))
		runtime.UnlockOSThread()
		oldNS.Close()
		newNS.Close()
	})

	lo, err := netlink.LinkByName("lo")
	require.NoError(t, err)

	return lo
}

func hasClsact(t *testing.T, iface netlink.Link) bool {
	qdiscs, err := netlink.QdiscList(iface)
	require.NoError(t, err)

	for _, qdisc := range qdiscs {
		if qdisc.Type() == "clsact" {
			return true
		}
	}

	return false
}

func listFilters(t *testing.T, iface netlink.Link) []netlink.Filter {
	ingress, err := netlink.FilterList(iface, netlink.HANDLE_MIN_INGRESS)
	require.NoError(t, err)

	egress, err := netlink.FilterList(iface, netlink.HANDLE_MIN_EGRESS)
	require.NoError(t, err)

	return append(ingress, egress...)
}

func TestCloseRemovesOwnQdisc(t *testing.T) {
	lo := privateLoopback(t)

	prbe, err := newProbe(types.UserInput{Interface: lo})
	require.NoError(t, err)
	require.True(t, hasClsact(t, lo))
	require.Len(t, listFilters(t, lo), 4)

	require.NoError(t, prbe.Close())
	require.False(t, hasClsact(t, lo))
}

func TestCloseKeepsQdiscAndFiltersOfOthers(t *testing.T) {
	lo := privateLoopback(t)

	// A second probe plays the role of another tc program
	other, err := newProbe(types.UserInput{Interface: lo})
	require.NoError(t, err)
	otherFilters := listFilters(t, lo)
	require.Len(t, otherFilters, 4)

	prbe, err := newProbe(types.UserInput{Interface: lo})
	require.NoError(t, err)
	require.Len(t, listFilters(t, lo), 8)

	require.NoError(t, prbe.Close())
	require.Equal(t, otherFilters, listFilters(t, lo))

	require.NoError(t, other.Close())
}

func TestCloseKeepsOwnQdiscWhenOthersUseIt(t *testing.T) {
	lo := privateLoopback(t)

	prbe, err := newProbe(types.UserInput{Interface: lo})
	require.NoError(t, err)

	other, err := newProbe(types.UserInput{Interface: lo})
	require.NoError(t, err)

	require.NoError(t, prbe.Close())
	require.Len(t, listFilters(t, lo), 4)

	require.NoError(t, other.Close())
	require.Empty(t, listFilters(t, lo))
	require.True(t, hasClsact(t, lo))
}

func TestCloseAfterPartialStartup(t *testing.T) {
	lo := privateLoopback(t)

	handle, err := netlink.NewHandle()
	require.NoError(t, err)
	prbe := probe{iface: lo, handle: handle}
	require.NoError(t, prbe.Close())

	handle, err = netlink.NewHandle()
	require.NoError(t, err)
	prbe = probe{iface: lo, handle: handle}
	require.NoError(t, prbe.loadObjects(types.UserInput{}))
	require.NoError(t, prbe.createQdisc())
	require.NoError(t, prbe.Close())
	require.False(t, hasClsact(t, lo))
}

func TestNewProbeRefusesIngressQdisc(t *testing.T) {
	lo := privateLoopback(t)

	require.NoError(t, netlink.QdiscAdd(&netlink.Ingress{QdiscAttrs: netlink.QdiscAttrs{
		LinkIndex: lo.Attrs().Index,
		Handle:    netlink.MakeHandle(0xffff, 0),
		Parent:    netlink.HANDLE_INGRESS,
	}}))

	_, err := newProbe(types.UserInput{Interface: lo})
	require.ErrorContains(t, err, "ingress qdisc")
	require.Empty(t, listFilters(t, lo))
}
