package probe

import (
	"runtime"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/pouriyajamshidi/flat/internal/packets"
	"github.com/pouriyajamshidi/flat/internal/types"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// TC_ACT_UNSPEC (-1) lets the tc filters after ours see the packet too
const tcActUnspec = ^uint32(0)

func TestTCPv4SYNPacket(t *testing.T) {
	prbe := probe{}
	err := prbe.loadObjects(types.UserInput{})
	require.NoError(t, err)

	in := packets.TCPv4SYN()
	res, out, err := prbe.bpfObjects.Flat.Test(in)

	require.NoError(t, err)
	require.Equal(t, tcActUnspec, res)
	require.Equal(t, in, out)
}

func TestTCPv4ACKPacket(t *testing.T) {
	prbe := probe{}
	err := prbe.loadObjects(types.UserInput{})
	require.NoError(t, err)

	in := packets.TCPv4ACK()
	res, out, err := prbe.bpfObjects.Flat.Test(in)

	require.NoError(t, err)
	require.Equal(t, tcActUnspec, res)
	require.Equal(t, in, out)
}

func TestTCPv4SYNACKPacket(t *testing.T) {
	prbe := probe{}
	err := prbe.loadObjects(types.UserInput{})
	require.NoError(t, err)

	in := packets.TCPv4SYNACK()
	res, out, err := prbe.bpfObjects.Flat.Test(in)

	require.NoError(t, err)
	require.Equal(t, tcActUnspec, res)
	require.Equal(t, in, out)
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
