package display

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gookit/color"
	"github.com/pouriyajamshidi/flat/internal/flowtable"
	"github.com/pouriyajamshidi/flat/internal/packet"
	"github.com/stretchr/testify/require"
)

var now = time.Date(2026, 1, 2, 17, 25, 1, 0, time.UTC)

func newReply(protocol uint8, server, client string) packet.Packet {
	src, dst := netip.MustParseAddrPort(server), netip.MustParseAddrPort(client)

	return packet.Packet{
		Flow: flowtable.Flow{
			// Packets from the kernel hold IPv4 addresses in the IPv6 form
			SrcIP:    netip.AddrFrom16(src.Addr().As16()),
			DstIP:    netip.AddrFrom16(dst.Addr().As16()),
			SrcPort:  src.Port(),
			DstPort:  dst.Port(),
			Protocol: protocol,
		},
		TTL: 57,
	}
}

func TestFormatReply(t *testing.T) {
	tcp := newReply(6, "1.1.1.1:443", "192.168.1.20:51514")
	udp := newReply(17, "[2606:4700::1111]:53", "[2001:db8::20]:40112")

	trends := Trends{}

	require.Equal(t,
		"17:25:01  TCP      11.482 ms   ▄            57   192.168.1.20:51514      1.1.1.1:443",
		color.ClearCode(trends.formatReply(tcp, 11_482*time.Microsecond, now)))

	require.Equal(t,
		"17:25:01  UDP     214.905 ms   █            57   [2001:db8::20]:40112    [2606:4700::1111]:53",
		color.ClearCode(trends.formatReply(udp, 214_905*time.Microsecond, now)))
}
