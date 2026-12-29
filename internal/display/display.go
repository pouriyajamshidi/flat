package display

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/gookit/color"
	"github.com/pouriyajamshidi/flat/internal/packet"
)

// PrintHeader prints the column names
func PrintHeader() {
	color.Bold.Println(fmt.Sprintf("%-10s%-7s%11s   %-13s%-5s%-24s%s",
		"TIME", "PROTO", "LATENCY", "TREND", "TTL", "CLIENT", "SERVER"))
}

// PrintReply prints one row for a reply and how long it took
func (trends Trends) PrintReply(reply packet.Packet, latency time.Duration) {
	fmt.Println(trends.formatReply(reply, latency, time.Now()))
}

// formatReply builds the row. The addresses come last because
// long IPv6 ones would push the other columns out of line.
func (trends Trends) formatReply(reply packet.Packet, latency time.Duration, now time.Time) string {
	proto, protoColor := "TCP", color.Cyan
	if reply.Protocol == 17 {
		proto, protoColor = "UDP", color.LightYellow
	}

	// The reply goes from the server to the client
	client := netip.AddrPortFrom(reply.DstIP.Unmap(), reply.DstPort)
	server := netip.AddrPortFrom(reply.SrcIP.Unmap(), reply.SrcPort)

	ms := float64(latency) / float64(time.Millisecond)
	trend := trends.add(endpoint{server, reply.Protocol}, ms, now)

	return color.OpFuzzy.Sprintf("%-10s", now.Format(time.TimeOnly)) +
		protoColor.Sprintf("%-7s", proto) +
		latencyColor(ms).Sprintf("%8.3f ms   %-13s", ms, trend) +
		color.OpFuzzy.Sprintf("%-5d", reply.TTL) +
		fmt.Sprintf("%-23s %s", client, server)
}

func latencyColor(ms float64) color.Color {
	switch {
	case ms < 50:
		return color.Green
	case ms < 150:
		return color.Yellow
	default:
		return color.Red
	}
}
