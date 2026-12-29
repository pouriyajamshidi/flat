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

// Add remembers a reply for the live view, without printing it
func (trends Trends) Add(reply packet.Packet, latency time.Duration) {
	trends.add(serverOf(reply), toMs(latency), time.Now())
}

// PrintReply prints one row for a reply and how long it took
func (trends Trends) PrintReply(reply packet.Packet, latency time.Duration) {
	fmt.Println(trends.formatReply(reply, latency, time.Now()))
}

// formatReply builds the row. The addresses come last because
// long IPv6 ones would push the other columns out of line.
func (trends Trends) formatReply(reply packet.Packet, latency time.Duration, now time.Time) string {
	client := netip.AddrPortFrom(reply.DstIP.Unmap(), reply.DstPort)
	server := serverOf(reply)

	ms := toMs(latency)
	trend := trends.add(server, ms, now)

	return color.OpFuzzy.Sprintf("%-10s", now.Format(time.TimeOnly)) +
		formatProto(reply.Protocol) +
		latencyColor(ms).Sprintf("%8.3f ms   %-13s", ms, trend) +
		color.OpFuzzy.Sprintf("%-5d", reply.TTL) +
		fmt.Sprintf("%-23s %s", client, server.addr)
}

// serverOf returns the sender of the reply
func serverOf(reply packet.Packet) endpoint {
	return endpoint{netip.AddrPortFrom(reply.SrcIP.Unmap(), reply.SrcPort), reply.Protocol}
}

func toMs(latency time.Duration) float64 {
	return float64(latency) / float64(time.Millisecond)
}

func formatProto(protocol uint8) string {
	if protocol == 17 {
		return color.LightYellow.Sprintf("%-7s", "UDP")
	}

	return color.Cyan.Sprintf("%-7s", "TCP")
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
