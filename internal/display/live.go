package display

import (
	"cmp"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/gookit/color"
	"golang.org/x/sys/unix"
)

// ClearScreen makes room for the live view
func ClearScreen() {
	fmt.Print("\033[2J")
}

// Draw shows one row per server, on top of what it drew before
func (trends Trends) Draw(iface string, dropped uint64) {
	height := 24 // Some terminals do not know their size and say 0
	if size, err := unix.IoctlGetWinsize(int(os.Stdout.Fd()), unix.TIOCGWINSZ); err == nil && size.Row > 0 {
		height = int(size.Row)
	}

	view := trends.formatLive(iface, dropped, height)

	// Go to the top left, clear the rest of each line and then the rest of the screen.
	// Line wrapping is off while drawing, so a long row can not push the others down.
	fmt.Print("\033[H\033[?7l" + strings.ReplaceAll(view, "\n", "\033[K\n") + "\033[J\033[?7h")
}

// formatLive builds the live view, with the busiest servers first.
// Servers that do not fit in the height are only counted.
func (trends Trends) formatLive(iface string, dropped uint64, height int) string {
	servers := make([]endpoint, 0, len(trends))
	width := len("SERVER")

	for server := range trends {
		servers = append(servers, server)
		width = max(width, len(server.addr.String()))
	}

	slices.SortFunc(servers, func(a, b endpoint) int {
		return cmp.Or(
			cmp.Compare(trends[b].count, trends[a].count),
			a.addr.Compare(b.addr),
			cmp.Compare(a.protocol, b.protocol),
		)
	})

	var view strings.Builder

	fmt.Fprintf(&view, "%s  %s  |  %d servers", color.Bold.Sprint("flat"), iface, len(servers))
	if dropped > 0 {
		view.WriteString("  |  " + color.Red.Sprintf("%d packets dropped", dropped))
	}
	view.WriteString("  |  Ctrl+C to quit\n\n")

	view.WriteString(color.Bold.Sprintf("%-7s%-*s%8s%11s%11s%11s%11s   %-5s%s",
		"PROTO", width, "SERVER", "COUNT", "LAST ms", "MIN ms", "AVG ms", "MAX ms", "TTL", "TREND") + "\n")

	// The title, the empty line, the header, the "more" line and the cursor take 5 lines
	shown := min(len(servers), max(height-5, 1))

	for _, server := range servers[:shown] {
		trend := trends[server]
		lastColor := latencyColor(trend.last)

		view.WriteString(formatProto(server.protocol) +
			fmt.Sprintf("%-*s%8d", width, server.addr, trend.count) +
			lastColor.Sprintf("%11.3f", trend.last) +
			fmt.Sprintf("%11.3f%11.3f%11.3f   ", trend.low, trend.total/float64(trend.count), trend.high) +
			color.OpFuzzy.Sprintf("%-5d", trend.ttl) +
			lastColor.Sprint(string(trend.bars)) + "\n")
	}

	if hidden := len(servers) - shown; hidden > 0 {
		view.WriteString(color.OpFuzzy.Sprintf("... and %d more", hidden) + "\n")
	}

	return view.String()
}
