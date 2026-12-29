package display

import (
	"net/netip"
	"testing"

	"github.com/gookit/color"
	"github.com/stretchr/testify/require"
)

func TestFormatLive(t *testing.T) {
	trends := Trends{}
	dns := endpoint{netip.MustParseAddrPort("9.9.9.9:53"), 17}
	web := endpoint{netip.MustParseAddrPort("1.1.1.1:443"), 6}

	trends.add(dns, 200, 57, now)
	trends.add(web, 30, 57, now)
	trends.add(web, 10, 57, now)
	trends.add(web, 20, 57, now)

	require.Equal(t, `flat  eth0  |  2 servers  |  Ctrl+C to quit

PROTO  SERVER        COUNT    LAST ms     MIN ms     AVG ms     MAX ms   TTL  TREND
TCP    1.1.1.1:443       3     20.000     10.000     20.000     30.000   57   ▅▄▅
UDP    9.9.9.9:53        1    200.000    200.000    200.000    200.000   57   █
`, color.ClearCode(trends.formatLive("eth0", 0, 24)))

	// Only one row fits
	require.Equal(t, `flat  eth0  |  2 servers  |  7 packets dropped  |  Ctrl+C to quit

PROTO  SERVER        COUNT    LAST ms     MIN ms     AVG ms     MAX ms   TTL  TREND
TCP    1.1.1.1:443       3     20.000     10.000     20.000     30.000   57   ▅▄▅
1 more servers do not fit on the screen
`, color.ClearCode(trends.formatLive("eth0", 7, 6)))
}
