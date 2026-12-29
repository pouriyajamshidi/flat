package types

import (
	"net/netip"

	"github.com/vishvananda/netlink"
)

// UserInput holds the information provided through flags
type UserInput struct {
	Interface netlink.Link
	IP        netip.Addr
	Port      uint16
	Live      bool // Show one updating row per server instead of a row per reply
}
