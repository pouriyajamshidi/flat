package packets

import (
	"fmt"
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// EthernetHeader creates an arbitrary Ethernet header
func EthernetHeader(proto layers.EthernetType) []byte {
	buf := gopacket.NewSerializeBuffer()

	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 1, 2, 3, 4, 5},
		DstMAC:       net.HardwareAddr{4, 4, 3, 2, 1, 0},
		EthernetType: proto,
	}

	if err := eth.SerializeTo(buf, gopacket.SerializeOptions{}); err != nil {
		panic(err)
	}

	return buf.Bytes()[0:14] // Override the gopacket padding. If not done like this, it will pad it to make a 60 byte ethernet frame
}

// IPv4Header creates an arbitrary IPv4 header
func IPv4Header(proto layers.IPProtocol) []byte {
	buf := gopacket.NewSerializeBuffer()

	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		SrcIP:    net.IP{1, 1, 1, 1},
		DstIP:    net.IP{2, 2, 2, 2},
		Protocol: proto,
	}

	if err := ip.SerializeTo(buf, gopacket.SerializeOptions{}); err != nil {
		panic(err)
	}

	return buf.Bytes()
}

// IPv6Header creates an arbitrary IPv6 header
func IPv6Header(proto layers.IPProtocol) []byte {
	buf := gopacket.NewSerializeBuffer()

	ip := &layers.IPv6{
		Version:    6,
		SrcIP:      net.ParseIP("2001:db8::1"),
		DstIP:      net.ParseIP("2001:db8::2"),
		NextHeader: proto,
	}

	if err := ip.SerializeTo(buf, gopacket.SerializeOptions{}); err != nil {
		panic(err)
	}

	return buf.Bytes()
}

// TCPv4SYN creates an arbitrary TCP SYN header
func TCPv4SYN() []byte {
	var packet []byte
	packet = append(packet, EthernetHeader(layers.EthernetTypeIPv4)...)
	packet = append(packet, IPv4Header(layers.IPProtocolTCP)...)

	buf := gopacket.NewSerializeBuffer()

	tcp := &layers.TCP{
		SrcPort: 123,
		DstPort: 456,
		SYN:     true,
	}

	if err := tcp.SerializeTo(buf, gopacket.SerializeOptions{}); err != nil {
		panic(err)
	}

	fmt.Println(buf.Bytes())

	return append(packet, buf.Bytes()...)
}

// TCPv4ACK creates an arbitrary TCP ACK header
func TCPv4ACK() []byte {
	var packet []byte
	packet = append(packet, EthernetHeader(layers.EthernetTypeIPv4)...)
	packet = append(packet, IPv4Header(layers.IPProtocolTCP)...)

	buf := gopacket.NewSerializeBuffer()

	tcp := &layers.TCP{
		SrcPort: 123,
		DstPort: 456,
		ACK:     true,
	}

	if err := tcp.SerializeTo(buf, gopacket.SerializeOptions{}); err != nil {
		panic(err)
	}

	fmt.Println(buf.Bytes())

	return append(packet, buf.Bytes()...)
}

// TCPv4SYNACK creates an arbitrary TCP SYN/ACK header
func TCPv4SYNACK() []byte {
	var packet []byte
	packet = append(packet, EthernetHeader(layers.EthernetTypeIPv4)...)
	packet = append(packet, IPv4Header(layers.IPProtocolTCP)...)
	buf := gopacket.NewSerializeBuffer()

	tcp := &layers.TCP{
		BaseLayer: layers.BaseLayer{},
		SrcPort:   123,
		DstPort:   456,
		SYN:       true,
		ACK:       true,
	}

	if err := tcp.SerializeTo(buf, gopacket.SerializeOptions{}); err != nil {
		panic(err)
	}

	fmt.Println(buf.Bytes())

	return append(packet, buf.Bytes()...)
}

// TCPv6SYN creates an arbitrary TCP SYN header over IPv6
func TCPv6SYN() []byte {
	var packet []byte
	packet = append(packet, EthernetHeader(layers.EthernetTypeIPv6)...)
	packet = append(packet, IPv6Header(layers.IPProtocolTCP)...)

	return append(packet, TCPv4SYN()[34:]...) // The TCP header is the same as over IPv4
}

// UDPv4 creates an arbitrary UDP header
func UDPv4() []byte {
	var packet []byte
	packet = append(packet, EthernetHeader(layers.EthernetTypeIPv4)...)
	packet = append(packet, IPv4Header(layers.IPProtocolUDP)...)

	buf := gopacket.NewSerializeBuffer()

	udp := &layers.UDP{
		SrcPort: 123,
		DstPort: 456,
	}

	if err := udp.SerializeTo(buf, gopacket.SerializeOptions{}); err != nil {
		panic(err)
	}

	return append(packet, buf.Bytes()...)
}

// FirstFragment turns an IPv4 packet into the first fragment of a bigger packet
func FirstFragment(packet []byte) []byte {
	packet[20] = 0x20 // More fragments flag
	return packet
}

// LaterFragment turns an IPv4 packet into a fragment that is not the first one
func LaterFragment(packet []byte) []byte {
	packet[21] = 185 // Fragment offset in 8-byte units
	return packet
}
