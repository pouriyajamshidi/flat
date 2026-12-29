package probe

import (
	"context"
	"errors"
	"log"
	"os"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/pouriyajamshidi/flat/clsact"
	"github.com/pouriyajamshidi/flat/internal/display"
	"github.com/pouriyajamshidi/flat/internal/flowtable"
	"github.com/pouriyajamshidi/flat/internal/packet"
	"github.com/pouriyajamshidi/flat/internal/types"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Little-endian only: bpf/vmlinux.h has little-endian bitfield layouts.
// -fms-extensions: newer kernels embed unnamed structs, which vmlinux.h needs to parse correctly.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel probe ../../bpf/flat.c -- -O2 -Wall -Werror -Wno-address-of-packed-member -fms-extensions -Wno-microsoft-anon-tag

const tenMegaBytes = 1024 * 1024 * 10
const twentyMegaBytes = tenMegaBytes * 2

type probe struct {
	iface      netlink.Link
	handle     *netlink.Handle
	qdisc      *clsact.ClsAct // Only set if we created it
	bpfObjects *probeObjects
}

func setRlimit() error {
	log.Printf("Setting rlimit - soft: %v | hard: %v\n", tenMegaBytes, twentyMegaBytes)

	return unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{
		Cur: tenMegaBytes,
		Max: twentyMegaBytes,
	})
}

func (p *probe) loadObjects(userInput types.UserInput) error {
	log.Printf("Loading probe object into kernel")

	spec, err := loadProbe()
	if err != nil {
		return err
	}

	// The eBPF program drops the packets that do not match the user's filters
	if userInput.IP.IsValid() {
		if err := spec.Variables["filter_by_ip"].Set(true); err != nil {
			return err
		}

		if err := spec.Variables["filter_ip"].Set(userInput.IP.As16()); err != nil {
			return err
		}
	}

	if err := spec.Variables["filter_port"].Set(userInput.Port); err != nil {
		return err
	}

	objs := probeObjects{}

	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		return err
	}

	p.bpfObjects = &objs

	return nil
}

func (p *probe) createQdisc() error {
	log.Printf("Creating clsact qdisc")

	qdisc := clsact.NewClsAct(&netlink.QdiscAttrs{
		LinkIndex: p.iface.Attrs().Index,
		Handle:    netlink.MakeHandle(0xffff, 0),
		Parent:    netlink.HANDLE_CLSACT,
	})

	err := p.handle.QdiscAdd(qdisc)
	if errors.Is(err, unix.EEXIST) {
		return p.checkExistingQdisc()
	}
	if err != nil {
		return err
	}

	p.qdisc = qdisc

	return nil
}

// checkExistingQdisc makes sure the qdisc of another program is one we can use.
// The older ingress qdisc sits in the same place, but it never sees outgoing packets.
func (p *probe) checkExistingQdisc() error {
	qdiscs, err := p.handle.QdiscList(p.iface)
	if err != nil {
		return err
	}

	for _, qdisc := range qdiscs {
		if qdisc.Type() == "clsact" {
			log.Printf("Using the clsact qdisc that is already there")
			return nil
		}
	}

	return errors.New("the interface already has an ingress qdisc, flat needs a clsact qdisc")
}

func (p *probe) createFilters() error {
	log.Printf("Creating qdisc ingress/egress filters")

	for _, protocol := range []uint16{unix.ETH_P_IP, unix.ETH_P_IPV6} {
		for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
			filter := &netlink.BpfFilter{
				FilterAttrs: netlink.FilterAttrs{
					LinkIndex: p.iface.Attrs().Index,
					Handle:    netlink.MakeHandle(0xffff, 0),
					Parent:    parent,
					Protocol:  protocol,
				},
				Fd:           p.bpfObjects.Flat.FD(),
				DirectAction: true,
			}

			if err := p.handle.FilterAdd(filter); err != nil {
				return err
			}
		}
	}

	return nil
}

func newProbe(userInput types.UserInput) (*probe, error) {
	log.Println("Creating a new probe")

	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)

	if err != nil {
		log.Printf("Failed getting netlink handle: %v", err)
		return nil, err
	}

	prbe := probe{
		iface:  userInput.Interface,
		handle: handle,
	}

	if err := prbe.loadObjects(userInput); err != nil {
		log.Printf("Failed loading probe objects: %v", err)
		prbe.Close()
		return nil, err
	}

	if err := prbe.createQdisc(); err != nil {
		log.Printf("Failed creating qdisc: %v", err)
		prbe.Close()
		return nil, err
	}

	if err := prbe.createFilters(); err != nil {
		log.Printf("Failed creating qdisc filters: %v", err)
		prbe.Close()
		return nil, err
	}

	return &prbe, nil
}

// Close removes whatever the probe has set up so far.
// It keeps going on errors so a partially created probe is still cleaned up.
func (p *probe) Close() error {
	filtersLeft, firstErr := p.removeFilters()

	// Deleting the qdisc also deletes all filters on it, so only do that when none are left
	if p.qdisc != nil && firstErr == nil && filtersLeft == 0 {
		log.Println("Removing qdisc")
		if err := p.handle.QdiscDel(p.qdisc); err != nil {
			log.Printf("Failed deleting qdisc: %v", err)
			firstErr = err
		}
	}

	if p.bpfObjects != nil {
		log.Println("Closing eBPF object")
		if err := p.bpfObjects.Close(); err != nil {
			log.Printf("Failed closing eBPF object: %v", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}

	log.Println("Deleting handle")
	p.handle.Delete()

	return firstErr
}

// removeFilters deletes only our own filters and returns how many filters of other programs are left
func (p *probe) removeFilters() (int, error) {
	if p.bpfObjects == nil {
		return 0, nil
	}

	log.Println("Removing qdisc filters")

	info, err := p.bpfObjects.Flat.Info()
	if err != nil {
		log.Printf("Failed getting eBPF program info: %v", err)
		return 0, err
	}

	// Every kernel that has ring buffers also has program IDs
	id, _ := info.ID()

	var firstErr error
	filtersLeft := 0

	for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
		filters, err := p.handle.FilterList(p.iface, parent)
		if err != nil {
			log.Printf("Failed listing filters: %v", err)
			if firstErr == nil {
				firstErr = err
			}
		}

		for _, filter := range filters {
			bpfFilter, ok := filter.(*netlink.BpfFilter)
			if !ok || bpfFilter.Id != int(id) {
				filtersLeft++
				continue
			}

			if err := p.handle.FilterDel(filter); err != nil {
				log.Printf("Failed deleting filter: %v", err)
				if firstErr == nil {
					firstErr = err
				}
			}
		}
	}

	return filtersLeft, firstErr
}

// droppedPackets returns how many packets did not fit in the ring buffer, summed over all CPUs
func (p *probe) droppedPackets() (uint64, error) {
	var perCPU []uint64

	if err := p.bpfObjects.Dropped.Lookup(uint32(0), &perCPU); err != nil {
		return 0, err
	}

	var total uint64
	for _, count := range perCPU {
		total += count
	}

	return total, nil
}

// Run attaches the probe, reads from the eBPF map
// as well as calculating and displaying the flow latencies
func Run(ctx context.Context, userInput types.UserInput) error {
	log.Println("Starting up the probe")

	if err := setRlimit(); err != nil {
		log.Printf("Failed setting rlimit: %v", err)
		return err
	}

	flows := make(flowtable.FlowTable)
	trends := make(display.Trends)

	probe, err := newProbe(userInput)

	if err != nil {
		return err
	}

	pipe := probe.bpfObjects.probeMaps.Pipe

	reader, err := ringbuf.NewReader(pipe)
	if err != nil {
		log.Printf("Failed opening ringbuf reader: %v", err)
		probe.Close()
		return err
	}
	defer reader.Close()

	// Closing the reader makes ReadInto return right away
	stop := context.AfterFunc(ctx, func() { reader.Close() })
	defer stop()

	const refreshInterval = 500 * time.Millisecond
	const housekeepingInterval = 10 * time.Second

	nextRefresh := time.Now().Add(refreshInterval)
	nextHousekeeping := time.Now().Add(housekeepingInterval)
	reader.SetDeadline(nextRefresh)

	if userInput.Live {
		display.ClearScreen()
	} else {
		display.PrintHeader()
	}

	var event ringbuf.Record // Reused for every event
	var lastDropped uint64

	for {
		err := reader.ReadInto(&event)

		switch {
		case err == nil:
			packetAttrs, ok := packet.UnmarshalBinary(event.RawSample)
			if !ok {
				log.Printf("Could not unmarshall packet: %+v", event.RawSample)
				continue
			}

			latency, isReply := packet.CalcLatency(packetAttrs, flows)

			switch {
			case !isReply:
			case userInput.Live:
				trends.Add(packetAttrs, latency)
			default:
				display.PrintReply(packetAttrs, latency)
			}

		case errors.Is(err, os.ErrDeadlineExceeded): // No traffic, but housekeeping is due

		case errors.Is(err, ringbuf.ErrClosed): // The reader is closed on shutdown
			log.Printf("%v... Exiting", context.Cause(ctx))
			return probe.Close()

		default:
			log.Printf("Failed reading from ringbuf: %v", err)
			probe.Close()
			return err
		}

		// The deadline may never pass under constant traffic, so check the time too
		if time.Now().Before(nextRefresh) {
			continue
		}

		nextRefresh = time.Now().Add(refreshInterval)
		reader.SetDeadline(nextRefresh)

		if time.Now().After(nextHousekeeping) {
			nextHousekeeping = time.Now().Add(housekeepingInterval)

			flows.Prune()
			trends.Prune(time.Now())

			dropped, err := probe.droppedPackets()
			if err != nil {
				log.Printf("Failed reading dropped packet count: %v", err)
				continue
			}

			if dropped > lastDropped {
				log.Printf("Ring buffer full: dropped %d packets in the last 10 seconds, results may be missing", dropped-lastDropped)
			}

			lastDropped = dropped
		}

		// Draw last, so it covers the log lines from above
		if userInput.Live {
			trends.Draw(userInput.Interface.Attrs().Name, lastDropped)
		}
	}
}
