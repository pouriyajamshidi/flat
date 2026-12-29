# Changelog

## Unreleased

### Added

- `-live` shows one updating row per server, with the count, last, min, avg and max latency, TTL and a trend of the last 10 latencies.

### Changed

- Replies are shown as a table, with the latency in green, yellow (50 ms or more) or red (150 ms or more). Scripts that read the old output need an update.
- Signal handling uses `signal.NotifyContext`. A second Ctrl+C now exits right away if shutdown hangs.
- `-ip` and `-port` are checked in the kernel, so unwanted packets never reach user space.
- Packets are only pulled into the readable part when a header is missing, instead of calling the slow helper for every packet.
- The flow table is a plain map, and one loop reads the events and does the cleanup. This uses less CPU and memory per packet.
- Pruning logs one line with the number of removed flows, instead of one line for each.
- flat refuses to start on an interface with an old `ingress` qdisc, since it could not see outgoing packets there.
- Removed `bpf/flat_portable.c`, which was not used.

### Fixed

- Other tc programs on the same interface keep getting packets while flat runs.
- On exit, flat only removes its own tc filters. It used to delete the whole qdisc, including the filters of other programs.
- Two UDP packets going the same way are no longer reported as a request and its reply. UDP latency is measured from the latest request.
- IPv4 fragments after the first one are skipped. They have no ports, so flat used to report garbage ones.
- Pruning no longer removes flows that have just arrived.
- flat exits with an error when reading from the ring buffer fails, instead of running on without output.

## v0.6.0

### Changed

- Releases ship `flat_linux_amd64.tar.gz` and `flat_linux_arm64.tar.gz` with a `checksums.txt`. The old `flat.tar.gz` and `flat-greenteagc.tar.gz` are gone, since Green Tea GC is the default since Go 1.26.
- The eBPF code uses `bpf/vmlinux.h` instead of libc and kernel headers, so building only needs `clang`, `llvm`, and `libbpf-dev`. Only little-endian architectures are supported.
- `make` now builds the `flat` binary. Use `make release` to build the release archives.
- Releases are built and published by GitHub Actions when a `v*` tag is pushed.
- The generated eBPF files (`internal/probe/probe_bpf*.go` and `.o`) are no longer in git. Run `go generate ./...` (or `make`) before building.

### Fixed

- The C compiler flags in `go:generate` (`-Wall -Werror` and others) were silently ignored because of a wrong separator (`-` instead of `--`).

- A retransmitted SYN restarts the latency measurement, so the retransmission wait is no longer reported as latency.
- Packets dropped because the ring buffer is full are now counted and logged every 10 seconds, instead of silently missing from the results. Only TCP and UDP packets use ring buffer space now, so other traffic no longer takes room from them.

- Stale flow table entries are now all pruned. Pruning used to stop at the first fresh entry, so the table could grow without bound.
- Only TCP SYN and SYN/ACK packets are sent to user space. Other TCP packets used to fall through to the UDP path and were sent up for nothing.
- `-ip` and `-port` used together now match flows that have both, instead of either.
- The qdisc is removed when startup fails part way, including when the ring buffer reader cannot be opened.
- UDP packets with less than 12 bytes of payload are no longer dropped.
- IPv4 packets with IP options now report the correct ports.
- The rlimit log message shows the values that are actually set.
- Clearer error for out of range `-port` values.
- Stopping the program no longer logs `Failed reading from ringbuf: epoll wait: file already closed`.
- The shutdown message names the signal that was caught (SIGINT or SIGTERM).
- Test packets use a unicast destination MAC and a valid IPv4 header, so the eBPF tests exercise the parser instead of being dropped at the unicast check.
- README: fixed the `git clone` command and listed the build dependencies.
