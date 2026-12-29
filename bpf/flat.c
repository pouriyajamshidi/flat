// Packet header layouts never change, so skip CO-RE and its need for kernel BTF
#define BPF_NO_PRESERVE_ACCESS_INDEX
#include "vmlinux.h"

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

// vmlinux.h only has types, so the macros we need are defined here
#define ETH_P_IP         0x0800
#define ETH_P_IPV6       0x86DD
#define TC_ACT_UNSPEC    (-1) // Let the tc filters after ours see the packet too
#define PACKET_BROADCAST 1
#define PACKET_MULTICAST 2
#define IP_OFFSET        0x1fff // Fragment offset bits of the IPv4 frag_off field
#define MAX_HEADERS      94     // Most we ever read: Ethernet (14) + IPv4 with options (60) + TCP (20)

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024); // 512 KB
} pipe SEC(".maps");

// Number of packets that did not fit in the ring buffer
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} dropped SEC(".maps");

// The IP and port the user asked for, set by user space before loading
volatile const bool filter_by_ip = false;
volatile const struct in6_addr filter_ip = {}; // IPv4 is in the IPv4-mapped IPv6 form
volatile const __u16 filter_port = 0;          // 0 means any port

struct packet_t {
    struct in6_addr src_ip;
    struct in6_addr dst_ip;
    __be16 src_port;
    __be16 dst_port;
    __u8 protocol;
    __u8 ttl;
    bool syn;
    bool ack;
    __u64 ts;
};

// Returns the header at the given offset, or NULL if the packet is too short for it.
// Pulling is slow, so only do it when the header is not in the readable part.
static __always_inline void* read_header(struct __sk_buff* skb, __u32 offset, __u32 size) {
    void* header = (void*)(long)skb->data + offset;
    void* tail = (void*)(long)skb->data_end; // End of the readable part

    if (header + size > tail) {
        if (skb->len < offset + size) {
            return NULL;
        }

        if (bpf_skb_pull_data(skb, skb->len < MAX_HEADERS ? skb->len : MAX_HEADERS) < 0) {
            return NULL;
        }

        // Pulling can move the packet, so get the pointers again
        header = (void*)(long)skb->data + offset;
        tail = (void*)(long)skb->data_end;

        if (header + size > tail) {
            return NULL;
        }
    }

    return header;
}

// Returns true for a TCP or UDP packet
static inline bool handle_ip_packet(struct __sk_buff* skb, __u32* offset, struct packet_t* pkt) {
    struct ethhdr* eth;
    struct iphdr* ip;
    struct ipv6hdr* ipv6;

    eth = read_header(skb, 0, sizeof(struct ethhdr));
    if (!eth) { // Not an Ethernet frame
        return false;
    }

    switch (bpf_ntohs(eth->h_proto)) {
    case ETH_P_IP:
        ip = read_header(skb, sizeof(struct ethhdr), sizeof(struct iphdr));
        if (!ip) {
            return false;
        }

        if (ip->ihl < 5) { // Malformed header
            return false;
        }

        // IHL is in 4-byte words and includes any IP options
        *offset = sizeof(struct ethhdr) + ip->ihl * 4;

        if (ip->protocol != IPPROTO_TCP && ip->protocol != IPPROTO_UDP) {
            return false;
        }

        // Only the first fragment has the TCP or UDP header, the others are all payload
        if (ip->frag_off & bpf_htons(IP_OFFSET)) {
            return false;
        }

        // Create IPv4-Mapped IPv6 Address
        pkt->src_ip.in6_u.u6_addr32[3] = ip->saddr;
        pkt->dst_ip.in6_u.u6_addr32[3] = ip->daddr;

        // Pad the field before IP address with all Fs just like the RFC
        pkt->src_ip.in6_u.u6_addr16[5] = 0xffff;
        pkt->dst_ip.in6_u.u6_addr16[5] = 0xffff;

        pkt->protocol = ip->protocol;
        pkt->ttl = ip->ttl;

        return true;

    case ETH_P_IPV6:
        ipv6 = read_header(skb, sizeof(struct ethhdr), sizeof(struct ipv6hdr));
        if (!ipv6) {
            return false;
        }

        *offset = sizeof(struct ethhdr) + sizeof(struct ipv6hdr);

        if (ipv6->nexthdr != IPPROTO_TCP && ipv6->nexthdr != IPPROTO_UDP) {
            return false;
        }

        pkt->src_ip = ipv6->saddr;
        pkt->dst_ip = ipv6->daddr;

        pkt->protocol = ipv6->nexthdr;
        pkt->ttl = ipv6->hop_limit;

        return true;

    default:
        return false;
    }
}

// Returns true for a packet that user space needs: TCP SYN, SYN/ACK or any UDP
static inline bool handle_ip_segment(struct __sk_buff* skb, __u32 offset, struct packet_t* pkt) {
    struct tcphdr* tcp;
    struct udphdr* udp;

    switch (pkt->protocol) {
    case IPPROTO_TCP:
        tcp = read_header(skb, offset, sizeof(struct tcphdr));
        if (!tcp) {
            return false;
        }

        if (!tcp->syn) { // We only care about SYN and SYN/ACK
            return false;
        }

        pkt->src_port = tcp->source;
        pkt->dst_port = tcp->dest;
        pkt->syn = tcp->syn;
        pkt->ack = tcp->ack;

        return true;

    case IPPROTO_UDP:
        udp = read_header(skb, offset, sizeof(struct udphdr));
        if (!udp) {
            return false;
        }

        pkt->src_port = udp->source;
        pkt->dst_port = udp->dest;

        return true;

    default:
        return false;
    }
}

static inline bool is_filter_ip(struct in6_addr* ip) {
    return ip->in6_u.u6_addr32[0] == filter_ip.in6_u.u6_addr32[0] &&
           ip->in6_u.u6_addr32[1] == filter_ip.in6_u.u6_addr32[1] &&
           ip->in6_u.u6_addr32[2] == filter_ip.in6_u.u6_addr32[2] &&
           ip->in6_u.u6_addr32[3] == filter_ip.in6_u.u6_addr32[3];
}

static inline bool ip_matches(struct packet_t* pkt) {
    return !filter_by_ip || is_filter_ip(&pkt->src_ip) || is_filter_ip(&pkt->dst_ip);
}

static inline bool port_matches(struct packet_t* pkt) {
    __be16 port = bpf_htons(filter_port);

    return port == 0 || pkt->src_port == port || pkt->dst_port == port;
}

SEC("tc")
int flat(struct __sk_buff* skb) {
    // We only want unicast packets
    if (skb->pkt_type == PACKET_BROADCAST || skb->pkt_type == PACKET_MULTICAST) {
        return TC_ACT_UNSPEC;
    }

    // Zero it, since IPv4 packets only fill part of the address fields.
    // See https://github.com/pouriyajamshidi/flat/issues/30
    struct packet_t pkt;
    __builtin_memset(&pkt, 0, sizeof(pkt));

    __u32 offset = 0;

    if (!handle_ip_packet(skb, &offset, &pkt) || !ip_matches(&pkt)) {
        return TC_ACT_UNSPEC;
    }

    if (!handle_ip_segment(skb, offset, &pkt) || !port_matches(&pkt)) {
        return TC_ACT_UNSPEC;
    }

    pkt.ts = bpf_ktime_get_ns();

    // Fails when the ring buffer is full, i.e. user space is not keeping up
    if (bpf_ringbuf_output(&pipe, &pkt, sizeof(pkt), 0) < 0) {
        __u32 key = 0;
        __u64* count = bpf_map_lookup_elem(&dropped, &key);
        if (count) {
            (*count)++;
        }
    }

    return TC_ACT_UNSPEC;
}

char _license[] SEC("license") = "Dual MIT/GPL";
