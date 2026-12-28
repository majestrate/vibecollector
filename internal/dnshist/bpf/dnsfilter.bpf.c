//go:build ignore

// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Socket filter for AF_PACKET SOCK_DGRAM (ETH_P_ALL) sockets used by dnshist.
// On SOCK_DGRAM packet sockets skb->data starts at the network layer header
// (or an inline 802.1Q/802.1ad VLAN tag when hardware offload did not strip
// it) and skb->protocol holds the network-byte-order EtherType.
//
// Accepts IPv4 and IPv6 UDP/TCP frames carrying source or destination port 53.
// Rare packets with more than two stacked VLAN tags or IPv6 extension headers
// (hop-by-hop, routing, destination options) are passed through so userspace
// splitIP can decode them without false drops.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/types.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define IPPROTO_HOPOPTS 0
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_ROUTING 43
#define IPPROTO_DSTOPTS 60

#define DNS_PORT 53
#define DNS_ACCEPT_LEN 0x40000U
#define MAX_VLAN_DEPTH 2

static __always_inline int check_ports(struct __sk_buff *skb, __u32 off)
{
	__be16 ports[2];

	if (bpf_skb_load_bytes(skb, off, ports, sizeof(ports)) < 0)
		return 0;
	if (bpf_ntohs(ports[0]) == DNS_PORT || bpf_ntohs(ports[1]) == DNS_PORT)
		return DNS_ACCEPT_LEN;
	return 0;
}

static __always_inline int filter_ipv4(struct __sk_buff *skb, __u32 off)
{
	__u8 hdr[10];

	if (bpf_skb_load_bytes(skb, off, hdr, sizeof(hdr)) < 0)
		return 0;
	__u8 ihl = (hdr[0] & 0x0f) * 4;
	if (ihl < 20)
		return 0;
	__u8 proto = hdr[9];
	if (proto != IPPROTO_UDP && proto != IPPROTO_TCP)
		return 0;
	__u16 frag = ((__u16)hdr[6] << 8) | hdr[7];
	if (frag & 0x3fff)
		return 0;
	return check_ports(skb, off + ihl);
}

static __always_inline int filter_ipv6(struct __sk_buff *skb, __u32 off)
{
	__u8 next = 0;

	if (bpf_skb_load_bytes(skb, off + 6, &next, sizeof(next)) < 0)
		return 0;
	if (next == IPPROTO_UDP || next == IPPROTO_TCP)
		return check_ports(skb, off + 40);
	if (next == IPPROTO_HOPOPTS || next == IPPROTO_ROUTING || next == IPPROTO_DSTOPTS)
		return DNS_ACCEPT_LEN;
	return 0;
}

SEC("socket")
int dns_filter(struct __sk_buff *skb)
{
	__u16 ether = bpf_ntohs((__be16)skb->protocol);
	__u32 off = 0;

#pragma unroll
	for (int i = 0; i < MAX_VLAN_DEPTH; i++) {
		if (ether != ETH_P_8021Q && ether != ETH_P_8021AD)
			break;
		__be16 inner = 0;
		if (bpf_skb_load_bytes(skb, off + 2, &inner, sizeof(inner)) < 0)
			return 0;
		ether = bpf_ntohs(inner);
		off += 4;
	}

	if (ether == ETH_P_8021Q || ether == ETH_P_8021AD)
		return DNS_ACCEPT_LEN;
	if (ether == ETH_P_IP)
		return filter_ipv4(skb, off);
	if (ether == ETH_P_IPV6)
		return filter_ipv6(skb, off);
	return 0;
}

char LICENSE[] SEC("license") = "AGPL-3.0";
