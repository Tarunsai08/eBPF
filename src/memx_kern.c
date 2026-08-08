// SPDX-License-Identifier: GPL-2.0
/*
 * memx_kern.c - MemX XDP data plane.
 *
 * Restricted C for `clang -target bpf`. No C++, no STL, no libc.
 *
 * A UDP packet for port 9999 carrying { cmd=READ, page_id } is answered
 * entirely inside the driver's RX path:
 *
 *   parse eth/ip/udp -> lookup page_id in kv_store -> overwrite the UDP
 *   payload with the page -> swap MAC/IP/port -> fix lengths+checksums
 *   -> XDP_TX (bounce straight back out of the same NIC).
 *
 * User space is never woken up, no skb is ever allocated.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/udp.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "memx_common.h"

char LICENSE[] SEC("license") = "GPL";

/* Set to 1 at build time to compute a real UDP checksum instead of the
 * (RFC 768 legal) zero checksum. Costs ~520 verifier-visible iterations. */
#ifndef MEMX_UDP_CSUM
#define MEMX_UDP_CSUM 0
#endif

/* ------------------------------------------------------------------ */
/* Maps                                                                */
/* ------------------------------------------------------------------ */

/* The disaggregated KV cache itself: page_id -> 1024B tensor page. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MEMX_MAX_PAGES);
	__type(key, __u32);
	__type(value, struct memx_page);
} kv_store SEC(".maps");

/* hit / miss / drop counters, per-CPU so the fast path stays lock free. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MEMX_STAT_N);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

static __always_inline void stat_inc(__u32 slot)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &slot);
	if (v)
		*v += 1;
}

/* ------------------------------------------------------------------ */
/* Checksums (RFC 1071)                                                */
/* ------------------------------------------------------------------ */

static __always_inline __u16 csum_fold(__u32 sum)
{
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return (__u16)~sum;
}

/* Full 20-byte IPv4 header checksum. ihl==5 is enforced by the caller,
 * so the loop is a compile-time constant and fully unrolled. */
static __always_inline void ipv4_csum(struct iphdr *iph)
{
	__u16 *p = (__u16 *)iph;
	__u32 sum = 0;
	int i;

	iph->check = 0;
#pragma unroll
	for (i = 0; i < (int)sizeof(struct iphdr) / 2; i++)
		sum += p[i];
	iph->check = csum_fold(sum);
}

#if MEMX_UDP_CSUM
/* UDP checksum over the IPv4 pseudo-header + UDP header + payload.
 * `udp_len` is the byte count starting at `udp`; the caller has already
 * proven that [udp, udp + udp_len) is inside the packet. */
static __always_inline void udp_csum(struct iphdr *iph, struct udphdr *udp,
				     void *data_end, int udp_len)
{
	__u16 *p = (__u16 *)udp;
	__u32 sum = 0;
	int i;

	udp->check = 0;

	/* pseudo-header: src, dst, zero|proto, udp length */
	sum += (__u32)(bpf_ntohl(iph->saddr) >> 16) & 0xffff;
	sum += (__u32)(bpf_ntohl(iph->saddr)) & 0xffff;
	sum += (__u32)(bpf_ntohl(iph->daddr) >> 16) & 0xffff;
	sum += (__u32)(bpf_ntohl(iph->daddr)) & 0xffff;
	sum += (__u32)bpf_htons(IPPROTO_UDP);
	sum += (__u32)udp->len;

	/* MEMX_RESP_SIZE is even, so is the UDP header: no odd tail byte. */
	for (i = 0; i < (MEMX_RESP_SIZE + 8) / 2; i++) {
		if (i * 2 >= udp_len)
			break;
		if ((void *)(p + 1) > data_end)
			break;
		sum += *p;
		p++;
	}

	udp->check = csum_fold(sum);
	/* 0 means "no checksum" on the wire; RFC 768 says send 0xffff. */
	if (udp->check == 0)
		udp->check = 0xffff;
}
#endif /* MEMX_UDP_CSUM */

/* ------------------------------------------------------------------ */
/* Data plane                                                          */
/* ------------------------------------------------------------------ */

SEC("xdp")
int memx_tx_bounce(struct xdp_md *ctx)
{
	void *data     = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth;
	struct iphdr  *iph;
	struct udphdr *udp;
	struct memx_req *req;
	struct memx_page *page;
	__u8 *payload;
	__u32 page_id;
	int cur_len, want_len, delta, i;

	/* ---- parse L2 ------------------------------------------------ */
	eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return XDP_PASS;

	/* ---- parse L3 ------------------------------------------------ */
	iph = (struct iphdr *)(eth + 1);
	if ((void *)(iph + 1) > data_end)
		return XDP_PASS;
	if (iph->ihl != 5)          /* no IP options: keeps offsets constant */
		return XDP_PASS;
	if (iph->protocol != IPPROTO_UDP)
		return XDP_PASS;

	/* ---- parse L4 ------------------------------------------------ */
	udp = (struct udphdr *)(iph + 1);
	if ((void *)(udp + 1) > data_end)
		return XDP_PASS;
	if (udp->dest != bpf_htons(MEMX_PORT))
		return XDP_PASS;

	/* ---- parse the MemX request --------------------------------- */
	req = (struct memx_req *)(udp + 1);
	if ((void *)(req + 1) > data_end)
		return XDP_PASS;
	if (req->cmd != bpf_htonl(MEMX_CMD_READ))
		return XDP_PASS;

	page_id = bpf_ntohl(req->page_id);

	/* Array maps reject out-of-range keys, so this doubles as a bound
	 * check on page_id. */
	page = bpf_map_lookup_elem(&kv_store, &page_id);
	if (!page) {
		stat_inc(MEMX_STAT_MISS);
		return XDP_PASS;   /* let user space handle a cold page */
	}

	/* ---- resize the frame to exactly one response --------------- *
	 * A client that pads its request to MEMX_RESP_SIZE hits delta==0
	 * and skips this entirely (the fast path we benchmark).         */
	cur_len  = (int)(data_end - data);
	want_len = MEMX_RESP_FRAME;
	delta    = want_len - cur_len;
	if (delta != 0) {
		if (bpf_xdp_adjust_tail(ctx, delta)) {
			stat_inc(MEMX_STAT_DROP);
			return XDP_DROP;
		}
		/* adjust_tail invalidates every packet pointer: re-derive
		 * and re-prove all of them to the verifier. */
		data     = (void *)(long)ctx->data;
		data_end = (void *)(long)ctx->data_end;

		eth = data;
		if ((void *)(eth + 1) > data_end)
			return XDP_DROP;
		iph = (struct iphdr *)(eth + 1);
		if ((void *)(iph + 1) > data_end)
			return XDP_DROP;
		udp = (struct udphdr *)(iph + 1);
		if ((void *)(udp + 1) > data_end)
			return XDP_DROP;
	}

	payload = (__u8 *)(udp + 1);
	if ((void *)(payload + MEMX_RESP_SIZE) > data_end) {
		stat_inc(MEMX_STAT_DROP);
		return XDP_DROP;
	}

	/* ---- write the response header ------------------------------ */
	{
		struct memx_resp_hdr hdr;

		hdr.page_id = bpf_htonl(page_id);
		hdr.status  = bpf_htonl(MEMX_OK);
		__builtin_memcpy(payload, &hdr, sizeof(hdr));
	}

	/* ---- write 1024B of page data ------------------------------- *
	 * Copied in 64-byte chunks with constant offsets: clang always
	 * inlines those (a single __builtin_memcpy of 1024 can spill to a
	 * memcpy() call, which does not exist in BPF), and the verifier
	 * can prove each store from the single bound check above.       */
#pragma unroll
	for (i = 0; i < MEMX_PAGE_SIZE / 64; i++)
		__builtin_memcpy(payload + sizeof(struct memx_resp_hdr) + i * 64,
				 page->data + i * 64, 64);

	/* ---- turn the request around -------------------------------- */
	{
		__u8 tmp_mac[ETH_ALEN];

		__builtin_memcpy(tmp_mac, eth->h_source, ETH_ALEN);
		__builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
		__builtin_memcpy(eth->h_dest, tmp_mac, ETH_ALEN);
	}
	{
		__be32 tmp_ip = iph->saddr;

		iph->saddr = iph->daddr;
		iph->daddr = tmp_ip;
	}
	{
		__be16 tmp_port = udp->source;

		udp->source = udp->dest;
		udp->dest   = tmp_port;
	}

	/* ---- fix lengths and checksums ------------------------------ */
	udp->len     = bpf_htons(sizeof(struct udphdr) + MEMX_RESP_SIZE);
	iph->tot_len = bpf_htons(sizeof(struct iphdr) + sizeof(struct udphdr) +
				 MEMX_RESP_SIZE);
	iph->ttl     = 64;
	ipv4_csum(iph);   /* swapping addrs is csum-neutral, tot_len is not */

#if MEMX_UDP_CSUM
	udp_csum(iph, udp, data_end, (int)sizeof(struct udphdr) + MEMX_RESP_SIZE);
#else
	udp->check = 0;   /* legal for IPv4 UDP: receiver skips verification */
#endif

	stat_inc(MEMX_STAT_HIT);
	return XDP_TX;
}
