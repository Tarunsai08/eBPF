/* SPDX-License-Identifier: GPL-2.0
 *
 * memx_common.h - wire protocol shared by the eBPF data plane (restricted C)
 *                 and the C++20 control/benchmark planes.
 *
 * Everything here must stay plain C: no STL, no C++ types, no namespaces.
 * All multi-byte fields on the wire are BIG ENDIAN (network byte order).
 */
#ifndef MEMX_COMMON_H
#define MEMX_COMMON_H

#ifdef __cplusplus
#include <cstdint>
extern "C" {
#else
#include <stdint.h>
#endif

/* ------------------------------------------------------------------ */
/* Tunables                                                            */
/* ------------------------------------------------------------------ */

#define MEMX_PORT       9999    /* UDP service port                    */
#define MEMX_PAGE_SIZE  1024    /* bytes of KV tensor data per page    */
#define MEMX_MAX_PAGES  10000   /* BPF array map max_entries           */

/* Commands (memx_req.cmd) */
#define MEMX_CMD_READ   1u

/* Status codes (memx_resp_hdr.status) */
#define MEMX_OK         0u
#define MEMX_ENOENT     1u

/* ------------------------------------------------------------------ */
/* Wire structs - packed POD, no padding, no implicit alignment.       */
/* ------------------------------------------------------------------ */
#pragma pack(push, 1)

/* Request: UDP payload sent to MEMX_PORT. 8 bytes. */
struct memx_req {
	uint32_t cmd;      /* MEMX_CMD_READ, network order */
	uint32_t page_id;  /* index into kv_store,  network order */
};

/* Response header: prefixes MEMX_PAGE_SIZE bytes of raw page data. 8 bytes. */
struct memx_resp_hdr {
	uint32_t page_id;  /* echoed, network order */
	uint32_t status;   /* MEMX_OK / MEMX_ENOENT, network order */
};

/* The map value. Exactly MEMX_PAGE_SIZE bytes, so the XDP program can
 * __builtin_memcpy() it into the packet with a compile-time constant size. */
struct memx_page {
	uint8_t data[MEMX_PAGE_SIZE];
};

/* Full response as seen on the wire (UDP payload). */
struct memx_resp {
	struct memx_resp_hdr hdr;
	uint8_t data[MEMX_PAGE_SIZE];
};

#pragma pack(pop)

/* ------------------------------------------------------------------ */
/* Derived sizes (compile-time constants; usable in BPF bounds checks)  */
/* ------------------------------------------------------------------ */

#define MEMX_REQ_SIZE   ((int)sizeof(struct memx_req))   /* 8    */
#define MEMX_RESP_SIZE  ((int)sizeof(struct memx_resp))  /* 1032 */

/* Ethernet(14) + IPv4(20, ihl=5) + UDP(8) + payload */
#define MEMX_L2_L4_SIZE 42
#define MEMX_RESP_FRAME (MEMX_L2_L4_SIZE + MEMX_RESP_SIZE) /* 1074 */

/* ------------------------------------------------------------------ */
/* Statistics map layout (BPF_MAP_TYPE_PERCPU_ARRAY of __u64)          */
/* ------------------------------------------------------------------ */
#define MEMX_STAT_HIT     0  /* served from kernel, XDP_TX  */
#define MEMX_STAT_MISS    1  /* page_id not in map, XDP_PASS */
#define MEMX_STAT_DROP    2  /* malformed / resize failure   */
#define MEMX_STAT_N       3

/* Deterministic mock payload so the client can validate what it got back
 * without sharing any state with the server. */
static inline uint8_t memx_mock_byte(uint32_t page_id, int off)
{
	return (uint8_t)((page_id * 31u + (uint32_t)off) & 0xffu);
}

#ifdef __cplusplus
} /* extern "C" */

static_assert(sizeof(struct memx_req) == 8, "memx_req must be 8 bytes");
static_assert(sizeof(struct memx_resp_hdr) == 8, "memx_resp_hdr must be 8 bytes");
static_assert(sizeof(struct memx_page) == MEMX_PAGE_SIZE, "page size mismatch");
static_assert(sizeof(struct memx_resp) == 8 + MEMX_PAGE_SIZE, "resp size mismatch");
#endif

#endif /* MEMX_COMMON_H */
