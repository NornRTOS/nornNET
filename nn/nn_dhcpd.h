#ifndef NN_DHCPD_INCLUDED
#define NN_DHCPD_INCLUDED
/**
 * @file nn_dhcpd.h
 * DHCP server (RFC 2131, the least of it) for one interface: a pool of consecutive
 * addresses in the interface's subnet, keyed by the client's hardware address, the
 * interface's own address as router and DNS server. Compiled with NN_CFG_DHCPD 1 (the
 * configuration portal's access point, nornInternal/nornRTOS/portal_plan.md); without it
 * nothing of this file is in the image.
 *
 * DISCOVER is answered with an OFFER (the address the client had, the one it asks for, or
 * the first free one), REQUEST with an ACK when the address is in the pool and free or
 * the client's, otherwise a NAK; DECLINE parks the address for a lease time, RELEASE frees
 * it, INFORM gets the options without an address. Replies are unicast to the client's
 * hardware address (the ARP table learns the pair first), broadcast when the client asks
 * for it. A lease the client does not renew expires after the lease time; an offer not
 * followed by a request after NN_CFG_DHCPD_OFFER_MS.
 *
 * Everything runs in the net task; the start and stop calls take the stack lock.
 */

#include "nn_types.h"
#include "nn_cfg.h"
#include "nn_ip.h"
#include "nn_udp.h"
#include "nn_timer.h"

#define NN_DHCPD_FREE       0u
#define NN_DHCPD_OFFERED    1u  /**< Offered, waiting for the client's REQUEST. */
#define NN_DHCPD_BOUND      2u
#define NN_DHCPD_DECLINED   3u  /**< The client said the address is in use elsewhere. */

typedef struct nn_dhcpdLease
{
    uint8_t mac[NN_CFG_HWADDR_LEN];
    nn_ms_t expires;
    uint8_t state;              /**< NN_DHCPD_* */
} nn_dhcpdLease_t;

typedef struct nn_dhcpdStats
{
    uint32_t rx, rxBad, discovers, requests, declines, releases, informs;
    uint32_t offers, acks, naks, poolFull, txErrors;
} nn_dhcpdStats_t;

typedef struct nn_dhcpd
{
    struct nn_dhcpd *pNext;
    nn_udp_t sock;
    nn_iface_t *pIf;
    nn_ip4_t first;             /**< Address of lease 0; lease i is first + i. */
    uint8_t count;              /**< Addresses in the pool, at most NN_CFG_DHCPD_LEASES. */
    bool running;
    uint32_t leaseS;
    nn_dhcpdLease_t leases[NN_CFG_DHCPD_LEASES];
    nn_timer_t timer;
    nn_dhcpdStats_t stats;
} nn_dhcpd_t;

/** Serve \a count addresses from \a first (all in \a pIf's subnet, none of them the
    interface's own) with leases of \a leaseS seconds (0: NN_CFG_DHCPD_LEASE_S). The
    interface must have its address. From a task, or before rtos_start. */
nn_err_t nn_dhcpdStart(nn_dhcpd_t *pD, nn_iface_t *pIf, nn_ip4_t first, uint8_t count, uint32_t leaseS);

/** Stop serving; the leases are forgotten. */
nn_err_t nn_dhcpdStop(nn_dhcpd_t *pD);

/** The address of lease \a index (0 .. count-1). */
nn_ip4_t nn_dhcpdAddr(const nn_dhcpd_t *pD, uint8_t index);

/** Lease \a index into \a pOut with its remaining time; false beyond the pool. For a
    console: read with the stack lock held when the server is running. */
bool nn_dhcpdLease(const nn_dhcpd_t *pD, uint8_t index, nn_dhcpdLease_t *pOut, uint32_t *pRemainingS);

void nn_dhcpdGetStats(const nn_dhcpd_t *pD, nn_dhcpdStats_t *pStats);

/** The running servers, as a list through pNext; for a console. Read with the stack
    lock held. */
const nn_dhcpd_t *nn_dhcpdFirst(void);

#endif  /* NN_DHCPD_INCLUDED */
