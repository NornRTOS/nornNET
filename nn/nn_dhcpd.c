/**
 * @file nn_dhcpd.c
 * DHCP server, see nn_dhcpd.h. One UDP socket on port 67 bound to the interface, so
 * replies leave through it whatever the routing table says; datagrams that arrived on
 * another device are ignored. Replies are built in a packet buffer: the fixed 236 bytes,
 * the magic cookie, the options, padded to the 300 byte BOOTP minimum.
 */

#include "nn_cfg.h"
#if NN_CFG_DHCPD

#include <string.h>
#include "nn_dhcpd.h"
#include "nn_arp.h"
#include "nn_net.h"
#include "nn_eth.h"
#include "nn_os.h"

#define PORT_SERVER     67u
#define PORT_CLIENT     68u
#define MAGIC           0x63825363ul

#define OP_REQUEST      1u
#define OP_REPLY        2u
#define MSG_DISCOVER    1u
#define MSG_OFFER       2u
#define MSG_REQUEST     3u
#define MSG_DECLINE     4u
#define MSG_ACK         5u
#define MSG_NAK         6u
#define MSG_RELEASE     7u
#define MSG_INFORM      8u

#define OPT_PAD         0u
#define OPT_MASK        1u
#define OPT_ROUTER      3u
#define OPT_DNS         6u
#define OPT_REQ_IP      50u
#define OPT_LEASE       51u
#define OPT_MSG_TYPE    53u
#define OPT_SERVER_ID   54u
#define OPT_T1          58u
#define OPT_T2          59u
#define OPT_END         255u

#define HDR_LEN         240u    /* fixed fields + magic */
#define FLAG_BROADCAST  0x8000u
#define TICK_MS         1000ul

static nn_dhcpd_t *_pServers;

/* What a request carries, as far as the server cares. */
typedef struct request
{
    uint8_t type;
    uint32_t xid;
    uint16_t flags;
    nn_ip4_t ciaddr, giaddr, requested, serverId;
    const uint8_t *chaddr;
    bool hasRequested, hasServerId;
} request_t;


/*
 * The pool
 */

static int leaseIndex(const nn_dhcpd_t *pD, nn_ip4_t addr)
{
    uint32_t a = nn_get32(addr.b), f = nn_get32(pD->first.b);
    if(a < f  ||  a - f >= pD->count)
        return -1;
    return (int)(a - f);
}

nn_ip4_t nn_dhcpdAddr(const nn_dhcpd_t *pD, uint8_t index)
{
    nn_ip4_t a;
    nn_put32(a.b, nn_get32(pD->first.b) + index);
    return a;
}

static int leaseOf(const nn_dhcpd_t *pD, const uint8_t *mac)
{
    uint8_t i;
    for(i = 0; i < pD->count; ++i)
        if(pD->leases[i].state == NN_DHCPD_OFFERED  ||  pD->leases[i].state == NN_DHCPD_BOUND)
            if(nn_macEqual(pD->leases[i].mac, mac))
                return i;
    return -1;
}

static int firstFree(const nn_dhcpd_t *pD)
{
    uint8_t i;
    for(i = 0; i < pD->count; ++i)
        if(pD->leases[i].state == NN_DHCPD_FREE)
            return i;
    return -1;
}

static void setLease(nn_dhcpd_t *pD, int i, const uint8_t *mac, uint8_t state, nn_ms_t forMs)
{
    nn_dhcpdLease_t *pL = &pD->leases[i];
    nn_macCopy(pL->mac, mac);
    pL->state = state;
    pL->expires = nn_os_now() + forMs;
}

static void timerCb(nn_timer_t *pT, void *arg)
{
    nn_dhcpd_t *pD = arg;
    const nn_ms_t now = nn_os_now();
    uint8_t i;
    (void)pT;
    for(i = 0; i < pD->count; ++i)
        if(pD->leases[i].state != NN_DHCPD_FREE  &&  !nn_msBefore(now, pD->leases[i].expires))
            pD->leases[i].state = NN_DHCPD_FREE;
}


/*
 * Messages
 */

static bool parse(const nn_buf_t *pB, request_t *pR)
{
    const uint8_t *p = pB->pData, *pEnd = p + pB->len;

    memset(pR, 0, sizeof(*pR));
    if(pB->len < HDR_LEN  ||  p[0] != OP_REQUEST  ||  p[1] != 1  ||  p[2] != NN_ETH_ALEN
       ||  nn_get32(p + 236) != MAGIC)
        return false;
    pR->xid = nn_get32(p + 4);
    pR->flags = nn_get16(p + 10);
    memcpy(pR->ciaddr.b, p + 12, 4);
    memcpy(pR->giaddr.b, p + 24, 4);
    pR->chaddr = p + 28;
    p += HDR_LEN;
    while(p < pEnd  &&  *p != OPT_END)
    {
        uint8_t code = *p++, len;
        if(code == OPT_PAD)
            continue;
        if(p >= pEnd)
            return false;
        len = *p++;
        if(len > pEnd - p)
            return false;
        switch(code)
        {
        case OPT_MSG_TYPE:  if(len == 1) pR->type = p[0]; break;
        case OPT_REQ_IP:    if(len == 4) { memcpy(pR->requested.b, p, 4); pR->hasRequested = true; } break;
        case OPT_SERVER_ID: if(len == 4) { memcpy(pR->serverId.b, p, 4); pR->hasServerId = true; } break;
        default: break;
        }
        p += len;
    }
    return pR->type != 0;
}

static uint8_t *putOpt(uint8_t *p, uint8_t code, uint8_t len, const void *data)
{
    *p++ = code;
    *p++ = len;
    memcpy(p, data, len);
    return p + len;
}

static uint8_t *putOpt32(uint8_t *p, uint8_t code, uint32_t v)
{
    uint8_t b[4];
    nn_put32(b, v);
    return putOpt(p, code, 4, b);
}

/** Build and send a reply of \a type for \a pR; \a yiaddr is the address offered or
    acknowledged (0.0.0.0 for a NAK and for INFORM). */
static void reply(nn_dhcpd_t *pD, const request_t *pR, uint8_t type, nn_ip4_t yiaddr)
{
    nn_buf_t *pB = nn_bufAlloc(NN_CFG_TX_HEADROOM);
    const nn_ip4_t me = pD->pIf->addr;
    uint8_t *p, *pOpt;
    nn_ip4_t to;
    uint16_t port = PORT_CLIENT;

    if(pB == NULL)
    {
        ++ pD->stats.txErrors;
        return;
    }
    p = nn_bufPut(pB, HDR_LEN);
    memset(p, 0, HDR_LEN);
    p[0] = OP_REPLY;
    p[1] = 1;                                   /* Ethernet */
    p[2] = NN_ETH_ALEN;
    nn_put32(p + 4, pR->xid);
    nn_put16(p + 10, pR->flags);
    if(type == MSG_ACK)
        memcpy(p + 12, pR->ciaddr.b, 4);        /* ciaddr: as the client said */
    memcpy(p + 16, yiaddr.b, 4);
    memcpy(p + 24, pR->giaddr.b, 4);
    nn_macCopy(p + 28, pR->chaddr);
    nn_put32(p + 236, MAGIC);

    pOpt = nn_bufPut(pB, 64);
    p = pOpt;
    p = putOpt(p, OPT_MSG_TYPE, 1, &type);
    p = putOpt(p, OPT_SERVER_ID, 4, me.b);
    if(type != MSG_NAK)
    {
        if(!nn_ip4IsAny(yiaddr))
        {
            p = putOpt32(p, OPT_LEASE, pD->leaseS);
            p = putOpt32(p, OPT_T1, pD->leaseS / 2u);
            p = putOpt32(p, OPT_T2, pD->leaseS - pD->leaseS / 8u);
        }
        p = putOpt(p, OPT_MASK, 4, pD->pIf->mask.b);
        p = putOpt(p, OPT_ROUTER, 4, me.b);
        p = putOpt(p, OPT_DNS, 4, me.b);
    }
    *p++ = OPT_END;
    nn_bufTrim(pB, (uint16_t)(HDR_LEN + (p - pOpt)));
    if(pB->len < 300)
        memset(nn_bufPut(pB, (uint16_t)(300 - pB->len)), 0, (size_t)(300 - pB->len));

    /* RFC 2131 4.1: through the relay if there is one; to ciaddr when the client has
       one; broadcast when the client asks for it or has no address to receive at (a
       NAK); else unicast to the hardware address. ARP learns the pair from the message
       itself, so no request has to go out first. */
    if(!nn_ip4IsAny(pR->giaddr))
    {
        to = pR->giaddr;
        port = PORT_SERVER;
    }
    else if(!nn_ip4IsAny(pR->ciaddr)  &&  type != MSG_NAK)
    {
        nn_arpLearn(pD->pIf->pDev, pR->ciaddr, pR->chaddr);     /* the client told us the pair */
        to = pR->ciaddr;
    }
    else if((pR->flags & FLAG_BROADCAST) != 0  ||  type == MSG_NAK  ||  nn_ip4IsAny(yiaddr))
        to = nn_ip4(255, 255, 255, 255);
    else
    {
        nn_arpLearn(pD->pIf->pDev, yiaddr, pR->chaddr);
        to = yiaddr;
    }
    if(nn_udp_sendBuf(&pD->sock, pB, to, port) != NN_OK)
        ++ pD->stats.txErrors;
    else if(type == MSG_OFFER)
        ++ pD->stats.offers;
    else if(type == MSG_ACK)
        ++ pD->stats.acks;
    else
        ++ pD->stats.naks;
}

static void discover(nn_dhcpd_t *pD, const request_t *pR)
{
    int i = leaseOf(pD, pR->chaddr);
    ++ pD->stats.discovers;
    if(i < 0  &&  pR->hasRequested)
    {
        i = leaseIndex(pD, pR->requested);
        if(i >= 0  &&  pD->leases[i].state != NN_DHCPD_FREE)
            i = -1;
    }
    if(i < 0)
        i = firstFree(pD);
    if(i < 0)
    {
        ++ pD->stats.poolFull;
        return;
    }
    if(pD->leases[i].state != NN_DHCPD_BOUND)
        setLease(pD, i, pR->chaddr, NN_DHCPD_OFFERED, NN_CFG_DHCPD_OFFER_MS);
    reply(pD, pR, MSG_OFFER, nn_dhcpdAddr(pD, (uint8_t)i));
}

static void request(nn_dhcpd_t *pD, const request_t *pR)
{
    const nn_ip4_t wanted = pR->hasRequested ? pR->requested : pR->ciaddr;
    int i;
    ++ pD->stats.requests;
    if(pR->hasServerId  &&  !nn_ip4Equal(pR->serverId, pD->pIf->addr))
    {
        /* The client chose another server: whatever we offered it is free again. */
        i = leaseOf(pD, pR->chaddr);
        if(i >= 0  &&  pD->leases[i].state == NN_DHCPD_OFFERED)
            pD->leases[i].state = NN_DHCPD_FREE;
        return;
    }
    i = leaseIndex(pD, wanted);
    if(i < 0  ||  (pD->leases[i].state != NN_DHCPD_FREE  &&  !nn_macEqual(pD->leases[i].mac, pR->chaddr))
       ||  pD->leases[i].state == NN_DHCPD_DECLINED)
    {
        reply(pD, pR, MSG_NAK, nn_ipAny());
        return;
    }
    setLease(pD, i, pR->chaddr, NN_DHCPD_BOUND, pD->leaseS * 1000ul);
    reply(pD, pR, MSG_ACK, wanted);
}

static void onReadable(nn_udp_t *pSock, void *arg)
{
    nn_dhcpd_t *pD = arg;
    nn_buf_t *pB;

    while((pB = nn_udp_dequeue(pSock)) != NULL)
    {
        request_t r;
        int i;
        ++ pD->stats.rx;
        if(pB->pDev != pD->pIf->pDev  ||  !parse(pB, &r))
        {
            ++ pD->stats.rxBad;
            nn_bufFree(pB);
            continue;
        }
        switch(r.type)
        {
        case MSG_DISCOVER:
            discover(pD, &r);
            break;
        case MSG_REQUEST:
            request(pD, &r);
            break;
        case MSG_DECLINE:
            ++ pD->stats.declines;
            i = r.hasRequested ? leaseIndex(pD, r.requested) : -1;
            if(i >= 0)
                setLease(pD, i, r.chaddr, NN_DHCPD_DECLINED, pD->leaseS * 1000ul);
            break;
        case MSG_RELEASE:
            ++ pD->stats.releases;
            i = leaseIndex(pD, r.ciaddr);
            if(i >= 0  &&  pD->leases[i].state == NN_DHCPD_BOUND  &&  nn_macEqual(pD->leases[i].mac, r.chaddr))
                pD->leases[i].state = NN_DHCPD_FREE;
            break;
        case MSG_INFORM:
            ++ pD->stats.informs;
            reply(pD, &r, MSG_ACK, nn_ipAny());
            break;
        default:
            ++ pD->stats.rxBad;
            break;
        }
        nn_bufFree(pB);
    }
}


/*
 * API
 */

nn_err_t nn_dhcpdStart(nn_dhcpd_t *pD, nn_iface_t *pIf, nn_ip4_t first, uint8_t count, uint32_t leaseS)
{
    nn_err_t rc;
    uint32_t f, last;

    if(pD == NULL  ||  pIf == NULL  ||  count == 0  ||  count > NN_CFG_DHCPD_LEASES  ||  nn_ip4IsAny(pIf->addr))
        return NN_ERR_INVAL;
    f = nn_get32(first.b);
    last = f + count - 1u;
    if((f & ~nn_get32(pIf->mask.b)) == 0  ||  (last | nn_get32(pIf->mask.b)) == 0xFFFFFFFFul
       ||  (f & nn_get32(pIf->mask.b)) != (nn_get32(pIf->addr.b) & nn_get32(pIf->mask.b))
       ||  (last & nn_get32(pIf->mask.b)) != (nn_get32(pIf->addr.b) & nn_get32(pIf->mask.b)))
        return NN_ERR_INVAL;                    /* outside the subnet, or the network or broadcast address */
    if(nn_get32(pIf->addr.b) >= f  &&  nn_get32(pIf->addr.b) <= last)
        return NN_ERR_INVAL;                    /* our own address is not for hire */

    nn_lock();
    if(pD->running)
    {
        nn_unlock();
        return NN_ERR_EXIST;
    }
    memset(pD, 0, sizeof(*pD));
    pD->pIf = pIf;
    pD->first = first;
    pD->count = count;
    pD->leaseS = leaseS != 0 ? leaseS : NN_CFG_DHCPD_LEASE_S;
    rc = nn_udpOpen(&pD->sock);
    if(rc == NN_OK)
        rc = nn_udp_bind(&pD->sock, nn_ipAny(), PORT_SERVER);
    if(rc != NN_OK)
    {
        nn_udpClose(&pD->sock);
        nn_unlock();
        return rc;
    }
    pD->sock.pIf = pIf;
    nn_udpOnReadable(&pD->sock, onReadable, pD);
    nn_timerSetup(&pD->timer, timerCb, pD);
    nn_timerStart(&pD->timer, TICK_MS, TICK_MS);
    pD->running = true;
    pD->pNext = _pServers;
    _pServers = pD;
    nn_unlock();
    return NN_OK;
}

nn_err_t nn_dhcpdStop(nn_dhcpd_t *pD)
{
    nn_dhcpd_t **pp;
    if(pD == NULL  ||  !pD->running)
        return NN_ERR_INVAL;
    nn_lock();
    nn_timerStop(&pD->timer);
    nn_udpClose(&pD->sock);
    for(pp = &_pServers; *pp != NULL; pp = &(*pp)->pNext)
        if(*pp == pD)
        {
            *pp = pD->pNext;
            break;
        }
    pD->running = false;
    nn_unlock();
    return NN_OK;
}

bool nn_dhcpdLease(const nn_dhcpd_t *pD, uint8_t index, nn_dhcpdLease_t *pOut, uint32_t *pRemainingS)
{
    const nn_ms_t now = nn_os_now();
    if(pD == NULL  ||  index >= pD->count  ||  pOut == NULL)
        return false;
    *pOut = pD->leases[index];
    if(pRemainingS != NULL)
        *pRemainingS = pOut->state != NN_DHCPD_FREE  &&  nn_msBefore(now, pOut->expires) ? (pOut->expires - now) / 1000u : 0;
    return true;
}

void nn_dhcpdGetStats(const nn_dhcpd_t *pD, nn_dhcpdStats_t *pStats)
{
    *pStats = pD->stats;
}

const nn_dhcpd_t *nn_dhcpdFirst(void)
{
    return _pServers;
}

#else
typedef int nn_dhcpd_unused_t;      /* without NN_CFG_DHCPD the file is empty; ISO C wants a declaration */
#endif  /* NN_CFG_DHCPD */
