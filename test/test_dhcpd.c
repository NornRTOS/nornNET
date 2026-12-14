/**
 * @file test_dhcpd.c
 * Pure unit test (POSIX OS layer, synthetic frames in, transmitted frames captured) of the
 * DHCP server and the catch-all DNS: the exchanges of RFC 2131 with a pool of three
 * addresses (discover, request, renew, release, decline, inform, another server chosen,
 * the pool full, a NAK for a wrong address), unicast and broadcast replies, the ARP entry
 * the server plants, the expiry of offers, leases and declines, malformed messages, frames
 * from another device, and 10 000 random mutations of valid messages into each server with
 * the buffer pool full again at the end.
 */

#include <string.h>
#include <stdlib.h>

#include "nn_net.h"
#include "nn_eth.h"
#include "nn_ip.h"
#include "nn_arp.h"
#include "nn_udp.h"
#include "nn_dhcpd.h"
#include "nn_dnsd.h"
#include "nn_cksum.h"
#include "nn_timer.h"
#include "nn_os.h"
#include "testutil.h"

static const uint8_t _ourMac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
static const uint8_t _macA[6] = { 0x02, 0xAA, 0, 0, 0, 0x0A };
static const uint8_t _macB[6] = { 0x02, 0xBB, 0, 0, 0, 0x0B };
static const uint8_t _macC[6] = { 0x02, 0xCC, 0, 0, 0, 0x0C };
static const uint8_t _macD[6] = { 0x02, 0xDD, 0, 0, 0, 0x0D };
static const uint8_t _macE[6] = { 0x02, 0xEE, 0, 0, 0, 0x0E };
static const nn_ip4_t _ourIp = NN_IP4_INIT(192, 168, 4, 1);
static const nn_ip4_t _mask  = NN_IP4_INIT(255, 255, 255, 0);
static const nn_ip4_t _any   = NN_IP4_INIT(0, 0, 0, 0);
static const nn_ip4_t _bcast = NN_IP4_INIT(255, 255, 255, 255);

static nn_netdev_t _dev, _otherDev;
static nn_iface_t _if, _otherIf;
static nn_buf_t *_tx[8];
static unsigned _nTx;
static nn_dhcpd_t _server;
static nn_dnsd_t _dns;

static nn_err_t fakeTransmit(nn_netdev_t *pDev, nn_buf_t *pB)
{
    (void)pDev;
    if(_nTx < 8) _tx[_nTx++] = pB; else nn_bufFree(pB);
    return NN_OK;
}
static const nn_netdevOps_t _ops = { NULL, NULL, fakeTransmit };

static void clearTx(void)
{
    unsigned i;
    for(i=0; i<_nTx; ++i) nn_bufFree(_tx[i]);
    _nTx = 0;
}

static const uint8_t *ethOf(const nn_buf_t *pB) { return pB->pData; }
static const uint8_t *ipOf(const nn_buf_t *pB) { return pB->pData + NN_ETH_HDR_LEN; }
static const uint8_t *udpOf(const nn_buf_t *pB) { return ipOf(pB) + 20; }
static const uint8_t *dhcpOf(const nn_buf_t *pB) { return udpOf(pB) + 8; }
static uint16_t dhcpLen(const nn_buf_t *pB) { return (uint16_t)(nn_get16(udpOf(pB) + 4) - 8); }

/** An incoming UDP datagram as an Ethernet frame from \a srcMac. */
static nn_buf_t *udpFrame(const uint8_t *srcMac, nn_ip4_t src, uint16_t sport, nn_ip4_t dst, uint16_t dport,
                          const uint8_t *payload, uint16_t n)
{
    nn_buf_t *pB = nn_bufAlloc(NN_CFG_RX_OFFSET);
    nn_ethHdr_t *pE;
    uint8_t *pIp, *pU;
    const bool bcast = nn_ip4IsLimitedBroadcast(dst);
    uint32_t sum;
    uint16_t c;

    CHECK(pB != NULL);
    if(pB == NULL) return NULL;
    pE = (nn_ethHdr_t *)nn_bufPut(pB, NN_ETH_HDR_LEN);
    nn_macCopy(pE->dst, bcast ? nn_eth_broadcast : _ourMac);
    nn_macCopy(pE->src, srcMac);
    nn_put16(pE->type, NN_ETH_TYPE_IP);
    pIp = nn_bufPut(pB, 20);
    memset(pIp, 0, 20);
    pIp[0] = 0x45;
    nn_put16(pIp + 2, (uint16_t)(28 + n));
    pIp[8] = 64;
    pIp[9] = NN_IP_PROTO_UDP;
    memcpy(pIp + 12, src.b, 4);
    memcpy(pIp + 16, dst.b, 4);
    nn_put16(pIp + 10, nn_cksum(pIp, 20));
    pU = nn_bufPut(pB, (uint16_t)(8 + n));
    nn_put16(pU, sport);
    nn_put16(pU + 2, dport);
    nn_put16(pU + 4, (uint16_t)(8 + n));
    pU[6] = pU[7] = 0;
    memcpy(pU + 8, payload, n);
    sum = nn_cksumPseudo(src, dst, NN_IP_PROTO_UDP, (uint16_t)(8 + n));
    c = nn_cksumFinish(nn_cksumAdd(sum, pU, (uint16_t)(8 + n)));
    nn_put16(pU + 6, c == 0 ? 0xFFFF : c);
    pB->pDev = &_dev;
    return pB;
}

/* ---- DHCP messages ------------------------------------------------------------------- */

#define D_DISCOVER 1
#define D_OFFER    2
#define D_REQUEST  3
#define D_DECLINE  4
#define D_ACK      5
#define D_NAK      6
#define D_RELEASE  7
#define D_INFORM   8

static uint8_t _msg[320];

/** A client message: \a pReq / \a pServer add options 50 / 54 when not NULL. */
static uint16_t dhcpMsg(uint8_t type, const uint8_t *mac, uint32_t xid, bool bcastFlag, nn_ip4_t ciaddr,
                        const nn_ip4_t *pReq, const nn_ip4_t *pServer)
{
    uint8_t *p = _msg + 240;
    memset(_msg, 0, sizeof(_msg));
    _msg[0] = 1; _msg[1] = 1; _msg[2] = 6;
    nn_put32(_msg + 4, xid);
    nn_put16(_msg + 10, bcastFlag ? 0x8000u : 0);
    memcpy(_msg + 12, ciaddr.b, 4);
    nn_macCopy(_msg + 28, mac);
    nn_put32(_msg + 236, 0x63825363ul);
    *p++ = 53; *p++ = 1; *p++ = type;
    if(pReq != NULL) { *p++ = 50; *p++ = 4; memcpy(p, pReq->b, 4); p += 4; }
    if(pServer != NULL) { *p++ = 54; *p++ = 4; memcpy(p, pServer->b, 4); p += 4; }
    *p++ = 55; *p++ = 3; *p++ = 1; *p++ = 3; *p++ = 6;
    *p++ = 255;
    return (uint16_t)(p - _msg);
}

static void send(uint8_t type, const uint8_t *mac, uint32_t xid, bool bcastFlag, nn_ip4_t ciaddr,
                 const nn_ip4_t *pReq, const nn_ip4_t *pServer)
{
    const uint16_t n = dhcpMsg(type, mac, xid, bcastFlag, ciaddr, pReq, pServer);
    const nn_ip4_t src = nn_ip4IsAny(ciaddr) ? _any : ciaddr;
    const nn_ip4_t dst = nn_ip4IsAny(ciaddr) ? _bcast : _ourIp;
    nn_net_input(udpFrame(mac, src, 68, dst, 67, _msg, n));
}

/** Option \a code of the reply, NULL if absent; \a pLen gets its length. */
static const uint8_t *option(const nn_buf_t *pB, uint8_t code, uint8_t *pLen)
{
    const uint8_t *p = dhcpOf(pB) + 240, *pEnd = dhcpOf(pB) + dhcpLen(pB);
    while(p < pEnd  &&  *p != 255)
    {
        uint8_t c = *p++, len;
        if(c == 0) continue;
        len = *p++;
        if(c == code) { *pLen = len; return p; }
        p += len;
    }
    return NULL;
}

/** The one reply in the capture: its type, or 0 if none; checks the common fields. */
static uint8_t replyType(uint32_t xid, const uint8_t *mac, nn_ip4_t yiaddr, const uint8_t *ethDst, nn_ip4_t ipDst)
{
    const uint8_t *d, *o;
    uint8_t len, type;
    if(_nTx != 1) { CHECK_EQ(_nTx, 1); return 0; }
    d = dhcpOf(_tx[0]);
    CHECK(nn_macEqual(ethOf(_tx[0]), ethDst));
    CHECK(memcmp(ipOf(_tx[0]) + 16, ipDst.b, 4) == 0);
    CHECK_EQ(nn_get16(udpOf(_tx[0])), 67);
    CHECK_EQ(nn_get16(udpOf(_tx[0]) + 2), 68);
    CHECK(dhcpLen(_tx[0]) >= 300);
    CHECK_EQ(d[0], 2);
    CHECK_EQ(nn_get32(d + 4), xid);
    CHECK(memcmp(d + 16, yiaddr.b, 4) == 0);
    CHECK(nn_macEqual(d + 28, mac));
    o = option(_tx[0], 53, &len);
    CHECK(o != NULL  &&  len == 1);
    type = o != NULL ? o[0] : 0;
    o = option(_tx[0], 54, &len);
    CHECK(o != NULL  &&  len == 4  &&  memcmp(o, _ourIp.b, 4) == 0);
    if(type != D_NAK)
    {
        o = option(_tx[0], 1, &len); CHECK(o != NULL  &&  memcmp(o, _mask.b, 4) == 0);
        o = option(_tx[0], 3, &len); CHECK(o != NULL  &&  memcmp(o, _ourIp.b, 4) == 0);
        o = option(_tx[0], 6, &len); CHECK(o != NULL  &&  memcmp(o, _ourIp.b, 4) == 0);
        o = option(_tx[0], 51, &len);
        if(nn_ip4IsAny(yiaddr)) CHECK(o == NULL);
        else { CHECK(o != NULL  &&  nn_get32(o) == 600); o = option(_tx[0], 58, &len); CHECK(o != NULL  &&  nn_get32(o) == 300); }
    }
    return type;
}

static uint8_t stateOf(uint8_t index)
{
    nn_dhcpdLease_t l;
    uint32_t rem;
    return nn_dhcpdLease(&_server, index, &l, &rem) ? l.state : 0xFF;
}

static void testStart(void)
{
    CHECK_EQ(nn_dhcpdStart(&_server, &_if, nn_ip4(192, 168, 4, 2), 0, 600), NN_ERR_INVAL);
    CHECK_EQ(nn_dhcpdStart(&_server, &_if, nn_ip4(192, 168, 4, 2), 4, 600), NN_ERR_INVAL);      /* more than the table */
    CHECK_EQ(nn_dhcpdStart(&_server, &_if, nn_ip4(192, 168, 5, 2), 3, 600), NN_ERR_INVAL);      /* other subnet */
    CHECK_EQ(nn_dhcpdStart(&_server, &_if, nn_ip4(192, 168, 4, 0), 3, 600), NN_ERR_INVAL);      /* the network address */
    CHECK_EQ(nn_dhcpdStart(&_server, &_if, nn_ip4(192, 168, 4, 253), 3, 600), NN_ERR_INVAL);    /* reaches the broadcast address */
    CHECK_EQ(nn_dhcpdStart(&_server, &_if, nn_ip4(192, 168, 4, 1), 3, 600), NN_ERR_INVAL);      /* our own address */
    CHECK_EQ(nn_dhcpdStart(&_server, &_if, nn_ip4(192, 168, 4, 2), 3, 600), NN_OK);
    CHECK_EQ(nn_dhcpdStart(&_server, &_if, nn_ip4(192, 168, 4, 2), 3, 600), NN_ERR_EXIST);
    CHECK(nn_dhcpdFirst() == &_server);
    CHECK(nn_ip4Equal(nn_dhcpdAddr(&_server, 2), nn_ip4(192, 168, 4, 4)));
}

static void testExchanges(void)
{
    const nn_ip4_t a2 = nn_ip4(192, 168, 4, 2), a3 = nn_ip4(192, 168, 4, 3), a4 = nn_ip4(192, 168, 4, 4);
    const nn_ip4_t a9 = nn_ip4(192, 168, 4, 9), other = nn_ip4(192, 168, 4, 200);
    nn_dhcpdStats_t st;
    uint8_t mac[6];
    uint32_t rem;
    nn_dhcpdLease_t l;

    /* A: discover with the broadcast flag, offer broadcast; request, ack. */
    send(D_DISCOVER, _macA, 0x1001, true, _any, NULL, NULL);
    CHECK_EQ(replyType(0x1001, _macA, a2, nn_eth_broadcast, _bcast), D_OFFER);
    CHECK_EQ(stateOf(0), NN_DHCPD_OFFERED);
    clearTx();
    send(D_REQUEST, _macA, 0x1001, true, _any, &a2, &_ourIp);
    CHECK_EQ(replyType(0x1001, _macA, a2, nn_eth_broadcast, _bcast), D_ACK);
    CHECK_EQ(stateOf(0), NN_DHCPD_BOUND);
    CHECK(nn_dhcpdLease(&_server, 0, &l, &rem)  &&  rem >= 599  &&  rem <= 600  &&  nn_macEqual(l.mac, _macA));
    clearTx();

    /* B: no broadcast flag: the offer goes to B's hardware address, learnt by ARP. */
    send(D_DISCOVER, _macB, 0x2002, false, _any, NULL, NULL);
    CHECK_EQ(replyType(0x2002, _macB, a3, _macB, a3), D_OFFER);
    CHECK(nn_arpLookup(a3, mac)  &&  nn_macEqual(mac, _macB));
    clearTx();
    send(D_REQUEST, _macB, 0x2002, false, _any, &a3, &_ourIp);
    CHECK_EQ(replyType(0x2002, _macB, a3, _macB, a3), D_ACK);
    clearTx();

    /* C gets the last address, D nothing: the pool is full. */
    send(D_DISCOVER, _macC, 0x3003, true, _any, NULL, NULL);
    CHECK_EQ(replyType(0x3003, _macC, a4, nn_eth_broadcast, _bcast), D_OFFER);
    clearTx();
    send(D_DISCOVER, _macD, 0x4004, true, _any, NULL, NULL);
    CHECK_EQ(_nTx, 0);
    nn_dhcpdGetStats(&_server, &st);
    CHECK_EQ(st.poolFull, 1);

    /* A asks again: the same address. A asks for someone else's: still its own. */
    send(D_DISCOVER, _macA, 0x1002, true, _any, &a3, NULL);
    CHECK_EQ(replyType(0x1002, _macA, a2, nn_eth_broadcast, _bcast), D_OFFER);
    clearTx();

    /* E requests an address outside the pool, then B's: NAK both, broadcast. */
    send(D_REQUEST, _macE, 0x5005, false, _any, &a9, &_ourIp);
    CHECK_EQ(replyType(0x5005, _macE, _any, nn_eth_broadcast, _bcast), D_NAK);
    clearTx();
    send(D_REQUEST, _macE, 0x5006, false, _any, &a3, &_ourIp);
    CHECK_EQ(replyType(0x5006, _macE, _any, nn_eth_broadcast, _bcast), D_NAK);
    CHECK_EQ(stateOf(1), NN_DHCPD_BOUND);
    clearTx();

    /* C chose another server: its offer is free again; B saying so keeps its binding. */
    send(D_REQUEST, _macC, 0x3003, true, _any, &a4, &other);
    CHECK_EQ(_nTx, 0);
    CHECK_EQ(stateOf(2), NN_DHCPD_FREE);
    send(D_REQUEST, _macB, 0x2003, true, _any, &a3, &other);
    CHECK_EQ(_nTx, 0);
    CHECK_EQ(stateOf(1), NN_DHCPD_BOUND);

    /* A renews: unicast with ciaddr, no requested address; the ack goes to ciaddr. */
    nn_os_testAdvance(100000);
    send(D_REQUEST, _macA, 0x1003, false, a2, NULL, NULL);
    CHECK_EQ(replyType(0x1003, _macA, a2, _macA, a2), D_ACK);
    CHECK(memcmp(dhcpOf(_tx[0]) + 12, a2.b, 4) == 0);          /* ciaddr echoed */
    CHECK(nn_dhcpdLease(&_server, 0, &l, &rem)  &&  rem >= 599);
    clearTx();

    /* Release: only by the holder. */
    send(D_RELEASE, _macE, 0x5007, false, a3, NULL, &_ourIp);
    CHECK_EQ(stateOf(1), NN_DHCPD_BOUND);
    send(D_RELEASE, _macB, 0x2004, false, a3, NULL, &_ourIp);
    CHECK_EQ(stateOf(1), NN_DHCPD_FREE);
    CHECK_EQ(_nTx, 0);

    /* Decline parks the address: the next client gets another, a request for it is NAKed. */
    send(D_DECLINE, _macE, 0x5008, true, _any, &a3, &_ourIp);
    CHECK_EQ(stateOf(1), NN_DHCPD_DECLINED);
    send(D_DISCOVER, _macD, 0x4005, true, _any, &a3, NULL);
    CHECK_EQ(replyType(0x4005, _macD, a4, nn_eth_broadcast, _bcast), D_OFFER);
    clearTx();
    send(D_REQUEST, _macE, 0x5009, true, _any, &a3, &_ourIp);
    CHECK_EQ(replyType(0x5009, _macE, _any, nn_eth_broadcast, _bcast), D_NAK);
    clearTx();

    /* Inform: the options without an address, to the client's address. */
    send(D_INFORM, _macA, 0x1004, false, a2, NULL, NULL);
    CHECK_EQ(replyType(0x1004, _macA, _any, _macA, a2), D_ACK);
    clearTx();

    nn_dhcpdGetStats(&_server, &st);
    CHECK_EQ(st.discovers, 6); CHECK_EQ(st.requests, 8); CHECK_EQ(st.offers, 5); CHECK_EQ(st.acks, 4);
    CHECK_EQ(st.naks, 3); CHECK_EQ(st.releases, 2); CHECK_EQ(st.declines, 1); CHECK_EQ(st.informs, 1);
    CHECK_EQ(st.rxBad, 0); CHECK_EQ(st.txErrors, 0);
}

static void testExpiry(void)
{
    /* D's offer (lease 2) lapses after NN_CFG_DHCPD_OFFER_MS; A's lease (0) after 600 s;
       E's decline (1) after 600 s too. */
    CHECK_EQ(stateOf(2), NN_DHCPD_OFFERED);
    nn_os_testAdvance(NN_CFG_DHCPD_OFFER_MS + 1000); nn_timer_run();
    CHECK_EQ(stateOf(2), NN_DHCPD_FREE);
    CHECK_EQ(stateOf(0), NN_DHCPD_BOUND);
    CHECK_EQ(stateOf(1), NN_DHCPD_DECLINED);
    nn_os_testAdvance(590000); nn_timer_run();
    CHECK_EQ(stateOf(0), NN_DHCPD_FREE);
    CHECK_EQ(stateOf(1), NN_DHCPD_FREE);
}

static void testMalformed(void)
{
    nn_dhcpdStats_t st, st0;
    uint16_t n;
    nn_dhcpdGetStats(&_server, &st0);

    n = dhcpMsg(D_DISCOVER, _macA, 0x1010, true, _any, NULL, NULL);
    nn_net_input(udpFrame(_macA, _any, 68, _bcast, 67, _msg, 100));           /* short */
    _msg[0] = 2;                                                               /* a reply, not a request */
    nn_net_input(udpFrame(_macA, _any, 68, _bcast, 67, _msg, n));
    _msg[0] = 1; nn_put32(_msg + 236, 0x11111111ul);                           /* wrong magic */
    nn_net_input(udpFrame(_macA, _any, 68, _bcast, 67, _msg, n));
    nn_put32(_msg + 236, 0x63825363ul); _msg[241] = 200;                       /* option length past the end */
    nn_net_input(udpFrame(_macA, _any, 68, _bcast, 67, _msg, n));
    _msg[241] = 1; _msg[242] = 9;                                              /* unknown message type */
    nn_net_input(udpFrame(_macA, _any, 68, _bcast, 67, _msg, n));
    _msg[242] = 1;
    {
        /* From another device with an interface of its own: the socket is bound to any
           address, so UDP delivers it, and the server must leave it alone. */
        nn_buf_t *pB = udpFrame(_macA, _any, 68, _bcast, 67, _msg, n);
        pB->pDev = &_otherDev;
        nn_net_input(pB);
    }
    CHECK_EQ(_nTx, 0);
    nn_dhcpdGetStats(&_server, &st);
    CHECK_EQ(st.rxBad - st0.rxBad, 6);
    CHECK_EQ(st.offers, st0.offers);
}

/* ---- DNS ----------------------------------------------------------------------------- */

static uint8_t _q[64];

static uint16_t dnsQuery(uint16_t id, uint16_t qtype, bool asResponse)
{
    static const uint8_t name[] = { 7, 'e','x','a','m','p','l','e', 3, 'c','o','m', 0 };
    uint8_t *p = _q;
    memset(_q, 0, sizeof(_q));
    nn_put16(p, id);
    nn_put16(p + 2, asResponse ? 0x8100u : 0x0100u);
    nn_put16(p + 4, 1);
    p += 12;
    memcpy(p, name, sizeof(name)); p += sizeof(name);
    nn_put16(p, qtype); nn_put16(p + 2, 1);
    return (uint16_t)(p + 4 - _q);
}

static void testDns(void)
{
    const nn_ip4_t client = nn_ip4(192, 168, 4, 2);
    nn_dnsdStats_t st;
    uint16_t n;
    const uint8_t *r;

    CHECK_EQ(nn_dnsdStart(&_dns, &_if, _any), NN_ERR_INVAL);
    CHECK_EQ(nn_dnsdStart(&_dns, &_if, _ourIp), NN_OK);
    CHECK_EQ(nn_dnsdStart(&_dns, &_if, _ourIp), NN_ERR_EXIST);
    nn_arpLearn(&_dev, client, _macA);

    n = dnsQuery(0xBEEF, 1, false);
    nn_net_input(udpFrame(_macA, client, 40000, _ourIp, 53, _q, n));
    CHECK_EQ(_nTx, 1);
    if(_nTx == 1)
    {
        r = udpOf(_tx[0]) + 8;
        CHECK_EQ(nn_get16(udpOf(_tx[0])), 53);
        CHECK_EQ(nn_get16(udpOf(_tx[0]) + 2), 40000);
        CHECK_EQ(nn_get16(udpOf(_tx[0]) + 4) - 8, n + 16);
        CHECK_EQ(nn_get16(r), 0xBEEF);
        CHECK_EQ(nn_get16(r + 2), 0x8180);
        CHECK_EQ(nn_get16(r + 4), 1);
        CHECK_EQ(nn_get16(r + 6), 1);
        CHECK(memcmp(r + 12, _q + 12, (size_t)(n - 12)) == 0);      /* the question echoed */
        CHECK_EQ(nn_get16(r + n), 0xC00C);
        CHECK_EQ(nn_get16(r + n + 2), 1);
        CHECK_EQ(nn_get16(r + n + 4), 1);
        CHECK_EQ(nn_get32(r + n + 6), 0);
        CHECK_EQ(nn_get16(r + n + 10), 4);
        CHECK(memcmp(r + n + 12, _ourIp.b, 4) == 0);
    }
    clearTx();

    n = dnsQuery(0xBEF0, 28, false);                                  /* AAAA: empty answer */
    nn_net_input(udpFrame(_macA, client, 40001, _ourIp, 53, _q, n));
    CHECK_EQ(_nTx, 1);
    if(_nTx == 1)
    {
        r = udpOf(_tx[0]) + 8;
        CHECK_EQ(nn_get16(r + 2), 0x8180);
        CHECK_EQ(nn_get16(r + 6), 0);
        CHECK_EQ(nn_get16(udpOf(_tx[0]) + 4) - 8, n);
    }
    clearTx();

    n = dnsQuery(0xBEF1, 1, true);                                    /* a response: ignored */
    nn_net_input(udpFrame(_macA, client, 40002, _ourIp, 53, _q, n));
    n = dnsQuery(0xBEF2, 1, false);
    nn_net_input(udpFrame(_macA, client, 40003, _ourIp, 53, _q, (uint16_t)(n - 6)));   /* truncated question */
    _q[12] = 0xC0;                                                      /* compression pointer in the question */
    nn_net_input(udpFrame(_macA, client, 40004, _ourIp, 53, _q, n));
    nn_net_input(udpFrame(_macA, client, 40005, _ourIp, 53, _q, 8));   /* shorter than a header */
    CHECK_EQ(_nTx, 0);
    nn_dnsdGetStats(&_dns, &st);
    CHECK_EQ(st.answered, 1); CHECK_EQ(st.empty, 1); CHECK_EQ(st.rxBad, 4);
}

/* ---- Mutations ----------------------------------------------------------------------- */

static uint32_t _rng = 12345;
static uint32_t rnd(void) { _rng ^= _rng << 13; _rng ^= _rng >> 17; _rng ^= _rng << 5; return _rng; }

static void mutate(uint8_t *p, uint16_t *pLen, uint16_t max)
{
    unsigned k, rounds = 1 + rnd() % 4;
    for(k = 0; k < rounds; ++k)
    {
        switch(rnd() % 5)
        {
        case 0: if(*pLen) p[rnd() % *pLen] ^= (uint8_t)(1u << (rnd() % 8)); break;
        case 1: if(*pLen) p[rnd() % *pLen] = (uint8_t)rnd(); break;
        case 2: if(*pLen > 1) *pLen = (uint16_t)(1 + rnd() % (*pLen - 1)); break;
        case 3: if(*pLen < max) { p[*pLen] = (uint8_t)rnd(); ++ *pLen; } break;
        default: if(*pLen > 240) p[240 + rnd() % (*pLen - 240)] = (uint8_t)(rnd() % 4 == 0 ? 255 : rnd()); break;
        }
    }
}

static void testMutations(void)
{
    nn_bufStats_t bs;
    unsigned i;
    const nn_ip4_t a2 = nn_ip4(192, 168, 4, 2);
    static uint8_t m[320];

    for(i = 0; i < 10000; ++i)
    {
        uint16_t n;
        const unsigned which = rnd() % 6;
        if(which < 4)
        {
            n = which == 0 ? dhcpMsg(D_DISCOVER, _macA, rnd(), rnd() & 1, _any, NULL, NULL)
              : which == 1 ? dhcpMsg(D_REQUEST, _macB, rnd(), rnd() & 1, _any, &a2, &_ourIp)
              : which == 2 ? dhcpMsg(D_REQUEST, _macC, rnd(), false, a2, NULL, NULL)
              :              dhcpMsg((uint8_t)(1 + rnd() % 8), _macD, rnd(), rnd() & 1, _any, &a2, &_ourIp);
            memcpy(m, _msg, n);
            mutate(m, &n, (uint16_t)sizeof(m));
            nn_net_input(udpFrame(_macA, rnd() & 1 ? _any : a2, 68, rnd() & 1 ? _bcast : _ourIp, 67, m, n));
        }
        else
        {
            n = dnsQuery((uint16_t)rnd(), which == 4 ? 1 : (uint16_t)(rnd() % 300), false);
            memcpy(m, _q, n);
            mutate(m, &n, 64);
            nn_net_input(udpFrame(_macA, a2, (uint16_t)(1024 + rnd() % 60000), _ourIp, 53, m, n));
        }
        clearTx();
        if(rnd() % 50 == 0) { nn_os_testAdvance(rnd() % 20000); nn_timer_run(); }
    }
    /* Replies to mutated addresses may sit parked on ARP requests: let those time out. */
    nn_arpFlush(NULL);
    nn_bufGetStats(&bs);
    CHECK_EQ(bs.free, bs.numBufs);
}

static void testStop(void)
{
    nn_bufStats_t bs;
    CHECK_EQ(nn_dhcpdStop(&_server), NN_OK);
    CHECK_EQ(nn_dhcpdStop(&_server), NN_ERR_INVAL);
    CHECK(nn_dhcpdFirst() == NULL);
    CHECK_EQ(nn_dnsdStop(&_dns), NN_OK);
    send(D_DISCOVER, _macA, 0x7001, true, _any, NULL, NULL);          /* nobody listens: no reply */
    CHECK_EQ(_nTx, 0);
    CHECK_EQ(nn_dhcpdStart(&_server, &_if, nn_ip4(192, 168, 4, 2), 3, 0), NN_OK);
    CHECK_EQ(_server.leaseS, NN_CFG_DHCPD_LEASE_S);
    CHECK_EQ(nn_dhcpdStop(&_server), NN_OK);
    nn_bufGetStats(&bs);
    CHECK_EQ(bs.free, bs.numBufs);
}

int main(void)
{
    nn_os_testFreeze(true);                             /* timers move only by nn_os_testAdvance */
    nn_os_testAdvance(1000);
    CHECK_EQ(nn_init(), NN_OK);
    memset(&_dev, 0, sizeof(_dev));
    _dev.name = "ap0"; _dev.type = NN_DEV_ETHERNET; _dev.flags = NN_DEVF_BROADCAST | NN_DEVF_UP | NN_DEVF_LINK;
    _dev.hwlen = 6; nn_macCopy(_dev.hwaddr, _ourMac); _dev.mtu = 1500; _dev.pOps = &_ops;
    CHECK_EQ(nn_netdevRegister(&_dev), NN_OK);
    memcpy(&_otherDev, &_dev, sizeof(_dev));
    _otherDev.name = "wl0";
    _otherDev.hwaddr[5] = 0x02;
    CHECK_EQ(nn_netdevRegister(&_otherDev), NN_OK);
    CHECK_EQ(nn_ifaceAdd(&_dev, &_if, _ourIp, _mask, _any), NN_OK);
    CHECK_EQ(nn_ifaceAdd(&_otherDev, &_otherIf, nn_ip4(10, 0, 0, 1), _mask, _any), NN_OK);

    nn_lock();
    testStart();
    testExchanges();
    testExpiry();
    testMalformed();
    testDns();
    testMutations();
    testStop();
    nn_unlock();
    test_finish("test_dhcpd");
    return 0;
}
