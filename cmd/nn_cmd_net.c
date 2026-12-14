/**
 * @file nn_cmd_net.c
 * `net` for nosh: the stack on the console. Everything goes through the public API of
 * nornNET; the lists the net task changes (sockets, ARP) are copied under the stack lock
 * into a small static snapshot and printed after the lock is released, so that a slow
 * console never holds the stack. The static data here (the snapshot, the ping state)
 * exists only when the command is linked.
 */

#include "nn_cmd.h"
#include "nn_net.h"
#include "nn_ip.h"
#include "nn_arp.h"
#include "nn_icmp.h"
#include "nn_tcp.h"
#include "nn_udp.h"
#include "nn_dhcp.h"
#include "nn_dns.h"
#if NN_CFG_DHCPD
#include "nn_dhcpd.h"
#endif
#include "nn_buf.h"
#include "nn_os.h"

/** Sockets `net sockets` lists at most, per protocol. */
#ifndef NN_CFG_CMD_SOCKETS
#define NN_CFG_CMD_SOCKETS      8u
#endif
/** Echo requests `net ping` sends when no count is given, and how long it waits for each. */
#ifndef NN_CFG_CMD_PING_COUNT
#define NN_CFG_CMD_PING_COUNT   3u
#endif
#ifndef NN_CFG_CMD_PING_MS
#define NN_CFG_CMD_PING_MS      1000ul
#endif
/** `net dns`, `net resolve` and a host name for `net ping` (0: the resolver is not linked
    by the command; `net ping` takes a dotted address). */
#ifndef NN_CFG_CMD_DNS
#define NN_CFG_CMD_DNS          1
#endif
/** How long `net resolve` and `net ping <name>` wait for the resolver. */
#ifndef NN_CFG_CMD_DNS_MS
#define NN_CFG_CMD_DNS_MS       3000ul
#endif

#define PING_ID                 0x6E63u     /* 'nc' */
#define PING_PAYLOAD            32u

/** The DHCP client last seen on the interface: nn_dhcpStop() unhooks it from the
    interface, and `net dhcp start` needs it back. */
static nn_dhcp_t *_pDhcp = NULL;

typedef struct sockInfo
{
    uint8_t state;              /**< TCP state; for UDP 0xFF. */
    nn_ip4_t localAddr, remoteAddr;
    uint16_t localPort, remotePort;
    uint32_t rx, tx, third;     /**< TCP: bytes and retransmissions; UDP: datagrams rx, tx, dropped. */
} sockInfo_t;
static sockInfo_t _socks[NN_CFG_CMD_SOCKETS];

static struct
{
    nn_os_taskId_t task;
    uint16_t seq;
    volatile bool got;
    nn_ms_t sentAt, rtt;
} _ping;


/* ---- output helpers ------------------------------------------------------------------ */

static void putIp(nn_ip4_t a)
{
    char s[16];
    nosh_puts(nn_ip4ToStr(s, a));
}

static void putIpPort(nn_ip4_t a, uint16_t port)
{
    putIp(a);
    nosh_putc(':');
    nosh_putU32(port);
}

static void putMac(const uint8_t *mac)
{
    uint8_t i;
    for(i = 0; i < NN_ETH_ALEN; ++i)
    {
        if(i > 0) nosh_putc(':');
        nosh_putHex8(mac[i]);
    }
}

static void putCount(const char *pLabelP, uint32_t n)
{
    nosh_putc(' ');
    nosh_putsP(pLabelP);
    nosh_putc(' ');
    nosh_putU32(n);
}

static void putErrName(nn_err_t err)
{
    switch(err)
    {
    case NN_OK:                 nosh_putsP(NOSH_STR("ok")); break;
    case NN_ERR_NOMEM:          nosh_putsP(NOSH_STR("no buffer")); break;
    case NN_ERR_INVAL:          nosh_putsP(NOSH_STR("invalid")); break;
    case NN_ERR_FULL:           nosh_putsP(NOSH_STR("full")); break;
    case NN_ERR_NODEV:          nosh_putsP(NOSH_STR("no route")); break;
    case NN_ERR_TIMEOUT:        nosh_putsP(NOSH_STR("timeout")); break;
    case NN_ERR_UNSUPPORTED:    nosh_putsP(NOSH_STR("unsupported")); break;
    case NN_ERR_DOWN:           nosh_putsP(NOSH_STR("down")); break;
    case NN_ERR_IO:             nosh_putsP(NOSH_STR("i/o")); break;
    case NN_ERR_EXIST:          nosh_putsP(NOSH_STR("exists")); break;
    case NN_ERR_PENDING:        nosh_putsP(NOSH_STR("pending")); break;
    case NN_ERR_RESET:          nosh_putsP(NOSH_STR("reset")); break;
    case NN_ERR_REFUSED:        nosh_putsP(NOSH_STR("refused")); break;
    case NN_ERR_CLOSED:         nosh_putsP(NOSH_STR("closed")); break;
    default:                    nosh_putsP(NOSH_STR("error ")); nosh_putI32(err); break;
    }
}

static void putErr(const char *pWhatP, nn_err_t err)
{
    nosh_putsP(NOSH_STR("net: "));
    nosh_putsP(pWhatP);
    nosh_putsP(NOSH_STR(" failed: "));
    putErrName(err);
    nosh_putEol();
}

static void putDhcpState(uint8_t state)
{
    switch(state)
    {
    case NN_DHCP_INIT:          nosh_putsP(NOSH_STR("init")); break;
    case NN_DHCP_SELECTING:     nosh_putsP(NOSH_STR("selecting")); break;
    case NN_DHCP_REQUESTING:    nosh_putsP(NOSH_STR("requesting")); break;
    case NN_DHCP_BOUND:         nosh_putsP(NOSH_STR("bound")); break;
    case NN_DHCP_RENEWING:      nosh_putsP(NOSH_STR("renewing")); break;
    case NN_DHCP_REBINDING:     nosh_putsP(NOSH_STR("rebinding")); break;
    default:                    nosh_putU32(state); break;
    }
}

/** The interface the subcommands act on: the first one that is not on the loopback
    device, else the first one at all. Remembers its DHCP client. */
static nn_iface_t *theIface(void)
{
    nn_iface_t *pIf = nn_ifaceFirst(), *pFirst = pIf;
    while(pIf != NULL  &&  pIf->pDev != NULL  &&  pIf->pDev->type == NN_DEV_LOOPBACK)
        pIf = pIf->pNextAll;
    if(pIf == NULL)
        pIf = pFirst;
    if(pIf != NULL  &&  pIf->pDhcp != NULL)
        _pDhcp = pIf->pDhcp;
    return pIf;
}


/* ---- net ----------------------------------------------------------------------------- */

static void putIface(const nn_iface_t *pIf)
{
    nosh_putsP(NOSH_STR("  addr "));
    putIp(pIf->addr);
    nosh_putsP(NOSH_STR(" mask "));
    putIp(pIf->mask);
    if(!nn_ip4IsAny(pIf->gw))
    {
        nosh_putsP(NOSH_STR(" gw "));
        putIp(pIf->gw);
    }
    if(pIf->pDhcp != NULL)
    {
        const nn_dhcp_t *pD = pIf->pDhcp;
        nosh_putsP(NOSH_STR("  dhcp "));
        putDhcpState(pD->state);
        if(nn_dhcpIsBound(pD))
        {
            nosh_putsP(NOSH_STR(" from "));
            putIp(pD->server);
            nosh_putsP(NOSH_STR(", lease "));
            nosh_putU32(pD->leaseS);
            nosh_putsP(NOSH_STR(" s, "));
            nosh_putU32((nn_os_now() - pD->boundAt) / 1000u);
            nosh_putsP(NOSH_STR(" s ago"));
        }
    }
    nosh_putEol();
}

static void cmdStatus(void)
{
    const nn_netdev_t *pDev;
    nn_bufStats_t bufs;

    for(pDev = nn_netdevFirst(); pDev != NULL; pDev = pDev->pNext)
    {
        const nn_iface_t *pIf;
        nosh_putPad(pDev->name, 8);
        switch(pDev->type)
        {
        case NN_DEV_LOOPBACK:   nosh_putsP(NOSH_STR(" loopback")); break;
        case NN_DEV_ETHERNET:   nosh_putsP(NOSH_STR(" ethernet")); break;
        case NN_DEV_SLIP:       nosh_putsP(NOSH_STR(" slip")); break;
        default:                nosh_putsP(NOSH_STR(" type ")); nosh_putU32(pDev->type); break;
        }
        nosh_putsP((pDev->flags & NN_DEVF_UP) ? NOSH_STR(" up") : NOSH_STR(" down"));
        if(pDev->type != NN_DEV_LOOPBACK)
            nosh_putsP((pDev->flags & NN_DEVF_LINK) ? NOSH_STR(" link") : NOSH_STR(" no-link"));
        nosh_putsP(NOSH_STR(" mtu "));
        nosh_putU32(pDev->mtu);
        if(pDev->hwlen == NN_ETH_ALEN)
        {
            nosh_putsP(NOSH_STR(" mac "));
            putMac(pDev->hwaddr);
        }
#if NN_CFG_STATS
        putCount(NOSH_STR("rx"), pDev->stats.rxFrames);
        putCount(NOSH_STR("tx"), pDev->stats.txFrames);
        if(pDev->stats.rxDropped != 0  ||  pDev->stats.txErrors != 0)
        {
            putCount(NOSH_STR("dropped"), pDev->stats.rxDropped);
            putCount(NOSH_STR("txerr"), pDev->stats.txErrors);
        }
#endif
        nosh_putEol();
        for(pIf = pDev->pIfaces; pIf != NULL; pIf = pIf->pNext)
            putIface(pIf);
    }
    if(nn_netdevFirst() == NULL)
    {
        nosh_putsP(NOSH_STR("no devices"));
        nosh_putEol();
    }

#if NN_CFG_CMD_DNS
    nosh_putsP(NOSH_STR("dns      "));
    if(nn_ip4IsAny(nn_dnsGetServer()))
        nosh_putsP(NOSH_STR("no server"));
    else
        putIp(nn_dnsGetServer());
    nosh_putsP(NOSH_STR("  buffers "));
#else
    nosh_putsP(NOSH_STR("buffers "));
#endif
    nn_bufGetStats(&bufs);
    nosh_putU32(bufs.free);
    nosh_putc('/');
    nosh_putU32(bufs.numBufs);
    nosh_putsP(NOSH_STR(" free (min "));
    nosh_putU32(bufs.minFree);
    nosh_putsP(NOSH_STR(", "));
    nosh_putU32(bufs.allocFailed);
    nosh_putsP(NOSH_STR(" failed)"));
    nosh_putEol();
}


/* ---- net stats ----------------------------------------------------------------------- */

static void cmdStats(void)
{
    nn_ipStats_t ip;
    nn_tcpStats_t tcp;
    nn_udpStats_t udp;
    nn_icmpStats_t icmp;
    nn_arpStats_t arp;
#if NN_CFG_CMD_DNS
    nn_dnsStats_t dns;
#endif

    nn_lock();
    nn_ipGetStats(&ip);
    nn_tcpGetStats(&tcp);
    nn_udpGetStats(&udp);
    nn_icmpGetStats(&icmp);
    nn_arpGetStats(&arp);
#if NN_CFG_CMD_DNS
    nn_dnsGetStats(&dns);
#endif
    nn_unlock();

    nosh_putsP(NOSH_STR("ip   rx"));
    nosh_putc(' '); nosh_putU32(ip.rx);
    putCount(NOSH_STR("delivered"), ip.rxDelivered);
    putCount(NOSH_STR("badhdr"), ip.rxBadHeader);
    putCount(NOSH_STR("badsum"), ip.rxBadChecksum);
    putCount(NOSH_STR("frag"), ip.rxFragments);
    putCount(NOSH_STR("notours"), ip.rxNotForUs);
    putCount(NOSH_STR("noproto"), ip.rxNoProto);
    nosh_putsP(NOSH_STR(" | tx"));
    nosh_putc(' '); nosh_putU32(ip.tx);
    putCount(NOSH_STR("noroute"), ip.txNoRoute);
    putCount(NOSH_STR("err"), ip.txErrors + ip.txNoHeadroom);
    nosh_putEol();

    nosh_putsP(NOSH_STR("tcp  rx"));
    nosh_putc(' '); nosh_putU32(tcp.rx);
    putCount(NOSH_STR("bad"), tcp.rxBad + tcp.rxBadChecksum);
    putCount(NOSH_STR("nosock"), tcp.rxNoSocket);
    putCount(NOSH_STR("rst"), tcp.rxResets);
    putCount(NOSH_STR("ooo"), tcp.rxOoo);
    putCount(NOSH_STR("dup"), tcp.rxDup);
    nosh_putsP(NOSH_STR(" | tx"));
    nosh_putc(' '); nosh_putU32(tcp.tx);
    putCount(NOSH_STR("nobuf"), tcp.txNoBuf);
    putCount(NOSH_STR("rst"), tcp.txResets);
    putCount(NOSH_STR("rexmit"), tcp.rexmits);
    putCount(NOSH_STR("fast"), tcp.fastRexmits);
    putCount(NOSH_STR("timeouts"), tcp.timeouts);
    nosh_putsP(NOSH_STR(" | opens "));
    nosh_putU32(tcp.activeOpens); nosh_putc('/'); nosh_putU32(tcp.passiveOpens);
    putCount(NOSH_STR("established"), tcp.established);
    nosh_putEol();

    nosh_putsP(NOSH_STR("udp  rx"));
    nosh_putc(' '); nosh_putU32(udp.rx);
    putCount(NOSH_STR("bad"), udp.rxBad + udp.rxBadChecksum);
    putCount(NOSH_STR("nosock"), udp.rxNoSocket);
    putCount(NOSH_STR("qfull"), udp.rxQueueFull);
    nosh_putsP(NOSH_STR(" | tx"));
    nosh_putc(' '); nosh_putU32(udp.tx);
    putCount(NOSH_STR("err"), udp.txErrors);
    nosh_putEol();

    nosh_putsP(NOSH_STR("icmp rx"));
    nosh_putc(' '); nosh_putU32(icmp.rx);
    putCount(NOSH_STR("echo-req"), icmp.rxEchoRequests);
    putCount(NOSH_STR("echo-rep"), icmp.rxEchoReplies);
    putCount(NOSH_STR("errors"), icmp.rxErrors);
    putCount(NOSH_STR("bad"), icmp.rxBad);
    nosh_putsP(NOSH_STR(" | tx echo-rep"));
    nosh_putc(' '); nosh_putU32(icmp.txEchoReplies);
    putCount(NOSH_STR("echo-req"), icmp.txEchoRequests);
    nosh_putEol();

    nosh_putsP(NOSH_STR("arp  rx req"));
    nosh_putc(' '); nosh_putU32(arp.rxRequests);
    putCount(NOSH_STR("rep"), arp.rxReplies);
    putCount(NOSH_STR("bad"), arp.rxBad);
    nosh_putsP(NOSH_STR(" | tx req"));
    nosh_putc(' '); nosh_putU32(arp.txRequests);
    putCount(NOSH_STR("rep"), arp.txReplies);
    nosh_putsP(NOSH_STR(" |"));
    putCount(NOSH_STR("resolved"), arp.resolved);
    putCount(NOSH_STR("timeouts"), arp.timeouts);
    nosh_putEol();

#if NN_CFG_CMD_DNS
    nosh_putsP(NOSH_STR("dns  queries"));
    nosh_putc(' '); nosh_putU32(dns.queries);
    putCount(NOSH_STR("retries"), dns.retries);
    putCount(NOSH_STR("answers"), dns.answers);
    putCount(NOSH_STR("negative"), dns.negative);
    putCount(NOSH_STR("timeouts"), dns.timeouts);
    putCount(NOSH_STR("cached"), dns.cacheHits);
    nosh_putEol();
#endif
}


/* ---- net sockets --------------------------------------------------------------------- */

static void cmdSockets(void)
{
    const nn_tcp_t *pT;
    const nn_udp_t *pU;
    uint8_t n = 0, i, more = 0;

    nn_lock();
    for(pT = nn_tcpFirst(); pT != NULL; pT = pT->pNext)
    {
        if(n == NN_CFG_CMD_SOCKETS) { ++ more; continue; }
        _socks[n].state = pT->state;
        _socks[n].localAddr = pT->localAddr;   _socks[n].localPort = pT->localPort;
        _socks[n].remoteAddr = pT->remoteAddr; _socks[n].remotePort = pT->remotePort;
        _socks[n].rx = pT->rxBytes; _socks[n].tx = pT->txBytes; _socks[n].third = pT->rexmitCount;
        ++ n;
    }
    nn_unlock();
    for(i = 0; i < n; ++i)
    {
        nosh_putsP(NOSH_STR("tcp  "));
        nosh_putPad(nn_tcpStateName(_socks[i].state), 12);
        putIpPort(_socks[i].localAddr, _socks[i].localPort);
        if(_socks[i].state != NN_TCP_LISTEN)
        {
            nosh_putsP(NOSH_STR(" <> "));
            putIpPort(_socks[i].remoteAddr, _socks[i].remotePort);
            putCount(NOSH_STR("rx"), _socks[i].rx);
            putCount(NOSH_STR("tx"), _socks[i].tx);
            if(_socks[i].third != 0)
                putCount(NOSH_STR("rexmit"), _socks[i].third);
        }
        nosh_putEol();
    }

    n = 0;
    nn_lock();
    for(pU = nn_udpFirst(); pU != NULL; pU = pU->pNext)
    {
        if(n == NN_CFG_CMD_SOCKETS) { ++ more; continue; }
        _socks[n].state = 0xFFu;
        _socks[n].localAddr = pU->localAddr;   _socks[n].localPort = pU->localPort;
        _socks[n].remoteAddr = pU->remoteAddr; _socks[n].remotePort = pU->remotePort;
        _socks[n].rx = pU->rxDatagrams; _socks[n].tx = pU->txDatagrams; _socks[n].third = pU->rxDropped;
        ++ n;
    }
    nn_unlock();
    for(i = 0; i < n; ++i)
    {
        nosh_putsP(NOSH_STR("udp  "));
        nosh_putPadP(NOSH_STR(""), 12);
        putIpPort(_socks[i].localAddr, _socks[i].localPort);
        if(_socks[i].remotePort != 0  ||  !nn_ip4IsAny(_socks[i].remoteAddr))
        {
            nosh_putsP(NOSH_STR(" <> "));
            putIpPort(_socks[i].remoteAddr, _socks[i].remotePort);
        }
        putCount(NOSH_STR("rx"), _socks[i].rx);
        putCount(NOSH_STR("tx"), _socks[i].tx);
        if(_socks[i].third != 0)
            putCount(NOSH_STR("dropped"), _socks[i].third);
        nosh_putEol();
    }
    if(more != 0)
    {
        nosh_putsP(NOSH_STR("(and "));
        nosh_putU32(more);
        nosh_putsP(NOSH_STR(" more)"));
        nosh_putEol();
    }
}


/* ---- net arp ------------------------------------------------------------------------- */

static void cmdArp(bool flush)
{
    nn_arpInfo_t e;
    uint8_t i, n = 0;

    if(flush)
    {
        nn_netdev_t *pDev;
        for(pDev = nn_netdevFirst(); pDev != NULL; pDev = pDev->pNext)
            nn_arpFlush(pDev);
        nosh_putsP(NOSH_STR("arp table flushed"));
        nosh_putEol();
        return;
    }
    for(i = 0; i < NN_CFG_ARP_ENTRIES; ++i)
    {
        bool have;
        nn_lock();
        have = nn_arpEntry(i, &e);
        nn_unlock();
        if(!have)
            continue;
        ++ n;
        {
            char s[16];
            nosh_putPad(nn_ip4ToStr(s, e.ip), 16);
        }
        if(e.resolved)
            putMac(e.mac);
        else
            nosh_putsP(NOSH_STR("(incomplete)     "));
        nosh_putc(' ');
        nosh_puts(e.devName);
        nosh_putsP(NOSH_STR(" expires in "));
        nosh_putU32(e.expiresInMs / 1000u);
        nosh_putsP(NOSH_STR(" s"));
        nosh_putEol();
    }
    if(n == 0)
    {
        nosh_putsP(NOSH_STR("arp table empty"));
        nosh_putEol();
    }
}


/* ---- net dhcp ------------------------------------------------------------------------ */

static void cmdDhcp(const char *pSub)
{
    nn_iface_t *pIf = theIface();
    nn_dhcp_t *pD = pIf != NULL ? pIf->pDhcp : NULL;
    nn_err_t err;

    if(pIf == NULL)
    {
        nosh_putsP(NOSH_STR("net: no interface"));
        nosh_putEol();
        return;
    }
    if(nosh_strEqP(pSub, NOSH_STR("start")))
    {
        if(pD != NULL  &&  pD->state != NN_DHCP_INIT)
        {
            nosh_putsP(NOSH_STR("dhcp already running ("));
            putDhcpState(pD->state);
            nosh_putsP(NOSH_STR("); `net dhcp renew` or `release` first"));
            nosh_putEol();
            return;
        }
        if(pD == NULL)
            pD = _pDhcp;
        if(pD == NULL)
        {
            nosh_putsP(NOSH_STR("no dhcp client: the application has not started one (nn_dhcpStart)"));
            nosh_putEol();
            return;
        }
        err = nn_dhcpStart(pD, pIf, pD->onChange, pD->cbArg);
        if(err != NN_OK) putErr(NOSH_STR("dhcp start"), err);
        else { nosh_putsP(NOSH_STR("dhcp started; `net` shows the outcome")); nosh_putEol(); }
        return;
    }
    if(!nosh_strEqP(pSub, NOSH_STR("renew"))  &&  !nosh_strEqP(pSub, NOSH_STR("release")))
    {
        nosh_putsP(NOSH_STR("usage: net dhcp renew|release|start"));
        nosh_putEol();
        return;
    }
    if(pD == NULL)
    {
        nosh_putsP(NOSH_STR("no dhcp client on "));
        nosh_puts(pIf->pDev->name);
        nosh_putEol();
        return;
    }
    if(nosh_strEqP(pSub, NOSH_STR("renew")))
    {
        err = nn_dhcpLinkUp(pD);
        if(err != NN_OK) putErr(NOSH_STR("dhcp renew"), err);
        else { nosh_putsP(NOSH_STR("dhcp renewing; `net` shows the outcome")); nosh_putEol(); }
    }
    else
    {
        err = nn_dhcpStop(pD);
        if(err != NN_OK) putErr(NOSH_STR("dhcp release"), err);
        else { nosh_putsP(NOSH_STR("dhcp released, address cleared; `net dhcp start` to get one again")); nosh_putEol(); }
    }
}


#if NN_CFG_DHCPD
/* ---- net dhcpd ----------------------------------------------------------------------- */

/** The running DHCP servers and their leases. */
static void cmdDhcpd(void)
{
    const nn_dhcpd_t *pD;
    char s[16];
    nn_lock();
    pD = nn_dhcpdFirst();
    if(pD == NULL)
    {
        nn_unlock();
        nosh_putsP(NOSH_STR("no dhcp server running"));
        nosh_putEol();
        return;
    }
    for(; pD != NULL; pD = pD->pNext)
    {
        nn_dhcpdStats_t st;
        uint8_t i;
        nn_dhcpdGetStats(pD, &st);
        nosh_putsP(NOSH_STR("dhcpd on "));
        nosh_puts(pD->pIf->pDev->name);
        nosh_putsP(NOSH_STR(": "));
        nosh_puts(nn_ip4ToStr(s, pD->first));
        nosh_putsP(NOSH_STR(" +"));
        nosh_putU32(pD->count);
        nosh_putsP(NOSH_STR(", lease "));
        nosh_putU32(pD->leaseS);
        nosh_putsP(NOSH_STR(" s; "));
        nosh_putU32(st.discovers); nosh_putsP(NOSH_STR(" discover "));
        nosh_putU32(st.requests); nosh_putsP(NOSH_STR(" request "));
        nosh_putU32(st.offers); nosh_putsP(NOSH_STR(" offer "));
        nosh_putU32(st.acks); nosh_putsP(NOSH_STR(" ack "));
        nosh_putU32(st.naks); nosh_putsP(NOSH_STR(" nak, "));
        nosh_putU32(st.poolFull); nosh_putsP(NOSH_STR(" refused, "));
        nosh_putU32(st.rxBad); nosh_putsP(NOSH_STR(" bad"));
        nosh_putEol();
        for(i = 0; i < pD->count; ++i)
        {
            nn_dhcpdLease_t l;
            uint32_t rem;
            if(!nn_dhcpdLease(pD, i, &l, &rem)  ||  l.state == NN_DHCPD_FREE)
                continue;
            nosh_putsP(NOSH_STR("  "));
            nosh_puts(nn_ip4ToStr(s, nn_dhcpdAddr(pD, i)));
            nosh_putc(' ');
            putMac(l.mac);
            nosh_putsP(l.state == NN_DHCPD_BOUND ? NOSH_STR(" bound ") : l.state == NN_DHCPD_OFFERED ? NOSH_STR(" offered ") : NOSH_STR(" declined "));
            nosh_putU32(rem);
            nosh_putsP(NOSH_STR(" s"));
            nosh_putEol();
        }
    }
    nn_unlock();
}
#endif  /* NN_CFG_DHCPD */


/* ---- net addr ------------------------------------------------------------------------ */

static void cmdAddr(uint8_t argc, const char *const argv[])
{
    nn_iface_t *pIf = theIface();
    nn_ip4_t addr, mask, gw = NN_IP4_INIT(0, 0, 0, 0);

    if(argc < 4  ||  !nn_ip4Parse(argv[2], &addr)  ||  !nn_ip4Parse(argv[3], &mask)
       ||  (argc > 4  &&  !nn_ip4Parse(argv[4], &gw)))
    {
        nosh_putsP(NOSH_STR("usage: net addr <ip> <mask> [gw]"));
        nosh_putEol();
        return;
    }
    if(pIf == NULL)
    {
        nosh_putsP(NOSH_STR("net: no interface"));
        nosh_putEol();
        return;
    }
    if(pIf->pDhcp != NULL)
    {
        (void)nn_dhcpStop(pIf->pDhcp);
        nosh_putsP(NOSH_STR("dhcp released"));
        nosh_putEol();
    }
    nn_lock();
    nn_ifaceSetAddr(pIf, addr, mask, gw);
    nn_unlock();
    nosh_puts(pIf->pDev->name);
    nosh_putEol();
    putIface(pIf);
}


/* ---- net dns, net resolve ------------------------------------------------------------ */

/** A host argument: a dotted address, or a name for the resolver when it is linked. */
static nn_err_t parseHost(const char *s, nn_ip4_t *pA)
{
#if NN_CFG_CMD_DNS
    return nn_dnsResolve(s, pA, NN_CFG_CMD_DNS_MS);
#else
    return nn_ip4Parse(s, pA) ? NN_OK : NN_ERR_INVAL;
#endif
}

#if NN_CFG_CMD_DNS
static void cmdDns(uint8_t argc, const char *const argv[])
{
    nn_ip4_t server;
    if(argc == 2)
    {
        nosh_putsP(NOSH_STR("dns server "));
        if(nn_ip4IsAny(nn_dnsGetServer())) nosh_putsP(NOSH_STR("not set"));
        else putIp(nn_dnsGetServer());
        nosh_putEol();
    }
    else if(argc == 3  &&  nn_ip4Parse(argv[2], &server))
    {
        nn_lock();
        nn_dnsSetServer(server);
        nn_unlock();
        nosh_putsP(NOSH_STR("dns server "));
        putIp(server);
        nosh_putEol();
    }
    else
    {
        nosh_putsP(NOSH_STR("usage: net dns [<server>]"));
        nosh_putEol();
    }
}

static void cmdResolve(const char *name)
{
    nn_ip4_t a;
    nn_err_t err = nn_dnsResolve(name, &a, NN_CFG_CMD_DNS_MS);
    if(err != NN_OK)
    {
        putErr(NOSH_STR("resolve"), err);
        return;
    }
    nosh_puts(name);
    nosh_putsP(NOSH_STR(" is "));
    putIp(a);
    nosh_putEol();
}
#endif  /* NN_CFG_CMD_DNS */


/* ---- net ping ------------------------------------------------------------------------ */

static void onEchoReply(nn_ip4_t from, uint16_t id, uint16_t seq, const uint8_t *p, uint16_t len, void *arg)
{
    (void)from; (void)p; (void)len; (void)arg;
    if(id == PING_ID  &&  seq == _ping.seq  &&  !_ping.got)
    {
        _ping.rtt = nn_os_now() - _ping.sentAt;
        _ping.got = true;
        nn_os_notify(_ping.task);
    }
}

static void cmdPing(uint8_t argc, const char *const argv[])
{
    nn_ip4_t dst;
    uint32_t count = NN_CFG_CMD_PING_COUNT, i, replies = 0;
    nn_err_t err;

    if(argc < 3  ||  (argc > 3  &&  (!nosh_parseU32(argv[3], &count)  ||  count == 0)))
    {
        nosh_putsP(NOSH_STR("usage: net ping <host> [count]"));
        nosh_putEol();
        return;
    }
    err = parseHost(argv[2], &dst);
    if(err != NN_OK)
    {
        putErr(NOSH_STR("resolve"), err);
        return;
    }
    _ping.task = nn_os_self();
    nn_lock();
    nn_icmpOnEchoReply(onEchoReply, NULL);
    nn_unlock();
    for(i = 0; i < count; ++i)
    {
        nn_ms_t left = NN_CFG_CMD_PING_MS;
        _ping.seq = (uint16_t)(i + 1u);
        _ping.got = false;
        _ping.sentAt = nn_os_now();
        nn_lock();
        err = nn_icmpEchoRequest(dst, PING_ID, _ping.seq, NULL, PING_PAYLOAD);
        nn_unlock();
        if(err != NN_OK)
        {
            putErr(NOSH_STR("ping"), err);
            break;
        }
        /* a late reply to an earlier request may wake us first: wait the rest */
        while(!_ping.got  &&  left > 0)
        {
            const nn_ms_t t0 = nn_os_now();
            (void)nn_os_notifyWait(left);
            if(_ping.got) break;
            left = (nn_os_now() - t0) >= left ? 0 : left - (nn_os_now() - t0);
        }
        if(_ping.got)
        {
            ++ replies;
            nosh_putsP(NOSH_STR("reply from "));
            putIp(dst);
            nosh_putsP(NOSH_STR(": seq "));
            nosh_putU32(_ping.seq);
            nosh_putsP(NOSH_STR(" time "));
            nosh_putU32(_ping.rtt);
            nosh_putsP(NOSH_STR(" ms"));
        }
        else
        {
            nosh_putsP(NOSH_STR("seq "));
            nosh_putU32(_ping.seq);
            nosh_putsP(NOSH_STR(": no reply"));
        }
        nosh_putEol();
    }
    nn_lock();
    nn_icmpOnEchoReply(NULL, NULL);
    nn_unlock();
    nosh_putU32(i);
    nosh_putsP(NOSH_STR(" sent, "));
    nosh_putU32(replies);
    nosh_putsP(NOSH_STR(" received"));
    nosh_putEol();
}


/* ---- dispatch ------------------------------------------------------------------------ */

static void cmdNet(uint8_t argc, const char *const argv[])
{
    if(argc == 1)
        cmdStatus();
    else if(nosh_strEqP(argv[1], NOSH_STR("stats"))  &&  argc == 2)
        cmdStats();
    else if(nosh_strEqP(argv[1], NOSH_STR("sockets"))  &&  argc == 2)
        cmdSockets();
    else if(nosh_strEqP(argv[1], NOSH_STR("arp"))  &&  argc == 2)
        cmdArp(false);
    else if(nosh_strEqP(argv[1], NOSH_STR("arp"))  &&  argc == 3  &&  nosh_strEqP(argv[2], NOSH_STR("flush")))
        cmdArp(true);
#if NN_CFG_DHCPD
    else if(nosh_strEqP(argv[1], NOSH_STR("dhcpd"))  &&  argc == 2)
        cmdDhcpd();
#endif
    else if(nosh_strEqP(argv[1], NOSH_STR("dhcp"))  &&  argc == 3)
        cmdDhcp(argv[2]);
    else if(nosh_strEqP(argv[1], NOSH_STR("addr")))
        cmdAddr(argc, argv);
#if NN_CFG_CMD_DNS
    else if(nosh_strEqP(argv[1], NOSH_STR("dns")))
        cmdDns(argc, argv);
    else if(nosh_strEqP(argv[1], NOSH_STR("resolve"))  &&  argc == 3)
        cmdResolve(argv[2]);
#endif
    else if(nosh_strEqP(argv[1], NOSH_STR("ping")))
        cmdPing(argc, argv);
    else
    {
#if NN_CFG_DHCPD
        nosh_putsP(NOSH_STR("usage: net [stats | sockets | arp [flush] | dhcp renew|release|start | dhcpd | "
                            "addr <ip> <mask> [gw] | dns [<server>] | resolve <name> | ping <host> [count]]"));
#else
        nosh_putsP(NOSH_STR("usage: net [stats | sockets | arp [flush] | dhcp renew|release|start | "
                            "addr <ip> <mask> [gw] | dns [<server>] | resolve <name> | ping <host> [count]]"));
#endif
        nosh_putEol();
    }
}

NOSH_CMD(nn_cmd_net, "net", "the stack: addresses, dhcp, arp, dns, ping, sockets, stats", cmdNet);
