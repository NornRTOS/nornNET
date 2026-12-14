/**
 * @file nn_dnsd.c
 * Catch-all DNS responder, see nn_dnsd.h. The question is copied into the answer, the
 * record points back at it (0xC00C), TTL 0 so nothing is remembered once the portal is
 * gone.
 */

#include "nn_cfg.h"
#if NN_CFG_DNSD

#include <string.h>
#include "nn_dnsd.h"
#include "nn_net.h"
#include "nn_buf.h"

#define DNS_PORT        53u
#define HDR_LEN         12u
#define TYPE_A          1u
#define CLASS_IN        1u
#define MAX_QUERY       300u    /* a longer question is not a name lookup worth answering */

/** Length of the question (name, type, class) at the start of \a p, 0 if malformed. */
static uint16_t questionLen(const uint8_t *p, uint16_t len)
{
    uint16_t off = 0;
    while(off < len)
    {
        const uint8_t lab = p[off];
        if(lab == 0)
        {
            ++ off;
            return (uint16_t)(off + 4 <= len ? off + 4 : 0);
        }
        if((lab & 0xC0u) != 0  ||  off + 1u + lab >= len)
            return 0;                           /* compression in a question, or truncated */
        off = (uint16_t)(off + 1u + lab);
    }
    return 0;
}

static void onReadable(nn_udp_t *pSock, void *arg)
{
    nn_dnsd_t *pD = arg;
    nn_buf_t *pB;

    while((pB = nn_udp_dequeue(pSock)) != NULL)
    {
        const uint8_t *q = pB->pData;
        const nn_ip4_t from = nn_udpBufFrom(pB);
        const uint16_t fromPort = nn_udpBufPort(pB);
        uint16_t flags, qlen, qtype;
        nn_buf_t *pA;
        uint8_t *p;
        bool answer;

        ++ pD->stats.rx;
        if(pB->len < HDR_LEN  ||  pB->len > MAX_QUERY  ||  pB->pDev != pD->pIf->pDev)
            goto bad;
        flags = nn_get16(q + 2);
        if((flags & 0x8000u) != 0  ||  ((flags >> 11) & 0xFu) != 0  ||  nn_get16(q + 4) != 1)
            goto bad;                           /* a response, not a standard query, not one question */
        qlen = questionLen(q + HDR_LEN, (uint16_t)(pB->len - HDR_LEN));
        if(qlen == 0)
            goto bad;
        qtype = nn_get16(q + HDR_LEN + qlen - 4);
        answer = qtype == TYPE_A  &&  nn_get16(q + HDR_LEN + qlen - 2) == CLASS_IN;

        pA = nn_bufAlloc(NN_CFG_TX_HEADROOM);
        if(pA == NULL)
        {
            ++ pD->stats.txErrors;
            nn_bufFree(pB);
            continue;
        }
        p = nn_bufPut(pA, (uint16_t)(HDR_LEN + qlen + (answer ? 16u : 0u)));
        memcpy(p, q, HDR_LEN + qlen);           /* id, the question */
        nn_put16(p + 2, (uint16_t)(0x8180u | (flags & 0x0100u)));  /* QR, RD as asked, RA */
        nn_put16(p + 6, answer ? 1u : 0u);      /* ANCOUNT */
        nn_put16(p + 8, 0);
        nn_put16(p + 10, 0);
        if(answer)
        {
            p += HDR_LEN + qlen;
            nn_put16(p, 0xC00Cu);               /* the name: pointer to the question */
            nn_put16(p + 2, TYPE_A);
            nn_put16(p + 4, CLASS_IN);
            nn_put32(p + 6, 0);                 /* TTL */
            nn_put16(p + 10, 4);
            memcpy(p + 12, pD->answer.b, 4);
            ++ pD->stats.answered;
        }
        else
            ++ pD->stats.empty;
        if(nn_udp_sendBuf(pSock, pA, from, fromPort) != NN_OK)
            ++ pD->stats.txErrors;
        nn_bufFree(pB);
        continue;
bad:
        ++ pD->stats.rxBad;
        nn_bufFree(pB);
    }
}

nn_err_t nn_dnsdStart(nn_dnsd_t *pD, nn_iface_t *pIf, nn_ip4_t answer)
{
    nn_err_t rc;
    if(pD == NULL  ||  pIf == NULL  ||  nn_ip4IsAny(answer))
        return NN_ERR_INVAL;
    nn_lock();
    if(pD->running)
    {
        nn_unlock();
        return NN_ERR_EXIST;
    }
    memset(pD, 0, sizeof(*pD));
    pD->pIf = pIf;
    pD->answer = answer;
    rc = nn_udpOpen(&pD->sock);
    if(rc == NN_OK)
        rc = nn_udp_bind(&pD->sock, nn_ipAny(), DNS_PORT);
    if(rc != NN_OK)
    {
        nn_udpClose(&pD->sock);
        nn_unlock();
        return rc;
    }
    pD->sock.pIf = pIf;
    nn_udpOnReadable(&pD->sock, onReadable, pD);
    pD->running = true;
    nn_unlock();
    return NN_OK;
}

nn_err_t nn_dnsdStop(nn_dnsd_t *pD)
{
    if(pD == NULL  ||  !pD->running)
        return NN_ERR_INVAL;
    nn_lock();
    nn_udpClose(&pD->sock);
    pD->running = false;
    nn_unlock();
    return NN_OK;
}

void nn_dnsdGetStats(const nn_dnsd_t *pD, nn_dnsdStats_t *pStats)
{
    *pStats = pD->stats;
}

#else
typedef int nn_dnsd_unused_t;       /* without NN_CFG_DNSD the file is empty; ISO C wants a declaration */
#endif  /* NN_CFG_DNSD */
