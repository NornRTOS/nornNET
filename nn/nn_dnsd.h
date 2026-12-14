#ifndef NN_DNSD_INCLUDED
#define NN_DNSD_INCLUDED
/**
 * @file nn_dnsd.h
 * A DNS responder that answers every A query with one address: the catch-all of a
 * configuration portal, so that the station's first web request, whatever the name,
 * reaches the board, and its connectivity probe finds the portal. Other query types get
 * an empty answer (NOERROR, no records) so the client falls back to A. Compiled with
 * NN_CFG_DNSD 1; without it nothing of this file is in the image.
 */

#include "nn_types.h"
#include "nn_cfg.h"
#include "nn_ip.h"
#include "nn_udp.h"

typedef struct nn_dnsdStats
{
    uint32_t rx, rxBad, answered, empty, txErrors;
} nn_dnsdStats_t;

typedef struct nn_dnsd
{
    nn_udp_t sock;
    nn_iface_t *pIf;
    nn_ip4_t answer;
    bool running;
    nn_dnsdStats_t stats;
} nn_dnsd_t;

/** Answer on port 53 through \a pIf with \a answer for every name. */
nn_err_t nn_dnsdStart(nn_dnsd_t *pD, nn_iface_t *pIf, nn_ip4_t answer);
nn_err_t nn_dnsdStop(nn_dnsd_t *pD);
void nn_dnsdGetStats(const nn_dnsd_t *pD, nn_dnsdStats_t *pStats);

#endif  /* NN_DNSD_INCLUDED */
