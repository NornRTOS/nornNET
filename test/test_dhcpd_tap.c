/**
 * @file test_dhcpd_tap.c
 * The DHCP server and the catch-all DNS against the Linux kernel through the TAP
 * interface (tools/tap_setup.sh creates nn0 at 10.0.77.1/24; we are 10.0.77.2 and hand
 * out 10.0.77.100 and .101). The program serves for NN_DHCPD_TAP_SECS seconds (default 30)
 * and prints the leases every five; tools/dhcpd_tap_test.sh runs it together with
 * busybox's udhcpc on nn0 (root) and a DNS query with dig (no root). PASS when at least
 * one lease was bound and one query answered by the end; SKIP without the TAP.
 */

#define _POSIX_C_SOURCE 200809L
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "rtos.h"
#include "nn_net.h"
#include "nn_ip.h"
#include "nn_dhcpd.h"
#include "nn_dnsd.h"
#include "nn_drv_tap.h"
#include "nn_host.h"
#include "testutil.h"

#define TASK_TEST   2u

static nn_netdev_t _tap;
static nn_iface_t _if;
static nn_dhcpd_t _dhcpd;
static nn_dnsd_t _dnsd;
static uint8_t _stackTest[1];
static const uint8_t _mac[6] = { 0x02, 0x4E, 0x4E, 0x00, 0x00, 0x02 };
static const nn_ip4_t _us   = NN_IP4_INIT(10, 0, 77, 2);

static void testTask(void *arg)
{
    const char *envSecs = getenv("NN_DHCPD_TAP_SECS");
    unsigned secs = envSecs != NULL ? (unsigned)atoi(envSecs) : 30u, t;
    bool bound = false;
    nn_dhcpdStats_t ds;
    nn_dnsdStats_t ns;
    (void)arg;

    CHECK_EQ(nn_dhcpdStart(&_dhcpd, &_if, nn_ip4(10, 0, 77, 100), 2, 120), NN_OK);
    CHECK_EQ(nn_dnsdStart(&_dnsd, &_if, _us), NN_OK);
    printf("test_dhcpd_tap: serving 10.0.77.100-101 on nn0 for %u s, DNS answers 10.0.77.2\n", secs);
    fflush(stdout);
    for(t = 0; t < secs; t += 5)
    {
        uint8_t i;
        rtos_delay(RTOS_MS(5000));
        nn_lock();
        nn_dhcpdGetStats(&_dhcpd, &ds);
        nn_dnsdGetStats(&_dnsd, &ns);
        printf("test_dhcpd_tap: %lu discover %lu request %lu offer %lu ack %lu nak; dns %lu answered %lu empty\n",
               (unsigned long)ds.discovers, (unsigned long)ds.requests, (unsigned long)ds.offers,
               (unsigned long)ds.acks, (unsigned long)ds.naks, (unsigned long)ns.answered, (unsigned long)ns.empty);
        for(i = 0; i < 2; ++i)
        {
            nn_dhcpdLease_t l;
            uint32_t rem;
            char s[16];
            if(nn_dhcpdLease(&_dhcpd, i, &l, &rem)  &&  l.state != NN_DHCPD_FREE)
            {
                printf("test_dhcpd_tap:   %s %02x:%02x:%02x:%02x:%02x:%02x %s %lu s\n", nn_ip4ToStr(s, nn_dhcpdAddr(&_dhcpd, i)),
                       l.mac[0], l.mac[1], l.mac[2], l.mac[3], l.mac[4], l.mac[5],
                       l.state == NN_DHCPD_BOUND ? "bound" : l.state == NN_DHCPD_OFFERED ? "offered" : "declined", (unsigned long)rem);
                if(l.state == NN_DHCPD_BOUND)
                    bound = true;
            }
        }
        nn_unlock();
        fflush(stdout);
    }
    CHECK(bound);
    CHECK(ns.answered >= 1);
    CHECK_EQ(ds.rxBad, 0);
    CHECK_EQ(nn_dhcpdStop(&_dhcpd), NN_OK);
    CHECK_EQ(nn_dnsdStop(&_dnsd), NN_OK);
    test_finish("test_dhcpd_tap");
}

int main(void)
{
    const char *ifName = getenv("NN_TAP");

    if(ifName == NULL)
        ifName = "nn0";
    rtos_init();
    CHECK_EQ(nn_init(), NN_OK);
    if(nn_drv_tapRegister(&_tap, ifName, _mac) != NN_OK)
    {
        printf("test_dhcpd_tap: cannot open TAP %s (run sudo tools/tap_setup.sh)\n", ifName);
        printf("RESULT test_dhcpd_tap SKIP\n");
        return 0;
    }
    nn_host_watchFd(nn_drv_tapFd(&_tap), &_tap, nn_drv_tapPollIsr);
    CHECK_EQ(nn_ifaceAdd(&_tap, &_if, _us, nn_ip4(255, 255, 255, 0), nn_ipAny()), NN_OK);
    rtos_createTask(TASK_TEST, testTask, NULL, _stackTest, sizeof(_stackTest));
    rtos_start();
    return 0;
}
