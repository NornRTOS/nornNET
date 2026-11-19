/**
 * @file test_cmd.c
 * The `net` command through nosh on the nornOS host port: a scripted transport types the
 * lines, the stack runs on the loopback device with simulated time, and the output is
 * checked. Covers the status listing, the counters, the socket list (a TCP listener, a
 * connected pair and a bound UDP socket), the ARP table and its flush, DHCP without a
 * client, a static address, the DNS server, resolve of a dotted address and of a name
 * with no route, ping over loopback with replies and the usage line.
 */

#include <string.h>
#include <stdlib.h>

#include "rtos.h"
#include "nosh.h"
#include "nn_cmd.h"
#include "nn_net.h"
#include "nn_ip.h"
#include "nn_tcp.h"
#include "nn_udp.h"
#include "nn_dns.h"
#include "nn_drv_loop.h"
#include "testutil.h"

#define TASK_SHELL  1u
#define TASK_SETUP  2u

static nn_netdev_t _lo;
static nn_iface_t _ifLo;
static nn_tcp_t _listen, _server, _client;
static nn_udp_t _udp;
static uint8_t _ringSR[256], _ringST[256], _ringCR[256], _ringCT[256];
static uint8_t _stackShell[1], _stackSetup[1];
static volatile bool _ready = false;
static uint32_t _idleLoops, _idleSinceSpent;

/* ---- the scripted console ----------------------------------------------------------- */

static const char _script[] =
    "net\r"
    "net stats\r"
    "net sockets\r"
    "net arp\r"
    "net arp flush\r"
    "net dhcp renew\r"
    "net dhcp start\r"
    "net dhcp bogus\r"
    "net dns\r"
    "net dns 10.0.0.53\r"
    "net dns\r"
    "net resolve 10.1.2.3\r"
    "net resolve nosuch.example\r"
    "net ping 127.0.0.1 2\r"
    "net ping\r"
    "net addr 10.9.9.2 255.255.255.0 10.9.9.1\r"
    "net\r"
    "net addr 1.2.3\r"
    "net bogus\r";
static size_t _scriptPos = 0;
static bool _spent = false;
static char _out[16384];
static size_t _outLen = 0;

static size_t ioRead(void *buf, size_t n)
{
    (void)n;
    if(!_ready) return 0;                                   /* sockets first */
    if(_scriptPos >= sizeof(_script) - 1u) { _spent = true; return 0; }
    *(char *)buf = _script[_scriptPos++];
    return 1;
}
static void ioWrite(const void *buf, size_t n)
{
    if(_outLen + n < sizeof _out)
    {
        memcpy(&_out[_outLen], buf, n);
        _outLen += n;
        _out[_outLen] = '\0';
    }
}
static const nosh_io_t _io = { ioRead, ioWrite };

static unsigned countOf(const char *needle)
{
    unsigned n = 0;
    const char *p = _out;
    while((p = strstr(p, needle)) != NULL) { ++ n; p += strlen(needle); }
    return n;
}

/* ---- the sockets the listing should show -------------------------------------------- */

static void setupTask(void *arg)
{
    (void)arg;
    CHECK_EQ(nn_tcpOpen(&_listen, NULL, 0, NULL, 0), NN_OK);
    CHECK_EQ(nn_tcpBind(&_listen, nn_ip4(0, 0, 0, 0), 7000), NN_OK);
    CHECK_EQ(nn_tcpListen(&_listen), NN_OK);
    CHECK_EQ(nn_tcpOpen(&_server, _ringSR, sizeof _ringSR, _ringST, sizeof _ringST), NN_OK);
    CHECK_EQ(nn_tcpAccept(&_listen, &_server, 0), NN_ERR_PENDING);     /* offered, accepted by the net task */
    CHECK_EQ(nn_tcpOpen(&_client, _ringCR, sizeof _ringCR, _ringCT, sizeof _ringCT), NN_OK);
    CHECK_EQ(nn_tcpConnect(&_client, nn_ip4(127, 0, 0, 1), 7000, 1000), NN_OK);
    CHECK_EQ(nn_tcpSend(&_client, "hello", 5, 1000), 5);
    {
        char buf[8];
        CHECK_EQ(nn_tcpRecv(&_server, buf, sizeof buf, 1000), 5);
    }
    CHECK_EQ(nn_udpOpen(&_udp), NN_OK);
    CHECK_EQ(nn_udpBind(&_udp, nn_ip4(0, 0, 0, 0), 5353), NN_OK);
    _ready = true;
    for(;;)
        rtos_delay(1000);
}

/* ---- checks ------------------------------------------------------------------------- */

static void checkOutput(void)
{
    /* net: the loopback device, its address, no dns, the pool */
    CHECK(strstr(_out, "lo       loopback up mtu 1500 rx ") != NULL);
    CHECK(strstr(_out, "  addr 127.0.0.1 mask 255.0.0.0\r\n") != NULL);
    CHECK(strstr(_out, "dns      no server  buffers ") != NULL);
    CHECK(strstr(_out, " free (min ") != NULL);

    /* stats: six lines, the handshake and the hello counted */
    CHECK(strstr(_out, "ip   rx ") != NULL);
    CHECK(strstr(_out, "tcp  rx ") != NULL);
    CHECK(strstr(_out, " opens 1/1 established 2\r\n") != NULL);
    CHECK(strstr(_out, "udp  rx ") != NULL);
    CHECK(strstr(_out, "icmp rx ") != NULL);
    CHECK(strstr(_out, "arp  rx req ") != NULL);
    CHECK(strstr(_out, "dns  queries ") != NULL);

    /* sockets: the listener, both ends, the udp socket */
    CHECK(strstr(_out, "tcp  LISTEN      0.0.0.0:7000\r\n") != NULL);
    CHECK(strstr(_out, "tcp  ESTABLISHED 127.0.0.1:7000 <> 127.0.0.1:") != NULL);
    CHECK(strstr(_out, " <> 127.0.0.1:7000 rx 0 tx 5\r\n") != NULL);
    CHECK(strstr(_out, "udp              0.0.0.0:5353 rx 0 tx 0\r\n") != NULL);

    /* arp: loopback never resolves, so empty before and after the flush */
    CHECK(countOf("arp table empty\r\n") == 1);
    CHECK(countOf("arp table flushed\r\n") == 1);

    /* dhcp: no client on loopback */
    CHECK(countOf("no dhcp client on lo\r\n") == 1);
    CHECK(countOf("no dhcp client: the application has not started one (nn_dhcpStart)\r\n") == 1);
    CHECK(countOf("usage: net dhcp renew|release|start\r\n") == 1);

    /* dns server: unset, set, shown */
    CHECK(countOf("dns server not set\r\n") == 1);
    CHECK(countOf("dns server 10.0.0.53\r\n") == 2);

    /* resolve: a dotted address needs no server; a name has no route to 10.0.0.53 */
    CHECK(strstr(_out, "10.1.2.3 is 10.1.2.3\r\n") != NULL);
    CHECK(strstr(_out, "net: resolve failed: ") != NULL);

    /* ping over loopback: two replies */
    CHECK(strstr(_out, "reply from 127.0.0.1: seq 1 time ") != NULL);
    CHECK(strstr(_out, "reply from 127.0.0.1: seq 2 time ") != NULL);
    CHECK(strstr(_out, "2 sent, 2 received\r\n") != NULL);
    CHECK(countOf("usage: net ping <host> [count]\r\n") == 1);

    /* a static address on the (only) interface */
    CHECK(strstr(_out, "lo\r\n  addr 10.9.9.2 mask 255.255.255.0 gw 10.9.9.1\r\n") != NULL);
    CHECK(strstr(_out, "lo       loopback up mtu 1500 rx ") != NULL);
    CHECK(countOf("  addr 10.9.9.2 mask 255.255.255.0 gw 10.9.9.1\r\n") == 2);
    CHECK(countOf("usage: net addr <ip> <mask> [gw]\r\n") == 1);

    CHECK(countOf("usage: net [stats | sockets | arp [flush] | dhcp renew|release|start | ") == 1);
}

/* ---- hooks and main ------------------------------------------------------------------ */

void test_idleHook(void)
{
    if(_spent  &&  ++_idleSinceSpent > 50)
    {
        checkOutput();
        if(test_failures != 0  ||  getenv("NOSH_TEST_SHOW") != NULL)
            printf("---- shell output ----\n%s\n----------------------\n", _out);
        test_finish("test_cmd");
    }
    if(++_idleLoops > 2000000ul)
    {
        printf("FAIL: runaway\n---- shell output ----\n%s\n", _out);
        exit(1);
    }
    rtos_host_tick();
}

int main(void)
{
    rtos_init();
    CHECK_EQ(nn_init(), NN_OK);
    CHECK_EQ(nn_drv_loopRegister(&_lo), NN_OK);
    CHECK_EQ(nn_ifaceAdd(&_lo, &_ifLo, nn_ip4(127, 0, 0, 1), nn_ip4(255, 0, 0, 0), nn_ip4(0, 0, 0, 0)), NN_OK);
    CHECK_EQ(nosh_enable(&_io, TASK_SHELL, _stackShell, sizeof _stackShell), NOSH_OK);
    nosh_add(&nn_cmd_net);
    rtos_createTask(TASK_SETUP, setupTask, NULL, _stackSetup, sizeof _stackSetup);
    rtos_start();
    return 0;
}
