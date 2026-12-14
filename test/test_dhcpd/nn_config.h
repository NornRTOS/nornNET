#ifndef NN_CONFIG_INCLUDED
#define NN_CONFIG_INCLUDED
/* nornNET configuration of test_dhcpd: the host tests' small pool, the DHCP server and
   the catch-all DNS compiled in, a pool of three addresses so that exhaustion is reached. */

#define NN_CFG_NUM_BUFS     6u
#define NN_CFG_RX_QUEUE     4u
#define NN_CFG_TASK_PRIO    3u
#define NN_CFG_TASK_STACK   1u
#define NN_CFG_DHCPD        1
#define NN_CFG_DHCPD_LEASES 3u
#define NN_CFG_DNSD         1

#endif  /* NN_CONFIG_INCLUDED */
