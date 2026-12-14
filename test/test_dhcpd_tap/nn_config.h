#ifndef NN_CONFIG_INCLUDED
#define NN_CONFIG_INCLUDED
/* nornNET configuration of test_dhcpd_tap: the DHCP server and the catch-all DNS on the TAP. */

#define NN_CFG_NUM_BUFS     8u
#define NN_CFG_RX_QUEUE     4u
#define NN_CFG_TASK_PRIO    3u
#define NN_CFG_TASK_STACK   1u
#define NN_CFG_DHCPD        1
#define NN_CFG_DHCPD_LEASES 2u
#define NN_CFG_DNSD         1

#endif  /* NN_CONFIG_INCLUDED */
