#ifndef NN_CMD_INCLUDED
#define NN_CMD_INCLUDED
/**
 * @file nn_cmd.h
 * @brief The `net` command of nornNET for the nosh shell (nornSHELL).
 *
 * Registered by the application with `nosh_add(&nn_cmd_net)`; linked in only then.
 * nornnet.mk compiles cmd/nn_cmd_net.c only when nosh.mk is among the application's
 * MODULES, so an application without the shell never sees this file, and the stack
 * itself is the same with or without it.
 *
 *     net                           devices, addresses, DHCP state, DNS server, buffers
 *     net stats                     the counters of ip, tcp, udp, icmp, arp and dns
 *     net sockets                   the open TCP and UDP sockets
 *     net arp [flush]               the ARP table; flush empties it
 *     net dhcp renew|release|start  the DHCP client of the first interface (the one the
 *                                   application started): confirm the lease now, give it
 *                                   up (the address is cleared), or start it again
 *     net addr <ip> <mask> [gw]     a static address on the first interface; a DHCP
 *                                   client on it is released first
 *     net dns [<server>]            the resolver's server; with an address, set it
 *     net resolve <name>            look a name up
 *     net ping <host> [count]       ICMP echo; the host may be a name
 *
 * What is set here lasts until the next reset. Persisting an address or a server is the
 * application's business (nornStore's `config`, say); the command does not know where
 * the configuration lives.
 *
 * Options (nn_config.h): NN_CFG_CMD_SOCKETS (8) sockets listed per protocol,
 * NN_CFG_CMD_PING_COUNT (3) and NN_CFG_CMD_PING_MS (1000), NN_CFG_CMD_DNS_MS (3000), and
 * NN_CFG_CMD_DNS (1): with 0 the command leaves the resolver out (`dns`, `resolve` and a
 * host name for `ping` go; an application that never resolves names saves its code).
 *
 * `net ping` uses the stack's one echo reply handler (nn_icmpOnEchoReply) while it runs
 * and leaves it unset afterwards; an application that pings itself should not do so at
 * the same time.
 */

#include "nosh.h"
#include "nn_types.h"

extern nosh_cmd_t nn_cmd_net;

#endif  /* NN_CMD_INCLUDED */
