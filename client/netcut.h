// Test switches: libjuice is built with sendto and recvfrom renamed to pp_sendto and
// pp_recvfrom, so the client can lose packets on purpose.
#ifndef NETCUT_H
#define NETCUT_H

#include <stdint.h>

extern volatile int netcut_all; // lose everything
extern volatile int netcut_direct; // lose everything not to or from the play server
extern volatile uint32_t netcut_server_ip; // network byte order

#endif
