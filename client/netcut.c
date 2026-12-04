// Built without the renaming: these call the real sendto and recvfrom.
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef int length_type;
typedef int result_type;
typedef SOCKET socket_type;
typedef int data_size;
#else
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
typedef socklen_t length_type;
typedef ssize_t result_type;
typedef int socket_type;
typedef size_t data_size;
#endif
#include <string.h>

#include "netcut.h"

volatile int netcut_all;
volatile int netcut_direct;
volatile uint32_t netcut_server_ip;

static int lost(const struct sockaddr *peer)
{
    if (netcut_all) {
        return 1;
    }
    if (!netcut_direct || !peer) {
        return 0;
    }
    uint32_t ip = 0;
    if (peer->sa_family == AF_INET) {
        ip = ((const struct sockaddr_in *) peer)->sin_addr.s_addr;
    } else if (peer->sa_family == AF_INET6) {
        const struct in6_addr *a = &((const struct sockaddr_in6 *) peer)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(a)) {
            memcpy(&ip, (const unsigned char *) a + 12, 4);
        }
    }
    return ip != netcut_server_ip;
}

result_type pp_sendto(socket_type s, const char *data, data_size size, int flags, const struct sockaddr *to,
    length_type length)
{
    if (lost(to)) {
        return (result_type) size;
    }
    return sendto(s, data, size, flags, to, length);
}

result_type pp_recvfrom(socket_type s, char *data, data_size size, int flags, struct sockaddr *from,
    length_type *length)
{
    length_type room = length ? *length : 0;
    for (;;) {
        if (length) {
            *length = room;
        }
        result_type got = recvfrom(s, data, size, flags, from, length);
        if (got < 0 || !lost(from)) {
            return got;
        }
    }
}
