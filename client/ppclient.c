// Phase 0 prototype of online co-op play: finds the other game through the play server, gets a
// path with ICE (libjuice; direct, or relayed by the server's TURN), runs a KCP stream over it,
// and measures it. Throwaway: nothing is encrypted.
//
//   ppclient host SERVER[:PORT] [--password-file FILE]
//   ppclient join SERVER[:PORT] CODE
//
// The guest runs the tests and writes the report; the host only answers.
//
// An ICE session settles on one path and keeps it. So a change of path is a second ICE session,
// made while the first still carries the stream; the stream moves when the new one works.

#ifdef _WIN32
#define _CRT_RAND_S
#define _CRT_SECURE_NO_WARNINGS
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#endif

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <juice/juice.h>

#include "blake2b.h"
#include "kcp/ikcp.h"
#include "netcut.h"

#define PROGRAM_VERSION "phase0-2"
#define DEFAULT_PORT 7734
#define SERVER_MAGIC 0xc5
#define SERVER_VERSION 2

enum { SM_HELLO = 1, SM_COOKIE, SM_HOST, SM_ROOM, SM_JOIN, SM_JOINED, SM_NO_HOST, SM_FORWARD, SM_ADMIT,
    SM_ADMITTED, SM_KEEP, SM_KEPT, SM_LEAVE, SM_ERROR };

// messages between the games, forwarded by the server
enum { PEER_HELLO = 1, PEER_ACCEPT, PEER_REJECT, PEER_SDP };
// datagrams between the games, over ICE: 0xDA, type, generation, flags
enum { DG_PROBE = 1, DG_PROBE_ACK, DG_KCP };
#define DG_CURRENT 1 // in a probe: the sender sends its stream on this ICE session
// messages in the KCP stream
enum { APP_PING = 1, APP_PONG, APP_COMMAND, APP_BULK, APP_BULK_END, APP_STATS, APP_REPORT, APP_BYE };
enum { CMD_BLOCK_DIRECT = 1, CMD_BULK, CMD_STALL, CMD_QUIET, CMD_STATS, CMD_CC };
// why an ICE session was started
enum { FOR_FIRST, FOR_SILENCE, FOR_UPGRADE, FOR_ORDER };

#define DATAGRAM_HEADER 4
#define MAX_DATAGRAM 1500
#define KCP_MTU 1200
#define KCP_WINDOW 128
#define MAX_SDP_FORWARD 1180
#define MAX_REMOTE_CANDIDATES 32
#define APP_MAX_PAYLOAD 16384
#define PING_INTERVAL 100
#define PROBE_FAST 100
#define PROBE_SLOW 500
#define PATH_SILENT 3000
#define KICK_AFTER 1500
#define ATTEMPT_TIME 15000
#define ATTEMPT_PAUSE 2000
#define UPGRADE_FIRST 15000
#define UPGRADE_MOST 60000
#define SDP_INTERVAL 200
#define OLD_PATH_TIME 3000
#define KEEP_INTERVAL 10000
#define MAX_SAMPLES 4096
#define SLOTS 4
#define QUEUE_LENGTH 2048

typedef struct {
    uint32_t ip; // network byte order
    uint16_t port; // host byte order
} address;

typedef struct {
    uint32_t max_gap; // longest time between two pings of the other side arriving
    uint32_t pings;
    uint32_t errors; // stream bytes or ping numbers wrong
    uint32_t to_relay; // changes of the sending path
    uint32_t to_direct;
    uint32_t kcp_timeouts;
    uint32_t datagrams_out;
    uint64_t kcp_bytes_out;
} stats;

// one ICE session
typedef struct {
    juice_agent_t *agent;
    uint32_t serial;
    uint8_t generation;
    int reason;
    int relay_only;
    volatile int state;
    int relayed;
    int has_remote;
    int remote_done;
    char seen[MAX_REMOTE_CANDIDATES][JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
    int num_seen;
    uint64_t created, connected, last_ack, last_heard, next_probe, next_sdp, destroy_at;
    uint32_t rtt;
} path;

typedef struct {
    int slot;
    uint32_t serial;
    uint16_t size;
    uint8_t data[MAX_DATAGRAM];
} queued;

typedef enum { LINK_HELLO, LINK_REGISTER, LINK_READY } link_state;

static struct {
    // options
    int is_host;
    char server_name[256];
    char server_ip[64];
    int server_port;
    uint8_t password_key[32];
    int relay_only_option;
    int frame_millis;
    int window;
    // socket and server
    int sock;
    address server;
    uint16_t local_port;
    link_state state;
    uint8_t cookie[16];
    uint8_t nonce[8];
    uint8_t token[8];
    uint8_t ident[16];
    uint32_t member; // guest: own number
    int room; // -1: any
    int registered; // times registered on the server
    address public_address;
    uint64_t next_server_send;
    uint64_t last_server_receive;
    uint64_t last_keep;
    int unanswered_keeps;
    uint64_t admit_count;
    uint32_t server_uptime;
    uint32_t server_cpu;
    uint64_t server_bytes;
    uint32_t server_dropped;
    uint32_t server_relays;
    int kept_count;
    int server_error;
    int no_host_replies;
    uint64_t silent_since; // server stopped answering, 0 if it answers
    uint64_t answered_again; // when it did again
    char turn_user[17];
    char turn_password[33];
    // the code
    char secret[5];
    int wrong_tries;
    // the other game
    int has_session;
    uint8_t session[8];
    uint32_t peer_member; // host: the guest's number
    int accepted; // guest: PEER_ACCEPT arrived
    int admitted;
    int rejected;
    uint64_t next_peer_hello;
    // paths
    path slots[SLOTS];
    uint32_t next_serial;
    path *current; // carries what we send
    path *next; // being made
    path *old; // replaced, still received from for a moment
    uint8_t generation;
    uint64_t next_attempt;
    uint64_t next_upgrade;
    uint32_t upgrade_wait;
    uint64_t first_direct; // 0 never
    char gathered[160];
    // test switches
    int relay_only;
    int quiet;
    uint64_t block_all_until;
    uint64_t block_direct_until;
    // stream
    ikcpcb *kcp;
    uint8_t in[APP_MAX_PAYLOAD * 4];
    size_t in_size;
    uint32_t ping_sent;
    uint32_t ping_expected;
    uint64_t next_ping;
    uint64_t last_ping_in;
    uint32_t pongs;
    uint32_t last_pong_sent_at; // time the newest answered ping was sent
    uint64_t last_pong_received;
    uint32_t samples[MAX_SAMPLES];
    int num_samples;
    stats stats;
    uint32_t kcp_xmit_base;
    stats peer_stats;
    int peer_stats_count;
    // bulk transfer
    uint32_t bulk_size; // sending: total, 0 when idle
    uint32_t bulk_sent;
    uint8_t bulk_id;
    uint32_t bulk_got; // receiving
    uint32_t bulk_errors;
    int bulk_ends;
    uint32_t bulk_end_timeouts;
    uint32_t bulk_end_overhead; // sender's bytes on the wire, in percent of the payload
    uint64_t bulk_bytes_base;
    uint32_t bulk_timeouts_base;
    uint32_t bulk_last; // KCP's number for the segment after the last of the payload
    int bulk_queued; // all of it is in KCP, waiting to arrive
    int bye;
    int stall_request;
    char *report;
    size_t report_size;
    size_t report_capacity;
} d;

// what libjuice's thread hands to the game's frame; full means dropped, as in a socket buffer
static struct {
    queued entries[QUEUE_LENGTH];
    int first, count;
    uint32_t dropped;
#ifdef _WIN32
    SRWLOCK lock;
#else
    pthread_mutex_t lock;
#endif
} inbox = {
#ifdef _WIN32
    .lock = SRWLOCK_INIT
#else
    .lock = PTHREAD_MUTEX_INITIALIZER
#endif
};

static void inbox_lock(void)
{
#ifdef _WIN32
    AcquireSRWLockExclusive(&inbox.lock);
#else
    pthread_mutex_lock(&inbox.lock);
#endif
}

static void inbox_unlock(void)
{
#ifdef _WIN32
    ReleaseSRWLockExclusive(&inbox.lock);
#else
    pthread_mutex_unlock(&inbox.lock);
#endif
}

// platform

static uint64_t now_ms(void)
{
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t) t.tv_sec * 1000 + t.tv_nsec / 1000000;
#endif
}

static void sleep_ms(int millis)
{
#ifdef _WIN32
    Sleep(millis);
#else
    struct timespec t = { millis / 1000, (millis % 1000) * 1000000L };
    while (nanosleep(&t, &t) && errno == EINTR) {
    }
#endif
}

static uint32_t cpu_ms(void)
{
#ifdef _WIN32
    FILETIME created, exited, kernel, user;
    if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user)) {
        return 0;
    }
    uint64_t k = ((uint64_t) kernel.dwHighDateTime << 32) | kernel.dwLowDateTime;
    uint64_t u = ((uint64_t) user.dwHighDateTime << 32) | user.dwLowDateTime;
    return (uint32_t) ((k + u) / 10000);
#else
    struct rusage r;
    getrusage(RUSAGE_SELF, &r);
    return (uint32_t) ((r.ru_utime.tv_sec + r.ru_stime.tv_sec) * 1000 +
        (r.ru_utime.tv_usec + r.ru_stime.tv_usec) / 1000);
#endif
}

static void random_bytes(void *out, size_t size)
{
    uint8_t *p = out;
#ifdef _WIN32
    for (size_t i = 0; i < size; i++) {
        unsigned int value;
        if (rand_s(&value)) {
            fprintf(stderr, "no random numbers\n");
            exit(1);
        }
        p[i] = (uint8_t) value;
    }
#else
    FILE *fp = fopen("/dev/urandom", "rb");
    if (!fp || fread(p, 1, size, fp) != size) {
        fprintf(stderr, "no random numbers\n");
        exit(1);
    }
    fclose(fp);
#endif
}

static int open_socket(void)
{
    int s = (int) socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) {
        return -1;
    }
    int size = 1024 * 1024;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *) &size, sizeof(size));
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *) &size, sizeof(size));
    struct sockaddr_in any = { 0 };
    any.sin_family = AF_INET;
    if (bind(s, (struct sockaddr *) &any, sizeof(any))) {
        return -1;
    }
    socklen_t length = sizeof(any);
    getsockname(s, (struct sockaddr *) &any, &length);
    d.local_port = ntohs(any.sin_port);
#ifdef _WIN32
    u_long yes = 1;
    ioctlsocket(s, FIONBIO, &yes);
    // otherwise an ICMP "port unreachable" from a probe makes later receives fail
    BOOL no = FALSE;
    DWORD returned = 0;
    WSAIoctl(s, _WSAIOW(IOC_VENDOR, 12), &no, sizeof(no), 0, 0, &returned, 0, 0);
#else
    fcntl(s, F_SETFL, O_NONBLOCK);
#endif
    return s;
}

static void close_socket(int s)
{
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
}


static int resolve(const char *name, int port, address *out)
{
    struct addrinfo hints = { 0 }, *list = 0;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(name, 0, &hints, &list) || !list) {
        return 0;
    }
    out->ip = ((struct sockaddr_in *) list->ai_addr)->sin_addr.s_addr;
    out->port = (uint16_t) port;
    freeaddrinfo(list);
    return 1;
}

static void send_to(const address *to, const uint8_t *data, size_t size)
{
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = to->ip;
    a.sin_port = htons(to->port);
    sendto(d.sock, (const char *) data, (int) size, 0, (struct sockaddr *) &a, sizeof(a));
}

static int same_address(const address *a, const address *b)
{
    return a->ip == b->ip && a->port == b->port;
}

static int is_private(uint32_t ip)
{
    uint32_t h = ntohl(ip);
    return (h >> 24) == 10 || (h >> 20) == 0xac1 || (h >> 16) == 0xc0a8 || (h >> 24) == 127 ||
        (h >> 16) == 0xa9fe;
}

// output

static void say(const char *format, ...)
{
    static uint64_t start;
    if (!start) {
        start = now_ms();
    }
    uint64_t t = now_ms() - start;
    printf("[%5u.%u] ", (unsigned) (t / 1000), (unsigned) (t % 1000 / 100));
    va_list args;
    va_start(args, format);
    vprintf(format, args);
    va_end(args);
    printf("\n");
    fflush(stdout);
}

static void report(const char *format, ...)
{
    char line[512];
    va_list args;
    va_start(args, format);
    vsnprintf(line, sizeof(line), format, args);
    va_end(args);
    say("RESULT %s", line);
    size_t length = strlen(line);
    if (d.report_size + length + 2 > d.report_capacity) {
        d.report_capacity = (d.report_capacity + length + 2) * 2;
        d.report = realloc(d.report, d.report_capacity);
        if (!d.report) {
            exit(1);
        }
    }
    memcpy(d.report + d.report_size, line, length);
    d.report_size += length;
    d.report[d.report_size++] = '\n';
    d.report[d.report_size] = 0;
}

static void put16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t) (v >> 8);
    p[1] = (uint8_t) v;
}

static void put32(uint8_t *p, uint32_t v)
{
    put16(p, v >> 16);
    put16(p + 2, v);
}

static void put64(uint8_t *p, uint64_t v)
{
    put32(p, (uint32_t) (v >> 32));
    put32(p + 4, (uint32_t) v);
}

static uint32_t get16(const uint8_t *p)
{
    return ((uint32_t) p[0] << 8) | p[1];
}

static uint32_t get32(const uint8_t *p)
{
    return (get16(p) << 16) | get16(p + 2);
}

static uint64_t get64(const uint8_t *p)
{
    return ((uint64_t) get32(p) << 32) | get32(p + 4);
}

static void get_address(const uint8_t *p, address *a)
{
    memcpy(&a->ip, p, 4);
    a->port = (uint16_t) get16(p + 4);
}

// the server

static void send_server(int type, const uint8_t *body, size_t size)
{
    uint8_t packet[1600];
    packet[0] = SERVER_MAGIC;
    packet[1] = SERVER_VERSION;
    packet[2] = (uint8_t) type;
    packet[3] = 0;
    memcpy(packet + 4, body, size);
    if (!netcut_all) {
        send_to(&d.server, packet, size + 4);
    }
}

static void send_hello(void)
{
    uint8_t body[60] = { 0 };
    memcpy(body, d.nonce, 8);
    send_server(SM_HELLO, body, sizeof(body));
}

static void send_register(void)
{
    uint8_t body[54] = { 0 };
    memcpy(body, d.cookie, 16);
    put16(body + 16, d.room < 0 ? 0xffff : (uint32_t) d.room);
    memcpy(body + 18, d.ident, 16);
    if (d.is_host) {
        memcpy(body + 34, &d.server.ip, 4);
        uint8_t signed_data[39];
        signed_data[0] = SM_HOST;
        memcpy(signed_data + 1, body, 38);
        blake2b(body + 38, 16, d.password_key, 32, signed_data, sizeof(signed_data));
        send_server(SM_HOST, body, 54);
    } else {
        send_server(SM_JOIN, body, 50);
    }
}

static void send_keep(void)
{
    uint8_t body[32] = { 0 };
    memcpy(body, d.token, 8);
    send_server(SM_KEEP, body, sizeof(body));
}

static void send_forward(uint32_t member, const uint8_t *data, size_t size)
{
    uint8_t body[1300];
    memcpy(body, d.token, 8);
    put32(body + 8, member);
    memcpy(body + 12, data, size);
    send_server(SM_FORWARD, body, size + 12);
}

static void send_admit(uint32_t member)
{
    uint8_t body[128] = { 0 }, signed_data[21];
    memcpy(body, d.token, 8);
    put32(body + 8, member);
    put64(body + 12, ++d.admit_count);
    signed_data[0] = SM_ADMIT;
    memcpy(signed_data + 1, body, 20);
    blake2b(body + 20, 16, d.password_key, 32, signed_data, sizeof(signed_data));
    send_server(SM_ADMIT, body, sizeof(body));
}

// paths

static void on_state(juice_agent_t *agent, juice_state_t state, void *user)
{
    (void) agent;
    ((path *) user)->state = state;
}

static void on_receive(juice_agent_t *agent, const char *data, size_t size, void *user)
{
    (void) agent;
    path *p = user;
    if (size > MAX_DATAGRAM) {
        return;
    }
    inbox_lock();
    if (inbox.count < QUEUE_LENGTH) {
        queued *q = &inbox.entries[(inbox.first + inbox.count++) % QUEUE_LENGTH];
        q->slot = (int) (p - d.slots);
        q->serial = p->serial;
        q->size = (uint16_t) size;
        memcpy(q->data, data, size);
    } else {
        inbox.dropped++;
    }
    inbox_unlock();
}

static void destroy_path(path **which)
{
    path *p = *which;
    if (p) {
        *which = 0;
        juice_destroy(p->agent);
        p->agent = 0;
    }
}

static path *new_path(uint8_t generation, int reason, int relay_only)
{
    path *p = 0;
    for (int i = 0; i < SLOTS && !p; i++) {
        if (!d.slots[i].agent) {
            p = &d.slots[i];
        }
    }
    if (!p) {
        return 0;
    }
    memset(p, 0, sizeof(*p));
    p->serial = ++d.next_serial;
    p->generation = generation;
    p->reason = reason;
    p->relay_only = relay_only;
    p->created = now_ms();
    juice_turn_server_t turn = { 0 };
    turn.host = d.server_ip;
    turn.port = (uint16_t) d.server_port;
    turn.username = d.turn_user;
    turn.password = d.turn_password;
    juice_config_t config = { 0 };
    config.stun_server_host = d.server_ip;
    config.stun_server_port = (uint16_t) d.server_port;
    config.turn_servers = &turn;
    config.turn_servers_count = 1;
    config.cb_state_changed = on_state;
    config.cb_recv = on_receive;
    config.user_ptr = p;
    p->agent = juice_create(&config);
    if (!p->agent) {
        say("cannot create an ICE agent");
        return 0;
    }
    return p;
}

static void send_datagram(path *p, int type, const uint8_t *data, size_t size)
{
    uint8_t packet[MAX_DATAGRAM];
    if (!p || !p->connected || size + DATAGRAM_HEADER > sizeof(packet)) {
        return;
    }
    packet[0] = 0xda;
    packet[1] = (uint8_t) type;
    packet[2] = p->generation;
    packet[3] = p == d.current ? DG_CURRENT : 0;
    memcpy(packet + DATAGRAM_HEADER, data, size);
    d.stats.datagrams_out++;
    juice_send(p->agent, (const char *) packet, size + DATAGRAM_HEADER);
}

static int kcp_output(const char *data, int size, ikcpcb *kcp, void *user)
{
    (void) kcp;
    (void) user;
    d.stats.kcp_bytes_out += size;
    send_datagram(d.current, DG_KCP, (const uint8_t *) data, size);
    return 0;
}

static void new_session(const uint8_t *session)
{
    destroy_path(&d.current);
    destroy_path(&d.next);
    destroy_path(&d.old);
    memcpy(d.session, session, 8);
    d.has_session = 1;
    d.accepted = d.admitted = d.rejected = 0;
    d.generation = 0;
    d.next_attempt = 0;
    d.upgrade_wait = UPGRADE_FIRST;
    d.next_upgrade = 0;
    d.first_direct = 0;
    d.relay_only = d.relay_only_option;
    d.quiet = 0;
    netcut_all = netcut_direct = 0;
    d.block_all_until = d.block_direct_until = 0;
    d.in_size = 0;
    d.ping_sent = d.ping_expected = 0;
    d.next_ping = 0;
    d.last_ping_in = 0;
    d.pongs = 0;
    d.last_pong_sent_at = 0;
    d.last_pong_received = 0;
    d.num_samples = 0;
    memset(&d.stats, 0, sizeof(d.stats));
    d.kcp_xmit_base = 0;
    d.bulk_size = d.bulk_got = d.bulk_errors = 0;
    d.bulk_ends = 0;
    d.bye = 0;
    d.stall_request = 0;
    d.peer_stats_count = 0;
    if (d.kcp) {
        ikcp_release(d.kcp);
    }
    d.kcp = ikcp_create(get32(session), 0);
    ikcp_setoutput(d.kcp, kcp_output);
    ikcp_nodelay(d.kcp, 1, 10, 2, 1);
    ikcp_wndsize(d.kcp, d.window, d.window);
    ikcp_setmtu(d.kcp, KCP_MTU);
    d.kcp->stream = 1;
    d.kcp->dead_link = 0x7fffffff; // the game's own silence rule decides, not KCP
}

static void secret_proof(uint8_t *out, const uint8_t *session)
{
    uint8_t data[12];
    memcpy(data, d.secret, 4);
    memcpy(data + 4, session, 8);
    blake2b(out, 16, 0, 0, data, sizeof(data));
}

// PEER_HELLO and PEER_ACCEPT: type, session[8], proof[16]
static void send_peer_message(int type, uint32_t member)
{
    uint8_t m[25];
    m[0] = (uint8_t) type;
    memcpy(m + 1, d.session, 8);
    secret_proof(m + 9, d.session);
    send_forward(member, m, sizeof(m));
}

// the next line of an SDP text, without its end
static const char *sdp_line(const char *text, char *line, size_t size)
{
    size_t length = strcspn(text, "\r\n");
    snprintf(line, size, "%.*s", (int) length, text);
    text += length;
    return text + strspn(text, "\r\n");
}

static void count_candidates(const path *p, char *out, size_t size)
{
    char all[JUICE_MAX_SDP_STRING_LEN], line[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
    int host = 0, reflexive = 0, relayed = 0;
    if (!p || juice_get_local_description(p->agent, all, sizeof(all))) {
        return;
    }
    for (const char *at = all; *at;) {
        at = sdp_line(at, line, sizeof(line));
        if (!strncmp(line, "a=candidate:", 12)) {
            host += strstr(line, "typ host") != 0;
            reflexive += strstr(line, "typ srflx") != 0;
            relayed += strstr(line, "typ relay") != 0;
        }
    }
    snprintf(out, size, "%d local, %d seen from outside, %d relayed", host, reflexive, relayed);
}

// PEER_SDP: type, session[8], generation, flags (1: relay only), SDP text
static void send_sdp(path *p)
{
    char all[JUICE_MAX_SDP_STRING_LEN];
    if (juice_get_local_description(p->agent, all, sizeof(all))) {
        return;
    }
    uint8_t m[11 + MAX_SDP_FORWARD];
    m[0] = PEER_SDP;
    memcpy(m + 1, d.session, 8);
    m[9] = p->generation;
    m[10] = p->relay_only ? 1 : 0;
    char *out = (char *) m + 11;
    size_t used = 0;
    int left_out = 0;
    // credentials first, then the relayed candidates, then the others, as far as they fit
    for (int pass = 0; pass < 3; pass++) {
        char line[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
        for (const char *at = all; *at;) {
            at = sdp_line(at, line, sizeof(line));
            int candidate = !strncmp(line, "a=candidate:", 12);
            int relay = candidate && strstr(line, "typ relay");
            if ((pass == 0 && (candidate || !strcmp(line, "a=end-of-candidates"))) || (pass == 1 && !relay) ||
                (pass == 2 && (!candidate || relay || p->relay_only))) {
                continue;
            }
            size_t length = strlen(line);
            if (used + length + 24 > MAX_SDP_FORWARD) {
                left_out = 1;
                continue;
            }
            used += snprintf(out + used, MAX_SDP_FORWARD - used, "%s\n", line);
        }
    }
    if (!left_out && strstr(all, "a=end-of-candidates")) {
        used += snprintf(out + used, MAX_SDP_FORWARD - used, "a=end-of-candidates\n");
    }
    count_candidates(p, d.gathered, sizeof(d.gathered));
    send_forward(d.is_host ? d.peer_member : 0, m, 11 + used);
}

static void take_sdp(path *p, const char *text)
{
    char line[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
    if (!p->has_remote) {
        char description[600] = "";
        size_t used = 0;
        for (const char *at = text; *at;) {
            at = sdp_line(at, line, sizeof(line));
            if (!strncmp(line, "a=ice-ufrag:", 12) || !strncmp(line, "a=ice-pwd:", 10)) {
                used += snprintf(description + used, sizeof(description) - used, "%s\r\n", line);
                if (used >= sizeof(description)) {
                    return;
                }
            }
        }
        if (juice_set_remote_description(p->agent, description)) {
            return;
        }
        p->has_remote = 1;
    }
    for (const char *at = text; *at;) {
        at = sdp_line(at, line, sizeof(line));
        if (!strncmp(line, "a=candidate:", 12) && !p->remote_done) {
            int known = 0;
            for (int i = 0; i < p->num_seen; i++) {
                known |= !strcmp(p->seen[i], line);
            }
            if (!known && p->num_seen < MAX_REMOTE_CANDIDATES && (!p->relay_only || strstr(line, "typ relay"))) {
                snprintf(p->seen[p->num_seen++], sizeof(p->seen[0]), "%s", line);
                juice_add_remote_candidate(p->agent, line);
            }
        } else if (!strcmp(line, "a=end-of-candidates") && !p->remote_done) {
            p->remote_done = 1;
            juice_set_remote_gathering_done(p->agent);
        }
    }
}

static const char *kind(const path *p)
{
    return !p ? "none" : p->relayed ? "relayed" : "direct";
}

static void start_attempt(int reason)
{
    if (!d.admitted || !d.accepted) {
        return;
    }
    destroy_path(&d.next);
    d.next = new_path(++d.generation, reason, d.relay_only);
    if (d.next) {
        char description[JUICE_MAX_SDP_STRING_LEN];
        juice_get_local_description(d.next->agent, description, sizeof(description)); // this side leads
        juice_gather_candidates(d.next->agent);
        d.next->next_sdp = now_ms();
    }
}

// After a gap KCP has backed off, and would wait seconds before sending again what was lost:
// send it now. (The game's transport will want this too.)
static void kick_stream(void)
{
    if (!d.kcp) {
        return;
    }
    for (struct IQUEUEHEAD *at = d.kcp->snd_buf.next; at != &d.kcp->snd_buf; at = at->next) {
        struct IKCPSEG *segment = iqueue_entry(at, struct IKCPSEG, node);
        if (segment->xmit) {
            segment->rto = d.kcp->rx_rto;
            segment->resendts = d.kcp->current;
        }
    }
}

static void switch_to_next(uint64_t now)
{
    path *p = d.next;
    d.next = 0;
    destroy_path(&d.old);
    d.old = d.current;
    if (d.old) {
        d.old->destroy_at = now + OLD_PATH_TIME;
        if (d.old->relayed && !p->relayed) {
            d.stats.to_direct++;
        } else if (!d.old->relayed && p->relayed) {
            d.stats.to_relay++;
        }
    }
    d.current = p;
    p->next_probe = now;
    kick_stream();
    say("stream now %s (ICE session %u)", kind(p), p->generation);
}

static void handle_datagram(path *p, const uint8_t *data, size_t size)
{
    if (!d.has_session || size < DATAGRAM_HEADER || data[0] != 0xda || data[2] != p->generation) {
        return;
    }
    uint64_t now = now_ms();
    if (p == d.current && p->last_heard && now - p->last_heard > KICK_AFTER) {
        kick_stream();
    }
    p->last_heard = now;
    int type = data[1];
    const uint8_t *body = data + DATAGRAM_HEADER;
    size -= DATAGRAM_HEADER;
    if (type == DG_KCP) {
        ikcp_input(d.kcp, (const char *) body, (long) size);
    } else if (type == DG_PROBE && size >= 4) {
        // the guest decides which session carries the stream; the host follows
        if (d.is_host && p == d.next && (data[3] & DG_CURRENT)) {
            switch_to_next(now);
        }
        send_datagram(p, DG_PROBE_ACK, body, 4);
    } else if (type == DG_PROBE_ACK && size >= 4) {
        p->last_ack = now;
        p->rtt = (uint32_t) now - get32(body);
    }
}

static void receive_paths(void)
{
    static queued q;
    for (;;) {
        inbox_lock();
        if (!inbox.count) {
            inbox_unlock();
            return;
        }
        q = inbox.entries[inbox.first];
        inbox.first = (inbox.first + 1) % QUEUE_LENGTH;
        inbox.count--;
        inbox_unlock();
        path *p = &d.slots[q.slot];
        if (p->agent && p->serial == q.serial) {
            // it may arrive before the frame has seen that the session connected
            if (!p->connected) {
                p->connected = now_ms();
            }
            handle_datagram(p, q.data, q.size);
        }
    }
}

// what libjuice has chosen for a session, which it may still better while the checks run
static void look_at(path *p, uint64_t now)
{
    if (!p || (p->state != JUICE_STATE_CONNECTED && p->state != JUICE_STATE_COMPLETED)) {
        return;
    }
    char local[JUICE_MAX_CANDIDATE_SDP_STRING_LEN], remote[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
    if (juice_get_selected_candidates(p->agent, local, sizeof(local), remote, sizeof(remote))) {
        return;
    }
    int relayed = strstr(local, "typ relay") || strstr(remote, "typ relay");
    if (!p->connected) {
        p->connected = now;
        p->next_probe = now;
    }
    if (p == d.current && relayed != p->relayed) {
        if (relayed) {
            d.stats.to_relay++;
        } else {
            d.stats.to_direct++;
        }
        say("stream now %s", relayed ? "relayed" : "direct");
    }
    p->relayed = relayed;
}

static int path_silent(const path *p, uint64_t now)
{
    uint64_t since = p->last_heard ? p->last_heard : p->connected;
    return p->state == JUICE_STATE_FAILED || now - since > PATH_SILENT;
}

static void probe(path *p, uint64_t now)
{
    if (p && p->connected && !d.quiet && now >= p->next_probe) {
        p->next_probe = now + (p == d.current && p->last_ack ? PROBE_SLOW : PROBE_FAST);
        uint8_t body[4];
        put32(body, (uint32_t) now);
        send_datagram(p, DG_PROBE, body, 4);
    }
}

// repeated until the session has settled, as the messages may be lost
static void describe(path *p, uint64_t now)
{
    if (p && p->state != JUICE_STATE_COMPLETED && p->state != JUICE_STATE_FAILED && now >= p->next_sdp &&
        now - p->created < ATTEMPT_TIME && d.admitted && (!d.is_host || p->has_remote)) {
        p->next_sdp = now + SDP_INTERVAL;
        send_sdp(p);
    }
}

static void path_timers(uint64_t now)
{
    if (!d.has_session) {
        return;
    }
    look_at(d.current, now);
    look_at(d.next, now);
    probe(d.current, now);
    probe(d.next, now);
    if (d.old && now >= d.old->destroy_at) {
        destroy_path(&d.old);
    }
    describe(d.current, now);
    describe(d.next, now);
    if (d.current && !d.current->relayed && !d.first_direct && d.current->last_ack) {
        d.first_direct = now;
    }
    if (d.is_host) {
        return;
    }
    int dead = d.current && !d.quiet && path_silent(d.current, now);
    if (d.next) {
        path *p = d.next;
        if (p->last_ack) {
            if (!d.current || dead || (p->reason == FOR_ORDER && p->relayed == d.relay_only) ||
                (d.current->relayed && !p->relayed)) {
                switch_to_next(now);
            } else if (now - p->last_ack > 1000 || now - p->connected > 4000) {
                destroy_path(&d.next); // no better than what carries the stream
            }
        } else if (p->state == JUICE_STATE_FAILED || now - p->created > ATTEMPT_TIME) {
            say("an ICE session came to nothing");
            destroy_path(&d.next);
            d.next_attempt = now + ATTEMPT_PAUSE;
        }
    }
    if (d.next || now < d.next_attempt) {
        return;
    }
    if (!d.current) {
        start_attempt(FOR_FIRST);
    } else if (dead) {
        say("path silent: trying a new ICE session");
        d.next_attempt = now + ATTEMPT_PAUSE;
        start_attempt(FOR_SILENCE);
    } else if (!d.current->relayed || d.relay_only) {
        d.upgrade_wait = UPGRADE_FIRST;
        d.next_upgrade = now + d.upgrade_wait;
    } else if (now >= d.next_upgrade) {
        d.next_upgrade = now + d.upgrade_wait;
        d.upgrade_wait = d.upgrade_wait * 2 > UPGRADE_MOST ? UPGRADE_MOST : d.upgrade_wait * 2;
        start_attempt(FOR_UPGRADE);
    }
}

// the games' messages

static void handle_peer_message(uint32_t from, const uint8_t *m, size_t size)
{
    if (size < 9) {
        return;
    }
    uint64_t now = now_ms();
    if (m[0] == PEER_SDP) {
        if (size <= 11 || size > 11 + MAX_SDP_FORWARD || !d.has_session || memcmp(d.session, m + 1, 8) ||
            (d.is_host && (from != d.peer_member || !d.admitted))) {
            return;
        }
        char text[MAX_SDP_FORWARD + 1];
        memcpy(text, m + 11, size - 11);
        text[size - 11] = 0;
        uint8_t generation = m[9];
        path *p = d.next && d.next->generation == generation ? d.next :
            d.current && d.current->generation == generation ? d.current : 0;
        if (!p && d.is_host) {
            const path *newest = d.next ? d.next : d.current;
            if (newest && (int8_t) (generation - newest->generation) <= 0) {
                return;
            }
            destroy_path(&d.next);
            p = d.next = new_path(generation, FOR_FIRST, (m[10] & 1) || d.relay_only_option);
            if (!p) {
                return;
            }
            take_sdp(p, text); // before gathering: this side is the controlled one
            juice_gather_candidates(p->agent);
            p->next_sdp = now;
        } else if (p) {
            take_sdp(p, text);
        }
        return;
    }
    if (d.is_host) {
        if (m[0] != PEER_HELLO || size < 25) {
            return;
        }
        uint8_t proof[16];
        secret_proof(proof, m + 1);
        if (d.wrong_tries >= 5 || memcmp(proof, m + 9, 16)) {
            if (memcmp(proof, m + 9, 16)) {
                d.wrong_tries++;
                say("a guest used a wrong code (%d of 5)", d.wrong_tries);
            }
            uint8_t reject[9] = { PEER_REJECT };
            memcpy(reject + 1, m + 1, 8);
            send_forward(from, reject, sizeof(reject));
            return;
        }
        if (!d.has_session || memcmp(d.session, m + 1, 8)) {
            new_session(m + 1);
            say("a guest joined");
        }
        if (d.peer_member != from) {
            d.admitted = 0;
        }
        d.peer_member = from;
        send_admit(from);
        send_peer_message(PEER_ACCEPT, from);
    } else {
        if (!d.has_session || memcmp(d.session, m + 1, 8)) {
            return;
        }
        if (m[0] == PEER_REJECT) {
            d.rejected = 1;
        } else if (m[0] == PEER_ACCEPT) {
            d.accepted = 1;
        }
    }
}

static void server_answered(uint64_t now)
{
    d.last_server_receive = now;
    d.unanswered_keeps = 0;
    if (d.silent_since) {
        d.silent_since = 0;
        d.answered_again = now;
    }
}

static void registered(uint64_t now)
{
    d.state = LINK_READY;
    d.registered++;
    d.server_error = 0;
    d.last_keep = now;
    // the other side has to be let in again; a path that works goes on meanwhile
    d.admitted = 0;
    d.accepted = 0;
    d.next_peer_hello = now;
    destroy_path(&d.next); // it may hold what the server no longer knows
    d.next_attempt = 0;
}

static void handle_server(const uint8_t *p, size_t size)
{
    if (size < 4 || p[0] != SERVER_MAGIC) {
        return;
    }
    uint64_t now = now_ms();
    int type = p[2];
    const uint8_t *body = p + 4;
    size -= 4;
    if (type == SM_ERROR && size >= 1) {
        if (d.server_error != body[0]) {
            const char *text[] = { "?", "wrong password", "server full", "too many tries", "other version",
                "joined this game too often" };
            say("the server refused: %s", body[0] <= 5 ? text[body[0]] : "?");
        }
        d.server_error = body[0];
        return;
    }
    server_answered(now);
    if (type == SM_COOKIE && size >= 24 && !memcmp(body, d.nonce, 8)) {
        if (d.state == LINK_HELLO) {
            memcpy(d.cookie, body + 8, 16);
            d.state = LINK_REGISTER;
            d.next_server_send = now;
        }
    } else if (type == SM_ROOM && d.is_host && size >= 16 && d.state == LINK_REGISTER) {
        int room = (int) get16(body);
        if (d.room >= 0 && room != d.room) {
            say("the server gave another room: the code changed");
        }
        d.room = room;
        memcpy(d.token, body + 2, 8);
        get_address(body + 10, &d.public_address);
        registered(now);
    } else if (type == SM_JOINED && !d.is_host && size >= 20 && d.state == LINK_REGISTER) {
        memcpy(d.token, body + 2, 8);
        d.member = get32(body + 10);
        get_address(body + 14, &d.public_address);
        registered(now);
    } else if (type == SM_NO_HOST) {
        d.no_host_replies++;
        d.next_server_send = now + 2000;
    } else if (type == SM_FORWARD && size >= 4 && d.state == LINK_READY) {
        handle_peer_message(get32(body), body + 4, size - 4);
    } else if (type == SM_ADMITTED && size >= 52) {
        if (get32(body) == (d.is_host ? d.peer_member : d.member)) {
            memcpy(d.turn_user, body + 4, 16);
            memcpy(d.turn_password, body + 20, 32);
            d.admitted = 1;
        }
    } else if (type == SM_KEPT && size >= 24) {
        d.server_uptime = get32(body);
        d.server_cpu = get32(body + 4);
        d.server_bytes = get64(body + 8);
        d.server_dropped = get32(body + 16);
        d.server_relays = get32(body + 20);
        d.kept_count++;
    }
}

static void receive_server(void)
{
    uint8_t packet[2048];
    for (int i = 0; i < 4000; i++) {
        struct sockaddr_in a;
        socklen_t length = sizeof(a);
        int size = (int) recvfrom(d.sock, (char *) packet, sizeof(packet), 0, (struct sockaddr *) &a, &length);
        if (size < 0) {
#ifdef _WIN32
            if (WSAGetLastError() == WSAECONNRESET) {
                continue;
            }
#endif
            break;
        }
        address from = { a.sin_addr.s_addr, ntohs(a.sin_port) };
        if (!netcut_all && same_address(&from, &d.server)) {
            handle_server(packet, size);
        }
    }
}

static void server_timers(uint64_t now)
{
    if (d.state != LINK_READY) {
        if (now >= d.next_server_send) {
            d.next_server_send = now + 500;
            if (d.state == LINK_HELLO) {
                send_hello();
            } else {
                // a cookie goes stale: if registering gets no answer, start again
                static int attempts;
                if (++attempts % 6 == 0) {
                    d.state = LINK_HELLO;
                } else {
                    send_register();
                }
            }
        }
        if (d.last_server_receive && now - d.last_server_receive > 2000 && !d.silent_since) {
            d.silent_since = d.last_server_receive;
        }
    } else {
        // a silent path may mean the server is gone: ask it sooner
        int trouble = d.current && !d.quiet && path_silent(d.current, now);
        uint32_t interval = trouble || d.unanswered_keeps ? 1000 : KEEP_INTERVAL;
        if (now - d.last_keep >= interval) {
            if (d.unanswered_keeps >= 3) {
                say("the server stopped answering: registering again");
                d.silent_since = d.last_server_receive;
                d.unanswered_keeps = 0;
                d.state = LINK_HELLO;
                d.next_server_send = now;
            } else {
                d.last_keep = now;
                d.unanswered_keeps++;
                send_keep();
            }
        }
    }
    if (!d.is_host && d.state == LINK_READY && d.has_session && (!d.accepted || !d.admitted) &&
        now >= d.next_peer_hello) {
        d.next_peer_hello = now + 500;
        send_peer_message(PEER_HELLO, 0);
    }
}

// the stream

static int stream_has_room(void)
{
    return d.kcp && ikcp_waitsnd(d.kcp) < 2 * d.window;
}

static void send_app(int type, const uint8_t *data, uint32_t size)
{
    static uint8_t message[APP_MAX_PAYLOAD + 5];
    put32(message, size);
    message[4] = (uint8_t) type;
    if (size) {
        memcpy(message + 5, data, size);
    }
    if (ikcp_send(d.kcp, (const char *) message, (int) size + 5) < 0) {
        say("stream send failed");
        exit(1);
    }
}

static void send_command(int command, uint32_t first, uint32_t second)
{
    uint8_t m[9];
    m[0] = (uint8_t) command;
    put32(m + 1, first);
    put32(m + 5, second);
    send_app(APP_COMMAND, m, sizeof(m));
}

static uint32_t kcp_timeouts(void)
{
    return d.kcp ? d.kcp->xmit - d.kcp_xmit_base : 0;
}

static void reset_stats(void)
{
    memset(&d.stats, 0, sizeof(d.stats));
    d.kcp_xmit_base = d.kcp ? d.kcp->xmit : 0;
    d.last_ping_in = now_ms();
    d.num_samples = 0;
}

static void send_stats(void)
{
    uint8_t m[24];
    put32(m, d.stats.max_gap);
    put32(m + 4, d.stats.pings);
    put32(m + 8, d.stats.errors);
    put32(m + 12, d.stats.to_relay);
    put32(m + 16, d.stats.to_direct);
    put32(m + 20, kcp_timeouts());
    send_app(APP_STATS, m, sizeof(m));
    reset_stats();
}

static uint8_t pattern(uint32_t offset, uint8_t id)
{
    uint32_t x = (offset / 4 + id) * 2654435761u;
    return (uint8_t) (x >> (8 * (offset % 4)));
}

// quiet: no game data and no probes of ours, only what ICE and TURN send by themselves
static void set_quiet(int on)
{
    d.quiet = on;
    if (!on && d.current) {
        d.current->last_heard = now_ms();
    }
}

static void command(const uint8_t *m, uint32_t size)
{
    if (size < 9 || !d.is_host) {
        return;
    }
    uint32_t first = get32(m + 1), second = get32(m + 5);
    uint64_t now = now_ms();
    switch (m[0]) {
        case CMD_BLOCK_DIRECT:
            netcut_direct = 1;
            d.block_direct_until = now + first;
            say("test: direct path blocked for %u ms", first);
            break;
        case CMD_BULK:
            d.bulk_size = first;
            d.bulk_sent = 0;
            d.bulk_queued = 0;
            d.bulk_id = (uint8_t) second;
            d.bulk_bytes_base = d.stats.kcp_bytes_out;
            d.bulk_timeouts_base = d.kcp->xmit;
            say("test: sending %u KB", first / 1024);
            break;
        case CMD_STALL:
            d.stall_request = first;
            break;
        case CMD_QUIET:
            set_quiet(first);
            break;
        case CMD_STATS:
            send_stats();
            break;
        case CMD_CC:
            ikcp_nodelay(d.kcp, 1, 10, 2, first ? 0 : 1);
            break;
    }
}

static void handle_app(int type, const uint8_t *m, uint32_t size)
{
    uint64_t now = now_ms();
    if (type == APP_PING && size >= 8) {
        if (get32(m) != d.ping_expected) {
            d.stats.errors++;
        }
        d.ping_expected = get32(m) + 1;
        if (d.last_ping_in && now - d.last_ping_in > d.stats.max_gap) {
            d.stats.max_gap = (uint32_t) (now - d.last_ping_in);
        }
        d.last_ping_in = now;
        d.stats.pings++;
        send_app(APP_PONG, m, 8);
    } else if (type == APP_PONG && size >= 8) {
        d.pongs++;
        d.last_pong_sent_at = get32(m + 4);
        d.last_pong_received = now;
        if (d.num_samples < MAX_SAMPLES) {
            d.samples[d.num_samples++] = (uint32_t) now - get32(m + 4);
        }
    } else if (type == APP_COMMAND) {
        command(m, size);
    } else if (type == APP_BULK && size > 5) {
        uint32_t offset = get32(m);
        if (offset != d.bulk_got) {
            d.bulk_errors++;
        }
        for (uint32_t i = 0; i < size - 5; i++) {
            if (m[5 + i] != pattern(offset + i, m[4])) {
                d.bulk_errors++;
                break;
            }
        }
        d.bulk_got = offset + size - 5;
    } else if (type == APP_BULK_END && size >= 8) {
        d.bulk_ends++;
        d.bulk_end_timeouts = get32(m);
        d.bulk_end_overhead = get32(m + 4);
    } else if (type == APP_STATS && size >= 24) {
        d.peer_stats.max_gap = get32(m);
        d.peer_stats.pings = get32(m + 4);
        d.peer_stats.errors = get32(m + 8);
        d.peer_stats.to_relay = get32(m + 12);
        d.peer_stats.to_direct = get32(m + 16);
        d.peer_stats.kcp_timeouts = get32(m + 20);
        d.peer_stats_count++;
    } else if (type == APP_REPORT) {
        fwrite(m, 1, size, stdout);
        fflush(stdout);
    } else if (type == APP_BYE) {
        d.bye = 1;
    }
}

static void stream_receive(void)
{
    for (;;) {
        int got = ikcp_recv(d.kcp, (char *) d.in + d.in_size, (int) (sizeof(d.in) - d.in_size));
        if (got <= 0) {
            // KCP in stream mode hands out whole segments, which always fit once the buffer is drained
            break;
        }
        d.in_size += got;
        size_t used = 0;
        while (d.in_size - used >= 5) {
            uint32_t size = get32(d.in + used);
            if (size > APP_MAX_PAYLOAD) {
                say("stream damaged");
                exit(1);
            }
            if (d.in_size - used < 5 + size) {
                break;
            }
            handle_app(d.in[used + 4], d.in + used + 5, size);
            used += 5 + size;
        }
        memmove(d.in, d.in + used, d.in_size - used);
        d.in_size -= used;
    }
}

static void stream_send(uint64_t now)
{
    if (!d.current) {
        return;
    }
    if (!d.quiet && now >= d.next_ping && (!d.is_host || d.ping_expected) && ikcp_waitsnd(d.kcp) < 4 * d.window) {
        d.next_ping = now + PING_INTERVAL;
        uint8_t m[8];
        put32(m, d.ping_sent++);
        put32(m + 4, (uint32_t) now);
        send_app(APP_PING, m, sizeof(m));
    }
    while (d.bulk_size && !d.bulk_queued && stream_has_room()) {
        static uint8_t chunk[8192];
        if (d.bulk_sent < d.bulk_size) {
            uint32_t length = d.bulk_size - d.bulk_sent;
            if (length > sizeof(chunk) - 5) {
                length = sizeof(chunk) - 5;
            }
            put32(chunk, d.bulk_sent);
            chunk[4] = d.bulk_id;
            for (uint32_t i = 0; i < length; i++) {
                chunk[5 + i] = pattern(d.bulk_sent + i, d.bulk_id);
            }
            send_app(APP_BULK, chunk, length + 5);
            d.bulk_sent += length;
        } else {
            d.bulk_last = d.kcp->snd_nxt + d.kcp->nsnd_que;
            d.bulk_queued = 1;
        }
    }
    // what the transfer cost is only known once the other side has acknowledged all of it
    if (d.bulk_queued && (int32_t) (d.kcp->snd_una - d.bulk_last) >= 0) {
        uint8_t end[8];
        put32(end, d.kcp->xmit - d.bulk_timeouts_base);
        put32(end + 4, (uint32_t) ((d.stats.kcp_bytes_out - d.bulk_bytes_base) * 100 / d.bulk_size));
        send_app(APP_BULK_END, end, sizeof(end));
        d.bulk_size = 0;
        d.bulk_queued = 0;
    }
}


// one game frame: everything happens here, as it will in the game
static void frame(void)
{
    uint64_t now = now_ms();
    if (netcut_all && d.block_all_until && now >= d.block_all_until) {
        netcut_all = 0;
        say("test: network restored");
    }
    if (netcut_direct && d.block_direct_until && now >= d.block_direct_until) {
        netcut_direct = 0;
        say("test: direct path unblocked");
    }
    receive_server(); // before the timers, so that a stall does not look like silence
    receive_paths();
    if (d.kcp) {
        stream_receive();
    }
    now = now_ms();
    server_timers(now);
    path_timers(now);
    if (d.kcp) {
        stream_send(now);
        ikcp_update(d.kcp, (IUINT32) now);
    }
    if (d.stall_request) {
        int millis = d.stall_request;
        d.stall_request = 0;
        say("test: stalling for %d ms", millis);
        sleep_ms(millis);
    }
    sleep_ms(d.frame_millis);
}

static void run_for(uint32_t millis)
{
    uint64_t end = now_ms() + millis;
    while (now_ms() < end) {
        frame();
    }
}

#define WAIT_FOR(condition, millis) do { \
        uint64_t limit_ = now_ms() + (millis); \
        while (!(condition) && now_ms() < limit_) { \
            frame(); \
        } \
    } while (0)

static int start_link(void)
{
    if (d.sock >= 0) {
        close_socket(d.sock);
    }
    d.sock = open_socket();
    if (d.sock < 0) {
        say("cannot open a socket");
        return 0;
    }
    d.state = LINK_HELLO;
    d.next_server_send = 0;
    d.last_server_receive = 0;
    d.unanswered_keeps = 0;
    d.silent_since = 0;
    d.server_error = 0;
    d.no_host_replies = 0;
    d.registered = 0;
    random_bytes(d.nonce, sizeof(d.nonce));
    random_bytes(d.ident, sizeof(d.ident));
    return 1;
}

static void leave(void)
{
    if (d.state == LINK_READY) {
        send_server(SM_LEAVE, d.token, 8);
    }
}

// the guest's tests

static int compare_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *) a, y = *(const uint32_t *) b;
    return x < y ? -1 : x > y;
}

static void round_trips(uint32_t *median, uint32_t *high, uint32_t *max)
{
    *median = *high = *max = 0;
    if (!d.num_samples) {
        return;
    }
    qsort(d.samples, d.num_samples, sizeof(uint32_t), compare_u32);
    *median = d.samples[d.num_samples / 2];
    *high = d.samples[d.num_samples * 95 / 100];
    *max = d.samples[d.num_samples - 1];
}

static int on_direct(void)
{
    return d.current && !d.current->relayed;
}

static int on_relay(void)
{
    return d.current && d.current->relayed;
}

static const char *path_name(void)
{
    return kind(d.current);
}

// a ping sent after `since` has been answered: bytes flow both ways
static int fresh_pong(uint64_t since)
{
    return d.last_pong_received >= since && d.last_pong_sent_at >= (uint32_t) since;
}

static int get_peer_stats(uint32_t timeout)
{
    int before = d.peer_stats_count;
    send_command(CMD_STATS, 0, 0);
    WAIT_FOR(d.peer_stats_count > before, timeout);
    return d.peer_stats_count > before;
}

static void both_reset(void)
{
    get_peer_stats(30000);
    reset_stats();
}

static void both_report(const char *what)
{
    uint32_t median, high, max, gap = d.stats.max_gap, errors = d.stats.errors;
    uint32_t to_relay = d.stats.to_relay, to_direct = d.stats.to_direct, timeouts = kcp_timeouts();
    round_trips(&median, &high, &max);
    if (!get_peer_stats(30000)) {
        report("%s: FAILED, the host does not answer", what);
        return;
    }
    report("%s: path now %s; round trip median %u, 95%% %u, worst %u ms; longest gap here %u ms, "
        "at host %u ms; path changes here %u to relay %u to direct, host %u/%u; KCP timeouts %u/%u; "
        "stream errors %u/%u", what, path_name(), median, high, max, gap, d.peer_stats.max_gap,
        to_relay, to_direct, d.peer_stats.to_relay, d.peer_stats.to_direct, timeouts,
        d.peer_stats.kcp_timeouts, errors, d.peer_stats.errors);
}

typedef struct {
    int ok;
    uint32_t server, joined, accepted, ice, flowing, direct;
} connect_times;

static connect_times connect_guest(uint32_t wait_for_direct)
{
    connect_times t = { 0 };
    if (!start_link()) {
        return t;
    }
    uint8_t session[8];
    random_bytes(session, sizeof(session));
    uint64_t start = now_ms();
    new_session(session);
    WAIT_FOR(d.state != LINK_HELLO, 10000);
    if (d.state == LINK_HELLO) {
        report("connect FAILED: the play server does not answer (%s)",
            d.server_error ? "it refused" : "UDP may be blocked, or wrong address or port");
        return t;
    }
    t.server = (uint32_t) (now_ms() - start);
    WAIT_FOR(d.state == LINK_READY || d.server_error, 8000);
    if (d.state != LINK_READY) {
        report("connect FAILED: %s", d.server_error ? "the server refused" :
            d.no_host_replies ? "nobody is hosting with that code" : "no answer to joining");
        return t;
    }
    t.joined = (uint32_t) (now_ms() - start);
    WAIT_FOR((d.accepted && d.admitted) || d.rejected, 10000);
    if (!d.accepted || !d.admitted) {
        report("connect FAILED: %s", d.rejected ? "the code does not match" : "the host does not answer");
        return t;
    }
    t.accepted = (uint32_t) (now_ms() - start);
    WAIT_FOR(d.current, 30000);
    if (!d.current) {
        report("connect FAILED: no path, direct or relayed (own candidates: %s)",
            d.gathered[0] ? d.gathered : "none");
        return t;
    }
    t.ice = (uint32_t) (now_ms() - start);
    uint64_t asked = now_ms();
    WAIT_FOR(fresh_pong(asked), 10000);
    if (!fresh_pong(asked)) {
        report("connect FAILED: accepted, but no data arrives");
        return t;
    }
    t.flowing = (uint32_t) (now_ms() - start);
    t.ok = 1;
    WAIT_FOR(d.first_direct, wait_for_direct);
    t.direct = d.first_direct ? (uint32_t) (d.first_direct - start) : 0;
    return t;
}

// without printing addresses
static void describe_direct(char *out, size_t size, const connect_times *t)
{
    char local[JUICE_MAX_CANDIDATE_SDP_STRING_LEN], remote[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
    char from[JUICE_MAX_ADDRESS_STRING_LEN], to[JUICE_MAX_ADDRESS_STRING_LEN] = "";
    if (!t->direct || !on_direct() ||
        juice_get_selected_candidates(d.current->agent, local, sizeof(local), remote, sizeof(remote)) ||
        juice_get_selected_addresses(d.current->agent, from, sizeof(from), to, sizeof(to))) {
        snprintf(out, size, "%s", t->direct ? "had a direct path" :
            d.relay_only ? "direct path not tried: relay only" : "NO direct path, relayed");
        return;
    }
    const char *type = strstr(remote, "typ ");
    unsigned a = 0, b = 0, c = 0, e = 0;
    const char *where = strchr(to, '.') && sscanf(to, "%u.%u.%u.%u", &a, &b, &c, &e) == 4 ?
        is_private(htonl(a << 24 | b << 16 | c << 8 | e)) ? "a local IPv4" : "a public IPv4" : "an IPv6";
    snprintf(out, size, "direct after %u ms to %s address (the host's candidate type: %.5s), %u ms there and back",
        t->direct, where, type ? type + 4 : "?", d.current->rtt);
}

static int connect_trial(int number, int trials, uint32_t wait_for_direct)
{
    connect_times t = connect_guest(wait_for_direct);
    if (!t.ok) {
        return 0;
    }
    char direct[160];
    describe_direct(direct, sizeof(direct), &t);
    report("Q1 connect %d of %d: server answered %u ms, joined %u ms, code accepted %u ms, bytes flowing "
        "%u ms; %s", number, trials, t.server, t.joined, t.accepted, t.flowing, direct);
    return 1 + (t.direct != 0);
}

// returns how long the stream took to move, 0 if it did not within the limit
static uint32_t set_relay_only(int on, uint32_t limit)
{
    uint64_t asked = now_ms();
    d.relay_only = on;
    d.upgrade_wait = UPGRADE_FIRST;
    if (on ? on_relay() : on_direct()) {
        return 1;
    }
    start_attempt(FOR_ORDER);
    WAIT_FOR(on ? on_relay() : on_direct(), limit);
    return (on ? on_relay() : on_direct()) ? (uint32_t) (now_ms() - asked) : 0;
}

static uint8_t next_bulk_id;

static void start_bulk(uint32_t size)
{
    d.bulk_got = 0;
    d.bulk_errors = 0;
    send_command(CMD_BULK, size, ++next_bulk_id);
}

static int server_stats(void)
{
    int before = d.kept_count;
    d.last_keep = now_ms();
    send_keep();
    WAIT_FOR(d.kept_count > before, 3000);
    return d.kept_count > before;
}

static void bulk_test(const char *what, uint32_t size, uint32_t stall_at_half)
{
    both_reset();
    server_stats();
    uint32_t cpu_before = d.server_cpu, dropped_before = d.server_dropped, own_cpu = cpu_ms();
    uint64_t bytes_before = d.server_bytes;
    int ends = d.bulk_ends;
    start_bulk(size);
    uint64_t start = now_ms();
    int stalled = !stall_at_half;
    uint64_t arrived = 0;
    while (d.bulk_ends == ends && now_ms() - start < 180000) {
        frame();
        if (!arrived && d.bulk_got >= size) {
            arrived = now_ms();
        }
        if (!stalled && d.bulk_got >= size / 2) {
            stalled = 1;
            say("test: stalling for %u ms", stall_at_half);
            sleep_ms(stall_at_half);
        }
    }
    uint32_t millis = (uint32_t) ((arrived ? arrived : now_ms()) - start);
    own_cpu = cpu_ms() - own_cpu;
    if (d.bulk_ends == ends) {
        report("%s: FAILED, %u of %u KB after %u s", what, d.bulk_got / 1024, size / 1024, millis / 1000);
        return;
    }
    uint32_t median, high, max;
    round_trips(&median, &high, &max);
    report("%s: %u KB in %u ms = %u KB/s%s; round trip during it median %u, worst %u ms; sender's bytes "
        "on the wire %u%% of the data, %u timeouts; guest CPU %u ms; data %s", what, size / 1024, millis,
        millis ? (uint32_t) ((uint64_t) size * 1000 / 1024 / millis) : 0, on_direct() ? " direct" : " relayed",
        median, max, d.bulk_end_overhead, d.bulk_end_timeouts, own_cpu,
        d.bulk_errors || d.bulk_got != size ? "DAMAGED" : "intact");
    run_for(500);
    if (server_stats()) {
        report("%s: server CPU %u ms, relayed %u KB, dropped by its bandwidth cap %u packets", what,
            d.server_cpu - cpu_before, (uint32_t) ((d.server_bytes - bytes_before) / 1024),
            d.server_dropped - dropped_before);
    }
}

static void rtt_test(const char *what)
{
    both_reset();
    run_for(5000);
    both_report(what);
}

static void stall_test(int host_stalls, uint32_t millis)
{
    char what[96];
    snprintf(what, sizeof(what), "Q5 %s stalls %u s", host_stalls ? "host" : "guest", millis / 1000);
    run_for(1000);
    both_reset();
    uint64_t start = now_ms();
    if (host_stalls) {
        send_command(CMD_STALL, millis, 0);
        run_for(millis);
    } else {
        say("test: stalling for %u ms", millis);
        sleep_ms(millis);
    }
    uint64_t resumed = host_stalls ? start + millis : now_ms();
    WAIT_FOR(fresh_pong(resumed), 60000);
    if (!fresh_pong(resumed)) {
        report("%s: FAILED, no data 60 s after it", what);
        return;
    }
    uint32_t back = (uint32_t) (now_ms() - resumed);
    run_for(1500);
    report("%s: answers again %u ms after the stall ended", what, back);
    both_report(what);
}

static void run_guest(int trials, int quick, uint32_t snapshot, uint32_t campaign, uint32_t soak, int restart)
{
    report("ppclient %s, %s", PROGRAM_VERSION, d.relay_only_option ? "relay only" : "direct path allowed");
    int direct_trials = 0, worked = 0;
    for (int i = 1; i <= trials; i++) {
        int result = connect_trial(i, trials + 1, 8000);
        worked += result > 0;
        direct_trials += result == 2;
        if (d.sock >= 0) {
            leave();
        }
        run_for(500);
    }
    int result = connect_trial(trials + 1, trials + 1, 20000);
    if (!result) {
        report("Q1 summary: could not connect for the tests");
        return;
    }
    worked++;
    direct_trials += result == 2;
    report("Q1 summary: connected %d of %d times, direct path %d of %d times", worked, trials + 1,
        direct_trials, trials + 1);
    count_candidates(d.current, d.gathered, sizeof(d.gathered));
    report("NAT: own port to the play server %s by the network; ICE candidates here: %s",
        d.public_address.port == d.local_port ? "kept" : "changed", d.gathered);
    int has_direct = on_direct();

    // Q2: changes of path with data flowing
    if (has_direct) {
        both_reset();
        start_bulk(campaign);
        run_for(200);
        uint32_t away = set_relay_only(1, 20000);
        run_for(1500);
        uint32_t back = set_relay_only(0, 20000);
        WAIT_FOR(!d.bulk_size && d.bulk_got == campaign, 120000);
        report("Q2 ordered change direct->relay->direct during a transfer: %u of %u KB, data %s; relayed "
            "after %u ms, direct again after %u ms (0 = never)", d.bulk_got / 1024, campaign / 1024,
            d.bulk_errors ? "DAMAGED" : "intact", away, back);
        run_for(1000);
        both_report("Q2 ordered change");
        WAIT_FOR(on_direct(), 20000);
        if (on_direct()) {
            both_reset();
            send_command(CMD_BLOCK_DIRECT, 12000, 0);
            run_for(200);
            netcut_direct = 1;
            d.block_direct_until = now_ms() + 12000;
            uint64_t asked = now_ms();
            WAIT_FOR(on_relay(), 11000);
            uint32_t fell = on_relay() ? (uint32_t) (now_ms() - asked) : 0;
            WAIT_FOR(!netcut_direct, 15000);
            asked = now_ms();
            WAIT_FOR(on_direct(), 40000);
            back = on_direct() ? (uint32_t) (now_ms() - asked) : 0;
            report("Q2 direct path cut without notice: relayed after %u ms, direct %u ms after the cut ended "
                "(0 = never)", fell, back);
            run_for(1000);
            both_report("Q2 silent cut");
        }
    } else {
        report("Q2: no direct path here, so no change of path to measure");
    }

    // Q4: delay and throughput
    if (!set_relay_only(1, 30000)) {
        report("Q4 relay: FAILED, no relayed path");
    }
    run_for(1000);
    rtt_test("Q4 relay, idle");
    bulk_test("Q4 relay, snapshot", snapshot, 0);
    bulk_test("Q4 relay, campaign files", campaign, 0);
    send_command(CMD_CC, 1, 0);
    bulk_test("Q4 relay, campaign files, KCP congestion control on", campaign, 0);
    send_command(CMD_CC, 0, 0);
    uint32_t to_direct = set_relay_only(0, has_direct ? 20000 : 1);
    if (has_direct) {
        if (to_direct) {
            run_for(1000);
            rtt_test("Q4 direct, idle");
            bulk_test("Q4 direct, snapshot", snapshot, 0);
            bulk_test("Q4 direct, campaign files", campaign, 0);
            send_command(CMD_CC, 1, 0);
            bulk_test("Q4 direct, campaign files, KCP congestion control on", campaign, 0);
            send_command(CMD_CC, 0, 0);
        }
    }

    // Q5: loading stalls without a network thread
    static const uint32_t stalls[] = { 1000, 3000, 10000, 25000 };
    for (int i = 0; i < 4; i++) {
        if (!quick || i < 2) {
            stall_test(0, stalls[i]);
        }
    }
    stall_test(1, 3000);
    if (!quick) {
        stall_test(1, 10000);
    }
    run_for(2000);
    bulk_test("Q5 campaign files with a 5 s guest stall half way", campaign, 5000);
    both_report("Q5 transfer with stall");

    // Q3: staying alive
    uint32_t idle = quick ? 15000 : 60000;
    both_reset();
    int registered = d.registered;
    send_command(CMD_QUIET, 1, 0);
    run_for(500);
    set_quiet(1);
    run_for(idle);
    set_quiet(0);
    send_command(CMD_QUIET, 0, 0);
    uint64_t asked = now_ms();
    WAIT_FOR(fresh_pong(asked), 30000);
    report("Q3 %u s without game data: %s, first answer after %u ms, path %s, registered again %d times",
        idle / 1000, fresh_pong(asked) ? "survived" : "LOST", (uint32_t) (now_ms() - asked), path_name(),
        d.registered - registered);
    run_for(1000);
    both_report("Q3 after idle");

    uint32_t cut = quick ? 10000 : 20000;
    both_reset();
    registered = d.registered;
    netcut_all = 1;
    d.block_all_until = now_ms() + cut;
    say("test: guest network cut for %u s", cut / 1000);
    WAIT_FOR(!netcut_all, cut + 2000);
    asked = now_ms();
    WAIT_FOR(fresh_pong(asked), 60000);
    uint32_t first = (uint32_t) (now_ms() - asked);
    int survived = fresh_pong(asked);
    run_for(8000);
    report("Q3 %u s interruption (the guest's packets dropped inside the program): %s, answers %u ms after "
        "it ended, path %s, registered again %d times", cut / 1000, survived ? "survived" : "LOST",
        first, path_name(), d.registered - registered);
    both_report("Q3 after interruption");

    if (restart) {
        set_relay_only(1, 30000);
        run_for(1000);
        both_reset();
        registered = d.registered;
        uint32_t uptime = server_stats() ? d.server_uptime : 0;
        d.answered_again = 0;
        say("====== RESTART THE PLAY SERVER NOW (waiting up to 3 minutes) ======");
        WAIT_FOR(d.registered > registered, 180000);
        if (d.registered == registered) {
            report("Q3 server restart: none noticed");
        } else {
            uint64_t answered = d.answered_again;
            asked = now_ms();
            WAIT_FOR(fresh_pong(asked), 60000);
            first = answered ? (uint32_t) (now_ms() - answered) : 0;
            int new_uptime = server_stats() && d.server_uptime < uptime + 180000;
            report("Q3 server restart while relayed: %s, data flowing %u ms after the server answered again; "
                "server restarted: %s", fresh_pong(asked) ? "survived" : "LOST", first,
                new_uptime && d.server_uptime < uptime ? "yes" : "unclear");
            run_for(1000);
            both_report("Q3 server restart");
        }
        set_relay_only(0, has_direct ? 20000 : 1);
    }

    if (soak) {
        run_for(2000);
        both_reset();
        registered = d.registered;
        say("soak: %u s of light traffic", soak);
        uint32_t worst = 0, to_relay = 0, to_direct = 0, errors = 0;
        uint64_t end = now_ms() + soak * 1000ULL;
        int minute = 0;
        while (now_ms() < end) {
            uint64_t left = end - now_ms();
            run_for(left < 60000 ? (uint32_t) left : 60000);
            uint32_t median, high, max;
            round_trips(&median, &high, &max);
            say("soak minute %d: path %s, round trip median %u worst %u ms, longest gap %u ms", ++minute,
                path_name(), median, max, d.stats.max_gap);
            worst = d.stats.max_gap > worst ? d.stats.max_gap : worst;
            to_relay += d.stats.to_relay;
            to_direct += d.stats.to_direct;
            errors += d.stats.errors;
            reset_stats();
        }
        asked = now_ms();
        WAIT_FOR(fresh_pong(asked), 30000);
        report("Q3 soak %u s: %s; longest gap %u ms; changed %u times to relay, %u to direct; registered "
            "again %d times; stream errors %u", soak, fresh_pong(asked) ? "survived" : "LOST", worst, to_relay,
            to_direct, d.registered - registered, errors);
    }
    report("done: client CPU %u ms in all", cpu_ms());
}

static void finish_guest(const char *report_file)
{
    FILE *fp = fopen(report_file, "w");
    if (fp) {
        fwrite(d.report, 1, d.report_size, fp);
        fclose(fp);
        say("report written to %s", report_file);
    }
    if (d.has_session && d.current) {
        send_app(APP_REPORT, (const uint8_t *) "\n--- the guest's report ---\n", 28);
        for (size_t at = 0; at < d.report_size; at += 4000) {
            size_t length = d.report_size - at;
            send_app(APP_REPORT, (const uint8_t *) d.report + at, (uint32_t) (length > 4000 ? 4000 : length));
        }
        send_app(APP_BYE, 0, 0);
        WAIT_FOR(!ikcp_waitsnd(d.kcp), 10000);
    }
    leave();
}

// codes: three characters of room, four of secret

static const char ALPHABET[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

static int parse_code(const char *text)
{
    int values[7], count = 0;
    for (; *text; text++) {
        char c = *text;
        if (c == '-' || c == ' ') {
            continue;
        }
        if (c >= 'a' && c <= 'z') {
            c -= 'a' - 'A';
        }
        if (c == 'O') {
            c = '0';
        } else if (c == 'I' || c == 'L') {
            c = '1';
        }
        const char *found = strchr(ALPHABET, c);
        if (!found || !c || count == 7) {
            return 0;
        }
        values[count++] = (int) (found - ALPHABET);
    }
    if (count != 7) {
        return 0;
    }
    d.room = values[0] * 1024 + values[1] * 32 + values[2];
    for (int i = 0; i < 4; i++) {
        d.secret[i] = ALPHABET[values[3 + i]];
    }
    return 1;
}

static void make_code(char *out)
{
    snprintf(out, 9, "%c%c%c-%.4s", ALPHABET[(d.room / 1024) % 32], ALPHABET[(d.room / 32) % 32],
        ALPHABET[d.room % 32], d.secret);
}

static int run_host(const char *code_out, int keep)
{
    uint8_t r[4];
    random_bytes(r, sizeof(r));
    for (int i = 0; i < 4; i++) {
        d.secret[i] = ALPHABET[r[i] % 32];
    }
    d.room = -1;
    if (!start_link()) {
        return 1;
    }
    WAIT_FOR(d.state == LINK_READY || d.server_error, 10000);
    if (d.state != LINK_READY) {
        say("cannot host: %s", d.server_error ? "the server refused" : "the play server does not answer");
        return 1;
    }
    int room = -1;
    for (;;) {
        if (d.state == LINK_READY && d.room != room) {
            room = d.room;
            char code[9];
            make_code(code);
            say("hosting. The code is:  %s", code);
            if (code_out) {
                FILE *fp = fopen(code_out, "w");
                if (fp) {
                    fprintf(fp, "%s\n", code);
                    fclose(fp);
                }
            }
        }
        frame();
        if (d.bye) {
            run_for(1500);
            say("the guest finished");
            d.bye = 0;
            if (!keep) {
                leave();
                return 0;
            }
        }
    }
}

static void usage(void)
{
    printf("usage: ppclient host SERVER[:PORT] [options]\n"
        "       ppclient join SERVER[:PORT] CODE [options]\n"
        "both:  --relay-only         never try a direct path\n"
        "       --frame MS           length of a game frame (16)\n"
        "       --window N           KCP window in packets (128)\n"
        "host:  --password-file FILE (or the PP_PASSWORD environment variable, or typed)\n"
        "       --code-out FILE      also write the code there\n"
        "       --keep               go on hosting after the guest has finished\n"
        "join:  --quick              shorter tests (about 2 minutes instead of 6)\n"
        "       --trials N           extra connection attempts first (4)\n"
        "       --restart            also test a server restart (somebody must restart it when asked)\n"
        "       --soak SECONDS       also run light traffic that long, e.g. 3600\n"
        "       --snapshot KB, --campaign KB   sizes of the transfers (256, 6144)\n"
        "       --report FILE        where the report goes (ppclient-report.txt)\n");
}

static int read_password(const char *file)
{
    char password[256] = { 0 };
    if (file) {
        FILE *fp = fopen(file, "r");
        if (!fp || !fgets(password, sizeof(password), fp)) {
            printf("cannot read %s\n", file);
            return 0;
        }
        fclose(fp);
    } else if (getenv("PP_PASSWORD")) {
        snprintf(password, sizeof(password), "%s", getenv("PP_PASSWORD"));
    } else {
        printf("Server password: ");
        fflush(stdout);
        if (!fgets(password, sizeof(password), stdin)) {
            return 0;
        }
    }
    size_t length = strlen(password);
    while (length && (password[length - 1] == '\n' || password[length - 1] == '\r' || password[length - 1] == ' ')) {
        password[--length] = 0;
    }
    blake2b(d.password_key, 32, 0, 0, password, length);
    memset(password, 0, sizeof(password));
    return length > 0;
}

int main(int argc, char **argv)
{
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa)) {
        return 1;
    }
#endif
    if (argc < 3 || (strcmp(argv[1], "host") && strcmp(argv[1], "join"))) {
        usage();
        return 2;
    }
    d.sock = -1;
    d.is_host = !strcmp(argv[1], "host");
    d.frame_millis = 16;
    d.window = KCP_WINDOW;
    snprintf(d.server_name, sizeof(d.server_name), "%s", argv[2]);
    d.server_port = DEFAULT_PORT;
    char *colon = strrchr(d.server_name, ':');
    if (colon) {
        *colon = 0;
        d.server_port = atoi(colon + 1);
    }
    int at = 3;
    if (!d.is_host) {
        if (argc < 4 || !parse_code(argv[3])) {
            printf("a code has six letters or digits, like K7Q-4MX\n");
            return 2;
        }
        at = 4;
    }
    const char *password_file = 0, *code_out = 0, *report_file = "ppclient-report.txt";
    int keep = 0, trials = 4, quick = 0, restart = 0;
    uint32_t soak = 0, snapshot = 256, campaign = 6144;
    for (; at < argc; at++) {
        const char *option = argv[at];
        const char *value = at + 1 < argc ? argv[at + 1] : 0;
        if (!strcmp(option, "--relay-only")) {
            d.relay_only_option = 1;
        } else if (!strcmp(option, "--keep")) {
            keep = 1;
        } else if (!strcmp(option, "--quick")) {
            quick = 1;
            trials = 1;
            campaign = 1024;
        } else if (!strcmp(option, "--restart")) {
            restart = 1;
        } else if (!value) {
            usage();
            return 2;
        } else if (!strcmp(option, "--password-file")) {
            password_file = argv[++at];
        } else if (!strcmp(option, "--code-out")) {
            code_out = argv[++at];
        } else if (!strcmp(option, "--report")) {
            report_file = argv[++at];
        } else if (!strcmp(option, "--frame")) {
            d.frame_millis = atoi(argv[++at]);
        } else if (!strcmp(option, "--window")) {
            d.window = atoi(argv[++at]);
        } else if (!strcmp(option, "--trials")) {
            trials = atoi(argv[++at]);
        } else if (!strcmp(option, "--soak")) {
            soak = atoi(argv[++at]);
        } else if (!strcmp(option, "--snapshot")) {
            snapshot = atoi(argv[++at]);
        } else if (!strcmp(option, "--campaign")) {
            campaign = atoi(argv[++at]);
        } else {
            usage();
            return 2;
        }
    }
    if (d.window < 32 || d.window > 1024 || d.frame_millis < 1 || !snapshot || !campaign ||
        snapshot > 1048576 || campaign > 1048576) {
        usage();
        return 2;
    }
    if (!resolve(d.server_name, d.server_port, &d.server)) {
        printf("no computer is called %s\n", d.server_name);
        return 1;
    }
    inet_ntop(AF_INET, &d.server.ip, d.server_ip, sizeof(d.server_ip));
    netcut_server_ip = d.server.ip;
    juice_set_log_level(getenv("PP_JUICE_LOG") ? JUICE_LOG_LEVEL_DEBUG : JUICE_LOG_LEVEL_NONE);
    d.relay_only = d.relay_only_option;
    if (d.is_host) {
        if (!read_password(password_file)) {
            printf("hosting needs the server password\n");
            return 2;
        }
        return run_host(code_out, keep);
    }
    run_guest(trials, quick, snapshot * 1024, campaign * 1024, soak, restart);
    finish_guest(report_file);
    return 0;
}
