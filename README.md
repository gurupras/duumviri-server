# duumviri-server

The play server for [Duumviri](https://github.com/gurupras/duumviri), two-player co-op for
Caesar III: one static program that two players' games point at.

**Status: prototype.** The released game does not use it yet: today players connect by address.
The server runs and has been tried with the test client in `client/`. Nothing between the games is
encrypted yet.

It

- keeps rooms named by the start of a game's code and passes messages between the two sides,
- is their STUN and TURN server ([pion/turn](https://github.com/pion/turn), MIT), with
  credentials it makes itself once the host has let a guest in. There are no accounts.

Builds for Linux, macOS and Windows are on the
[releases page](https://github.com/gurupras/duumviri-server/releases).

## Running a server

Open **one UDP port, 7734** (also in the provider's firewall). Then:

    ./duumviri-server-linux-amd64

On first start it writes a password to `duumviri-server.password`. Hosts need it; guests only need the
game's code. `duumviri-server.service` is a systemd unit, with install commands at its top.
`--help` lists the limits. The defaults: 16 games, 4 guests each, 1 MiB/s relayed per game,
silent players forgotten after 60 s. It stores nothing else and logs no passwords, codes or
game data (it does log players' addresses).

Relaying happens inside the program: a relayed player gets an address that exists nowhere, and
only the other side of the same game can be reached through it. So the server needs no further
ports, cannot be used to send anything to third parties, and need not know its public address
(behind a cloud provider's NAT, just forward the UDP port).

`--relay-ports LOW-HIGH` instead gives every allocation a real UDP port, as an ordinary TURN server
does. Then that range must be open too, and the server must know its public address: `--public-ip`,
or else it takes the address the first host reached it at.
The client does not give ports back when it changes path, so a player can hold up to `--max-relays`
(8) of them until leaving: count 16 for a game of two. With fewer ports a second game may get none,
and with a low `--max-relays` a path still in use can lose its port.

## Building the server

    ./build-server.sh OUTPUT_DIRECTORY

Go 1.26 or later. Static binaries for Linux, macOS and Windows, each amd64 and arm64.

## Trying a connection (one command each side)

Build the client (libjuice is fetched, not kept here):

    client/fetch-libjuice.sh /tmp/libjuice
    client/build.sh /tmp/libjuice OUT                  # Linux
    LDFLAGS=-static client/build.sh /tmp/libjuice OUT  # Linux, to copy to another computer
    client\build.cmd C:\path\to\libjuice OUT           # Windows, in a VS 2022 x64 command prompt

Host (it asks for the server's password, then shows a code):

    ppclient host SERVER

Guest:

    ppclient join SERVER CODE

The guest runs the tests, about 6 minutes (`--quick`: about 2), and writes `ppclient-report.txt`;
the host gets a copy on its screen. Lines start with the question of the plan they answer:
Q1 connecting, Q2 changing between direct and relayed, Q3 staying alive, Q4 delay and
throughput, Q5 stalls without a network thread. `--relay-only` never tries a direct path,
`--restart` also asks for the server to be restarted, `--soak 3600` adds an hour of light traffic.

Interruptions and a blocked direct path are imitated by the client dropping its own packets.

## Parts

| what | version | licence |
| --- | --- | --- |
| pion/turn (server) | 5.1.4 | MIT |
| golang.org/x/crypto (server) | see go.mod | BSD-3-Clause |
| libjuice (client) | 1.7.6, commit 9924b454794e00237192c799b7d07d9c7b00af2e | Mozilla Public License 2.0 |
| KCP (client, in `client/kcp/`) | 1.7.1, commit 8004f7eba5d1bf33f0691eef5f887f2cd3140cb5 | MIT |

## Licence

AGPL-3.0, like the game. See `LICENSE`; the parts above keep their own licences.
