# duumviri-server

The play server for [Duumviri](https://github.com/gurupras/duumviri), two-player co-op for
Caesar III. It is one static program that both players' games connect to.

Duumviri 0.3.0 and later use it to play over the internet with a short code, and need version 0.1.1
or later of this server. This is new: it has been tried between Linux and Windows computers on one
local network. Players can still join by address without a server. The test client in `client/` is
separate from the game and does not encrypt anything between the two sides.

The server keeps rooms named by the start of a game's code and passes messages between the two
sides. It is also their STUN and TURN server ([pion/turn](https://github.com/pion/turn), MIT), with
credentials it makes itself once the host has let a guest in. There are no accounts.

Builds for Linux, macOS and Windows are on the
[releases page](https://github.com/gurupras/duumviri-server/releases).

## Running a server

Open UDP port 7734, in your provider's firewall too. Then run:

    ./duumviri-server-linux-amd64

On first start it writes a password to `duumviri-server.password`. Hosts need it; guests only need the
game's code. `duumviri-server.service` is a systemd unit, with install commands at its top.
`--help` lists the limits. These are the main ones, with their defaults:

| option | default | what it limits |
| --- | --- | --- |
| `--max-rooms` | 16 | games hosted at once (at most 32768) |
| `--max-rooms-per-address` | 2 | games hosted at once from one address |
| `--max-guests` | 4 | guests per game |
| `--max-guests-per-address` | 2 | guests in one game from one address |
| `--guess-interval` | 5s | an address that asks for a game that is not there waits this long before asking for another |
| `--join-tries` | 30 | new joins a minute from one address |
| `--max-failed-joins` | 3 | times one address may join a game without its host letting it in; the host gets a new room to lift it |
| `--rate` | 1048576 | relayed bytes a second per game |
| `--total-rate` | 0 | relayed bytes a second for all games together |

For `--rate`, `--total-rate`, `--guess-interval`, `--max-failed-joins` and the two limits per address,
0 means no limit.
For example, `--total-rate 4194304` keeps all relaying under 4 MiB/s in each direction. A guest who
has not been let in after a minute is dropped, and so is a player who has been silent for 60 s.
Players who share one public address, as behind some providers' NAT, share the limits per address.

It stores nothing else. It logs players'
addresses, but no passwords, codes or game data.

Relaying happens inside the program. A relayed player gets an address that exists nowhere, and
only the other side of the same game can be reached through it. The server therefore needs no
other ports and cannot be used to send anything to third parties. It also does not need to know
its public address: behind a cloud provider's NAT, forwarding the UDP port is enough.

With `--relay-ports LOW-HIGH`, every allocation gets a real UDP port, as on an ordinary TURN
server. That range must then be open too, and the server must be told its public address with
`--public-ip`.
The client does not give ports back when it changes path, so a player can hold up to `--max-relays`
(8) of them until leaving: count 16 for a game of two. With fewer ports a second game may get none,
and with a low `--max-relays` a path still in use can lose its port.

## Building the server

    ./build-server.sh OUTPUT_DIRECTORY

Go 1.26 or later. Static binaries for Linux, macOS and Windows, each amd64 and arm64.

## Trying a connection

Build the client. The first script fetches libjuice, which is not kept in this repository.

    client/fetch-libjuice.sh /tmp/libjuice
    client/build.sh /tmp/libjuice OUT                  # Linux
    LDFLAGS=-static client/build.sh /tmp/libjuice OUT  # Linux, to copy to another computer
    client\build.cmd C:\path\to\libjuice OUT           # Windows, in a VS 2022 x64 command prompt

Host (it asks for the server's password, then shows a code):

    ppclient host SERVER

Guest:

    ppclient join SERVER CODE

The guest runs the tests, which take about 6 minutes (about 2 with `--quick`), and writes
`ppclient-report.txt`. The host sees a copy on its screen. Each line starts with a label for what
was tested: Q1 connecting, Q2 changing between direct and relayed, Q3 staying alive, Q4 delay and
throughput, Q5 stalls without a network thread. `--relay-only` never tries a direct path,
`--restart` also asks for the server to be restarted, and `--soak 3600` adds an hour of light
traffic.

Interruptions and a blocked direct path are imitated by the client dropping its own packets.

## Parts

| what | version | licence |
| --- | --- | --- |
| pion/turn (server) | 5.1.4 | MIT |
| golang.org/x/crypto (server) | see go.mod | BSD-3-Clause |
| libjuice (client) | 1.7.6, commit 9924b454794e00237192c799b7d07d9c7b00af2e | Mozilla Public License 2.0 |
| KCP (client, in `client/kcp/`) | 1.7.1, commit 8004f7eba5d1bf33f0691eef5f887f2cd3140cb5 | MIT |

## Licence

AGPL-3.0, like the game. See `LICENSE`. The parts above keep their own licences.
