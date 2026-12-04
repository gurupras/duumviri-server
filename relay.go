package main

// Where TURN allocations send to.
//
// By default they are inside the server: each gets an address that exists nowhere else, and
// what one sends to another of the same game is handed over in memory. Both games always
// allocate, so a relayed path is allocation to allocation. Nothing else can be reached, so the
// server cannot be used to send to third parties, needs no ports but its own, and need not know
// its public address.
//
// With --relay-ports each allocation gets a real UDP socket, as in an ordinary TURN server.

import (
	"errors"
	"net"
	"os"
	"slices"
	"sync/atomic"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/turn/v5"
)

const (
	firstVirtualPort = 49152
	virtualQueue     = 1024
	abandonedAfter   = 5 * time.Second // a path in use is never quiet this long
)

// an address reserved for documentation, which no computer has
var virtualIP = net.IPv4(192, 0, 2, 1).To4()

type relay interface {
	shut()
	lastUsed() int64
	held() *holding
}

// holding is the player's address an allocation was made from, as host:port, and the port of the
// address it was given. Both under service.mu.
type holding struct {
	client string
	port   int
}

type datagram struct {
	data []byte
	from *net.UDPAddr
}

type virtualRelay struct {
	service *service
	owner   *member
	address *net.UDPAddr
	queue   chan datagram
	closed  chan struct{}
	done    bool // under service.mu
	used    atomic.Int64
	holding holding
}

func (r *virtualRelay) lastUsed() int64 { return r.used.Load() }
func (r *virtualRelay) held() *holding  { return &r.holding }

// shut must be called with service.mu held.
func (r *virtualRelay) shut() {
	if !r.done {
		r.done = true
		delete(r.service.virtual, r.address.Port)
		close(r.closed)
	}
}

func (r *virtualRelay) Close() error {
	r.service.mu.Lock()
	defer r.service.mu.Unlock()
	r.shut()
	r.owner.relays = slices.DeleteFunc(r.owner.relays, func(other relay) bool { return other == relay(r) })
	return nil
}

func (r *virtualRelay) ReadFrom(buffer []byte) (int, net.Addr, error) {
	select {
	case d := <-r.queue:
		return copy(buffer, d.data), d.from, nil
	case <-r.closed:
		return 0, nil, net.ErrClosed
	}
}

func (r *virtualRelay) WriteTo(data []byte, to net.Addr) (int, error) {
	s := r.service
	s.mu.Lock()
	defer s.mu.Unlock()
	address, ok := to.(*net.UDPAddr)
	if !ok || r.done || !address.IP.Equal(virtualIP) {
		return len(data), nil // like UDP to nowhere
	}
	target := s.virtual[address.Port]
	// only between the two sides of one game
	if target == nil || target.owner.room != r.owner.room || (target.owner.number == 0) == (r.owner.number == 0) {
		return len(data), nil
	}
	if !s.spend(r.owner.room, len(data)) {
		return len(data), nil
	}
	select {
	case target.queue <- datagram{append([]byte(nil), data...), r.address}:
		now := time.Now().UnixNano()
		r.used.Store(now)
		target.used.Store(now)
	default:
		r.owner.room.dropped++
		s.dropped++
	}
	return len(data), nil
}

// spend takes relayed bytes from a game's allowance and the server's, with s.mu held.
func (s *service) spend(r *room, size int) bool {
	now := time.Now()
	if (r.bandwidth != nil && !r.bandwidth.has(float64(size), now)) ||
		(s.total != nil && !s.total.has(float64(size), now)) {
		r.dropped++
		s.dropped++
		return false
	}
	for _, b := range []*bucket{r.bandwidth, s.total} {
		if b != nil {
			b.take(float64(size), now)
		}
	}
	r.relayed += uint64(size)
	s.relayed += uint64(size)
	return true
}

func (r *virtualRelay) LocalAddr() net.Addr              { return r.address }
func (r *virtualRelay) SetDeadline(time.Time) error      { return nil }
func (r *virtualRelay) SetReadDeadline(time.Time) error  { return nil }
func (r *virtualRelay) SetWriteDeadline(time.Time) error { return nil }

type socketRelay struct {
	net.PacketConn
	service *service
	owner   *member
	used    atomic.Int64
	holding holding
}

func (r *socketRelay) lastUsed() int64 { return r.used.Load() }
func (r *socketRelay) held() *holding  { return &r.holding }
func (r *socketRelay) shut()           { _ = r.PacketConn.Close() }

func (r *socketRelay) Close() error {
	r.service.mu.Lock()
	r.owner.relays = slices.DeleteFunc(r.owner.relays, func(other relay) bool { return other == relay(r) })
	r.service.mu.Unlock()
	return r.PacketConn.Close()
}

func (r *socketRelay) WriteTo(data []byte, to net.Addr) (int, error) {
	r.service.mu.Lock()
	ok := r.service.mayReach(to) && r.service.spend(r.owner.room, len(data))
	r.service.mu.Unlock()
	if !ok {
		return len(data), nil
	}
	r.used.Store(time.Now().UnixNano())
	return r.PacketConn.WriteTo(data, to)
}

// allocated notes which address an allocation was made from.
func (s *service) allocated(client, _ net.Addr, _, userID, _ string, relayed net.Addr, _ int) {
	address, ok := relayed.(*net.UDPAddr)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if owner := s.users[userID]; owner != nil {
		for _, r := range owner.relays {
			if r.held().port == address.Port {
				r.held().client = client.String()
			}
		}
	}
}

// forgetAbandoned frees an allocation whose address a new socket has taken over. Clients that
// change path leave allocations behind, and a NAT may later give a new socket the same public
// port, whose request pion would then refuse (437) for as long as the old one lasts. Only a socket
// without an allocation asks for one without credentials; as that is easy to forge, an allocation
// that has carried data lately is left alone.
func (s *service) forgetAbandoned(packet []byte, from *net.UDPAddr) {
	if !stun.IsMessage(packet) {
		return
	}
	message := &stun.Message{Raw: append([]byte(nil), packet...)}
	if message.Decode() != nil || message.Type != stun.NewType(stun.MethodAllocate, stun.ClassRequest) ||
		message.Contains(stun.AttrMessageIntegrity) {
		return
	}
	client := from.String()
	before := time.Now().Add(-abandonedAfter).UnixNano()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, owner := range s.users {
		owner.relays = slices.DeleteFunc(owner.relays, func(r relay) bool {
			if r.held().client != client || r.lastUsed() > before {
				return false
			}
			r.shut()
			return true
		})
	}
}

// permit decides which peers a player may name. Each one named costs pion memory, so those from
// one address are counted. Inside the server any may be named, as nothing but the other side of the
// game can be reached. With real ports: only the addresses of players of the same game, and the
// server itself.
func (s *service) permit(client net.Addr, peer net.IP) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	from, ok := client.(*net.UDPAddr)
	if !ok || (s.opts.relayMin != 0 && !s.sameGame(from.IP, peer)) {
		return false
	}
	ip := from.IP.String()
	named := s.peers[ip]
	if named == nil {
		if len(s.peers) >= maxTracked {
			return false
		}
		named = map[string]bool{}
		s.peers[ip] = named
	}
	if !named[peer.String()] {
		if len(named) >= maxPeers {
			return false
		}
		named[peer.String()] = true
	}
	return true
}

func (s *service) sameGame(from, peer net.IP) bool {
	for _, r := range s.rooms {
		members := []*member{r.host}
		for _, guest := range r.guests {
			members = append(members, guest)
		}
		if !slices.ContainsFunc(members, func(m *member) bool { return m.address.IP.Equal(from) }) {
			continue
		}
		if peer.Equal(s.publicIP) ||
			slices.ContainsFunc(members, func(m *member) bool { return m.address.IP.Equal(peer) }) {
			return true
		}
	}
	return false
}

// mayReach keeps a real relay port from sending to anything else the server itself listens on.
func (s *service) mayReach(to net.Addr) bool {
	address, ok := to.(*net.UDPAddr)
	return ok && (!address.IP.Equal(s.publicIP) ||
		(address.Port >= int(s.opts.relayMin) && address.Port <= int(s.opts.relayMax)))
}

type relayGenerator struct {
	service *service
	bind    string
}

func (g *relayGenerator) Validate() error { return nil }

func (g *relayGenerator) AllocatePacketConn(config turn.AllocateListenerConfig) (net.PacketConn, net.Addr, error) {
	s := g.service
	s.mu.Lock()
	defer s.mu.Unlock()
	owner := s.users[config.UserID]
	if owner == nil {
		return nil, nil, errors.New("no such player")
	}
	// a client that changes path leaves allocations behind: the longest unused make way
	for len(owner.relays) >= s.opts.maxRelays {
		oldest := slices.MinFunc(owner.relays, func(a, b relay) int {
			return int(max(-1, min(1, a.lastUsed()-b.lastUsed())))
		})
		oldest.shut()
		owner.relays = slices.DeleteFunc(owner.relays, func(other relay) bool { return other == oldest })
	}
	if s.opts.relayMin != 0 {
		return g.allocateSocket(owner)
	}
	for s.virtual[s.nextPort] != nil || s.nextPort > 65535 {
		if s.nextPort++; s.nextPort > 65535 {
			s.nextPort = firstVirtualPort
		}
	}
	r := &virtualRelay{service: s, owner: owner, address: &net.UDPAddr{IP: virtualIP, Port: s.nextPort},
		queue: make(chan datagram, virtualQueue), closed: make(chan struct{})}
	r.used.Store(time.Now().UnixNano())
	r.holding.port = s.nextPort
	if s.nextPort++; s.nextPort > 65535 {
		s.nextPort = firstVirtualPort
	}
	s.virtual[r.address.Port] = r
	owner.relays = append(owner.relays, r)
	return r, r.address, nil
}

func (g *relayGenerator) allocateSocket(owner *member) (net.PacketConn, net.Addr, error) {
	s := g.service
	if s.publicIP == nil {
		return nil, nil, errors.New("public address not known")
	}
	for port := int(s.opts.relayMin); port <= int(s.opts.relayMax); port++ {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(g.bind), Port: port})
		if err != nil {
			continue
		}
		r := &socketRelay{PacketConn: conn, service: s, owner: owner}
		r.used.Store(time.Now().UnixNano())
		r.holding.port = port
		owner.relays = append(owner.relays, r)
		return r, &net.UDPAddr{IP: s.publicIP, Port: port}, nil
	}
	return nil, nil, os.ErrExist // every relay port is taken
}

func (g *relayGenerator) AllocateListener(turn.AllocateListenerConfig) (net.Listener, net.Addr, error) {
	return nil, nil, errors.New("TCP is not relayed")
}

func (g *relayGenerator) AllocateConn(turn.AllocateConnConfig) (net.Conn, error) {
	return nil, errors.New("TCP is not relayed")
}
