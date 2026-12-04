package main

// The code service: rooms named by the two first characters of a game's code, and the
// forwarding of the two games' messages. It shares the UDP port with STUN and TURN.
//
// Its messages are 0xC5, version, type, 0 and then the fields below (integers big-endian).
// 0xC5 starts neither a STUN message (top bits 00) nor TURN channel data (01).
// A request is never smaller than its reply, and nothing is sent to an address that has not
// returned a cookie (except the cookie itself, which is smaller than the request for it).
//
//	HELLO    nonce[8] padding to 64          -> COOKIE nonce[8] cookie[16]
//	HOST     cookie[16] room[2] host_id[16] server_ip[4] mac[16]
//	                                         -> ROOM room[2] token[8] ip[4] port[2]
//	JOIN     cookie[16] room[2] guest_id[16] padding[16]
//	                                         -> JOINED room[2] token[8] member[4] ip[4] port[2]
//	                                            NO_HOST room[2]
//	FORWARD  token[8] member[4] data         -> FORWARD member[4] data         (to the other side)
//	ADMIT    token[8] member[4] count[8] mac[16] padding[92]
//	                                         -> ADMITTED member[4] user[16] password[32]  (to both,
//	                                            each its own TURN credentials)
//	KEEP     token[8] padding[24]            -> KEPT uptime_ms[4] cpu_ms[4] bytes[8] dropped[4] relays[4]
//	LEAVE    token[8]
//	                                            ERROR code[1]
//
// In FORWARD a host names the guest by member number; a guest sends 0.
// A host's mac is BLAKE2b-128 keyed with BLAKE2b-256(password), over type + cookie + room +
// host_id + server_ip for HOST, and over type + token + member + count for ADMIT. The count
// must go up.

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"log"
	"net"
	"sync"
	"time"

	"github.com/pion/turn/v5"
	"golang.org/x/crypto/blake2b"
)

const (
	magic   = 0xc5
	version = 2

	msgHello    = 1
	msgCookie   = 2
	msgHost     = 3
	msgRoom     = 4
	msgJoin     = 5
	msgJoined   = 6
	msgNoHost   = 7
	msgForward  = 8
	msgAdmit    = 9
	msgAdmitted = 10
	msgKeep     = 11
	msgKept     = 12
	msgLeave    = 13
	msgError    = 14

	errPassword = 1
	errFull     = 2
	errTooMany  = 3
	errVersion  = 4
	errBlocked  = 5 // this address has entered the room too often without being let in

	numRooms      = 32768 // three characters of a game's code
	helloSize     = 64
	maxForward    = 1200
	cookieSeconds = 60
	maxTracked    = 4096

	maxReadErrors   = 100
	proofTime       = time.Minute // for a guest to be let in by the host
	maxPeers        = 128         // peer addresses the players at one address may name
	maxUnproven     = 4096        // addresses a room keeps count of
	stunRate        = 30          // STUN and TURN requests a second from one player's address
	stunBurst       = 120
	strangerRate    = 20 // and from an address that has not joined anything
	strangerBurst   = 40
	allStrangers    = 100 // all such addresses together
	allStrangerPeak = 200
)

// rateBucket limits bytes a second, with room for a short burst.
func rateBucket(rate int, now time.Time) *bucket {
	return newBucket(float64(rate), float64(max(rate/4, 65536)), now)
}

type bucket struct {
	rate, burst, level float64
	then               time.Time
}

func newBucket(rate, burst float64, now time.Time) *bucket {
	return &bucket{rate: rate, burst: burst, level: burst, then: now}
}

func (b *bucket) has(amount float64, now time.Time) bool {
	b.level = min(b.burst, b.level+now.Sub(b.then).Seconds()*b.rate)
	b.then = now
	return b.level >= amount
}

func (b *bucket) take(amount float64, now time.Time) bool {
	if !b.has(amount, now) {
		return false
	}
	b.level -= amount
	return true
}

type member struct {
	room     *room
	number   uint32 // 0: the host
	ident    [16]byte
	address  *net.UDPAddr
	joined   time.Time
	token    [8]byte
	user     string // TURN credentials, good once admitted and until the member is gone
	password string
	heard    time.Time
	admitted bool
	gone     bool
	forwards *bucket
	relays   []relay
}

type room struct {
	number     uint16
	host       *member
	guests     map[uint32]*member
	nextMember uint32
	admitCount uint64
	bandwidth  *bucket // nil: no limit
	relayed    uint64
	dropped    uint32
	unproven   map[string]int // by IP address: guests who entered and have not been let in since
}

type tryKey struct {
	kind string
	ip   string
}

type miss struct {
	room uint16
	when time.Time
}

type service struct {
	mu        sync.Mutex
	socket    *net.UDPConn
	key       []byte
	cookieKey []byte
	opts      options
	started   time.Time
	publicIP  net.IP
	rooms     map[uint16]*room
	tokens    map[[8]byte]*member
	users     map[string]*member
	addresses map[string]int // members per IP address
	tries     map[tryKey]*bucket
	virtual   map[int]*virtualRelay // by port of the virtual address
	strangers *bucket
	stun      map[string]*bucket         // STUN and TURN requests, by IP address
	misses    map[string]miss            // by IP address: the last guess at a room that was not there
	peers     map[string]map[string]bool // by IP address: the peer addresses named from it
	total     *bucket                    // all relaying, nil: no limit
	nextPort  int
	relayed   uint64
	dropped   uint64
	junk      uint64
}

func randomBytes(out []byte) {
	if _, err := rand.Read(out); err != nil {
		log.Fatal(err)
	}
}

func newService(socket *net.UDPConn, password []byte, opts options) *service {
	key := blake2b.Sum256(password)
	s := &service{
		socket:    socket,
		key:       key[:],
		cookieKey: make([]byte, 32),
		opts:      opts,
		started:   time.Now(),
		publicIP:  opts.publicIP,
		rooms:     map[uint16]*room{},
		tokens:    map[[8]byte]*member{},
		users:     map[string]*member{},
		addresses: map[string]int{},
		tries:     map[tryKey]*bucket{},
		virtual:   map[int]*virtualRelay{},
		nextPort:  firstVirtualPort,
		strangers: newBucket(allStrangers, allStrangerPeak, time.Now()),
		stun:      map[string]*bucket{},
		misses:    map[string]miss{},
		peers:     map[string]map[string]bool{},
	}
	if opts.totalRate > 0 {
		s.total = rateBucket(opts.totalRate, time.Now())
	}
	randomBytes(s.cookieKey)
	return s
}

// sharedPort is the one socket as pion/turn sees it: the code service's packets are taken out.
type sharedPort struct {
	*net.UDPConn
	service *service
	errors  int // reads that failed in a row
}

// ReadFrom returns an error only once the socket is closed: pion stops listening for good at any,
// and one bad datagram can cause one. A socket that only fails ends the program, to be restarted.
func (p *sharedPort) ReadFrom(buffer []byte) (int, net.Addr, error) {
	for {
		n, address, err := p.UDPConn.ReadFromUDP(buffer)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return n, address, err
			}
			if p.errors++; p.errors > maxReadErrors {
				log.Fatalf("cannot read from the socket: %v", err)
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		p.errors = 0
		if n > 0 && buffer[0] == magic {
			p.service.handle(buffer[:n], address)
		} else if p.service.stunAllowed(buffer[:n], address) {
			p.service.forgetAbandoned(buffer[:n], address)
			return n, address, nil
		}
	}
}

// stunAllowed limits STUN and TURN. Requests make pion work and remember things, so a player's
// address gets a generous number a second; what is relayed is not a request and is limited by the
// bandwidth instead. Addresses that have not joined anything get little, each and together: pion
// answers them, so with a forged source they could be used against someone else. Players join
// before they use either. It is not nothing, because some networks give a player's second socket
// another public address.
func (s *service) stunAllowed(packet []byte, address *net.UDPAddr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ip, now := address.IP.String(), time.Now()
	if s.addresses[ip] > 0 {
		return !isRequest(packet) || take(s.stun, ip, stunRate, stunBurst, now)
	}
	return take(s.stun, ip, strangerRate, strangerBurst, now) && s.strangers.take(1, now)
}

func isRequest(packet []byte) bool {
	// a STUN message starts with two zero bits, and its class bits are 0 for a request
	return len(packet) >= 20 && packet[0]&0xc1 == 0 && packet[1]&0x10 == 0
}

// take takes one from the bucket of that key, which it makes if needed. A full table forgets
// another to make room, so that filling it stops nobody.
func take[K comparable](table map[K]*bucket, key K, perSecond, burst float64, now time.Time) bool {
	b := table[key]
	if b == nil {
		for other := range table {
			if len(table) < maxTracked {
				break
			}
			delete(table, other)
		}
		b = newBucket(perSecond, burst, now)
		table[key] = b
	}
	return b.take(1, now)
}

func (s *service) allow(kind, ip string, perMinute, burst float64, now time.Time) bool {
	return take(s.tries, tryKey{kind, ip}, perMinute/60, burst, now)
}

// mayGuess says whether this address may try that room now. One that was not there costs the
// address a wait before it can try another; asking for the same one again tells it nothing new.
func (s *service) mayGuess(ip string, number uint16, now time.Time) bool {
	last, missed := s.misses[ip]
	return !missed || last.room == number || now.Sub(last.when) >= s.opts.guessInterval
}

func (s *service) missed(ip string, number uint16, now time.Time) {
	if s.opts.guessInterval <= 0 {
		return
	}
	last, missed := s.misses[ip]
	if missed && last.room == number && now.Sub(last.when) < s.opts.guessInterval {
		return
	}
	for other := range s.misses {
		if missed || len(s.misses) < maxTracked {
			break
		}
		delete(s.misses, other)
	}
	s.misses[ip] = miss{number, now}
}

// roomsFrom counts the games hosted from an address.
func (s *service) roomsFrom(ip net.IP) int {
	count := 0
	for _, r := range s.rooms {
		if r.host.address.IP.Equal(ip) {
			count++
		}
	}
	return count
}

func (s *service) send(address *net.UDPAddr, kind byte, body ...[]byte) {
	packet := []byte{magic, version, kind, 0}
	for _, part := range body {
		packet = append(packet, part...)
	}
	if _, err := s.socket.WriteToUDP(packet, address); err != nil {
		s.dropped++
	}
}

func (s *service) mac(parts ...[]byte) []byte {
	h, err := blake2b.New(16, s.key)
	if err != nil {
		log.Fatal(err)
	}
	for _, part := range parts {
		h.Write(part)
	}
	return h.Sum(nil)
}

func (s *service) cookie(address *net.UDPAddr, window int64) []byte {
	h, err := blake2b.New(16, s.cookieKey)
	if err != nil {
		log.Fatal(err)
	}
	h.Write(address.IP.To4())
	var rest [10]byte
	binary.BigEndian.PutUint16(rest[:], uint16(address.Port))
	binary.BigEndian.PutUint64(rest[2:], uint64(window))
	h.Write(rest[:])
	return h.Sum(nil)
}

func (s *service) cookieOK(cookie []byte, address *net.UDPAddr, now time.Time) bool {
	window := now.Unix() / cookieSeconds
	return hmac.Equal(cookie, s.cookie(address, window)) || hmac.Equal(cookie, s.cookie(address, window-1))
}

func sameAddress(a, b *net.UDPAddr) bool {
	return a.Port == b.Port && a.IP.Equal(b.IP)
}

func (s *service) member(token []byte, address *net.UDPAddr) *member {
	m := s.tokens[[8]byte(token)]
	if m != nil && sameAddress(m.address, address) {
		return m
	}
	return nil
}

func (s *service) newMember(r *room, number uint32, ident []byte, address *net.UDPAddr, now time.Time) *member {
	m := &member{room: r, number: number, ident: [16]byte(ident), address: address, heard: now, joined: now,
		forwards: newBucket(50, 100, now)}
	randomBytes(m.token[:])
	var secret [24]byte
	randomBytes(secret[:])
	m.user = hex.EncodeToString(secret[:8])
	m.password = hex.EncodeToString(secret[8:])
	s.tokens[m.token] = m
	s.users[m.user] = m
	s.addresses[address.IP.String()]++
	return m
}

func (s *service) countAddress(address *net.UDPAddr, change int) {
	ip := address.IP.String()
	if s.addresses[ip] += change; s.addresses[ip] <= 0 {
		delete(s.addresses, ip)
		delete(s.peers, ip)
	}
}

func (s *service) moveMember(m *member, address *net.UDPAddr, now time.Time) {
	s.countAddress(m.address, -1)
	s.countAddress(address, 1)
	m.address, m.heard = address, now
}

func (s *service) forget(m *member) {
	m.gone = true
	delete(s.tokens, m.token)
	delete(s.users, m.user)
	s.countAddress(m.address, -1)
	for _, r := range m.relays {
		r.shut()
	}
	m.relays = nil
}

func (s *service) dropMember(m *member, why string) {
	r := m.room
	s.forget(m)
	if m.number != 0 {
		delete(r.guests, m.number)
		log.Printf("room %d: guest %d %s", r.number, m.number, why)
		return
	}
	for _, guest := range r.guests {
		s.forget(guest)
	}
	delete(s.rooms, r.number)
	log.Printf("room %d: host %s, room closed", r.number, why)
}

func (s *service) housekeeping() {
	nextReport := time.Now()
	var reported [3]uint64
	for range time.Tick(time.Second) {
		s.mu.Lock()
		now := time.Now()
		for _, m := range s.tokens {
			if !m.gone && now.Sub(m.heard) > s.opts.idle {
				s.dropMember(m, "silent")
			} else if !m.gone && m.number != 0 && !m.admitted && now.Sub(m.joined) > proofTime {
				s.dropMember(m, "never let in")
			}
		}
		for key, b := range s.tries {
			if now.Sub(b.then) > 2*time.Minute {
				delete(s.tries, key)
			}
		}
		for ip, b := range s.stun {
			if now.Sub(b.then) > 2*time.Minute {
				delete(s.stun, ip)
			}
		}
		for ip, last := range s.misses {
			if now.Sub(last.when) >= s.opts.guessInterval {
				delete(s.misses, ip)
			}
		}
		if !now.Before(nextReport) {
			nextReport = now.Add(s.opts.report)
			counts := [3]uint64{s.relayed, s.dropped, s.junk}
			if len(s.tokens) > 0 || counts != reported {
				reported = counts
				log.Printf("rooms %d, players %d, relayed %d bytes, dropped %d, junk %d, cpu %.1f s",
					len(s.rooms), len(s.tokens), s.relayed, s.dropped, s.junk, float64(cpuMillis())/1000)
			}
		}
		s.mu.Unlock()
	}
}

type handler struct {
	smallest, largest int
	run               func(s *service, body []byte, address *net.UDPAddr, now time.Time)
}

var handlers = map[byte]handler{
	msgHost:    {54, 54, (*service).onHost},
	msgJoin:    {50, 50, (*service).onJoin},
	msgForward: {13, 12 + maxForward, (*service).onForward},
	msgAdmit:   {128, 128, (*service).onAdmit},
	msgKeep:    {32, 32, (*service).onKeep},
	msgLeave:   {8, 8, (*service).onLeave},
}

func (s *service) handle(data []byte, address *net.UDPAddr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(data) < 4 {
		s.junk++
		return
	}
	kind, body, now := data[2], data[4:], time.Now()
	if kind == msgHello {
		switch {
		case len(data) < helloSize:
			s.junk++
		case data[1] != version:
			s.send(address, msgError, []byte{errVersion})
		default:
			s.send(address, msgCookie, body[:8], s.cookie(address, now.Unix()/cookieSeconds))
		}
		return
	}
	h, known := handlers[kind]
	if data[1] != version || !known || len(body) < h.smallest || len(body) > h.largest {
		s.junk++
		return
	}
	h.run(s, body, address, now)
}

func u16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func u64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

func (s *service) onHost(body []byte, address *net.UDPAddr, now time.Time) {
	cookie, number := body[:16], binary.BigEndian.Uint16(body[16:])
	ident, mac := body[18:34], body[38:54]
	if !s.cookieOK(cookie, address, now) {
		return
	}
	ip := address.IP.String()
	if wrong := s.tries[tryKey{"password", ip}]; wrong != nil && !wrong.has(1, now) {
		s.send(address, msgError, []byte{errTooMany})
		return
	}
	if !hmac.Equal(mac, s.mac([]byte{msgHost}, body[:38])) {
		code := byte(errPassword)
		if !s.allow("password", ip, 5, 5, now) {
			code = errTooMany
		}
		s.send(address, msgError, []byte{code})
		return
	}
	var r *room
	for _, other := range s.rooms {
		if other.host.ident == [16]byte(ident) {
			r = other
		}
	}
	if r != nil {
		s.moveMember(r.host, address, now)
	} else {
		if len(s.rooms) >= s.opts.maxRooms {
			s.send(address, msgError, []byte{errFull})
			return
		}
		if s.opts.maxRoomsPerAddress > 0 && s.roomsFrom(address.IP) >= s.opts.maxRoomsPerAddress {
			s.send(address, msgError, []byte{errTooMany})
			return
		}
		for number >= numRooms || s.rooms[number] != nil {
			var random [2]byte
			randomBytes(random[:])
			number = binary.BigEndian.Uint16(random[:]) % numRooms
		}
		r = &room{number: number, guests: map[uint32]*member{}, nextMember: 1, unproven: map[string]int{}}
		if s.opts.rate > 0 {
			r.bandwidth = rateBucket(s.opts.rate, now)
		}
		r.host = s.newMember(r, 0, ident, address, now)
		s.rooms[number] = r
		log.Printf("room %d: opened by %s", number, address)
	}
	s.send(address, msgRoom, u16(r.number), r.host.token[:], address.IP.To4(), u16(uint16(address.Port)))
}

func (s *service) onJoin(body []byte, address *net.UDPAddr, now time.Time) {
	cookie, number, ident := body[:16], binary.BigEndian.Uint16(body[16:]), body[18:34]
	if !s.cookieOK(cookie, address, now) {
		return
	}
	r := s.rooms[number]
	var guest *member
	if r != nil {
		for _, other := range r.guests {
			if other.ident == [16]byte(ident) {
				guest = other
			}
		}
	}
	if guest != nil {
		s.moveMember(guest, address, now)
	} else {
		ip := address.IP.String()
		if !s.mayGuess(ip, number, now) ||
			!s.allow("join", ip, float64(s.opts.joinTries), float64(s.opts.joinTries), now) {
			s.send(address, msgError, []byte{errTooMany})
			return
		}
		if r == nil {
			s.missed(ip, number, now)
			s.send(address, msgNoHost, u16(number))
			return
		}
		if s.opts.maxFailedJoins > 0 && r.unproven[ip] >= s.opts.maxFailedJoins {
			s.send(address, msgError, []byte{errBlocked})
			return
		}
		if s.opts.maxGuestsPerAddress > 0 {
			var same, idle []*member
			for _, other := range r.guests {
				if other.address.IP.Equal(address.IP) {
					same = append(same, other)
					if !other.admitted && now.Sub(other.heard) > 5*time.Second {
						idle = append(idle, other)
					}
				}
			}
			if len(same) >= s.opts.maxGuestsPerAddress {
				if len(idle) == 0 {
					s.send(address, msgError, []byte{errTooMany})
					return
				}
				s.dropMember(idle[0], "replaced")
			}
		}
		if len(r.guests) >= s.opts.maxGuests {
			// the quietest guest that was never let in makes way, so strangers cannot hold the room
			var quietest *member
			for _, other := range r.guests {
				if !other.admitted && now.Sub(other.heard) > 5*time.Second &&
					(quietest == nil || other.heard.Before(quietest.heard)) {
					quietest = other
				}
			}
			if quietest == nil {
				s.send(address, msgError, []byte{errFull})
				return
			}
			s.dropMember(quietest, "replaced")
		}
		guest = s.newMember(r, r.nextMember, ident, address, now)
		r.nextMember++
		r.guests[guest.number] = guest
		r.count(ip)
		log.Printf("room %d: guest %d from %s", number, guest.number, address)
	}
	s.send(address, msgJoined, u16(number), guest.token[:], u32(guest.number), address.IP.To4(),
		u16(uint16(address.Port)))
}

// count notes one more guest from an address who has yet to be let in.
func (r *room) count(ip string) {
	if _, known := r.unproven[ip]; !known && len(r.unproven) >= maxUnproven {
		for other := range r.unproven { // any one: refusing newcomers would shut out the partner
			delete(r.unproven, other)
			break
		}
	}
	r.unproven[ip]++
}

// other is where a message from m goes, and the member number it arrives with.
func other(m *member, number uint32) (*member, uint32) {
	if m.number != 0 {
		return m.room.host, m.number
	}
	return m.room.guests[number], 0
}

func (s *service) onForward(body []byte, address *net.UDPAddr, now time.Time) {
	m := s.member(body[:8], address)
	if m == nil || !m.forwards.take(1, now) {
		return
	}
	m.heard = now
	if target, number := other(m, binary.BigEndian.Uint32(body[8:])); target != nil && s.spend(m.room, len(body)-12) {
		s.send(target.address, msgForward, u32(number), body[12:])
	}
}

func (s *service) onAdmit(body []byte, address *net.UDPAddr, now time.Time) {
	host := s.member(body[:8], address)
	if host == nil || host.number != 0 || !hmac.Equal(body[20:36], s.mac([]byte{msgAdmit}, body[:20])) {
		return
	}
	r := host.room
	number, count := binary.BigEndian.Uint32(body[8:]), binary.BigEndian.Uint64(body[12:])
	guest := r.guests[number]
	if guest == nil || count <= r.admitCount {
		return
	}
	r.admitCount = count
	host.heard = now
	host.admitted, guest.admitted = true, true
	delete(r.unproven, guest.address.IP.String())
	for _, target := range []*member{host, guest} {
		s.send(target.address, msgAdmitted, u32(number), []byte(target.user), []byte(target.password))
	}
}

func (s *service) onKeep(body []byte, address *net.UDPAddr, now time.Time) {
	m := s.member(body[:8], address)
	if m == nil {
		return
	}
	m.heard = now
	s.send(address, msgKept, u32(uint32(now.Sub(s.started).Milliseconds())), u32(cpuMillis()),
		u64(m.room.relayed), u32(m.room.dropped), u32(uint32(len(m.relays))))
}

func (s *service) onLeave(body []byte, address *net.UDPAddr, _ time.Time) {
	if m := s.member(body, address); m != nil {
		s.dropMember(m, "left")
	}
}

// authenticate gives pion/turn the key of a member the host has let in. There are no accounts:
// the credentials were made when the member joined and die with it.
func (s *service) authenticate(request *turn.RequestAttributes) (string, []byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.users[request.Username]
	if m == nil || !m.admitted {
		return "", nil, false
	}
	return m.user, turn.GenerateAuthKey(m.user, realm, m.password), true
}
