package main

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func testService(t *testing.T, opts options) *service {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	return newService(socket, []byte("a test password"), opts)
}

func at(last byte, port int) *net.UDPAddr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, last).To4(), Port: port}
}

func host(s *service, address *net.UDPAddr, ident byte, now time.Time) {
	body := make([]byte, 54)
	copy(body, s.cookie(address, now.Unix()/cookieSeconds))
	body[18] = ident
	copy(body[38:], s.mac([]byte{msgHost}, body[:38]))
	s.onHost(body, address, now)
}

func join(s *service, address *net.UDPAddr, room uint16, ident byte, now time.Time) {
	body := make([]byte, 50)
	copy(body, s.cookie(address, now.Unix()/cookieSeconds))
	copy(body[16:], u16(room))
	body[18] = ident
	s.onJoin(body, address, now)
}

func TestGamesPerAddress(t *testing.T) {
	s := testService(t, options{maxRooms: 16, maxRoomsPerAddress: 2})
	now := time.Now()
	for i := range byte(5) {
		host(s, at(2, 5000+int(i)), i+1, now)
	}
	if len(s.rooms) != 2 {
		t.Fatal("games from one address:", len(s.rooms))
	}
	host(s, at(3, 5000), 9, now)
	if len(s.rooms) != 3 {
		t.Fatal("another address was refused")
	}
	unlimited := testService(t, options{maxRooms: 16})
	for i := range byte(5) {
		host(unlimited, at(2, 5000+int(i)), i+1, now)
	}
	if len(unlimited.rooms) != 5 {
		t.Fatal("games without a limit:", len(unlimited.rooms))
	}
}

func TestGuesses(t *testing.T) {
	s := testService(t, options{maxRooms: 16, maxGuests: 4, joinTries: 100, guessInterval: 5 * time.Second})
	now := time.Now()
	host(s, at(2, 5000), 1, now)
	var number uint16
	for n := range s.rooms {
		number = n
	}
	wrong, other := (number+1)%numRooms, (number+2)%numRooms
	guests := func() int { return len(s.rooms[number].guests) }

	join(s, at(3, 6000), wrong, 1, now)
	join(s, at(3, 6000), number, 1, now.Add(time.Second))
	if guests() != 0 {
		t.Fatal("another game could be tried at once after a miss")
	}
	// asking for the same one again neither costs nor extends the wait
	join(s, at(3, 6000), wrong, 1, now.Add(4*time.Second))
	join(s, at(3, 6000), other, 1, now.Add(4*time.Second))
	if s.misses[at(3, 0).IP.String()].room != wrong {
		t.Fatal("a second guess within the wait was looked at")
	}
	join(s, at(4, 6000), number, 2, now.Add(time.Second))
	if guests() != 1 {
		t.Fatal("another address had to wait")
	}
	join(s, at(3, 6000), number, 1, now.Add(5*time.Second))
	if guests() != 2 {
		t.Fatal("no game after the wait:", guests())
	}
}

func TestGuestsPerAddress(t *testing.T) {
	s := testService(t, options{maxRooms: 16, maxGuests: 4, maxGuestsPerAddress: 2, joinTries: 100})
	now := time.Now()
	host(s, at(2, 5000), 1, now)
	var r *room
	for _, one := range s.rooms {
		r = one
	}
	for i := range byte(4) {
		join(s, at(3, 6000+int(i)), r.number, i+1, now)
	}
	if len(r.guests) != 2 {
		t.Fatal("guests from one address:", len(r.guests))
	}
}

func TestRelayCaps(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		opts     options
		from, to int // bytes that may pass: at least, at most
	}{
		{options{rate: 100000}, 100000, 140000},    // 65536 of burst each, two games
		{options{totalRate: 100000}, 60000, 70000}, // 65536 of burst for both
		{options{}, 200000, 200000},                // no limit
	} {
		s := testService(t, c.opts)
		passed := 0
		for _, r := range []*room{{}, {}} {
			if c.opts.rate > 0 {
				r.bandwidth = rateBucket(c.opts.rate, now)
			}
			for range 100 {
				if s.spend(r, 1000) {
					passed += 1000
				}
			}
		}
		if passed < c.from || passed > c.to {
			t.Fatalf("%+v: %d bytes passed", c.opts, passed)
		}
	}
}

func TestPeersAndRequests(t *testing.T) {
	s := testService(t, options{maxRooms: 16})
	client := at(2, 5000)
	host(s, client, 1, time.Now())
	allowed := 0
	for i := range 1000 {
		if s.permit(client, net.IPv4(10, 0, byte(i>>8), byte(i))) {
			allowed++
		}
	}
	if allowed != maxPeers {
		t.Fatal("peers one address could name:", allowed)
	}
	request, data := make([]byte, 20), make([]byte, 20)
	data[0] = 0x40 // channel data
	requests, relayed := 0, 0
	for range 1000 {
		if s.stunAllowed(request, client) {
			requests++
		}
		if s.stunAllowed(data, client) {
			relayed++
		}
	}
	if requests > stunBurst+10 || relayed != 1000 {
		t.Fatal("requests", requests, "relayed", relayed)
	}
}

func TestRealPortsReachOnlyTheirRange(t *testing.T) {
	s := testService(t, options{relayMin: 50000, relayMax: 50100, publicIP: net.IPv4(127, 0, 0, 9).To4()})
	s.publicIP = s.opts.publicIP
	if s.publicIP == nil || s.mayReach(at(9, 22)) || !s.mayReach(at(9, 50000)) || !s.mayReach(at(8, 22)) {
		t.Fatal("the server's own ports")
	}
}

func TestFailedJoins(t *testing.T) {
	s := testService(t, options{maxRooms: 16, maxGuests: 4, maxFailedJoins: 3, joinTries: 100})
	now := time.Now()
	host(s, at(2, 5000), 1, now)
	var r *room
	for _, one := range s.rooms {
		r = one
	}
	attacker, partner := at(3, 6000), at(4, 6000)
	enter := func(address *net.UDPAddr, ident byte) *member {
		before := r.nextMember
		join(s, address, r.number, ident, now)
		return r.guests[before]
	}
	for i := range byte(3) {
		guest := enter(attacker, i+1)
		if guest == nil {
			t.Fatal("refused too soon, at join", i+1)
		}
		join(s, attacker, r.number, i+1, now) // the same guest asking again counts once
		s.dropMember(guest, "left")
	}
	if enter(attacker, 4) != nil {
		t.Fatal("a fourth join without being let in")
	}
	// let in, an address starts afresh
	for i := range byte(6) {
		guest := enter(partner, 10+i)
		if guest == nil {
			t.Fatal("the partner was refused at join", i+1)
		}
		body := make([]byte, 128)
		copy(body, r.host.token[:])
		copy(body[8:], u32(guest.number))
		binary.BigEndian.PutUint64(body[12:], uint64(i)+1)
		copy(body[20:], s.mac([]byte{msgAdmit}, body[:20]))
		s.onAdmit(body, r.host.address, now)
		if !guest.admitted {
			t.Fatal("not admitted")
		}
		s.dropMember(guest, "left")
	}
}
