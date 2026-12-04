package main

import (
	"net"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/turn/v5"
)

// A socket that gets the public address of an abandoned allocation must be able to allocate, and
// a request without credentials must not cost anyone an allocation in use.
func TestAllocateOnAbandonedAddress(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := newService(socket, []byte("password"), options{maxRelays: 8})
	player := &member{user: "player", password: "secret", admitted: true, room: &room{}}
	s.users[player.user] = player
	loggers := logging.NewDefaultLoggerFactory()
	loggers.DefaultLogLevel = logging.LogLevelDisabled
	server, err := newTURNServer(s, socket, "127.0.0.1", loggers)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	// a new socket and client at the same address each time; the allocation is never released
	allocate := func() error {
		conn, err := net.ListenUDP("udp4", local)
		if err != nil {
			t.Fatal(err)
		}
		local = conn.LocalAddr().(*net.UDPAddr)
		address := socket.LocalAddr().String()
		client, err := turn.NewClient(&turn.ClientConfig{STUNServerAddr: address, TURNServerAddr: address,
			Conn: conn, Username: player.user, Password: player.password, Realm: realm, LoggerFactory: loggers})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		defer client.Close()
		if err := client.Listen(); err != nil {
			t.Fatal(err)
		}
		_, err = client.Allocate()
		return err
	}
	held := func() int {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(player.relays)
	}

	if err := allocate(); err != nil {
		t.Fatal("first allocation:", err)
	}
	if err := allocate(); err == nil {
		t.Fatal("an allocation just used was given up")
	}
	if held() != 1 {
		t.Fatal("allocations held:", held())
	}
	s.mu.Lock()
	player.relays[0].(*virtualRelay).used.Store(time.Now().Add(-2 * abandonedAfter).UnixNano())
	s.mu.Unlock()
	if err := allocate(); err != nil {
		t.Fatal("allocation at an abandoned address:", err)
	}
	if held() != 1 {
		t.Fatal("allocations held:", held())
	}
}
