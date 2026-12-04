// Play server for Duumviri co-op: introduces two games and gives them STUN and TURN.
// Phase 0 prototype. One UDP port, one static binary, nothing stored but the password.
// It logs no passwords, codes or payloads.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pion/logging"
	"github.com/pion/turn/v5"
)

const realm = "augustus"

type options struct {
	maxRooms       int
	maxGuests      int
	maxRelays      int
	rate           int
	totalRate      int
	joinTries      int
	maxFailedJoins int
	idle           time.Duration
	report         time.Duration
	relayMin       uint16
	relayMax       uint16
	publicIP       net.IP
	passwordFile   string

	maxRoomsPerAddress  int
	maxGuestsPerAddress int
	guessInterval       time.Duration
}

func main() {
	bind := flag.String("bind", "0.0.0.0", "IPv4 address to listen on")
	port := flag.Int("port", 7734, "the one UDP port")
	passwordFile := flag.String("password-file", "", "password for hosting; made if it does not exist "+
		"(default: $CREDENTIALS_DIRECTORY/password, else duumviri-server.password)")
	relayPorts := flag.String("relay-ports", "", "LOW-HIGH: relay through real UDP ports, as ordinary TURN "+
		"does (default: relay inside the server, no further ports)")
	publicIP := flag.String("public-ip", "", "with --relay-ports: the IPv4 address players reach this "+
		"server at, which that needs")
	opts := options{}
	flag.IntVar(&opts.maxRooms, "max-rooms", 16, "games hosted at once")
	flag.IntVar(&opts.maxGuests, "max-guests", 4, "guests per game")
	flag.IntVar(&opts.maxRelays, "max-relays", 8, "TURN allocations per player")
	flag.IntVar(&opts.rate, "rate", 1024*1024, "relayed bytes a second per game, 0: no limit")
	flag.IntVar(&opts.totalRate, "total-rate", 0, "relayed bytes a second for all games together, 0: no limit")
	flag.IntVar(&opts.maxRoomsPerAddress, "max-rooms-per-address", 2, "games hosted at once from one "+
		"address, 0: no limit")
	flag.IntVar(&opts.maxGuestsPerAddress, "max-guests-per-address", 2, "guests in one game from one "+
		"address, 0: no limit")
	flag.DurationVar(&opts.guessInterval, "guess-interval", 5*time.Second, "an address that asks for a "+
		"game that is not there waits this long before asking for another, 0: no wait")
	flag.IntVar(&opts.joinTries, "join-tries", 30, "new joins a minute per address")
	flag.IntVar(&opts.maxFailedJoins, "max-failed-joins", 3, "times one address may join a game "+
		"without being let in by its host, 0: no limit")
	flag.DurationVar(&opts.idle, "idle", 60*time.Second, "forget a silent player after this")
	flag.DurationVar(&opts.report, "report", time.Minute, "time between status lines")
	debug := flag.Bool("debug", false, "also log what the TURN part does")
	flag.Parse()
	log.SetFlags(log.LstdFlags)
	if os.Getenv("JOURNAL_STREAM") != "" {
		log.SetFlags(0)
	}

	if *relayPorts != "" {
		low, high, found := strings.Cut(*relayPorts, "-")
		a, errA := strconv.ParseUint(low, 10, 16)
		b, errB := strconv.ParseUint(high, 10, 16)
		if !found || errA != nil || errB != nil || a == 0 || b < a {
			log.Fatal("--relay-ports needs LOW-HIGH")
		}
		opts.relayMin, opts.relayMax = uint16(a), uint16(b)
	}
	if *publicIP != "" {
		if opts.publicIP = net.ParseIP(*publicIP).To4(); opts.publicIP == nil {
			log.Fatal("--public-ip needs an IPv4 address")
		}
	}

	if *relayPorts != "" && opts.publicIP == nil {
		log.Fatal("--relay-ports needs --public-ip")
	}
	if opts.maxRelays < 1 {
		log.Fatal("--max-relays needs to be at least 1")
	}

	opts.passwordFile = *passwordFile
	if opts.passwordFile == "" {
		if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
			opts.passwordFile = filepath.Join(dir, "password")
		} else {
			opts.passwordFile = "duumviri-server.password"
		}
	}
	password, err := readPassword(opts.passwordFile)
	if err != nil {
		log.Fatal(err)
	}

	address, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(*bind, strconv.Itoa(*port)))
	if err != nil {
		log.Fatal(err)
	}
	socket, err := net.ListenUDP("udp4", address)
	if err != nil {
		log.Fatal(err)
	}
	_ = socket.SetReadBuffer(4 << 20)
	_ = socket.SetWriteBuffer(4 << 20)

	service := newService(socket, password, opts)
	loggers := logging.NewDefaultLoggerFactory()
	loggers.DefaultLogLevel = logging.LogLevelDisabled
	if *debug {
		loggers.DefaultLogLevel = logging.LogLevelDebug
	}
	server, err := newTURNServer(service, socket, *bind, loggers)
	if err != nil {
		log.Fatal(err)
	}
	if opts.relayMin == 0 {
		log.Printf("play server on UDP %s, relaying inside the server (no other ports)", socket.LocalAddr())
	} else {
		log.Printf("play server on UDP %s, relaying through UDP ports %d-%d", socket.LocalAddr(),
			opts.relayMin, opts.relayMax)
	}
	go service.housekeeping()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	_ = server.Close()
}

func newTURNServer(service *service, socket *net.UDPConn, bind string, loggers logging.LoggerFactory) (*turn.Server, error) {
	return turn.NewServer(turn.ServerConfig{
		Realm:         realm,
		LoggerFactory: loggers,
		AuthHandler:   service.authenticate,
		EventHandler:  turn.EventHandler{OnAllocationCreated: service.allocated},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn:            &sharedPort{UDPConn: socket, service: service},
			RelayAddressGenerator: &relayGenerator{service: service, bind: bind},
			PermissionHandler:     service.permit,
		}},
	})
}

func readPassword(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		random := make([]byte, 18)
		if _, err := rand.Read(random); err != nil {
			return nil, err
		}
		data = []byte(base64.RawURLEncoding.EncodeToString(random) + "\n")
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, fmt.Errorf("cannot write a new password: %w", err)
		}
		if _, err = file.Write(data); err == nil {
			err = file.Close()
		}
		if err != nil {
			return nil, err
		}
		log.Printf("wrote a new password to %s: hosts need it", path)
	} else if err != nil {
		return nil, err
	}
	password := []byte(strings.TrimSpace(string(data)))
	if len(password) < 12 {
		return nil, fmt.Errorf("the password in %s is too short; delete the file to have one made", path)
	}
	return password, nil
}
