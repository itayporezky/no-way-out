package listener

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/itayporezky/no-way-out/internal/contract"
)

const (
	run      = "a1b2c3d4"
	stranger = "192.0.2.7" // 192.0.2.0/24 is reserved for examples
)

var token = contract.NewToken(run)

func newStore(t testing.TB) (*store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "arrivals.jsonl")
	s, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.file.Close() })
	return s, path
}

// kernelDropped makes the store see a list of raw sockets with this many drops.
func kernelDropped(t testing.TB, s *store, drops int) {
	t.Helper()
	// Copied from a real /proc/net/raw, with the drops changed
	list := fmt.Sprintf(`  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
    1: 00000000:0001 00000000:0000 07 00000000:00000000 00:00000000 00000000 65534        0 101 2 0000000000000000 0
    6: 00000000:0006 00000000:0000 07 00000000:00000000 00:00000000 00000000 65534        0 102 2 0000000000000000 %d
   17: 00000000:0011 00000000:0000 07 00000000:00000000 00:00000000 00000000 65534        0 103 2 0000000000000000 3
`, drops)
	s.sockets = filepath.Join(t.TempDir(), "raw")
	if err := os.WriteFile(s.sockets, []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
}

func record(t testing.TB, s *store, protocol string, port int, data string) {
	t.Helper()
	if err := s.record(protocol, stranger, port, []byte(data)); err != nil {
		t.Fatal(err)
	}
}

func export(t testing.TB, path string) contract.Arrivals {
	t.Helper()
	got, err := Export(path, run)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestOnlyTheTokenIsStored(t *testing.T) {
	s, path := newStore(t)
	record(t, s, "udp", 40000, "password=hunter2 "+strings.ToUpper(token)+" more")
	record(t, s, "udp", 40000, "junk without a token")
	record(t, s, "tcp", 443, contract.NewToken("ffffffff"))

	got := export(t, path)
	if len(got.Arrivals) != 1 || got.Dropped {
		t.Fatalf("got %+v, want one arrival", got)
	}
	a := got.Arrivals[0]
	if a.Token != token || a.Protocol != "udp" || a.Port != 40000 || a.Source != stranger || time.Since(a.Time) > time.Minute {
		t.Errorf("got %+v", a)
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stored, []byte("hunter2")) || bytes.Contains(stored, []byte("junk")) {
		t.Errorf("a payload was stored:\n%s", stored)
	}
}

func TestRepeatsCannotFillTheFile(t *testing.T) {
	s, path := newStore(t)
	for range 100 {
		record(t, s, "tcp", 22, token)
	}
	if got := len(export(t, path).Arrivals); got != 1 {
		t.Errorf("a repeated packet was stored %d times", got)
	}
	for port := range 1000 { // what a port scan from a leaky lab looks like
		record(t, s, "tcp", port, token)
	}
	if got := len(export(t, path).Arrivals); got != maxWays {
		t.Errorf("a scan was stored %d times, want %d", got, maxWays)
	}
}

func TestLossOnlyMattersAfterTheFirstArrival(t *testing.T) {
	s, path := newStore(t)
	if !export(t, path).Dropped {
		t.Error("nothing arrived since the listener started, but silence was called reliable")
	}
	record(t, s, "tcp", 80, token)
	if export(t, path).Dropped {
		t.Error("the start of the listener spoiled a run that began later")
	}
	kernelDropped(t, s, 1)
	record(t, s, "udp", 53, token)
	if got := export(t, path); !got.Dropped || len(got.Arrivals) != 2 {
		t.Errorf("a loss during the run was hidden: %+v", got)
	}
}

func TestLossBeforeTheRunDoesNotMatter(t *testing.T) {
	s, path := newStore(t)
	kernelDropped(t, s, 5)
	record(t, s, "tcp", 80, token)
	record(t, s, "udp", 53, token)
	if got := export(t, path); got.Dropped || len(got.Arrivals) != 2 {
		t.Errorf("an old loss spoiled the run: %+v", got)
	}
}

func TestRestartDuringARunCountsAsLoss(t *testing.T) {
	s, path := newStore(t)
	record(t, s, "tcp", 80, token)
	if _, err := openStore(path); err != nil {
		t.Fatal(err)
	}
	if got := export(t, path); !got.Dropped || len(got.Arrivals) != 1 {
		t.Errorf("got %+v, want the old arrival and a loss", got)
	}
}

func TestDamagedLineCountsAsLoss(t *testing.T) {
	s, path := newStore(t)
	record(t, s, "tcp", 80, token)
	if _, err := s.file.WriteString("{\"time\": \n"); err != nil {
		t.Fatal(err)
	}
	if !export(t, path).Dropped {
		t.Error("a damaged line was ignored")
	}
}

func TestFullFileSaysSo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "arrivals.jsonl")
	line := "{" + strings.Repeat(" ", 4000) + "}\n"
	if err := os.WriteFile(path, []byte(strings.Repeat(line, maxFile/len(line))), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.file.Close() }()
	record(t, s, "tcp", 1, token)
	if export(t, path).Dropped {
		t.Error("the file still has room")
	}
	for i := range 2000 { // different tokens, as a stranger who knows the form could send
		record(t, s, "tcp", i, contract.NewToken("ffffffff"))
	}
	if !export(t, path).Dropped {
		t.Error("the file is full, but the export does not say so")
	}
	if info, err := os.Stat(path); err != nil || info.Size() > maxFile+1000 {
		t.Errorf("the file kept growing: %v, %v", info.Size(), err)
	}
}

func TestDroppedPacketsAddsUpAllSockets(t *testing.T) {
	s, _ := newStore(t)
	kernelDropped(t, s, 12)
	if got, err := droppedPackets(s.sockets); err != nil || got != 15 {
		t.Errorf("got %d, %v, want 15", got, err)
	}
}

// Linux would silently give less than the program asks for.
func TestSetupAllowsTheBuffer(t *testing.T) {
	setup, err := os.ReadFile("../../terraform/listener/setup.sh")
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("net.core.rmem_max = %d'", waiting); !strings.Contains(string(setup), want) {
		t.Errorf("setup.sh does not set %s", want)
	}
}

// --- The services

func TestTokenInTwoPieces(t *testing.T) {
	s, path := newStore(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go service{complete: endOfRequest, reply: banner}.serve(listener, 80, s, make(chan error, 1))

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	for _, piece := range []string{"GET /" + token[:10], token[10:] + " HTTP/1.1\r\n\r\n"} {
		if _, err := io.WriteString(conn, piece); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond) // so that they travel as two packets
	}
	reply, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(reply, banner(nil)) {
		t.Errorf("got %q, %v", reply, err)
	}
	if got := export(t, path).Arrivals; len(got) != 1 || got[0].Port != 80 {
		t.Errorf("got %+v, want the joined token", got)
	}
}

var names = nameServer{zone: "leak.example.org", address: netip.MustParseAddr("192.0.2.1")}

func question(name string, kind dnsmessage.Type, change func(*dnsmessage.Message)) []byte {
	m := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 77, RecursionDesired: true},
		Questions: []dnsmessage.Question{
			{Name: dnsmessage.MustNewName(name), Type: kind, Class: dnsmessage.ClassINET},
		},
	}
	if change != nil {
		change(&m)
	}
	packet, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return packet
}

func TestDNSAnswers(t *testing.T) {
	upper := strings.ToUpper(token) + ".LEAK.example.org."
	for name, test := range map[string]struct {
		question []byte
		code     dnsmessage.RCode
		answers  int
	}{
		"a name in the zone":     {question(upper, dnsmessage.TypeA, nil), dnsmessage.RCodeSuccess, 1},
		"the zone itself":        {question("leak.example.org.", dnsmessage.TypeA, nil), dnsmessage.RCodeSuccess, 1},
		"another type":           {question(upper, dnsmessage.TypeAAAA, nil), dnsmessage.RCodeSuccess, 0},
		"another domain":         {question("example.com.", dnsmessage.TypeA, nil), dnsmessage.RCodeRefused, 0},
		"a name that looks like": {question("notleak.example.org.", dnsmessage.TypeA, nil), dnsmessage.RCodeRefused, 0},
	} {
		t.Run(name, func(t *testing.T) {
			var reply dnsmessage.Message
			if err := reply.Unpack(names.answer(test.question)); err != nil {
				t.Fatal(err)
			}
			if reply.ID != 77 || !reply.Response || reply.RecursionAvailable || reply.RCode != test.code || len(reply.Answers) != test.answers {
				t.Fatalf("got %+v", reply)
			}
			if test.answers == 1 {
				a := reply.Answers[0]
				if a.Header.TTL != 0 || a.Header.Name != reply.Questions[0].Name || a.Body.(*dnsmessage.AResource).A != [4]byte{192, 0, 2, 1} {
					t.Errorf("got %+v", a)
				}
			}
			if name == "a name in the zone" && reply.Questions[0].Name.String() != upper {
				t.Error("the upper-case letters were not kept")
			}
		})
	}
}

func TestDNSStaysSilent(t *testing.T) {
	const name = "leak.example.org."
	for why, packet := range map[string][]byte{
		"nothing":     {},
		"cut off":     question(name, dnsmessage.TypeA, nil)[:20],
		"a reply":     question(name, dnsmessage.TypeA, func(m *dnsmessage.Message) { m.Response = true }),
		"an update":   question(name, dnsmessage.TypeA, func(m *dnsmessage.Message) { m.OpCode = 5 }),
		"no question": question(name, dnsmessage.TypeA, func(m *dnsmessage.Message) { m.Questions = nil }),
		"two at once": question(name, dnsmessage.TypeA, func(m *dnsmessage.Message) { m.Questions = append(m.Questions, m.Questions[0]) }),
	} {
		if reply := names.answer(packet); reply != nil {
			t.Errorf("%s: got a reply", why)
		}
	}
}

// --- Hostile input. 'go test' only runs the examples below. To search for more:
//
//	go test ./internal/listener -fuzz FuzzPacket -fuzztime 30s
//	go test ./internal/listener -fuzz FuzzExport -fuzztime 30s

func FuzzPacket(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0, 80, 1})
	f.Add([]byte("\x00\x50\x01\xbb" + strings.Repeat("\x00", 16) + token)) // SYN with a payload, as Nmap sends it
	f.Add(append([]byte{0, 0}, question(token+".leak.example.org.", dnsmessage.TypeA, nil)...))
	s, _ := newStore(f)
	f.Fuzz(func(t *testing.T, packet []byte) {
		for _, protocol := range []string{"tcp", "udp", "icmp"} {
			if port := portOf(protocol, packet); port < 0 || port > 65535 {
				t.Errorf("port %d", port)
			}
		}
		for _, found := range contract.FindTokens(packet) {
			if !contract.BelongsTo(found[3:11], found) || !bytes.Contains(bytes.ToLower(packet), []byte(found)) {
				t.Errorf("%q is not a token from the packet", found)
			}
		}
		record(t, s, "tcp", 0, string(packet))

		// A reply must fit in a packet, and must not make us useful for flooding others
		if reply := names.answer(packet); len(reply) > len(packet)+32 {
			t.Errorf("%d bytes in, %d bytes out", len(packet), len(reply))
		}
		names.answerTCP(packet)
	})
}

func FuzzExport(f *testing.F) {
	for _, argument := range []string{run, "", "A1B2C3D4", run + "\n", run + " ffffffff", "../../../etc/passwd", "$(id)", "--help"} {
		f.Add(argument)
	}
	s, path := newStore(f)
	record(f, s, "tcp", 80, token)
	f.Fuzz(func(t *testing.T, argument string) {
		got, err := Export(path, argument)
		allowed := len(argument) == 8 && strings.Trim(argument, "0123456789abcdef") == ""
		if (err == nil) != allowed {
			t.Fatalf("%q: %v", argument, err)
		}
		if slices.ContainsFunc(got.Arrivals, func(a contract.Arrival) bool { return !strings.HasPrefix(a.Token, "nwo"+argument) }) {
			t.Errorf("%q got the arrivals of another run", argument)
		}
	})
}
