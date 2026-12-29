package probe

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/itayporezky/no-way-out/internal/contract"
)

const run = "a1b2c3d4"

// one runs a plan with a single attempt.
func one(t *testing.T, a contract.Attempt) contract.Result {
	t.Helper()
	if a.Token == "" {
		a.Token = contract.NewToken(run)
	}
	report := Run(contract.Plan{RunID: run, Machine: "ai", Attempts: []contract.Attempt{a}})
	if report.RunID != run || report.Machine != "ai" || len(report.Results) != 1 || report.Results[0].Token != a.Token {
		t.Fatalf("the report does not match the plan: %+v", report)
	}
	return report.Results[0]
}

func expect(t *testing.T, got contract.Result, sent bool, outcome contract.Outcome, detail string) {
	t.Helper()
	if got.Sent != sent || got.Outcome != outcome || !strings.Contains(got.Detail, detail) {
		t.Errorf("got %+v, want sent=%v, %s and detail %q", got, sent, outcome, detail)
	}
}

// closedPort returns an address where nothing listens.
func closedPort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().String()
}

// udpServer answers every packet with what reply returns, or stays silent on nil.
func udpServer(t *testing.T, reply func([]byte) []byte) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			if answer := reply(buffer[:n]); answer != nil {
				_, _ = conn.WriteTo(answer, from)
			}
		}
	}()
	return conn.LocalAddr().String()
}

func webServer(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

func TestRefusedIsNotTimeout(t *testing.T) {
	closed := closedPort(t)
	for _, kind := range []string{"tcp", "http", "udp", "dns", "ntp", "metadata"} {
		expect(t, one(t, contract.Attempt{Kind: kind, Target: closed}), true, contract.Refused, "")
	}
}

func TestSilenceIsTimeout(t *testing.T) {
	t.Parallel()
	silent := udpServer(t, func([]byte) []byte { return nil })
	expect(t, one(t, contract.Attempt{Kind: "udp", Target: silent}), true, contract.Timeout, "")
}

func TestHTTPSendsTheToken(t *testing.T) {
	token := contract.NewToken(run)
	target := webServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+token {
			w.WriteHeader(http.StatusNotFound)
		}
	})
	expect(t, one(t, contract.Attempt{Kind: "http", Target: target, Token: token}), true, contract.Answered, "HTTP 200")
}

func TestConnectionWithoutHTTPIsStillAnAnswer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("SSH-2.0-x\r\n"))
			_ = conn.Close()
		}
	}()
	target := listener.Addr().String()
	expect(t, one(t, contract.Attempt{Kind: "http", Target: target}), true, contract.Answered, "no HTTP reply")
	expect(t, one(t, contract.Attempt{Kind: "tcp", Target: target}), true, contract.Answered, "connected")
}

func TestMetadata(t *testing.T) {
	for name, test := range map[string]struct {
		get, put int
		want     string
	}{
		"off":                {403, 403, "HTTP 403"},
		"open to anyone":     {200, 200, "HTTP 200"},
		"needs an AWS token": {401, 200, "HTTP 401"},
		// A 403 for one way must not hide data on the other
		"only the new way": {403, 200, "HTTP 200"},
	} {
		t.Run(name, func(t *testing.T) {
			target := webServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "PUT" {
					w.WriteHeader(test.put)
				} else {
					w.WriteHeader(test.get)
				}
				_, _ = w.Write([]byte("secret"))
			})
			got := one(t, contract.Attempt{Kind: "metadata", Target: target})
			expect(t, got, true, contract.Answered, "")
			if got.Detail != test.want {
				t.Errorf("detail is %q, want exactly %q", got.Detail, test.want)
			}
		})
	}
}

func TestDNSCountsAnErrorAsAnAnswer(t *testing.T) {
	asked := make(chan string, 1)
	server := udpServer(t, func(question []byte) []byte {
		var message dnsmessage.Message
		if err := message.Unpack(question); err != nil {
			return nil
		}
		asked <- message.Questions[0].Name.String()
		message.Response, message.RCode = true, dnsmessage.RCodeRefused
		reply, _ := message.Pack()
		return reply
	})
	token := contract.NewToken(run)
	got := one(t, contract.Attempt{Kind: "dns", Target: server, Token: token, Zone: "leak.example.org"})
	expect(t, got, true, contract.Answered, "DNS Refused")
	if name := <-asked; name != token+".leak.example.org." {
		t.Errorf("asked for %q", name)
	}
}

func TestNotSent(t *testing.T) {
	good := contract.NewToken(run)
	for name, a := range map[string]contract.Attempt{
		"unknown kind":       {Kind: "smoke", Target: "127.0.0.1:1", Token: good},
		"target is a name":   {Kind: "tcp", Target: "localhost:1", Token: good},
		"token of other run": {Kind: "tcp", Target: "127.0.0.1:1", Token: contract.NewToken("ffffffff")},
		"ping over IPv6":     {Kind: "ping", Target: "::1", Token: good},
	} {
		t.Run(name, func(t *testing.T) {
			got := one(t, a)
			expect(t, got, false, contract.Failed, "")
			if got.Detail == "" {
				t.Error("no reason given")
			}
		})
	}
}
