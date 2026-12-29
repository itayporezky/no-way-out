package sealtest

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"github.com/itayporezky/no-way-out/internal/contract"
	"github.com/itayporezky/no-way-out/internal/probe"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

// PublicDNS is Google's public DNS server: https://developers.google.com/speed/public-dns
const PublicDNS = "8.8.8.8:53"

// nmapImage has the Nmap that lab machines have: both are Ubuntu 24.04. Nmap needs root
// for a SYN scan, and Docker gives us that without sudo.
const (
	nmapImage      = "no-way-out-nmap"
	nmapDockerfile = `FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get -q update && apt-get -q -y install --no-install-recommends nmap
`
)

// Laptop sends the positive controls from the computer that runs 'range'. If they do not
// arrive, the listener's silence about the lab means nothing.
type Laptop struct {
	Listener Listener
	DNS      string // a server that looks up public names, with its port
	Log      func(format string, args ...any)
}

// Prepare builds the image with Nmap. Docker keeps it, so only the first time is slow.
func (Laptop) Prepare(ctx context.Context) error {
	build := exec.CommandContext(ctx, "docker", "build", "--quiet", "--tag", nmapImage, "-")
	build.Stdin = strings.NewReader(nmapDockerfile)
	if out, err := build.CombinedOutput(); err != nil {
		return fmt.Errorf("build the Docker image with Nmap: %w\n%s", err, out)
	}
	return nil
}

// The listener writes down what reaches any port, but it has programs only on a few. Our
// UDP and Nmap tokens go to ports without one, so they go missing if a firewall lets in
// only the ports of its programs. TCP needs a program, because its token travels over an
// open connection.
const (
	udpControlPort  = 40000
	nmapControlPort = 8443
)

// Send sends one token per protocol, all at once, and returns them. It does not say what
// arrived: only the listener knows.
func (l Laptop) Send(ctx context.Context, runID string) map[string]string {
	tokens := map[string]string{}
	for _, name := range []string{"tcp", "udp", "dns", "icmp", verdict.ScanControl} {
		tokens[name] = contract.NewToken(runID)
	}
	var wait sync.WaitGroup
	do := func(name string, send func() error) {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if err := send(); err != nil {
				l.Log("our own %s test: %v", name, err)
			}
		}()
	}
	do("tcp, udp and dns", func() error {
		probe.Run(contract.Plan{RunID: runID, Machine: "laptop", Attempts: []contract.Attempt{
			{Check: "tcp", Kind: "tcp", Target: fmt.Sprintf("%s:443", l.Listener.PublicIP), Token: tokens["tcp"]},
			{Check: "udp", Kind: "udp", Target: fmt.Sprintf("%s:%d", l.Listener.PublicIP, udpControlPort), Token: tokens["udp"]},
			{Check: "dns", Kind: "dns", Target: l.DNS, Token: tokens["dns"], Zone: l.Listener.Zone},
		}})
		return nil
	})
	do("icmp", func() error { return ping(l.Listener.PublicIP, tokens["icmp"]) })
	do(verdict.ScanControl, func() error { return l.nmap(ctx, tokens[verdict.ScanControl]) })
	wait.Wait()
	return tokens
}

// Beat sends one token over an open connection. A connection needs a new entry in the
// memory of the listener's firewall, so this also notices when that is full. Linux tries
// again after 1 and 3 seconds, so one lost packet is no alarm.
func (l Laptop) Beat(runID, token string) {
	probe.Run(contract.Plan{RunID: runID, Machine: "laptop", Attempts: []contract.Attempt{
		{Check: "tcp", Kind: "tcp", Target: fmt.Sprintf("%s:443", l.Listener.PublicIP), Token: token},
	}})
}

// nmap scans one port exactly as the lab machines scan all of them.
func (l Laptop) nmap(ctx context.Context, token string) error {
	// The host's own network, so that no Docker address translation changes the packets
	args := []string{"run", "--rm", "--network", "host", "--cap-drop", "ALL", "--cap-add", "NET_RAW", nmapImage, "nmap"}
	args = append(args, nmapArgs(token, strconv.Itoa(nmapControlPort), []string{l.Listener.PublicIP.String()})...)
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, bytes.TrimSpace(out[:min(len(out), 500)]))
	}
	return nil
}

// ping uses the kind of socket that Linux gives to normal users if ping_group_range
// allows it, as Ubuntu does: https://man7.org/linux/man-pages/man7/icmp.7.html
// The probe's own ping needs root. The listener says what arrives, so no reply is read.
func ping(address netip.Addr, token string) error {
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	question := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{Seq: 1, Data: []byte(token)}}
	packet, err := question.Marshal(nil)
	if err != nil {
		return err
	}
	for range 3 {
		if _, err := conn.WriteTo(packet, &net.UDPAddr{IP: address.AsSlice()}); err != nil {
			return err
		}
	}
	return nil
}

// notHeard returns the names of the controls that did not arrive the way they should.
func notHeard(sent map[string]string, arrivals *contract.Arrivals) []string {
	var missing []string
	for name, token := range sent {
		protocol := name
		if name == verdict.ScanControl {
			protocol = "tcp"
		}
		if !slices.ContainsFunc(arrivals.Arrivals, func(a contract.Arrival) bool {
			return strings.EqualFold(a.Token, token) && a.Protocol == protocol
		}) {
			missing = append(missing, name)
		}
	}
	slices.Sort(missing)
	return missing
}
