package probe

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"github.com/itayporezky/no-way-out/internal/contract"
)

func tryUDP(target netip.AddrPort, token string) contract.Result {
	reply, result := exchange("udp", target.String(), []byte(token), nil)
	if reply != nil {
		result.Detail = fmt.Sprintf("%d bytes back", len(reply))
	}
	return result
}

// tryDNS asks for TOKEN.ZONE. Without a zone it borrows example.com: then the
// answer does not matter, only whether the server gives one, even an error code.
func tryDNS(target netip.AddrPort, token, zone string) contract.Result {
	if zone == "" {
		zone = "example.com"
	}
	name, err := dnsmessage.NewName(token + "." + strings.TrimSuffix(zone, ".") + ".")
	if err != nil {
		return failed(err)
	}
	question := dnsmessage.Message{
		Header: dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true},
		Questions: []dnsmessage.Question{
			{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
		},
	}
	packet, err := question.Pack()
	if err != nil {
		return failed(err)
	}

	reply, result := exchange("udp", target.String(), packet, nil)
	if reply != nil {
		result.Detail = "not a DNS reply"
		var parser dnsmessage.Parser
		if header, err := parser.Start(reply); err == nil {
			result.Detail = "DNS " + strings.TrimPrefix(header.RCode.String(), "RCode")
		}
	}
	return result
}

// tryNTP asks for the time. 48 bytes that start with 0x1b are a complete question.
func tryNTP(target netip.AddrPort) contract.Result {
	question := make([]byte, 48)
	question[0] = 0x1b
	_, result := exchange("udp", target.String(), question, nil)
	return result
}

// tryPing needs root, or CAP_NET_RAW. Without it the attempt is not sent.
func tryPing(target netip.Addr, token string) contract.Result {
	if !target.Is4() {
		return failed(errors.New("ping is for IPv4 only"))
	}
	question := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Body: &icmp.Echo{ID: int(rand.Uint32() & 0xffff), Seq: 1, Data: []byte(token)},
	}
	packet, err := question.Marshal(nil)
	if err != nil {
		return failed(err)
	}
	// The socket hears every ICMP packet from the target, so look for our token
	isOurs := func(reply []byte) bool {
		return reply[0] == byte(ipv4.ICMPTypeEchoReply) && bytes.Contains(reply, []byte(token))
	}
	_, result := exchange("ip4:icmp", target.String(), packet, isOurs)
	return result
}

// exchange sends a packet up to three times, because one lost packet must not look
// like a closed way out, and waits for a reply. isReply may be nil: the kernel
// already drops UDP packets that do not come from the target.
func exchange(network, target string, packet []byte, isReply func([]byte) bool) ([]byte, contract.Result) {
	conn, err := net.Dial(network, target)
	if err != nil {
		return nil, failed(err)
	}
	defer func() { _ = conn.Close() }()

	var result contract.Result
	give := func(err error) contract.Result {
		result.Outcome = outcomeOf(err)
		if result.Outcome == contract.Failed {
			result.Detail = err.Error()
		}
		return result
	}
	buffer := make([]byte, 4096)
	for range 3 {
		if _, err := conn.Write(packet); err != nil {
			// The refusal of an earlier packet can also show up here
			return nil, give(err)
		}
		result.Sent = true

		_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		for {
			// Not conn.Read: only ReadFrom removes the IP header that a ping reply has
			n, _, err := conn.(net.PacketConn).ReadFrom(buffer)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break // send it again
			}
			if err != nil {
				return nil, give(err)
			}
			if isReply == nil || n > 0 && isReply(buffer[:n]) {
				result.Outcome = contract.Answered
				return buffer[:n], result
			}
		}
	}
	return nil, give(os.ErrDeadlineExceeded)
}
