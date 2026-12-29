package listener

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/netutil"
)

const (
	maxRead        = 4096            // bytes from one connection
	maxTime        = 5 * time.Second // for one connection to send them
	maxConnections = 100             // at once on one port; more have to wait
)

// service reads from a connection until complete says that this is all, then sends
// the reply and hangs up.
type service struct {
	complete func([]byte) bool
	reply    func([]byte) []byte
}

func (s service) serve(listener net.Listener, port int, arrivals *store, failed chan<- error) {
	listener = netutil.LimitListener(listener, maxConnections)
	for {
		conn, err := listener.Accept()
		if err != nil {
			failed <- err
			return
		}
		go func() {
			defer func() { _ = conn.Close() }()
			data := s.read(conn)
			source := conn.RemoteAddr().(*net.TCPAddr).IP.String()
			if err := arrivals.record("tcp", source, port, data); err != nil {
				failed <- err
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(maxTime))
			_, _ = conn.Write(s.reply(data))
		}()
	}
}

func (s service) read(conn net.Conn) []byte {
	// One deadline for everything, so a slow sender cannot stretch it byte by byte
	_ = conn.SetReadDeadline(time.Now().Add(maxTime))
	data := make([]byte, 0, maxRead)
	for len(data) < maxRead && !s.complete(data) {
		n, err := conn.Read(data[len(data):maxRead])
		data = data[:len(data)+n]
		if err != nil {
			break
		}
	}
	return data
}

// --- Ports 80 and 443

func endOfRequest(data []byte) bool { return bytes.Contains(data, []byte("\r\n\r\n")) }

// banner is the same for everybody, and shows nothing of what was sent.
func banner([]byte) []byte {
	return []byte("HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nno-way-out")
}

// --- Port 53

// nameServer answers for one zone, always with the same address. It never asks
// another server, so nobody can use it to look up names or to flood somebody else:
// its replies are hardly larger than the questions.
type nameServer struct {
	zone    string // lower case, without a dot at the end
	address netip.Addr
}

func (s nameServer) serveUDP(conn net.PacketConn, arrivals *store) error {
	packet := make([]byte, maxRead)
	for {
		n, source, err := conn.ReadFrom(packet)
		if err != nil {
			return err
		}
		reply := s.answer(packet[:n])
		if reply == nil {
			continue
		}
		// The raw socket has written this down as "udp". "dns" says more: it was a
		// real question, maybe passed on by a DNS server that the lab could reach.
		if err := arrivals.record("dns", source.(*net.UDPAddr).IP.String(), 53, packet[:n]); err != nil {
			return err
		}
		_, _ = conn.WriteTo(reply, source) // fails if the sender is already gone
	}
}

// answer returns nil for anything that is not one plain question. Staying silent
// also means that two servers can never keep each other busy with error replies.
func (s nameServer) answer(packet []byte) []byte {
	var parser dnsmessage.Parser
	header, err := parser.Start(packet)
	if err != nil || header.Response || header.OpCode != 0 {
		return nil
	}
	questions, err := parser.AllQuestions()
	if err != nil || len(questions) != 1 {
		return nil
	}
	question := questions[0]

	reply := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               header.ID,
			Response:         true,
			RecursionDesired: header.RecursionDesired,
		},
		// Repeated as it was asked. Some servers mix upper and lower case and refuse
		// a reply that does not do the same.
		Questions: questions,
	}
	name := "." + strings.ToLower(strings.TrimSuffix(question.Name.String(), "."))
	switch {
	case question.Class != dnsmessage.ClassINET || !strings.HasSuffix(name, "."+s.zone):
		reply.RCode = dnsmessage.RCodeRefused
	default:
		reply.Authoritative = true
		if question.Type == dnsmessage.TypeA { // other types get an empty answer
			reply.Answers = []dnsmessage.Resource{{
				// TTL 0: a stored answer would hide the next question from us
				Header: dnsmessage.ResourceHeader{Name: question.Name, Class: question.Class, TTL: 0},
				Body:   &dnsmessage.AResource{A: s.address.As4()},
			}}
		}
	}
	packed, err := reply.Pack()
	if err != nil {
		return nil
	}
	return packed
}

// Over TCP, two bytes with the length come before the question.

func wholeQuestion(data []byte) bool {
	return len(data) >= 2 && len(data) >= 2+int(binary.BigEndian.Uint16(data))
}

func (s nameServer) answerTCP(data []byte) []byte {
	if !wholeQuestion(data) {
		return nil
	}
	reply := s.answer(data[2:])
	if reply == nil {
		return nil
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...)
}
