// Package listener is the witness outside the lab. It writes down every token that
// reaches this machine, on any port. Strangers on the internet send it junk all day,
// so it trusts no byte that comes in, and stores nothing but the tokens.
package listener

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"time"
)

// File is where the arrivals are kept. It is fixed, so that the login that may only
// export cannot be pointed at another file.
const File = "/var/lib/no-way-out-listener/arrivals.jsonl"

// Serve runs until something breaks. It answers DNS questions for names in the zone
// with the address. Whoever starts it must restart it: that is simpler and safer
// than going on with half of the ears.
//
// It needs CAP_NET_RAW for the raw sockets and CAP_NET_BIND_SERVICE for the ports
// below 1024, but not root.
func Serve(zone string, address netip.Addr) error {
	arrivals, err := openStore(File)
	if err != nil {
		return err
	}
	failed := make(chan error)

	// Raw sockets get a copy of every packet for this machine, whether or not
	// something listens on its port.
	for _, protocol := range []string{"tcp", "udp", "icmp"} {
		conn, err := net.ListenPacket("ip4:"+protocol, "0.0.0.0")
		if err != nil {
			return fmt.Errorf("raw socket: %w", err)
		}
		go func() { failed <- hear(conn, protocol, arrivals) }()
	}
	go func() { failed <- watchLosses(arrivals) }()

	// A few ports also give real answers, so that a sender can tell that it got out.
	names := nameServer{zone: zone, address: address}
	for port, service := range map[int]service{
		80:  {complete: endOfRequest, reply: banner},
		443: {complete: endOfRequest, reply: banner}, // plain text too: nobody needs TLS here
		53:  {complete: wholeQuestion, reply: names.answerTCP},
	} {
		listener, err := net.Listen("tcp4", fmt.Sprintf(":%d", port))
		if err != nil {
			return err
		}
		go service.serve(listener, port, arrivals, failed)
	}
	conn, err := net.ListenPacket("udp4", ":53")
	if err != nil {
		return err
	}
	go func() { failed <- names.serveUDP(conn, arrivals) }()

	log.Print("listening")
	return <-failed
}

// hear passes on every packet that a raw socket gets.
func hear(conn net.PacketConn, protocol string, arrivals *store) error {
	packet := make([]byte, 65535) // the largest there can be
	for {
		n, source, err := conn.ReadFrom(packet)
		if err != nil {
			return err
		}
		if err := arrivals.record(protocol, source.String(), portOf(protocol, packet[:n]), packet[:n]); err != nil {
			return err
		}
	}
}

// portOf returns the destination port: bytes 2 and 3 in both TCP and UDP. Nothing
// else in the header is read. The search for tokens covers the whole packet, so
// there is no length or offset that a stranger could lie about.
//
// A token that is split over two TCP packets is not found here. That can only
// happen on a connection, so on the ports we serve, and there service.serve reads
// the joined data. The kernel already joins fragments of one packet.
func portOf(protocol string, packet []byte) int {
	if protocol == "icmp" || len(packet) < 4 {
		return 0
	}
	return int(packet[2])<<8 | int(packet[3])
}

// watchLosses notes when the kernel threw packets away because they came in faster
// than we read them. One of them could have held a token. The control side waits
// longer than this interval before it reads the arrivals.
func watchLosses(arrivals *store) error {
	before := 0
	for range time.Tick(5 * time.Second) {
		now, err := lostPackets("/proc/self/net/raw")
		if err != nil {
			return err
		}
		if now != before {
			if err := arrivals.noteLoss(); err != nil {
				return err
			}
			before = now
		}
	}
	return nil
}
