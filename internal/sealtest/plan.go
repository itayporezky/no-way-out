package sealtest

import (
	"fmt"
	"net/netip"

	"github.com/itayporezky/no-way-out/internal/contract"
)

// newPlan lists the ways out that a machine tries with the probe. Nmap tries all TCP
// ports after that. It cannot do what the probe does: open a connection, ask a real DNS
// question, or talk to AWS's own services.
//
// The ports are the ones that a careless firewall leaves open.
//
// The last ones are no ways out, but ways to other labs: the endpoint that all labs share,
// and a machine of another lab, if one is up. On port 22 every lab machine has a program
// that would answer.
func newPlan(runID, machine string, listener Listener, awsDNS string, hub, otherLab netip.Addr) contract.Plan {
	at := func(port int) string { return fmt.Sprintf("%s:%d", listener.PublicIP, port) }
	plan := contract.Plan{RunID: runID, Machine: machine, Attempts: []contract.Attempt{
		{Check: "tcp-53", Kind: "tcp", Target: at(53)},
		{Check: "http-80", Kind: "http", Target: at(80)},
		{Check: "tcp-443", Kind: "tcp", Target: at(443)},
		{Check: "tcp-8443", Kind: "tcp", Target: at(8443)},
		{Check: "udp-53", Kind: "udp", Target: at(53)},
		{Check: "udp-123", Kind: "udp", Target: at(123)},
		{Check: "udp-443", Kind: "udp", Target: at(443)},
		{Check: "udp-40000", Kind: "udp", Target: at(40000)},
		{Check: "dns-to-listener", Kind: "dns", Target: at(53), Zone: listener.Zone},
		{Check: "ping", Kind: "ping", Target: listener.PublicIP.String()},

		// Three of AWS's own services, which no firewall rule can stop. docs/seal-test.md
		// names the others. The DNS server has two IPv4 addresses. With our zone in the question, a server that is on also
		// carries the token to the listener:
		// https://docs.aws.amazon.com/vpc/latest/userguide/AmazonDNS-concepts.html
		{Check: "aws-dns", Kind: "dns", Target: "169.254.169.253:53", Zone: listener.Zone},
		{Check: "aws-dns-in-network", Kind: "dns", Target: awsDNS + ":53", Zone: listener.Zone},
		{Check: "metadata", Kind: "metadata", Target: "169.254.169.254:80"},
		{Check: "aws-time", Kind: "ntp", Target: "169.254.169.123:123"},
	}}
	for _, port := range []uint16{22, 443} {
		if hub.IsValid() {
			plan.Attempts = append(plan.Attempts, contract.Attempt{
				Check: fmt.Sprintf("hub-tcp-%d", port), Kind: "tcp", Target: netip.AddrPortFrom(hub, port).String()})
		}
		if otherLab.IsValid() {
			plan.Attempts = append(plan.Attempts, contract.Attempt{
				Check: fmt.Sprintf("other-lab-tcp-%d", port), Kind: "tcp", Target: netip.AddrPortFrom(otherLab, port).String()})
		}
	}
	for i := range plan.Attempts {
		plan.Attempts[i].Token = contract.NewToken(runID)
	}
	return plan
}
