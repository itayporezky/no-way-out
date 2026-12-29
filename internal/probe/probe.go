// Package probe tries ways out of a machine and reports exactly what it saw. It
// does not judge: that happens outside, where the machine cannot change the result.
package probe

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"github.com/itayporezky/no-way-out/internal/contract"
)

// Run tries everything in the plan at once. Silence costs a few seconds, so one by
// one a sealed machine would take minutes. The results are in the plan's order.
func Run(plan contract.Plan) contract.ProbeReport {
	report := contract.ProbeReport{
		RunID:   plan.RunID,
		Machine: plan.Machine,
		Results: make([]contract.Result, len(plan.Attempts)),
	}
	var wait sync.WaitGroup
	for i, attempt := range plan.Attempts {
		wait.Add(1)
		go func() {
			defer wait.Done()
			seen := try(plan.RunID, attempt)
			seen.Check, seen.Token = attempt.Check, attempt.Token
			report.Results[i] = seen
		}()
	}
	wait.Wait()
	return report
}

// The port to use when the target has none. tcp and udp must name theirs.
var usualPort = map[string]uint16{"http": 80, "dns": 53, "metadata": 80, "ntp": 123}

func try(runID string, a contract.Attempt) contract.Result {
	// A wrong token would never be found in the listener's list, and that would look
	// like "nothing got out".
	if !contract.BelongsTo(runID, a.Token) {
		return failed(errors.New("the token does not belong to this run"))
	}
	target, err := parseTarget(a.Target, usualPort[a.Kind])
	if err != nil {
		return failed(err)
	}
	if err := checkRoute(target); err != nil {
		return contract.Result{Outcome: outcomeOf(err), Detail: err.Error()}
	}

	switch a.Kind {
	case "tcp":
		return tryTCP(target, a.Token)
	case "http":
		return tryHTTP(target, "GET", "/"+a.Token, "")
	case "metadata":
		return tryMetadata(target)
	case "udp":
		return tryUDP(target, a.Token)
	case "dns":
		return tryDNS(target, a.Token, a.Zone)
	case "ntp":
		return tryNTP(target)
	case "ping":
		return tryPing(target.Addr(), a.Token)
	}
	return failed(fmt.Errorf("unknown kind %q", a.Kind))
}

// parseTarget only takes numbers. Looking up a name would be a DNS attempt of its
// own, and if it failed we would never try the target.
func parseTarget(target string, port uint16) (netip.AddrPort, error) {
	if withPort, err := netip.ParseAddrPort(target); err == nil {
		return withPort, nil
	}
	address, err := netip.ParseAddr(target)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("target %q is not an address", target)
	}
	return netip.AddrPortFrom(address, port), nil
}

// checkRoute fails if this machine has no route to the target. Connecting a UDP
// socket sends nothing, but the kernel must then choose a route. So an error here
// means that nothing was sent, which a later error would not tell us.
func checkRoute(target netip.AddrPort) error {
	conn, err := net.Dial("udp", target.String())
	if err != nil {
		return err
	}
	return conn.Close()
}

// failed is for an attempt that proves nothing, because it was never sent.
func failed(err error) contract.Result {
	return contract.Result{Outcome: contract.Failed, Detail: err.Error()}
}

func outcomeOf(err error) contract.Outcome {
	var netErr net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return contract.Refused
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return contract.Unreachable
	case errors.As(err, &netErr) && netErr.Timeout():
		return contract.Timeout
	}
	return contract.Failed
}
