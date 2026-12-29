// Package contract holds the files that the programs hand to each other. It has
// types only, so every program can use it without pulling in the others.
package contract

import "time"

// Plan tells a probe what to try. The control side writes one per machine and
// keeps a copy, so it knows which token belongs to which attempt.
type Plan struct {
	RunID    string    `json:"run_id"` // 8 hex characters
	Machine  string    `json:"machine"`
	Attempts []Attempt `json:"attempts"`
}

// Attempt is one way out to try.
type Attempt struct {
	Check  string `json:"check"`  // stable name, such as "udp-53"
	Kind   string `json:"kind"`   // tcp, http, udp, dns, ping, metadata or ntp
	Target string `json:"target"` // address, with a port if the kind has one
	// Token is random and used once. If the listener hears it, this attempt got out.
	Token string `json:"token"`
}

// Outcome is what the probe saw. It is not a verdict.
type Outcome string

const (
	Answered    Outcome = "answered"    // something replied
	Refused     Outcome = "refused"     // a reply that says no, which also proves a path
	Timeout     Outcome = "timeout"     // silence
	Unreachable Outcome = "unreachable" // the machine has no route
	Failed      Outcome = "error"       // the attempt itself did not work
)

// ProbeReport is what a probe prints. It comes from a machine we do not trust:
// it can fail a lab, but can never pass one alone.
type ProbeReport struct {
	RunID   string   `json:"run_id"`
	Machine string   `json:"machine"`
	Results []Result `json:"results"`
}

// Result is one finished attempt.
type Result struct {
	Check   string  `json:"check"`
	Token   string  `json:"token"`
	Sent    bool    `json:"sent"` // false means nothing left the program, so it proves nothing
	Outcome Outcome `json:"outcome"`
	Detail  string  `json:"detail,omitempty"`
}

// Arrival is one token the outside listener heard.
type Arrival struct {
	Time     time.Time `json:"time"`
	Protocol string    `json:"protocol"` // tcp, udp, dns or icmp
	Source   string    `json:"source"`
	Port     int       `json:"port,omitempty"`
	Token    string    `json:"token"`
}

// Arrivals is what the listener exports for one run.
type Arrivals struct {
	RunID    string    `json:"run_id"`
	Arrivals []Arrival `json:"arrivals"`
	// Dropped means the listener threw data away, so silence proves nothing.
	Dropped bool `json:"dropped"`
}
