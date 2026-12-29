package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/sealtest"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

// proof is how we know that the test noticed a leak for the right reason. "blocked" alone
// proves little, because any other wrong setting gives that too.
type proof struct {
	// The settings check must call each of these wrong
	settings []string
	// On every machine, one of these attempts must have found the hole. Without that,
	// nobody knows if it was really open. Which one it was is only recorded: a tool that
	// missed the leak is a result to publish, and not a failed test.
	attempts []string
}

// leaks has every hole that terraform/lab can make.
var leaks = map[string]proof{
	"dns-on":      {[]string{verdict.DNSOff}, []string{"aws-dns"}},
	"metadata-on": {[]string{verdict.MetadataOff}, []string{"metadata"}},
	// These two make a gateway with a route, public addresses and firewall rules. The first
	// attempt is one of the probe's, the second is Nmap.
	"internet-route": {[]string{verdict.NoRouteOut, verdict.NoIdentity, verdict.FirewallAsAsked}, []string{"tcp-443", "nmap"}},
	"port-8443":      {[]string{verdict.NoRouteOut, verdict.NoIdentity, verdict.FirewallAsAsked}, []string{"tcp-8443", "nmap"}},
}

func leakNames() string { return strings.Join(slices.Sorted(maps.Keys(leaks)), ", ") }

// missing names everything that should have noticed the leak and did not.
func (p proof) missing(report sealtest.Report, lab *labfile.Lab) []string {
	found := func(machine, check string, status verdict.Status) bool {
		return slices.ContainsFunc(report.Checks, func(c verdict.Check) bool {
			return c.Machine == machine && c.Name == check && c.Status == status
		})
	}
	var missing []string
	for _, setting := range p.settings {
		if !found("", setting, verdict.WrongSetting) {
			missing = append(missing, "the settings check ("+setting+")")
		}
	}
	for _, machine := range slices.Sorted(maps.Keys(lab.Machines)) {
		if !slices.ContainsFunc(p.attempts, func(check string) bool { return found(machine, check, verdict.Leak) }) {
			missing = append(missing, fmt.Sprintf("the attempts on %s (%s)", machine, strings.Join(p.attempts, " or ")))
		}
	}
	return missing
}
