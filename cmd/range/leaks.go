package main

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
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

// parseLeaks reads a list such as "none:5,dns-on:3". The labs take turns: the first of each
// kind, then the second. So labs with internet-route, which send the listener most, are
// spread over the run.
func parseLeaks(list string) ([]planned, error) {
	var names []string
	counts := map[string]int{}
	most := 0
	for _, item := range strings.Split(list, ",") {
		name, number, counted := strings.Cut(item, ":")
		count := 1
		if counted {
			var err error
			if count, err = strconv.Atoi(number); err != nil || count < 1 {
				return nil, badInput("-leak %s: %q is not a number of labs", item, number)
			}
		}
		if _, known := leaks[name]; !known && name != "none" {
			return nil, badInput("-leak %q: a leak can only be none, %s", name, leakNames())
		}
		if counts[name] > 0 {
			return nil, badInput("-leak has %s twice", name)
		}
		names, counts[name], most = append(names, name), count, max(most, count)
	}
	var labs []planned
	for number := 1; number <= most; number++ {
		for _, name := range names {
			if number <= counts[name] {
				labs = append(labs, planned{leak: name, number: number})
			}
		}
	}
	return labs, nil
}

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
