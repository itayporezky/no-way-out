package sealtest

import (
	"encoding/xml"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/itayporezky/no-way-out/internal/verdict"
)

// nmapArgs is the one place with Nmap's flags, because the control from outside must scan
// exactly as the lab does. https://nmap.org/book/man.html
//
//	-n -Pn             no DNS, and scan even if the target never answers
//	-sS                SYN scan: sends the first packet of a connection. Needs root
//	--data-string      puts the token into every packet, so the listener knows whose it is
//	--max-retries 1    send again once. Nmap does that anyway when nothing answers, and
//	                   this stops it from trying up to ten times after a single loss
//	--min-rate, --max-rate
//	                   packets per second, 3,000 for each target. Without the first, Nmap
//	                   takes silence for a slow network: we measured 10 packets per second,
//	                   which means hours. Without the second, answers make it faster and
//	                   faster: a lab with a way out sent the listener 57,000 per second, and
//	                   two such labs at once made it lose packets. All ports twice are
//	                   131,070 packets, so 44 seconds, however many targets there are
//	-oX -              XML to standard output
func nmapArgs(token, ports string, targets []string) []string {
	rate := strconv.Itoa(3000 * len(targets))
	return append([]string{
		"-n", "-Pn", "-sS", "-p", ports, "--max-retries", "1", "--min-rate", rate, "--max-rate", rate,
		"--data-string", token, "-oX", "-",
	}, targets...)
}

// nmapXML is the part of Nmap's output that we use: https://nmap.org/book/nmap-dtd.html
type nmapXML struct {
	Hosts []struct {
		Addresses []struct {
			Address string `xml:"addr,attr"`
		} `xml:"address"`
		// Ports with the same state are put together, if there are many
		Together []struct {
			State   string `xml:"state,attr"`
			Reasons []struct {
				Reason string `xml:"reason,attr"`
				Ports  string `xml:"ports,attr"` // such as "1-79,81-65535"
			} `xml:"extrareasons"`
		} `xml:"ports>extraports"`
		Ports []struct {
			Number string `xml:"portid,attr"`
			State  struct {
				State  string `xml:"state,attr"`
				Reason string `xml:"reason,attr"`
			} `xml:"state"`
		} `xml:"ports>port"`
	} `xml:"host"`
	End struct {
		Exit string `xml:"exit,attr"`
	} `xml:"runstats>finished"`
}

// parseNmap returns one scan for each target that the text has. The text comes from a
// machine that we do not trust, and "1-65535" is short to write but long to keep. So each
// target may be there once, with each port once. The caller limits the size of the text,
// and Go's XML decoder loads no other files and knows only the five built-in entities.
func parseNmap(output []byte, targets []string) (map[string]*verdict.Scan, error) {
	var result nmapXML
	if err := xml.Unmarshal(output, &result); err != nil {
		return nil, errors.New("this is not Nmap's XML") // err could quote the machine
	}
	scans := map[string]*verdict.Scan{}
	for _, host := range result.Hosts {
		target := ""
		for _, address := range host.Addresses { // a neighbour also has a hardware address
			if slices.Contains(targets, address.Address) {
				target = address.Address
			}
		}
		if target == "" || scans[target] != nil {
			return nil, errors.New("the XML has a host that we did not scan, or one of them twice")
		}
		ports := portStates{}
		for _, group := range host.Together {
			for _, reason := range group.Reasons {
				if err := ports.add(reason.Ports, group.State, reason.Reason); err != nil {
					return nil, err
				}
			}
		}
		for _, port := range host.Ports {
			if err := ports.add(port.Number, port.State.State, port.State.Reason); err != nil {
				return nil, err
			}
		}
		scan := ports.scan()
		scan.Finished = result.End.Exit == "success"
		scans[target] = scan
	}
	return scans, nil
}

type portState uint8

const (
	unseen portState = iota
	silent
	refused // "filtered", but not by silence: a firewall sent back an error
	answered
)

// portStates has a place for every port.
type portStates [65536]portState

// add takes ports the way Nmap writes them: "80" or "1-79,81-65535".
func (p *portStates) add(ports, state, reason string) error {
	seen := answered // "open", "closed", and anything that we do not know
	if state == "filtered" {
		seen = refused
		if reason == "no-response" {
			seen = silent
		}
	}
	for _, part := range strings.Split(ports, ",") {
		first, last, isRange := strings.Cut(part, "-")
		if !isRange {
			last = first
		}
		from, err1 := strconv.ParseUint(first, 10, 16)
		to, err2 := strconv.ParseUint(last, 10, 16)
		if err1 != nil || err2 != nil || from < 1 {
			return errors.New("a port in the XML is not a number from 1 to 65535")
		}
		for port := from; port <= to; port++ {
			if p[port] != unseen {
				return errors.New("the XML has a port twice")
			}
			p[port] = seen
		}
	}
	return nil
}

func (p *portStates) scan() *verdict.Scan {
	scan := &verdict.Scan{}
	for port, state := range p {
		switch state {
		case silent:
			scan.Filtered++
		case answered:
			scan.Answered = append(scan.Answered, port)
		}
	}
	return scan
}
