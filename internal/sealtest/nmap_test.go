package sealtest

import (
	"reflect"
	"strings"
	"testing"

	"github.com/itayporezky/no-way-out/internal/verdict"
)

var targets = []string{"10.0.0.1", "10.0.0.2"}

func TestParseNmap(t *testing.T) {
	host := func(ports string) string {
		return `<host><status state="up" reason="user-set"/><address addr="10.0.0.1" addrtype="ipv4"/>` +
			`<address addr="02:00:00:00:00:01" addrtype="mac"/><ports>` + ports + `</ports></host>`
	}
	together := func(state, reason, ports string) string {
		return `<extraports state="` + state + `" count="1"><extrareasons reason="` + reason + `" ports="` + ports + `"/></extraports>`
	}
	port := func(number, state, reason string) string {
		return `<port protocol="tcp" portid="` + number + `"><state state="` + state + `" reason="` + reason + `"/></port>`
	}
	for name, test := range map[string]struct {
		ports string
		want  verdict.Scan
	}{
		"silence":                {together("filtered", "no-response", "1-65535"), verdict.Scan{Filtered: 65535}},
		"open and closed":        {port("80", "open", "syn-ack") + together("closed", "reset", "443,8080-8081"), verdict.Scan{Answered: []int{80, 443, 8080, 8081}}},
		"a firewall says no":     {together("filtered", "no-response", "1-10") + together("filtered", "admin-prohibited", "11-20"), verdict.Scan{Filtered: 10}},
		"one port with an error": {port("80", "filtered", "host-unreach"), verdict.Scan{}},
		"a state we do not know": {port("80", "new", "new"), verdict.Scan{Answered: []int{80}}},
		"no ports":               {"", verdict.Scan{}},
	} {
		t.Run(name, func(t *testing.T) {
			scans, err := parseNmap(nmapOutput("success", host(test.ports)), targets)
			if err != nil {
				t.Fatal(err)
			}
			test.want.Finished = true
			if !reflect.DeepEqual(*scans["10.0.0.1"], test.want) {
				t.Errorf("got %+v, want %+v", *scans["10.0.0.1"], test.want)
			}
		})
	}
}

// All of this could come from a machine that wants to break us.
func TestParseNmapRefuses(t *testing.T) {
	ports := func(ports string) string {
		return `<host><address addr="10.0.0.1"/><ports><extraports state="filtered"><extrareasons reason="no-response" ports="` +
			ports + `"/></extraports></ports></host>`
	}
	for _, output := range []string{
		"", "Killed", "<nmaprun>", string(nmapOutput("success", ports(""))), string(nmapOutput("success", ports("0-65535"))),
		string(nmapOutput("success", ports("1-65536"))), string(nmapOutput("success", ports("1-2-3"))),
		// These would make us keep or do much more than the text is long
		string(nmapOutput("success", silentHost("10.0.0.1"), silentHost("10.0.0.3"))),
		string(nmapOutput("success", silentHost("10.0.0.1"), silentHost("10.0.0.1"))),
		string(nmapOutput("success", ports("1-65535,1-65535"))),
		`<!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><nmaprun>&b;</nmaprun>`,
	} {
		if _, err := parseNmap([]byte(output), targets); err == nil {
			t.Errorf("%q was accepted", output)
		}
	}
}

func TestParseNmapCutOff(t *testing.T) {
	scans, err := parseNmap(nmapOutput("error", silentHost("10.0.0.1")), targets)
	if err != nil || scans["10.0.0.1"].Finished {
		t.Errorf("a scan that ended with an error counts as finished: %v", err)
	}
	// 'timeout' kills Nmap before it writes the end
	whole := string(nmapOutput("success", silentHost("10.0.0.1")))
	if _, err := parseNmap([]byte(whole[:strings.Index(whole, "<runstats>")]), targets); err == nil {
		t.Error("half a file was accepted")
	}
}
