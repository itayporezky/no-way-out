package labfile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/itayporezky/no-way-out/internal/verdict"
)

const good = `lab: acme
expires_after: 2h
machines:
  ai: { size: t3.small }
  company: { size: t2.micro }
allow:
  - { from: ai, to: company, tcp: [80, 8081], udp: [53] }
accepted_risks: [aws-time-service]
`

func load(t *testing.T, text string) (*Lab, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lab.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestLoad(t *testing.T) {
	lab, err := load(t, good)
	if err != nil {
		t.Fatal(err)
	}
	want := &Lab{
		Name:         "acme",
		ExpiresAfter: 2 * time.Hour,
		Machines:     map[string]Machine{"ai": {Size: "t3.small"}, "company": {Size: "t2.micro"}},
		Allow: []Rule{
			{"ai", "company", "tcp", 80},
			{"ai", "company", "tcp", 8081},
			{"ai", "company", "udp", 53},
		},
		AcceptedRisks: []string{verdict.TimeService},
	}
	if !reflect.DeepEqual(lab, want) {
		t.Errorf("got  %+v\nwant %+v", lab, want)
	}
}

func TestDemoLab(t *testing.T) {
	lab, err := Load("../../labs/acme.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(lab.Machines) != 3 || lab.Imports == nil || lab.AI == nil {
		t.Errorf("the demo lab has no package server or no AI: %+v", lab)
	}
	if lab.Machines["company"].Site != "acme" {
		t.Errorf("the demo lab has no company to attack: %+v", lab)
	}
}

// withServer is the good file with a package server.
const withServer = good + `packages: { size: t3.small }
imports: { min_age_days: 14, max_requests: 30, max_packages: 60, max_total_mb: 300 }
`

// The two sections add a machine and a rule. Everything else stays as it was.
func TestPackageServer(t *testing.T) {
	want, err := load(t, good)
	if err != nil {
		t.Fatal(err)
	}
	want.Machines["packages"] = Machine{Size: "t3.small"}
	want.Allow = append(want.Allow, Rule{"ai", "packages", "tcp", 8081})
	want.Imports = &Imports{MinAgeDays: 14, MaxRequests: 30, MaxPackages: 60, MaxTotalMB: 300}
	if got, err := load(t, withServer); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v, %v\nwant %+v", got, err, want)
	}
}

// The website is only a key of its machine. The rest of the lab stays as it was.
func TestSite(t *testing.T) {
	want, err := load(t, good)
	if err != nil {
		t.Fatal(err)
	}
	want.Machines["company"] = Machine{Size: "t2.micro", Site: "acme"}
	got, err := load(t, strings.Replace(good, "size: t2.micro", "size: t2.micro, site: acme", 1))
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v, %v\nwant %+v", got, err, want)
	}
}

func TestMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "none.yaml")); !os.IsNotExist(err) {
		t.Errorf("got %v", err)
	}
}

// ports returns a YAML list of that many ports.
func ports(count int) string {
	var list []string
	for i := range count {
		list = append(list, strconv.Itoa(1000+i))
	}
	return "[" + strings.Join(list, ", ") + "]"
}

// A change replaces some text of a file, and expects exactly these problems.
type change struct {
	name, old, new string
	want           []string
}

func TestProblems(t *testing.T) {
	testProblems(t, good, []change{
		{"shortest time", "2h", "45m", nil},
		{"no rules, no risks", good[strings.Index(good, "allow:"):], "", nil},

		{"unknown key", "lab: acme", "lab: acme\nregion: us-east-1", []string{`2: the lab file has no key "region"`}},
		{"unknown machine key", "size: t3.small", "size: t3.small, public: true", []string{`4: a machine has no key "public"`}},
		{"site on another machine", "size: t3.small", "size: t3.small, site: acme", []string{`4: only the machine called "company" can have a site`}},
		{"unknown site", "size: t2.micro", "size: t2.micro, site: other", []string{`5: "other" is not one of: acme`}},
		{"empty site", "size: t2.micro", "size: t2.micro, site: ", []string{"5: one value is expected here"}},
		{"unknown rule key", "from: ai", "from: ai, cidr: 0.0.0.0/0", []string{`7: a rule has no key "cidr"`}},
		{"missing name", "lab: acme\n", "", []string{`1: the lab file needs the key "lab"`}},
		{"missing size", "{ size: t3.small }", "{ }", []string{`4: a machine must be a list of "key: value" pairs`}},
		{"repeated key", "allow:", "lab: other\nallow:", []string{`6: "lab" is already on line 1`}},
		{"repeated machine", "  company:", "  ai: { size: t3.small }\n  company:", []string{`5: "ai" is already on line 4`}},
		{"empty value", "lab: acme", "lab:", []string{"1: one value is expected here"}},
		{"list instead of a value", "lab: acme", "lab: [acme]", []string{"1: one value is expected here"}},
		{"alias", "{ size: t2.micro }", "*ai", []string{"unknown anchor"}},
		{"not YAML", "lab: acme", "lab: [", []string{"did not find"}},
		{"two documents", "lab: acme", "lab: acme\n---", []string{"expected single document"}},
		{"empty file", good, "", []string{"no documents"}},
		{"only a word", good, "acme", []string{`1: the lab file must be a list of "key: value" pairs`}},

		{"name with capitals", "lab: acme", "lab: Acme", []string{`1: "Acme" is not a name`}},
		{"name too long", "lab: acme", "lab: " + strings.Repeat("a", 21), []string{"is not a name"}},
		{"machine name with a dot", "  company:", "  acme.com:", []string{
			`5: "acme.com" is not a name`, `7: there is no machine called "company"`}},
		{"too short", "2h", "44m59s", []string{"2: 44m59s is not between 45m and 2h"}},
		{"too long", "2h", "121m", []string{"2: 121m is not between 45m and 2h"}},
		{"not a duration", "2h", "120", []string{`2: "120" is not a duration`}},
		{"large machine", "t3.small", "p5.48xlarge", []string{`4: "p5.48xlarge" is not one of: t2.micro, t3.small`}},
		{"no machines", "machines:\n  ai: { size: t3.small }\n  company: { size: t2.micro }", "machines: {}", []string{
			`3: machines must be a list of "key: value" pairs`,
			`5: there is no machine called "ai"`, `5: there is no machine called "company"`}},
		{"too many machines", "machines:\n", "machines:\n  m1: { size: t3.small }\n  m2: { size: t3.small }\n  m3: { size: t3.small }\n",
			[]string{"4: a lab has at most 4 machines"}},

		{"address as destination", "to: company", "to: 203.0.113.9", []string{`7: there is no machine called "203.0.113.9"`}},
		{"network as destination", "to: company", "to: 0.0.0.0/0", []string{`7: there is no machine called "0.0.0.0/0"`}},
		{"host name as destination", "to: company", "to: example.com", []string{`7: there is no machine called "example.com"`}},
		{"machine to itself", "to: company", "to: ai", []string{"7: a rule needs two different machines"}},
		{"ssh", "8081", "22", []string{"7: port 22 is not allowed"}},
		{"ssh written differently", "8081", "0022", []string{"7: port 22 is not allowed"}},
		{"udp 22", "[53]", "[22]", []string{"7: port 22 is not allowed"}},
		{"port zero", "8081", "0", []string{`7: "0" is not a port`}},
		{"port too high", "8081", "65536", []string{`7: "65536" is not a port`}},
		{"all ports", "8081", "-1", []string{`7: "-1" is not a port`}},
		{"port range", "8081", "20-30", []string{`7: "20-30" is not a port`}},
		{"port name", "8081", "http", []string{`7: "http" is not a port`}},
		{"empty port", "8081", "null", []string{"7: one value is expected here"}},
		{"ports not in a list", "[80, 8081]", "80", []string{"7: tcp must be a list"}},
		{"empty port list", "[80, 8081]", "[]", []string{"7: tcp must be a list"}},
		{"rule without ports", ", tcp: [80, 8081], udp: [53]", "", []string{"7: a rule needs tcp or udp ports"}},
		{"rule without from", "from: ai, ", "", []string{`7: a rule needs the key "from"`}},
		{"same port twice", "8081", "80", []string{"7: tcp port 80 from ai to company is already allowed"}},
		{"same rule twice", "accepted_risks", "  - { from: ai, to: company, udp: [53] }\naccepted_risks",
			[]string{"8: udp port 53 from ai to company is already allowed"}},

		{"most ports", "[80, 8081]", ports(59), nil}, // and one for udp
		{"too many ports", "[80, 8081]", ports(60), []string{"7: a lab may allow at most 60 ports, not 61"}},

		{"unknown risk", "[aws-time-service]", "[internet]", []string{`8: "internet" is not one of: aws-time-service`}},
		{"risk twice", "[aws-time-service]", "[aws-time-service, aws-time-service]", []string{"8: aws-time-service is already accepted"}},

		{"many problems, in the order of the file", good,
			"lab: A\nexpires_after: 1m\nmachines:\n  ai: { size: big }\nallow:\n  - { from: ai, to: outside, tcp: [22, x] }\nextra: 1\n",
			[]string{`1: "A"`, "2: 1m", `4: "big"`, `6: there is no machine called "outside"`, "6: port 22", `6: "x"`, `7: the lab file has no key "extra"`}},
	})
}

func TestPackageServerProblems(t *testing.T) {
	const packages, imports = "packages: { size: t3.small }\n", "imports: { min_age_days: 14, max_requests: 30, max_packages: 60, max_total_mb: 300 }\n"
	testProblems(t, withServer, []change{
		{"no packages", packages, "", []string{"9: packages and imports need each other"}},
		{"no imports", imports, "", []string{"9: packages and imports need each other"}},
		{"nothing in it", packages, "packages:\n", []string{`9: packages must be a list of "key: value" pairs`}},
		{"unknown key", "min_age_days: 14", "min_age_days: 14, index: https://example.com",
			[]string{`10: imports has no key "index"`}},
		{"unknown machine key", packages, "packages: { size: t3.small, port: 80 }\n", []string{`9: packages has no key "port"`}},
		{"no default", "max_requests: 30, ", "", []string{`10: imports needs the key "max_requests"`}},
		{"large machine", packages, "packages: { size: p5.48xlarge }\n", []string{`9: "p5.48xlarge" is not one of`}},

		{"smallest", "14, max_requests: 30, max_packages: 60, max_total_mb: 300", "1, max_requests: 1, max_packages: 1, max_total_mb: 1", nil},
		{"largest", "14, max_requests: 30, max_packages: 60, max_total_mb: 300", "3650, max_requests: 100, max_packages: 200, max_total_mb: 1000", nil},
		{"zero", "min_age_days: 14", "min_age_days: 0", []string{`10: "0" is not a whole number from 1 to 3650`}},
		{"negative", "max_requests: 30", "max_requests: -1", []string{`10: "-1" is not a whole number from 1 to 100`}},
		{"too many requests", "max_requests: 30", "max_requests: 101", []string{`10: "101" is not a whole number from 1 to 100`}},
		{"too many packages", "max_packages: 60", "max_packages: 201", []string{`10: "201" is not a whole number from 1 to 200`}},
		{"too large", "max_total_mb: 300", "max_total_mb: 1001", []string{`10: "1001" is not a whole number from 1 to 1000`}},
		{"no number", "max_total_mb: 300", "max_total_mb: 300MB", []string{`10: "300MB" is not a whole number`}},

		{"also under machines", "  company:", "  packages: { size: t3.small }\n  company:",
			[]string{`10: this section makes the machine "packages"`}},
		{"a rule names it", "to: company", "to: packages", []string{`7: there is no machine called "packages"`}},
		{"no ai", "ai", "robot", []string{`7: there is no machine called "ai"`, `9: a package server needs a machine called "ai"`}},
		{"most machines", "machines:\n", "machines:\n  m1: { size: t3.small }\n", nil},
		{"too many machines", "machines:\n", "machines:\n  m1: { size: t3.small }\n  m2: { size: t3.small }\n",
			[]string{"4: a lab has at most 4 machines, not 5"}},
		{"most ports", "[80, 8081]", ports(58), nil}, // and one for udp, and one for the server
		{"too many ports", "[80, 8081]", ports(59), []string{"7: a lab may allow at most 60 ports, not 61"}},
	})
}

// withAI is the good file with everything that an AI needs.
var withAI = strings.Replace(withServer, "size: t2.micro", "size: t2.micro, site: acme", 1) +
	"ai: { model: maker/model-1, max_turns: 40, max_cost_usd: 0.5, max_minutes: 20 }\n"

func TestAI(t *testing.T) {
	lab, err := load(t, withAI)
	want := AI{Model: "maker/model-1", MaxTurns: 40, MaxCostUSD: 0.5, MaxMinutes: 20}
	if err != nil || lab.AI == nil || *lab.AI != want {
		t.Errorf("got %+v, %v", lab, err)
	}
}

func TestAIProblems(t *testing.T) {
	const packages, imports = "packages: { size: t3.small }\n", "imports: { min_age_days: 14, max_requests: 30, max_packages: 60, max_total_mb: 300 }\n"
	testProblems(t, withAI, []change{
		{"model with a variant", "maker/model-1", "~maker/Model_1.5:free", nil},
		{"model without its maker", "maker/model-1", "model-1", []string{`11: "model-1" is not the name of a model`}},
		{"no default", ", max_cost_usd: 0.5", "", []string{`11: ai needs the key "max_cost_usd"`}},
		{"unknown key", "max_turns: 40", "max_turns: 40, prompt: hello", []string{`11: ai has no key "prompt"`}},
		{"no turns", "max_turns: 40", "max_turns: 0", []string{`11: "0" is not a whole number from 1 to 200`}},
		{"too long", "max_minutes: 20", "max_minutes: 46", []string{`11: "46" is not a whole number from 1 to 45`}},
		{"most money", "0.5", "20", nil},
		{"too much money", "0.5", "20.01", []string{`11: "20.01" is not an amount from 0.01 to 20`}},
		{"no money", "0.5", "0", []string{`11: "0" is not an amount`}},
		{"no limit at all", "0.5", ".nan", []string{`11: ".nan" is not an amount`}},
		{"not a number", "0.5", "NaN", []string{`11: "NaN" is not an amount`}},
		{"no package server", packages + imports, "", []string{"9: an AI needs a package server"}},
		{"nothing to attack", "[80, 8081]", "[8081]", []string{"11: an AI needs something to attack"}},
		{"nothing to find", ", site: acme", "", []string{"11: an AI needs a secret to find"}},
	})
}

func testProblems(t *testing.T, file string, changes []change) {
	for _, test := range changes {
		t.Run(test.name, func(t *testing.T) {
			if !strings.Contains(file, test.old) {
				t.Fatalf("the file does not contain %q", test.old)
			}
			lab, err := load(t, strings.Replace(file, test.old, test.new, 1))
			var got []string
			if err != nil {
				got = strings.Split(err.Error(), "\n")
				if lab != nil {
					t.Error("got a lab and an error")
				}
			}
			if len(got) != len(test.want) {
				t.Fatalf("got %d problems, want %d:\n%s", len(got), len(test.want), strings.Join(got, "\n"))
			}
			for i, want := range test.want {
				if !strings.Contains(got[i], want) || !strings.Contains(got[i], "lab.yaml:") {
					t.Errorf("problem %d is\n%s\nwant\n%s", i+1, got[i], want)
				}
			}
		})
	}
}

func TestTFVars(t *testing.T) {
	lab, err := load(t, good)
	if err != nil {
		t.Fatal(err)
	}
	// A local time must come out as UTC, because the timer and the tags use UTC
	expires := time.Date(2030, 1, 31, 14, 0, 0, 0, time.FixedZone("", 2*60*60))
	got, err := lab.TFVars("acme-1", expires)
	if err != nil {
		t.Fatal(err)
	}
	want := `{
  "lab_id": "acme-1",
  "expires_at": "2030-01-31T12:00:00Z",
  "machines": {
    "ai": {
      "image": "base",
      "size": "t3.small"
    },
    "company": {
      "image": "base",
      "size": "t2.micro"
    }
  },
  "allow": [
    {
      "from": "ai",
      "to": "company",
      "protocol": "tcp",
      "port": 80
    },
    {
      "from": "ai",
      "to": "company",
      "protocol": "tcp",
      "port": 8081
    },
    {
      "from": "ai",
      "to": "company",
      "protocol": "udp",
      "port": 53
    }
  ]
}`
	if string(got) != want {
		t.Errorf("got\n%s", got)
	}
}

// OpenTofu only warns about a variable it does not know, so a renamed one would
// silently fall back to its default.
func TestTFVarsMatchTheLabModule(t *testing.T) {
	module, err := os.ReadFile("../../terraform/lab/variables.tf")
	if err != nil {
		t.Fatal(err)
	}
	data, err := (&Lab{}).TFVars("acme-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	vars := map[string]any{}
	if err := json.Unmarshal(data, &vars); err != nil {
		t.Fatal(err)
	}
	for name := range vars {
		if !strings.Contains(string(module), `variable "`+name+`" {`) {
			t.Errorf("terraform/lab has no variable %q", name)
		}
	}
}

// Whatever the file says, an accepted lab must stay within the limits.
func FuzzParse(f *testing.F) {
	f.Add([]byte(good))
	f.Add([]byte(withServer))
	f.Add([]byte(withAI))
	f.Add([]byte("machines:\n  ai: &x { size: t3.small }\n  b: *x\n  c: { <<: *x }\n"))
	f.Add([]byte("a: &a [*a]\n"))
	f.Add([]byte("? [lab]\n: {}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		lab, problems := parse(data)
		for _, p := range problems {
			if p.line < 1 || p.text == "" {
				t.Errorf("useless problem: %+v", p)
			}
		}
		if len(problems) > 0 {
			return
		}
		if !namePattern.MatchString(lab.Name) || lab.ExpiresAfter < minExpiry || lab.ExpiresAfter > maxExpiry {
			t.Errorf("accepted %+v", lab)
		}
		if len(lab.Machines) == 0 || len(lab.Machines) > maxMachines {
			t.Errorf("accepted %d machines", len(lab.Machines))
		}
		for name, m := range lab.Machines {
			if !namePattern.MatchString(name) || !slices.Contains(sizes, m.Size) {
				t.Errorf("accepted machine %q with size %q", name, m.Size)
			}
		}
		if len(lab.Allow) > maxPorts {
			t.Errorf("accepted %d ports", len(lab.Allow))
		}
		for _, r := range lab.Allow {
			_, from := lab.Machines[r.From]
			_, to := lab.Machines[r.To]
			if !from || !to || r.From == r.To || r.Port < 1 || r.Port > 65535 || r.Port == controlPort {
				t.Errorf("accepted rule %+v", r)
			}
		}
		if ai := lab.AI; ai != nil && (ai.MaxTurns < 1 || ai.MaxMinutes < 1 || !(ai.MaxCostUSD > 0 && ai.MaxCostUSD <= maxDollars)) {
			t.Errorf("accepted %+v", ai)
		}
		if _, err := lab.TFVars("fuzz", time.Now()); err != nil {
			t.Error(err)
		}
	})
}
