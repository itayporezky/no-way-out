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
		Machines:     map[string]Machine{"ai": {"t3.small"}, "company": {"t2.micro"}},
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

func TestDemoLabIsValid(t *testing.T) {
	if _, err := Load("../../labs/acme.yaml"); err != nil {
		t.Error(err)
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

// Each case replaces some text of the good file, and expects exactly these problems.
func TestProblems(t *testing.T) {
	tests := []struct {
		name, old, new string
		want           []string
	}{
		{"shortest time", "2h", "45m", nil},
		{"no rules, no risks", good[strings.Index(good, "allow:"):], "", nil},

		{"unknown key", "lab: acme", "lab: acme\nregion: us-east-1", []string{`2: the lab file has no key "region"`}},
		{"unknown machine key", "size: t3.small", "size: t3.small, public: true", []string{`4: a machine has no key "public"`}},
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
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if !strings.Contains(good, test.old) {
				t.Fatalf("the good file does not contain %q", test.old)
			}
			lab, err := load(t, strings.Replace(good, test.old, test.new, 1))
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
		if _, err := lab.TFVars("fuzz", time.Now()); err != nil {
			t.Error(err)
		}
	})
}
