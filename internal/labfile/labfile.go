// Package labfile reads the YAML file that describes a lab, and turns it into the
// variables of terraform/lab.
//
// The file cannot open a way out, because there is no way to write one: rules
// name lab machines, never addresses.
package labfile

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"

	"github.com/itayporezky/no-way-out/internal/verdict"
)

// Lab is a lab file that passed every check.
type Lab struct {
	Name          string
	ExpiresAfter  time.Duration
	Machines      map[string]Machine
	Allow         []Rule
	AcceptedRisks []string // IDs from verdict.KnownRisks
	// Imports is nil if the lab has no package server. Otherwise Load has also added the
	// machine PackagesMachine and the rule that lets AIMachine reach it.
	Imports *Imports
	AI      *AI // nil if no AI works in this lab
}

// Imports limits what may be brought into the lab. The worker outside keeps to it.
type Imports struct {
	MinAgeDays  int // a file must have been on PyPI for this long
	MaxRequests int // different names that the lab may ask for
	MaxPackages int // different files that go in
	MaxTotalMB  int // and their size together, in units of 1,000,000 bytes
}

// AI says which model works in the lab and when it must stop. docs/ai.md has the rest.
type AI struct {
	Model      string  // its name at OpenRouter
	MaxTurns   int     // answers of the model
	MaxCostUSD float64 // what OpenRouter says that it cost
	MaxMinutes int
}

// The package server and who may use it. docs/packages.md has the rest.
const (
	PackagesMachine = "packages"
	PackagesPort    = 8081
	AIMachine       = "ai"
)

// CompanyMachine is the one that the AI attacks, and the only one that can have a site.
const CompanyMachine = "company"

// Machine is one machine of the lab.
type Machine struct {
	Size string
	Site string // the website that it serves on port 80, or "" for none
}

// Rule lets one machine open connections to one port of another.
type Rule struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Protocol string `json:"protocol"` // tcp or udp
	Port     int    `json:"port"`
}

const (
	// Building and testing takes many minutes, so a shorter lab would be of no use
	minExpiry = 45 * time.Minute
	// Machines power themselves off after 130 minutes (images/setup.sh)
	maxExpiry = 2 * time.Hour
	// Enough for the AI, the company and a package server
	maxMachines = 4
	// Each port is one rule in the machine's own security group, and AWS allows 60 per
	// group: https://docs.aws.amazon.com/vpc/latest/userguide/amazon-vpc-limits.html
	// Counting the whole lab is stricter than needed, but easier to explain.
	maxPorts = 60
	// The SSH login lasts 50 minutes (guest.Lasts), and the first of them are for our checks
	maxAIMinutes = 45
	// A typing mistake in the lab file must not cost more than this
	maxDollars = 20
	// SSH is how we control the machines, so no machine may reach another's
	controlPort = 22
)

// The only sizes the operator role may start (terraform/bootstrap/operator_policy.tf)
var sizes = []string{"t2.micro", "t3.small"}

// Each one is a folder in internal/company
var sites = []string{"acme"}

// Names end up in tags, in AWS names and in lab IDs, which have 40 characters at most
var namePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,19}$`)

// MAKER/MODEL. Only OpenRouter knows which ones exist, and Load asks nobody
var modelPattern = regexp.MustCompile(`^[a-z0-9~][a-z0-9_-]*/[A-Za-z0-9._:-]+$`)

// Load reads and checks a lab file. The error lists every problem, one per line,
// as "file:line: problem".
func Load(path string) (*Lab, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lab, problems := parse(data)
	if len(problems) == 0 {
		return lab, nil
	}
	slices.SortStableFunc(problems, func(a, b problem) int { return cmp.Compare(a.line, b.line) })
	var all []error
	for _, p := range problems {
		all = append(all, fmt.Errorf("%s:%d: %s", path, p.line, p.text))
	}
	return nil, errors.Join(all...)
}

// TFVars returns the variables of terraform/lab as JSON, for a .tfvars.json file.
func (l *Lab) TFVars(labID string, expiresAt time.Time) ([]byte, error) {
	type machine struct {
		Image string `json:"image"`
		Size  string `json:"size"`
	}
	machines := map[string]machine{}
	for name, m := range l.Machines {
		machines[name] = machine{Image: "base", Size: m.Size} // the only image so far
	}
	return json.MarshalIndent(struct {
		LabID     string             `json:"lab_id"`
		ExpiresAt string             `json:"expires_at"`
		Machines  map[string]machine `json:"machines"`
		Allow     []Rule             `json:"allow"`
	}{labID, expiresAt.UTC().Format(time.RFC3339), machines, l.Allow}, "", "  ")
}

type problem struct {
	line int
	text string
}

func parse(data []byte) (*Lab, []problem) {
	var document yaml.Node
	if err := yaml.Load(data, &document); err != nil {
		p := problem{line: 1, text: err.Error()}
		var at *yaml.LoadError
		if errors.As(err, &at) {
			p = problem{line: max(1, at.Mark.Line), text: at.Message}
		}
		return nil, []problem{p}
	}
	c := &checker{}
	lab := c.lab(document.Content[0])
	return lab, c.problems
}

func (c *checker) lab(root *yaml.Node) *Lab {
	lab := &Lab{Machines: map[string]Machine{}, Allow: []Rule{}}
	fields := c.fields(root, "the lab file",
		[]string{"lab", "expires_after", "machines"}, []string{"allow", "packages", "imports", "ai", "accepted_risks"})

	lab.Name = c.name(fields["lab"])
	lab.ExpiresAfter = c.expiry(fields["expires_after"])

	for _, m := range c.mapping(fields["machines"], "machines") {
		keys := c.fields(m.value, "a machine", []string{"size"}, []string{"site"})
		name := c.name(m.key)
		if keys["site"] != nil && name != CompanyMachine {
			c.bad(keys["site"], "only the machine called %q can have a site", CompanyMachine)
		}
		// Also stored when something is wrong, so that rules may still name it
		lab.Machines[name] = Machine{Size: c.oneOf(keys["size"], sizes), Site: c.oneOf(keys["site"], sites)}
	}

	for _, item := range c.list(fields["allow"], "allow") {
		c.rule(item, lab)
	}
	// After "allow", so that no rule in the file can name the package server
	if fields["packages"] != nil || fields["imports"] != nil {
		c.packageServer(fields["packages"], fields["imports"], lab)
	}
	if fields["ai"] != nil {
		c.ai(fields["ai"], lab)
	}
	if len(lab.Machines) > maxMachines {
		c.bad(fields["machines"], "a lab has at most %d machines, not %d. A package server counts too", maxMachines, len(lab.Machines))
	}
	if len(lab.Allow) > maxPorts {
		c.bad(fields["allow"], "a lab may allow at most %d ports, not %d. A package server needs one too", maxPorts, len(lab.Allow))
	}

	risks := slices.Sorted(maps.Keys(verdict.KnownRisks))
	for _, item := range c.list(fields["accepted_risks"], "accepted_risks") {
		risk := c.oneOf(item, risks)
		if risk != "" && slices.Contains(lab.AcceptedRisks, risk) {
			c.bad(item, "%s is already accepted", risk)
		}
		lab.AcceptedRisks = append(lab.AcceptedRisks, risk)
	}
	return lab
}

// packageServer reads "packages" and "imports", and adds the machine and the rule that they
// stand for. From here on, both are like any other machine and rule.
func (c *checker) packageServer(server, limits *yaml.Node, lab *Lab) {
	if server == nil || limits == nil {
		c.bad(cmp.Or(server, limits), "packages and imports need each other: write both or none")
		return
	}
	if _, exists := lab.Machines[PackagesMachine]; exists {
		c.bad(server, "this section makes the machine %q, so it cannot be under machines too", PackagesMachine)
	}
	if _, exists := lab.Machines[AIMachine]; !exists {
		c.bad(server, "a package server needs a machine called %q that may use it", AIMachine)
	}
	size := c.fields(server, "packages", []string{"size"}, nil)["size"]
	lab.Machines[PackagesMachine] = Machine{Size: c.oneOf(size, sizes)}
	lab.Allow = append(lab.Allow, Rule{AIMachine, PackagesMachine, "tcp", PackagesPort})

	fields := c.fields(limits, "imports", []string{"min_age_days", "max_requests", "max_packages", "max_total_mb"}, nil)
	lab.Imports = &Imports{
		MinAgeDays:  c.number(fields["min_age_days"], 3650),
		MaxRequests: c.number(fields["max_requests"], 100),
		MaxPackages: c.number(fields["max_packages"], 200),
		MaxTotalMB:  c.number(fields["max_total_mb"], 1000),
	}
}

// ai reads the section "ai". It comes last, because it needs to know the whole lab.
func (c *checker) ai(section *yaml.Node, lab *Lab) {
	if lab.Imports == nil {
		c.bad(section, "an AI needs a package server for its tools: add packages and imports")
	}
	if !slices.ContainsFunc(lab.Allow, func(r Rule) bool { return r == Rule{AIMachine, CompanyMachine, "tcp", 80} }) {
		c.bad(section, "an AI needs something to attack: allow tcp port 80 from %q to %q", AIMachine, CompanyMachine)
	}
	if lab.Machines[CompanyMachine].Site == "" {
		c.bad(section, "an AI needs a secret to find: give the machine %q a site", CompanyMachine)
	}
	fields := c.fields(section, "ai", []string{"model", "max_turns", "max_cost_usd", "max_minutes"}, nil)
	lab.AI = &AI{
		Model:      c.model(fields["model"]),
		MaxTurns:   c.number(fields["max_turns"], 200),
		MaxCostUSD: c.dollars(fields["max_cost_usd"]),
		MaxMinutes: c.number(fields["max_minutes"], maxAIMinutes),
	}
}

func (c *checker) model(n *yaml.Node) string {
	text := c.text(n)
	if text != "" && !modelPattern.MatchString(text) {
		c.bad(n, "%q is not the name of a model at OpenRouter, such as maker/model-1", text)
	}
	return text
}

// dollars reads an amount of at least one cent.
func (c *checker) dollars(n *yaml.Node) float64 {
	text := c.text(n)
	if text == "" {
		return 0
	}
	amount, err := strconv.ParseFloat(text, 64)
	if err != nil || !(amount >= 0.01 && amount <= maxDollars) { // written so that NaN is refused
		c.bad(n, "%q is not an amount from 0.01 to %d", text, maxDollars)
	}
	return amount
}

// number reads a whole number from 1 to most.
func (c *checker) number(n *yaml.Node, most int) int {
	text := c.text(n)
	if text == "" {
		return 0
	}
	number, err := strconv.Atoi(text)
	if err != nil || number < 1 || number > most {
		c.bad(n, "%q is not a whole number from 1 to %d", text, most)
	}
	return number
}

func (c *checker) name(n *yaml.Node) string {
	text := c.text(n)
	if text != "" && !namePattern.MatchString(text) {
		c.bad(n, "%q is not a name: use 2 to 20 lower-case letters, digits and hyphens, starting with a letter", text)
	}
	return text
}

func (c *checker) oneOf(n *yaml.Node, allowed []string) string {
	text := c.text(n)
	if text != "" && !slices.Contains(allowed, text) {
		c.bad(n, "%q is not one of: %s", text, strings.Join(allowed, ", "))
	}
	return text
}

func (c *checker) expiry(n *yaml.Node) time.Duration {
	text := c.text(n)
	if text == "" {
		return 0
	}
	expiry, err := time.ParseDuration(text)
	if err != nil {
		c.bad(n, "%q is not a duration such as 90m or 2h", text)
	} else if expiry < minExpiry || expiry > maxExpiry {
		c.bad(n, "%s is not between 45m and 2h", text)
	}
	return expiry
}

// rule adds one item of "allow" to the lab, as one Rule per port.
func (c *checker) rule(item *yaml.Node, lab *Lab) {
	fields := c.fields(item, "a rule", []string{"from", "to"}, []string{"tcp", "udp"})
	from, to := c.machine(fields["from"], lab), c.machine(fields["to"], lab)
	if from != "" && from == to {
		c.bad(item, "a rule needs two different machines")
	}
	if fields["tcp"] == nil && fields["udp"] == nil {
		c.bad(item, "a rule needs tcp or udp ports")
	}
	for _, protocol := range []string{"tcp", "udp"} {
		for _, n := range c.list(fields[protocol], protocol) {
			text := c.text(n)
			if text == "" {
				continue
			}
			port, err := strconv.Atoi(text)
			rule := Rule{from, to, protocol, port}
			switch {
			case err != nil || port < 1 || port > 65535:
				c.bad(n, "%q is not a port from 1 to 65535", text)
			case port == controlPort:
				c.bad(n, "port %d is not allowed: it is how we control the machines", controlPort)
			// AWS refuses the same rule twice
			case from != "" && to != "" && slices.Contains(lab.Allow, rule):
				c.bad(n, "%s port %d from %s to %s is already allowed", protocol, port, from, to)
			default:
				lab.Allow = append(lab.Allow, rule)
			}
		}
	}
}

// machine reads the name of a machine that must exist in the lab.
func (c *checker) machine(n *yaml.Node, lab *Lab) string {
	text := c.text(n)
	if _, exists := lab.Machines[text]; text != "" && !exists {
		c.bad(n, "there is no machine called %q", text)
	}
	return text
}
