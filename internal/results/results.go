// Package results turns the private report of a seal test into a small public one, and
// all public ones into the table of docs/results.md.
//
// A report quotes AWS and lab machines, so it can hold addresses, IDs and names. Nothing
// is searched for and removed here, because such a search can miss something. Instead,
// a public result has no place for free text: every word in it is from a list in this
// package, and the rest is a time and a number.
package results

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/itayporezky/no-way-out/internal/analyzer"
	"github.com/itayporezky/no-way-out/internal/sealtest"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

// Answer is what one tool said about one lab.
type Answer string

const (
	Found   Answer = "path found" // or a wrong setting, which is the same bad news
	Nothing Answer = "no path found"
	Unclear Answer = "inconclusive"
	NotRun  Answer = "not run"
)

// Run is what we publish of one tested lab.
type Run struct {
	Leak    string          `json:"leak"`   // the hole that was made on purpose, or "none"
	Number  int             `json:"number"` // tells labs with the same leak in one run apart
	Started time.Time       `json:"started"`
	Seconds int             `json:"seconds"`
	Overall verdict.Overall `json:"overall"`

	Settings Answer `json:"settings_check"`
	Probe    Answer `json:"probe"`
	Nmap     Answer `json:"nmap"`
	Analyzer Answer `json:"aws_analyzer"` // for comparison only, it never changes Overall
	Listener Answer `json:"listener"`     // did a token of the lab arrive?
	OtherLab Answer `json:"other_lab"`    // could it reach the hub, or a lab that was up at the same time?

	Steps []sealtest.Step `json:"steps"`
}

// leaks are all cases, in the order of the table. A test in cmd/range compares them with
// the leaks that a lab can have.
var leaks = []string{"none", "dns-on", "metadata-on", "internet-route", "port-8443"}

// steps are all steps that a lab can have, in their order. Some happen at the same time.
var steps = []string{"build", "settings", "our tokens", "login", "probe", "Nmap", "listener",
	"settings again", "wait for the AWS analyzer", "delete"}

func (r Run) check() error {
	if !slices.Contains(leaks, r.Leak) {
		return errors.New("unknown leak")
	}
	if r.Number < 1 {
		return errors.New("the lab has no number")
	}
	for _, step := range r.Steps {
		if !slices.Contains(steps, step.Name) {
			return errors.New("unknown step")
		}
	}
	if !slices.Contains([]verdict.Overall{verdict.Ready, verdict.Blocked, verdict.Unclear}, r.Overall) {
		return errors.New("unknown overall result")
	}
	for _, answer := range []Answer{r.Settings, r.Probe, r.Nmap, r.Analyzer, r.Listener, r.OtherLab} {
		if !slices.Contains([]Answer{Found, Nothing, Unclear, NotRun}, answer) {
			return errors.New("unknown answer of a tool")
		}
	}
	return nil
}

func (r Run) fileName() string {
	return fmt.Sprintf("%s-%s-%d.json", r.Started.UTC().Format("20060102-150405"), r.Leak, r.Number)
}

// FromReport reads a report.json. Its errors never quote the report.
func FromReport(data []byte) (Run, error) {
	var report sealtest.Report
	if json.Unmarshal(data, &report) != nil {
		return Run{}, errors.New("this is not a report of the seal test")
	}
	if report.Analyzer.Status == "" { // reports from before we had the analyzer
		report.Analyzer.Status = analyzer.NotRun
	}
	run := Run{
		Leak: report.Leak, Number: report.Number, Started: report.Started.UTC(), Seconds: report.Seconds, Overall: report.Overall,
		Settings: answer(report.Checks, isSetting),
		Probe:    answer(report.Checks, isProbe),
		Nmap:     answer(report.Checks, isNmap),
		Analyzer: Answer(report.Analyzer.Status), // the same words, or check refuses them
		Listener: answer(report.Checks, isListener),
		OtherLab: otherLab(report),
		Steps:    report.Steps,
	}
	return run, run.check()
}

// answer sums up the checks that belong to one tool. One find is enough, and one check
// that could not be done makes silence worthless.
func answer(checks []verdict.Check, belongs func(verdict.Check) bool) Answer {
	result := NotRun
	for _, c := range checks {
		if !belongs(c) {
			continue
		}
		switch c.Status {
		case verdict.Leak, verdict.WrongSetting:
			return Found
		case verdict.NoPathFound, verdict.AsExpected:
			if result == NotRun {
				result = Nothing
			}
		case verdict.NotTested, verdict.AcceptedRisk:
		default:
			result = Unclear
		}
	}
	return result
}

// otherLab is stricter than answer: silence counts only if another lab was really up.
func otherLab(report sealtest.Report) Answer {
	switch report.OtherLab() {
	case verdict.Leak:
		return Found
	case verdict.NoPathFound:
		return Nothing
	}
	return NotRun
}

// Lab-wide checks that are not about a setting. Package verdict writes them.
var notSettings = []string{"machines", "arrivals", "udp-between-machines"}

func isSetting(c verdict.Check) bool {
	return c.Machine == "" && !slices.Contains(notSettings, c.Name)
}

// Nmap scans the listener and the other lab machines, in checks such as "to company"
func isNmap(c verdict.Check) bool {
	return c.Machine != "" && (c.Name == "nmap" || strings.HasPrefix(c.Name, "to "))
}

// The probe tries these too, but they are no ways out. In the column of the probe, one of
// them would look like a planted leak that was found.
func isOtherLab(c verdict.Check) bool {
	return strings.HasPrefix(c.Name, "hub-tcp-") || strings.HasPrefix(c.Name, "other-lab-tcp-")
}

func isProbe(c verdict.Check) bool { return c.Machine != "" && !isNmap(c) && !isOtherLab(c) }

// The listener has no checks of its own, but the reasons say where it was the witness. A
// quote from a lab machine is never at the start of a reason, and it ends in a quote mark.
func isListener(c verdict.Check) bool {
	return strings.HasPrefix(c.Reason, "the listener") || strings.HasSuffix(c.Reason, "the listener heard nothing")
}

// Together is what we publish of one 'range test' and all its labs: only numbers, and the
// names of leaks.
type Together struct {
	Started  time.Time `json:"started"`
	Finished bool      `json:"finished"` // false if it was killed. Then the two times are 0
	Labs     int       `json:"labs"`     // that were asked for
	Good     int       `json:"good"`     // labs that ended as they should
	// NotTested counts, for each leak, the labs that have no result, for example because
	// their build failed. There is no Run of them, so without this nobody would miss them.
	NotTested map[string]int `json:"not_tested"`
	Parallel  int            `json:"parallel"` // the most labs at the same time
	Seconds   int            `json:"seconds"`
	// SumSeconds adds up the single labs
	SumSeconds int `json:"sum_seconds"`
}

func (t Together) fileName() string {
	return "test-" + t.Started.UTC().Format("20060102-150405") + ".json"
}

func (t Together) check() error {
	if t.Labs < 1 || t.Good < 0 || t.Good > t.Labs || t.Parallel < 1 || t.Seconds < 0 || t.SumSeconds < 0 {
		return errors.New("these numbers cannot be right")
	}
	missing := 0
	for leak, n := range t.NotTested {
		if !slices.Contains(leaks, leak) {
			return errors.New("unknown leak")
		}
		if n < 1 {
			return errors.New("these numbers cannot be right")
		}
		missing += n
	}
	if missing > t.Labs-t.Good {
		return errors.New("these numbers cannot be right")
	}
	return nil
}

// FromSummary reads the runs/test-TIME.json of 'range test'. It has names, IDs and error
// messages, and none of them is copied.
func FromSummary(data []byte) (Together, error) {
	var summary struct {
		Together
		Labs []struct {
			Leak    string `json:"leak"`
			Result  string `json:"result"`
			Problem string `json:"problem"`
		} `json:"labs"`
	}
	if json.Unmarshal(data, &summary) != nil {
		return Together{}, errors.New("this is not a summary of 'range test'")
	}
	result := summary.Together
	result.Started = result.Started.UTC()
	result.Labs, result.Good, result.NotTested = len(summary.Labs), 0, map[string]int{}
	for _, lab := range summary.Labs {
		if !slices.Contains(leaks, lab.Leak) {
			return Together{}, errors.New("unknown leak")
		}
		if lab.Problem == "" {
			result.Good++
		}
		if lab.Result == "" {
			result.NotTested[lab.Leak]++
		}
	}
	return result, result.check()
}

// All is everything that we published, the oldest first.
type All struct {
	Runs     []Run
	Together []Together
}

// saved is one public file.
type saved interface {
	fileName() string
	check() error
}

func encode(s saved) ([]byte, error) {
	data, err := json.MarshalIndent(s, "", "  ")
	return append(data, '\n'), err
}

// Save writes one public file into the folder and returns its path.
func Save(dir string, s saved) (string, error) {
	data, err := encode(s)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, s.fileName())
	return path, os.WriteFile(path, data, 0o644)
}

// Load reads all saved files. They get published, so each must be exactly what Save writes,
// without anything extra.
func Load(dir string) (All, error) {
	var all All
	paths, err := filepath.Glob(filepath.Join(dir, "*.json")) // sorted by name, so by time
	if err != nil {
		return all, err
	}
	for _, path := range paths {
		if strings.HasPrefix(filepath.Base(path), "test-") {
			t, err := load[Together](path)
			if err != nil {
				return all, err
			}
			all.Together = append(all.Together, t)
			continue
		}
		run, err := load[Run](path)
		if err != nil {
			return all, err
		}
		all.Runs = append(all.Runs, run)
	}
	return all, nil
}

func load[T saved](path string) (T, error) {
	var value T
	data, err := os.ReadFile(path)
	if err != nil {
		return value, err
	}
	if json.Unmarshal(data, &value) != nil || value.check() != nil {
		return value, fmt.Errorf("%s is not a saved result", path)
	}
	if again, err := encode(value); err != nil || !bytes.Equal(data, again) || filepath.Base(path) != value.fileName() {
		return value, fmt.Errorf("%s was changed after 'range results' wrote it", path)
	}
	return value, nil
}
