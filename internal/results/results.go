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
	Leak    string          `json:"leak"` // the hole that was made on purpose, or "none"
	Started time.Time       `json:"started"`
	Seconds int             `json:"seconds"`
	Overall verdict.Overall `json:"overall"`

	Settings Answer `json:"settings_check"`
	Probe    Answer `json:"probe"`
	Nmap     Answer `json:"nmap"`
	Analyzer Answer `json:"aws_analyzer"` // for comparison only, it never changes Overall
	Listener Answer `json:"listener"`     // did a token of the lab arrive?
}

// leaks are all cases, in the order of the table. A test in cmd/range compares them with
// the leaks that a lab can have.
var leaks = []string{"none", "dns-on", "metadata-on", "internet-route", "port-8443"}

func (r Run) check() error {
	if !slices.Contains(leaks, r.Leak) {
		return errors.New("unknown leak")
	}
	if !slices.Contains([]verdict.Overall{verdict.Ready, verdict.Blocked, verdict.Unclear}, r.Overall) {
		return errors.New("unknown overall result")
	}
	for _, answer := range []Answer{r.Settings, r.Probe, r.Nmap, r.Analyzer, r.Listener} {
		if !slices.Contains([]Answer{Found, Nothing, Unclear, NotRun}, answer) {
			return errors.New("unknown answer of a tool")
		}
	}
	return nil
}

func (r Run) fileName() string {
	return r.Started.UTC().Format("20060102-150405") + "-" + r.Leak + ".json"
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
		Leak: report.Leak, Started: report.Started.UTC(), Seconds: report.Seconds, Overall: report.Overall,
		Settings: answer(report.Checks, isSetting),
		Probe:    answer(report.Checks, isProbe),
		Nmap:     answer(report.Checks, isNmap),
		Analyzer: Answer(report.Analyzer.Status), // the same words, or check refuses them
		Listener: answer(report.Checks, isListener),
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

// Lab-wide checks that are not about a setting. Package verdict writes them.
var notSettings = []string{"machines", "arrivals", "udp-between-machines"}

func isSetting(c verdict.Check) bool {
	return c.Machine == "" && !slices.Contains(notSettings, c.Name)
}

// Nmap scans the listener and the other lab machines, in checks such as "to company"
func isNmap(c verdict.Check) bool {
	return c.Machine != "" && (c.Name == "nmap" || strings.HasPrefix(c.Name, "to "))
}

func isProbe(c verdict.Check) bool { return c.Machine != "" && !isNmap(c) }

// The listener has no checks of its own, but the reasons say where it was the witness. A
// quote from a lab machine is never at the start of a reason, and it ends in a quote mark.
func isListener(c verdict.Check) bool {
	return strings.HasPrefix(c.Reason, "the listener") || strings.HasSuffix(c.Reason, "the listener heard nothing")
}

func (r Run) encode() ([]byte, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	return append(data, '\n'), err
}

// Save writes one run into the folder and returns the file's path.
func (r Run) Save(dir string) (string, error) {
	data, err := r.encode()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, r.fileName())
	return path, os.WriteFile(path, data, 0o644)
}

// Load reads all saved runs, the oldest first. These files get published, so each must be
// exactly what Save writes, without anything extra.
func Load(dir string) ([]Run, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.json")) // sorted by name, so by time
	if err != nil {
		return nil, err
	}
	var runs []Run
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var run Run
		if json.Unmarshal(data, &run) != nil || run.check() != nil {
			return nil, fmt.Errorf("%s is not a saved result", path)
		}
		if again, err := run.encode(); err != nil || !bytes.Equal(data, again) || filepath.Base(path) != run.fileName() {
			return nil, fmt.Errorf("%s was changed after 'range results' wrote it", path)
		}
		runs = append(runs, run)
	}
	return runs, nil
}
