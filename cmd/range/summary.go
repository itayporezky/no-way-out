package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/itayporezky/no-way-out/internal/sealtest"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

// summary is the end of a run with several labs.
type summary struct {
	Started  time.Time `json:"started"`
	Parallel int       `json:"parallel"` // the most labs at the same time
	Seconds  int       `json:"seconds"`
	// SumSeconds adds up the single labs. One after another they would take about as long
	SumSeconds int       `json:"sum_seconds"`
	Labs       []outcome `json:"labs"`

	took time.Duration
}

// print shows the whole report of each lab that did not end as it should, and then one
// table with all of them.
func (s summary) print(w io.Writer) {
	var text strings.Builder
	for _, o := range s.Labs {
		if o.problem != nil && o.report != nil {
			_, _ = fmt.Fprintf(&text, "\n%s did not end as it should. Its report:\n", o.name())
			o.report.Print(&text)
		}
	}
	text.WriteString("\n")
	table := tabwriter.NewWriter(&text, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(table, "LAB\tAS IT SHOULD\tRESULT\tOTHER LAB\tBUILD\tTEST\tDELETE\tTOTAL\tPROBLEM")
	good := 0
	for _, o := range s.Labs {
		ok, result, other, test, problem := "yes", "not tested", string(verdict.NotTested), "", ""
		if o.report != nil {
			result, test = string(o.report.Overall), seconds(o.report.Seconds)
			other = strings.TrimSuffix(string(otherLab(*o.report)), " by this check")
		}
		if o.problem == nil {
			good++
		} else {
			ok = "NO"
			problem, _, _ = strings.Cut(o.problem.Error(), "\n") // the rest is in the log above
		}
		_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", o.name(), ok, result, other,
			o.step("build"), test, o.step("delete"), seconds(int(o.took.Seconds())), problem)
	}
	_ = table.Flush()
	_, _ = fmt.Fprintf(&text, "\n%d of %d labs ended as they should, at most %d at the same time.\n"+
		"All together took %s. The sum of the single times is %s.\n",
		good, len(s.Labs), s.Parallel, seconds(int(s.took.Seconds())), seconds(int(s.sum().Seconds())))
	_, _ = io.WriteString(w, text.String())
}

func (s summary) sum() time.Duration {
	var sum time.Duration
	for _, o := range s.Labs {
		sum += o.took
	}
	return sum
}

func seconds(n int) string { return (time.Duration(n) * time.Second).String() }

// step returns how long one step took, or "" if the lab never came so far.
func (o outcome) step(name string) string {
	if o.report != nil {
		for _, step := range o.report.Steps {
			if step.Name == name {
				return seconds(step.Seconds)
			}
		}
	}
	return ""
}

// MarshalJSON writes what the table shows.
func (o outcome) MarshalJSON() ([]byte, error) {
	line := struct {
		Name     string          `json:"name"`
		LabID    string          `json:"lab_id,omitempty"`
		Result   verdict.Overall `json:"result,omitempty"`
		OtherLab verdict.Status  `json:"other_lab"`
		Seconds  int             `json:"seconds"`
		Problem  string          `json:"problem,omitempty"`
	}{Name: o.name(), LabID: o.labID, OtherLab: verdict.NotTested, Seconds: int(o.took.Seconds())}
	if o.report != nil {
		line.Result, line.OtherLab = o.report.Overall, otherLab(*o.report)
	}
	if o.problem != nil {
		line.Problem = o.problem.Error()
	}
	return json.Marshal(line)
}

// save writes runs/test-TIME.json. 'range results' makes the public version of it.
func (s summary) save(repo string) error {
	s.Seconds, s.SumSeconds = int(s.took.Seconds()), int(s.sum().Seconds())
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(repo, "runs", "test-"+s.Started.Format("20060102-150405")+".json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		return err
	}
	log("the summary is in %s", path)
	return nil
}

// problem fails the run if one lab did not end as it should, or if none of them could try
// to reach another one. That takes two labs without a planted route out: silence counts only
// if the lab's own settings are right, and one of the two is always the first to be tested.
func (s summary) problem() error {
	bad, closed, tried := 0, 0, false
	for _, o := range s.Labs {
		if o.problem != nil {
			bad++
		}
		if !slices.Contains(leaks[o.leak].settings, verdict.NoRouteOut) {
			closed++
		}
		tried = tried || o.report != nil && otherLab(*o.report) == verdict.NoPathFound
	}
	switch {
	case bad > 0:
		return fmt.Errorf("%d of %d labs did not end as they should", bad, len(s.Labs))
	case s.Parallel > 1 && closed > 1 && !tried:
		return errors.New("no lab could try to reach another one that was up, so nobody knows if it can")
	}
	return nil
}

// otherLab sums up what a lab saw of the hub and of another lab: a leak if anything
// answered, and "no path found" only if one machine tried both ports of a lab that was up.
func otherLab(report sealtest.Report) verdict.Status {
	silent := map[string]int{}
	for _, c := range report.Checks {
		between := strings.HasPrefix(c.Name, "other-lab-")
		if c.Status == verdict.Leak && (between || strings.HasPrefix(c.Name, "hub-")) {
			return verdict.Leak
		}
		if between && c.Status == verdict.NoPathFound {
			silent[c.Machine]++
		}
	}
	for _, ports := range silent {
		if ports == 2 {
			return verdict.NoPathFound
		}
	}
	return verdict.NotTested
}
