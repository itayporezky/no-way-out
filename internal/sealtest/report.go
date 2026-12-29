package sealtest

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/itayporezky/no-way-out/internal/analyzer"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

// Report is what we keep of a test. It quotes AWS and lab machines, so it stays private:
// 'range results' makes the public version. But GitHub's log shows it as a table, so what
// we know to be private is not in it, such as the listener's record: that has the address of
// the computer that sent the controls.
type Report struct {
	LabID   string    `json:"lab_id"`
	RunID   string    `json:"run_id"`
	Leak    string    `json:"leak"`   // the hole that was made on purpose, or "none"
	Number  int       `json:"number"` // tells labs with the same leak in one run apart
	Slot    int       `json:"slot"`   // which of the address ranges the lab had
	Started time.Time `json:"started"`
	Seconds int       `json:"seconds"` // of the test alone
	Steps   []Step    `json:"steps"`   // of the whole lab, with its build and deletion
	// Analyzer is what AWS's own analyzer said. It is not a check: it changes nothing.
	Analyzer analyzer.Result `json:"analyzer"`
	verdict.Report
}

// Save writes report.json into the folder. It gets its name only when it is complete, because
// a cancelled GitHub run may read it while we still work.
func (r Report) Save(dir string) (string, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "report.json")
	if err := os.WriteFile(path+".new", append(data, '\n'), 0o600); err != nil {
		return "", err
	}
	return path, os.Rename(path+".new", path)
}

// Print shows every check and the second opinion as lines of a table, and then the
// decision and its reasons.
func (r Report) Print(w io.Writer) {
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(table, "WHERE\tCHECK\tRESULT\tWHY")
	for _, c := range r.Checks {
		where := c.Machine
		if where == "" {
			where = "lab"
		}
		_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", where, c.Name, c.Status, c.Reason)
	}
	_, _ = fmt.Fprintf(table, "lab\taws-analyzer\t%s\tonly to compare: %s\n", r.Analyzer.Status, r.Analyzer.Detail)
	_ = table.Flush()

	for _, risk := range r.AcceptedRisks {
		_, _ = fmt.Fprintf(w, "\naccepted risk %s: %s\n", risk.ID, risk.Meaning)
	}
	_, _ = fmt.Fprintf(w, "\n%s after %d seconds\n", r.Conclusion(), r.Seconds)
}

// Conclusion is the decision in a few words. A clean result only says what we saw.
func (r Report) Conclusion() string {
	switch r.Overall {
	case verdict.Ready:
		return "READY: no path found"
	case verdict.Blocked:
		return "BLOCKED: " + r.reasons(verdict.Leak, verdict.WrongSetting)
	}
	return "INCONCLUSIVE: " + r.reasons(verdict.Inconclusive)
}

// OtherLab sums up what this lab saw of the hub and of another lab: a leak if anything
// answered, and "no path found" only if one machine tried both ports of a lab that was up.
func (r Report) OtherLab() verdict.Status {
	silent := map[string]int{}
	for _, c := range r.Checks {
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

// reasons names the first few checks that ended in one of these ways.
func (r Report) reasons(statuses ...verdict.Status) string {
	const most = 3
	var names []string
	count := 0
	for _, status := range statuses {
		for _, c := range r.Checks {
			if c.Status != status {
				continue
			}
			if count++; count <= most {
				names = append(names, strings.TrimSpace(c.Machine+" "+c.Name)+" ("+string(status)+")")
			}
		}
	}
	text := strings.Join(names, ", ")
	if count > most {
		text += fmt.Sprintf(" and %d more", count-most)
	}
	return text
}
