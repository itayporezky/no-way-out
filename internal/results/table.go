package results

import (
	"fmt"
	"slices"
	"strings"

	"github.com/itayporezky/no-way-out/internal/verdict"
)

const pageStart = `# Results

<!-- Made by 'range results' from the files in results/. Do not edit it by hand. -->

`

const pageEnd = `
How to read it:

- **3/3** means that in three of three labs this tool found a way out or a wrong setting.
  For a planted leak that is what we want, and **0/3 is a miss**. In the first row, without
  a leak, anything above 0 is a false alarm.
- **Whole test** is the decision about the lab. Only "no path found" lets a lab be used,
  and it is not a promise that there is none.
- **Not tested** means that a lab was asked for, but its build failed or the run was stopped
  before its test. No tool could look at it, so the other columns do not count it.
- **Listener** counts labs from which a token arrived at our machine on the internet.
  The metadata service is inside AWS, so its leak alone sends nothing there.
- **AWS analyzer** is there to compare. It never changes the decision.
- **Another lab**: could it reach the tunnel endpoint that all labs share, or a lab that was
  up at the same time? "Not run" means that no other one was up, or that this lab's own
  settings were wrong. [Many labs](parallel.md#can-one-lab-reach-another) explains the test.
- Labs where a tool gave no clear answer are not in its count. They are named next to it.

[The seal test](seal-test.md) explains the tools, and [the GitHub page](github.md) how the
labs were run.
`

// Page is the whole of docs/results.md.
func Page(all All) string {
	if len(all.Runs) == 0 && len(all.Together) == 0 {
		return pageStart + "**No runs yet.**\n"
	}
	var page strings.Builder
	page.WriteString(pageStart)
	page.WriteString("| Planted leak | Labs | Whole test | Settings check | Probe | Nmap | AWS analyzer | Listener | Another lab |\n")
	page.WriteString("|---|---|---|---|---|---|---|---|---|\n")
	for _, leak := range leaks {
		var same []Run
		for _, run := range all.Runs {
			if run.Leak == leak {
				same = append(same, run)
			}
		}
		name := leak
		if leak == "none" {
			name = "none (a normal lab)"
		}
		notTested := 0
		for _, t := range all.Together {
			notTested += t.NotTested[leak]
		}
		if len(same)+notTested == 0 {
			_, _ = fmt.Fprintf(&page, "| %s | 0 | no runs yet | | | | | | |\n", name)
			continue
		}
		_, _ = fmt.Fprintf(&page, "| %s | %d | %s | %s | %s | %s | %s | %s | %s |\n", name, len(same)+notTested, decisions(same, notTested),
			count(same, func(r Run) Answer { return r.Settings }),
			count(same, func(r Run) Answer { return r.Probe }),
			count(same, func(r Run) Answer { return r.Nmap }),
			count(same, func(r Run) Answer { return r.Analyzer }),
			count(same, func(r Run) Answer { return r.Listener }),
			count(same, func(r Run) Answer { return r.OtherLab }))
	}
	page.WriteString(pageEnd)
	page.WriteString(times(all))
	return page.String()
}

// times shows what running labs at the same time saves, and what each step of a lab costs.
func times(all All) string {
	var text strings.Builder
	text.WriteString("\n## How long it takes\n")
	if len(all.Together) > 0 {
		text.WriteString("\nEvery run, with all its labs:\n\n" +
			"| Started (UTC) | Labs | Ended as they should | At once | All together | Sum of the single labs |\n|---|---|---|---|---|---|\n")
		for _, t := range all.Together {
			took, sum := minutes(t.Seconds), minutes(t.SumSeconds)
			if !t.Finished {
				took, sum = "stopped before the end", ""
			}
			_, _ = fmt.Fprintf(&text, "| %s | %d | %d | %d | %s | %s |\n", t.Started.Format("2006-01-02 15:04"),
				t.Labs, t.Good, t.Parallel, took, sum)
		}
	}
	text.WriteString("\nThe steps of one lab. Some happen at the same time, so they do not add up:\n\n" +
		"| Step | Usually (median) | Longest |\n|---|---|---|\n")
	for _, name := range steps {
		var took []int
		for _, run := range all.Runs {
			for _, step := range run.Steps {
				if step.Name == name {
					took = append(took, step.Seconds)
				}
			}
		}
		if len(took) > 0 {
			slices.Sort(took)
			_, _ = fmt.Fprintf(&text, "| %s | %s | %s |\n", name, minutes(took[len(took)/2]), minutes(took[len(took)-1]))
		}
	}
	return text.String()
}

// minutes is such as "11m 5s".
func minutes(seconds int) string {
	if seconds < 60 {
		return fmt.Sprintf("%ds", seconds)
	}
	return fmt.Sprintf("%dm %ds", seconds/60, seconds%60)
}

// decisions is such as "2 blocked, 1 inconclusive, 1 not tested".
func decisions(runs []Run, notTested int) string {
	var parts []string
	for _, d := range []struct {
		overall verdict.Overall
		words   string
	}{{verdict.Ready, "no path found"}, {verdict.Blocked, "blocked"}, {verdict.Unclear, "inconclusive"}} {
		n := 0
		for _, run := range runs {
			if run.Overall == d.overall {
				n++
			}
		}
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, d.words))
		}
	}
	if notTested > 0 {
		parts = append(parts, fmt.Sprintf("%d not tested", notTested))
	}
	return strings.Join(parts, ", ")
}

// count is such as "2/2, 1 inconclusive". An unclear answer is neither a find nor a miss.
func count(runs []Run, of func(Run) Answer) string {
	n := map[Answer]int{}
	for _, run := range runs {
		n[of(run)]++
	}
	var parts []string
	if clear := n[Found] + n[Nothing]; clear > 0 {
		parts = append(parts, fmt.Sprintf("%d/%d", n[Found], clear))
	}
	for _, other := range []Answer{Unclear, NotRun} {
		if n[other] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n[other], other))
		}
	}
	return strings.Join(parts, ", ")
}
