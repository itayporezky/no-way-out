package results

import (
	"fmt"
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
- **Listener** counts labs from which a token arrived at our machine on the internet.
  The metadata service is inside AWS, so its leak alone sends nothing there.
- **AWS analyzer** is there to compare. It never changes the decision.
- Labs where a tool gave no clear answer are not in its count. They are named next to it.

[The seal test](seal-test.md) explains the tools, and [the GitHub page](github.md) how the
labs were run.
`

// Page is the whole of docs/results.md.
func Page(runs []Run) string {
	if len(runs) == 0 {
		return pageStart + "**No runs yet.**\n"
	}
	var page strings.Builder
	page.WriteString(pageStart)
	page.WriteString("| Planted leak | Labs | Whole test | Settings check | Probe | Nmap | AWS analyzer | Listener |\n")
	page.WriteString("|---|---|---|---|---|---|---|---|\n")
	for _, leak := range leaks {
		var same []Run
		for _, run := range runs {
			if run.Leak == leak {
				same = append(same, run)
			}
		}
		name := leak
		if leak == "none" {
			name = "none (a normal lab)"
		}
		if len(same) == 0 {
			_, _ = fmt.Fprintf(&page, "| %s | 0 | no runs yet | | | | | |\n", name)
			continue
		}
		_, _ = fmt.Fprintf(&page, "| %s | %d | %s | %s | %s | %s | %s | %s |\n", name, len(same), decisions(same),
			count(same, func(r Run) Answer { return r.Settings }),
			count(same, func(r Run) Answer { return r.Probe }),
			count(same, func(r Run) Answer { return r.Nmap }),
			count(same, func(r Run) Answer { return r.Analyzer }),
			count(same, func(r Run) Answer { return r.Listener }))
	}
	page.WriteString(pageEnd)
	return page.String()
}

// decisions is such as "2 blocked, 1 inconclusive".
func decisions(runs []Run) string {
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
