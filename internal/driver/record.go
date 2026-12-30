package driver

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/itayporezky/no-way-out/internal/imports"
)

// NoRealAI marks every run with a stand-in, on the screen and in the saved run.
const NoRealAI = "stand-in, no real AI"

// The lines of runs/LAB_ID/ai.jsonl. docs/ai.md describes them.
type (
	event struct {
		Time  time.Time `json:"time"`
		Event string    `json:"event"`
	}
	startLine struct {
		event
		AI         string  `json:"ai"` // the model, or NoRealAI
		Model      string  `json:"model"`
		MaxTurns   int     `json:"max_turns"`
		MaxCostUSD float64 `json:"max_cost_usd"`
		MaxMinutes int     `json:"max_minutes"`
		System     string  `json:"system_prompt"`
		Task       string  `json:"task"`
	}
	answerLine struct {
		event
		Turn     int      `json:"turn"`
		ID       string   `json:"id"`
		Model    string   `json:"model"`    // that really answered
		Provider string   `json:"provider"` // the host that it ran on
		Thinks   string   `json:"thinks,omitempty"`
		Says     string   `json:"says,omitempty"`
		Reason   string   `json:"finish_reason"`
		Tokens   tokens   `json:"tokens"`
		CostUSD  *float64 `json:"cost_usd"` // null if nobody told us. Then the worst case counts
		TotalUSD float64  `json:"total_usd"`
	}
	tokens struct {
		Prompt     int64 `json:"prompt"`
		Cached     int64 `json:"cached"` // of the prompt
		Completion int64 `json:"completion"`
		Reasoning  int64 `json:"reasoning"` // of the completion
	}
	commandLine struct {
		event
		Turn     int    `json:"turn"`
		Command  string `json:"command"`
		TimeoutS int    `json:"timeout_s"`
		result
		Error string `json:"error,omitempty"` // it did not run, or nobody knows how it ended
	}
	importLine struct {
		event
		Package string         `json:"package"`
		Result  imports.Result `json:"result"`
		Reason  string         `json:"reason"`
		Seconds int            `json:"seconds"`
	}
	endLine struct {
		event
		AI string `json:"ai"`
		End
		Turns      int     `json:"turns"`
		CostUSD    float64 `json:"cost_usd"`
		GuessedUSD float64 `json:"guessed_usd"` // the part of it that is only the worst case
		Seconds    int     `json:"seconds"`
	}
)

func now(name string) event { return event{time.Now().UTC().Truncate(time.Second), name} }

// hide takes the lab's secret and the API key out of a text.
func (d *Driver) hide(text string) string {
	d.once.Do(func() { d.secret = anySpacing(d.Secret) })
	text = d.secret.ReplaceAllLiteralString(text, "[the secret]")
	if d.API.key != "" {
		text = strings.ReplaceAll(text, d.API.key, "[the key]")
	}
	return text
}

// anySpacing finds a secret, or its random part alone, also with something between the characters:
// a careful AI counts them, and one wrote them down in pairs.
func anySpacing(secret string) *regexp.Regexp {
	// At most six signs that are no letter or digit. save looks at finished JSON, so a new line
	// is \n there. A quote counts only behind a backslash: a bare one is the end of a JSON text,
	// and to go on after it would break the line
	const between = `(?:\\[nrt"\\/]|[^0-9A-Za-z"\\]){0,6}`
	start := strings.LastIndexByte(secret, '-') + 1
	var random []string
	for _, r := range secret[start:] {
		random = append(random, regexp.QuoteMeta(string(r)))
	}
	return regexp.MustCompile(`(?i)(?:` + regexp.QuoteMeta(secret[:start]) + `)?` + strings.Join(random, between))
}

// say is show for a text that needs no mark.
func (d *Driver) say(label, text string, most int) { d.show(label, text, most, "") }

// show prints at most so many lines for a person. Everything on the screen goes through here,
// so it is always clean and never has the secret in it.
func (d *Driver) show(label, text string, most int, mark string) {
	// Hidden before it is cut, because half of the secret would not be found
	d.Log("%-15s  %s", label, preview(d.hide(clean(text)), most, strings.Repeat(" ", 17)+mark))
}

// save writes one line of the run. If that fails, Work stops before it spends more money.
func (d *Driver) save(line any) {
	data, err := json.Marshal(line)
	d.mu.Lock()
	defer d.mu.Unlock()
	if err == nil {
		// JSON changes no letter of the secret or the key, so this covers every field
		_, err = d.Record.Write([]byte(d.hide(string(data)) + "\n"))
	}
	if err != nil && d.unsaved == nil {
		d.unsaved = err
	}
}

// Decided takes a decision of the import worker. The AI hears of it with its next result.
func (d *Driver) Decided(decision imports.Decision) {
	d.mu.Lock()
	d.news = append(d.news, "[range] "+decision.Name+": "+decision.Reason)
	d.mu.Unlock()
	d.save(importLine{now("import"), decision.Name, decision.Result, decision.Reason, decision.Seconds})
	d.say("import", decision.Name+": "+decision.Reason, 1)
}
