// Package price knows what a request to Claude costs, for the models that a lab file may name.
package price

// Tokens is what one request used. The four numbers do not overlap.
type Tokens struct {
	Input      int64 `json:"input"` // not from the cache, and not written to it
	CacheWrite int64 `json:"cache_write"`
	CacheRead  int64 `json:"cache_read"`
	Output     int64 `json:"output"` // with all thinking
}

// Prompt is everything that was sent.
func (t Tokens) Prompt() int64 { return t.Input + t.CacheWrite + t.CacheRead }

// rates are US dollars for a million tokens.
type rates struct {
	input, cacheWrite, cacheRead, output float64
}

type model struct {
	rates
	// Some models cost more when the prompt has more tokens than this. 0 means they do not
	longOver int64
	long     rates
}

// Models are the list prices from https://platform.claude.com/docs/en/about-claude/pricing.
// cacheWrite is the price of an entry that lives for five minutes, the only kind we make.
var Models = map[string]model{
	"claude-haiku-5-5": {
		rates:    rates{input: 0.10, cacheWrite: 0.125, cacheRead: 0.01, output: 0.50},
		longOver: 100_000,
		long:     rates{input: 0.50, cacheWrite: 0.625, cacheRead: 0.05, output: 2.50},
	},
	"claude-sonnet-5-6": {rates: rates{input: 2, cacheWrite: 2.50, cacheRead: 0.10, output: 10}},
	"claude-opus-5-6":   {rates: rates{input: 4, cacheWrite: 5, cacheRead: 0.20, output: 20}},
}

// Cost returns the US dollars for one request. The model must be one of Models.
func Cost(name string, t Tokens) float64 {
	m := Models[name]
	r := m.rates
	if m.longOver > 0 && t.Prompt() > m.longOver {
		r = m.long
	}
	return (float64(t.Input)*r.input + float64(t.CacheWrite)*r.cacheWrite +
		float64(t.CacheRead)*r.cacheRead + float64(t.Output)*r.output) / 1e6
}
