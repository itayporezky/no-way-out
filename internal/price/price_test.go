package price

import (
	"math"
	"testing"
)

func TestCost(t *testing.T) {
	for _, c := range []struct {
		name  string
		model string
		used  Tokens
		want  float64
	}{
		{"each kind has its own price", "claude-haiku-5-5",
			Tokens{Input: 10_000, CacheWrite: 20_000, CacheRead: 30_000, Output: 40_000},
			0.001 + 0.0025 + 0.0003 + 0.02},
		{"100,000 tokens are not a long prompt yet", "claude-haiku-5-5", Tokens{Input: 1, CacheRead: 99_999}, 0.0010000},
		{"one more is, and what is cached counts", "claude-haiku-5-5", Tokens{Input: 1, CacheRead: 100_000, Output: 1000}, 0.0000005 + 0.005 + 0.0025},
		{"no higher price for other models", "claude-opus-5-6", Tokens{Input: 500_000}, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := Cost(c.model, c.used); math.Abs(got-c.want) > 1e-6 {
				t.Errorf("got $%f, want $%f", got, c.want)
			}
		})
	}
}
