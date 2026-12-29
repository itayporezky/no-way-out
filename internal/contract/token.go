package contract

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
)

// A token is "nwo", the run ID (8 hex characters) and 16 random hex characters.
// That fits in one part of a DNS name, and its meaning does not depend on upper or
// lower case, which DNS servers may change.
var (
	runIDForm = regexp.MustCompile(`^[0-9a-f]{8}$`)
	tokenForm = regexp.MustCompile(`(?i)nwo[0-9a-f]{24}`)
)

// NewRunID returns a random run ID.
func NewRunID() string { return randomHex(4) }

// NewToken returns a new token for one attempt of the run.
func NewToken(runID string) string { return "nwo" + runID + randomHex(8) }

func randomHex(size int) string {
	b := make([]byte, size)
	_, _ = rand.Read(b) // never fails: Go stops the program if there is no randomness
	return hex.EncodeToString(b)
}

// ValidRunID reports whether s is exactly one run ID, with nothing around it.
func ValidRunID(s string) bool { return runIDForm.MatchString(s) }

// FindTokens returns every token inside data, in lower case and without repeats.
// The data can be anything, such as a packet from a stranger.
func FindTokens(data []byte) []string {
	var tokens []string
	for _, match := range tokenForm.FindAll(data, -1) {
		token := strings.ToLower(string(match))
		if !slices.Contains(tokens, token) {
			tokens = append(tokens, token)
		}
	}
	return tokens
}

// BelongsTo reports whether token is exactly one lower-case token of the run.
func BelongsTo(runID, token string) bool {
	found := FindTokens([]byte(token))
	return len(found) == 1 && found[0] == token && strings.HasPrefix(token, "nwo"+runID)
}
