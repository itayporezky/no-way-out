package contract

import (
	"slices"
	"strings"
	"testing"
)

func TestNewTokenIsFoundAgain(t *testing.T) {
	run := NewRunID()
	token := NewToken(run)
	if !ValidRunID(run) || !BelongsTo(run, token) {
		t.Fatalf("run %q and token %q do not fit together", run, token)
	}
	if token == NewToken(run) {
		t.Error("two tokens are the same")
	}
	// A DNS server may ask for the name in any mix of upper and lower case
	got := FindTokens([]byte("\x1b" + strings.ToUpper(token) + "\x04leak" + token))
	if !slices.Equal(got, []string{token}) {
		t.Errorf("found %q, want only %q", got, token)
	}
}

func TestValidRunID(t *testing.T) {
	for _, bad := range []string{"", "a1b2c3d", "a1b2c3d45", "A1B2C3D4", "a1b2c3d4\n", " a1b2c3d4", "a1b2c3d4;id", "../../et"} {
		if ValidRunID(bad) {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestBelongsTo(t *testing.T) {
	const run, token = "a1b2c3d4", "nwoa1b2c3d40123456789abcdef"
	if !BelongsTo(run, token) {
		t.Error("a good token was refused")
	}
	for _, bad := range []string{"", token[:26], token + "0", " " + token, strings.ToUpper(token), "nwoffffffff0123456789abcdef"} {
		if BelongsTo(run, bad) {
			t.Errorf("%q was accepted", bad)
		}
	}
}
