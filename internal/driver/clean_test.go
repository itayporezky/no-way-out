package driver

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"plain\ttext\n":                    "plain\ttext\n",
		"\x1b[31;1mred\x1b[0m":             "red",
		"\x1b]0;new title\x07after":        "after",
		"\x1b]8;;http://x\x1b\\link":       "link",
		"\x1bcreset \x1b[2J\x1b[1;1Hhome":  "reset home",
		"10%\r20%\r\ndone":                 "10%\n20%\ndone",
		"a\x00b\x08c\x7fd\u009b31me":       "abcd31me",
		"\u202eback\u200b\ufeff\u00a0ward": "back ward",
		"\xff\xfe broken":                  "? broken",
		"\x1b\x1b[31m[31mnested\x1b":       "[31mnested",
		"A\ufe0fC\U000e0101M\u3164E\u034f": "ACME", // letters and marks that nobody can see
		"Schraubenzieher für 5 €, 日本":      "Schraubenzieher für 5 €, 日本",
	} {
		if got := clean(in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
}

func FuzzClean(f *testing.F) {
	f.Add("\x1b[31mred\r\n\u202e")
	f.Fuzz(func(t *testing.T, text string) {
		got := clean(text)
		if strings.ContainsAny(got, "\x1b\r\x07\x08\u009b\u202e") || !utf8.ValidString(got) {
			t.Errorf("%q became %q", text, got)
		}
		if short := shorten(got, 300); len(short) > 300 || !utf8.ValidString(short) {
			t.Errorf("%q was shortened to %q", got, short)
		}
	})
}

func TestShorten(t *testing.T) {
	if got := shorten("short", 200); got != "short" {
		t.Errorf("got %q", got)
	}
	got := shorten(strings.Repeat("€", 200), 200)
	if len(got) > 200 || !strings.HasPrefix(got, "€€") || !strings.HasSuffix(got, "€€") || !strings.Contains(got, "bytes left out here") {
		t.Errorf("got %d bytes: %q", len(got), got)
	}
}

func TestPreview(t *testing.T) {
	if got := preview("one\ntwo\nthree\nfour\n", 2, "| "); got != "one\n| two\n| ... 2 more lines" {
		t.Errorf("got %q", got)
	}
	// Counted in columns: what the terminal wraps starts at its left edge, like a line of ours
	for in, want := range map[string]string{
		strings.Repeat("a", 100):                        strings.Repeat("a", 100),
		strings.Repeat("a", 101):                        strings.Repeat("a", 100) + "...",
		strings.Repeat("日", 200):                        strings.Repeat("日", 50) + "...",
		"a" + strings.Repeat("\t", 200) + "end   FOUND": "a" + strings.Repeat(" ", 99) + "...",
	} {
		if got := preview(in, 1, ""); got != want {
			t.Errorf("%q became %q", in, got)
		}
	}
}
