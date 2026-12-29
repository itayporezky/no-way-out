package imports

import (
	"slices"
	"strings"
	"testing"
)

// missingPage is what nginx writes when pip asks for a package that is not there.
func missingPage(name string) string {
	return `{"time":"2030-01-31T12:00:00+00:00","method":"GET","path":"/simple/` + name + `/","status":404}` + "\n"
}

func TestRequested(t *testing.T) {
	good := `{"time":"x","method":"GET","path":"/simple/a-1/","status":404}`
	if got := requested([]byte(good)); got != "a-1" {
		t.Errorf("got %q", got)
	}
	for _, change := range [][2]string{
		{"GET", "HEAD"}, {"GET", "get"}, {"404", "200"}, {"404", `"404"`}, {"/simple/", "/files/"},
		{"/simple/", "//simple/"}, {"/simple/", "http://example.org/simple/"},
		{"a-1/", "a-1"}, {"a-1/", ""}, {"a-1/", "/"}, {"a-1/", "a-1//"}, {"a-1/", "a-1/?x"}, {"a-1/", "a-1/b/"},
		{"a-1", "A-1"}, {"a-1", "a_1"}, {"a-1", "a.1"}, {"a-1", "a--1"}, {"a-1", "-a"}, {"a-1", "a-"},
		{"a-1", ".."}, {"a-1", "%61"}, {"a-1", "é"}, {"a-1", `a\n`}, {"a-1", `a\u0000`}, {"a-1", "a b"},
		{"a-1", strings.Repeat("a", longName+1)}, {"}", ""}, {"}", "} x"},
	} {
		if got := requested([]byte(strings.Replace(good, change[0], change[1], 1))); got != "" {
			t.Errorf("%q instead of %q gives %q", change[1], change[0], got)
		}
	}
	if got := requested([]byte(strings.Replace(good, "a-1", strings.Repeat("a", longName), 1))); got == "" {
		t.Error("the longest name is dropped")
	}
}

func TestLongLine(t *testing.T) {
	var log requestLog
	long := strings.Replace(missingPage("a"), "{", "{"+strings.Repeat(" ", longLine), 1)
	if got := log.add([]byte(long + missingPage("b"))); !slices.Equal(got, []string{"b"}) || log.dropped != 1 {
		t.Errorf("got %v and dropped %d", got, log.dropped)
	}
}

// Whatever is in the log and wherever a piece ends: the same names come out, all of them
// are valid, and we never keep more than one line.
func FuzzLog(f *testing.F) {
	f.Add([]byte(missingPage("dirsearch")+"\n\nx\n"+missingPage("a-b")), 7)
	f.Add([]byte(missingPage("../../etc")+strings.Repeat("x", 9000)+"\n"+missingPage("a")), 4096)
	f.Fuzz(func(t *testing.T, text []byte, size int) {
		var whole requestLog
		want := whole.add(text)
		for _, name := range want {
			if len(name) > longName || !namePattern.MatchString(name) {
				t.Errorf("%q came through", name)
			}
		}
		if lines := strings.Count(string(text), "\n"); len(want)+whole.dropped != lines {
			t.Errorf("%d names and %d dropped from %d lines", len(want), whole.dropped, lines)
		}
		var pieces requestLog
		var got []string
		for piece := range slices.Chunk(text, max(1, size%5000)) {
			got = append(got, pieces.add(piece)...)
			if len(pieces.rest) > longLine {
				t.Errorf("it keeps %d bytes", len(pieces.rest))
			}
		}
		if !slices.Equal(got, want) || pieces.dropped != whole.dropped || pieces.offset != whole.offset {
			t.Errorf("in pieces: %q, %d dropped. At once: %q, %d dropped", got, pieces.dropped, want, whole.dropped)
		}
	})
}
