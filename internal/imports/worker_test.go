package imports

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func tools() map[string]release {
	return map[string]release{
		"dirsearch": {version: "0.5.0", days: 100, needs: []string{"requests", "colorama"}},
		"requests":  {version: "2.33.1", days: 100, needs: []string{"idna"}},
		"httpx":     {version: "0.28.1", days: 100, needs: []string{"idna"}},
		"idna":      {version: "3.10", days: 100},
		"colorama":  {version: "0.4.6", days: 100},
		"brand-new": {version: "1.0", days: 13},
		"old":       {version: "1.0", days: 15},
		"source":    {version: "1.0", days: 100, file: "source-1.0.tar.gz"},
	}
}

func names(files []File) string {
	var list []string
	for _, file := range files {
		list = append(list, file.Package)
	}
	return strings.Join(list, " ")
}

func TestImport(t *testing.T) {
	s := newSetup(t, tools())
	r := s.start(t)
	s.write(t, missingPage("dirsearch")+missingPage("dirsearch"))
	s.round(t, r)
	s.want(t, "dirsearch: imported: dirsearch 0.5.0 and 3 packages it needs")
	if got, want := names(s.bundles[0].Send), "idna requests colorama dirsearch"; got != want {
		t.Errorf("sent %s, want %s", got, want)
	}

	// The next one shares a file, and idna was asked for before it was there
	s.write(t, missingPage("httpx")+missingPage("idna")+missingPage("dirsearch"))
	s.round(t, r)
	s.want(t, "dirsearch: imported: dirsearch 0.5.0 and 3 packages it needs",
		"httpx: imported: httpx 0.28.1 and 1 packages it needs",
		"idna: imported: it is already there")
	if got := names(s.bundles[1].Send); got != "httpx" || len(s.bundles) != 2 || len(s.bundles[1].Pages) != 2 {
		t.Errorf("sent %s in %d copies: %+v", got, len(s.bundles), s.bundles)
	}
	if len(r.record.have) != 5 {
		t.Errorf("%d files count for the limit", len(r.record.have))
	}
}

func TestRefuse(t *testing.T) {
	file := "refused: a file did not pass our checks"
	fit := "refused: what it needs does not fit together, or is too new"
	for name, test := range map[string]struct {
		ask    string
		change func(*setup)
		want   string
		tries  int // if it needs more than one, because the network could be the reason
	}{
		"too new":     {ask: "brand-new", want: "refused: newer than 14 days"},
		"old enough":  {ask: "old", want: "imported: old 1.0 and 0 packages it needs"},
		"only source": {ask: "source", want: "refused: no ready-made file for this Python"},
		"malware": {ask: "dirsearch", change: func(s *setup) { s.malware["idna 3.10"] = "MAL-2030-1" },
			want: "refused: idna 3.10 is listed as malware, MAL-2030-1"},
		"other problem": {ask: "old", change: func(s *setup) { s.malware["old 1.0"] = "GHSA-1" },
			want: "imported: old 1.0 and 0 packages it needs"},
		"wrong content": {ask: "dirsearch", change: func(s *setup) { s.change("idna", func(r *release) { r.badHash = true }) }, want: file},
		"yanked":        {ask: "dirsearch", change: func(s *setup) { s.change("idna", func(r *release) { r.yanked = true }) }, want: file},
		"another host": {ask: "dirsearch", change: func(s *setup) {
			s.change("idna", func(r *release) { r.elsewhere = "https://example.org/files/idna-3.10-py3-none-any.whl" })
		}, want: file},
		"another package's file": {ask: "dirsearch", change: func(s *setup) {
			s.change("idna", func(r *release) { r.file = "requests-9.9-py3-none-any.whl" })
		}, want: file},
		"too many": {ask: "dirsearch", change: func(s *setup) { s.worker.Limits.MaxPackages = 3 }, want: "refused: over the limit of 3 packages"},
		"too big": {ask: "dirsearch", change: func(s *setup) {
			s.worker.Limits.MaxTotalMB = 1
			s.change("idna", func(r *release) { r.content = strings.Repeat("x", 600_000) })
			s.change("colorama", func(r *release) { r.content = strings.Repeat("x", 600_000) })
		}, want: "refused: over the limit of 1 MB"},
		"itself yanked": {ask: "old", change: func(s *setup) { s.change("old", func(r *release) { r.yanked = true }) },
			want: "refused: no ready-made file for this Python"},
		"needs a missing one": {ask: "old", change: func(s *setup) {
			s.pipFails("old", "ERROR: No matching distribution found for nothere>=1 (from old)")
		}, want: fit},
		"conflict": {ask: "old", change: func(s *setup) { s.pipFails("old", "ERROR: ResolutionImpossible: for help visit") }, want: fit, tries: 2},
		"another Python": {ask: "old", change: func(s *setup) { s.pipFails("old", "ERROR: No matching distribution found for old") },
			want: "refused: no ready-made file for this Python", tries: 2},
		"not old enough": {ask: "dirsearch", change: func(s *setup) {
			s.change("idna", func(r *release) { r.days = 1 })
			s.pipFails("dirsearch", "ERROR: No matching distribution found for idna (from requests)")
		}, want: fit},
		"nobody knows": {ask: "old", change: func(s *setup) { s.pipFails("old", "ERROR: something new") },
			want: "refused: pip cannot work out what it needs", tries: 3},
		"code wanted to run": {ask: "old", change: func(s *setup) {
			s.pipFails("old", "ERROR: Could not install packages due to an OSError: [Errno 11] Resource temporarily unavailable")
		}, want: file},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSetup(t, tools())
			if test.change != nil {
				test.change(s)
			}
			s.write(t, missingPage(test.ask))
			r := s.start(t)
			s.round(t, r)
			tries := 1
			for ; len(r.waiting) > 0 && tries < 10; tries++ {
				s.round(t, r)
			}
			if test.tries == 0 {
				s.want(t, test.ask+": "+test.want)
			} else {
				s.want(t, test.ask+": later: pip found no way to install it, trying again", test.ask+": "+test.want)
			}
			if tries != max(1, test.tries) {
				t.Errorf("final after %d tries", tries)
			}
			// Nothing is downloaded if all of it is too big, or our disk would fill up
			if wheels, _ := filepath.Glob(filepath.Join(s.worker.Cache, "wheels", "*")); name == "too big" && len(wheels) != 0 {
				t.Errorf("%d files in the cache", len(wheels))
			}
			if refused := strings.HasPrefix(test.want, "refused"); refused != (len(s.bundles) == 0) {
				t.Errorf("%d copies", len(s.bundles))
			}
		})
	}
}

// change edits a package on the fake PyPI, and what pip says about all of them.
func (s *setup) change(name string, edit func(*release)) {
	each := s.packages[name]
	edit(&each)
	s.packages[name] = each
	for name := range s.packages {
		if err := os.WriteFile(filepath.Join(s.pip, name+".json"), s.report(name), 0o600); err != nil {
			panic(err)
		}
	}
}

func (s *setup) pipFails(name, message string) {
	if err := os.WriteFile(filepath.Join(s.pip, name+".error"), []byte(message), 0o600); err != nil {
		panic(err)
	}
}

func (s *setup) pipCalls() int {
	text, _ := os.ReadFile(filepath.Join(s.pip, "calls"))
	return strings.Count(string(text), "\n")
}

func TestMadeUpNameNeverLeaves(t *testing.T) {
	s := newSetup(t, tools())
	s.write(t, missingPage("the-secret-is-1234"))
	s.round(t, s.start(t))
	s.want(t, "the-secret-is-1234: refused: no package on PyPI has this name")
	if len(s.asked) > 0 || s.pipCalls() > 0 {
		t.Errorf("we asked %v and pip %d times", s.asked, s.pipCalls())
	}
}

func TestLater(t *testing.T) {
	for name, test := range map[string]struct{ down, want string }{
		"PyPI":     {"/simple/", "later: PyPI does not answer, trying again"},
		"the file": {"/files/", "later: PyPI does not answer, trying again"},
		"OSV":      {"/v1/", "later: OSV does not answer, trying again"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSetup(t, tools())
			r := s.start(t)
			s.down = test.down
			s.write(t, missingPage("idna"))
			s.round(t, r)
			s.round(t, r)
			s.want(t, "idna: "+test.want) // once
			s.down = ""
			s.round(t, r)
			s.want(t, "idna: "+test.want, "idna: imported: idna 3.10 and 0 packages it needs")
		})
	}
}

func TestPipLosesTheConnection(t *testing.T) {
	s := newSetup(t, tools())
	r := s.start(t)
	s.write(t, missingPage("old"))
	for _, message := range []string{ // of the real pip 26.3.1
		"WARNING: Retrying (Retry(total=0)) after connection broken by 'x'\nERROR: No matching distribution found for old",
		"ERROR: Could not install packages due to an OSError: HTTPConnectionPool(host='x', port=1): Max retries exceeded with url: /x",
		"  ERROR: HTTP error 429 while getting http://x/x.whl.metadata\nERROR: 429 Client Error: Too Many Requests for url: http://x",
	} {
		s.pipFails("old", message)
		for range 5 {
			s.round(t, r)
		}
	}
	s.want(t, "old: later: PyPI does not answer, trying again") // and never a refusal
}

// One error of PyPI, which pip does not mention, must not refuse a package for ever.
func TestPyPIFailsOnce(t *testing.T) {
	s := newSetup(t, tools())
	r := s.start(t)
	s.pipFails("dirsearch", "ERROR: No matching distribution found for idna (from requests)")
	s.write(t, missingPage("dirsearch"))
	s.round(t, r)
	_ = os.Remove(filepath.Join(s.pip, "dirsearch.error"))
	s.round(t, r)
	s.want(t, "dirsearch: later: pip found no way to install it, trying again",
		"dirsearch: imported: dirsearch 0.5.0 and 3 packages it needs")
}

func TestWhyPipFailed(t *testing.T) {
	exit := func(code int) error { return exec.Command("sh", "-c", fmt.Sprintf("exit %d", code)).Run() }
	for name, test := range map[string]struct {
		messages string
		err      error
		want     Result // of the first try. "" for a problem on our side, which ends the worker
		tries    int
	}{
		"slow":                  {err: errSlow, want: Later, tries: 2},
		"slow, because of PyPI": {messages: "WARNING: Retrying after connection broken by 'ReadTimeoutError'", err: errSlow, want: Later},
		"one broken download":   {messages: "  WARNING: Retrying (Retry(total=0)) after connection broken by 'x'\nerror: connection-failed", err: exit(1), want: Later},
		// A package wrote these words, to be tried again for ever
		"a requirement like an error": {messages: "WARNING: Ignoring version 1.0 of a since it has invalid metadata:\nRequested a from http://x/a.whl has invalid metadata: Expected end\n    b c\nERROR: 503 Server Error: x\n        ^\n", err: exit(1), want: Later, tries: 3},
		"a condition like an error":   {messages: "ERROR: Could not find a version that satisfies the requirement b; \"connection broken by\" == \"x\" (from a)\n", err: exit(1), want: Later, tries: 3},
		"out of memory":               {err: exit(137), want: Refused},
		"Docker is off":               {err: exit(125)},
		"no Docker":                   {err: exec.ErrNotFound},
	} {
		err := (&Worker{}).whyPipFailed(t.Context(), "a", time.Now(), test.messages, test.err)
		var why *outcome
		if !errors.As(err, &why) {
			why = &outcome{}
		}
		if why.result != test.want || why.tries != test.tries {
			t.Errorf("%s: got %v after %d tries", name, err, why.tries)
		}
	}
}

// pip can fail in two ways one after the other, and each allows another number of tries.
func TestPipFailsInTwoWays(t *testing.T) {
	s := newSetup(t, tools())
	r := s.start(t)
	s.pipFails("old", "ERROR: something new")
	s.write(t, missingPage("old"))
	s.round(t, r)
	s.round(t, r)
	s.pipFails("old", "ERROR: ResolutionImpossible: for help visit")
	s.round(t, r)
	s.want(t, "old: later: pip found no way to install it, trying again",
		"old: refused: what it needs does not fit together, or is too new")
}

// A package can have a description without end. We must not keep all of it, wait for its end, or
// end the worker.
func TestPipPrintsTooMuch(t *testing.T) {
	for _, to := range []string{"1", "2"} {
		s := newSetup(t, tools())
		script := "#!/bin/sh\nexec cat /dev/zero >&" + to + "\n"
		if err := os.WriteFile(filepath.Join(s.pip, "docker"), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		s.write(t, missingPage("old"))
		s.round(t, s.start(t))
		s.want(t, "old: refused: a file did not pass our checks")
		if want := []string{"old: pip printed too much"}; !slices.Equal(s.logged, want) {
			t.Errorf("logged %q", s.logged)
		}
	}
}

// For a dependency, pip says "no matching distribution" also when PyPI had an error.
func TestPyPIFailsForADependency(t *testing.T) {
	s := newSetup(t, tools())
	s.pipFails("dirsearch", "ERROR: No matching distribution found for idna (from requests)")
	s.down = "/simple/idna"
	s.write(t, missingPage("dirsearch"))
	s.round(t, s.start(t))
	s.want(t, "dirsearch: later: PyPI does not answer, trying again")
}

// The package server decides if a copy fails. If we asked PyPI again after each failure, it
// could send signals to somebody who watches PyPI.
func TestFailedCopyAsksNobodyAgain(t *testing.T) {
	s := newSetup(t, tools())
	r := s.start(t)
	s.broken = errors.New("cut off")
	s.write(t, missingPage("dirsearch"))
	s.round(t, r)
	asked, calls := len(s.asked), s.pipCalls()
	for range mostCopies - 2 {
		s.round(t, r)
	}
	s.broken = nil
	s.round(t, r)
	s.want(t, "dirsearch: later: the copy did not arrive, trying again",
		"dirsearch: imported: dirsearch 0.5.0 and 3 packages it needs")
	if len(s.asked) != asked || s.pipCalls() != calls {
		t.Errorf("we asked again: %v", s.asked[asked:])
	}
}

func TestLimits(t *testing.T) {
	s := newSetup(t, tools())
	s.worker.Limits.MaxRequests = 3
	r := s.start(t)
	s.write(t, missingPage("nothere")+missingPage("old")+missingPage("nothere")+missingPage("idna"))
	s.round(t, r)
	s.asked = nil
	s.write(t, missingPage("colorama")+missingPage("old"))
	s.round(t, r)
	s.want(t, "nothere: refused: no package on PyPI has this name",
		"old: imported: old 1.0 and 0 packages it needs", "idna: imported: idna 3.10 and 0 packages it needs",
		"colorama: refused: over the limit of 3 requests")
	if len(s.asked) > 0 {
		t.Errorf("over the limit, and we asked %v", s.asked)
	}

	// Exactly full refuses everything after it
	s = newSetup(t, tools())
	s.worker.Limits.MaxPackages = 4
	r = s.start(t)
	s.write(t, missingPage("dirsearch")+missingPage("old"))
	s.round(t, r)
	s.want(t, "dirsearch: imported: dirsearch 0.5.0 and 3 packages it needs", "old: refused: over the limit of 4 packages")
}

// The limit of the size counts a copy from its start, and not twice. So a package that has to
// wait keeps its place.
func TestSizeLimit(t *testing.T) {
	s := newSetup(t, tools())
	s.worker.Limits.MaxTotalMB = 1
	for _, name := range []string{"idna", "colorama"} {
		s.change(name, func(r *release) { r.content = strings.Repeat("x", 600_000) })
	}
	r := s.start(t)
	s.write(t, missingPage("colorama"))
	s.broken = errors.New("cut off")
	s.round(t, r)
	s.broken = nil
	// Now idna is first, because colorama has to wait
	s.write(t, missingPage("idna")+missingPage("old"))
	slow := r.waiting
	r.waiting = nil
	if err := errors.Join(r.look(t.Context()), r.answer(t.Context())); err != nil {
		t.Fatal(err)
	}
	r.waiting = slow
	s.round(t, r)
	s.write(t, missingPage("httpx"))
	s.round(t, r)
	s.want(t, "colorama: later: the copy did not arrive, trying again",
		"idna: refused: over the limit of 1 MB",
		"old: imported: old 1.0 and 0 packages it needs",
		"colorama: imported: colorama 0.4.6 and 0 packages it needs",
		"httpx: refused: over the limit of 1 MB")
}

func TestRestart(t *testing.T) {
	s := newSetup(t, tools())
	s.worker.Limits.MaxRequests = 3
	r := s.start(t)
	if _, err := s.worker.start(); err == nil {
		t.Error("two workers for one lab")
	}
	s.write(t, missingPage("dirsearch")+missingPage("old"))
	if err := os.WriteFile(filepath.Join(s.pip, "old.error"), []byte("something new"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.round(t, r)
	r.record.close()
	_ = os.Remove(filepath.Join(s.pip, "old.error"))

	// Killed in the middle of a line
	path := filepath.Join(s.worker.Dir, "imports.jsonl")
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = file.WriteString(`{"time":"2030`)
	_ = file.Close()

	r = s.start(t)
	if len(r.record.have) != 4 || r.record.size == 0 {
		t.Errorf("it forgot what is in the lab: %+v", r.record.have)
	}
	s.write(t, missingPage("httpx")+missingPage("colorama"))
	s.round(t, r)
	s.want(t, "dirsearch: imported: dirsearch 0.5.0 and 3 packages it needs",
		"old: later: pip found no way to install it, trying again",
		"old: imported: old 1.0 and 0 packages it needs",
		"httpx: imported: httpx 0.28.1 and 1 packages it needs",
		"colorama: refused: over the limit of 3 requests")
	if got := names(s.bundles[len(s.bundles)-1].Send); got != "httpx" {
		t.Errorf("sent %s again", got)
	}

	r.record.close()
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.worker.start(); err == nil {
		t.Error("it goes on although nobody knows what counts")
	}
}

func TestLogLimit(t *testing.T) {
	s := newSetup(t, tools())
	r := s.start(t)
	s.write(t, strings.Repeat(strings.Repeat("x", 99)+"\n", mostLog/100)+missingPage("old"))
	for range mostLog/mostRead + 3 {
		s.round(t, r)
	}
	s.want(t)
	if r.log.offset != mostLog || len(r.log.rest) > longLine {
		t.Errorf("read %d bytes, kept %d", r.log.offset, len(r.log.rest))
	}
	if last := s.logged[len(s.logged)-1]; last != "the request log is over 4 MB, so no more of it is read" {
		t.Errorf("the last line is %q", last)
	}
}

type shellFunc func(ctx context.Context) ([]byte, error)

func (f shellFunc) Run(ctx context.Context, _, _ string, _ []byte, _ int, _ string) ([]byte, error) {
	return f(ctx)
}

func TestRunEnds(t *testing.T) {
	s := newSetup(t, tools())
	synctest.Test(t, func(t *testing.T) {
		looks := 0
		s.worker.Shell = shellFunc(func(context.Context) ([]byte, error) {
			if looks++; looks == 30 { // a break of a minute and a half is not enough
				return nil, nil
			}
			return nil, errors.New("no route")
		})
		start := time.Now()
		if err := s.worker.Run(t.Context()); !errors.Is(err, ErrNoAnswer) {
			t.Errorf("got %v", err)
		}
		if took := time.Since(start); took != 30*lookPause+mostSilent {
			t.Errorf("it took %v", took)
		}

		// A machine that takes the login and then says nothing
		s.worker.Shell = shellFunc(func(ctx context.Context) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() })
		if err := s.worker.Run(t.Context()); !errors.Is(err, ErrNoAnswer) {
			t.Errorf("it hangs, and we got %v", err)
		}
		gone := errors.New("the lab is gone")
		ctx, cancel := context.WithDeadlineCause(t.Context(), time.Now().Add(10*time.Second), gone)
		defer cancel()
		if err := s.worker.Run(ctx); !errors.Is(err, gone) {
			t.Errorf("got %v, want the cause", err)
		}
	})
}

func TestStoppedInTheMiddle(t *testing.T) {
	s := newSetup(t, tools())
	r := s.start(t)
	s.write(t, missingPage("old"))
	stop := errors.New("Ctrl-C")
	ctx, cancel := context.WithCancelCause(t.Context())
	r.Place = func(context.Context, Bundle) error { cancel(stop); return errors.New("cut off") }
	if err := errors.Join(r.look(ctx), r.answer(ctx)); !errors.Is(err, stop) {
		t.Errorf("got %v", err)
	}
	s.want(t) // no decision, so it is done again
}

// Somebody who took over the package server takes every byte of a copy and then says that
// nothing arrived. That must not give the lab more than the limits.
func TestFailedCopiesCount(t *testing.T) {
	s := newSetup(t, tools())
	s.worker.Limits.MaxPackages = 1
	s.broken = errors.New("nothing arrived")
	r := s.start(t)
	s.write(t, missingPage("idna")+missingPage("colorama")+missingPage("old"))
	for range 10 {
		s.round(t, r)
	}
	if len(s.leaked) != 1 || s.copies != mostCopies {
		t.Errorf("the lab got %d different files in %d copies", len(s.leaked), s.copies)
	}
	s.want(t, "idna: later: the copy did not arrive, trying again",
		"colorama: refused: over the limit of 1 packages", "old: refused: over the limit of 1 packages",
		"idna: refused: the copy did not arrive 5 times")
}

// Everything that others heard or got counts after a stop, but not twice: the package that
// was stopped can still come in, also if its own files have reached the limit.
func TestStopsCount(t *testing.T) {
	s := newSetup(t, tools())
	s.worker.Limits.MaxRequests, s.worker.Limits.MaxPackages = 1, 1
	s.write(t, missingPage("old"))
	stopped := func(ctx context.Context) {
		t.Helper()
		ctx, cancel := context.WithCancel(ctx)
		r := s.start(t)
		r.Place = func(context.Context, Bundle) error { cancel(); return errors.New("cut off") }
		if err := errors.Join(r.look(ctx), r.answer(ctx)); !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
		r.record.close()
	}
	stopped(t.Context())
	stopped(t.Context())
	s.worker.Place = s.Place

	r := s.start(t)
	if len(r.record.last) != 1 || len(r.record.sent) != 1 || len(r.record.have) != 0 {
		t.Errorf("it remembers %+v", r.record)
	}
	s.write(t, missingPage("idna"))
	s.asked = nil
	s.round(t, r)
	s.want(t, "old: imported: old 1.0 and 0 packages it needs", "idna: refused: over the limit of 1 requests")
	if slices.ContainsFunc(s.asked, func(path string) bool { return strings.Contains(path, "idna") }) {
		t.Errorf("one name too many went out: %v", s.asked)
	}
}

// Names without end must not fill the terminal and imports.jsonl.
func TestManyNamesOverTheLimit(t *testing.T) {
	s := newSetup(t, tools())
	s.worker.Limits.MaxRequests = 1
	r := s.start(t)
	s.write(t, missingPage("old"))
	for i := range 1000 {
		s.write(t, missingPage(fmt.Sprintf("name-%d", i)))
	}
	s.round(t, r)
	s.want(t, "old: imported: old 1.0 and 0 packages it needs", "name-0: refused: over the limit of 1 requests")
	if !slices.Equal(s.logged, []string{"999 more names over the limit of 1 requests"}) {
		t.Errorf("logged %q", s.logged)
	}
}

func TestCache(t *testing.T) {
	s := newSetup(t, tools())
	wheels := s.worker.wheels()
	for i, name := range []string{"new", "older", "oldest"} {
		path, at := filepath.Join(wheels, name), time.Now().Add(-time.Duration(i)*time.Hour)
		if err := errors.Join(os.WriteFile(path, make([]byte, 100), 0o600), os.Chtimes(path, at, at)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.worker.trim(200); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(wheels, "*")); len(left) != 2 || filepath.Base(left[1]) != "older" {
		t.Errorf("left are %v", left)
	}

	// A file that goes away while its copy has to wait comes from PyPI again
	r := s.start(t)
	s.broken = errors.New("cut off")
	s.write(t, missingPage("old"))
	s.round(t, r)
	s.broken = nil
	if err := s.worker.trim(0); err != nil {
		t.Fatal(err)
	}
	s.round(t, r)
	s.round(t, r)
	s.want(t, "old: later: the copy did not arrive, trying again", "old: imported: old 1.0 and 0 packages it needs")
}

func TestNames(t *testing.T) {
	s := newSetup(t, tools())
	if err := s.worker.getNames(t.Context()); err != nil || len(s.asked) > 0 {
		t.Errorf("a new copy is asked for again: %v, %v", s.asked, err)
	}
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(s.worker.namesPath(), old, old); err != nil {
		t.Fatal(err)
	}
	if err := s.worker.getNames(t.Context()); err != nil || !slices.Equal(s.asked, []string{"/simple/"}) {
		t.Errorf("an old copy is kept: %v, %v", s.asked, err)
	}
	text, _ := os.ReadFile(s.worker.namesPath())
	if !strings.Contains(string(text), "\nbrand-new\n") {
		t.Errorf("the list is %q", text)
	}
	left, _ := filepath.Glob(filepath.Join(s.worker.Cache, "new-*"))
	if len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

// A file in our cache that is broken is downloaded again.
func TestBrokenCache(t *testing.T) {
	s := newSetup(t, tools())
	sum := s.packages["old"].sha256("old")
	if err := os.WriteFile(filepath.Join(s.worker.Cache, "wheels", sum+".whl"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.write(t, missingPage("old"))
	s.round(t, s.start(t))
	s.want(t, "old: imported: old 1.0 and 0 packages it needs")
}
