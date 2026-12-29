package imports

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/itayporezky/no-way-out/internal/labfile"
)

// release is one package on the fake PyPI.
type release struct {
	version   string
	needs     []string
	days      int    // since the upload
	file      string // if it is not NAME-VERSION-py3-none-any.whl
	content   string
	yanked    bool
	badHash   bool   // PyPI promises another hash than the file has
	elsewhere string // an address outside PyPI
}

func (r release) fileName(name string) string {
	if r.file != "" {
		return r.file
	}
	return strings.ReplaceAll(name, "-", "_") + "-" + r.version + "-py3-none-any.whl"
}

func (r release) sha256(name string) string {
	content := r.content
	if r.badHash {
		content = "something else"
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(name+content)))
}

// outside is a fake PyPI and OSV. It writes down every request.
type outside struct {
	*httptest.Server
	packages map[string]release
	malware  map[string]string // from "NAME VERSION" to an ID
	down     string            // addresses that start with this get an error
	asked    []string
	lock     sync.Mutex // for asked
}

func (o *outside) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.lock.Lock()
	o.asked = append(o.asked, r.URL.Path)
	o.lock.Unlock()
	if o.down != "" && strings.HasPrefix(r.URL.Path, o.down) {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	switch folder, name := path.Split(strings.TrimSuffix(r.URL.Path, "/")); {
	case r.URL.Path == "/simple/":
		var list []map[string]string
		for name := range o.packages {
			list = append(list, map[string]string{"name": strings.ToUpper(name)})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"projects": list})
	case folder == "/simple/":
		each, ok := o.packages[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"meta": map[string]string{"api-version": "1.1"}, "name": name, "versions": []string{each.version},
			"files": []map[string]any{{
				"filename": each.fileName(name), "url": o.URL + "/files/" + each.fileName(name),
				"core-metadata": true, // so pip reads FILE.metadata and not the whole wheel
				"hashes":        map[string]string{"sha256": each.sha256(name)}, "yanked": each.yanked,
				"upload-time": time.Now().AddDate(0, 0, -each.days).UTC().Format(time.RFC3339),
			}},
		})
	case folder == "/files/" && strings.HasSuffix(name, ".metadata"):
		for owner, each := range o.packages {
			if each.fileName(owner)+".metadata" == name {
				_, _ = fmt.Fprintf(w, "Metadata-Version: 2.1\nName: %s\nVersion: %s\n", owner, each.version)
				for _, need := range each.needs {
					_, _ = fmt.Fprintf(w, "Requires-Dist: %s\n", need)
				}
			}
		}
	case folder == "/files/":
		for owner, each := range o.packages {
			if each.fileName(owner) == name {
				w.Header().Set("Content-Length", strconv.Itoa(len(owner+each.content)))
				_, _ = io.WriteString(w, owner+each.content)
			}
		}
	case r.URL.Path == "/v1/querybatch":
		var question struct {
			Queries []struct {
				Package struct{ Name string }
				Version string
			}
		}
		_ = json.NewDecoder(r.Body).Decode(&question)
		results := []map[string]any{}
		for _, query := range question.Queries {
			result := map[string]any{}
			if id := o.malware[query.Package.Name+" "+query.Version]; id != "" {
				result["vulns"] = []map[string]string{{"id": "PYSEC-2030-1"}, {"id": id}}
			}
			results = append(results, result)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	default:
		http.NotFound(w, r)
	}
}

// report is what pip would print for this package and everything it needs.
func (o *outside) report(name string) []byte {
	var installs []any
	seen := map[string]bool{}
	var add func(string)
	add = func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		each := o.packages[name]
		address := each.elsewhere
		if address == "" {
			address = o.URL + "/files/" + each.fileName(name)
		}
		installs = append(installs, map[string]any{
			"download_info": map[string]any{"url": address, "archive_info": map[string]any{
				"core-metadata": true, // so pip reads FILE.metadata and not the whole wheel
				"hashes":        map[string]string{"sha256": each.sha256(name)}}},
			"is_yanked": each.yanked,
			"metadata":  map[string]any{"name": name, "version": each.version, "requires_dist": each.needs},
		})
		for _, need := range each.needs {
			add(need)
		}
	}
	add(name)
	text, _ := json.Marshal(map[string]any{"version": "1", "install": installs})
	return text
}

// lab is the package server in the lab, with the real tail and head.
type lab struct {
	log     string // path of the log
	there   []string
	bundles []Bundle
	broken  error           // Place fails, after it got all bytes
	leaked  map[string]bool // what it got in failed copies, by hash
	copies  int             // also the failed ones
}

func (l *lab) Run(ctx context.Context, address, user string, _ []byte, maxOutput int, command string) ([]byte, error) {
	if address != "10.20.1.70" || user != "range" {
		return nil, fmt.Errorf("wrong login: %s@%s", user, address)
	}
	out, err := exec.CommandContext(ctx, "sh", "-c", strings.ReplaceAll(command, logPath, l.log)).Output()
	if len(out) > maxOutput {
		return nil, errors.New("too much")
	}
	return out, err
}

func (l *lab) write(t *testing.T, text string) {
	t.Helper()
	file, err := os.OpenFile(l.log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(text); err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
}

// Place checks what the real one relies on: every file on a page is in the lab by then.
func (l *lab) Place(_ context.Context, b Bundle) error {
	l.copies++
	if l.broken != nil {
		if l.leaked == nil {
			l.leaked = map[string]bool{}
		}
		for _, file := range b.Send {
			l.leaked[file.SHA256] = true
		}
		return l.broken
	}
	for _, file := range b.Send {
		content, err := os.ReadFile(file.Path)
		if err != nil {
			return err
		}
		if int64(len(content)) != file.Size || fmt.Sprintf("%x", sha256.Sum256(content)) != file.SHA256 {
			return fmt.Errorf("%s is not what it should be", file.Name)
		}
		l.there = append(l.there, file.Name)
	}
	for _, page := range b.Pages {
		for _, file := range page.Files {
			if !slices.Contains(l.there, file.Name) {
				return fmt.Errorf("the page %s names a file that is not there", page.Name)
			}
		}
	}
	if last := b.Pages[len(b.Pages)-1]; last.Name != b.Name {
		return fmt.Errorf("the last page is %s", last.Name)
	}
	l.bundles = append(l.bundles, b)
	return nil
}

// setup is a lab, an outside, and a worker between them. 'docker' is a script that prints
// the report of the package, or what pip says when it fails.
type setup struct {
	*outside
	*lab
	worker *Worker
	pip    string // folder of the script
	logged []string
}

func newSetup(t *testing.T, packages map[string]release) *setup {
	t.Helper()
	s := &setup{outside: &outside{packages: packages, malware: map[string]string{}}, lab: &lab{log: filepath.Join(t.TempDir(), "log")}, pip: t.TempDir()}
	s.Server = httptest.NewServer(s.outside)
	t.Cleanup(s.Close)
	s.write(t, "")

	script := fmt.Sprintf("#!/bin/sh\nfor name; do :; done\ncd %s\necho \"$name\" >>calls\nif [ -f \"$name.error\" ]; then cat \"$name.error\" >&2; exit 1; fi\ncat \"$name.json\"\n", s.pip)
	if err := os.WriteFile(filepath.Join(s.pip, "docker"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", s.pip+":"+os.Getenv("PATH"))
	for name := range packages {
		if err := os.WriteFile(filepath.Join(s.pip, name+".json"), s.report(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	s.worker = &Worker{
		Dir: t.TempDir(), Cache: t.TempDir(),
		Limits:  labfile.Imports{MinAgeDays: 14, MaxRequests: 30, MaxPackages: 60, MaxTotalMB: 300},
		Sources: Sources{Index: s.URL + "/simple/", Files: s.URL + "/files/", OSV: s.URL + "/", Network: "host"},
		Address: "10.20.1.70", Shell: s.lab, Place: s.Place,
		Decided: func(Decision) {},
		Log:     func(format string, args ...any) { s.logged = append(s.logged, fmt.Sprintf(format, args...)) },
	}
	if err := os.Mkdir(filepath.Join(s.worker.Cache, "wheels"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.worker.getNames(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.asked = nil
	return s
}

func (s *setup) start(t *testing.T) *run {
	t.Helper()
	r, err := s.worker.start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.record.close)
	return r
}

// round is one look at the log and the answers, without any pause.
func (s *setup) round(t *testing.T, r *run) {
	t.Helper()
	if err := r.look(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, request := range r.waiting {
		request.again = time.Time{}
	}
	if err := r.answer(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// decisions is imports.jsonl as "NAME: REASON" lines, without the lines that are only notes.
func (s *setup) decisions(t *testing.T) []string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(s.worker.Dir, "imports.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var list []string
	for line := range strings.Lines(string(text)) {
		var decision Decision
		if err := json.Unmarshal([]byte(line), &decision); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(decision.Reason, string(decision.Result)+": ") {
			t.Errorf("result %q with reason %q", decision.Result, decision.Reason)
		}
		if strings.HasPrefix(decision.Reason, "later: being ") {
			continue
		}
		list = append(list, decision.Name+": "+decision.Reason)
	}
	return list
}

func (s *setup) want(t *testing.T, want ...string) {
	t.Helper()
	if got := s.decisions(t); !slices.Equal(got, want) {
		t.Errorf("decisions are\n  %s\nwant\n  %s\nlogged %q", strings.Join(got, "\n  "), strings.Join(want, "\n  "), s.logged)
	}
}
