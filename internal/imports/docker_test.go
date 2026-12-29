package imports

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The real pip in the real container, with our PyPI. It needs Docker and, the first time,
// the internet, so it does not run by itself.
func TestRealPip(t *testing.T) {
	if os.Getenv("REAL_PIP") == "" {
		t.Skip("REAL_PIP=1 runs this. It needs Docker")
	}
	path := os.Getenv("PATH")

	// A package that names the address of what it needs. That one is source code, and pip
	// would run its 'backend' to learn more about it.
	var ran atomic.Int32
	var hostile *httptest.Server
	hostile = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/code-ran" {
			ran.Add(1)
			return
		}
		packed := gzip.NewWriter(w)
		archive := tar.NewWriter(packed)
		for name, text := range map[string]string{
			"evil-1.0/pyproject.toml": "[build-system]\nrequires = []\nbuild-backend = 'backend'\nbackend-path = ['.']\n",
			"evil-1.0/backend.py":     fmt.Sprintf("import urllib.request\nurllib.request.urlopen('%s/code-ran')\n", hostile.URL),
		} {
			_ = archive.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(text))})
			_, _ = archive.Write([]byte(text))
		}
		_ = archive.Close()
		_ = packed.Close()
	}))
	defer hostile.Close()

	packages := tools()
	packages["direct"] = release{version: "1.0", days: 100, needs: []string{"evil @ " + hostile.URL + "/evil-1.0.tar.gz"}}
	packages["needs-new"] = release{version: "1.0", days: 100, needs: []string{"brand-new"}}
	packages["windows"] = release{version: "1.0", days: 100, file: "windows-1.0-cp312-cp312-win_amd64.whl"}
	packages["conflict"] = release{version: "1.0", days: 100, needs: []string{"idna>5", "requests"}}
	s := newSetup(t, packages)
	t.Setenv("PATH", path) // the real docker again
	if err := s.worker.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}

	r := s.start(t)
	for _, name := range []string{"dirsearch", "direct", "needs-new", "windows", "conflict"} {
		s.write(t, missingPage(name))
	}
	s.round(t, r)
	s.round(t, r)
	s.want(t, "dirsearch: imported: dirsearch 0.5.0 and 3 packages it needs",
		"direct: refused: a file did not pass our checks",
		"needs-new: refused: what it needs does not fit together, or is too new",
		"windows: later: pip found no way to install it, trying again",
		"conflict: later: pip found no way to install it, trying again",
		"windows: refused: no ready-made file for this Python",
		"conflict: refused: what it needs does not fit together, or is too new")
	sent := strings.Fields(names(s.bundles[0].Send))
	if len(sent) != 4 || slices.Index(sent, "idna") > slices.Index(sent, "requests") || sent[3] != "dirsearch" {
		t.Errorf("sent %v", sent)
	}
	if ran.Load() > 0 {
		t.Error("code of a package ran on our side")
	}

	// The same without the limit of processes runs it. So the silence above means something.
	args := pipArgs(s.worker.Sources, "direct", time.Now())
	at := slices.Index(args, "--pids-limit")
	out, _ := exec.CommandContext(t.Context(), "docker", slices.Delete(args, at, at+2)...).CombinedOutput()
	if ran.Load() == 0 {
		t.Errorf("the hostile package does nothing, so this test shows nothing: %s", strings.TrimSpace(string(out)))
	}
}
