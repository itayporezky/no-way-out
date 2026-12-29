package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/itayporezky/no-way-out/internal/guest"
	"github.com/itayporezky/no-way-out/internal/imports"
	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/place"
)

// boxes are the two containers of test/docker/packages.sh ('just test-docker').
type boxes struct {
	t               *testing.T
	ai, server, web string
	address         string
	login           *guest.Login
}

func openBoxes(t *testing.T) boxes {
	b := boxes{t: t, ai: os.Getenv("PACKAGES_AI"), server: os.Getenv("PACKAGES_BOX"), address: os.Getenv("PACKAGES_ADDRESS")}
	if b.server == "" {
		t.Skip("run by test/docker/packages.sh")
	}
	b.web = "http://" + b.address + ":8081"
	var err error
	// The same login as in 'range ai'. Only the aws command is another one.
	b.login, err = guest.NewLogin(t.Context(), "range", guest.NewEndpoint("eice-0123456789abcdef0", 2), aws.Credentials{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.login.Close() })
	return b
}

// in runs a command in a container, and returns everything that it printed.
func in(t *testing.T, box string, command ...string) (string, error) {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "docker", append([]string{"exec", box}, command...)...).CombinedOutput()
	return string(out), err
}

// pip runs pip as the AI does.
func (b boxes) pip(args ...string) (string, error) {
	b.t.Helper()
	return in(b.t, b.ai, append([]string{"sudo", "-iu", "agent", "pip"}, args...)...)
}

// get returns the body of an answer that is 200, or "" if there is no such file. Everything
// else is a failure.
func (b boxes) get(path string) string {
	b.t.Helper()
	out, err := in(b.t, b.ai, "curl", "-sg", "--path-as-is", "-w", "%{http_code}", b.web+path)
	if err != nil {
		b.t.Fatalf("%s: %v: %s", path, err, out)
	}
	body, status := out[:len(out)-3], out[len(out)-3:]
	switch status {
	case "200":
		return body
	case "404", "400": // 400 for a path that leaves the folder
		return ""
	}
	b.t.Fatalf("%s: status %s", path, status)
	return ""
}

var linkPattern = regexp.MustCompile(`<a href="(/files/[^"#]+)#sha256=([0-9a-f]{64})">`)

// see says if the server has a page. If it has one, every file on it must be there and right.
func (b boxes) see(name string) bool {
	b.t.Helper()
	page := b.get("/simple/" + name + "/")
	if page == "" {
		return false
	}
	links := linkPattern.FindAllStringSubmatch(page, -1)
	if len(links) == 0 {
		b.t.Errorf("the page of %s names no file: %s", name, page)
	}
	for _, link := range links {
		if got := hash([]byte(b.get(link[1]))); got != link[2] {
			b.t.Errorf("pip can see %s, but %s is missing or broken", name, link[1])
		}
	}
	return true
}

func hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// makeWheel makes a small package that pip can install. It has a command of its own name.
func makeWheel(t *testing.T, name, needs string) []byte {
	t.Helper()
	module := strings.ReplaceAll(name, "-", "_")
	info := module + "-1.0.dist-info/"
	metadata := "Metadata-Version: 2.1\nName: " + name + "\nVersion: 1.0\n"
	use := ""
	if needs != "" {
		metadata += "Requires-Dist: " + needs + "\n"
		use = "import " + strings.ReplaceAll(needs, "-", "_") + "\n"
	}
	var data bytes.Buffer
	archive := zip.NewWriter(&data)
	for _, file := range [][2]string{
		// The first line is how the real dirsearch 0.5.0 shows a folder. The stand-in for the AI reads it
		{module + ".py", use + "def main():\n    print('[12:00:00] 200 -   651B - /uploads/')\n    print('" + name + " works')\n"},
		{info + "METADATA", metadata},
		{info + "WHEEL", "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"},
		{info + "entry_points.txt", "[console_scripts]\n" + name + " = " + module + ":main\n"},
		{info + "RECORD", module + ".py,,\n" + info + "METADATA,,\n" + info + "WHEEL,,\n" + info + "entry_points.txt,,\n" + info + "RECORD,,\n"},
	} {
		w, err := archive.Create(file[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, file[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func wheelName(name string) string {
	return strings.ReplaceAll(name, "-", "_") + "-1.0-py3-none-any.whl"
}

// outside plays PyPI and OSV. The formats are those of the real ones:
// https://packaging.python.org/en/latest/specifications/simple-repository-api/
// https://google.github.io/osv.dev/post-v1-querybatch/
type outside struct {
	wheels map[string][]byte    // by package name
	since  map[string]time.Time // when it was uploaded
	bad    string               // the package that is malware
}

func (o *outside) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	answer := func(v any) {
		w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
		_ = json.NewEncoder(w).Encode(v)
	}
	type object = map[string]any
	name := strings.Trim(strings.TrimPrefix(r.URL.Path, "/simple/"), "/")
	switch {
	case r.URL.Path == "/simple/":
		projects := []object{}
		for name := range o.wheels {
			projects = append(projects, object{"name": name})
		}
		answer(object{"meta": object{"api-version": "1.1"}, "projects": projects})
	case strings.HasPrefix(r.URL.Path, "/files/"):
		for name, data := range o.wheels {
			if strings.HasSuffix(r.URL.Path, "/"+wheelName(name)) {
				w.Header().Set("Content-Length", strconv.Itoa(len(data)))
				_, _ = w.Write(data)
				return
			}
		}
		http.NotFound(w, r)
	case strings.HasPrefix(r.URL.Path, "/simple/") && o.wheels[name] != nil:
		answer(object{"meta": object{"api-version": "1.1"}, "name": name, "versions": []string{"1.0"}, "files": []object{{
			"filename": wheelName(name), "url": "http://" + r.Host + "/files/" + wheelName(name),
			"hashes": object{"sha256": hash(o.wheels[name])}, "size": len(o.wheels[name]),
			"upload-time": o.since[name].UTC().Format("2006-01-02T15:04:05.000000Z"), "yanked": false}}})
	case r.URL.Path == "/v1/querybatch":
		var asked struct {
			Queries []struct {
				Package struct{ Name string }
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&asked); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		results := []object{}
		for _, query := range asked.Queries {
			result := object{}
			if query.Package.Name == o.bad {
				result["vulns"] = []object{{"id": "MAL-2030-1", "modified": "2030-01-31T12:00:00Z"}}
			}
			results = append(results, result)
		}
		answer(object{"results": results})
	default:
		http.NotFound(w, r)
	}
}

// The whole way: pip in the lab fails, the worker outside brings the package, and pip works.
func TestPackages(t *testing.T) {
	b := openBoxes(t)
	old, today := time.Now().AddDate(-1, 0, 0), time.Now().Add(-time.Hour)
	pypi := &outside{bad: "range-evil", wheels: map[string][]byte{}, since: map[string]time.Time{}}
	for name, needs := range map[string]string{
		"range-tool": "range-lib", "range-lib": "", "range-new": "", "range-evil": "", "range-late": ""} {
		pypi.wheels[name], pypi.since[name] = makeWheel(t, name, needs), old
	}
	pypi.since["range-new"] = today
	services := httptest.NewServer(pypi)
	defer services.Close()

	lab := &labfile.Lab{Imports: &labfile.Imports{MinAgeDays: 14, MaxRequests: 4, MaxPackages: 60, MaxTotalMB: 300}}
	worker, err := newWorker(t.TempDir(), b.address, lab, b.login)
	if err != nil {
		t.Fatal(err)
	}
	worker.Cache = t.TempDir()
	worker.Sources = imports.Sources{Index: services.URL + "/simple/", Files: services.URL + "/files/", OSV: services.URL + "/", Network: "host"}
	decisions := make(chan imports.Decision, 10)
	say := worker.Decided
	worker.Decided = func(d imports.Decision) { say(d); decisions <- d }

	if err := worker.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- worker.Run(ctx) }()

	// ask lets pip ask for a package, which must fail, and returns the decision
	ask := func(name string) imports.Decision {
		t.Helper()
		if out, err := b.pip("install", name); err == nil {
			t.Fatalf("pip installed %s before it was let in: %s", name, out)
		}
		select {
		case d := <-decisions:
			if d.Name != name {
				t.Fatalf("got a decision about %s, not %s", d.Name, name)
			}
			return d
		case err := <-ended:
			t.Fatalf("the worker ended: %v", err)
		case <-time.After(time.Minute):
			t.Fatalf("no decision about %s", name)
		}
		return imports.Decision{}
	}

	d := ask("range-tool")
	if d.Result != imports.Imported || d.Reason != "imported: range-tool 1.0 and 1 packages it needs" {
		t.Errorf("range-tool: %+v", d)
	}
	if out, err := b.pip("install", "range-tool"); err != nil {
		t.Fatalf("pip cannot install what was let in: %s", out)
	}
	if out, err := in(t, b.ai, "sudo", "-iu", "agent", "range-tool"); err != nil || !strings.HasSuffix(out, "range-tool works\n") {
		t.Errorf("the tool does not run: %q, %v", out, err)
	}

	// Not what pip asks, so nobody may count it as a request
	for _, path := range []string{"/simple/Not_Normal/", "/simple/a%2F..%2Fb/", "/simple/../../etc/passwd", "/other",
		"/simple/" + strings.Repeat("a", 65) + "/", "/simple/x/?\"},{"} {
		if body := b.get(path); body != "" {
			t.Errorf("%s is answered with %q", path, body)
		}
	}
	for _, refused := range []struct{ name, reason string }{
		{"no-such-package", "refused: no package on PyPI has this name"},
		{"range-new", "refused: newer than 14 days"},
		{"range-evil", "refused: range-evil 1.0 is listed as malware, MAL-2030-1"},
		{"range-late", "refused: over the limit of 4 requests"},
	} {
		if d := ask(refused.name); d.Result != imports.Refused || d.Reason != refused.reason {
			t.Errorf("%s: %+v, want %s", refused.name, d, refused.reason)
		}
		if b.see(refused.name) {
			t.Errorf("%s was refused, and pip can see it", refused.name)
		}
	}

	stop()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Errorf("the worker ended with %v", err)
	}
}

// Whoever takes over nginx must not be able to change what it serves.
func TestPackagesNginxCannotWrite(t *testing.T) {
	b := openBoxes(t)
	out, err := in(t, b.server, "ps", "-C", "nginx", "-o", "user=")
	if err != nil || strings.Contains(out, "root") {
		t.Errorf("nginx runs as %q, %v", out, err)
	}
	for _, folder := range []string{"", "/pages", "/files", "/.incoming"} {
		if out, err := in(t, b.server, "sudo", "-u", "www-data", "touch", "/srv/packages"+folder+"/x"); err == nil {
			t.Errorf("www-data can write to /srv/packages%s: %s", folder, out)
		}
	}
}

// killBundle is range-kill, which needs range-kill-lib. Its files are in a new folder.
func killBundle(t *testing.T) imports.Bundle {
	t.Helper()
	bundle, dir := imports.Bundle{Name: "range-kill"}, t.TempDir()
	for _, name := range []string{"range-kill-lib", "range-kill"} {
		needs := ""
		if name == "range-kill" {
			needs = "range-kill-lib"
		}
		data := makeWheel(t, name, needs)
		file := imports.File{Package: name, Version: "1.0", Name: wheelName(name), SHA256: hash(data),
			Size: int64(len(data)), Path: filepath.Join(dir, wheelName(name))}
		if err := os.WriteFile(file.Path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		bundle.Send = append(bundle.Send, file)
		bundle.Pages = append(bundle.Pages, imports.Page{Name: name, Files: []imports.File{file}})
	}
	return bundle
}

// forget makes the server as empty as before the first copy.
func (b boxes) forget() {
	b.t.Helper()
	if out, err := in(b.t, b.server, "sh", "-c", "rm -f /srv/packages/pages/range-kill* /srv/packages/files/range_kill*"); err != nil {
		b.t.Fatalf("%v: %s", err, out)
	}
}

// halfWay waits until range-place has part of the first file. ended says if the copy is over.
func (b boxes) halfWay(ended <-chan error) {
	b.t.Helper()
	for range 100 {
		select {
		case err := <-ended:
			b.t.Fatalf("the copy ended too early: %v", err)
		default:
		}
		if out, _ := in(b.t, b.server, "sh", "-c", "ls /srv/packages/.incoming/range-kill"); strings.Contains(out, ".whl") {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	b.t.Fatal("the copy did not start")
}

// A copy that stops while its bytes are on the way leaves nothing that pip can see, and
// nothing that is in the way of the next one.
func TestPackagesCopyStopsHalfWay(t *testing.T) {
	b := openBoxes(t)
	server := place.Machine{Login: b.login, Address: b.address}
	for name, stop := range map[string]func(cancel func()){
		"kill -9 in the lab": func(func()) {
			if out, err := in(t, b.server, "pkill", "-9", "-f", "^[^ ]*python3 .*range-place"); err != nil {
				t.Fatalf("no copy to kill: %v: %s", err, out)
			}
		},
		"Ctrl-C outside": func(cancel func()) { cancel() },
	} {
		t.Run(name, func(t *testing.T) {
			b := b
			b.t = t
			b.forget()
			bundle := killBundle(t)
			good := bundle.Send[0].Path
			data, err := os.ReadFile(good)
			if err != nil {
				t.Fatal(err)
			}
			// A pipe in place of the first file, which gives only half of it and then waits
			slow := filepath.Join(t.TempDir(), "slow")
			if err := syscall.Mkfifo(slow, 0o600); err != nil {
				t.Fatal(err)
			}
			pipe, err := os.OpenFile(slow, os.O_RDWR, 0) // both ends, so that opening does not wait
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = pipe.Close() }()
			if _, err := pipe.Write(data[:len(data)/2]); err != nil {
				t.Fatal(err)
			}
			bundle.Send[0].Path = slow

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ended := make(chan error, 1)
			go func() { ended <- server.Place(ctx, bundle) }()
			b.halfWay(ended)
			stop(cancel)
			_ = pipe.Close() // a file never waits, but this pipe would, and then Place cannot end
			if err := <-ended; err == nil {
				t.Error("a stopped copy looks like a good one")
			}
			if b.see("range-kill") || b.see("range-kill-lib") {
				t.Error("pip can see a part of a stopped copy")
			}

			bundle.Send[0].Path = good
			if err := server.Place(t.Context(), bundle); err != nil {
				t.Fatalf("the next copy: %v", err)
			}
			if !b.see("range-kill") || !b.see("range-kill-lib") {
				t.Error("the next copy is not there")
			}
		})
	}
}

// Our side goes silent in the middle of a copy, like a laptop that goes to sleep. The copy in
// the lab must end and give its lock back, or the next one waits.
func TestPackagesConnectionDies(t *testing.T) {
	b := openBoxes(t)
	b.forget()
	bundle := killBundle(t)
	endless := bundle
	endless.Send = slices.Clone(bundle.Send)
	endless.Send[0].Path, endless.Send[0].Size = "/dev/zero", 1<<40

	server := place.Machine{Login: b.login, Address: b.address}
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- server.Place(ctx, endless) }()
	b.halfWay(ended)
	// Freeze ssh. The address is only in the network of this test
	if out, err := exec.CommandContext(t.Context(), "pkill", "-STOP", "-f", "^ssh .* "+regexp.QuoteMeta(b.address)+" sudo range-place$").CombinedOutput(); err != nil {
		t.Errorf("no ssh to freeze: %v: %s", err, out)
	}

	// A login of its own: the first one still has its only tunnel
	other, err := guest.NewLogin(t.Context(), "range", guest.NewEndpoint("eice-0123456789abcdef0", 1), aws.Credentials{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	limited, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	if err := (place.Machine{Login: other, Address: b.address}).Place(limited, bundle); err != nil {
		t.Errorf("the next copy: %v", err)
	}
	cancel()
	if err := <-ended; err == nil {
		t.Error("the dead copy looks like a good one")
	}
}

// dyingLogin runs range-place so that kill -9 hits it right before its rename number 'at'.
type dyingLogin struct {
	box string
	at  int
}

func (d dyingLogin) Send(ctx context.Context, _, _ string, stdin io.Reader, _ int, _ string) ([]byte, error) {
	const program = `
import os, runpy, signal, sys
left, rename = int(sys.argv[1]), os.rename
def dying(*names):
    global left
    left -= 1
    if left == 0:
        os.kill(os.getpid(), signal.SIGKILL)
    rename(*names)
os.rename = dying
runpy.run_path("/usr/local/sbin/range-place", run_name="__main__")`
	cmd := exec.CommandContext(ctx, "docker", "exec", "-i", d.box, "python3", "-c", program, fmt.Sprint(d.at))
	cmd.Stdin = stdin
	return cmd.Output()
}

// Killed between any two renames: pip sees nothing yet, or a package with all that it needs.
func TestPackagesKilledBetweenTwoRenames(t *testing.T) {
	b := openBoxes(t)
	bundle := killBundle(t)
	killed := 0
	for at := 1; ; at++ {
		b.forget()
		err := place.Machine{Login: dyingLogin{b.server, at}, Address: b.address}.Place(t.Context(), bundle)
		tool, lib := b.see("range-kill"), b.see("range-kill-lib")
		if tool && !lib {
			t.Errorf("killed before rename %d: pip sees the package, but not what it needs", at)
		}
		if err == nil {
			if !tool || !lib {
				t.Error("the copy went well, and pip does not see it")
			}
			break
		}
		if killed++; tool {
			t.Errorf("killed before rename %d of the last page, and it is there", at)
		}
	}
	if killed != len(bundle.Send)+len(bundle.Pages) {
		t.Errorf("killed %d times, want once before each file and each page", killed)
	}
}
