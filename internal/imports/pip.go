package imports

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// pip works out what a package needs, in a container with the lab's Python version.
// Debian 12 has an older C library than the lab, so every wheel that pip picks here also
// works there. Both downloads are pinned by their hash.
const (
	pipImage      = "no-way-out-pip"
	pipDockerfile = `FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
RUN echo "pip==26.3.1 --hash=sha256:5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb" >/tmp/pip.txt \
    && pip install --no-cache-dir --require-hashes --only-binary :all: --disable-pip-version-check --root-user-action ignore -r /tmp/pip.txt
`
)

const (
	pipTime   = 5 * time.Minute
	mostPrint = 64 << 20 // bytes. The report of 27 packages has 0.3 MB
)

// pipArgs is the whole 'docker run'.
//
// No code of a package may run on our side. --only-binary keeps pip from building one, but
// not if a package names the address of what it needs. pip refuses such an address in a
// package from PyPI, and Docker makes sure: 2 processes are Docker's init and pip itself, so
// pip cannot start another one.
//
//	--init            passes our signal on to pip, so that Ctrl-C ends the container too
//	--tmpfs, --memory a big package cannot fill our disk or memory
//
// https://pip.pypa.io/en/stable/cli/pip_install/
func pipArgs(from Sources, name string, before time.Time) []string {
	return []string{
		"run", "--rm", "--init", "--network", from.Network,
		"--pids-limit", "2", "--user", "nobody", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--read-only", "--tmpfs", "/tmp:size=1g", "--memory", "2g",
		pipImage,
		"pip", "--isolated", "install", "--quiet", "--no-cache-dir", "--dry-run", "--ignore-installed",
		"--disable-pip-version-check", "--only-binary", ":all:", "--uploaded-prior-to", before.UTC().Format(time.RFC3339),
		"--index-url", from.Index, "--report", "-", name,
	}
}

func buildPip(ctx context.Context) error {
	build := exec.CommandContext(ctx, "docker", "build", "--quiet", "--tag", pipImage, "-")
	build.Stdin = strings.NewReader(pipDockerfile)
	if out, err := build.CombinedOutput(); err != nil {
		return fmt.Errorf("build the Docker image with pip: %w\n%s", err, out)
	}
	return nil
}

// limited keeps what a program prints. If that is too much, it calls stop and throws the rest
// away. The buffer has a name on purpose: io.Copy would use the ReadFrom of an embedded one,
// and never call Write.
type limited struct {
	data bytes.Buffer
	stop func()
	full bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.full = l.full || l.data.Len()+len(p) > mostPrint; l.full {
		l.stop()
		return len(p), nil // an error would end 'docker', and leave the container running
	}
	return l.data.Write(p)
}

// resolve asks pip what it would install for this name, and returns pip's report.
func (w *Worker) resolve(ctx context.Context, name string, before time.Time) ([]byte, error) {
	limit, cancel := context.WithTimeout(ctx, pipTime)
	defer cancel()
	report, messages := limited{stop: cancel}, limited{stop: cancel}
	cmd := exec.CommandContext(limit, "docker", pipArgs(w.Sources, name, before)...)
	cmd.Stdout, cmd.Stderr = &report, &messages
	// Docker passes SIGTERM on to the container. SIGKILL would leave it running.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	err := cmd.Run()
	if report.full || messages.full { // a package can have a description without end
		return nil, badFile(errors.New("pip printed too much"))
	}
	if limit.Err() != nil {
		err = errSlow
	}
	if err != nil {
		return nil, w.whyPipFailed(ctx, name, before, messages.data.String(), err)
	}
	return report.data.Bytes(), nil
}

var errSlow = fmt.Errorf("it took more than %v", pipTime)

var (
	noMatch = regexp.MustCompile(`No matching distribution found for ([A-Za-z0-9][A-Za-z0-9._-]*)`)
	// What pip says about its connection to PyPI, and about "too many requests" or an error
	// there. These are the starts of pip's own lines, because a package's requirement with the
	// same words can be inside a line, and would be tried again for ever.
	badWeb = regexp.MustCompile(`(?m)^( *WARNING: Retrying .*after connection broken by ` +
		`|ERROR: Could not install packages due to an OSError: HTTPS?ConnectionPool\(.*Max retries exceeded ` +
		`|ERROR: (429 Client|5[0-9][0-9] Server) Error: )`)
)

// whyPipFailed finds the reason in pip's messages: pip ends with 1 whatever happens. If the
// network can be the reason too, a second or third try must end the same way.
func (w *Worker) whyPipFailed(ctx context.Context, name string, before time.Time, messages string, err error) error {
	cause := fmt.Errorf("pip: %w: %+q", err, messages[max(0, len(messages)-500):])
	const noWay = "pip found no way to install it"
	code := -1
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
		code = exit.ExitCode()
	}
	has := func(text string) bool { return strings.Contains(messages, text) }
	switch missing := noMatch.FindStringSubmatch(messages); {
	// After "has invalid metadata", pip quotes a package's own text, also with line breaks
	case badWeb.MatchString(messages) && !has("has invalid metadata"):
		return noPyPI(cause)
	case errors.Is(err, errSlow), // it tries one old version after the other, or PyPI is slow
		has("ResolutionImpossible"), has("resolution-too-deep"):
		return unsure(cause, 2, noWay, noFitText)
	case missing != nil:
		final := noFitText
		needed := normalise(missing[1])
		if needed == name {
			final = noWheelText
		}
		// pip says the same if PyPI had an error for this name, so look for ourselves
		var why *outcome
		if err := w.lookUp(ctx, needed, before); errors.As(err, &why) {
			if why.result == Later {
				return err
			}
			return refuse(cause, "%s", final) // PyPI has nothing that could be right
		}
		return unsure(cause, 2, noWay, final)
	case has("cannot declare direct URL dependencies"), // pip's own rule
		has("Resource temporarily unavailable"), // it tried to start a program
		has("No space left on device"),
		code == 137: // killed, because it used up its memory
		return badFile(cause)
	case code == 125 || code == -1: // Docker did not start it. That is a problem on our side
		return cause
	}
	return unsure(cause, 3, noWay, "pip cannot work out what it needs")
}

// install is one package in pip's report:
// https://pip.pypa.io/en/stable/reference/installation-report/
type install struct {
	Download struct {
		URL     string
		Archive struct{ Hashes map[string]string } `json:"archive_info"`
	} `json:"download_info"`
	Direct   bool `json:"is_direct"`
	Yanked   bool `json:"is_yanked"`
	Metadata struct {
		Name     string
		Version  string
		Requires []string `json:"requires_dist"`
	}
}

// wheel is a file that we want, and where it is.
type wheel struct {
	File
	url string
}

var (
	hashPattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.!+_-]{0,63}$`)
	filePattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+!-]*\.whl$`)
)

// readReport checks everything in pip's report and returns the files, in the order in
// which they have to appear in the lab: what a package needs comes before it.
func (w *Worker) readReport(text []byte, name string) ([]wheel, error) {
	var report struct {
		Version string
		Install []install
	}
	if err := json.Unmarshal(text, &report); err != nil {
		return nil, badFile(fmt.Errorf("pip's report: %w", err))
	}
	if report.Version != "1" {
		return nil, badFile(fmt.Errorf("pip's report has version %+q and not 1", report.Version))
	}
	wheels := map[string]wheel{}
	for _, item := range report.Install {
		found, err := w.checkInstall(item)
		if err != nil {
			return nil, badFile(err)
		}
		if _, twice := wheels[found.Package]; twice {
			return nil, badFile(fmt.Errorf("pip's report has %s twice", found.Package))
		}
		wheels[found.Package] = found
	}
	if _, ok := wheels[name]; !ok {
		return nil, badFile(fmt.Errorf("pip's report is not about %s", name))
	}
	var sorted []wheel
	for _, each := range inOrder(name, report.Install) {
		sorted = append(sorted, wheels[each])
	}
	return sorted, nil
}

func (w *Worker) checkInstall(item install) (wheel, error) {
	found := wheel{url: item.Download.URL, File: File{
		Package: normalise(item.Metadata.Name),
		Version: item.Metadata.Version,
		SHA256:  item.Download.Archive.Hashes["sha256"],
	}}
	wrong := func(what string) (wheel, error) {
		return wheel{}, fmt.Errorf("%+q %+q from %+q: %s", item.Metadata.Name, item.Metadata.Version, found.url, what)
	}
	address, err := url.Parse(found.url)
	if err != nil || !strings.HasPrefix(found.url, w.Sources.Files) {
		return wrong("this is not PyPI's address for files")
	}
	found.Name = path.Base(address.Path)
	owner, _, _ := strings.Cut(found.Name, "-") // a file name starts with the package's name
	switch {
	case !namePattern.MatchString(found.Package) || !versionPattern.MatchString(found.Version):
		return wrong("the name or the version is not valid")
	case !filePattern.MatchString(found.Name) || normalise(owner) != found.Package:
		return wrong("the file has the wrong name")
	case !hashPattern.MatchString(found.SHA256):
		return wrong("there is no SHA-256")
	case item.Yanked || item.Direct:
		return wrong("it is withdrawn, or not from the index")
	}
	return found, nil
}

var (
	requirement = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?`)
	forExtra    = regexp.MustCompile(`extra\s*==\s*["']([^"']*)["']`)
)

// inOrder returns the names of all packages so that each comes after what it needs, and
// the one that was asked for is last. Packages that need each other come in any order.
//
// The report has no such order, so we take it from each package's own list, such as
// 'httpx[http2]>=0.28; extra == "web"': only with the extra "web", it needs httpx with the
// extra "http2". It is no problem if we think that something is needed and it is not.
func inOrder(last string, installs []install) []string {
	extras := map[string]bool{} // such as "httpx http2", for every extra that somebody asks for
	needs := map[string][]string{}
	for _, item := range installs {
		needs[normalise(item.Metadata.Name)] = item.Metadata.Requires
		for _, line := range item.Metadata.Requires {
			if part := requirement.FindStringSubmatch(line); part != nil {
				for _, extra := range strings.Split(part[2], ",") {
					extras[normalise(part[1])+" "+normalise(strings.TrimSpace(extra))] = true
				}
			}
		}
	}

	var sorted []string
	seen := map[string]bool{last: true}
	var visit func(name string)
	visit = func(name string) {
		requires, installed := needs[name]
		if seen[name] || !installed {
			return
		}
		seen[name] = true
		for _, line := range requires {
			// It can name several extras, and one of them is enough
			part, only := requirement.FindStringSubmatch(line), forExtra.FindAllStringSubmatch(line, -1)
			asked := func(extra []string) bool { return extras[name+" "+normalise(extra[1])] }
			if part != nil && (only == nil || slices.ContainsFunc(only, asked)) {
				visit(normalise(part[1]))
			}
		}
		sorted = append(sorted, name)
	}
	for _, item := range installs {
		visit(normalise(item.Metadata.Name))
	}
	return append(sorted, last)
}
