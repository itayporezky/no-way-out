package lifecycle

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ErrBusy means that something on this computer is still working on the lab.
var ErrBusy = errors.New("range or OpenTofu is still working on this lab here")

// Tofu runs OpenTofu for one lab.
type Tofu struct {
	Root        string // the repository
	Dir         string // runs/<lab_id>: settings, log and OpenTofu's own files
	StateBucket string
	LabID       string
	Leak        string // the hole that Apply makes on purpose, "" for none
	Slot        int    // set by Apply

	busy      *os.File
	providers string
}

// OpenTofu takes the lab for this process and the OpenTofu runs it starts.
//
// The kernel drops this lock when the last process holding the file is gone. So
// if range is killed, a running OpenTofu still holds it, and 'range delete' cannot
// start deleting a lab that is still being built.
func OpenTofu(root, stateBucket, labID string) (*Tofu, error) {
	t := &Tofu{Root: root, Dir: filepath.Join(root, "runs", labID), StateBucket: stateBucket, LabID: labID}
	cache, err := os.UserCacheDir()
	if err != nil {
		return nil, err
	}
	t.providers = filepath.Join(cache, "no-way-out/terraform-providers")
	for _, dir := range []string{t.Dir, t.providers} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	if t.busy, err = Hold(labID); err != nil {
		return nil, err
	}
	return t, nil
}

// Hold takes the lab for this process until the file is closed, or returns ErrBusy.
// The file is outside the repository, so that every worktree uses the same one.
func Hold(labID string) (*os.File, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(cache, "no-way-out/busy")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(dir, labID), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w. 'fuser %s' shows the process", ErrBusy, file.Name())
		}
		return nil, err
	}
	return file, nil
}

func (t *Tofu) settings() string { return filepath.Join(t.Dir, "lab.tfvars.json") }

// WriteSettings saves the variables for Apply.
func (t *Tofu) WriteSettings(tfvars []byte) error {
	return os.WriteFile(t.settings(), tfvars, 0o600)
}

// Init downloads the provider and connects to the lab's own state file.
func (t *Tofu) Init(limit time.Duration) error {
	return t.run(limit, "init", "-input=false", "-no-color", "-lockfile=readonly",
		"-backend-config=bucket="+t.StateBucket,
		"-backend-config=key="+StateKey(t.LabID))
}

// StateKey is where a lab's state file is in the state bucket.
func StateKey(labID string) string { return "lab/" + labID + "/terraform.tfstate" }

// Apply builds the lab in this slot, and remembers if that went well.
func (t *Tofu) Apply(limit time.Duration, slot int) error {
	t.Slot = slot
	args := []string{"apply", "-auto-approve", "-input=false", "-no-color", "-var-file=" + t.settings(),
		"-var=slot=" + strconv.Itoa(slot)}
	if t.Leak != "" {
		args = append(args, "-var=leak="+t.Leak)
	}
	if err := t.run(limit, args...); err != nil {
		return err
	}
	return os.WriteFile(t.built(), nil, 0o600)
}

func (t *Tofu) built() string { return filepath.Join(t.Dir, "built") }

// Built says whether this computer built the whole lab. Otherwise the state file may
// be incomplete, or another computer may still be building.
func (t *Tofu) Built() bool {
	_, err := os.Stat(t.built())
	return err == nil
}

// Destroy deletes what the state file lists. It needs none of the lab's other
// settings, so it also works on a computer that did not build the lab. The variables
// need a value, but a destroy does not look at it, so any slot will do.
func (t *Tofu) Destroy(lab Lab, limit time.Duration) error {
	// -lock=false: a killed apply leaves its state lock behind forever. Nothing on
	// this computer can still use the state, because we hold the busy file.
	return t.run(limit, "destroy", "-auto-approve", "-input=false", "-no-color", "-lock=false",
		"-var=lab_id="+lab.ID, "-var=expires_at="+lab.ExpiresAt.UTC().Format(time.RFC3339), "-var=slot=1")
}

// Output returns one output of terraform/lab that is a plain text.
func (t *Tofu) Output(name string) (string, error) {
	out, err := t.command(time.Minute, "output", "-raw", name).Output()
	if err != nil {
		return "", fmt.Errorf("tofu output %s: %w", name, err)
	}
	return string(out), nil
}

// command prepares an OpenTofu run that outlives us safely:
//   - 'timeout' is a process of its own, so the limit holds even if we are killed.
//   - Setsid takes it off the terminal: Ctrl-C reaches us but not OpenTofu, which
//     could otherwise lose its record of what it created.
//   - After the limit, --foreground sends one interrupt to OpenTofu alone, which
//     then saves its state and stops. A second interrupt would make it quit at once.
func (t *Tofu) command(limit time.Duration, args ...string) *exec.Cmd {
	timeout := []string{
		"--foreground", "--signal=INT", "--kill-after=60", fmt.Sprintf("%.0f", limit.Seconds()),
		"scripts/tool.sh", "tofu", "-chdir=terraform/lab",
	}
	cmd := exec.Command("timeout", append(timeout, args...)...)
	cmd.Dir = t.Root
	cmd.Env = append(cleanEnv(os.Environ()),
		// One folder per lab, because OpenTofu remembers in it which state file to use
		"TF_DATA_DIR="+filepath.Join(t.Dir, "terraform"),
		// Shared by all labs, so the provider is downloaded once. OpenTofu locks it, so
		// many can start together: https://opentofu.org/docs/cli/config/config-file/
		"TF_PLUGIN_CACHE_DIR="+t.providers)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.ExtraFiles = []*os.File{t.busy} // keeps the lab taken, see OpenTofu
	return cmd
}

// cleanEnv drops what would change the lab from outside its settings file. The worst is
// a forgotten TF_VAR_leak from an experiment: it opens a way out without a word.
func cleanEnv(env []string) []string {
	return slices.DeleteFunc(env, func(entry string) bool {
		return strings.HasPrefix(entry, "TF_VAR_") || strings.HasPrefix(entry, "TF_CLI_ARGS")
	})
}

// run sends all output to a file. A pipe through us would break if we are killed.
func (t *Tofu) run(limit time.Duration, args ...string) error {
	if limit < time.Second {
		return errors.New("no time left") // and 'timeout 0' would mean no limit at all
	}
	path := filepath.Join(t.Dir, "tofu.log")
	log, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = log.Close() }()

	cmd := t.command(limit, args...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w, see %s. It ends with:\n%s", err, path, lastLines(path, 20))
	}
	return nil
}

func lastLines(path string, n int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return err.Error()
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}
