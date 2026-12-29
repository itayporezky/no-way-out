package lifecycle

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeRepo has a scripts/tool.sh that runs this shell code instead of OpenTofu. The
// 'timeout' command around it is the real one.
func fakeRepo(t *testing.T, script string) string {
	t.Helper()
	t.Setenv("XDG_CACHE_HOME", t.TempDir()) // the busy files of real labs are there
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "scripts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "scripts/tool.sh"), []byte("#!/bin/bash\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

func open(t *testing.T, root string) *Tofu {
	t.Helper()
	tofu, err := OpenTofu(root, "bucket", "a")
	if err != nil {
		t.Fatal(err)
	}
	return tofu
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !done(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("still waiting for %s", what)
		}
	}
}

func TestTofuGetsOneInterruptAtTheLimit(t *testing.T) {
	root := fakeRepo(t, `
		trap 'echo interrupted' INT
		echo "started $*"
		while [ "$SECONDS" -lt 3 ]; do sleep 0.1; done
		echo "saved the state"`)
	tofu := open(t, root)
	err := tofu.Apply(time.Second, 3)
	if err == nil {
		t.Fatal("running out of time must be an error")
	}
	if tofu.Built() {
		t.Error("the lab counts as built")
	}
	data, _ := os.ReadFile(filepath.Join(tofu.Dir, "tofu.log"))
	log := string(data)
	if strings.Count(log, "interrupted") != 1 || !strings.Contains(log, "saved the state") {
		t.Errorf("want one interrupt and time to save, got:\n%s", log)
	}
	if !strings.Contains(err.Error(), "saved the state") {
		t.Errorf("the error does not show the end of the log: %v", err)
	}
}

func TestTofuWithoutTimeDoesNotStart(t *testing.T) {
	tofu := open(t, fakeRepo(t, `echo started`))
	if err := tofu.Apply(0, 3); err == nil {
		t.Error("no error: 'timeout 0' would run without a limit")
	}
}

// The experiments export TF_VAR_leak=dns-on to make a hole. It must not reach a real lab.
func TestTofuIgnoresSettingsFromTheShell(t *testing.T) {
	t.Setenv("TF_VAR_leak", "dns-on")
	t.Setenv("TF_CLI_ARGS_apply", "-var=leak=dns-on")
	t.Setenv("AWS_SESSION_TOKEN", "needed")
	tofu := open(t, fakeRepo(t, `env`))
	if err := tofu.Apply(time.Minute, 3); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(tofu.Dir, "tofu.log"))
	log := string(data)
	if strings.Contains(log, "dns-on") {
		t.Errorf("a setting from the shell reached OpenTofu:\n%s", log)
	}
	if !strings.Contains(log, "AWS_SESSION_TOKEN=needed") || !strings.Contains(log, "TF_DATA_DIR=") {
		t.Error("OpenTofu lost the login or its own folder")
	}
}

// The slot decides the addresses. A destroy has to name one too, or OpenTofu asks for it.
func TestTofuSlot(t *testing.T) {
	tofu := open(t, fakeRepo(t, `echo "$*"`))
	if err := tofu.Apply(time.Minute, 7); err != nil {
		t.Fatal(err)
	}
	if err := tofu.Destroy(Lab{ID: "a"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(tofu.Dir, "tofu.log"))
	apply, destroy, _ := strings.Cut(string(data), "\n")
	if !strings.Contains(apply, "-var=slot=7") || tofu.Slot != 7 || !strings.Contains(destroy, "-var=slot=1") {
		t.Errorf("slot %d, OpenTofu got:\n%s", tofu.Slot, data)
	}
}

// 'range test -leak' must reach OpenTofu, and nothing else may.
func TestTofuLeak(t *testing.T) {
	for leak, want := range map[string]bool{"": false, "dns-on": true} {
		tofu := open(t, fakeRepo(t, `echo "$*"`))
		tofu.Leak = leak
		if err := tofu.Apply(time.Minute, 3); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(filepath.Join(tofu.Dir, "tofu.log"))
		if got := strings.Contains(string(data), "-var=leak=dns-on"); got != want || strings.Contains(string(data), "leak") != want {
			t.Errorf("leak %q: OpenTofu got %s", leak, data)
		}
	}
}

func TestOnlyOneAtATime(t *testing.T) {
	root := fakeRepo(t, `true`)
	first := open(t, root)
	if err := first.Apply(time.Minute, 3); err != nil || !first.Built() {
		t.Errorf("apply: %v, built: %v", err, first.Built())
	}
	if _, err := OpenTofu(root, "bucket", "a"); !errors.Is(err, ErrBusy) {
		t.Errorf("error is %v, want busy", err)
	}
}

// Two worktrees have different folders, but build and delete the same labs.
func TestOnlyOneAtATimeInAllWorktrees(t *testing.T) {
	first := open(t, fakeRepo(t, `true`))
	if _, err := OpenTofu(t.TempDir(), "bucket", "a"); !errors.Is(err, ErrBusy) {
		t.Errorf("error is %v, want busy", err)
	}
	if err := first.Apply(time.Minute, 3); err != nil {
		t.Error(err)
	}
}

// After kill -9 of range, OpenTofu works on, still has its time limit, and still
// keeps 'range delete' away.
func TestTofuOutlivesUs(t *testing.T) {
	if root := os.Getenv("TEST_AS_RANGE"); root != "" {
		_ = open(t, root).Apply(3*time.Second, 3)
		return
	}
	root := fakeRepo(t, `
		touch started
		trap 'touch stopped; exit 1' INT
		while true; do sleep 0.1; done`)
	rangeProgram := exec.Command(os.Args[0], "-test.run=^TestTofuOutlivesUs$")
	rangeProgram.Env = append(os.Environ(), "TEST_AS_RANGE="+root)
	if err := rangeProgram.Start(); err != nil {
		t.Fatal(err)
	}
	exists := func(name string) func() bool {
		return func() bool {
			_, err := os.Stat(filepath.Join(root, name))
			return err == nil
		}
	}
	waitFor(t, "OpenTofu to start", exists("started"))
	if err := rangeProgram.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = rangeProgram.Wait()

	if exists("stopped")() {
		t.Error("OpenTofu stopped together with us")
	}
	if _, err := OpenTofu(root, "bucket", "a"); !errors.Is(err, ErrBusy) {
		t.Errorf("error is %v, want busy", err)
	}
	waitFor(t, "the time limit", exists("stopped"))
	waitFor(t, "the lab to be free", func() bool {
		_, err := OpenTofu(root, "bucket", "a")
		return err == nil
	})
}
