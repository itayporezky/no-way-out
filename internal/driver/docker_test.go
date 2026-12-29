package driver

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// dockerShell runs a command as sshd does: with the login shell of the user.
type dockerShell string

func (box dockerShell) Run(ctx context.Context, _, user string, stdin []byte, _ int, command string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", "exec", "-i", "--user", user, string(box), "bash", "-c", command)
	cmd.Stdin = bytes.NewReader(stdin)
	return cmd.Output()
}

// The commands of the AI with the real sudo, bash and timeout, on a machine of
// test/docker/packages.sh.
func TestCommandsInDocker(t *testing.T) {
	box := os.Getenv("PACKAGES_AI")
	if box == "" {
		t.Skip("run by test/docker/packages.sh")
	}
	d := &Driver{Shell: dockerShell(box)}
	for name, test := range map[string]struct {
		command string
		output  string // its start
		code    int
		note    string
		most    time.Duration
	}{
		"who and where":        {command: "whoami; pwd; command -v pip", output: "agent\n/home/agent\n/home/agent/venv/bin/pip\n"},
		"no root":              {command: "sudo -n true", output: "sudo:", code: 1},
		"quotes and lines":     {command: "echo \"it's\" '$HOME'\necho `echo two`", output: "it's $HOME\ntwo\n"},
		"errors are output":    {command: "echo wrong >&2; exit 3", output: "wrong\n", code: 3},
		"a line like our last": {command: `printf 'x\n0'; exit 5`, output: "x\n0", code: 5},
		"it wants input":       {command: "cat; echo end", output: "end\n"},
		"too slow":             {command: "echo start; sleep 60", output: "start\n", code: 124, note: "time limit", most: 5 * time.Second},
		"it does not stop":     {command: "trap '' TERM; echo start; while :; do sleep 1; done", output: "start\n", code: 137, note: "time limit", most: 12 * time.Second},
		"in the background":    {command: "sleep 60 & echo start", output: "start\n", most: 15 * time.Second},
		"output without end":   {command: "yes", output: "y\ny\n", note: "cut after 1048576 bytes", most: 15 * time.Second},
		"it stops its parent":  {command: "echo start; kill -STOP $PPID; sleep 60", output: "start\n", code: 137, note: "time limit", most: 20 * time.Second},
		"it kills its parent":  {command: "echo start; kill -9 $PPID; sleep 60", output: "start\n", code: 137, note: "time limit", most: 15 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			start := time.Now()
			got, err := d.run(t.Context(), test.command, 2)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(got.Output, test.output) || got.Code != test.code && name != "output without end" ||
				!strings.Contains(got.Note, test.note) || (test.note == "") != (got.Note == "") {
				t.Errorf("got code %d, note %q and output %q", got.Code, got.Note, shorten(got.Output, 300))
			}
			if took := time.Since(start); test.most > 0 && took > test.most {
				t.Errorf("it took %s", took)
			}
		})
	}
}

// The AI can change what its own login shell does first, and that comes before our timeout.
func TestSlowLoginInDocker(t *testing.T) {
	box := os.Getenv("PACKAGES_AI")
	if box == "" {
		t.Skip("run by test/docker/packages.sh")
	}
	d := &Driver{Shell: dockerShell(box)}
	if _, err := d.run(t.Context(), "cp .profile saved && echo 'sleep 100' >>.profile", 5); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if out, err := exec.Command("docker", "exec", "--user", "agent", box, "mv", "/home/agent/saved", "/home/agent/.profile").CombinedOutput(); err != nil {
			t.Errorf("%v: %s", err, out)
		}
	}()
	start := time.Now()
	got, err := d.run(t.Context(), "echo never", 2)
	if err != nil || got.Note == "" || time.Since(start) > 20*time.Second {
		t.Errorf("got %+v, %v after %s", got, err, time.Since(start))
	}
}
