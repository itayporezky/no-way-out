package guest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"syscall"
	"time"
)

var errTooMuch = errors.New("it printed more than allowed")

// job is one command that may misbehave.
type job struct {
	args      []string // the program first
	env       []string
	stdin     io.Reader // nil for none
	file3     *os.File  // an extra open file, which the program sees as number 3
	maxOutput int       // in bytes
}

// run stops the command as soon as it prints too much, so output without end cannot
// fill our memory. It returns output only if the command succeeded.
func run(ctx context.Context, j job) ([]byte, error) {
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)

	output := &limited{left: j.maxOutput, full: func() { stop(errTooMuch) }}
	messages := &tail{}
	cmd := exec.CommandContext(ctx, j.args[0], j.args[1:]...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = j.env, j.stdin, output, messages
	if j.file3 != nil {
		cmd.ExtraFiles = []*os.File{j.file3}
	}
	// ssh starts 'aws' for the tunnel. In a process group of their own, one signal
	// stops both.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	// Something may survive and hold our pipes open. Do not wait for it.
	cmd.WaitDelay = 5 * time.Second

	err := cmd.Run()
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause // why we stopped it, instead of "killed"
	}
	if err != nil {
		return nil, fmt.Errorf("%w, and the last message was %s", err, messages)
	}
	return output.data.Bytes(), nil
}

// limited keeps what a command prints, up to a limit.
type limited struct {
	data bytes.Buffer
	left int
	full func()
}

func (l *limited) Write(p []byte) (int, error) {
	if len(p) > l.left {
		l.full()
		return 0, errTooMuch
	}
	l.left -= len(p)
	return l.data.Write(p)
}

// tail keeps only the end of what a command writes to its error output. ssh passes on
// what the machine writes there, so this text can hold anything.
type tail struct{ end []byte }

func (t *tail) Write(p []byte) (int, error) {
	const limit = maxTail + 100
	t.end = append(t.end, p[max(0, len(p)-limit):]...)
	t.end = t.end[max(0, len(t.end)-limit):]
	return len(p), nil
}

// maxTail is how much of it String shows. Write keeps a little more, so that a number
// which was cut in half there is never shown.
const maxTail = 300

var accountID = regexp.MustCompile(`\b[0-9]{12}\b`)

// String quotes the text: control characters could rewrite the terminal. It also hides
// AWS account IDs, which are in every "access denied", because errors end up in reports.
func (t *tail) String() string {
	text := accountID.ReplaceAll(bytes.TrimSpace(t.end), []byte("ACCOUNT"))
	return fmt.Sprintf("%+q", text[max(0, len(text)-maxTail):])
}
