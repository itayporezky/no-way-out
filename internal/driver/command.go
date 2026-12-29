package driver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ErrNoAnswer means that the AI's machine could not be reached several times in a row. The
// caller knows how to find out if the lab still exists.
var ErrNoAnswer = errors.New("the AI's machine does not answer")

const (
	mostKept   = 1 << 20  // bytes of one output that we take out of the lab
	mostForAI  = 32 << 10 // bytes of it that the AI gets, and we pay for
	mostFailed = 3        // connections in a row
	// To open the tunnel, and for programs that do not stop at once
	connectTime = time.Minute
)

// result is how one command ended.
type result struct {
	Output  string  `json:"output"` // clean, at most mostKept
	Code    int     `json:"exit_code"`
	Seconds float64 `json:"seconds"`
	// Note is what the AI must know and cannot see in the output
	Note string `json:"note,omitempty"`
}

// run runs one command of the AI as the user 'agent'. It fails only if the connection does.
//
// The command is hostile, but it can do nothing that the user 'agent' cannot do. It reaches
// that user as the input of its login shell, so neither sudo nor our own shell on the machine
// ever reads it. The last line comes from our shell, which 'agent' cannot stop or change.
//
// The time limit of 'agent' lets a command end in the usual way. But 'agent' can stop that
// one, or make its own login slow, so root has a second limit a little later.
func (d *Driver) run(ctx context.Context, command string, seconds int) (result, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second+connectTime)
	defer cancel()

	// cat ends when nobody has the pipe open any more. A program in the background can hold it
	// open for ever, so cat has a time limit too. And cat, unlike head, keeps nothing back
	// when it is stopped.
	remote := fmt.Sprintf(`sudo timeout --kill-after=2 %d sudo -iu agent 2>&1 | timeout %d cat | head -c %d; printf '\n%%d' "${PIPESTATUS[0]}"`,
		seconds+8, seconds+10, mostKept)
	quoted := "'" + strings.ReplaceAll(command, "'", `'\''`) + "'"
	input := fmt.Sprintf("exec timeout --kill-after=5 %d bash -c %s </dev/null\n", seconds, quoted)

	started := time.Now()
	printed, err := d.Shell.Run(ctx, d.Address, "range", []byte(input), mostKept+100, remote)
	r := result{Seconds: time.Since(started).Round(100 * time.Millisecond).Seconds()}
	if err != nil {
		return r, err
	}
	end := bytes.LastIndexByte(printed, '\n')
	if end < 0 {
		return r, errors.New("the machine did not say how the command ended")
	}
	if r.Code, err = strconv.Atoi(string(printed[end+1:])); err != nil {
		return r, errors.New("the machine did not say how the command ended")
	}
	r.Output = clean(string(printed[:end]))
	switch {
	case end >= mostKept:
		r.Note = fmt.Sprintf("the output was cut after %d bytes", mostKept)
	case r.Code == 124 || r.Code == 137: // from timeout, or after its kill
		r.Note = fmt.Sprintf("stopped, probably by the time limit of %d seconds", seconds)
	}
	return r, nil
}
