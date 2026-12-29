package imports

import "fmt"

// outcome is why a package did not get in. The AI may see the reason, so it is always one
// of the texts in docs/packages.md. The cause is only for us.
type outcome struct {
	result Result
	reason string
	cause  error
}

func (o *outcome) Error() string {
	if o.cause != nil {
		return fmt.Sprintf("%s (%v)", o.reason, o.cause)
	}
	return o.reason
}

func refuse(cause error, format string, args ...any) error {
	return &outcome{Refused, "refused: " + fmt.Sprintf(format, args...), cause}
}

func later(cause error, what string) error {
	return &outcome{Later, "later: " + what + ", trying again", cause}
}

// The cases that several checks share
func badFile(cause error) error { return refuse(cause, "a file did not pass our checks") }
func noPyPI(cause error) error  { return later(cause, "PyPI does not answer") }
func noOSV(cause error) error   { return later(cause, "OSV does not answer") }
func noFit(cause error) error {
	return refuse(cause, "what it needs does not fit together, or is too new")
}
func noWheel(cause error) error { return refuse(cause, "no ready-made file for this Python") }
func noName() error             { return refuse(nil, "no package on PyPI has this name") }
