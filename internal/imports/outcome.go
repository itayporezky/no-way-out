package imports

import "fmt"

// outcome is why a package did not get in. The AI may see the reason, so it is always one
// of the texts in docs/packages.md. The cause is only for us.
type outcome struct {
	result Result
	reason string
	cause  error
	// If this is over 0, "later" becomes a refusal with the final reason after so many tries
	tries int
	final string
}

func (o *outcome) Error() string {
	if o.cause != nil {
		return fmt.Sprintf("%s (%v)", o.reason, o.cause)
	}
	return o.reason
}

func refuse(cause error, format string, args ...any) error {
	return &outcome{result: Refused, reason: "refused: " + fmt.Sprintf(format, args...), cause: cause}
}

func later(cause error, what string) error {
	return &outcome{result: Later, reason: "later: " + what + ", trying again", cause: cause}
}

// unsure is for a failure that can be the network's fault or a real problem. It is tried
// again, but not for ever.
func unsure(cause error, tries int, what, final string) error {
	return &outcome{result: Later, reason: "later: " + what + ", trying again", cause: cause,
		tries: tries, final: "refused: " + final}
}

// The cases that several checks share
func badFile(cause error) error { return refuse(cause, "a file did not pass our checks") }
func noPyPI(cause error) error  { return later(cause, "PyPI does not answer") }
func noOSV(cause error) error   { return later(cause, "OSV does not answer") }
func noWheel() error            { return refuse(nil, noWheelText) }
func noName() error             { return refuse(nil, "no package on PyPI has this name") }

const (
	noFitText   = "what it needs does not fit together, or is too new"
	noWheelText = "no ready-made file for this Python"
)
