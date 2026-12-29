// Package imports brings Python packages into a lab that has no way out.
//
// A machine in the lab writes down which packages were asked for. The Worker runs outside,
// reads that, checks and downloads the package, and hands it to Place, which copies it in.
// Everything that comes from the lab is hostile input. docs/packages.md has the design.
package imports

import (
	"context"
	"time"

	"github.com/itayporezky/no-way-out/internal/labfile"
)

// Shell runs one command over SSH on the machine with this private address, and returns
// what it printed. It must fail if the command failed or printed more than maxOutput bytes.
type Shell interface {
	Run(ctx context.Context, address, user string, stdin []byte, maxOutput int, command string) ([]byte, error)
}

// File is one wheel. It passed every check and is in our cache.
type File struct {
	Package string `json:"package"` // normalised name
	Version string `json:"version"`
	Name    string `json:"file"` // such as idna-3.10-py3-none-any.whl
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Path    string `json:"-"` // where it is on this computer
}

// Page is what pip sees at /simple/NAME/.
type Page struct {
	Name  string
	Files []File // every version that the lab has of it, also from earlier imports
}

// Bundle is one import: what to copy into the lab.
type Bundle struct {
	Name  string // the package that was asked for
	Send  []File // files that the lab does not have yet
	Pages []Page // in the order in which they appear: dependencies first, Name last
}

// Result is how a request ended.
type Result string

const (
	Imported Result = "imported"
	Refused  Result = "refused"
	Later    Result = "later" // not let in for now, and the Worker tries again by itself
)

// Decision is one line of runs/LAB_ID/imports.jsonl.
type Decision struct {
	Time    time.Time `json:"time"`
	Name    string    `json:"name"` // the package that was asked for
	Result  Result    `json:"result"`
	Reason  string    `json:"reason"`  // short, and the AI may see it
	Seconds int       `json:"seconds"` // since the Worker saw the request, with all waiting
	// Files is what the request needs, also what was already there. It is in the line for the
	// start of a copy, and in the one that says Imported.
	Files []File `json:"files,omitempty"`
}

// Sources are the services outside that the Worker asks. Only tests use others than Public.
type Sources struct {
	Index string // PyPI's simple index
	Files string // where every file must come from
	OSV   string // the list of known malware
	// Network is Docker's network for the container with pip. On "bridge" it cannot reach
	// what listens on this computer's 127.0.0.1. Tests need "host", for their PyPI there.
	Network string
}

// Public are the real ones.
var Public = Sources{
	Index: "https://pypi.org/simple/",
	Files: "https://files.pythonhosted.org/",
	OSV:   "https://api.osv.dev/",

	Network: "bridge",
}

// Worker looks after the requests of one lab.
type Worker struct {
	Dir     string // runs/LAB_ID, for imports.jsonl
	Cache   string // for the list of names and the wheels, shared by all labs
	Limits  labfile.Imports
	Sources Sources

	Address string // of the package server
	Shell   Shell  // logs in to it
	// Place copies a bundle into the lab. If it fails, pip still sees no half package.
	Place func(context.Context, Bundle) error

	Decided func(Decision) // called for every new decision, after it is written down
	Log     func(format string, args ...any)
}
