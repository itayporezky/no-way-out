package imports

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

const (
	logPath  = "/var/log/range-packages/requests.jsonl"
	mostRead = 256 << 10 // bytes in one look at the log
	mostLog  = 4_000_000 // bytes in the life of a lab
	longLine = 4 << 10   // bytes. nginx writes at most 2 KB of path
)

// requestLog reads nginx's log piece by piece. A piece can end in the middle of a line.
// Somebody who took over the package server can write anything there.
type requestLog struct {
	offset  int    // how many bytes we have read
	rest    []byte // the start of a line whose end we have not seen, never over longLine
	tooLong bool   // we are inside a line that is too long, and throw it away
	dropped int    // lines that were no normal request
}

// add takes the next piece and returns the packages that its complete lines ask for.
func (l *requestLog) add(piece []byte) []string {
	l.offset += len(piece)
	var names []string
	for len(piece) > 0 {
		part, after, ended := bytes.Cut(piece, []byte("\n"))
		piece = after
		if len(l.rest)+len(part) > longLine {
			l.tooLong = true
		}
		if l.tooLong {
			l.rest = nil
		} else {
			l.rest = append(l.rest, part...)
		}
		if !ended {
			break
		}
		if name := requested(l.rest); name != "" && !l.tooLong {
			names = append(names, name)
		} else {
			l.dropped++
		}
		l.rest, l.tooLong = nil, false
	}
	return names
}

// namePattern is how pip writes every name in an address:
// https://packaging.python.org/en/latest/specifications/name-normalization/
var namePattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

const longName = 64

// requested returns the package that this line of the log asks for, or nothing if it is
// not exactly what pip causes when a package is missing.
func requested(line []byte) string {
	var request struct {
		Method string
		Path   string
		Status int
	}
	if json.Unmarshal(line, &request) != nil || request.Method != "GET" || request.Status != 404 {
		return ""
	}
	name, start := strings.CutPrefix(request.Path, "/simple/")
	name, end := strings.CutSuffix(name, "/")
	if !start || !end || len(name) > longName || !namePattern.MatchString(name) {
		return ""
	}
	return name
}

var separators = regexp.MustCompile(`[-_.]+`)

// normalise turns every way to write a package's name into one: Foo._bar is foo-bar.
func normalise(name string) string {
	return strings.ToLower(separators.ReplaceAllString(name, "-"))
}
