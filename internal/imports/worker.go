package imports

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ErrNoAnswer means that the package server could not be reached for some minutes.
// The caller knows how to find out if the lab still exists.
var ErrNoAnswer = errors.New("the package server does not answer")

const (
	lookPause  = 3 * time.Second
	lookTime   = 30 * time.Second // ssh gives up on a connection after 20
	mostSilent = 2 * time.Minute  // so a short break of our network does not matter
	retryPause = 30 * time.Second
	mostCopies = 5 // tries for one package. Each can send max_total_mb again
	bytesPerMB = 1_000_000
	mostCache  = 5_000 * bytesPerMB
)

// Prepare builds the container with pip, gets the list of PyPI's names, and keeps our cache
// small. It is slow only the first time.
func (w *Worker) Prepare(ctx context.Context) error {
	if err := os.MkdirAll(w.wheels(), 0o755); err != nil {
		return err
	}
	if err := w.trim(mostCache); err != nil {
		return err
	}
	if err := buildPip(ctx); err != nil {
		return err
	}
	return w.getNames(ctx)
}

// Run looks for requests until ctx ends, and then returns context.Cause(ctx). Only one
// Worker at a time can run for a lab.
func (w *Worker) Run(ctx context.Context) error {
	r, err := w.start()
	if err != nil {
		return err
	}
	defer r.record.close()

	var silent time.Time // since when it does not answer. Zero if it does
	for {
		err := r.look(ctx)
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		switch {
		case err == nil:
			silent = time.Time{}
			// Only now, because a copy would fail too while nothing answers, and its tries are counted
			if err := r.answer(ctx); err != nil {
				return err
			}
		case silent.IsZero():
			silent = time.Now()
		case time.Since(silent) >= mostSilent:
			return fmt.Errorf("%w: %w", ErrNoAnswer, err)
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(lookPause):
		}
	}
}

// run is what one call of Run knows.
type run struct {
	*Worker
	names   []byte // PyPI's list, with a newline before and after every name
	record  *record
	log     requestLog
	known   map[string]bool // names that this run has seen in the log
	waiting []*pending
}

// pending is a request that has no final answer yet.
type pending struct {
	name  string
	first time.Time // when we saw it
	again time.Time // not before this time
	// checked is set when only the copy is missing. A retry must not ask PyPI again: the
	// package server decides whether a copy fails, and could send signals out that way.
	checked []File
	failed  int // tries that count, see outcome.tries. For the check, and then again for the copy
}

func (w *Worker) start() (*run, error) {
	names, err := os.ReadFile(w.namesPath())
	if err != nil {
		return nil, fmt.Errorf("the list of names, which Prepare gets: %w", err)
	}
	record, err := openRecord(filepath.Join(w.Dir, "imports.jsonl"))
	if err != nil {
		return nil, err
	}
	return &run{Worker: w, names: names, record: record, known: map[string]bool{}}, nil
}

// look reads what is new in the log. After mostLog bytes it reads nothing more, but it still
// logs in, so we notice when the lab is gone.
func (r *run) look(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, lookTime)
	defer cancel()
	size := min(mostRead, mostLog-r.log.offset)
	command := fmt.Sprintf("tail -c +%d %s | head -c %d", r.log.offset+1, logPath, size)
	piece, err := r.Shell.Run(ctx, r.Address, "range", nil, size, command)
	if err != nil {
		return err
	}
	if len(piece) > size {
		return errors.New("the package server sent more than we asked for")
	}
	before := r.log.dropped
	for _, name := range r.log.add(piece) {
		if r.known[name] {
			continue
		}
		r.known[name] = true
		if last, ok := r.record.last[name]; !ok || last.Result == Later {
			r.waiting = append(r.waiting, &pending{name: name, first: time.Now()})
		}
	}
	if dropped := r.log.dropped - before; dropped == 1 {
		r.Log("dropped 1 line of the log that is no normal request")
	} else if dropped > 1 {
		r.Log("dropped %d lines of the log that are no normal requests", dropped)
	}
	if len(piece) > 0 && r.log.offset == mostLog {
		r.Log("the request log is over %d MB, so no more of it is read", mostLog/bytesPerMB)
	}
	return nil
}

// answer decides about every request whose time has come.
func (r *run) answer(ctx context.Context) error {
	var waiting []*pending
	over := 0
	for _, request := range r.waiting {
		// One line says that the limit of requests is reached. A hostile lab can ask for
		// thousands of names more, and they would hide everything else.
		if _, counted := r.record.last[request.name]; !counted && len(r.record.last) > r.Limits.MaxRequests {
			over++
			continue
		}
		if time.Now().Before(request.again) {
			waiting = append(waiting, request)
			continue
		}
		decision := Decision{Name: request.name, Result: Imported}
		var err error
		decision.Reason, decision.Files, err = r.bringIn(ctx, request)
		var why *outcome
		if err != nil {
			if ctx.Err() != nil { // we stopped it, so this is no decision
				return context.Cause(ctx)
			}
			if !errors.As(err, &why) {
				return err // a problem on our side, such as a full disk
			}
			decision.Result, decision.Reason = why.result, why.reason
			if why.tries > 0 {
				// Not ==, because the failure before this one can have allowed more tries
				if request.failed++; request.failed >= why.tries {
					decision.Result, decision.Reason = Refused, why.final
				}
			}
		}
		if decision.Result == Later {
			request.again = time.Now().Add(retryPause)
			waiting = append(waiting, request)
			if r.record.last[request.name].Reason == decision.Reason {
				continue // still the same, so no new line
			}
		}
		decision.Time = time.Now().UTC().Truncate(time.Second)
		decision.Seconds = int(time.Since(request.first).Seconds())
		if err := r.record.add(decision); err != nil {
			return fmt.Errorf("write down a decision: %w", err)
		}
		if why != nil && why.cause != nil {
			r.Log("%s: %v", request.name, why.cause)
		}
		r.Decided(decision)
	}
	r.waiting = waiting
	if over > 0 {
		r.Log("%d more names over the limit of %d requests", over, r.Limits.MaxRequests)
	}
	return nil
}

// note writes a line that is no decision, before others hear a name or the lab gets files.
// So both count for the limits whatever happens next, also if somebody stops us.
func (r *run) note(name, doing string, files []File) error {
	line := Decision{Time: time.Now().UTC().Truncate(time.Second), Name: name, Result: Later, Reason: "later: " + doing, Files: files}
	if err := r.record.add(line); err != nil {
		return fmt.Errorf("write down that %s is %s: %w", name, doing, err)
	}
	return nil
}

// bringIn takes one request all the way into the lab. It returns the reason and the files
// for the decision, or an *outcome if the package does not get in.
func (r *run) bringIn(ctx context.Context, request *pending) (string, []File, error) {
	if request.checked == nil {
		if err := r.usedUp(request.name); err != nil {
			return "", nil, err
		}
		// Asked for on its own, before another package brought it along
		if files := r.record.of(request.name); len(files) > 0 {
			return "imported: it is already there", files, nil
		}
		files, err := r.check(ctx, request.name)
		if err != nil {
			return "", nil, err
		}
		request.checked, request.failed = files, 0
	}
	files := request.checked
	send := missing(files, r.record.have)
	if len(missing(send, r.record.sent)) > 0 { // or an earlier try has counted them
		if err := r.note(request.name, "being copied", files); err != nil {
			return "", nil, err
		}
	}
	bundle := Bundle{Name: request.name, Send: send}
	for _, file := range files {
		page := Page{Name: file.Package, Files: r.record.of(file.Package)}
		for _, added := range send {
			if added.Package == file.Package {
				page.Files = append(page.Files, added)
			}
		}
		bundle.Pages = append(bundle.Pages, page)
	}
	if err := r.Place(ctx, bundle); err != nil {
		if errors.Is(err, os.ErrNotExist) { // a file is gone from our cache, so get it again
			request.checked, request.failed = nil, 0
			return "", nil, later(err, "the copy did not arrive")
		}
		return "", nil, unsure(err, mostCopies, "the copy did not arrive", fmt.Sprintf("the copy did not arrive %d times", mostCopies))
	}
	asked := files[len(files)-1]
	return fmt.Sprintf("imported: %s %s and %d packages it needs", asked.Package, asked.Version, len(files)-1), files, nil
}

// usedUp refuses every new request as soon as one limit is reached. One that we have already
// counted goes on: maybe its own files are what reached the limit.
func (r *run) usedUp(name string) error {
	if _, counted := r.record.last[name]; counted {
		return nil
	}
	switch {
	case len(r.record.last) >= r.Limits.MaxRequests:
		return refuse(nil, "over the limit of %d requests", r.Limits.MaxRequests)
	case len(r.record.sent) >= r.Limits.MaxPackages:
		return r.tooMany()
	case r.record.size >= r.mostBytes():
		return r.tooBig()
	}
	return nil
}

// fits refuses files that would go over a limit.
func (r *run) fits(files []File) error {
	added, size := missing(files, r.record.sent), r.record.size
	for _, file := range added {
		size += file.Size
	}
	switch {
	case len(r.record.sent)+len(added) > r.Limits.MaxPackages:
		return r.tooMany()
	case size > r.mostBytes():
		return r.tooBig()
	}
	return nil
}

func (r *run) mostBytes() int64 { return int64(r.Limits.MaxTotalMB) * bytesPerMB }
func (r *run) tooMany() error {
	return refuse(nil, "over the limit of %d packages", r.Limits.MaxPackages)
}
func (r *run) tooBig() error { return refuse(nil, "over the limit of %d MB", r.Limits.MaxTotalMB) }

// check does everything that happens outside the lab, and returns the files in our cache,
// each after what it needs.
func (r *run) check(ctx context.Context, name string) ([]File, error) {
	if !bytes.Contains(r.names, []byte("\n"+name+"\n")) {
		return nil, noName() // and it never left this computer
	}
	if _, counted := r.record.last[name]; !counted {
		if err := r.note(name, "being checked", nil); err != nil {
			return nil, err
		}
	}
	before := time.Now().AddDate(0, 0, -r.Limits.MinAgeDays)
	if err := r.lookUp(ctx, name, before); err != nil {
		return nil, err
	}
	report, err := r.resolve(ctx, name, before)
	if err != nil {
		return nil, err
	}
	wheels, err := r.readReport(report, name)
	if err != nil {
		return nil, err
	}
	var files []File
	for _, wheel := range wheels {
		files = append(files, wheel.File)
	}
	// The sizes are not known yet, so this only counts
	if err := r.fits(files); err != nil {
		return nil, err
	}
	if err := r.askOSV(ctx, files); err != nil {
		return nil, err
	}
	// All sizes before the first download: a request that is too big must not fill our disk
	for i, wheel := range wheels {
		if there, ok := find(r.record.have, wheel.SHA256); ok {
			files[i] = there
		} else if files[i].Size, err = r.sizeOf(ctx, wheel.url); err != nil {
			return nil, err
		}
	}
	if err := r.fits(files); err != nil {
		return nil, err
	}
	for i, wheel := range wheels {
		if _, there := find(r.record.have, wheel.SHA256); there {
			continue
		}
		if err := r.download(ctx, wheel.url, &files[i]); err != nil {
			return nil, err
		}
	}
	return files, nil
}
