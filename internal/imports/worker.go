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
	bytesPerMB = 1_000_000
)

// Prepare builds the container with pip and gets the list of PyPI's names. It is slow only
// the first time.
func (w *Worker) Prepare(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Join(w.Cache, "wheels"), 0o755); err != nil {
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
	for _, request := range r.waiting {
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
				if request.failed++; request.failed == why.tries {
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
	return nil
}

// bringIn takes one request all the way into the lab. It returns the reason and the files
// for the decision, or an *outcome if the package does not get in.
func (r *run) bringIn(ctx context.Context, request *pending) (string, []File, error) {
	if err := r.usedUp(request.name); err != nil {
		return "", nil, err
	}
	// Asked for on its own, before another package brought it along
	if files := r.record.of(request.name); len(files) > 0 {
		return "imported: it is already there", files, nil
	}
	if request.checked == nil {
		files, err := r.check(ctx, request.name)
		if err != nil {
			return "", nil, err
		}
		request.checked = files
	}
	files := request.checked
	send := r.record.missing(files)
	// Again, because another package may have come in since the check
	if err := r.fits(send); err != nil {
		return "", nil, err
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
		return "", nil, later(err, "the copy did not arrive")
	}
	asked := files[len(files)-1]
	return fmt.Sprintf("imported: %s %s and %d packages it needs", asked.Package, asked.Version, len(files)-1), files, nil
}

// usedUp refuses everything as soon as one limit is reached.
func (r *run) usedUp(name string) error {
	_, counted := r.record.last[name]
	switch {
	case !counted && len(r.record.last) >= r.Limits.MaxRequests:
		return refuse(nil, "over the limit of %d requests", r.Limits.MaxRequests)
	case len(r.record.have) >= r.Limits.MaxPackages:
		return r.tooMany()
	case r.record.size >= r.mostBytes():
		return r.tooBig()
	}
	return nil
}

// fits refuses files that would go over a limit.
func (r *run) fits(added []File) error {
	size := r.record.size
	for _, file := range added {
		size += file.Size
	}
	switch {
	case len(r.record.have)+len(added) > r.Limits.MaxPackages:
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
	if err := r.fits(r.record.missing(files)); err != nil {
		return nil, err
	}
	if err := r.askOSV(ctx, files); err != nil {
		return nil, err
	}
	left := r.mostBytes() - r.record.size
	for i, wheel := range wheels {
		if there, ok := r.record.find(wheel.SHA256); ok {
			files[i] = there
			continue
		}
		err := r.download(ctx, wheel.url, &files[i], left)
		if errors.Is(err, errTooBig) {
			return nil, r.tooBig()
		}
		if err != nil {
			return nil, err
		}
		left -= files[i].Size
	}
	return files, nil
}
