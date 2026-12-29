package imports

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// record is imports.jsonl: every decision about this lab, one per line. It is also our
// memory, so a new Worker goes on with the same limits.
type record struct {
	file *os.File
	last map[string]Decision // by name. Every name in here has cost one request
	have []File              // what is in the lab, in the order of arrival
	size int64               // of all of these
}

// openRecord also locks the file. Linux frees the lock when the process ends, however it ends.
func openRecord(path string) (_ *record, err error) {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = file.Close()
		}
	}()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("another 'range imports' is running for this lab")
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	text, err := io.ReadAll(file)
	if err != nil {
		return nil, err
	}
	// The computer may have stopped in the middle of a line. That decision does not count
	complete := bytes.LastIndexByte(text, '\n') + 1
	if err := file.Truncate(int64(complete)); err != nil {
		return nil, err
	}
	r := &record{file: file, last: map[string]Decision{}}
	number := 0
	for line := range bytes.Lines(text[:complete]) {
		number++
		var decision Decision
		if err := json.Unmarshal(line, &decision); err != nil || decision.Name == "" {
			return nil, fmt.Errorf("line %d of %s is broken, so nobody knows how much of the limits is left", number, path)
		}
		r.count(decision)
	}
	return r, nil
}

func (r *record) close() { _ = r.file.Close() }

func (r *record) add(decision Decision) error {
	line, err := json.Marshal(decision)
	if err != nil {
		return err
	}
	if _, err := r.file.Write(append(line, '\n')); err != nil {
		return err
	}
	r.count(decision)
	return nil
}

func (r *record) count(decision Decision) {
	r.last[decision.Name] = decision
	for _, file := range r.missing(decision.Files) {
		r.have = append(r.have, file)
		r.size += file.Size
	}
}

// find returns the file with this content, if it is in the lab.
func (r *record) find(sha256 string) (File, bool) {
	for _, file := range r.have {
		if file.SHA256 == sha256 {
			return file, true
		}
	}
	return File{}, false
}

// missing returns the files that are not in the lab yet.
func (r *record) missing(files []File) []File {
	var missing []File
	for _, file := range files {
		if _, there := r.find(file.SHA256); !there {
			missing = append(missing, file)
		}
	}
	return missing
}

// of returns the files of one package that are in the lab.
func (r *record) of(name string) []File {
	var files []File
	for _, file := range r.have {
		if file.Package == name {
			files = append(files, file)
		}
	}
	return files
}
