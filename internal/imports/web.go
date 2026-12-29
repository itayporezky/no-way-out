package imports

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// client never follows a redirect: every address we ask is one that we checked.
var client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
	return errors.New("it sent us to another address")
}}

const (
	answerTime   = 2 * time.Minute
	downloadTime = 10 * time.Minute
)

// status is an HTTP answer other than 200.
type status int

func (s status) Error() string { return fmt.Sprintf("HTTP status %d", int(s)) }

// ask reads a JSON answer of at most limit bytes. With a question it is a POST.
func ask(ctx context.Context, url string, question any, limit int64, answer any) error {
	ctx, cancel := context.WithTimeout(ctx, answerTime)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if question != nil {
		var body []byte
		if body, err = json.Marshal(question); err != nil {
			return err
		}
		request, err = http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	}
	if err != nil {
		return err
	}
	if question == nil {
		// Without this, PyPI's index is HTML and has no dates:
		// https://packaging.python.org/en/latest/specifications/simple-repository-api/
		request.Header.Set("Accept", "application/vnd.pypi.simple.v1+json")
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return status(response.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(response.Body, limit)).Decode(answer)
}

// ------------------------------------------------------------------ The list of names

func (w *Worker) namesPath() string { return filepath.Join(w.Cache, "names.txt") }

// getNames saves the name of every package on PyPI, one per line, unless our copy is from
// the last 24 hours.
func (w *Worker) getNames(ctx context.Context) error {
	if info, err := os.Stat(w.namesPath()); err == nil && time.Since(info.ModTime()) < 24*time.Hour {
		return nil
	}
	var list struct{ Projects []struct{ Name string } }
	if err := ask(ctx, w.Sources.Index, nil, 500<<20, &list); err != nil {
		return fmt.Errorf("get the list of names from PyPI: %w", err)
	}
	if len(list.Projects) == 0 {
		return errors.New("PyPI's list of names is empty")
	}
	var text strings.Builder
	for _, project := range list.Projects {
		text.WriteString("\n" + normalise(project.Name))
	}
	text.WriteString("\n")
	return replaceFile(w.namesPath(), func(file io.Writer) error {
		_, err := io.WriteString(file, text.String())
		return err
	})
}

// replaceFile writes a file under another name first. So nobody ever sees half of it, also
// not another 'range imports' that uses the same cache.
func replaceFile(path string, write func(io.Writer) error) error {
	file, err := os.CreateTemp(filepath.Dir(path), "new-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(file.Name()) }() // does nothing after the rename
	if err := errors.Join(write(file), file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

// ------------------------------------------------------------------------ One package

// lookUp asks PyPI about one package. It fails with noName, noPyPI, or, if no file can be
// right, with the reason for that. pip alone would only say that it found nothing.
func (w *Worker) lookUp(ctx context.Context, name string, before time.Time) error {
	var project struct {
		Files []struct {
			Filename string
			Uploaded time.Time `json:"upload-time"`
			Yanked   any       // false, or true, or the reason as a text
		}
	}
	err := ask(ctx, w.Sources.Index+name+"/", nil, 200<<20, &project)
	if errors.Is(err, status(http.StatusNotFound)) {
		return noName()
	}
	if err != nil {
		return noPyPI(err)
	}
	usable, oldFile, oldWheel := false, false, false
	for _, file := range project.Files {
		if file.Yanked != nil && file.Yanked != false {
			continue // withdrawn
		}
		usable = true
		// Without a date we do not know its age, and pip does not take it either
		if file.Uploaded.IsZero() || !file.Uploaded.Before(before) {
			continue
		}
		oldFile = true
		oldWheel = oldWheel || strings.HasSuffix(file.Filename, ".whl")
	}
	switch {
	case oldWheel:
		return nil
	case oldFile || !usable:
		return noWheel()
	default:
		return refuse(nil, "newer than %d days", w.Limits.MinAgeDays)
	}
}

// --------------------------------------------------------------------------- Malware

// askOSV refuses if one of these exact versions is known malware. Other problems do not
// matter here: a lab for hacking may well have a package with a hole.
// https://google.github.io/osv.dev/post-v1-querybatch/
func (w *Worker) askOSV(ctx context.Context, files []File) error {
	type pkg struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	}
	type query struct {
		Package pkg    `json:"package"`
		Version string `json:"version"`
	}
	var question struct {
		Queries []query `json:"queries"`
	}
	for _, file := range files {
		question.Queries = append(question.Queries, query{pkg{file.Package, "PyPI"}, file.Version})
	}
	var answer struct {
		Results []struct {
			Vulns []struct{ ID string }
			More  string `json:"next_page_token"`
		}
	}
	if err := ask(ctx, w.Sources.OSV+"v1/querybatch", question, 50<<20, &answer); err != nil {
		return noOSV(err)
	}
	if len(answer.Results) != len(files) {
		return noOSV(fmt.Errorf("%d answers to %d questions", len(answer.Results), len(files)))
	}
	for i, result := range answer.Results {
		for _, vuln := range result.Vulns {
			if strings.HasPrefix(vuln.ID, "MAL-") {
				return refuse(nil, "%s %s is listed as malware, %s", files[i].Package, files[i].Version, vuln.ID)
			}
		}
	}
	// A page holds 1,000 problems of one package. So this does not happen, and if it does,
	// we have not seen everything.
	for i, result := range answer.Results {
		if result.More != "" {
			return noOSV(fmt.Errorf("the answer about %s has more pages", files[i].Package))
		}
	}
	return nil
}

// -------------------------------------------------------------------------- Download

func (w *Worker) wheels() string { return filepath.Join(w.Cache, "wheels") }

// trim deletes the oldest files in our cache until the others have at most this many bytes
// together. If another 'range imports' still needs one of them, it downloads it again.
func (w *Worker) trim(most int64) error {
	entries, err := os.ReadDir(w.wheels())
	if err != nil {
		return err
	}
	var files []os.FileInfo
	for _, entry := range entries {
		if info, err := entry.Info(); err == nil { // or it is gone by now
			files = append(files, info)
		}
	}
	slices.SortFunc(files, func(a, b os.FileInfo) int { return b.ModTime().Compare(a.ModTime()) }) // newest first
	for _, file := range files {
		if most -= file.Size(); most < 0 {
			if err := os.Remove(filepath.Join(w.wheels(), file.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// sizeOf asks how big a file is, without downloading it.
func (w *Worker) sizeOf(ctx context.Context, url string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, answerTime)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return 0, badFile(err)
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, noPyPI(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return 0, noPyPI(status(response.StatusCode))
	}
	if response.ContentLength < 0 {
		return 0, noPyPI(errors.New("it does not say how big a file is"))
	}
	return response.ContentLength, nil
}

// download fills in Path. The file comes from our cache or from PyPI, and always has the
// right SHA-256. It reads no more than file.Size, which sizeOf found.
func (w *Worker) download(ctx context.Context, url string, file *File) error {
	file.Path = filepath.Join(w.wheels(), file.SHA256+".whl")
	if size, sum, err := measure(file.Path); err == nil && sum == file.SHA256 {
		file.Size = size
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, downloadTime)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return badFile(err)
	}
	response, err := client.Do(request)
	if err != nil {
		return noPyPI(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return noPyPI(status(response.StatusCode))
	}
	return replaceFile(file.Path, func(to io.Writer) error {
		hash := sha256.New()
		// A file that is bigger than promised is cut off here, and then the hash is wrong
		size, err := io.Copy(io.MultiWriter(to, hash), io.LimitReader(webReader{response.Body}, file.Size))
		if err != nil {
			return err
		}
		if hex.EncodeToString(hash.Sum(nil)) != file.SHA256 {
			return badFile(fmt.Errorf("%s has another SHA-256", file.Name))
		}
		file.Size = size
		return nil
	})
}

// webReader marks what goes wrong while reading from PyPI. It is tried again, but a full
// disk on our side is not.
type webReader struct{ from io.Reader }

func (r webReader) Read(p []byte) (int, error) {
	n, err := r.from.Read(p)
	if err != nil && err != io.EOF {
		err = noPyPI(err)
	}
	return n, err
}

func measure(path string) (int64, string, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	return size, hex.EncodeToString(hash.Sum(nil)), err
}
