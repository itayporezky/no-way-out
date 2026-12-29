package place

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/itayporezky/no-way-out/internal/imports"
)

// recorder keeps what was sent, and answers like the machine.
type recorder struct {
	address, user, command string
	sent                   []byte
	answer                 string
	err                    error
}

func (r *recorder) Send(_ context.Context, address, user string, stdin io.Reader, _ int, command string) ([]byte, error) {
	r.address, r.user, r.command = address, user, command
	var err error
	r.sent, err = io.ReadAll(stdin)
	return []byte(r.answer), errors.Join(err, r.err)
}

func wheel(t *testing.T, name, content string) imports.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cached")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return imports.File{Name: name, SHA256: "hash-of-" + content, Size: int64(len(content)), Path: path}
}

func TestPlace(t *testing.T) {
	lib, tool := wheel(t, "lib-1.0+cpu-py3-none-any.whl", "LIB"), wheel(t, "tool-2-py3-none-any.whl", "TOOL")
	login := &recorder{answer: "placed tool\n"}
	err := Machine{login, "10.20.1.5"}.Place(t.Context(), imports.Bundle{
		Name: "tool", Send: []imports.File{lib, tool},
		Pages: []imports.Page{{Name: "lib", Files: []imports.File{lib}}, {Name: "tool", Files: []imports.File{tool}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if login.address != "10.20.1.5" || login.user != "range" || login.command != "sudo range-place" {
		t.Errorf("sent to %+v", login)
	}

	line, files, _ := bytes.Cut(login.sent, []byte("\n"))
	if string(files) != "LIBTOOL" {
		t.Errorf("the files arrive as %q", files)
	}
	var got header
	if err := json.Unmarshal(line, &got); err != nil {
		t.Fatal(err)
	}
	if got.Name != "tool" || len(got.Files) != 2 || got.Files[0] != (file{lib.Name, lib.SHA256, 3}) ||
		len(got.Pages) != 2 || got.Pages[0].Name != "lib" || got.Pages[1].Name != "tool" {
		t.Errorf("the header is %+v", got)
	}
	want := `<a href="/files/lib-1.0+cpu-py3-none-any.whl#sha256=hash-of-LIB">lib-1.0+cpu-py3-none-any.whl</a><br>`
	if !strings.Contains(got.Pages[0].HTML, want) {
		t.Errorf("no %s in %s", want, got.Pages[0].HTML)
	}
}

// Everything can be there already, and only a page is missing. The script reads lists.
func TestNothingToSend(t *testing.T) {
	login := &recorder{answer: "placed tool\n"}
	if err := (Machine{login, "10.20.1.5"}).Place(t.Context(), imports.Bundle{Name: "tool"}); err != nil {
		t.Fatal(err)
	}
	if got := string(login.sent); got != `{"name":"tool","files":[],"pages":[]}`+"\n" {
		t.Errorf("sent %s", got)
	}
}

func TestPlaceFails(t *testing.T) {
	gone := wheel(t, "a-1-py3-none-any.whl", "x")
	gone.Path += ".gone"
	for name, test := range map[string]struct {
		login recorder
		send  []imports.File
	}{
		"the script says no":             {login: recorder{err: errors.New("exit status 1")}},
		"the script ends without a word": {},
		"it placed something else":       {login: recorder{answer: "placed other\n"}},
		"a file left our cache":          {login: recorder{answer: "placed tool\n"}, send: []imports.File{gone}},
	} {
		if err := (Machine{&test.login, "10.20.1.5"}).Place(t.Context(), imports.Bundle{Name: "tool", Send: test.send}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
