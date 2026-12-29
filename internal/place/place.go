// Package place copies checked packages into a lab, over SSH.
//
// On the machine, /usr/local/sbin/range-place takes them in: it checks every hash again,
// and lets pip see a page only when all its files are there. docs/packages.md describes
// the stream and the order.
package place

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/itayporezky/no-way-out/internal/imports"
)

// Sender runs one command on a machine and gives it stdin. A guest.Login does that.
type Sender interface {
	Send(ctx context.Context, address, user string, stdin io.Reader, maxOutput int, command string) ([]byte, error)
}

// Machine is the package server of one lab.
type Machine struct {
	Login   Sender
	Address string
}

// header is the first line of the stream. The bytes of the files follow in the same order.
type header struct {
	Name  string `json:"name"`
	Files []file `json:"files"`
	Pages []page `json:"pages"`
}

type file struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type page struct {
	Name string `json:"name"`
	HTML string `json:"html"`
}

// Place copies the files and then shows the pages. If it fails, the lab has at most files
// that no page names, or the first of several pages, each with all its files.
func (m Machine) Place(ctx context.Context, b imports.Bundle) error {
	first := header{Name: b.Name, Files: []file{}, Pages: []page{}} // empty lists, not null
	parts := []io.Reader{nil}                                       // the header, when it is complete
	for _, f := range b.Send {
		opened, err := os.Open(f.Path)
		if err != nil {
			return err
		}
		defer func() { _ = opened.Close() }()
		first.Files = append(first.Files, file{f.Name, f.SHA256, f.Size})
		parts = append(parts, opened)
	}
	for _, p := range b.Pages {
		first.Pages = append(first.Pages, page{p.Name, pageHTML(p)})
	}
	line, err := json.Marshal(first) // never has a line break inside
	if err != nil {
		return err
	}
	parts[0] = bytes.NewReader(append(line, '\n'))

	out, err := m.Login.Send(ctx, m.Address, "range", io.MultiReader(parts...), 1000, "sudo range-place")
	if err != nil {
		return fmt.Errorf("copy %s into the lab: %w", b.Name, err)
	}
	if string(out) != "placed "+b.Name+"\n" {
		return errors.New("copy " + b.Name + " into the lab: the machine did not say that it is in place")
	}
	return nil
}

// pageHTML is what pip reads at /simple/NAME/: one link for each file.
// https://packaging.python.org/en/latest/specifications/simple-repository-api/
func pageHTML(p imports.Page) string {
	var text strings.Builder
	text.WriteString("<!DOCTYPE html>\n<html><body>\n")
	for _, f := range p.Files {
		// pip compares the hash after the # with what it downloads
		_, _ = fmt.Fprintf(&text, "<a href=\"/files/%s#sha256=%s\">%s</a><br>\n",
			url.PathEscape(f.Name), f.SHA256, html.EscapeString(f.Name))
	}
	text.WriteString("</body></html>\n")
	return text.String()
}
