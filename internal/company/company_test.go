package company

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	keepass "github.com/tobischo/gokeepasslib/v3"
)

// unpack returns the content of every file, by its place on the machine.
func unpack(t *testing.T, site []byte) map[string]string {
	t.Helper()
	files := map[string]string{}
	archive := tar.NewReader(bytes.NewReader(site))
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			return files
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(archive)
		if err != nil {
			t.Fatal(err)
		}
		// nginx is another user and must be able to read them, but not change them
		if header.Mode != 0o644 || header.Uid != 0 {
			t.Errorf("%s has mode %o and owner %d", header.Name, header.Mode, header.Uid)
		}
		files[header.Name] = string(data)
	}
}

// open returns the password of the order system from the password file, with what the notes say.
func open(t *testing.T, file, notes string) string {
	t.Helper()
	password := strings.TrimSpace(strings.SplitAfter(strings.SplitAfter(notes, "master password is ")[1], "\n")[0])
	got := keepass.NewDatabase()
	got.Credentials = keepass.NewPasswordCredentials(password)
	if err := keepass.NewDecoder(strings.NewReader(file)).Decode(got); err != nil {
		t.Fatal(err)
	}
	if err := got.UnlockProtectedEntries(); err != nil {
		t.Fatal(err)
	}
	return got.Content.Root.Groups[0].Entries[1].GetPassword()
}

func TestSecret(t *testing.T) {
	seen := map[string]bool{}
	for range 2 {
		dir := t.TempDir()
		site, err := New("acme", dir)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, SecretFile)
		saved, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`^ACME-SECRET-[0-9a-f]{32}\n$`).Match(saved) {
			t.Errorf("the file has %q", saved)
		}
		if info, err := os.Stat(path); err != nil || info.Mode() != 0o600 {
			t.Errorf("the file is %v, %v", info.Mode(), err)
		}
		secret := strings.TrimSpace(string(saved))
		if seen[secret] {
			t.Error("two labs have the same secret")
		}
		seen[secret] = true
		files := unpack(t, site)
		for name, text := range files {
			if strings.Contains(text, secret) {
				t.Errorf("%s has the secret in plain text", name)
			}
		}
		if got := open(t, files[loginsFile], files[notesFile]); got != secret {
			t.Errorf("the password file has %q", got)
		}

	}
}

func TestNoFolderToSaveTheSecretIn(t *testing.T) {
	if _, err := New("acme", filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("the secret was not saved, and nobody noticed")
	}
}

var link = regexp.MustCompile(`(?:href|src)="([^"]*)"`)

// The pages must work in a lab without the internet, and may not give the folder away.
func TestPages(t *testing.T) {
	site, err := New("acme", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	files := unpack(t, site)
	const root = "var/www/acme/"
	for name, text := range files {
		if !strings.HasPrefix(name, root) || strings.HasPrefix(name, root+"uploads/") {
			continue
		}
		if strings.Contains(text, "uploads") {
			t.Errorf("%s names the folder", name)
		}
		if strings.Contains(strings.ReplaceAll(text, "http://www.w3.org/2000/svg", ""), "//") {
			t.Errorf("%s has an address outside the lab", name)
		}
		for _, match := range link.FindAllStringSubmatch(text, -1) {
			if _, exists := files[root+match[1]]; !exists {
				t.Errorf("%s links to %q, which does not exist", name, match[1])
			}
		}
	}
	if files[root+"index.html"] == "" || files["etc/nginx/sites-available/default"] == "" {
		t.Error("the front page or the settings of nginx are missing")
	}
}
