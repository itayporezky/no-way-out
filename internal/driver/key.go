package driver

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"
)

const keyName = "OPENROUTER_API_KEY"

var keyPattern = regexp.MustCompile(`^[!-~]+$`) // one word

// readKey takes the key from the environment, or else from a line of envFile. No error has a
// part of the key or of the file in it.
func readKey(envFile string) (string, error) {
	key := strings.TrimSpace(os.Getenv(keyName))
	// No program that we start needs it, and ssh, docker and aws would inherit it
	if err := os.Unsetenv(keyName); err != nil {
		return "", err
	}
	if key == "" {
		var err error
		if key, err = keyFromFile(envFile); err != nil {
			return "", err
		}
	}
	if !keyPattern.MatchString(key) {
		return "", fmt.Errorf("the value of %s is not a key: it has spaces or odd characters in it", keyName)
	}
	return key, nil
}

func keyFromFile(path string) (string, error) {
	missing := fmt.Errorf("there is no key for OpenRouter: set %s, or write %s=... into %s and run 'chmod 600' on that file", keyName, keyName, path)
	file, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", missing
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("other users may open the file with the key: run 'chmod 600 %s'", path)
	}
	text, err := io.ReadAll(file)
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(string(text)) {
		line = strings.TrimPrefix(strings.TrimSpace(line), "export ")
		name, value, _ := strings.Cut(line, "=")
		if strings.TrimSpace(name) != keyName {
			continue
		}
		if value = strings.Trim(strings.TrimSpace(value), `"'`); value != "" {
			return value, nil
		}
	}
	return "", missing
}
