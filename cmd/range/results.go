package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/itayporezky/no-way-out/internal/results"
)

// Both are in the repository, and 'range results' runs at its top
const (
	resultsDir  = "results"
	resultsPage = "docs/results.md"
)

// publishOne saves the public version of one report.json, or of the test-TIME.json of a run.
func publishOne(path string, data []byte) (string, error) {
	if strings.HasPrefix(filepath.Base(path), "test-") {
		together, err := results.FromSummary(data)
		if err != nil {
			return "", fmt.Errorf("%s: %w", path, err)
		}
		return results.Save(resultsDir, together)
	}
	run, err := results.FromReport(data)
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return results.Save(resultsDir, run)
}

// publish saves what may be public of each report, prints the paths of the new files, and
// writes the table again. It needs no AWS login. With check, it changes nothing and fails
// if the table does not fit the saved results.
func publish(reports []string, check bool) error {
	for _, path := range reports {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		saved, err := publishOne(path, data)
		if err != nil {
			return err
		}
		fmt.Println(saved)
	}

	all, err := results.Load(resultsDir)
	if err != nil {
		return err
	}
	page := results.Page(all)
	if !check {
		return os.WriteFile(resultsPage, []byte(page), 0o644)
	}
	saved, err := os.ReadFile(resultsPage)
	if err != nil {
		return err
	}
	if string(saved) != page {
		return errors.New(resultsPage + " is out of date. Run 'just build', then 'bin/range results'")
	}
	return nil
}
