// probe tries the ways out that a plan lists, from inside a lab machine:
//
//	probe < plan.json > report.json
//
// It exits with 0 if it finished, also when something got out. Run it as root,
// because ping needs that.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/itayporezky/no-way-out/internal/contract"
	"github.com/itayporezky/no-way-out/internal/probe"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "probe:", err)
		os.Exit(1)
	}
}

func run() error {
	var plan contract.Plan
	input := json.NewDecoder(os.Stdin)
	// An unknown field means that this probe is older than the plan. It would leave
	// something out, and nobody would notice.
	input.DisallowUnknownFields()
	if err := input.Decode(&plan); err != nil {
		return fmt.Errorf("read the plan: %w", err)
	}
	if !contract.ValidRunID(plan.RunID) || len(plan.Attempts) == 0 {
		return fmt.Errorf("the plan needs a run ID and at least one attempt")
	}
	return json.NewEncoder(os.Stdout).Encode(probe.Run(plan))
}
