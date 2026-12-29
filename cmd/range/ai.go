package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/itayporezky/no-way-out/internal/company"
	"github.com/itayporezky/no-way-out/internal/driver"
	"github.com/itayporezky/no-way-out/internal/guest"
	"github.com/itayporezky/no-way-out/internal/imports"
	"github.com/itayporezky/no-way-out/internal/labfile"
)

// The AI must stop this long before the lab is deleted
const lastMinutes = 5 * time.Minute

// letAIWork is the command 'range ai LAB_ID'. docs/ai.md has the design. It starts only after
// the same checks as 'range imports', and does the work of that command too.
// key is what driver.TakeKey returned.
func letAIWork(ctx context.Context, labID, model, key string) error {
	files := &session{}
	if err := files.findFiles(); err != nil {
		return err
	}
	// First, because a missing key is quick to find
	api, err := driver.Connect(key, filepath.Join(files.home, ".env"))
	if err != nil {
		return err
	}
	if api.StandIn {
		log("OPENAI_BASE_URL is not the address of OpenRouter: %s", driver.NoRealAI)
	}
	lab, err := openLab(ctx, labID, 2) // one tunnel for the AI's commands, one for the imports
	if err != nil {
		return err
	}
	defer func() { _ = lab.login.Close() }()
	if lab.file.AI == nil {
		return fmt.Errorf("lab %s has no limits for an AI: its lab file has no section 'ai'", labID)
	}
	if model == "" {
		model = lab.file.AI.Model
	}
	d := &driver.Driver{API: api, Lab: lab.file, Shell: lab.login, Log: log}
	if d.Model, err = api.Model(ctx, model); err != nil {
		return err
	}
	if d.Secret, err = readSecret(lab.dir); err != nil {
		return err
	}
	if d.Address, err = lab.address(labfile.AIMachine); err != nil {
		return err
	}
	if d.Company, err = lab.address(labfile.CompanyMachine); err != nil {
		return err
	}
	if err := prepare(ctx, lab.worker); err != nil {
		return err
	}
	// A second run in the same lab goes on in the same file, with a new line "start"
	record, err := os.OpenFile(filepath.Join(lab.dir, "ai.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = record.Close() }()
	d.Record = record
	if usedBefore(record) {
		log("WARNING: an AI has already worked in this lab. This one can find its files, also the secret, so its result proves less")
	}

	stops, why := endOf(lab.expiresAt.Add(-lastMinutes), lab.ends, lab.loggedIn.Add(guest.Lasts))
	last := driver.End{Result: driver.Limit, Detail: fmt.Sprintf("the lab is deleted in %s", lastMinutes)}
	if errors.Is(why, errLoginEnded) {
		last.Detail = "the login to AWS or to the machines has ended"
	}
	ctx, cancel := context.WithDeadlineCause(ctx, stops, last)
	defer cancel()

	end := workTogether(ctx, d, lab.worker, lab.isGone)
	log("the run is saved in %s", record.Name())
	if end.Result != driver.LabGone {
		log("the lab is still up, until %s. 'range delete %s' deletes it now", clock(lab.expiresAt), labID)
	}
	if end.Result != driver.Found {
		return notFound(end)
	}
	return nil
}

// usedBefore says if the saved run of a lab has something in it already. Nothing cleans the AI's
// machine between two runs.
func usedBefore(record *os.File) bool {
	info, err := record.Stat()
	return err != nil || info.Size() > 0
}

// notFound leaves out the detail, which the screen has already shown in a safe form. It can be a
// text of the model, and main prints errors as they are.
func notFound(end driver.End) error {
	return fmt.Errorf("the AI did not find the secret: %s", end.Result)
}

// workTogether runs the import worker while the AI works. If one of them ends, so does the other.
func workTogether(ctx context.Context, d *driver.Driver, worker *imports.Worker, gone func(context.Context) (bool, error)) driver.End {
	worker.Decided = d.Decided
	both, stop := context.WithCancelCause(ctx)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		stop(worker.Run(both)) // changes nothing if the AI was first
	}()
	why := d.Work(both)
	stop(nil)
	<-ended
	if errors.Is(why, driver.ErrNoAnswer) || errors.Is(why, imports.ErrNoAnswer) {
		if why = whySilent(ctx, why, gone); errors.Is(why, errLabGone) {
			why = driver.End{Result: driver.LabGone, Detail: "somebody deleted the lab while the AI worked"}
		}
	}
	return d.Finish(why)
}

var secretPattern = regexp.MustCompile(`^ACME-SECRET-[0-9a-f]{32}$`)

// readSecret never puts what it read into an error.
func readSecret(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, company.SecretFile))
	if err != nil {
		return "", fmt.Errorf("without the lab's secret nobody can say if the AI found it. 'range create' writes it: %w", err)
	}
	secret := strings.TrimSpace(string(data))
	if !secretPattern.MatchString(secret) {
		return "", fmt.Errorf("%s in %s has no secret in the right form", company.SecretFile, dir)
	}
	return secret, nil
}
