// Command range builds a sealed lab on AWS from one YAML file, looks for ways out of it,
// and deletes it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/itayporezky/no-way-out/internal/driver"
	"github.com/itayporezky/no-way-out/internal/lock"
)

const usage = `usage:
  range create FILE [-expires-in 40m]  build a lab and look for ways out. Keep it only if
                                       there is no path found. It deletes itself later
  range test FILE [-leak LIST] [-parallel 9] [-expires-in 45m]
                                       build labs at the same time, test and delete them.
                                       LIST is such as none:5,dns-on:3 and says how many.
                                       none is a normal lab, and the others have a leak made on
                                       purpose, which the test must find: dns-on, metadata-on,
                                       internet-route or port-8443. -parallel is the most labs
                                       at once
  range imports LAB_ID                 bring the Python packages that a lab asks for into it,
                                       after our checks. Runs until Ctrl-C or the lab's end
  range ai LAB_ID [-model NAME]        let an AI look for the company's secret in a lab, and
                                       bring in the packages that it asks for. Costs money, up
                                       to the limit in the lab file. -model takes another model
                                       from https://openrouter.ai/models for this run
  range check-listener                 see if the listener outside hears this computer
  range delete [LAB_ID]                delete a lab now. LAB_ID is needed if there are several
  range status                         all labs, their time left, and what exists
  range audit [-save-baseline]         list what nobody expects in the account
  range nuke [yes]                     list everything of ours, or delete it with 'yes'
  range results [-check] [REPORT...]   save what may be public of these report.json and
                                       test-TIME.json files, and write docs/results.md.
                                       -check: is that file up to date?

create, test, imports, ai, check-listener, delete and nuke yes need AWS_PROFILE=range-operator.
audit needs range-read, and range-admin to save the baseline. status and a plain nuke work
with all three. results needs no login.
`

// inputError is a mistake in what the user typed or in the lab file: exit code 2.
type inputError struct{ error }

func badInput(format string, args ...any) error {
	return inputError{fmt.Errorf(format, args...)}
}

func main() {
	err := run(context.Background(), os.Args[1:])
	var input inputError
	switch {
	case err == nil:
	case errors.As(err, &input):
		fmt.Fprintf(os.Stderr, "range: %v\n", err)
		os.Exit(2)
	default:
		fmt.Fprintf(os.Stderr, "range: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return badInput("no command given\n\n%s", usage)
	}
	name, args := args[0], args[1:]
	// For every command, because all of them start programs
	key, err := driver.TakeKey()
	if err != nil {
		return err
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard) // the error comes back to us, so do not print it twice

	switch name {
	case "create":
		expiresIn := flags.Duration("expires-in", 0, "")
		words, err := parse(flags, args, 1)
		if err != nil {
			return err
		}
		if len(words) == 0 {
			return badInput("create needs a lab file")
		}
		if *expiresIn < 0 {
			return badInput("-expires-in cannot be negative")
		}
		ctx, stop := catchCtrlC(ctx)
		defer stop()
		return build(ctx, order{file: words[0], expiresIn: *expiresIn, keep: true,
			labs: []planned{{leak: "none", number: 1}}, parallel: 1})

	case "test":
		list := flags.String("leak", "none", "")
		parallel := flags.Int("parallel", lock.Slots, "")
		expiresIn := flags.Duration("expires-in", 0, "")
		words, err := parse(flags, args, 1)
		if err != nil {
			return err
		}
		if len(words) == 0 {
			return badInput("test needs a lab file")
		}
		if *expiresIn < 0 {
			return badInput("-expires-in cannot be negative")
		}
		if *parallel < 1 || *parallel > lock.Slots {
			return badInput("-parallel must be from 1 to %d", lock.Slots)
		}
		labs, err := parseLeaks(*list)
		if err != nil {
			return err
		}
		ctx, stop := catchCtrlC(ctx)
		defer stop()
		return build(ctx, order{file: words[0], expiresIn: *expiresIn, labs: labs, parallel: *parallel})

	case "imports", "ai":
		model := ""
		if name == "ai" {
			flags.StringVar(&model, "model", "", "")
		}
		words, err := parse(flags, args, 1)
		if err != nil {
			return err
		}
		if len(words) == 0 {
			return badInput("%s needs a lab ID", name)
		}
		// It becomes the name of a folder
		if !labIDPattern.MatchString(words[0]) {
			return badInput("%q is not a lab ID", words[0])
		}
		// It deletes its SSH login at the end, also after Ctrl-C
		ctx, stop := catchCtrlC(ctx)
		defer stop()
		if name == "ai" {
			return letAIWork(ctx, words[0], model, key)
		}
		return importPackages(ctx, words[0])

	case "check-listener":
		if _, err := parse(flags, args, 0); err != nil {
			return err
		}
		// It deletes its SSH logins at the end, also after Ctrl-C
		ctx, stop := catchCtrlC(ctx)
		defer stop()
		return checkListener(ctx)

	case "delete":
		words, err := parse(flags, args, 1)
		if err != nil {
			return err
		}
		labID := ""
		if len(words) == 1 {
			labID = words[0]
			// It becomes part of folder names, S3 keys and AWS names
			if !labIDPattern.MatchString(labID) {
				return badInput("%q is not a lab ID", labID)
			}
		}
		return deleteLab(ctx, labID)

	case "status":
		if _, err := parse(flags, args, 0); err != nil {
			return err
		}
		return status(ctx)

	case "audit":
		save := flags.Bool("save-baseline", false, "")
		if _, err := parse(flags, args, 0); err != nil {
			return err
		}
		return runAudit(ctx, *save)

	case "nuke":
		words, err := parse(flags, args, 1)
		if err != nil {
			return err
		}
		if len(words) == 1 && words[0] != "yes" {
			return badInput("nuke takes only 'yes'")
		}
		return nuke(ctx, len(words) == 1)

	case "results":
		check := flags.Bool("check", false, "")
		words, err := parse(flags, args, len(args))
		if err != nil {
			return err
		}
		if *check && len(words) > 0 {
			return badInput("-check takes no reports")
		}
		return publish(words, *check)

	case "help", "-h", "-help", "--help":
		fmt.Print(usage)
		return nil
	}
	return badInput("unknown command %q\n\n%s", name, usage)
}

// catchCtrlC is for the commands that clean up after Ctrl-C.
//
// A broken pipe must not end us, and must not count as Ctrl-C either. With '| tee log',
// Ctrl-C ends tee too, and our next message would then end us before the clean-up. And ssh
// breaks a pipe to us whenever a login fails, as the first ones to a new machine do. So
// somebody has to ask for that signal, but nobody reads it: https://pkg.go.dev/os/signal
func catchCtrlC(ctx context.Context) (context.Context, context.CancelFunc) {
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
}

// parse returns the words that are not flags. Package flag stops at the first of
// them, so this goes on after it: 'create FILE -expires-in 12m' works.
func parse(flags *flag.FlagSet, args []string, most int) ([]string, error) {
	var words []string
	for {
		if err := flags.Parse(args); err != nil {
			return nil, badInput("%w\n\n%s", err, usage)
		}
		if flags.NArg() == 0 {
			break
		}
		words = append(words, flags.Arg(0))
		args = flags.Args()[1:]
	}
	if len(words) > most {
		return nil, badInput("too many arguments: %q", words)
	}
	return words, nil
}

var labIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,39}$`)

// labNumber starts anywhere and then counts, so this process never uses one twice.
var labNumber = func() *atomic.Uint32 {
	number := &atomic.Uint32{}
	number.Store(rand.Uint32())
	return number
}()

// newLabID is unique, because AWS refuses a timer name that was used before, and because two
// labs with the same ID would share one timer. Only three characters fit after the time: a
// lab name has at most 20 characters and an ID at most 40. If they were random each time, 9
// labs in the same second would share one in 1 of 100 runs.
func newLabID(name string, now time.Time) string {
	return fmt.Sprintf("%s-%s-%03x", name, now.UTC().Format("20060102-150405"), labNumber.Add(1)%0x1000)
}

// logger prints one event.
type logger func(format string, args ...any)

// log is for what is not about one lab.
var log = named("")

// named returns a logger that puts the time and a lab's name in front of every line, so
// that ten labs at once stay readable. Tests and people follow a run by these lines.
func named(lab string) logger {
	return func(format string, args ...any) {
		// One write for everything, so another lab's lines cannot land in the middle
		fmt.Print(lines(time.Now(), lab, fmt.Sprintf(format, args...)))
	}
}

func lines(now time.Time, lab, text string) string {
	start := now.Format("15:04:05") + "  "
	if lab != "" {
		start += fmt.Sprintf("%-16s  ", lab) // as long as internet-route-1
	}
	return start + strings.ReplaceAll(text, "\n", "\n"+start) + "\n"
}
