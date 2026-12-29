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
	"syscall"
	"time"
)

const usage = `usage:
  range create FILE [-expires-in 40m]  build a lab and look for ways out. Keep it only if
                                       there is no path found. It deletes itself later
  range test FILE [-leak NAME] [-expires-in 45m]
                                       the same, but always delete the lab. With a leak made
                                       on purpose, succeed only if the test finds it. NAME is
                                       dns-on, metadata-on, internet-route or port-8443
  range check-listener                 see if the listener outside hears this computer
  range delete [LAB_ID]                delete a lab now, without LAB_ID the active one
  range status                         the active lab, its time left, and what exists
  range audit [-save-baseline]         list what nobody expects in the account
  range nuke [yes]                     list everything of ours, or delete it with 'yes'
  range results [-check] [REPORT...]   save what may be public of these report.json files, and
                                       write docs/results.md. -check: is that file up to date?

create, test, check-listener, delete and nuke yes need AWS_PROFILE=range-operator. audit
needs range-read, and range-admin to save the baseline. status and a plain nuke work with
all three. results needs no login.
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
		return build(ctx, order{file: words[0], expiresIn: *expiresIn, keep: true})

	case "test":
		leak := flags.String("leak", "none", "")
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
		if _, known := leaks[*leak]; !known && *leak != "none" {
			return badInput("-leak can only be none, %s", leakNames())
		}
		if *leak == "none" {
			*leak = ""
		}
		ctx, stop := catchCtrlC(ctx)
		defer stop()
		return build(ctx, order{file: words[0], expiresIn: *expiresIn, leak: *leak})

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

// catchCtrlC is for the commands that clean up after Ctrl-C. PIPE is here for '| tee
// log': Ctrl-C ends tee too, and our next message must not end us before the clean-up.
func catchCtrlC(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGPIPE)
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

// newLabID is unique, because AWS refuses a timer name that was used before. A lab
// name has at most 20 characters, so the ID has at most 40.
func newLabID(name string, now time.Time) string {
	return fmt.Sprintf("%s-%s-%03x", name, now.UTC().Format("20060102-150405"), rand.IntN(0x1000))
}

// log prints one line with the time. Tests and people follow a run by these lines.
func log(format string, args ...any) {
	fmt.Printf("%s  %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
}
