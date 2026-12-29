package guest

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

const machine = "10.20.3.7"

var keys = aws.Credentials{AccessKeyID: "test-id", SecretAccessKey: "test-secret", SessionToken: "test-token"}

// install puts a shell script in front of the real program of that name.
func install(t *testing.T, name, script string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
}

// makeCA returns the path of a signing key for tests.
func makeCA(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return path
}

func testLogin(t *testing.T, principal, ca string) *Login {
	t.Helper()
	data, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	l, err := newLogin(t.Context(), principal, NewEndpoint("eice-0123456789abcdef0", MostTunnels), data, environment(keys))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func TestNewLogin(t *testing.T) {
	seen := filepath.Join(t.TempDir(), "seen")
	install(t, "aws", `echo "$@" >`+seen+`; env >>`+seen+`; cat `+makeCA(t))
	t.Setenv("AWS_PROFILE", "somebody-else")

	l, err := NewLogin(t.Context(), "listener-export", NewEndpoint("eice-0123456789abcdef0", 1), keys)
	if err != nil {
		t.Fatal(err)
	}

	call, err := os.ReadFile(seen)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ssm get-parameter --name /no-way-out/ssh-ca", "AWS_ACCESS_KEY_ID=test-id", "AWS_SESSION_TOKEN=test-token"} {
		if !strings.Contains(string(call), want) {
			t.Errorf("aws was not called with %s", want)
		}
	}
	if strings.Contains(string(call), "AWS_PROFILE") {
		t.Error("aws got a profile, which could win over the keys")
	}

	out, err := exec.Command("ssh-keygen", "-L", "-f", l.key()+"-cert.pub").Output()
	if err != nil {
		t.Fatal(err)
	}
	certificate := strings.Fields(string(out))
	after := func(word string, n int) string { return certificate[slices.Index(certificate, word)+n] }
	if got := after("Principals:", 1); got != "listener-export" {
		t.Errorf("the certificate is for %q", got)
	}
	if after("Extensions:", 1) != "(none)" {
		t.Errorf("the certificate has extra rights: %s", out)
	}
	from, err1 := time.ParseInLocation("2006-01-02T15:04:05", after("from", 1), time.Local)
	to, err2 := time.ParseInLocation("2006-01-02T15:04:05", after("to", 1), time.Local)
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}
	if to.Sub(from) >= time.Hour || time.Until(to) < 45*time.Minute {
		t.Errorf("valid from %s to %s", from, to)
	}

	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(l.dir); !os.IsNotExist(err) {
		t.Errorf("the key is still there: %v", err)
	}
}

func TestNewLoginFails(t *testing.T) {
	before, _ := filepath.Glob("/dev/shm/range-login-*")
	for name, script := range map[string]string{
		"no right to read the key": `echo "account 123456789012 is not authorized" >&2; exit 254`,
		"something else is stored": `echo "not a key"`,
	} {
		install(t, "aws", script)
		l, err := NewLogin(t.Context(), "range", NewEndpoint("eice-0123456789abcdef0", 1), keys)
		if err == nil {
			_ = l.Close()
			t.Errorf("%s: no error", name)
		} else if strings.Contains(err.Error(), "123456789012") {
			t.Errorf("%s: the error shows the account ID: %v", name, err)
		}
	}
	if after, _ := filepath.Glob("/dev/shm/range-login-*"); len(after) > len(before) {
		t.Errorf("left behind: %v", after)
	}
}

func TestRun(t *testing.T) {
	l := testLogin(t, "range", makeCA(t))

	install(t, "ssh", `printf '%s|' "$@"; cat`)
	out, err := l.Run(t.Context(), machine, "range", []byte("input"), 10_000, "sudo probe; echo $x")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"|-F|none|",
		"|ProxyCommand=aws ec2-instance-connect open-tunnel --instance-connect-endpoint-id eice-0123456789abcdef0 --private-ip-address %h|",
		"|-l|range|" + machine + "|sudo probe; echo $x|input",
	} {
		if !strings.Contains("|"+string(out), want) {
			t.Errorf("no %s in %s", want, out)
		}
	}

	// Exactly the limit is fine, one byte more is not
	install(t, "ssh", `printf 12345`)
	if out, err := l.Run(t.Context(), machine, "range", nil, 5, "x"); err != nil || string(out) != "12345" {
		t.Errorf("got %q, %v", out, err)
	}
	if out, err := l.Run(t.Context(), machine, "range", nil, 4, "x"); !errors.Is(err, errTooMuch) || out != nil {
		t.Errorf("got %q, %v", out, err)
	}
}

// A copy that broke off on our side must not look like one that arrived.
func TestSend(t *testing.T) {
	l := testLogin(t, "range", makeCA(t))
	install(t, "ssh", `cat`)
	parts := io.MultiReader(strings.NewReader("header\n"), strings.NewReader("file"))
	if out, err := l.Send(t.Context(), machine, "range", parts, 100, "x"); err != nil || string(out) != "header\nfile" {
		t.Errorf("got %q, %v", out, err)
	}
	broken := io.MultiReader(strings.NewReader("header\n"), iotest.ErrReader(errors.New("the disk is gone")))
	if out, err := l.Send(t.Context(), machine, "range", broken, 100, "x"); err == nil || out != nil {
		t.Errorf("got %q, %v", out, err)
	}
	// A machine that says no before it has read everything
	install(t, "ssh", `echo "wrong name" >&2; exit 1`)
	endless := io.LimitReader(zeros{}, 1<<40)
	if _, err := l.Send(t.Context(), machine, "range", endless, 100, "x"); err == nil || !strings.Contains(err.Error(), "wrong name") {
		t.Errorf("got %v", err)
	}
}

// zeros has no end.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// The scripts stand for ssh, which passes on whatever the machine does.
func TestHostileMachine(t *testing.T) {
	l := testLogin(t, "range", makeCA(t))
	for _, test := range []struct{ name, script, want string }{
		{"output without end", `yes`, "printed more than allowed"},
		{"error output without end", `yes >&2`, "deadline exceeded"},
		{"no answer", `sleep 60`, "deadline exceeded"},
		{"no answer, and a tunnel that stays", `sleep 60 & wait`, "deadline exceeded"},
		{"a failed command that printed a report", `echo report; exit 3`, "exit status 3"},
		{"escape codes", `printf '\033[2J\033]0;title\007all is well\r' >&2; exit 1`, `\x1b[2J`},
		{"a long message", `head -c 100000 /dev/zero >&2; exit 1`, `\x00`},
	} {
		t.Run(test.name, func(t *testing.T) {
			install(t, "ssh", test.script)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			start := time.Now()
			out, err := l.Run(ctx, machine, "range", nil, 1000, "x")
			if err == nil || out != nil {
				t.Fatalf("got %q, %v", out, err)
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Errorf("no %q in %q", test.want, err)
			}
			if len(err.Error()) > 1500 || strings.ContainsFunc(err.Error(), func(r rune) bool { return r < ' ' || r > '~' }) {
				t.Errorf("the error is not safe to print: %q", err)
			}
			if took := time.Since(start); took > 4*time.Second {
				t.Errorf("it took %s", took)
			}
		})
	}
}

func TestRunRefusesOddNames(t *testing.T) {
	install(t, "ssh", "exit 0")
	l := &Login{dir: t.TempDir(), through: NewEndpoint("eice-0123456789abcdef0", 1)}
	if _, err := l.Run(t.Context(), machine, "range", nil, 10, "x"); err != nil {
		t.Fatalf("the names below must be the only thing that is wrong: %v", err)
	}
	for _, address := range []string{"", "i-0123456789abcdef0", "lab", "10.20.3.7;id", "-oProxyCommand=id", machine + "\n",
		"192.0.2.1", "fd00::1", "10.20.3.0/24"} {
		if _, err := l.Run(t.Context(), address, "range", nil, 10, "x"); err == nil {
			t.Errorf("address %q was accepted", address)
		}
	}
	for _, user := range []string{"", "-v", "a b"} {
		if _, err := l.Run(t.Context(), machine, user, nil, 10, "x"); err == nil {
			t.Errorf("user %q was accepted", user)
		}
	}
	for _, id := range []string{"", "eice-1;id"} { // empty if nobody knows where the listener is
		l.through = NewEndpoint(id, 1)
		if _, err := l.Run(t.Context(), machine, "range", nil, 10, "x"); err == nil {
			t.Errorf("endpoint %q was accepted", id)
		}
	}
}

// Nine labs share one endpoint, and AWS refuses connection number 21. Whoever is over our
// own limit waits, and gives up when its time is over.
func TestLoginsShareTheTunnels(t *testing.T) {
	const most, machines = 3, 12
	dir := t.TempDir()
	// Each "ssh" leaves a file while it runs, and prints how many there are
	install(t, "ssh", `touch `+dir+`/$$; ls `+dir+` | wc -l; sleep 0.1; rm `+dir+`/$$`)
	hub := NewEndpoint("eice-0123456789abcdef0", most)
	labs := []*Login{{dir: t.TempDir(), through: hub}, {dir: t.TempDir(), through: hub}}

	var wait sync.WaitGroup
	for i := range machines {
		wait.Go(func() {
			out, err := labs[i%2].Run(t.Context(), machine, "range", nil, 10, "x")
			if open, _ := strconv.Atoi(strings.TrimSpace(string(out))); err != nil || open < 1 || open > most {
				t.Errorf("%d connections are open: %v", open, err)
			}
		})
	}
	wait.Wait()

	for range most {
		hub.open <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err := labs[0].Run(ctx, machine, "range", nil, 10, "x")
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "free tunnel") {
		t.Errorf("got %v", err)
	}
}

// An account ID must not show up because only its first digits were cut away.
func TestTailHidesAccountIDs(t *testing.T) {
	for padding := range 450 {
		messages := &tail{}
		_, _ = messages.Write([]byte("arn:aws:sts::123456789012:assumed-role" + strings.Repeat("x", padding)))
		if got := messages.String(); strings.Contains(got, "9012") || len(got) > maxTail+2 {
			t.Fatalf("with %d more characters: %s", padding, got)
		}
	}
}
