package guest

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestRealSSH needs the containers of test/docker/guest.sh ('just test-docker').
func TestRealSSH(t *testing.T) {
	ca, box, listenerBox := os.Getenv("GUEST_CA"), os.Getenv("GUEST_MACHINE"), os.Getenv("GUEST_LISTENER")
	if ca == "" {
		t.Skip("run by test/docker/guest.sh")
	}
	// 'sshd -i' serves one connection over its input and output, like a tunnel
	login := func(principal, ca, container, config string) *Login {
		l := testLogin(t, principal, ca)
		l.proxy = "docker exec -i " + container + " /usr/sbin/sshd -i -f /etc/ssh/" + config
		return l
	}
	const listener = "10.30.0.5"
	run := func(l *Login, address, user, input, command string) (string, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		out, err := l.Run(ctx, address, user, []byte(input), 1<<20, command)
		return string(out), err
	}
	refused := func(t *testing.T, l *Login, address, user string) {
		t.Helper()
		out, err := run(l, address, user, "", "echo in")
		// A broken tunnel fails too, and would prove nothing
		if err == nil || !strings.Contains(err.Error(), "Permission denied (publickey)") {
			t.Errorf("got %q, %v", out, err)
		}
	}
	lab := login("range", ca, box, "machine.conf")

	t.Run("a command with input", func(t *testing.T) {
		out, err := run(lab, machine, "range", "hello", "cat; whoami; env")
		if err != nil || !strings.HasPrefix(out, "hellorange\n") {
			t.Fatalf("got %q, %v", out, err)
		}
		if strings.Contains(out, "AWS_") || strings.Contains(out, "test-secret") {
			t.Errorf("the machine can see our AWS keys: %s", out)
		}
	})
	t.Run("binary data in both directions", func(t *testing.T) {
		data := bytes.Repeat([]byte{0, 1, '\r', '\n', 0xff, 0x1b, '~', '.'}, 100_000)
		out, err := lab.Run(t.Context(), machine, "range", data, len(data), "cat")
		if err != nil || !bytes.Equal(out, data) {
			t.Errorf("got %d bytes of %d, %v", len(out), len(data), err)
		}
	})

	t.Run("a listener certificate on a lab machine", func(t *testing.T) {
		refused(t, login("listener-export", ca, box, "machine.conf"), machine, "range")
	})
	t.Run("a certificate from another CA", func(t *testing.T) {
		refused(t, login("range", makeCA(t), box, "machine.conf"), machine, "range")
	})
	t.Run("a lab certificate on the listener", func(t *testing.T) {
		l := login("range", ca, listenerBox, "listener.conf")
		refused(t, l, listener, "export")
		refused(t, l, listener, "range")
	})
	t.Run("the listener runs only its own command", func(t *testing.T) {
		out, err := run(login("listener-export", ca, listenerBox, "listener.conf"), listener, "export", "", "a1b2c3d4")
		if err != nil || out != "asked for: a1b2c3d4\n" {
			t.Errorf("got %q, %v", out, err)
		}
	})

	t.Run("output without end", func(t *testing.T) {
		if out, err := run(lab, machine, "range", "", "yes"); !errors.Is(err, errTooMuch) || out != "" {
			t.Errorf("got %d bytes, %v", len(out), err)
		}
	})
	t.Run("a command that hangs", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		if _, err := lab.Run(ctx, machine, "range", nil, 100, "trap '' HUP; sleep 100"); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a failed command with escape codes", func(t *testing.T) {
		_, err := run(lab, machine, "range", "", `printf '\033[2J' >&2; echo report; exit 7`)
		if err == nil || !strings.Contains(err.Error(), `exit status 7`) || strings.Contains(err.Error(), "\x1b") {
			t.Errorf("got %q", err)
		}
	})
	t.Run("a tunnel that leads nowhere", func(t *testing.T) {
		l := testLogin(t, "range", ca)
		l.proxy = "sleep 100"
		start := time.Now()
		_, err := l.Run(t.Context(), machine, "range", nil, 100, "true")
		if took := time.Since(start); err == nil || took > 30*time.Second {
			t.Errorf("after %s: %v", took, err)
		}
	})

	// Last, because it changes the machine
	t.Run("another machine with the same address", func(t *testing.T) {
		if out, err := exec.Command("docker", "exec", box, "sh", "-c", "rm /etc/ssh/ssh_host_* && ssh-keygen -A").CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		out, err := run(lab, machine, "range", "", "echo in")
		if err == nil || !strings.Contains(err.Error(), "Host key verification failed") {
			t.Errorf("got %q, %v", out, err)
		}
		if out, err := run(login("range", ca, box, "machine.conf"), machine, "range", "", "echo in"); err != nil || out != "in\n" {
			t.Errorf("the login of the next lab in this slot must work: got %q, %v", out, err)
		}
	})
}
