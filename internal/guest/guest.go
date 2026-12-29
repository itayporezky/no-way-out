// Package guest runs commands on machines that we do not trust, over SSH through their
// EC2 Instance Connect Endpoint. It uses the same commands and options as
// scripts/lab-ssh.sh, which were tried on real AWS in experiment 1.
//
//	login, err := guest.NewLogin(ctx, "range", keys)
//	defer login.Close()
//	output, err := login.Run(ctx, instanceID, "range", stdin, 1<<20, "sudo probe")
//
// The principal says where a certificate works: "range" on lab machines,
// "listener-export" on the listener. One run needs one Login of each kind.
//
// A machine may lie, print without end, or never answer. So Run has a limit for size and
// time, and gives back output only if everything went well. That output is still the
// machine's own word: decode it strictly, and never print it as it is. Text from the
// machine inside an error is short and quoted, so it cannot control the terminal.
package guest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

const (
	// From five minutes ago, in case the machine's clock is behind, for 55 minutes in all
	validity = "-5m:+50m"
	// A last limit in case the caller set none. A whole seal test is shorter.
	maxTime = 20 * time.Minute
)

// Login is one key and one certificate, for one run. Close deletes them.
type Login struct {
	dir   string
	env   []string
	proxy string // connects to a machine's port 22. Only tests replace it.
}

// NewLogin makes a key and signs it with the CA key from Parameter Store. The AWS keys
// are passed on to every command, so that no profile can take over: a profile stops
// handing out keys 15 minutes before the session ends, or asks for an MFA code.
func NewLogin(ctx context.Context, principal string, keys aws.Credentials) (*Login, error) {
	env := environment(keys)
	ca, err := run(ctx, job{env: env, maxOutput: 16 << 10, args: []string{
		"aws", "ssm", "get-parameter", "--name", "/no-way-out/ssh-ca",
		"--with-decryption", "--query", "Parameter.Value", "--output", "text"}})
	if err != nil {
		return nil, fmt.Errorf("read the SSH signing key: %w", err)
	}
	return newLogin(ctx, principal, ca, env)
}

func newLogin(ctx context.Context, principal string, ca []byte, env []string) (_ *Login, err error) {
	// /dev/shm is memory, so the key never reaches a disk. Only this user may look in.
	dir, err := os.MkdirTemp("/dev/shm", "range-login-")
	if err != nil {
		return nil, err
	}
	l := &Login{dir: dir, env: env, proxy: "aws ec2-instance-connect open-tunnel --instance-id %h"}
	defer func() {
		if err != nil {
			_ = l.Close()
		}
	}()

	if _, err := run(ctx, job{env: env, args: []string{
		"ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "range", "-f", l.key()}}); err != nil {
		return nil, fmt.Errorf("make an SSH key: %w", err)
	}

	// ssh-keygen reads the CA key from a pipe, which it sees as file 3. So that key is
	// never a file here. It is a few hundred bytes, and a pipe holds much more.
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()
	_, err = writer.Write(ca)
	if err := errors.Join(err, writer.Close()); err != nil {
		return nil, err
	}
	// 'clear' takes away every extra right, such as port forwarding or a terminal
	if _, err := run(ctx, job{env: env, file3: reader, args: []string{
		"ssh-keygen", "-q", "-I", "range", "-n", principal, "-V", validity,
		"-O", "clear", "-s", "/dev/fd/3", l.key() + ".pub"}}); err != nil {
		return nil, fmt.Errorf("sign the SSH key: %w", err)
	}
	return l, nil
}

func (l *Login) key() string { return filepath.Join(l.dir, "key") }

// Close deletes the key, the certificate and the host keys we saw.
func (l *Login) Close() error { return os.RemoveAll(l.dir) }

// ssh puts the ID into the proxy command, which a shell runs
var (
	instancePattern = regexp.MustCompile(`^i-[0-9a-f]{8,17}$`)
	userPattern     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// Run runs one command on a machine and returns what it printed. It fails, without any
// output, if the command failed, printed more than maxOutput bytes, or took too long.
func (l *Login) Run(ctx context.Context, instanceID, user string, stdin []byte, maxOutput int, command string) ([]byte, error) {
	if !instancePattern.MatchString(instanceID) || !userPattern.MatchString(user) {
		return nil, fmt.Errorf("%q and %q are not an instance ID and a user", instanceID, user)
	}
	ctx, cancel := context.WithTimeout(ctx, maxTime)
	defer cancel()

	output, err := run(ctx, job{env: l.env, stdin: stdin, maxOutput: maxOutput, args: []string{"ssh",
		"-F", "none", // skip our own ssh settings and the system's
		"-i", l.key(),
		"-o", "IdentitiesOnly=yes", // never offer other keys, from ~/.ssh or an agent
		"-o", "IdentityAgent=none",
		"-o", "ClearAllForwardings=yes",
		"-o", "BatchMode=yes", // fail instead of asking a question

		// Trust the host key we see first, then insist on it for as long as this login
		// lives. The instance ID stands in for the host name.
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=" + filepath.Join(l.dir, "known_hosts"),
		"-o", "GlobalKnownHostsFile=none",
		"-o", "UpdateHostKeys=no",

		// Give up on a tunnel that opens but leads nowhere, or that dies later
		"-o", "ConnectTimeout=20",
		"-o", "ServerAliveInterval=15",

		"-o", "ProxyCommand=" + l.proxy,
		"-l", user, instanceID, command}})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", instanceID, err)
	}
	return output, nil
}

// environment is ours without any AWS setting, plus these keys and nothing else of AWS.
// ssh does not send it to the machine: it only sends what SendEnv names, and with
// "-F none" nothing is named.
func environment(keys aws.Credentials) []string {
	env := slices.DeleteFunc(os.Environ(), func(entry string) bool { return strings.HasPrefix(entry, "AWS_") })
	return append(env,
		"AWS_ACCESS_KEY_ID="+keys.AccessKeyID,
		"AWS_SECRET_ACCESS_KEY="+keys.SecretAccessKey,
		"AWS_SESSION_TOKEN="+keys.SessionToken,
		"AWS_REGION=us-east-1",
		"AWS_CONFIG_FILE=/dev/null",
		"AWS_SHARED_CREDENTIALS_FILE=/dev/null")
}
