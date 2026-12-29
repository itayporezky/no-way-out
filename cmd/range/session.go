package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sfn"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/itayporezky/no-way-out/internal/sweep"
)

const region = "us-east-1"

// session is one login to AWS and what the commands need to use it.
type session struct {
	account string
	ends    time.Time
	keys    aws.Credentials // for programs that we start with an environment of their own

	ec2 *ec2.Client
	s3  *s3.Client
	sfn *sfn.Client

	repo    string // top folder of the repository
	home    string // top folder of the main clone, which has the files that are not in git
	buckets struct {
		State string `json:"state_bucket"`
		Data  string `json:"data_bucket"`
	}
}

// openSession logs in with the caller's profile. Commands that change something
// need the operator role; looking also works with range-read, which needs no MFA.
func openSession(ctx context.Context, changes bool) (*session, error) {
	s := &session{}
	if err := s.findFiles(); err != nil {
		return nil, err
	}
	if err := s.exportKeys(); err != nil {
		return nil, err
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRetryer(sweep.Patient))
	if err != nil {
		return nil, err
	}
	s.ec2, s.s3, s.sfn = ec2.NewFromConfig(cfg), s3.NewFromConfig(cfg), sfn.NewFromConfig(cfg)

	me, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("ask AWS who we are: %w", err)
	}
	s.account = aws.ToString(me.Account)
	if s.keys, err = cfg.Credentials.Retrieve(ctx); err != nil {
		return nil, err
	}
	role := "range-"
	if changes {
		role = "range-operator/"
	}
	// The account has older users with rights of their own. Never act as one of them.
	if !strings.Contains(aws.ToString(me.Arn), ":assumed-role/"+role) {
		return nil, errors.New("wrong AWS login: set AWS_PROFILE=range-operator, or range-read to only look")
	}
	return s, nil
}

// exportKeys takes the keys out of the profile once, into our own environment.
// OpenTofu inherits them, and they last until the session ends. The profile itself
// would stop handing them out 15 minutes earlier, maybe in the middle of a delete.
func (s *session) exportKeys() error {
	cmd := exec.Command("aws", "configure", "export-credentials", "--format", "process")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return errors.New("no AWS session: run 'aws sts get-caller-identity --profile range-operator-mfa'")
	}
	var keys struct {
		AccessKeyId, SecretAccessKey, SessionToken string
		Expiration                                 time.Time
	}
	if err := json.Unmarshal(out, &keys); err != nil {
		return fmt.Errorf("read the AWS login: %w", err)
	}
	if keys.Expiration.IsZero() {
		return errors.New("this AWS login has no end time, so it is not one of the range-* roles")
	}
	s.ends = keys.Expiration
	return errors.Join(
		os.Setenv("AWS_ACCESS_KEY_ID", keys.AccessKeyId),
		os.Setenv("AWS_SECRET_ACCESS_KEY", keys.SecretAccessKey),
		os.Setenv("AWS_SESSION_TOKEN", keys.SessionToken),
		os.Setenv("AWS_REGION", region),
		os.Unsetenv("AWS_PROFILE"),
	)
}

// findFiles finds the repository and reads the bucket names, which are not in git.
func (s *session) findFiles() error {
	out, err := exec.Command("git", "rev-parse", "--path-format=absolute",
		"--show-toplevel", "--git-common-dir").Output()
	if err != nil {
		return errors.New("run this inside the no-way-out repository")
	}
	repo, gitDir, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	s.repo = repo

	// Only the main clone has this file, and every worktree can find the main clone
	s.home = filepath.Dir(gitDir)
	path := filepath.Join(s.home, "config.local.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("the bucket names are missing, see docs/bootstrap.md: %w", err)
	}
	if err := json.Unmarshal(data, &s.buckets); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if s.buckets.State == "" || s.buckets.Data == "" {
		return fmt.Errorf("%s needs state_bucket and data_bucket", path)
	}
	return nil
}
