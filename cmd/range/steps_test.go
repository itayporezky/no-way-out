package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sfn"

	"github.com/itayporezky/no-way-out/internal/lifecycle"
)

// A timer that AWS accepted but that does not run must stop us from building.
func TestStartTimer(t *testing.T) {
	for _, test := range []struct {
		status string
		hidden int           // how many looks do not find the new timer yet
		clock  time.Duration // how far AWS's clock is ahead of ours
		ok     bool
	}{
		{"RUNNING", 0, 0, true},
		{"RUNNING", 1, 0, true},
		{"FAILED", 0, 0, false},
		{"RUNNING", 0, time.Hour, false},
		{"RUNNING", 0, -time.Hour, false},
	} {
		t.Run(fmt.Sprintf("%s after %d, clock %s", test.status, test.hidden, test.clock), func(t *testing.T) {
			hidden := test.hidden
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".StartExecution"):
					_, _ = fmt.Fprintf(w, `{"executionArn": "arn:timer", "startDate": %d}`, time.Now().Add(test.clock).Unix())
				case hidden > 0:
					hidden--
					w.WriteHeader(http.StatusBadRequest)
					_, _ = io.WriteString(w, `{"__type": "ExecutionDoesNotExist"}`)
				default:
					_, _ = fmt.Fprintf(w, `{"status": %q}`, test.status)
				}
			}))
			defer server.Close()
			client := sfn.New(sfn.Options{
				Region: region, BaseEndpoint: &server.URL,
				Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					return aws.Credentials{AccessKeyID: "fake", SecretAccessKey: "fake"}, nil
				}),
			})
			err := steps{session: &session{sfn: client}}.StartTimer(t.Context(), lifecycle.Lab{ID: "a", ExpiresAt: time.Now()})
			if (err == nil) != test.ok {
				t.Errorf("error is %v", err)
			}
		})
	}
}
