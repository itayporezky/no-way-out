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
		hidden int // how many looks do not find the new timer yet
		ok     bool
	}{
		{"RUNNING", 0, true},
		{"RUNNING", 1, true},
		{"FAILED", 0, false},
	} {
		t.Run(fmt.Sprintf("%s after %d", test.status, test.hidden), func(t *testing.T) {
			hidden := test.hidden
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".StartExecution"):
					_, _ = io.WriteString(w, `{"executionArn": "arn:timer"}`)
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
